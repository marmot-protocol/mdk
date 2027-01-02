//! Test-only WebSocket proxy that enforces production relay subscription
//! limits in front of an in-process upstream relay.
//!
//! Each client connection gets its own upstream connection, so the per-socket
//! accounting below mirrors what a real relay keeps per WebSocket. Frames that
//! pass the limits are forwarded unchanged; a refused `REQ` is answered here
//! and never reaches the upstream. Statistics are aggregate counts only: the
//! proxy never prints subscription ids, filters, or payloads.
//!
//! Modelled on the deployed strfry 1.1.3 limits as reported by the relay
//! operators: ordinary REQs and NEG sessions have separate per-connection caps
//! (same value); the NEG cap and NEG parse errors answer with a NOTICE (no
//! session id), never CLOSED; a NEG session is freed only by NEG-CLOSE, a
//! same-id NEG-OPEN or disconnect, not by reconciliation completion; ordinary
//! REQ filters have `limit` silently clamped to 500.
//!
//! `LimitConfig::eose_hints` adds wok's NIP-67 hints to one-filter REQs:
//! `["finish"]` on an EOSE that sent every match, `["more"]` when the limit
//! cut it.

#![expect(
    dead_code,
    reason = "each test binary that includes this support module uses a different subset of it"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use nostr_sdk::prelude::Url;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio_tungstenite::{accept_async, client_async, tungstenite::Message};

/// Kinds a production relay accepts in an explicit `kinds` list.
pub const PRODUCTION_ALLOWED_KINDS: [u64; 11] =
    [0, 3, 5, 303, 445, 1059, 10000, 10002, 10050, 24133, 30443];

/// strfry-like refusal reasons. The machine-readable prefix decides what
/// nostr-sdk does with the REQ (`error:`/`invalid:` drop it from the registry).
pub mod reason {
    pub const TOO_MANY_SUBSCRIPTIONS: &str = "error: too many concurrent REQs";
    pub const TOO_MANY_FILTERS: &str = "invalid: too many filters";
    pub const TOO_MANY_KINDS: &str = "invalid: too many kinds in filter";
    pub const KIND_NOT_ALLOWED: &str = "invalid: kind not allowed";
    pub const MALFORMED: &str = "invalid: malformed REQ";
    pub const TOO_MANY_TAGS: &str = "invalid: too many tags in filter";
    /// wok's refusal when a connection's queued scans are full.
    pub const RATE_LIMITED: &str =
        "rate-limited: too many historical queries waiting on this connection";
    /// strfry sends this as a NOTICE with no session id.
    pub const TOO_MANY_NEG: &str = "ERROR: too many concurrent NEG requests";
}

/// Strfry's per-filter result cap for ordinary REQs.
pub const REQ_LIMIT_CLAMP: u64 = 500;
/// Largest `limit` strfry accepts on a NEG-OPEN filter.
pub const NEG_MAX_LIMIT: u64 = 5_000_000;
/// A CLOSE whose id starts with this is a test's flush marker: the proxy
/// records it in `LimitStats::flushes` and drops it. One connection is FIFO,
/// so once a marker is recorded, every frame its client queued earlier has
/// been handled.
pub const FLUSH_PREFIX: &str = "limit-relay-flush-";

/// Negentropy v1 message: version 0x61, one range up to infinity (timestamp
/// 0, empty id prefix) in Fingerprint mode (1) with a fingerprint no set has.
const MISMATCHED_NEG_MSG: &str = "61000001ffeeddccbbaa99887766554433221100";
/// Negentropy v1 message with no ranges left to compare: the relay is done.
const FINAL_NEG_MSG: &str = "61";

/// Injected misbehaviour for NEG sessions, switchable at runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegFault {
    /// Forward NEG traffic unchanged.
    None,
    /// Answer every NEG-OPEN with NEG-ERR (session not created).
    ErrOnOpen,
    /// As [`NegFault::ErrOnOpen`], with this reason.
    ErrOnOpenWith(&'static str),
    /// Answer every NEG-OPEN with strfry's `unknown cmd` NOTICE, as a relay
    /// without NIP-77 does (session not created).
    UnknownCmdOnOpen,
    /// Send one mismatched fingerprint, then answer the next NEG-MSG with
    /// NEG-ERR: a refusal after reconciliation began.
    ErrAfterReply,
    /// Swallow every NEG-OPEN: the session is open on the relay, but nothing
    /// answers it (exercises the client's first-reply timeout).
    SilentOpen,
    /// Send one mismatched fingerprint, then swallow subsequent NEG-MSGs.
    StallAfterReply,
    /// Answer NEG-OPEN and every subsequent NEG-MSG with a mismatched
    /// whole-range fingerprint, paced at 250 ms per round. The comparison
    /// never converges, but keeps receiving relevant replies: neither the
    /// SDK's first-reply timeout nor its idle timeout ends the sync, so the
    /// caller's overall deadline must do so.
    FingerprintLoop,
    /// As [`NegFault::FingerprintLoop`] for this many paced replies, then a
    /// reply that ends the comparison: a slow but healthy exchange.
    FingerprintRounds(usize),
    /// Answer every NEG-OPEN with a NEG-MSG that is not hex: an exchange the
    /// client cannot parse, from a relay that does speak NIP-77.
    MalformedReply,
}

/// How a refused REQ is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectStyle {
    /// `["CLOSED", id, reason]` (NIP-01).
    Closed,
    /// `["NOTICE", reason]` with no id, as older relays do.
    Notice,
}

#[derive(Clone, Debug)]
pub struct LimitConfig {
    /// Simultaneous live REQs per connection.
    pub max_subscriptions: usize,
    pub max_filters: usize,
    pub max_kinds_per_filter: usize,
    /// Kinds allowed in an explicit `kinds` list; `None` allows any.
    pub allowed_kinds: Option<BTreeSet<u64>>,
    /// Distinct tag-filter keys (`#h`, `#p`, ...) allowed per filter.
    pub max_tag_keys_per_filter: usize,
    /// Clamp each ordinary REQ filter's `limit` (absent or larger) to this.
    pub req_limit_clamp: Option<u64>,
    /// `limit` given to an ordinary REQ filter that names none, before the
    /// clamp (wok: NIP-11 `default_limit` below `max_limit`). `None` leaves it
    /// to the clamp.
    pub req_default_limit: Option<u64>,
    /// Live NEG sessions per connection (a separate counter from REQs).
    pub max_neg_sessions: usize,
    /// Phantom NEG sessions every connection starts with, to pre-fill the cap.
    pub neg_prefilled_sessions: usize,
    /// Alternative model: live NEG sessions also count toward
    /// `max_subscriptions` (strfry 1.1.3 does not do this).
    pub neg_counts_toward_limit: bool,
    pub reject_style: RejectStyle,
    /// Send NIP-67 hints on one-filter REQs, as wok does. The proxy asks the
    /// upstream for one event past the limit, holds it back, and answers
    /// `more` if it came, `finish` if not.
    pub eose_hints: bool,
}

impl Default for LimitConfig {
    /// The production relay limits.
    fn default() -> Self {
        Self {
            max_subscriptions: 200,
            max_filters: 3,
            max_kinds_per_filter: 16,
            allowed_kinds: Some(PRODUCTION_ALLOWED_KINDS.into_iter().collect()),
            max_tag_keys_per_filter: 3,
            req_limit_clamp: Some(REQ_LIMIT_CLAMP),
            req_default_limit: None,
            max_neg_sessions: 200,
            neg_prefilled_sessions: 0,
            neg_counts_toward_limit: false,
            reject_style: RejectStyle::Closed,
            eose_hints: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReqOutcome {
    Accepted,
    /// Accepted as a same-id replacement of a REQ already live on the socket.
    Replaced,
    Rejected(&'static str),
}

/// One client `REQ` as the proxy saw it. The id is kept only so tests can
/// correlate repeats; never print it.
#[derive(Clone, Debug)]
pub struct ReqRecord {
    pub at: Instant,
    pub connection: usize,
    pub subscription_id: String,
    pub filters: usize,
    /// The first filter's `limit`, before any clamp.
    pub limit: Option<u64>,
    pub outcome: ReqOutcome,
}

/// One downstream `EVENT` frame forwarded to the client. Ids are kept only so
/// tests can correlate exact duplicate deliveries; never print them.
#[derive(Clone, Debug)]
pub struct EventRecord {
    pub subscription_id: String,
    pub event_id: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, Default)]
pub struct ConnectionStats {
    pub open: bool,
    pub active: usize,
    pub peak_active: usize,
    pub reqs: usize,
    pub rejected: usize,
    pub closes: usize,
    pub neg_active: usize,
    pub neg_peak: usize,
    pub neg_opens: usize,
}

#[derive(Clone, Debug, Default)]
pub struct LimitStats {
    pub connections: Vec<ConnectionStats>,
    pub total_reqs: usize,
    pub accepted_reqs: usize,
    pub rejections: BTreeMap<&'static str, usize>,
    pub max_filters_seen: usize,
    pub max_kinds_seen: usize,
    pub max_tag_keys_seen: usize,
    /// Most values one tag key (`#h`, `#p`, ...) carried in a REQ filter.
    pub max_tag_values_seen: usize,
    pub disallowed_kinds_seen: BTreeSet<u64>,
    /// REQ filters whose `limit` was clamped (absent or above the clamp).
    pub clamped_filters: usize,
    /// Largest `limit` a REQ filter asked for (absent counts as 0).
    pub max_req_limit_seen: u64,
    /// REQs re-sent with an id already live on the same connection.
    pub reqs_with_active_id: usize,
    pub closes: usize,
    /// CLOSEs naming an id that was not live on the connection.
    pub closes_unknown: usize,
    /// Live REQs the upstream itself ended with CLOSED.
    pub upstream_closed: usize,
    /// NIP-67 hints sent on EOSE.
    pub finish_hints: usize,
    pub more_hints: usize,
    /// EOSE frames rewritten to carry `auth` by `auth_hint_next_eoses`.
    pub auth_hints: usize,
    pub neg_opens: usize,
    pub neg_rejections: BTreeMap<&'static str, usize>,
    pub neg_closes: usize,
    /// NEG-CLOSEs naming a session that was not open.
    pub neg_closes_unknown: usize,
    /// NEG cap NOTICEs sent.
    pub neg_cap_notices: usize,
    /// NEG-ERR frames the upstream sent.
    pub upstream_neg_errs: usize,
    /// Client NEG-MSG rounds answered by `NegFault::FingerprintLoop`, after
    /// its initial NEG-OPEN reply.
    pub neg_fingerprint_rounds: usize,
    pub neg_max_limit_seen: u64,
    pub neg_max_kinds_seen: usize,
    pub neg_disallowed_kinds_seen: BTreeSet<u64>,
    pub forced_drops: usize,
    pub req_log: Vec<ReqRecord>,
    /// Downstream `EVENT` frames forwarded to the client, with exact JSON UTF-8 byte lengths.
    pub forwarded_events: usize,
    pub forwarded_event_bytes: usize,
    pub event_log: Vec<EventRecord>,
    /// Flush markers (`FLUSH_PREFIX`) the proxy has handled.
    pub flushes: BTreeSet<String>,
    /// EVENT frames forwarded since `stall_after_events`, and the EVENT, EOSE
    /// and CLOSED frames held back once it stalled.
    pub events_before_stall: usize,
    pub stalled_frames: usize,
    /// EVENT frames dropped from exact-id REQs by `withhold_id_fetch_events`.
    pub withheld_id_events: usize,
    /// EVENT frames of exact-id REQs sent more than once by
    /// `repeat_id_fetch_events`.
    pub repeated_id_events: usize,
    /// NEG-OPENs answered by `NegFault::MalformedReply`.
    pub malformed_neg_replies: usize,
}

impl LimitStats {
    /// Live REQs across currently open connections.
    pub fn active_now(&self) -> usize {
        self.connections
            .iter()
            .filter(|c| c.open)
            .map(|c| c.active)
            .sum()
    }

    /// Live (non-phantom) NEG sessions across open connections.
    pub fn neg_active_now(&self) -> usize {
        self.connections
            .iter()
            .filter(|c| c.open)
            .map(|c| c.neg_active)
            .sum()
    }

    pub fn open_connections(&self) -> usize {
        self.connections.iter().filter(|c| c.open).count()
    }

    pub fn peak_active(&self) -> usize {
        self.connections
            .iter()
            .map(|c| c.peak_active)
            .max()
            .unwrap_or(0)
    }

    pub fn rejections_total(&self) -> usize {
        self.rejections.values().sum()
    }

    pub fn reqs_since(&self, since: Instant) -> usize {
        self.req_log.iter().filter(|r| r.at >= since).count()
    }

    pub fn reqs_on_connection(&self, connection: usize) -> usize {
        self.req_log
            .iter()
            .filter(|r| r.connection == connection)
            .count()
    }

    /// Distinct subscription ids ever sent in a REQ.
    pub fn distinct_req_ids(&self) -> usize {
        self.req_log
            .iter()
            .map(|r| r.subscription_id.as_str())
            .collect::<HashSet<_>>()
            .len()
    }

    /// Short privacy-safe summary for `--nocapture` output.
    pub fn summary(&self) -> String {
        format!(
            "reqs={} accepted={} rejections={:?} active_now={} peak_active={} open_conns={} \
             conns={} max_filters={} max_kinds={} max_tag_keys={} max_tag_values={} disallowed_kinds={:?} \
             clamped_filters={} max_req_limit={} reqs_with_active_id={} closes={} \
             closes_unknown={} upstream_closed={} neg_opens={} neg_active_now={} neg_closes={} \
             neg_closes_unknown={} neg_cap_notices={} neg_rejections={:?} upstream_neg_errs={} \
             neg_fingerprint_rounds={} neg_max_limit={} neg_max_kinds={} neg_disallowed_kinds={:?} \
             forced_drops={}",
            self.total_reqs,
            self.accepted_reqs,
            self.rejections,
            self.active_now(),
            self.peak_active(),
            self.open_connections(),
            self.connections.len(),
            self.max_filters_seen,
            self.max_kinds_seen,
            self.max_tag_keys_seen,
            self.max_tag_values_seen,
            self.disallowed_kinds_seen,
            self.clamped_filters,
            self.max_req_limit_seen,
            self.reqs_with_active_id,
            self.closes,
            self.closes_unknown,
            self.upstream_closed,
            self.neg_opens,
            self.neg_active_now(),
            self.neg_closes,
            self.neg_closes_unknown,
            self.neg_cap_notices,
            self.neg_rejections,
            self.upstream_neg_errs,
            self.neg_fingerprint_rounds,
            self.neg_max_limit_seen,
            self.neg_max_kinds_seen,
            self.neg_disallowed_kinds_seen,
            self.forced_drops,
        )
    }
}

#[derive(Default)]
struct ConnectionState {
    active: HashSet<String>,
    neg: HashSet<String>,
    /// REQs that get a NIP-67 hint, until their EOSE.
    hinted: HashMap<String, HintedReq>,
    /// REQs naming exact event ids, until the upstream closes them.
    id_fetches: HashSet<String>,
}

/// One hinted REQ: the limit its client sees and the events sent so far.
struct HintedReq {
    limit: Option<u64>,
    sent: u64,
}

/// What the proxy does with one upstream frame.
enum RelayVerdict {
    Forward,
    /// Hold back an event past a hinted REQ's limit, or a stalled frame.
    Drop,
    /// Send this frame instead (a hinted EOSE).
    Rewrite(String),
    /// Send this frame this many times.
    Repeat(usize),
}

#[derive(Default)]
struct Shared {
    stats: LimitStats,
    states: Vec<ConnectionState>,
    neg_fault: Option<NegFault>,
    /// REQs still to refuse with `reason::RATE_LIMITED`.
    rate_limit_next_reqs: usize,
    /// Bytes a second each connection carries to its client. What the upstream
    /// sent waits its turn in a queue, and a CLOSE takes nothing back out.
    bytes_per_second: Option<u64>,
    /// Delay before each client frame is handled, so a refusal or an upstream
    /// answer costs about one simulated round trip.
    client_delay: Duration,
    /// Upstream EVENT frames to forward before every later EVENT, EOSE and
    /// CLOSED is held back.
    stall_after_events: Option<usize>,
    /// Upstream EVENT frames answering exact-id REQs still to drop.
    withhold_id_events: usize,
    /// Copies of each exact-id REQ's EVENT frames to send; 0 or 1 sends one.
    id_event_copies: usize,
    /// Upstream EOSE frames still to rewrite with a NIP-67 `auth` hint.
    auth_hint_eoses: usize,
}

impl Shared {
    fn counted(&self, connection: usize, config: &LimitConfig) -> usize {
        let state = &self.states[connection];
        state.active.len()
            + if config.neg_counts_toward_limit {
                state.neg.len()
            } else {
                0
            }
    }

    fn neg_counted(&self, connection: usize, config: &LimitConfig) -> usize {
        self.states[connection].neg.len() + config.neg_prefilled_sessions
    }

    fn refresh(&mut self, connection: usize) {
        let state = &self.states[connection];
        let (active, neg) = (state.active.len(), state.neg.len());
        let conn = &mut self.stats.connections[connection];
        conn.active = active;
        conn.peak_active = conn.peak_active.max(active);
        conn.neg_active = neg;
        conn.neg_peak = conn.neg_peak.max(neg);
    }
}

/// Loopback TCP wrapper that disables Nagle and rearms Linux `TCP_QUICKACK`
/// after every read, preventing 40 ms delayed-ACK stalls against peers whose
/// own sockets leave Nagle enabled (such as `LocalRelay` or default SDK tests).
struct QuickAckTcp(TcpStream);

impl QuickAckTcp {
    fn new(tcp: TcpStream) -> Self {
        let _ = tcp.set_nodelay(true);
        Self(tcp)
    }
}

impl AsyncRead for QuickAckTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        #[cfg(target_os = "linux")]
        let before = buf.filled().len();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        #[cfg(target_os = "linux")]
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let _ = socket2::SockRef::from(&self.0).set_tcp_quickack(true);
        }
        result
    }
}

impl AsyncWrite for QuickAckTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn connect_upstream_tcp(upstream: &str) -> io::Result<QuickAckTcp> {
    let parsed = Url::parse(upstream).map_err(io::Error::other)?;
    if parsed.scheme() != "ws" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LimitRelay only proxies plain ws:// upstreams",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "upstream missing host"))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "upstream missing port"))?;
    Ok(QuickAckTcp::new(TcpStream::connect((host, port)).await?))
}

#[derive(Default)]
struct SharedState {
    inner: Mutex<Shared>,
    stats_notify: Notify,
}

impl SharedState {
    fn read<R>(&self, f: impl FnOnce(&Shared) -> R) -> R {
        f(&self.inner.lock().unwrap())
    }

    fn mutate<R>(&self, f: impl FnOnce(&mut Shared) -> R) -> R {
        let result = {
            let mut guard = self.inner.lock().unwrap();
            f(&mut guard)
        };
        self.stats_notify.notify_waiters();
        result
    }

    fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.stats_notify.notified()
    }
}

pub struct LimitRelay {
    url: String,
    shared: Arc<SharedState>,
    drop_tx: watch::Sender<u64>,
}

/// What the proxy does with one client frame.
enum Verdict {
    Forward,
    /// Forward this rewritten frame instead (a clamped `limit`).
    ForwardRewritten(String),
    /// Drop the frame without any reply.
    Swallow,
    /// Send a paced, mismatched fingerprint reply for this NEG session.
    Fingerprint(String),
    /// Send a reply that leaves this NEG session nothing to compare.
    FinishNeg(String),
    /// Reply to the client and optionally tell the upstream to drop a live id.
    Refuse {
        reply: String,
        upstream: Option<String>,
    },
}

impl LimitRelay {
    pub async fn start(upstream: String, config: LimitConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let shared = Arc::new(SharedState::default());
        let (drop_tx, _) = watch::channel(0_u64);
        let accept_shared = shared.clone();
        let accept_drop = drop_tx.clone();
        let config = Arc::new(config);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let shared = accept_shared.clone();
                let config = config.clone();
                let upstream = upstream.clone();
                let mut drop_rx = accept_drop.subscribe();
                drop_rx.mark_unchanged();
                tokio::spawn(async move {
                    let Ok(client) = accept_async(QuickAckTcp::new(stream)).await else {
                        return;
                    };
                    let Ok(upstream_tcp) = connect_upstream_tcp(&upstream).await else {
                        return;
                    };
                    let Ok((relay, _)) = client_async(&upstream, upstream_tcp).await else {
                        return;
                    };
                    let connection = shared.mutate(|shared| {
                        shared.states.push(ConnectionState::default());
                        shared.stats.connections.push(ConnectionStats {
                            open: true,
                            ..ConnectionStats::default()
                        });
                        shared.states.len() - 1
                    });
                    let (mut client_write, mut client_read) = client.split();
                    let (mut relay_write, mut relay_read) = relay.split();
                    // A throttled link: what is queued on it and when each
                    // frame has crossed it.
                    let mut link = VecDeque::new();
                    let mut link_free = tokio::time::Instant::now();
                    loop {
                        tokio::select! {
                            _ = drop_rx.changed() => break,
                            frame = client_read.next() => {
                                let Some(Ok(message)) = frame else { break };
                                let delay = shared.read(|shared| shared.client_delay);
                                if !delay.is_zero() {
                                    tokio::time::sleep(delay).await;
                                }
                                let Message::Text(text) = &message else {
                                    if matches!(message, Message::Close(_)) {
                                        break;
                                    }
                                    continue;
                                };
                                let verdict = inspect_client_frame(
                                    &shared,
                                    &config,
                                    connection,
                                    text.as_str(),
                                );
                                match verdict {
                                    Verdict::Forward => {
                                        if relay_write.send(message).await.is_err() {
                                            break;
                                        }
                                    }
                                    Verdict::ForwardRewritten(text) => {
                                        if relay_write.send(Message::Text(text.into())).await.is_err() {
                                            break;
                                        }
                                    }
                                    Verdict::Swallow => {}
                                    Verdict::Fingerprint(id) => {
                                        tokio::time::sleep(Duration::from_millis(250)).await;
                                        let reply = serde_json::json!([
                                            "NEG-MSG", id, MISMATCHED_NEG_MSG
                                        ]).to_string();
                                        if client_write
                                            .send(Message::Text(reply.into()))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Verdict::FinishNeg(id) => {
                                        let reply = serde_json::json!([
                                            "NEG-MSG", id, FINAL_NEG_MSG
                                        ]).to_string();
                                        if client_write
                                            .send(Message::Text(reply.into()))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Verdict::Refuse { reply, upstream } => {
                                        if let Some(upstream) = upstream
                                            && relay_write
                                                .send(Message::Text(upstream.into()))
                                                .await
                                                .is_err()
                                        {
                                            break;
                                        }
                                        if client_write
                                            .send(Message::Text(reply.into()))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            frame = relay_read.next() => {
                                let Some(Ok(message)) = frame else { break };
                                let verdict = match &message {
                                    Message::Text(text) => {
                                        inspect_relay_frame(&shared, connection, text.as_str())
                                    }
                                    _ => RelayVerdict::Forward,
                                };
                                if matches!(message, Message::Close(_)) {
                                    break;
                                }
                                let message = match verdict {
                                    RelayVerdict::Forward => message,
                                    RelayVerdict::Drop => continue,
                                    RelayVerdict::Rewrite(text) => Message::Text(text.into()),
                                    RelayVerdict::Repeat(copies) => {
                                        let mut sent = true;
                                        for _ in 1..copies {
                                            if client_write.send(message.clone()).await.is_err() {
                                                sent = false;
                                                break;
                                            }
                                        }
                                        if !sent {
                                            break;
                                        }
                                        message
                                    }
                                };
                                let rate = shared.read(|shared| shared.bytes_per_second);
                                if rate.is_some() || !link.is_empty() {
                                    let carry = rate.map_or(Duration::ZERO, |rate| {
                                        Duration::from_secs_f64(message.len() as f64 / rate as f64)
                                    });
                                    link_free =
                                        link_free.max(tokio::time::Instant::now()) + carry;
                                    link.push_back((link_free, message));
                                    continue;
                                }
                                if client_write.send(message).await.is_err() {
                                    break;
                                }
                            }
                            () = tokio::time::sleep_until(
                                link.front().map_or(link_free, |(arrives, _)| *arrives)
                            ), if !link.is_empty() => {
                                let Some((_, message)) = link.pop_front() else { continue };
                                if client_write.send(message).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    shared.mutate(|shared| {
                        shared.states[connection] = ConnectionState::default();
                        let conn = &mut shared.stats.connections[connection];
                        conn.open = false;
                        conn.active = 0;
                        conn.neg_active = 0;
                    });
                    // Dropping both halves here abruptly ends the client and
                    // upstream sockets, as a relay restart or network drop would.
                });
            }
        });
        Self {
            url,
            shared,
            drop_tx,
        }
    }

    pub fn url(&self) -> String {
        self.url.clone()
    }

    pub fn stats(&self) -> LimitStats {
        self.shared.read(|shared| shared.stats.clone())
    }

    /// Simulate a round trip of about `delay` on every connection.
    pub fn set_client_delay(&self, delay: Duration) {
        self.shared.mutate(|shared| shared.client_delay = delay);
    }

    /// Carry at most `bytes` a second to each client: a steady, slow link.
    pub fn throttle(&self, bytes: u64) {
        self.shared
            .mutate(|shared| shared.bytes_per_second = Some(bytes));
    }

    /// Refuse the next `count` otherwise-valid REQs with `reason::RATE_LIMITED`.
    pub fn rate_limit_next_reqs(&self, count: usize) {
        self.shared
            .mutate(|shared| shared.rate_limit_next_reqs = count);
    }

    /// Forward the next `events` upstream EVENT frames, across connections,
    /// then hold back every later EVENT, EOSE and CLOSED (the local relay
    /// closes an `ids` REQ it served): replies cut off mid-stream, left
    /// waiting for an end that never comes.
    pub fn stall_after_events(&self, events: usize) {
        self.shared.mutate(|shared| {
            shared.stall_after_events = Some(events);
            shared.stats.events_before_stall = 0;
            shared.stats.stalled_frames = 0;
        });
    }

    /// Drop the next `events` upstream EVENT frames that answer a REQ naming
    /// exact ids, across connections, and still forward its EOSE: a relay
    /// that listed an id over NIP-77 and then withheld it.
    pub fn withhold_id_fetch_events(&self, events: usize) {
        self.shared.mutate(|shared| {
            shared.withhold_id_events = events;
            shared.stats.withheld_id_events = 0;
        });
    }

    /// End the next `count` upstream EOSE frames, across connections, with a
    /// NIP-67 `auth` hint, events forwarded unchanged: a relay that may hold
    /// events back until the client authenticates.
    pub fn auth_hint_next_eoses(&self, count: usize) {
        self.shared.mutate(|shared| {
            shared.auth_hint_eoses = count;
            shared.stats.auth_hints = 0;
        });
    }

    /// Send each EVENT frame of an exact-id REQ `copies` times (1 restores
    /// single frames), as a relay that repeats itself would.
    pub fn repeat_id_fetch_events(&self, copies: usize) {
        self.shared.mutate(|shared| {
            shared.id_event_copies = copies;
            shared.stats.repeated_id_events = 0;
        });
    }

    /// Switch the injected NEG behaviour for every connection.
    pub fn set_neg_fault(&self, fault: NegFault) {
        self.shared.mutate(|shared| shared.neg_fault = Some(fault));
    }

    /// Abruptly end every open client connection (and its upstream socket).
    pub fn drop_all_connections(&self) {
        self.shared.mutate(|shared| shared.stats.forced_drops += 1);
        self.drop_tx.send_modify(|generation| *generation += 1);
    }

    /// Wait until `condition` holds on the stats or `timeout` passes. Returns
    /// whether it held.
    pub async fn wait_for(
        &self,
        timeout: Duration,
        mut condition: impl FnMut(&LimitStats) -> bool,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.shared.notified();
            tokio::pin!(notified);
            // Register before reading stats so a concurrent mutation between
            // the read and the await still wakes this waiter.
            notified.as_mut().enable();
            if condition(&self.stats()) {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return condition(&self.stats());
            }
        }
    }

    /// Wait until connection and subscription activity has not changed for
    /// `quiet`, or `timeout` passes.
    pub async fn wait_quiet(&self, quiet: Duration, timeout: Duration) -> LimitStats {
        let started = tokio::time::Instant::now();
        let deadline = started + timeout;
        let mut last = self.stats();
        let mut quiet_until = (started + quiet).min(deadline);
        loop {
            let notified = self.shared.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let now = self.stats();
            if activity_changed(&last, &now) {
                last = now;
                let now_instant = tokio::time::Instant::now();
                if now_instant >= deadline {
                    return last;
                }
                quiet_until = (now_instant + quiet).min(deadline);
                continue;
            }
            last = now;
            if tokio::time::Instant::now() >= quiet_until {
                return last;
            }
            if tokio::time::timeout_at(quiet_until, notified)
                .await
                .is_err()
            {
                let now = self.stats();
                let now_instant = tokio::time::Instant::now();
                if now_instant < deadline && activity_changed(&last, &now) {
                    last = now;
                    quiet_until = (now_instant + quiet).min(deadline);
                    continue;
                }
                return now;
            }
        }
    }
}

fn activity_changed(previous: &LimitStats, current: &LimitStats) -> bool {
    current.total_reqs != previous.total_reqs
        || current.closes != previous.closes
        || current.active_now() != previous.active_now()
        || current.open_connections() != previous.open_connections()
}

fn filter_kinds(filter: &Value) -> Vec<u64> {
    filter
        .get("kinds")
        .and_then(Value::as_array)
        .map(|kinds| kinds.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default()
}

/// Most values any one tag key carries across `filters`.
fn max_tag_values(filters: &[Value]) -> usize {
    filters
        .iter()
        .filter_map(Value::as_object)
        .flat_map(|object| {
            object
                .iter()
                .filter(|(key, _)| key.starts_with('#'))
                .filter_map(|(_, values)| values.as_array().map(Vec::len))
        })
        .max()
        .unwrap_or(0)
}

/// The first limit a set of filters breaks, recording what it saw.
fn filter_violation(
    filters: &[Value],
    config: &LimitConfig,
    max_kinds_seen: &mut usize,
    max_tag_keys_seen: &mut usize,
    disallowed_seen: &mut BTreeSet<u64>,
) -> Option<&'static str> {
    let mut violation = None;
    if filters.is_empty() || filters.iter().any(|f| !f.is_object()) {
        violation = Some(reason::MALFORMED);
    }
    if filters.len() > config.max_filters {
        violation.get_or_insert(reason::TOO_MANY_FILTERS);
    }
    for filter in filters {
        let tag_keys = filter
            .as_object()
            .map(|object| object.keys().filter(|key| key.starts_with('#')).count())
            .unwrap_or(0);
        *max_tag_keys_seen = (*max_tag_keys_seen).max(tag_keys);
        if tag_keys > config.max_tag_keys_per_filter {
            violation.get_or_insert(reason::TOO_MANY_TAGS);
        }
        let kinds = filter_kinds(filter);
        *max_kinds_seen = (*max_kinds_seen).max(kinds.len());
        if kinds.len() > config.max_kinds_per_filter {
            violation.get_or_insert(reason::TOO_MANY_KINDS);
        }
        if let Some(allowed) = &config.allowed_kinds {
            for kind in kinds {
                if !allowed.contains(&kind) {
                    disallowed_seen.insert(kind);
                    violation.get_or_insert(reason::KIND_NOT_ALLOWED);
                }
            }
        }
    }
    violation
}

fn inspect_client_frame(
    shared: &SharedState,
    config: &LimitConfig,
    connection: usize,
    text: &str,
) -> Verdict {
    let Ok(Value::Array(frame)) = serde_json::from_str::<Value>(text) else {
        return Verdict::Forward;
    };
    if frame.first().and_then(Value::as_str).is_none() {
        return Verdict::Forward;
    }
    let id = frame
        .get(1)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    shared.mutate(|shared| {
        match frame.first().and_then(Value::as_str).unwrap_or_default() {
            "REQ" => {
                let filters = frame.get(2..).unwrap_or_default();
                shared.stats.total_reqs += 1;
                shared.stats.connections[connection].reqs += 1;
                shared.stats.max_filters_seen = shared.stats.max_filters_seen.max(filters.len());
                let already_active = shared.states[connection].active.contains(&id);
                if already_active {
                    shared.stats.reqs_with_active_id += 1;
                }
                let mut violation = filter_violation(
                    filters,
                    config,
                    &mut shared.stats.max_kinds_seen,
                    &mut shared.stats.max_tag_keys_seen,
                    &mut shared.stats.disallowed_kinds_seen,
                );
                shared.stats.max_tag_values_seen = shared
                    .stats
                    .max_tag_values_seen
                    .max(max_tag_values(filters));
                if violation.is_none()
                    && !already_active
                    && shared.counted(connection, config) >= config.max_subscriptions
                {
                    violation = Some(reason::TOO_MANY_SUBSCRIPTIONS);
                }
                if violation.is_none() && shared.rate_limit_next_reqs > 0 {
                    shared.rate_limit_next_reqs -= 1;
                    violation = Some(reason::RATE_LIMITED);
                }
                let outcome = match violation {
                    None if already_active => ReqOutcome::Replaced,
                    None => ReqOutcome::Accepted,
                    Some(reason) => ReqOutcome::Rejected(reason),
                };
                shared.stats.req_log.push(ReqRecord {
                    at: Instant::now(),
                    connection,
                    subscription_id: id.clone(),
                    filters: filters.len(),
                    limit: filters
                        .first()
                        .and_then(|filter| filter.get("limit"))
                        .and_then(Value::as_u64),
                    outcome: outcome.clone(),
                });
                match violation {
                    None => {
                        shared.stats.accepted_reqs += 1;
                        shared.states[connection].active.insert(id.clone());
                        shared.refresh(connection);
                        let mut frame = frame;
                        let mut clamped = false;
                        let hinted = config.eose_hints && frame.len() == 3;
                        shared.states[connection].hinted.remove(&id);
                        if frame
                            .iter()
                            .skip(2)
                            .any(|filter| filter.get("ids").is_some())
                        {
                            shared.states[connection].id_fetches.insert(id.clone());
                        } else {
                            shared.states[connection].id_fetches.remove(&id);
                        }
                        for filter in frame.iter_mut().skip(2) {
                            if let Some(default) = config.req_default_limit
                                && filter.get("limit").is_none()
                            {
                                filter["limit"] = Value::from(default);
                                clamped = true;
                            }
                            let limit = filter.get("limit").and_then(Value::as_u64);
                            shared.stats.max_req_limit_seen =
                                shared.stats.max_req_limit_seen.max(limit.unwrap_or(0));
                            if let Some(clamp) = config.req_limit_clamp
                                && limit.is_none_or(|limit| limit > clamp)
                            {
                                filter["limit"] = Value::from(clamp);
                                shared.stats.clamped_filters += 1;
                                clamped = true;
                            }
                            if hinted {
                                let limit = filter.get("limit").and_then(Value::as_u64);
                                if let Some(limit) = limit {
                                    filter["limit"] = Value::from(limit + 1);
                                    clamped = true;
                                }
                                shared.states[connection]
                                    .hinted
                                    .insert(id.clone(), HintedReq { limit, sent: 0 });
                            }
                        }
                        if clamped {
                            Verdict::ForwardRewritten(Value::Array(frame).to_string())
                        } else {
                            Verdict::Forward
                        }
                    }
                    Some(reason) => {
                        *shared.stats.rejections.entry(reason).or_default() += 1;
                        shared.stats.connections[connection].rejected += 1;
                        // A refused replacement ends the subscription it replaced.
                        let upstream = shared.states[connection]
                            .active
                            .remove(&id)
                            .then(|| serde_json::json!(["CLOSE", id]).to_string());
                        shared.refresh(connection);
                        let reply = match config.reject_style {
                            RejectStyle::Closed => serde_json::json!(["CLOSED", id, reason]),
                            RejectStyle::Notice => serde_json::json!(["NOTICE", reason]),
                        };
                        Verdict::Refuse {
                            reply: reply.to_string(),
                            upstream,
                        }
                    }
                }
            }
            "CLOSE" if id.starts_with(FLUSH_PREFIX) => {
                shared.stats.flushes.insert(id);
                Verdict::Swallow
            }
            "CLOSE" => {
                shared.stats.closes += 1;
                shared.stats.connections[connection].closes += 1;
                shared.states[connection].hinted.remove(&id);
                if !shared.states[connection].active.remove(&id) {
                    shared.stats.closes_unknown += 1;
                }
                shared.refresh(connection);
                Verdict::Forward
            }
            "NEG-OPEN" => {
                shared.stats.neg_opens += 1;
                shared.stats.connections[connection].neg_opens += 1;
                let filters = frame.get(2..3).unwrap_or_default();
                let neg_limit = filters
                    .first()
                    .and_then(|f| f.get("limit"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                shared.stats.neg_max_limit_seen = shared.stats.neg_max_limit_seen.max(neg_limit);
                // A same-id NEG-OPEN replaces (frees) the earlier session.
                let replaced = shared.states[connection].neg.remove(&id);
                let mut violation = filter_violation(
                    filters,
                    config,
                    &mut shared.stats.neg_max_kinds_seen,
                    &mut shared.stats.max_tag_keys_seen,
                    &mut shared.stats.neg_disallowed_kinds_seen,
                );
                if violation.is_none() && neg_limit > NEG_MAX_LIMIT {
                    violation = Some(reason::MALFORMED);
                }
                let over_cap = shared.neg_counted(connection, config) >= config.max_neg_sessions
                    || (config.neg_counts_toward_limit
                        && shared.counted(connection, config) >= config.max_subscriptions);
                if violation.is_none() && over_cap {
                    violation = Some(reason::TOO_MANY_NEG);
                }
                let fault = shared.neg_fault.unwrap_or(NegFault::None);
                let refusal = match violation {
                    // Parse errors and the cap answer with a NOTICE, no session id.
                    Some(reason) => {
                        *shared.stats.neg_rejections.entry(reason).or_default() += 1;
                        if reason == reason::TOO_MANY_NEG {
                            shared.stats.neg_cap_notices += 1;
                        }
                        let notice = if reason == reason::TOO_MANY_NEG {
                            reason.to_owned()
                        } else {
                            format!("ERROR: bad msg: {reason}")
                        };
                        serde_json::json!(["NOTICE", notice])
                    }
                    // No session opens on the relay, so none is counted.
                    None if fault == NegFault::MalformedReply => {
                        shared.stats.malformed_neg_replies += 1;
                        serde_json::json!(["NEG-MSG", id, "zz"])
                    }
                    None if fault == NegFault::UnknownCmdOnOpen => {
                        serde_json::json!(["NOTICE", "ERROR: bad msg: unknown cmd"])
                    }
                    None if matches!(fault, NegFault::ErrOnOpen | NegFault::ErrOnOpenWith(_)) => {
                        let reason = match fault {
                            NegFault::ErrOnOpenWith(reason) => reason,
                            _ => "blocked: injected refusal",
                        };
                        *shared
                            .stats
                            .neg_rejections
                            .entry("injected NEG-ERR")
                            .or_default() += 1;
                        serde_json::json!(["NEG-ERR", id, reason])
                    }
                    None => {
                        shared.states[connection].neg.insert(id.clone());
                        shared.refresh(connection);
                        return match fault {
                            NegFault::SilentOpen => Verdict::Swallow,
                            NegFault::StallAfterReply
                            | NegFault::FingerprintLoop
                            | NegFault::FingerprintRounds(_)
                            | NegFault::ErrAfterReply => Verdict::Fingerprint(id),
                            _ => Verdict::Forward,
                        };
                    }
                };
                shared.refresh(connection);
                Verdict::Refuse {
                    reply: refusal.to_string(),
                    upstream: replaced.then(|| serde_json::json!(["NEG-CLOSE", id]).to_string()),
                }
            }
            "NEG-MSG"
                if shared.neg_fault == Some(NegFault::StallAfterReply)
                    && shared.states[connection].neg.contains(&id) =>
            {
                shared.stats.neg_fingerprint_rounds += 1;
                Verdict::Swallow
            }
            "NEG-MSG"
                if shared.neg_fault == Some(NegFault::ErrAfterReply)
                    && shared.states[connection].neg.remove(&id) =>
            {
                shared.stats.neg_fingerprint_rounds += 1;
                shared.refresh(connection);
                Verdict::Refuse {
                    reply: serde_json::json!(["NEG-ERR", id, "blocked: injected refusal"])
                        .to_string(),
                    // The fingerprint never reached the upstream relay.
                    upstream: None,
                }
            }
            "NEG-MSG"
                if shared.neg_fault == Some(NegFault::FingerprintLoop)
                    && shared.states[connection].neg.contains(&id) =>
            {
                shared.stats.neg_fingerprint_rounds += 1;
                Verdict::Fingerprint(id)
            }
            "NEG-MSG"
                if matches!(shared.neg_fault, Some(NegFault::FingerprintRounds(_)))
                    && shared.states[connection].neg.contains(&id) =>
            {
                shared.stats.neg_fingerprint_rounds += 1;
                match shared.neg_fault {
                    Some(NegFault::FingerprintRounds(rounds))
                        if shared.stats.neg_fingerprint_rounds < rounds =>
                    {
                        Verdict::Fingerprint(id)
                    }
                    _ => Verdict::FinishNeg(id),
                }
            }
            "NEG-CLOSE" => {
                shared.stats.neg_closes += 1;
                if !shared.states[connection].neg.remove(&id) {
                    shared.stats.neg_closes_unknown += 1;
                }
                shared.refresh(connection);
                Verdict::Forward
            }
            _ => Verdict::Forward,
        }
    })
}

/// Account for one upstream frame.
fn inspect_relay_frame(shared: &SharedState, connection: usize, text: &str) -> RelayVerdict {
    let Ok(Value::Array(frame)) = serde_json::from_str::<Value>(text) else {
        return RelayVerdict::Forward;
    };
    let verb = frame.first().and_then(Value::as_str).unwrap_or_default();
    let Some(id) = frame.get(1).and_then(Value::as_str) else {
        return RelayVerdict::Forward;
    };
    shared.mutate(|shared| {
        if let Some(budget) = shared.stall_after_events
            && matches!(verb, "EVENT" | "EOSE" | "CLOSED")
        {
            if shared.stats.events_before_stall >= budget {
                shared.stats.stalled_frames += 1;
                return RelayVerdict::Drop;
            }
            if verb == "EVENT" {
                shared.stats.events_before_stall += 1;
            }
        }
        match verb {
            "EVENT" => {
                if shared.withhold_id_events > 0
                    && shared.states[connection].id_fetches.contains(id)
                {
                    shared.withhold_id_events -= 1;
                    shared.stats.withheld_id_events += 1;
                    return RelayVerdict::Drop;
                }
                let event_id = frame
                    .get(2)
                    .and_then(|event| event.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let bytes = text.len();
                if shared.id_event_copies > 1 && shared.states[connection].id_fetches.contains(id) {
                    shared.stats.repeated_id_events += 1;
                    let copies = shared.id_event_copies;
                    shared.stats.forwarded_events += copies;
                    shared.stats.forwarded_event_bytes += bytes * copies;
                    for _ in 0..copies {
                        shared.stats.event_log.push(EventRecord {
                            subscription_id: id.to_owned(),
                            event_id: event_id.clone(),
                            bytes,
                        });
                    }
                    return RelayVerdict::Repeat(copies);
                }
                if let Some(req) = shared.states[connection].hinted.get_mut(id) {
                    req.sent += 1;
                    if req.limit.is_some_and(|limit| req.sent > limit) {
                        return RelayVerdict::Drop;
                    }
                }
                shared.stats.forwarded_events += 1;
                shared.stats.forwarded_event_bytes += bytes;
                shared.stats.event_log.push(EventRecord {
                    subscription_id: id.to_owned(),
                    event_id,
                    bytes,
                });
            }
            // EOSE does not end a live subscription; only CLOSED does.
            "EOSE" => {
                if shared.auth_hint_eoses > 0 {
                    shared.auth_hint_eoses -= 1;
                    shared.stats.auth_hints += 1;
                    shared.states[connection].hinted.remove(id);
                    return RelayVerdict::Rewrite(
                        serde_json::json!(["EOSE", id, ["auth"]]).to_string(),
                    );
                }
                if let Some(req) = shared.states[connection].hinted.remove(id) {
                    let hint = if req.limit.is_some_and(|limit| req.sent > limit) {
                        shared.stats.more_hints += 1;
                        "more"
                    } else {
                        shared.stats.finish_hints += 1;
                        "finish"
                    };
                    return RelayVerdict::Rewrite(
                        serde_json::json!(["EOSE", id, [hint]]).to_string(),
                    );
                }
            }
            "CLOSED" => {
                shared.states[connection].hinted.remove(id);
                shared.states[connection].id_fetches.remove(id);
                if shared.states[connection].active.remove(id) {
                    shared.stats.upstream_closed += 1;
                }
                shared.refresh(connection);
            }
            // Assumption: a relay-sent NEG-ERR ends that session on the relay.
            "NEG-ERR" => {
                shared.stats.upstream_neg_errs += 1;
                shared.states[connection].neg.remove(id);
                shared.refresh(connection);
            }
            _ => {}
        }
        RelayVerdict::Forward
    })
}

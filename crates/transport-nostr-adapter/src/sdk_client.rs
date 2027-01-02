#[cfg(test)]
use std::collections::VecDeque;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound::{Excluded, Unbounded};
use std::pin::Pin;
#[cfg(test)]
use std::sync::atomic::{AtomicU8, AtomicUsize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use crate::NotificationUpdate;
use async_trait::async_trait;
use cgka_traits::{
    EventSizeClass, MemberId, TransportAdapterError, TransportEndpoint, TransportEndpointAckKind,
    TransportEndpointFailure, TransportEndpointFailureKind, TransportEndpointReceipt,
    TransportEndpointRejectionCategory, TransportPublishFailure,
    collapse_publish_failure_summaries,
};
use futures::{Stream, StreamExt};
use nostr::nips::nip67::EoseHint;
use nostr_gossip::NostrGossip;
use nostr_sdk::prelude::{
    Client, ClientBuilder, ClientNotification, Error as SdkError, ErrorKind as SdkErrorKind, Event,
    EventBuilder, EventId, Filter, FinalizeEventAsync, Kind, PublicKey, Relay, RelayCapabilities,
    RelayMessage, RelayStatus, RelayUrl, ReqTarget, SingleLetterTag, SubscriptionId, SyncOptions,
    Tag, Timestamp as NostrTimestamp,
};
use nostr_sdk::relay::{EventSendStatus, RelayNotification};
use nostr_sdk::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio::sync::{Mutex, RwLock, Semaphore, broadcast, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{timeout, timeout_at};
use transport_nostr_peeler::{
    KIND_MARMOT_GROUP_MESSAGE, KIND_NIP59_GIFT_WRAP, MarmotNostrSigner, NostrTransportEvent,
    SdkSigner,
};

use crate::finite_req::FiniteRequests;
use crate::network_proxy as process_proxy;
use crate::sweep::hint_tap::{EoseHints, HintTransport};
use crate::sweep::{ClosedReason, NegFailure, UnreachableKind};
use crate::{
    DeliveryRoute, EoseReply, MAX_DELIVERY_LOSS_ROUTES, NostrEventPublishRequest,
    NostrNotificationLossBounds, NostrNotificationLossFloor, NostrPublishBatch,
    NostrPublishOutcome, NostrRelayClient, NostrSubscribeReport, NostrSubscription,
    NostrTransportAdapter, RelayConnection, ReplayRestart, SubscriptionRefusal,
    SubscriptionRefusalDisposition,
};

/// Cold-dial budget for establishing a publish relay WebSocket (DNS + TCP +
/// TLS + WS handshake). Sized at 10s for high-latency mobile networks while
/// staying strictly inside `SDK_RELAY_PUBLISH_OVERALL_WAIT` alongside all send
/// attempts and retry backoff.
const SDK_RELAY_CONNECT_WAIT: Duration = Duration::from_secs(10);
/// Public `reconnect_relay` observation bound (kept at 5s per binding guides).
const SDK_RELAY_RECONNECT_WAIT: Duration = Duration::from_secs(5);
/// Starting SDK reconnect sleep for transient drops. Adaptive backoff with
/// jitter (`adjust_retry_interval(true)`) scales persistently unreachable
/// relays up to the SDK's 60-second ceiling so dead group relays do not hammer
/// DNS/TCP connects every 5 seconds forever, while `wake_disconnected_relays`
/// interrupts backoff immediately on host `ConnectivityRestored` edges.
/// [`Redial`] restarts the backoff after a stable connection.
const SDK_RELAY_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// nostr-sdk's reconnect ceiling and jitter, which [`Redial`] keeps.
const SDK_RELAY_RETRY_CEILING: Duration = Duration::from_secs(60);
const SDK_RELAY_RETRY_JITTER_MS: u64 = 3_000;
/// How long a connection must hold before its drop restarts the backoff. A
/// relay that closes each connection sooner sees dials get further apart.
const SDK_RELAY_STABLE_CONNECTION: Duration = Duration::from_secs(60);
/// Per-attempt SDK `OK` / authentication wait passed explicitly to `nostr-sdk`.
/// Kept strictly below `SDK_RELAY_PUBLISH_WAIT` so SDK endpoint-level
/// success/failure results surface before MDK's per-attempt wrapper fires.
const SDK_RELAY_SDK_OK_WAIT: Duration = Duration::from_secs(6);
/// Outer wrapper timeout for a single relay publish attempt.
const SDK_RELAY_PUBLISH_WAIT: Duration = Duration::from_secs(7);
/// Publishing to relays is best-effort over a flaky network: retry once (with
/// a short backoff) within the overall publish deadline so a transient failure
/// can recover without attempt 2 ever being aborted mid-flight by the outer
/// ceiling.
const SDK_RELAY_PUBLISH_ATTEMPTS: usize = 2;
const SDK_RELAY_PUBLISH_RETRY_BACKOFF: Duration = Duration::from_millis(500);
/// The failure reason of a send, or of the login it needs, that timed out.
const SEND_TIMED_OUT: &str = "send event timed out";
/// Overall wall-clock ceiling for a single `publish_event` fan-out. Sized
/// strictly above the worst-case single-relay connect + all send attempts +
/// retry backoffs (`10s + 2 * 7s + 0.5s = 24.5s < 25s`) so a silent relay
/// finishes its retry loop cleanly instead of being aborted mid-attempt.
const SDK_RELAY_PUBLISH_OVERALL_WAIT: Duration = Duration::from_secs(25);

// Pin the publish timeout hierarchy at compile time so inner retries can never
// exceed the outer ceiling and force mid-flight socket teardown.
const _: () = {
    assert!(SDK_RELAY_PUBLISH_ATTEMPTS >= 2);
    assert!(SDK_RELAY_PUBLISH_WAIT.as_millis() > SDK_RELAY_SDK_OK_WAIT.as_millis());
    let per_relay_worst_ms = SDK_RELAY_CONNECT_WAIT.as_millis()
        + SDK_RELAY_PUBLISH_WAIT.as_millis() * (SDK_RELAY_PUBLISH_ATTEMPTS as u128)
        + SDK_RELAY_PUBLISH_RETRY_BACKOFF.as_millis() * ((SDK_RELAY_PUBLISH_ATTEMPTS - 1) as u128);
    assert!(per_relay_worst_ms < SDK_RELAY_PUBLISH_OVERALL_WAIT.as_millis());
};
/// Whole-batch ceiling. Individual events retain the existing 25-second
/// ceiling, while a pathological multi-event teardown cannot multiply that
/// bound without limit.
const SDK_RELAY_BATCH_OVERALL_WAIT: Duration = Duration::from_secs(60);
/// Independent events in one bootstrap batch may publish concurrently, but a
/// caller-controlled batch must not create an unbounded number of relay-send
/// fan-outs. Four covers the generated-account bootstrap cohort while keeping
/// larger batches backpressured.
const SDK_RELAY_BATCH_MAX_IN_FLIGHT: usize = 4;
/// Only idle WRITE-only sockets count toward this per-client cache bound.
const SDK_PUBLISH_RELAY_IDLE_LIMIT: usize = 16;
/// Keep healthy idle WRITE-only publish relays warm across sparse mobile send
/// cadences (10 minutes). Unhealthy / disconnected relays wake expiration
/// promptly on SDK status transitions, and total idle sockets stay bounded by
/// `SDK_PUBLISH_RELAY_IDLE_LIMIT`.
const SDK_PUBLISH_RELAY_IDLE_WAIT: Duration = Duration::from_secs(600);
/// Retry delay when a publish-relay removal fails or an overdue entry survives
/// an eviction pass.
const SDK_PUBLISH_RELAY_RETRY_WAIT: Duration = Duration::from_secs(1);
/// Concurrent NIP-77 comparisons allowed per canonical relay on one SDK pool.
const SDK_NEG_CONCURRENT_SESSIONS: usize = 8;

/// Planned SDK subscription derived from a transport-adapter subscription.
#[derive(Clone, Debug)]
pub struct NostrSdkSubscriptionPlan {
    pub account_id: MemberId,
    pub subscription_id: SubscriptionId,
    pub endpoints: Vec<RelayUrl>,
    pub filter: Filter,
}

/// Redacted SDK relay health summary.
///
/// This intentionally reports only aggregate status and connection counters. It
/// does not expose relay URLs, subscription ids, group ids, pubkeys, or message
/// identifiers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NostrSdkRelayHealth {
    pub total_relays: usize,
    pub initialized: usize,
    pub pending: usize,
    pub connecting: usize,
    pub connected: usize,
    pub disconnected: usize,
    pub terminated: usize,
    pub banned: usize,
    pub sleeping: usize,
    pub connection_attempts: usize,
    pub connection_successes: usize,
}

impl NostrSdkRelayHealth {
    fn add(&mut self, other: Self) {
        self.total_relays += other.total_relays;
        self.initialized += other.initialized;
        self.pending += other.pending;
        self.connecting += other.connecting;
        self.connected += other.connected;
        self.disconnected += other.disconnected;
        self.terminated += other.terminated;
        self.banned += other.banned;
        self.sleeping += other.sleeping;
        self.connection_attempts += other.connection_attempts;
        self.connection_successes += other.connection_successes;
    }
}

/// One relay's subscription-registration outcome, surfaced to the app so it can
/// be recorded in the forensic audit log's `subscription_rebuild` row.
///
/// `relay_url` is the caller-supplied subscription endpoint (the app already
/// holds it — it is not a reverse-mapped [`crate::RelayIndex`], so this crosses
/// no new identity over the boundary); `accepted` is whether the relay pool
/// acknowledged the subscription registration. This is only returned to the
/// caller — the adapter never logs the URL (the privacy invariant applies to
/// tracing, not to this return value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRegistrationOutcome {
    pub relay_url: String,
    pub accepted: bool,
}

/// The `since` floors of the REQs one account context issued, and the routes
/// each selects, which bound the events a lag on its notification receiver can
/// lose.
///
/// Deliveries are routed by message content, not by subscription id
/// (`AdapterState::routes_for`), and the SDK does not verify subscription ids
/// by default. So a REQ's notifications can still reach the account after it
/// is closed or replaced: those already buffered in the SDK broadcast or the
/// app's consumer queue, and frames the relay sent before it processed the
/// CLOSE. Neither has a deadline. A stalled consumer keeps them buffered, and
/// a relay with a deep outbound backlog keeps sending them for as long as the
/// backlog takes to drain. So a closed REQ's floor bounds the receiver's loss
/// for the rest of the context's life. Only the lowest closed floor matters,
/// overall and on each route.
#[derive(Debug, Default)]
struct SubscriptionFloors {
    live: HashMap<SubscriptionId, RequestFloor>,
    /// The lowest floor among the REQs this context closed, replaced, or
    /// abandoned.
    retired: Option<NostrNotificationLossFloor>,
    /// The lowest floor per route among those REQs, unless one of them was
    /// unfloored, its routes were unknown, or they passed
    /// [`MAX_DELIVERY_LOSS_ROUTES`], which empties the map.
    retired_routes: BTreeMap<DeliveryRoute, u64>,
    retired_routes_unknown: bool,
}

/// One REQ's filter `since` in Unix seconds (`None` is unfloored), and the
/// routes it selects (`None` when they are unknown).
#[derive(Clone, Debug, PartialEq, Eq)]
struct RequestFloor {
    since: Option<u64>,
    routes: Option<Vec<DeliveryRoute>>,
}

impl RequestFloor {
    fn floor(&self) -> NostrNotificationLossFloor {
        NostrNotificationLossFloor::from_since(self.since)
    }
}

/// Lower `routes`' floor for each of `request`'s routes to its `since`.
/// `false` when the request has no floor or no known routes, or the routes
/// pass the cap.
fn lower_route_floors(routes: &mut BTreeMap<DeliveryRoute, u64>, request: &RequestFloor) -> bool {
    let (Some(since), Some(selected)) = (request.since, &request.routes) else {
        return false;
    };
    for route in selected {
        routes
            .entry(*route)
            .and_modify(|floor| *floor = (*floor).min(since))
            .or_insert(since);
    }
    routes.len() <= MAX_DELIVERY_LOSS_ROUTES
}

impl SubscriptionFloors {
    /// Record a REQ before it goes out, returning the floor it replaces under
    /// the same id. A replaced filter's frames can still arrive, so its floor
    /// is retired rather than forgotten.
    fn open(&mut self, id: &SubscriptionId, request: RequestFloor) -> Option<RequestFloor> {
        let replaced = self.live.insert(id.clone(), request.clone());
        if let Some(previous) = &replaced
            && *previous != request
        {
            self.retire(previous.clone());
        }
        replaced
    }

    /// A REQ that failed may still have reached a relay: retire its floor, and
    /// restore the floor of the REQ it would have replaced.
    fn abandon(&mut self, id: &SubscriptionId, replaced: Option<RequestFloor>) {
        let request = match replaced {
            Some(previous) => self.live.insert(id.clone(), previous),
            None => self.live.remove(id),
        };
        if let Some(request) = request {
            self.retire(request);
        }
    }

    /// The REQ's CLOSE went out.
    fn close(&mut self, id: &SubscriptionId) {
        if let Some(request) = self.live.remove(id) {
            self.retire(request);
        }
    }

    /// Account-wide teardown: every REQ except those whose CLOSE failed. This
    /// includes a REQ whose subscribe failed or was cancelled after it was
    /// recorded, which the context never learned the relays accepted.
    fn close_all_except(&mut self, still_live: &[SubscriptionId]) {
        let closed = self
            .live
            .extract_if(|id, _| !still_live.contains(id))
            .map(|(_, request)| request)
            .collect::<Vec<_>>();
        for request in closed {
            self.retire(request);
        }
    }

    fn retire(&mut self, request: RequestFloor) {
        let floor = request.floor();
        self.retired = Some(self.retired.map_or(floor, |kept| kept.lowest(floor)));
        if !self.retired_routes_unknown && !lower_route_floors(&mut self.retired_routes, &request) {
            self.retired_routes.clear();
            self.retired_routes_unknown = true;
        }
    }

    /// The lowest floor among live REQs and every REQ this context closed,
    /// and each route's. With neither, there is no REQ evidence at all. That
    /// reads as unbounded, not as no loss: the lost notifications then came
    /// from a REQ this record never saw.
    fn loss_bounds(&self) -> NostrNotificationLossBounds {
        let floor = self
            .live
            .values()
            .map(RequestFloor::floor)
            .chain(self.retired)
            .reduce(NostrNotificationLossFloor::lowest)
            .unwrap_or(NostrNotificationLossFloor::Unbounded);
        NostrNotificationLossBounds {
            floor,
            routes: self.loss_routes(),
        }
    }

    fn loss_routes(&self) -> Option<BTreeMap<DeliveryRoute, u64>> {
        if self.retired_routes_unknown {
            return None;
        }
        let mut routes = self.retired_routes.clone();
        for request in self.live.values() {
            if !lower_route_floors(&mut routes, request) {
                return None;
            }
        }
        (!routes.is_empty()).then_some(routes)
    }
}

/// REQs that relays of one account context refused only because they were
/// unreachable (#1951).
///
/// nostr-sdk refuses to register a REQ on a relay that has failed more than one
/// connect attempt, and its reconnect re-sends only the REQs it registered. So
/// such a relay owes the REQ instead: the relay's frontier monitor re-sends it,
/// with its original id and filter, on the relay's next `Connected`. Replay
/// coverage cannot tell an owed relay from one that queued the REQ while
/// disconnected, and needs no state of its own for it.
///
/// An owed id stays in `account_subscriptions` like any other REQ. Every CLOSE
/// path forgets the id before its CLOSE goes out, and a re-send holds the same
/// lock across its check and registration, so a closed REQ is never re-sent.
#[derive(Default)]
struct OwedSubscriptions {
    /// Held by each re-send for its whole run and by each [`Self::forget`].
    resend: Mutex<()>,
    /// Owed REQ filters by relay, then id. A std lock, never held across an
    /// await.
    relays: StdMutex<HashMap<RelayUrl, HashMap<SubscriptionId, Filter>>>,
}

impl OwedSubscriptions {
    fn relays(&self) -> MutexGuard<'_, HashMap<RelayUrl, HashMap<SubscriptionId, Filter>>> {
        self.relays.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record one subscribe: the `owed` relays owe the REQ, and the relays
    /// that registered it no longer do.
    fn record<'a>(
        &self,
        id: &SubscriptionId,
        filter: &Filter,
        registered: impl IntoIterator<Item = &'a RelayUrl>,
        owed: &[RelayUrl],
    ) {
        let mut relays = self.relays();
        for relay in registered {
            settle_owed(&mut relays, relay, id);
        }
        for relay in owed {
            relays
                .entry(relay.clone())
                .or_default()
                .insert(id.clone(), filter.clone());
        }
    }

    fn owes(&self, relay: &RelayUrl) -> bool {
        self.relays().contains_key(relay)
    }

    /// Stop owing `id` anywhere. Call before its CLOSE goes out: a re-send
    /// that already registered it finished first, so the CLOSE reaches it.
    async fn forget(&self, id: &SubscriptionId) {
        let _resend = self.resend.lock().await;
        self.relays().retain(|_, owed| {
            owed.remove(id);
            !owed.is_empty()
        });
    }

    /// Re-send every REQ `relay` owes. One it still refuses, because it lost
    /// the connection again, stays owed for the next one.
    async fn resend(&self, relay: &Relay) {
        let _resend = self.resend.lock().await;
        let owed = self.relays().get(relay.url()).cloned().unwrap_or_default();
        if owed.is_empty() {
            return;
        }
        let mut resent = 0usize;
        for (id, filter) in &owed {
            let registered = match relay
                .subscribe(vec![filter.clone()])
                .with_id(id.clone())
                .await
            {
                Ok(_) => true,
                // A later subscribe of the same id already registered it here.
                Err(_) => relay.subscription(id).await.is_some(),
            };
            if registered {
                resent += 1;
                settle_owed(&mut self.relays(), relay.url(), id);
            }
        }
        tracing::debug!(
            target: "transport_nostr_adapter::sdk_client",
            method = "resend_owed_subscriptions",
            resent_count = resent,
            owed_count = owed.len() - resent,
            "re-sent owed SDK relay subscriptions"
        );
    }
}

fn settle_owed(
    relays: &mut HashMap<RelayUrl, HashMap<SubscriptionId, Filter>>,
    relay: &RelayUrl,
    id: &SubscriptionId,
) {
    if let Some(owed) = relays.get_mut(relay) {
        owed.remove(id);
        if owed.is_empty() {
            relays.remove(relay);
        }
    }
}

/// An ordered transport notification from a relay's own SDK receive lane.
///
/// Every payload retains its reader and connection generation through frontend
/// queueing. Dispatch with [`dispatch_sdk_replay`] so stale queued frames cannot
/// complete a restarted request.
#[derive(Clone, Debug)]
pub enum NostrSdkNotification {
    /// A replay boundary, ordered before this generation's relay payloads.
    Replay {
        endpoint: TransportEndpoint,
        epoch: [u64; 2],
        reason: ReplayRestart,
        /// The SDK's record of when this connection opened, taken before it
        /// sent REQs on it; `None` when the frontier cannot tie that record
        /// to this connection.
        connected_at: Option<u64>,
    },
    /// The relay left `Connected`: its live REQs stopped streaming at this
    /// point in the ordered stream, until the next connection's boundary.
    Disconnected {
        endpoint: TransportEndpoint,
        /// The connection that ended.
        epoch: [u64; 2],
    },
    /// An SDK payload and the replay generation captured beside it.
    Payload {
        notification: ClientNotification,
        epoch: [u64; 2],
        reason: ReplayRestart,
    },
    /// The actual SDK client has shut down.
    Shutdown,
}

// Match the SDK client's default bounded notification allowance. There is no
// second unbounded control queue: every payload also carries its boundary.
// Convergence ledger A17: overflow restarts owned replay with retained loss.
const SDK_NOTIFICATION_CAPACITY: usize = 4096;
static SDK_READER_EPOCH: AtomicU64 = AtomicU64::new(1);
static SDK_MONITOR_ID: AtomicU64 = AtomicU64::new(1);
static SDK_CONNECTION_EPOCH: AtomicU64 = AtomicU64::new(1);

/// A relay's socket state, independent of message traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayLivenessStatus {
    Unknown,
    Connecting,
    Connected,
    Offline,
}

impl From<RelayStatus> for RelayLivenessStatus {
    fn from(status: RelayStatus) -> Self {
        match status {
            RelayStatus::Initialized => Self::Unknown,
            RelayStatus::Connecting => Self::Connecting,
            RelayStatus::Connected => Self::Connected,
            RelayStatus::Disconnected
            | RelayStatus::Idle
            | RelayStatus::Banned
            | RelayStatus::Sleeping
            | RelayStatus::Shutdown => Self::Offline,
            _ => Self::Unknown,
        }
    }
}

/// Local presentation data. Relay URLs must not enter logs or telemetry.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayLiveness {
    pub url: String,
    pub status: RelayLivenessStatus,
    /// Unix seconds of the latest transport connect attempt.
    /// Unavailable for opaque clients supplied to `NostrSdkRelayClient::new`.
    pub last_attempt_unix: Option<u64>,
    /// The SDK error category from the latest failed transport connect.
    /// Unavailable for opaque clients supplied to `NostrSdkRelayClient::new`.
    pub last_error: Option<String>,
}

impl std::fmt::Debug for RelayLiveness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayLiveness")
            .field("url", &"<redacted>")
            .field("status", &self.status)
            .field("last_attempt_unix", &self.last_attempt_unix)
            .field(
                "last_error",
                &self.last_error.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn next_reader_epoch() -> u64 {
    SDK_READER_EPOCH.fetch_add(1, Ordering::SeqCst)
}

struct RelayFrontier {
    /// The relay object this entry monitors, read for its connection now.
    relay: Relay,
    monitor_id: u64,
    connection: u64,
    reason: ReplayRestart,
    /// The relay's last observed status was `Connected`.
    connected: bool,
    /// The connections the SDK had counted for this relay before the monitor
    /// subscribed, plus each `Connected` it has seen since: never more than
    /// the latest connection it saw open.
    connections_seen: usize,
    /// [`connection_stamp`] for the latest connection it saw open.
    connected_at: Option<u64>,
    /// [`Redial`], not nostr-sdk, dials this relay next.
    redial_due: bool,
    monitor: JoinHandle<()>,
}

/// When the SDK recorded `relay`'s latest connection opening, if that is no
/// later than the `seen`th connection it counted. The SDK counts a connection,
/// records its time, and only then sends REQs on it; reading the time before
/// the count never pairs a later connection's time with a count of `seen`.
fn connection_stamp(
    relay: &Relay,
    seen: usize,
    wall_clock: &crate::WallClockSource,
) -> Option<u64> {
    // Under an injected test clock, `relay.stats().connected_at()` uses real
    // system time and sampling the manual clock here would occur after the
    // SDK may already have resent its REQ. Omit the stamp so `requested_at`
    // keeps its pre-REQ lower bound and never overstates durable coverage.
    if wall_clock.override_secs().is_some() {
        return None;
    }
    let stats = relay.stats();
    let connected_at = stats.connected_at().as_secs();
    (connected_at > 0 && stats.success() <= seen).then_some(connected_at)
}

/// A relay's connection state, as the SDK keeps it.
trait ConnectionProbe {
    fn attempts(&self) -> usize;
    fn status(&self) -> RelayStatus;
}

impl ConnectionProbe for Relay {
    fn attempts(&self) -> usize {
        self.stats().attempts()
    }

    fn status(&self) -> RelayStatus {
        Relay::status(self)
    }
}

/// The connection attempt `relay` is connected on now, if it is connected.
///
/// The SDK marks a relay `Connecting`, then counts the attempt, then marks it
/// `Connected` once the socket opens, and only then counts the success and
/// records its time (all sequentially consistent). So a `Connected` read
/// between two equal attempt counts belongs to that attempt: a later attempt
/// counts itself before its own `Connected`, and moves the second count. The
/// success count would not do: a new connection reads `Connected` before
/// its success is counted.
fn current_connection(relay: &impl ConnectionProbe) -> Option<usize> {
    let attempt = relay.attempts();
    let connected = relay.status() == RelayStatus::Connected;
    (connected && relay.attempts() == attempt).then_some(attempt)
}

/// A publish's latest attempt at one relay.
#[derive(Clone, Copy, Default)]
struct SentAttempt {
    /// The [`current_connection`] that carried it.
    connection: Option<usize>,
    /// The relay has not answered it, and no other error ended it.
    unanswered: bool,
}

type SentOn = StdMutex<HashMap<RelayUrl, SentAttempt>>;

/// Whether `updates` holds a relay's answer to EVENT `id`. A send can time out
/// after one: nostr-sdk waits for the login that `auth-required:` asks for, and
/// then sends the EVENT again. With `since_login`, that EVENT needs its own
/// answer.
fn answered(
    updates: Option<&mut (impl Stream<Item = NotificationUpdate<RelayNotification>> + Unpin)>,
    id: &EventId,
    since_login: bool,
) -> bool {
    let Some(updates) = updates else {
        return false;
    };
    let mut answered = false;
    // Without tokio's budget, which ends the reads early on a busy relay.
    while let Some(Some(update)) =
        futures::FutureExt::now_or_never(tokio::task::unconstrained(updates.next()))
    {
        match update {
            NotificationUpdate::Notification(RelayNotification::Message { message }) => {
                answered |=
                    matches!(*message, RelayMessage::Ok { event_id, .. } if event_id == *id);
            }
            NotificationUpdate::Notification(RelayNotification::Authenticated) => {
                answered &= !since_login;
            }
            NotificationUpdate::Notification(_) => {}
            // The answer may have gone unseen, and the relay is not silent.
            NotificationUpdate::Lagged { .. } => return true,
        }
    }
    answered
}

/// nostr-sdk's adaptive reconnect interval after `failures`, before jitter.
fn retry_interval(failures: usize) -> Duration {
    let steps = u32::try_from(failures / 2).unwrap_or(u32::MAX);
    SDK_RELAY_RETRY_INTERVAL
        .saturating_mul(steps.saturating_add(1))
        .min(SDK_RELAY_RETRY_CEILING)
}

/// When to dial a dropped READ relay in place of nostr-sdk.
///
/// nostr-sdk grows its reconnect interval with every failed dial in the relay
/// object's life: one past outage slows every later reconnect, and a relay
/// that accepts connections and closes them at once never slows it. The
/// interval here is the same, but counts every dial since the last stable
/// connection. Where both agree, nostr-sdk's own schedule stands.
///
/// nostr-sdk also stops after a publish's own failed dial (`try_connect`),
/// which leaves the relay `Idle`. The next dial is then scheduled here. A
/// connected relay that a caller disconnects stays closed.
struct Redial {
    /// The relay's dial count when its last stable connection ended, or when
    /// this began.
    settled: usize,
    connected_since: Option<tokio::time::Instant>,
    /// Whether the relay was last seen dialing.
    dialing: bool,
    due: Option<tokio::time::Instant>,
}

impl Redial {
    /// The relay may be older than this: a subscription can return to it after
    /// `dials`, which no monitor watched.
    fn new(status: RelayStatus, dials: usize) -> Self {
        Self {
            settled: dials,
            connected_since: (status == RelayStatus::Connected).then(tokio::time::Instant::now),
            dialing: status == RelayStatus::Connecting,
            due: None,
        }
    }

    fn observe(&mut self, relay: &Relay, status: RelayStatus) {
        let now = tokio::time::Instant::now();
        let dialing = std::mem::replace(&mut self.dialing, status == RelayStatus::Connecting);
        match status {
            // `Idle` by now: the hold below cancelled the dial of a wake or a
            // publish, and only `due` dials the relay again.
            RelayStatus::Connected | RelayStatus::Connecting
                if relay.status() == RelayStatus::Idle => {}
            RelayStatus::Connected => {
                self.connected_since = Some(now);
                self.due = None;
            }
            RelayStatus::Connecting => self.due = None,
            _ => {
                let stats = relay.stats();
                let attempts = stats.attempts();
                if self
                    .connected_since
                    .take()
                    .is_some_and(|since| now - since >= SDK_RELAY_STABLE_CONNECTION)
                {
                    self.settled = attempts;
                }
                if matches!(status, RelayStatus::Banned | RelayStatus::Shutdown) {
                    self.due = None;
                }
                // A wake may have dialed since this status was sent.
                if relay.status() != status {
                    return;
                }
                let interval = retry_interval(attempts.saturating_sub(self.settled));
                if status == RelayStatus::Disconnected {
                    let sdk_interval = retry_interval(attempts.saturating_sub(stats.success()));
                    self.due = (interval != sdk_interval).then(|| now + jittered(interval));
                    if interval > sdk_interval {
                        // Cancel nostr-sdk's earlier dial.
                        relay.disconnect();
                    }
                } else if status == RelayStatus::Idle && dialing && self.due.is_none() {
                    // A publish's own dial failed. nostr-sdk dials no more
                    // after one, and the subscriptions still need the relay.
                    self.due = Some(now + jittered(interval));
                }
            }
        }
    }

    /// Read `relay`'s current status after its notices were lost. A connection
    /// they held (`replaced`) does not inherit the age of the one before it.
    fn catch_up(&mut self, relay: &Relay, replaced: bool) {
        if replaced {
            self.connected_since = None;
        }
        let status = relay.status();
        let known = match status {
            RelayStatus::Connected => self.connected_since.is_some(),
            RelayStatus::Disconnected | RelayStatus::Idle => self.due.is_some(),
            _ => false,
        };
        if replaced || !known {
            // A failed dial may be among the lost notices.
            self.dialing = true;
            self.observe(relay, status);
        }
    }

    /// Wait for the next dial. Never resolves while none is due.
    async fn wait(&self) {
        match self.due {
            Some(due) => tokio::time::sleep_until(due).await,
            None => std::future::pending().await,
        }
    }

    fn dial(&mut self, relay: &Relay) {
        self.due = None;
        if matches!(
            relay.status(),
            RelayStatus::Disconnected | RelayStatus::Idle
        ) {
            relay.disconnect();
            relay.connect();
        }
    }
}

/// `interval` moved by up to [`SDK_RELAY_RETRY_JITTER_MS`] either way, so
/// relays and accounts that failed together do not all dial together.
fn jittered(interval: Duration) -> Duration {
    // Without entropy, an unvaried wait still reconnects.
    let random = getrandom::u64().unwrap_or(SDK_RELAY_RETRY_JITTER_MS);
    let offset = Duration::from_millis(random % (2 * SDK_RELAY_RETRY_JITTER_MS + 1));
    (interval + offset).saturating_sub(Duration::from_millis(SDK_RELAY_RETRY_JITTER_MS))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayMonitorAttach {
    Existing,
    Replaced,
}

struct FrontierState {
    reader: u64,
    pending_skipped: u64,
    receiver_started: bool,
    first_receiver: Option<broadcast::Receiver<NostrSdkNotification>>,
    relays: BTreeMap<RelayUrl, RelayFrontier>,
    /// Relays whose reconnects this client paces: those it gave
    /// [`SDK_RELAY_RETRY_INTERVAL`], not ones that kept other options.
    paced: HashSet<RelayUrl>,
    shutdown_monitor: Option<JoinHandle<()>>,
    resend_tasks: JoinSet<()>,
    shutdown: bool,
}

impl FrontierState {
    /// Whether [`Redial`] holds `relay` `Idle` until the dial it scheduled.
    fn awaits_redial(&self, relay: &Relay) -> bool {
        relay.status() == RelayStatus::Idle
            && self
                .relays
                .get(relay.url())
                .is_some_and(|entry| entry.redial_due)
    }

    /// `relay`'s status, or `Disconnected` for one that [`Redial`] holds
    /// `Idle`: it is offline until its next dial, like one that nostr-sdk
    /// redials. `Redial` moves a relay only under this state's lock.
    fn status(&self, relay: &Relay) -> RelayStatus {
        if self.awaits_redial(relay) {
            RelayStatus::Disconnected
        } else {
            relay.status()
        }
    }

    /// A shutdown aborts the relay monitors, which would otherwise report each
    /// relay leaving `Connected`; end every connection still open here first,
    /// so no live REQ appears to stream past the client that carried it.
    fn disconnect_all(&mut self, sender: &broadcast::Sender<NostrSdkNotification>) {
        let reader = self.reader;
        for (url, entry) in &mut self.relays {
            if std::mem::take(&mut entry.connected) {
                let _ = sender.send(NostrSdkNotification::Disconnected {
                    endpoint: TransportEndpoint(url.to_string()),
                    epoch: [reader, entry.connection],
                });
            }
        }
    }
}

struct SdkNotificationFrontier {
    sender: broadcast::Sender<NostrSdkNotification>,
    cutovers: watch::Sender<u64>,
    /// Each monitored relay's latest connection seen opening, by URL
    /// ([`NostrSdkRelayClient::relay_connections`]).
    connections: watch::Sender<BTreeMap<String, u64>>,
    /// When each monitored relay last served a live REQ, by URL
    /// ([`NostrSdkRelayClient::relays_heard`]).
    heard: watch::Sender<BTreeMap<String, u64>>,
    observations: Arc<RelayObservations>,
    /// Floors of this client's REQs, read at receiver lag. Never held across an await.
    subscription_floors: StdMutex<SubscriptionFloors>,
    owed: Arc<OwedSubscriptions>,
    wall_clock: crate::WallClockSource,
    state: StdMutex<FrontierState>,
}

#[derive(Default)]
struct ObservationState {
    configured: HashSet<RelayUrl>,
    relays: BTreeMap<RelayUrl, RelayObservation>,
    shutdown: bool,
    transport_tap: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ObservationMode {
    Receive,
    StatusOnly,
}

struct RelayObservation {
    relay: Option<Relay>,
    monitor_id: u64,
    attempts_observed: usize,
    last_attempt_unix: Option<u64>,
    last_error: Option<String>,
    // READ sockets use their existing ordered frontier monitor instead.
    monitor: Option<JoinHandle<()>>,
}

struct RelayObservations {
    changes: Arc<watch::Sender<u64>>,
    state: StdMutex<ObservationState>,
}

impl Drop for RelayObservations {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        for entry in state.relays.values() {
            if let Some(monitor) = &entry.monitor {
                monitor.abort();
            }
        }
    }
}

impl RelayObservations {
    fn state(&self) -> MutexGuard<'_, ObservationState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn changed(&self) {
        self.changes.send_modify(|generation| {
            *generation = generation.saturating_add(1);
        });
    }

    fn attach(
        self: &Arc<Self>,
        relay: &Relay,
        mode: RelayMonitorAttach,
        observation: ObservationMode,
    ) -> u64 {
        let mut state = self.state();
        if mode == RelayMonitorAttach::Existing
            && let Some(entry) = state
                .relays
                .get_mut(relay.url())
                .filter(|entry| entry.relay.is_some())
        {
            if observation == ObservationMode::Receive
                && let Some(monitor) = entry.monitor.take()
            {
                monitor.abort();
            }
            return entry.monitor_id;
        }
        let previous = state.relays.remove(relay.url());
        if let Some(monitor) = previous.as_ref().and_then(|entry| entry.monitor.as_ref()) {
            monitor.abort();
        }
        let monitor_id = SDK_MONITOR_ID.fetch_add(1, Ordering::SeqCst);
        let monitor = if observation == ObservationMode::Receive || state.shutdown {
            None
        } else {
            let weak = Arc::downgrade(self);
            let relay = relay.clone();
            let mut notifications = crate::with_gaps(relay.notifications());
            Some(tokio::spawn(async move {
                while let Some(update) = notifications.next().await {
                    let Some(observations) = weak.upgrade() else {
                        return;
                    };
                    if matches!(
                        update,
                        NotificationUpdate::Lagged { .. }
                            | NotificationUpdate::Notification(
                                RelayNotification::RelayStatus { .. }
                            )
                    ) {
                        observations.status(&relay, monitor_id);
                    }
                }
                if let Some(observations) = weak.upgrade() {
                    observations.status(&relay, monitor_id);
                }
            }))
        };
        state.relays.insert(
            relay.url().clone(),
            RelayObservation {
                relay: Some(relay.clone()),
                monitor_id,
                attempts_observed: relay.stats().attempts(),
                last_attempt_unix: previous.as_ref().and_then(|entry| entry.last_attempt_unix),
                last_error: previous.and_then(|entry| entry.last_error),
                monitor,
            },
        );
        self.changed();
        monitor_id
    }

    fn status(&self, relay: &Relay, monitor_id: u64) {
        let mut state = self.state();
        if state.shutdown {
            return;
        }
        let transport_tap = state.transport_tap;
        let Some(entry) = state
            .relays
            .get_mut(relay.url())
            .filter(|entry| entry.monitor_id == monitor_id)
        else {
            return;
        };
        let attempts = relay.stats().attempts();
        // Status delivery can lag the dial; only the transport tap timestamps it.
        if !transport_tap && attempts > entry.attempts_observed {
            entry.attempts_observed = attempts;
            entry.last_error = None;
        }
        self.changed();
    }

    fn connect_attempt(&self, endpoint: &RelayUrl, error: Option<String>) {
        let mut state = self.state();
        if state.shutdown {
            return;
        }
        let Some(entry) = state
            .relays
            .get_mut(endpoint)
            .filter(|entry| entry.relay.is_some())
        else {
            return;
        };
        if error.is_none() {
            entry.last_attempt_unix = Some(NostrTimestamp::now().as_secs());
            entry.attempts_observed = entry.relay.as_ref().unwrap().stats().attempts();
        }
        entry.last_error = error;
        self.changed();
    }

    fn detach(&self, endpoint: &RelayUrl) {
        let mut state = self.state();
        let Some(mut entry) = state.relays.remove(endpoint) else {
            return;
        };
        if let Some(monitor) = entry.monitor.take() {
            monitor.abort();
        }
        if state.configured.contains(endpoint) {
            entry.relay = None;
            state.relays.insert(endpoint.clone(), entry);
        }
        self.changed();
    }

    fn configure(&self, configured: HashSet<RelayUrl>) {
        let mut state = self.state();
        if state.configured == configured {
            return;
        }
        state
            .relays
            .retain(|url, entry| entry.relay.is_some() || configured.contains(url));
        state.configured = configured;
        self.changed();
    }

    fn shutdown(&self) {
        let mut state = self.state();
        if state.shutdown {
            return;
        }
        state.shutdown = true;
        for entry in state.relays.values_mut() {
            if let Some(monitor) = entry.monitor.take() {
                monitor.abort();
            }
            entry.relay = None;
        }
        let ObservationState {
            configured, relays, ..
        } = &mut *state;
        relays.retain(|url, _| configured.contains(url));
        self.changed();
    }
}

#[derive(Clone)]
struct LivenessTransport {
    transport: HintTransport,
    observations: Arc<OnceLock<Weak<RelayObservations>>>,
}

type LivenessConnectFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<(WebSocketSink, WebSocketStream), nostr_sdk::error::Error>>
            + Send
            + 'a,
    >,
>;

impl std::fmt::Debug for LivenessTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LivenessTransport").finish_non_exhaustive()
    }
}

impl WebSocketTransport for LivenessTransport {
    fn support_ping(&self) -> bool {
        self.transport.support_ping()
    }

    fn connect<'a>(
        &'a self,
        url: &'a nostr_sdk::prelude::Url,
        proxy: Option<std::net::SocketAddr>,
    ) -> LivenessConnectFuture<'a> {
        Box::pin(async move {
            let endpoint = RelayUrl::parse(url.as_str()).ok();
            if let (Some(observations), Some(endpoint)) =
                (self.observations.get().and_then(Weak::upgrade), &endpoint)
            {
                observations.connect_attempt(endpoint, None);
            }
            let result = self.transport.connect(url, proxy).await;
            if let (Some(observations), Some(endpoint), Err(error)) = (
                self.observations.get().and_then(Weak::upgrade),
                &endpoint,
                &result,
            ) {
                // Error Display/source can contain URLs and handshake data.
                // The SDK's finite error-kind vocabulary contains neither.
                observations.connect_attempt(endpoint, Some(error.kind().to_string()));
            }
            result
        })
    }
}

impl Drop for SdkNotificationFrontier {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        for relay in state.relays.values() {
            relay.monitor.abort();
        }
        if let Some(monitor) = &state.shutdown_monitor {
            monitor.abort();
        }
        // `state.resend_tasks` (`JoinSet`) aborts remaining tasks on drop.
    }
}

impl SdkNotificationFrontier {
    fn new(
        owed: Arc<OwedSubscriptions>,
        liveness: Arc<watch::Sender<u64>>,
        wall_clock: crate::WallClockSource,
    ) -> Self {
        let (sender, receiver) = broadcast::channel(SDK_NOTIFICATION_CAPACITY);
        let reader = next_reader_epoch();
        Self {
            sender,
            cutovers: watch::channel(reader).0,
            connections: watch::channel(BTreeMap::new()).0,
            heard: watch::channel(BTreeMap::new()).0,
            observations: Arc::new(RelayObservations {
                changes: liveness,
                state: StdMutex::new(ObservationState::default()),
            }),
            subscription_floors: StdMutex::default(),
            owed,
            wall_clock,
            state: StdMutex::new(FrontierState {
                reader,
                pending_skipped: 0,
                receiver_started: false,
                first_receiver: Some(receiver),
                relays: BTreeMap::new(),
                paced: HashSet::new(),
                shutdown_monitor: None,
                resend_tasks: JoinSet::new(),
                shutdown: false,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, FrontierState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cutover(&self, skipped: u64) {
        let mut state = self.state();
        self.cutover_locked(&mut state, skipped);
    }

    /// `connections_seen` is the SDK's count read before resubscribing: the
    /// skipped notifications may have held any number of `Connected`.
    fn cutover_relay(
        &self,
        relay: &Relay,
        url: &RelayUrl,
        monitor_id: u64,
        skipped: u64,
        connections_seen: usize,
        redial: Option<&mut Redial>,
    ) -> bool {
        let mut state = self.state();
        let Some(entry) = state
            .relays
            .get_mut(url)
            .filter(|entry| entry.monitor_id == monitor_id)
        else {
            return false;
        };
        // A connection the skipped notifications held still reconnected the
        // relay. AUTH and the lag itself count no connection.
        let replaced = connections_seen > entry.connections_seen;
        if replaced {
            let connection = SDK_CONNECTION_EPOCH.fetch_add(1, Ordering::SeqCst);
            self.connections.send_modify(|open| {
                open.insert(url.to_string(), connection);
            });
        }
        entry.connections_seen = connections_seen;
        entry.connected_at = connection_stamp(relay, connections_seen, &self.wall_clock);
        self.observations.status(relay, monitor_id);
        if let Some(redial) = redial {
            redial.catch_up(relay, replaced);
            entry.redial_due = redial.due.is_some();
        }
        self.cutover_locked(&mut state, skipped);
        true
    }

    fn cutover_locked(&self, state: &mut FrontierState, skipped: u64) {
        state.pending_skipped = state.pending_skipped.saturating_add(skipped);
        state.reader = next_reader_epoch();
        for relay in state.relays.values_mut() {
            relay.reason = ReplayRestart::ReceiverLoss;
        }
        // One coalescing control value, not one queued marker per cutover or
        // endpoint. Readers walk the current relay map one boundary at a time.
        self.cutovers.send_replace(state.reader);
    }

    fn monitor_shutdown(self: &Arc<Self>, client: &Client) {
        let mut state = self.state();
        if state.shutdown || state.shutdown_monitor.is_some() {
            return;
        }
        // This receiver is shutdown-only. Transport payloads never cross the
        // client pool's independent forwarding lane.
        let mut notifications = crate::with_gaps(client.notifications());
        let weak = Arc::downgrade(self);
        state.shutdown_monitor = Some(tokio::spawn(async move {
            while let Some(update) = notifications.next().await {
                if matches!(
                    update,
                    NotificationUpdate::Notification(ClientNotification::Shutdown)
                ) {
                    break;
                }
            }
            if let Some(frontier) = weak.upgrade() {
                let mut state = frontier.state();
                state.shutdown = true;
                state.disconnect_all(&frontier.sender);
                frontier.observations.shutdown();
                for relay in state.relays.values() {
                    relay.monitor.abort();
                }
                state.resend_tasks.abort_all();
                let _ = frontier.sender.send(NostrSdkNotification::Shutdown);
            }
        }));
    }

    fn tracked_notification(&self, notification: &RelayNotification) -> bool {
        let id = match notification {
            RelayNotification::Event {
                subscription_id, ..
            } => subscription_id,
            RelayNotification::Message { message } => match message.as_ref() {
                RelayMessage::Event {
                    subscription_id, ..
                }
                | RelayMessage::Closed {
                    subscription_id, ..
                } => subscription_id.as_ref(),
                RelayMessage::EndOfStoredEvents {
                    subscription_id, ..
                } => subscription_id.as_ref(),
                _ => return true,
            },
            _ => return true,
        };
        // Only transport-owned REQs feed this frontier. Request-local collectors
        // already own acquisition replies; rebroadcasting them can trigger loss
        // and another refetch. Raw Client observers use their independent stream.
        self.subscription_floors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .live
            .contains_key(id)
    }

    /// Re-send the REQs `relay` owes, off the monitor's receive loop.
    fn resend_owed(&self, relay: &Relay) {
        let mut state = self.state();
        Self::resend_owed_locked(&mut state, &self.owed, relay);
    }

    fn resend_owed_locked(state: &mut FrontierState, owed: &Arc<OwedSubscriptions>, relay: &Relay) {
        while state.resend_tasks.try_join_next().is_some() {}
        if state.shutdown || !owed.owes(relay.url()) {
            return;
        }
        let owed = Arc::clone(owed);
        let relay = relay.clone();
        state
            .resend_tasks
            .spawn(async move { owed.resend(&relay).await });
    }

    /// The connection `url` is on now, named by this frontier's monitor of
    /// its relay object and the SDK's attempt count. A replaced relay object
    /// gets a new monitor, so its fresh counts never match an old one; a
    /// shut-down frontier names none.
    fn connection(&self, url: &RelayUrl) -> Option<RelayConnection> {
        let state = self.state();
        if state.shutdown {
            return None;
        }
        let entry = state.relays.get(url)?;
        let attempt = current_connection(&entry.relay)?;
        Some(RelayConnection::new(entry.monitor_id, attempt))
    }

    /// Start `relay`'s connection unless [`Redial`] holds it `Idle`:
    /// `Relay::connect` would dial it at once.
    fn connect(&self, relay: &Relay) {
        // Held through the dial, so `Redial` schedules none in between.
        let state = self.state();
        if !state.awaits_redial(relay) {
            relay.connect();
        }
    }

    /// Dial `relay` now, whatever [`Redial`] has scheduled.
    fn restart(&self, relay: &Relay) {
        // Held through the dial: `Redial::observe` cancels nostr-sdk's dial
        // under this lock, and must not cancel this one instead.
        let _state = self.state();
        relay.disconnect();
        relay.connect();
    }

    /// Make the dial that `redial` scheduled. Returns false once `relay` is no
    /// longer this monitor's: a stopped monitor can still get here.
    fn redial(&self, relay: &Relay, monitor_id: u64, redial: &mut Redial) -> bool {
        // Held through the dial, like the others that move the relay: this must
        // not cancel a dial that `restart` just began.
        let mut state = self.state();
        if state.shutdown {
            return false;
        }
        let Some(entry) = state
            .relays
            .get_mut(relay.url())
            .filter(|entry| entry.monitor_id == monitor_id)
        else {
            return false;
        };
        redial.dial(relay);
        entry.redial_due = false;
        true
    }

    fn detach(&self, endpoint: &RelayUrl) {
        let mut state = self.state();
        if let Some(entry) = state.relays.remove(endpoint) {
            entry.monitor.abort();
        }
        state.paced.remove(endpoint);
        self.observations.detach(endpoint);
        self.forget_feeds(endpoint);
    }

    fn forget_feeds(&self, url: &RelayUrl) {
        for feed in [&self.connections, &self.heard] {
            feed.send_if_modified(|relays| relays.remove(&url.to_string()).is_some());
        }
    }

    /// `url` just served a live REQ. Published at most once a second, so a busy
    /// relay wakes no consumer per event.
    fn note_heard(&self, url: &RelayUrl) {
        let now = self.wall_clock.now_secs();
        self.heard
            .send_if_modified(|heard| heard.insert(url.to_string(), now) != Some(now));
    }

    fn release_receive(&self, relay: &Relay) {
        let mut state = self.state();
        if let Some(entry) = state.relays.remove(relay.url()) {
            entry.monitor.abort();
        }
        self.forget_feeds(relay.url());
        self.observations.attach(
            relay,
            RelayMonitorAttach::Replaced,
            ObservationMode::StatusOnly,
        );
    }

    fn attach(self: &Arc<Self>, relay: &Relay, mode: RelayMonitorAttach) {
        let url = relay.url().clone();
        let mut state = self.state();
        if state.shutdown
            || (mode == RelayMonitorAttach::Existing
                && state
                    .relays
                    .get(&url)
                    .is_some_and(|entry| !entry.monitor.is_finished()))
        {
            return;
        }
        if let Some(entry) = state.relays.get(&url) {
            entry.monitor.abort();
        }
        // Count before subscribing: every `Connected` received afterwards is
        // a later connection.
        let connections_seen = relay.stats().success();
        // Subscribe synchronously, before the caller can issue connect/REQ.
        let mut notifications = crate::with_gaps(relay.notifications());
        let status = relay.status();
        let connected = status == RelayStatus::Connected;
        let connected_at = connected
            .then(|| connection_stamp(relay, connections_seen, &self.wall_clock))
            .flatten();
        let entry_relay = relay.clone();
        let relay = relay.clone();
        let weak = Arc::downgrade(self);
        let monitor_url = url.clone();
        let monitor_id = self
            .observations
            .attach(&relay, mode, ObservationMode::Receive);
        let paced = state.paced.contains(&url);
        let mut redial = Redial::new(status, relay.stats().attempts());
        if paced && status == RelayStatus::Disconnected {
            // nostr-sdk's dial may wait out an interval from before this.
            redial.observe(&relay, status);
        }
        let redial_due = redial.due.is_some();
        let monitor = tokio::spawn(async move {
            loop {
                let update = tokio::select! {
                    biased;
                    update = notifications.next() => update,
                    () = redial.wait() => {
                        let Some(frontier) = weak.upgrade() else {
                            return;
                        };
                        if !frontier.redial(&relay, monitor_id, &mut redial) {
                            return;
                        }
                        continue;
                    }
                };
                let Some(update) = update else {
                    return;
                };
                let Some(frontier) = weak.upgrade() else {
                    return;
                };
                match update {
                    NotificationUpdate::Lagged { skipped } => {
                        // A skipped Connected boundary makes the retained
                        // native tail ambiguous. Subscribe at the new frontier
                        // instead of relabelling its old EOSE as fresh input.
                        let connections_seen = relay.stats().success();
                        notifications = crate::with_gaps(relay.notifications());
                        if !frontier.cutover_relay(
                            &relay,
                            &monitor_url,
                            monitor_id,
                            skipped,
                            connections_seen,
                            paced.then_some(&mut redial),
                        ) {
                            return;
                        }
                        // The skipped notifications may hold its `Connected`.
                        if relay.status() == RelayStatus::Connected {
                            frontier.resend_owed(&relay);
                        }
                    }
                    NotificationUpdate::Notification(notification) => {
                        if !frontier.tracked_notification(&notification) {
                            continue;
                        }
                        let mut state = frontier.state();
                        let reader = state.reader;
                        let Some(entry) = state.relays.get_mut(&monitor_url) else {
                            return;
                        };
                        if entry.monitor_id != monitor_id {
                            return;
                        }
                        if let RelayNotification::RelayStatus { status } = &notification {
                            frontier.observations.status(&relay, monitor_id);
                            if paced {
                                redial.observe(&relay, *status);
                                entry.redial_due = redial.due.is_some();
                            }
                        }
                        let payload = match notification {
                            RelayNotification::RelayStatus {
                                status: RelayStatus::Connected,
                            } => {
                                entry.connection =
                                    SDK_CONNECTION_EPOCH.fetch_add(1, Ordering::SeqCst);
                                entry.reason = ReplayRestart::Connection;
                                entry.connected = true;
                                entry.connections_seen += 1;
                                entry.connected_at = connection_stamp(
                                    &relay,
                                    entry.connections_seen,
                                    &frontier.wall_clock,
                                );
                                let connection = entry.connection;
                                frontier.connections.send_modify(|open| {
                                    open.insert(monitor_url.to_string(), connection);
                                });
                                let _ = frontier.sender.send(NostrSdkNotification::Replay {
                                    endpoint: TransportEndpoint(monitor_url.to_string()),
                                    epoch: [reader, entry.connection],
                                    reason: entry.reason,
                                    connected_at: entry.connected_at,
                                });
                                // After the boundary, so the re-sent REQs'
                                // replay belongs to this connection.
                                SdkNotificationFrontier::resend_owed_locked(
                                    &mut state,
                                    &frontier.owed,
                                    &relay,
                                );
                                continue;
                            }
                            // Leaving `Connected` stops every live REQ there.
                            RelayNotification::RelayStatus { .. } => {
                                if std::mem::take(&mut entry.connected) {
                                    let _ =
                                        frontier.sender.send(NostrSdkNotification::Disconnected {
                                            endpoint: TransportEndpoint(monitor_url.to_string()),
                                            epoch: [reader, entry.connection],
                                        });
                                }
                                continue;
                            }
                            // AUTH only restores REQs the relay closed. Active
                            // REQs keep their current replay.
                            RelayNotification::Authenticated => continue,
                            RelayNotification::Event {
                                subscription_id,
                                event,
                            } => ClientNotification::Event {
                                relay_url: monitor_url.clone(),
                                subscription_id,
                                event,
                            },
                            RelayNotification::Message { message } => {
                                // Every frame arrives as a message, a repeated
                                // event included.
                                if matches!(
                                    message.as_ref(),
                                    RelayMessage::Event { .. }
                                        | RelayMessage::EndOfStoredEvents { .. }
                                ) {
                                    frontier.note_heard(&monitor_url);
                                }
                                ClientNotification::Message {
                                    relay_url: monitor_url.clone(),
                                    message,
                                }
                            }
                            _ => continue,
                        };
                        let _ = frontier.sender.send(NostrSdkNotification::Payload {
                            notification: payload,
                            epoch: [reader, entry.connection],
                            reason: entry.reason,
                        });
                    }
                }
            }
        });
        let connection = SDK_CONNECTION_EPOCH.fetch_add(1, Ordering::SeqCst);
        state.relays.insert(
            url,
            RelayFrontier {
                relay: entry_relay,
                monitor_id,
                connection,
                reason: ReplayRestart::Connection,
                connected,
                connections_seen,
                connected_at,
                redial_due,
                monitor,
            },
        );
    }
}

struct SdkFrontierReader {
    receiver: broadcast::Receiver<NostrSdkNotification>,
    buffered: Option<NostrSdkNotification>,
    frontier: Arc<SdkNotificationFrontier>,
    relay_cache: Option<Arc<PublishRelayCache>>,
    cutovers: watch::Receiver<u64>,
    reader: u64,
    cursor: Option<RelayUrl>,
    scanning: bool,
    done: bool,
}

impl SdkFrontierReader {
    fn next_control(&mut self) -> Option<NotificationUpdate<NostrSdkNotification>> {
        let mut state = self.frontier.state();
        if self.reader != state.reader {
            self.reader = state.reader;
            self.cursor = None;
            self.scanning = true;
        }
        // Loss is coalesced outside the payload ring and consumed once, even
        // if the frontend exits on Lagged and installs a replacement reader.
        // Emit it before any boundary or payload of the replacement source.
        let skipped = std::mem::take(&mut state.pending_skipped);
        if skipped > 0 {
            return Some(NotificationUpdate::Lagged { skipped });
        }
        if !self.scanning {
            return None;
        }
        let next = match &self.cursor {
            Some(url) => state
                .relays
                .range::<RelayUrl, _>((Excluded(url), Unbounded))
                .next(),
            None => state.relays.iter().next(),
        };
        match next {
            Some((url, relay)) => {
                self.cursor = Some(url.clone());
                Some(NotificationUpdate::Notification(
                    NostrSdkNotification::Replay {
                        endpoint: TransportEndpoint(url.to_string()),
                        epoch: [state.reader, relay.connection],
                        reason: relay.reason,
                        connected_at: relay.connected_at,
                    },
                ))
            }
            None => {
                self.scanning = false;
                None
            }
        }
    }
}

/// `nostr-sdk` backed implementation of [`NostrRelayClient`].
#[derive(Clone)]
pub struct NostrSdkRelayClient {
    client: Client,
    signer: Option<SdkSigner>,
    account_id: Option<MemberId>,
    account_clients: Arc<RwLock<HashMap<MemberId, NostrSdkRelayClient>>>,
    frontier: Arc<SdkNotificationFrontier>,
    require_account_context: bool,
    publication: SdkPublication,
    account_subscriptions: Arc<RwLock<HashMap<MemberId, Vec<SubscriptionId>>>>,
    /// REQs unreachable relays owe, shared with the frontier that re-sends
    /// them on reconnect.
    owed: Arc<OwedSubscriptions>,
    publish_relay_cache: Arc<PublishRelayCache>,
    #[cfg(test)]
    publish_connect_attempts: Arc<Mutex<HashMap<RelayUrl, usize>>>,
    #[cfg(test)]
    publish_release_attempts: Arc<Mutex<HashMap<RelayUrl, usize>>>,
    #[cfg(test)]
    publish_relay_pin_failure_stage: Arc<AtomicU8>,
    /// Test-only: the reconnect interval and adaptive-backoff flag new relays
    /// get in place of [`SDK_RELAY_RETRY_INTERVAL`], so unreachable-relay tests
    /// run faster without second-granularity SDK jitter.
    #[cfg(test)]
    retry_override: Option<(Duration, bool)>,
    /// Per-account, per-relay subscription-registration outcomes accumulated
    /// since that account's last
    /// [`take_subscription_registrations`](Self::take_subscription_registrations)
    /// drain, bucketed by account then keyed by endpoint. Within an account's
    /// bucket a relay is merged monotonically (it counts as registered once any
    /// of that account's subscriptions lands on it) so the app can attribute one
    /// rebuild's registration results to a single audit row. Bucketing by
    /// account keeps concurrent account workers on the one shared relay plane
    /// from draining each other's registrations. Shared via `Arc` so the clone
    /// the adapter drives during activation and the clone the app holds observe
    /// the same log.
    registration_log: Arc<Mutex<HashMap<MemberId, HashMap<RelayUrl, bool>>>>,
    /// Clones share a pool's per-canonical-relay NEG allowance. Independently
    /// built account pools get their own credits, just like their sockets.
    neg_credits: Arc<StdMutex<HashMap<RelayUrl, Arc<Semaphore>>>>,
    /// Whether each live REQ's relay sent any EVENT frame before its EOSE.
    /// Only clients built through [`Self::from_builder`] have the tap; the
    /// rest have empty live counts that prove nothing.
    eose_hints: Option<Arc<EoseHints>>,
    /// History REQs whose replies skip the SDK's reader (#2885). Only clients
    /// built through [`Self::from_builder`] can make them.
    finite_requests: Option<FiniteRequests>,
}

#[derive(Clone)]
enum SdkPublication {
    /// An already-built client's callbacks are opaque; use its full send path.
    OpaqueClient,
    /// Builder-owned configuration lets us preserve callbacks without keeping
    /// the SDK pool's read lock across a relay acknowledgement.
    OwnedRelay {
        gossip: Option<Arc<dyn NostrGossip>>,
        authenticator_available: bool,
    },
}

struct PublishRelayCache {
    client: Client,
    frontier: Arc<SdkNotificationFrontier>,
    lifecycle: Mutex<PublishRelayState>,
    wake: watch::Sender<u64>,
    #[cfg(test)]
    expiration_passes: AtomicUsize,
}

#[derive(Default)]
struct PublishRelayState {
    relays: HashMap<RelayUrl, PublishRelayEntry>,
    subscriptions: HashMap<SubscriptionId, HashSet<RelayUrl>>,
    subscription_owned: HashSet<RelayUrl>,
    acquisition_retained: HashSet<RelayUrl>,
    manual_owned: HashSet<RelayUrl>,
    expiration_task: Option<JoinHandle<()>>,
    shutdown: bool,
}

impl Drop for PublishRelayState {
    fn drop(&mut self) {
        if let Some(task) = self.expiration_task.take() {
            task.abort();
        }
    }
}

impl PublishRelayState {
    fn subscribed(&self, endpoint: &RelayUrl) -> bool {
        self.subscriptions
            .values()
            .any(|urls| urls.contains(endpoint))
    }

    fn can_promote(&self, endpoint: &RelayUrl) -> bool {
        (self.relays.contains_key(endpoint) || self.manual_owned.contains(endpoint))
            && !self.acquisition_retained.contains(endpoint)
    }

    fn discard(&mut self, endpoint: RelayUrl) {
        let entry = self.relays.entry(endpoint).or_default();
        entry.discard = true;
        if entry.leases == 0 {
            entry.idle_since = Some(tokio::time::Instant::now());
        }
    }
}

#[derive(Default)]
struct PublishRelayEntry {
    leases: usize,
    idle_since: Option<tokio::time::Instant>,
    discard: bool,
}

impl PublishRelayEntry {
    fn retain(&mut self, endpoint: &RelayUrl, lease_endpoints: &mut Vec<RelayUrl>) {
        self.leases += 1;
        self.idle_since = None;
        lease_endpoints.push(endpoint.clone());
    }
}

impl PublishRelayCache {
    /// The lifecycle lock serializes lease acquisition, READ promotion and
    /// eviction. Keep failed removals tracked so either the next operation or
    /// the expiration task can finish cleanup; never evict an active lease.
    async fn evict_idle(&self, state: &mut PublishRelayState) {
        if state.relays.values().all(|entry| entry.leases != 0) {
            return;
        }
        let mut relays = HashMap::new();
        for endpoint in state.relays.keys() {
            if let Some(relay) = self.client.relay(endpoint).await.ok().flatten() {
                relays.insert(endpoint.clone(), relay);
            }
        }
        state.relays.retain(|endpoint, entry| {
            if entry.leases != 0 {
                return true;
            }
            let Some(relay) = relays.get(endpoint) else {
                state.subscription_owned.remove(endpoint);
                self.frontier.detach(endpoint);
                return false;
            };
            if state.manual_owned.contains(endpoint) {
                relay.capabilities().remove(RelayCapabilities::WRITE);
                return false;
            }
            if state.acquisition_retained.contains(endpoint) {
                return false;
            }
            entry.discard
                || (state.subscription_owned.contains(endpoint)
                    && !state
                        .subscriptions
                        .values()
                        .any(|endpoints| endpoints.contains(endpoint)))
                || !relay.capabilities().can_read()
        });
        let mut idle_count = state
            .relays
            .iter()
            .filter(|(endpoint, entry)| {
                entry.leases == 0 && !state.subscription_owned.contains(*endpoint)
            })
            .count();
        loop {
            let now = tokio::time::Instant::now();
            let candidate = state
                .relays
                .iter()
                .filter(|(endpoint, entry)| entry.leases == 0 && !state.subscribed(endpoint))
                .filter(|(endpoint, entry)| {
                    entry.discard
                        || entry
                            .idle_since
                            .is_some_and(|since| now >= since + SDK_PUBLISH_RELAY_IDLE_WAIT)
                        || relays.get(*endpoint).is_none_or(|relay| {
                            !matches!(
                                relay.status(),
                                RelayStatus::Connecting | RelayStatus::Connected
                            )
                        })
                        || idle_count > SDK_PUBLISH_RELAY_IDLE_LIMIT
                })
                .min_by_key(|(_, entry)| entry.idle_since)
                .map(|(endpoint, _)| endpoint.clone());
            let Some(endpoint) = candidate else {
                break;
            };
            let removed = self.client.remove_relay(endpoint.clone()).await;
            self.frontier.detach(&endpoint);
            // `Redial` can dial the relay until the detach.
            if let Some(relay) = relays.get(&endpoint) {
                relay.disconnect();
            }
            if removed.is_err() {
                // Removal must not make a failed socket reusable. Retain the
                // bookkeeping for retry; its reconnects have stopped.
                if let Some(entry) = state.relays.get_mut(&endpoint) {
                    entry.discard = true;
                }
                tracing::warn!(
                    target: "transport_nostr_adapter::sdk_client",
                    method = "cleanup_publish_relays",
                    "failed to clean up SDK publish relay"
                );
                break;
            }
            state.relays.remove(&endpoint);
            if !state.subscription_owned.remove(&endpoint) {
                idle_count -= 1;
            }
        }
    }

    fn next_expiration(
        state: &PublishRelayState,
        now: tokio::time::Instant,
    ) -> Option<tokio::time::Instant> {
        let mut earliest: Option<tokio::time::Instant> = None;
        for (endpoint, entry) in &state.relays {
            if entry.leases != 0 || state.subscribed(endpoint) {
                continue;
            }
            if entry.discard {
                return Some(now + SDK_PUBLISH_RELAY_RETRY_WAIT);
            }
            if let Some(since) = entry.idle_since {
                let deadline = since + SDK_PUBLISH_RELAY_IDLE_WAIT;
                if deadline <= now {
                    return Some(now + SDK_PUBLISH_RELAY_RETRY_WAIT);
                }
                earliest = Some(earliest.map_or(deadline, |current| current.min(deadline)));
            }
        }
        earliest
    }

    fn start_expiration(self: &Arc<Self>, state: &mut PublishRelayState) {
        if state.shutdown {
            return;
        }
        if state
            .expiration_task
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            self.wake.send_modify(|generation| {
                *generation = generation.wrapping_add(1);
            });
            return;
        }
        let cache = Arc::downgrade(self);
        let mut liveness = self.frontier.observations.changes.subscribe();
        let mut wake = self.wake.subscribe();
        state.expiration_task = Some(tokio::spawn(async move {
            loop {
                let next = {
                    let Some(cache) = cache.upgrade() else {
                        return;
                    };
                    #[cfg(test)]
                    cache.expiration_passes.fetch_add(1, Ordering::Relaxed);
                    let mut state = cache.lifecycle.lock().await;
                    if state.shutdown {
                        state.expiration_task = None;
                        return;
                    }
                    // Snapshot both change channels before inspecting cache
                    // state and relay status in `evict_idle` so any concurrent
                    // disconnect or cache mutation wakes the wait below without
                    // a lost edge.
                    liveness.borrow_and_update();
                    wake.borrow_and_update();
                    cache.evict_idle(&mut state).await;
                    let Some(next) = Self::next_expiration(&state, tokio::time::Instant::now())
                    else {
                        state.expiration_task = None;
                        return;
                    };
                    next
                };
                // The weak task owns neither client nor signer nor lifecycle
                // lock while sleeping until expiry, a relay status transition,
                // or a publish-cache lifecycle wake.
                tokio::select! {
                    () = tokio::time::sleep_until(next) => {}
                    changed = liveness.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    changed = wake.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                }
            }
        }));
    }
}

/// Privacy-safe connect failure class derived from typed error kinds and the
/// `std::error::Error::source` chain (never formatting URLs or remote text).
fn classify_io_connect_error(error: &std::io::Error) -> &'static str {
    if let Some(inner) = error.get_ref() {
        if inner
            .downcast_ref::<process_proxy::DnsLookupError>()
            .is_some()
        {
            return "dns";
        }
        if inner
            .downcast_ref::<process_proxy::ProxyConnectError>()
            .is_some()
        {
            return "proxy";
        }
        if inner.downcast_ref::<rustls::Error>().is_some() {
            return "tls";
        }
    }
    match error.kind() {
        std::io::ErrorKind::ConnectionRefused => "connection_refused",
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::UnexpectedEof => "connection_reset",
        std::io::ErrorKind::TimedOut => "timeout",
        std::io::ErrorKind::HostUnreachable
        | std::io::ErrorKind::NetworkUnreachable
        | std::io::ErrorKind::AddrNotAvailable => "unreachable",
        std::io::ErrorKind::PermissionDenied => "policy_denied",
        _ => "io",
    }
}

fn classify_publish_connect_error(error: &SdkError) -> &'static str {
    match error.kind() {
        SdkErrorKind::Timeout => return "timeout",
        SdkErrorKind::Rejected => return "rejected",
        SdkErrorKind::State => return "state",
        _ => {}
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(error);
    while let Some(source) = current {
        if source
            .downcast_ref::<process_proxy::DnsLookupError>()
            .is_some()
        {
            return "dns";
        }
        if source
            .downcast_ref::<process_proxy::ProxyConnectError>()
            .is_some()
            || source.downcast_ref::<tokio_socks::Error>().is_some()
        {
            return "proxy";
        }
        if source.downcast_ref::<rustls::Error>().is_some() {
            return "tls";
        }
        if let Some(ws_err) = source.downcast_ref::<tokio_tungstenite::tungstenite::Error>() {
            return match ws_err {
                tokio_tungstenite::tungstenite::Error::Tls(_) => "tls",
                tokio_tungstenite::tungstenite::Error::Http(_)
                | tokio_tungstenite::tungstenite::Error::HttpFormat(_)
                | tokio_tungstenite::tungstenite::Error::Protocol(_) => "websocket",
                tokio_tungstenite::tungstenite::Error::Url(_) => "invalid_url",
                tokio_tungstenite::tungstenite::Error::Io(io_err) => {
                    classify_io_connect_error(io_err)
                }
                _ => "websocket",
            };
        }
        if let Some(io_err) = source.downcast_ref::<std::io::Error>() {
            return classify_io_connect_error(io_err);
        }
        current = source.source();
    }
    match error.kind() {
        SdkErrorKind::Transport => "transport",
        SdkErrorKind::IO => "io",
        SdkErrorKind::Policy => "policy_denied",
        _ => "other",
    }
}

/// A connect that reached no relay, so sent nothing: retryable, with
/// `timed_out` telling a handshake that outlived the connect budget from an
/// immediate dial error, for audit. The reason never embeds the nostr-sdk
/// error Display: it commonly carries the relay URL, and these reasons flow
/// into `TransportAdapterError::Publish` Display (see
/// `finish_publish_outcome`), which upper layers may log. The endpoint stays
/// available on the structured failure record.
fn publish_connect_failure(
    endpoint: TransportEndpoint,
    timed_out: bool,
) -> TransportEndpointFailure {
    let reason = if timed_out {
        "connect relay timed out"
    } else {
        "connect relay failed"
    };
    publish_setup_failure(endpoint, reason)
}

fn publish_setup_failure(endpoint: TransportEndpoint, reason: &str) -> TransportEndpointFailure {
    TransportEndpointFailure {
        pre_send: true,
        size_class: None,
        required_pow_difficulty: None,
        endpoint,
        reason: reason.to_owned(),
        kind: TransportEndpointFailureKind::RetryableUnavailable,
        rejection_category: None,
    }
}

fn ambiguous_publish_failure(
    endpoint: TransportEndpoint,
    reason: &str,
) -> TransportEndpointFailure {
    TransportEndpointFailure {
        endpoint,
        reason: reason.to_owned(),
        kind: TransportEndpointFailureKind::PossiblyExposed,
        pre_send: false,
        size_class: None,
        required_pow_difficulty: None,
        rejection_category: None,
    }
}

struct ScopedPublishRelayLease {
    owner: NostrSdkRelayClient,
    endpoints: Vec<RelayUrl>,
    cleanup_runtime: Option<tokio::runtime::Handle>,
}

impl ScopedPublishRelayLease {
    fn new(owner: NostrSdkRelayClient) -> Self {
        Self {
            owner,
            endpoints: Vec::new(),
            cleanup_runtime: tokio::runtime::Handle::try_current().ok(),
        }
    }

    async fn retain(&mut self, endpoint: &RelayUrl) -> Result<(), TransportEndpointFailure> {
        self.owner
            .retain_publish_relay(endpoint, &mut self.endpoints)
            .await
    }

    async fn release(mut self) {
        while !self.endpoints.is_empty() {
            self.owner
                .release_publish_relay(&mut self.endpoints, false)
                .await;
        }
    }
}

impl Drop for ScopedPublishRelayLease {
    fn drop(&mut self) {
        let endpoints = std::mem::take(&mut self.endpoints);
        if endpoints.is_empty() {
            return;
        }
        let owner = self.owner.clone();
        // Preserve ambient-runtime cleanup, but keep cancellation working when
        // the host drops this Send publication future outside Tokio.
        let runtime = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.cleanup_runtime.take());
        if let Some(runtime) = runtime {
            // A dropped batch future is cancellation. Hand cleanup to an
            // independent task so transient write relays do not outlive the
            // cancelled scope.
            runtime.spawn(async move {
                owner.cleanup_publish_relays(endpoints).await;
            });
        }
    }
}

struct PreparedPublish {
    endpoints: Vec<RelayUrl>,
    event: Event,
    required_acks: usize,
}

/// Routes one SDK client notification into `adapter`. Verified raw group and
/// inbox copies pass through per-message admission on `RelayMessage::Event`,
/// including copies the SDK already saw on another relay, a retired attempt, or
/// a prior queue drop. SDK first-seen `ClientNotification::Event` frames are
/// ignored. Each relay copy feeds telemetry and replay-page accounting, an end
/// of stored events feeds subscription progress, and a `CLOSED` becomes a
/// refusal classified by `classify_closed` from its own reason. Returns whether
/// the notification was the pool's shutdown.
///
/// Both consumers enter through `dispatch_sdk_replay` before this payload
/// handler; untagged SDK input cannot bypass the replay-generation fence.
async fn dispatch_sdk_notification(
    notification: ClientNotification,
    adapter: &NostrTransportAdapter,
    account_id: Option<&MemberId>,
    classify_closed: &(dyn Fn(&str) -> crate::SubscriptionRefusal + Sync),
) -> bool {
    match notification {
        ClientNotification::Event { .. } => {
            // Both notification forwarders filter SDK first-seen
            // `ClientNotification::Event` frames before queueing; this arm is
            // the defensive guard for direct callers and tests so SDK pool
            // `seen_event_ids` cannot hide a relay copy.
            false
        }
        ClientNotification::Message { relay_url, message } => {
            match *message {
                RelayMessage::Event {
                    subscription_id,
                    event,
                } => {
                    // The SDK authenticates event ids, not later cache-hit bytes.
                    // Group copies reuse trusted bodies or validate the body hash;
                    // kind-1059 inbox copies verify supplied wire bytes directly.
                    // Keep observation and admission in relay/EOSE order.
                    let endpoint = TransportEndpoint(relay_url.to_string());
                    if event.kind == Kind::MlsGroupMessage {
                        let _ = adapter
                            .handle_sdk_group_copy(
                                &event,
                                endpoint,
                                subscription_id.to_string(),
                                account_id,
                            )
                            .await;
                    } else if event.kind == Kind::GiftWrap {
                        let _ = adapter
                            .handle_sdk_inbox_copy(
                                &event,
                                endpoint,
                                subscription_id.to_string(),
                                account_id,
                            )
                            .await;
                    } else if event.verify_id() {
                        adapter
                            .observe_relay_event(
                                event.id.as_bytes(),
                                &endpoint,
                                Some(subscription_id.as_str()),
                                event.created_at.as_secs(),
                            )
                            .await;
                    }
                }
                RelayMessage::EndOfStoredEvents {
                    subscription_id,
                    hints,
                } => {
                    let endpoint = TransportEndpoint(relay_url.to_string());
                    // Asked about every EOSE, so each ask stays with its own.
                    let sent_nothing = adapter
                        .relay_client
                        .reply_sent_nothing(account_id, &endpoint, subscription_id.as_str())
                        .await;
                    let hints = hints.as_deref().unwrap_or_default();
                    adapter
                        .handle_relay_eose_reply(
                            endpoint,
                            subscription_id.to_string(),
                            EoseReply {
                                sent_nothing,
                                more: hints.contains(&EoseHint::More),
                                auth: hints.contains(&EoseHint::Auth),
                            },
                        )
                        .await;
                }
                // Classified from this message's reason, not from the SDK's
                // registry, which a later re-send may already have changed.
                RelayMessage::Closed {
                    subscription_id,
                    message,
                } => {
                    adapter
                        .handle_relay_closed(
                            TransportEndpoint(relay_url.to_string()),
                            subscription_id.to_string(),
                            classify_closed(&message),
                        )
                        .await;
                }
                _ => {}
            }
            false
        }
        ClientNotification::Shutdown => true,
    }
}

/// Fence an ordered SDK notification before the shared payload dispatcher.
/// Returns whether the actual SDK client shut down.
/// Payloads must come from [`NostrSdkRelayClient::notifications`], after the
/// pinned SDK's signature validation; arbitrary DTOs use the adapter's public
/// event-ingress methods, which authenticate them before delivery.
pub async fn dispatch_sdk_replay(
    notification: NostrSdkNotification,
    adapter: &NostrTransportAdapter,
    account_id: Option<&MemberId>,
    classify_closed: &(dyn Fn(&str) -> crate::SubscriptionRefusal + Sync),
) -> bool {
    match notification {
        NostrSdkNotification::Replay {
            endpoint,
            epoch,
            reason,
            connected_at,
        } => {
            adapter
                .observe_replay_boundary(account_id, &endpoint, epoch, reason, connected_at)
                .await;
            false
        }
        NostrSdkNotification::Disconnected { endpoint, epoch } => {
            adapter
                .observe_replay_disconnect(account_id, &endpoint, epoch)
                .await;
            false
        }
        NostrSdkNotification::Payload {
            notification,
            epoch,
            reason,
        } => {
            let endpoint = match &notification {
                ClientNotification::Event { relay_url, .. }
                | ClientNotification::Message { relay_url, .. } => {
                    TransportEndpoint(relay_url.to_string())
                }
                ClientNotification::Shutdown => return true,
            };
            if !adapter
                .observe_replay_epoch(account_id, &endpoint, epoch, reason)
                .await
            {
                return false;
            }
            dispatch_sdk_notification(notification, adapter, account_id, classify_closed).await
        }
        NostrSdkNotification::Shutdown => true,
    }
}

impl NostrSdkRelayClient {
    pub fn new(client: Client) -> Self {
        Self::new_with_liveness(
            client,
            Arc::new(watch::channel(0).0),
            crate::WallClockSource::default(),
        )
    }

    fn new_with_liveness(
        client: Client,
        liveness: Arc<watch::Sender<u64>>,
        wall_clock: crate::WallClockSource,
    ) -> Self {
        let owed = Arc::new(OwedSubscriptions::default());
        let frontier = Arc::new(SdkNotificationFrontier::new(
            owed.clone(),
            liveness,
            wall_clock,
        ));
        Self {
            publish_relay_cache: Arc::new(PublishRelayCache {
                client: client.clone(),
                frontier: frontier.clone(),
                lifecycle: Mutex::new(PublishRelayState::default()),
                wake: watch::channel(0).0,
                #[cfg(test)]
                expiration_passes: AtomicUsize::new(0),
            }),
            client,
            signer: None,
            account_id: None,
            account_clients: Arc::new(RwLock::new(HashMap::new())),
            frontier,
            require_account_context: false,
            publication: SdkPublication::OpaqueClient,
            account_subscriptions: Arc::new(RwLock::new(HashMap::new())),
            owed,
            #[cfg(test)]
            publish_connect_attempts: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            publish_release_attempts: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            publish_relay_pin_failure_stage: Arc::new(AtomicU8::new(0)),
            #[cfg(test)]
            retry_override: None,
            registration_log: Arc::new(Mutex::new(HashMap::new())),
            neg_credits: Arc::default(),
            eose_hints: None,
            finite_requests: None,
        }
    }

    /// Inject a test-only wall clock used for `relays_heard` across this client
    /// and its per-account contexts; reconnect `connected_at` stamps are
    /// omitted while overridden so delayed monitor handling never raises
    /// `requested_at` past an already-resent REQ.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_wall_clock_for_test(&self, clock: Arc<dyn cgka_traits::WallClock>) {
        self.frontier.wall_clock.set(clock);
    }

    /// Multi-account transport root. Every account operation must resolve to
    /// a registered immutable client; the root's anonymous client never
    /// inherits credentials or handles account traffic.
    pub fn multi_account() -> Self {
        let mut this =
            Self::new(process_proxy::nostr_builder(process_proxy::socks5_proxy()).build());
        this.require_account_context = true;
        this
    }

    /// Construct a client with one immutable account signer. The SDK client
    /// must be built separately with the same signer as its authenticator.
    pub fn with_account_signer(
        client: Client,
        account_id: MemberId,
        signer: Arc<dyn MarmotNostrSigner>,
    ) -> Self {
        Self::new(client).signed_as(account_id, signer)
    }

    /// Construct a client through [`Self::from_builder`] with one immutable
    /// account signer. The builder must already carry the matching
    /// authenticator so relay NIP-42 AUTH and scoped publish relays stay bound
    /// to `account_id`.
    pub fn from_builder_with_account_signer(
        builder: ClientBuilder,
        account_id: MemberId,
        signer: Arc<dyn MarmotNostrSigner>,
    ) -> Self {
        Self::from_builder(builder).signed_as(account_id, signer)
    }

    /// This client, serving `account_id` with `signer`.
    fn signed_as(mut self, account_id: MemberId, signer: Arc<dyn MarmotNostrSigner>) -> Self {
        self.signer = Some(SdkSigner(signer));
        self.account_id = Some(account_id);
        self
    }

    /// Install one immutable authentication context. Repeated registration
    /// with the same signer preserves live subscriptions and sockets; a
    /// different signer requires explicit account removal first.
    pub async fn register_account(
        &self,
        account_id: MemberId,
        signer: Arc<dyn MarmotNostrSigner>,
    ) -> Result<NostrSdkRelayClient, TransportAdapterError> {
        if !self.require_account_context {
            return Err(TransportAdapterError::Subscription(
                "account registration requires a multi-account client".to_owned(),
            ));
        }
        let signer_pubkey = signer.get_public_key().await.map_err(|_| {
            TransportAdapterError::Subscription("read account signer public key failed".to_owned())
        })?;
        if signer_pubkey.to_bytes().as_slice() != account_id.as_slice() {
            return Err(TransportAdapterError::Subscription(
                "account signer does not match account identity".to_owned(),
            ));
        }
        let mut clients = self.account_clients.write().await;
        if let Some(existing) = clients.get(&account_id) {
            if existing
                .signer
                .as_ref()
                .is_some_and(|existing| Arc::ptr_eq(&existing.0, &signer))
            {
                return Ok(existing.clone());
            }
            return Err(TransportAdapterError::Subscription(
                "account signer changed without removing prior context".to_owned(),
            ));
        }
        // Account receive/history pools are independent SDK clients, so they
        // must carry the explicit process routing policy as well.
        let proxy = process_proxy::socks5_proxy()
            .map_err(|detail| TransportAdapterError::Subscription(detail.to_owned()))?;
        let builder = process_proxy::nostr_builder(Ok(proxy)).authenticator(
            nostr_sdk::authenticator::SignerAuthenticator::new(SdkSigner(signer.clone())),
        );
        let context = Self::from_builder_with_liveness(
            builder,
            self.frontier.observations.changes.clone(),
            self.frontier.wall_clock.clone(),
        )
        .signed_as(account_id.clone(), signer);
        clients.insert(account_id, context.clone());
        self.frontier.observations.changed();
        Ok(context)
    }

    /// The client whose pool carries `account_id`'s REQs: the account's own
    /// context on a multi-account root, otherwise this client when it serves
    /// that account. `None` when it serves another account, or the account
    /// has no context yet. It dials nothing.
    #[doc(hidden)]
    pub async fn account_relay_client(&self, account_id: &MemberId) -> Option<Self> {
        match self.account_client(account_id).await {
            Ok(Some(account)) => Some(account),
            Ok(None) => Some(self.clone()),
            Err(_) => None,
        }
    }

    async fn account_client(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<NostrSdkRelayClient>, TransportAdapterError> {
        if !self.require_account_context {
            if self
                .account_id
                .as_ref()
                .is_some_and(|registered| registered != account_id)
            {
                return Err(TransportAdapterError::Subscription(
                    "account context does not match requested account".to_owned(),
                ));
            }
            return Ok(None);
        }
        self.account_clients
            .read()
            .await
            .get(account_id)
            .cloned()
            .map(Some)
            .ok_or_else(|| {
                TransportAdapterError::Subscription(
                    "account has no authentication context".to_owned(),
                )
            })
    }

    async fn validate_publish_context(&self) -> Result<(), TransportAdapterError> {
        if self.require_account_context {
            return Err(TransportAdapterError::Publish(
                "account identity required for publication".to_owned(),
            ));
        }
        if let Some(account_id) = &self.account_id {
            let signer = self.signer.as_ref().ok_or_else(|| {
                TransportAdapterError::Publish("account signer missing".to_owned())
            })?;
            let public_key = signer.0.get_public_key().await.map_err(|_| {
                TransportAdapterError::Publish("read account signer public key failed".to_owned())
            })?;
            if public_key.to_bytes().as_slice() != account_id.as_slice() {
                return Err(TransportAdapterError::Publish(
                    "account signer does not match account identity".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Build an SDK transport whose independent relay publications do not hold
    /// the relay-pool lock while awaiting acknowledgements.
    ///
    /// Preserves the builder's authenticator, database, transport, admission
    /// policy and gossip callback. Use [`Self::new`] for an already-built custom client.
    pub fn from_builder(builder: ClientBuilder) -> Self {
        Self::from_builder_with_liveness(
            builder,
            Arc::new(watch::channel(0).0),
            crate::WallClockSource::default(),
        )
    }

    fn from_builder_with_liveness(
        builder: ClientBuilder,
        liveness: Arc<watch::Sender<u64>>,
        wall_clock: crate::WallClockSource,
    ) -> Self {
        let gossip = builder.gossip.clone();
        let authenticator_available = builder.authenticator.is_some();
        let eose_hints = Arc::new(EoseHints::default());
        let finite_requests = FiniteRequests::for_builder(&builder);
        let transport = HintTransport::new(
            Arc::new(finite_requests.transport(builder.websocket_transport.clone())),
            eose_hints.clone(),
        );
        let observer = Arc::new(OnceLock::new());
        let transport = LivenessTransport {
            transport,
            observations: observer.clone(),
        };
        let mut client = Self::new_with_liveness(
            builder.websocket_transport(transport).build(),
            liveness,
            wall_clock,
        );
        let _ = observer.set(Arc::downgrade(&client.frontier.observations));
        client.frontier.observations.state().transport_tap = true;
        client.publication = SdkPublication::OwnedRelay {
            gossip,
            authenticator_available,
        };
        client.eose_hints = Some(eose_hints);
        client.finite_requests = Some(finite_requests);
        client
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Finite history-request runner for clients built with [`Self::from_builder`].
    #[doc(hidden)]
    pub fn finite_requests(&self) -> Option<FiniteRequests> {
        self.finite_requests.clone()
    }

    /// Coalescing generation changes for this context and, on a root, all accounts.
    /// Subscribe before reading a snapshot to avoid missing an intervening change.
    pub fn liveness_changes(&self) -> watch::Receiver<u64> {
        self.frontier.observations.changes.subscribe()
    }

    /// Snapshot of physical pool relays and configured closed sessions, without I/O or monitor attachment.
    /// Configured relays not yet in the pool belong to the caller's snapshot.
    pub async fn relay_liveness(&self) -> Vec<RelayLiveness> {
        if self.require_account_context {
            return Vec::new();
        }
        let _lifecycle = self.publish_relay_cache.lifecycle.lock().await;
        let relays = self.client.relays().all().await;
        let state = self.frontier.observations.state();
        let mut snapshot = relays
            .iter()
            .map(|(url, relay)| {
                let entry = state.relays.get(url);
                RelayLiveness {
                    url: url.to_string(),
                    status: relay.status().into(),
                    last_attempt_unix: entry.and_then(|entry| entry.last_attempt_unix),
                    last_error: entry.and_then(|entry| entry.last_error.clone()),
                }
            })
            .collect::<Vec<_>>();
        snapshot.extend(
            state
                .relays
                .iter()
                .filter(|(url, _)| state.configured.contains(*url) && !relays.contains_key(*url))
                .map(|(url, entry)| RelayLiveness {
                    url: url.to_string(),
                    status: RelayLivenessStatus::Offline,
                    last_attempt_unix: entry.last_attempt_unix,
                    last_error: entry.last_error.clone(),
                }),
        );
        snapshot
    }

    /// Update configured membership without dialing. Only manually created sockets
    /// lose ownership when their URL leaves this set; other actors keep their leases.
    pub async fn sync_liveness_config(
        &self,
        configured: &[TransportEndpoint],
    ) -> Result<(), TransportAdapterError> {
        if self.require_account_context {
            return Err(TransportAdapterError::Subscription(
                "account context required for relay configuration".to_owned(),
            ));
        }
        let configured = configured
            .iter()
            .map(|endpoint| {
                RelayUrl::parse(endpoint.as_str()).map_err(|_| {
                    TransportAdapterError::Subscription("invalid relay endpoint".to_owned())
                })
            })
            .collect::<Result<HashSet<_>, _>>()?;
        let mut state = self.publish_relay_cache.lifecycle.lock().await;
        let retired = state
            .manual_owned
            .iter()
            .filter(|url| !configured.contains(*url))
            .cloned()
            .collect::<Vec<_>>();
        self.frontier.observations.configure(configured);
        for endpoint in retired {
            state.manual_owned.remove(&endpoint);
            if !state.acquisition_retained.contains(&endpoint) && !state.subscribed(&endpoint) {
                state.discard(endpoint);
            }
        }
        self.publish_relay_cache.start_expiration(&mut state);
        self.publish_relay_cache.evict_idle(&mut state).await;
        Ok(())
    }

    /// Wake every READ relay waiting in this account pool out of adaptive
    /// reconnect backoff (`Disconnected`, or `Idle` while [`Redial`] waits) so a host `ConnectivityRestored` edge reconnects
    /// promptly without disturbing `Connected`, `Connecting`, terminal, or
    /// actively publishing relays.
    pub async fn wake_disconnected_relays(&self) -> usize {
        if self.require_account_context {
            return 0;
        }
        let lifecycle = self.publish_relay_cache.lifecycle.lock().await;
        if self.frontier.observations.state().shutdown {
            return 0;
        }
        let relays = self.client.relays().await;
        let mut woken = 0usize;
        for (endpoint, relay) in relays {
            if matches!(
                relay.status(),
                RelayStatus::Disconnected | RelayStatus::Idle
            ) && relay.capabilities().can_read()
                && lifecycle
                    .relays
                    .get(&endpoint)
                    .is_none_or(|entry| entry.leases == 0)
            {
                self.frontier.restart(&relay);
                woken += 1;
            }
        }
        woken
    }

    /// Discard every idle (unleased) WRITE-only publish relay so the next
    /// publish after a host network transition (e.g. `ConnectivityRestored`)
    /// dials fresh instead of hitting a silently blackholed socket. Active
    /// leases and subscription/manual/acquisition-owned relays are untouched.
    pub async fn evict_idle_publish_relays(&self) -> usize {
        if self.require_account_context {
            return 0;
        }
        let mut state = self.publish_relay_cache.lifecycle.lock().await;
        if self.frontier.observations.state().shutdown {
            return 0;
        }
        let mut candidates = Vec::new();
        {
            let state = &mut *state;
            for (endpoint, entry) in &mut state.relays {
                if entry.leases == 0
                    && !state.subscription_owned.contains(endpoint)
                    && !state.manual_owned.contains(endpoint)
                    && !state.acquisition_retained.contains(endpoint)
                {
                    entry.discard = true;
                    candidates.push(endpoint.clone());
                }
            }
        }
        if candidates.is_empty() {
            return 0;
        }
        self.publish_relay_cache.start_expiration(&mut state);
        self.publish_relay_cache.evict_idle(&mut state).await;
        candidates
            .into_iter()
            .filter(|endpoint| !state.relays.contains_key(endpoint))
            .count()
    }

    /// Restart one relay after the caller's safety check. A missing relay joins
    /// this account's configured manual pool without READ or WRITE capability.
    /// Existing sockets keep their owners and capabilities. Returns the next observed attempt's
    /// current status, which may still be `Connecting`, within five seconds.
    pub async fn reconnect_relay(
        &self,
        endpoint: &TransportEndpoint,
    ) -> Result<RelayLiveness, TransportAdapterError> {
        let failure = |message: &str| TransportAdapterError::Subscription(message.to_owned());
        if self.require_account_context {
            return Err(failure("account context required for relay reconnect"));
        }
        let endpoint =
            RelayUrl::parse(endpoint.as_str()).map_err(|_| failure("invalid relay endpoint"))?;
        timeout(SDK_RELAY_RECONNECT_WAIT, async {
            let mut changes = self.liveness_changes();
            let previous_attempts = {
                let mut lifecycle = self.publish_relay_cache.lifecycle.lock().await;
                if self.frontier.observations.state().shutdown {
                    return Err(failure("relay client is closed"));
                }
                let relay = match self.pool_relay(&endpoint).await {
                    Some(relay) => relay,
                    None => {
                        if !self
                            .frontier
                            .observations
                            .state()
                            .configured
                            .contains(&endpoint)
                        {
                            return Err(failure("relay is not configured"));
                        }
                        let added = self
                            .client
                            .add_relay(endpoint.clone())
                            .capabilities(RelayCapabilities::NONE)
                            .await
                            .map_err(|_| failure("add manual relay failed"))?;
                        if added {
                            lifecycle.manual_owned.insert(endpoint.clone());
                        }
                        if added
                            && self.pin_new_relay_retry_interval(&endpoint).await.is_err()
                            && self.pool_relay(&endpoint).await.is_none()
                        {
                            lifecycle.manual_owned.remove(&endpoint);
                            return Err(failure("configure manual relay failed"));
                        }
                        self.pool_relay(&endpoint)
                            .await
                            .ok_or_else(|| failure("reconnect relay unavailable"))?
                    }
                };
                self.observe_socket(&relay);
                if matches!(relay.status(), RelayStatus::Banned | RelayStatus::Shutdown) {
                    return Err(failure("relay cannot reconnect"));
                }
                let attempts = relay.stats().attempts();
                self.frontier.restart(&relay);
                attempts
            };
            loop {
                changes.borrow_and_update();
                {
                    let state = self.frontier.observations.state();
                    if state.shutdown {
                        return Err(failure("relay client is closed"));
                    }
                    let entry = state
                        .relays
                        .get(&endpoint)
                        .ok_or_else(|| failure("reconnect relay unavailable"))?;
                    let relay = entry
                        .relay
                        .as_ref()
                        .ok_or_else(|| failure("reconnect relay unavailable"))?;
                    if entry.attempts_observed > previous_attempts {
                        return Ok(RelayLiveness {
                            url: endpoint.to_string(),
                            status: relay.status().into(),
                            last_attempt_unix: entry.last_attempt_unix,
                            last_error: entry.last_error.clone(),
                        });
                    }
                }
                changes
                    .changed()
                    .await
                    .map_err(|_| failure("relay observer is closed"))?;
            }
        })
        .await
        .map_err(|_| failure("relay reconnect observation timed out"))?
    }

    /// Each relay of this pool that has connected since its monitor attached,
    /// with the generation of its latest connection: a relay's generation
    /// changes each time it connects again, a connection a receiver lag
    /// skipped included. A consumer compares generations with the ones it
    /// last saw to learn which relays reconnected; a change carries nothing
    /// else. Only relays this transport monitors appear, and a relay leaves
    /// once its monitor detaches.
    #[doc(hidden)]
    pub fn relay_connections(&self) -> watch::Receiver<BTreeMap<String, u64>> {
        self.frontier.connections.subscribe()
    }

    /// The wall-clock second each relay of this pool last served a live REQ of
    /// this transport: sent an event on it, or its EOSE. A relay that only
    /// connected, sent a notice or closed a REQ is not in it, and one-shot
    /// fetches never count.
    #[doc(hidden)]
    pub fn relays_heard(&self) -> watch::Receiver<BTreeMap<String, u64>> {
        self.frontier.heard.subscribe()
    }

    /// Receive transport payloads and replay boundaries in each relay's order.
    ///
    /// A replacement fences queued frames from the previous reader. Relay
    /// monitors are attached before subscription I/O, including dynamic relay
    /// additions. Only REQs issued through this transport feed the frontier;
    /// request-local acquisition results stay with their collectors. Direct SDK
    /// subscribers and the directory client use the independent Client stream.
    /// Native-monitor and frontend-ring gaps coalesce into a fresh `Lagged`
    /// before replacement replay controls or payloads, once across a reader
    /// handoff. Authentication alone does not advance the connection generation.
    pub fn notifications(
        &self,
    ) -> Pin<Box<dyn Stream<Item = NotificationUpdate<NostrSdkNotification>> + Send>> {
        self.frontier.monitor_shutdown(&self.client);
        let (receiver, replaced) = {
            let mut state = self.frontier.state();
            let receiver = state
                .first_receiver
                .take()
                .unwrap_or_else(|| self.frontier.sender.subscribe());
            if state.shutdown {
                let _ = self.frontier.sender.send(NostrSdkNotification::Shutdown);
            }
            (
                receiver,
                std::mem::replace(&mut state.receiver_started, true),
            )
        };
        if replaced {
            self.frontier.cutover(0);
        }
        let reader = SdkFrontierReader {
            receiver,
            buffered: None,
            frontier: self.frontier.clone(),
            relay_cache: Some(self.publish_relay_cache.clone()),
            cutovers: self.frontier.cutovers.subscribe(),
            reader: 0,
            cursor: None,
            scanning: false,
            done: false,
        };
        Box::pin(futures::stream::unfold(reader, |mut reader| async move {
            if reader.done {
                return None;
            }
            if let Some(cache) = reader.relay_cache.take() {
                // A removed relay must not reattach from a stale pool snapshot.
                let _lifecycle = cache.lifecycle.lock().await;
                for relay in cache
                    .client
                    .relays()
                    .with_capabilities(RelayCapabilities::READ)
                    .await
                    .into_values()
                {
                    reader.frontier.attach(&relay, RelayMonitorAttach::Existing);
                }
            }
            loop {
                reader.cutovers.borrow_and_update();
                if let Some(control) = reader.next_control() {
                    return Some((control, reader));
                }
                let update = if let Some(notification) = reader.buffered.take() {
                    Ok(notification)
                } else {
                    tokio::select! {
                        biased;
                        changed = reader.cutovers.changed() => {
                            if changed.is_err() { return None; }
                            continue;
                        }
                        update = reader.receiver.recv() => update,
                    }
                };
                match update {
                    Ok(notification) => {
                        let epoch = match &notification {
                            NostrSdkNotification::Replay { epoch, .. }
                            | NostrSdkNotification::Disconnected { epoch, .. }
                            | NostrSdkNotification::Payload { epoch, .. } => Some(*epoch),
                            NostrSdkNotification::Shutdown => None,
                        };
                        let (stale, controls_pending) = {
                            let state = reader.frontier.state();
                            (
                                epoch.is_some_and(|epoch| epoch[0] < state.reader),
                                reader.reader != state.reader || state.pending_skipped > 0,
                            )
                        };
                        if stale {
                            continue;
                        }
                        if controls_pending {
                            // A cutover can race select's readiness polling.
                            // Retain at most one fresh payload while its loss
                            // and replay controls take priority.
                            reader.buffered = Some(notification);
                            continue;
                        }
                        reader.done = matches!(notification, NostrSdkNotification::Shutdown);
                        return Some((NotificationUpdate::Notification(notification), reader));
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        // Discard the ambiguous retained tail before advancing
                        // metadata; cutover markers cannot cause another lag.
                        reader.receiver = reader.frontier.sender.subscribe();
                        reader.frontier.cutover(skipped);
                        if reader.frontier.state().shutdown {
                            let _ = reader.frontier.sender.send(NostrSdkNotification::Shutdown);
                        }
                        // Both native-monitor and frontend-ring gaps use the
                        // same once-consumed control, avoiding a second Lagged
                        // when the coalesced cutover is observed next.
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }))
    }

    pub fn notification_receiver_replaced(&self) {
        self.frontier.cutover(0);
    }

    /// Shut down this SDK context and reap its owned notification monitors.
    pub async fn shutdown(&self) {
        if let Some(finite) = &self.finite_requests {
            finite.begin_shutdown();
        }
        self.client.shutdown().await;
        if let Some(finite) = &self.finite_requests {
            finite.join_shutdown().await;
        }
        let expiration = {
            let mut state = self.publish_relay_cache.lifecycle.lock().await;
            state.shutdown = true;
            state.expiration_task.take()
        };
        if let Some(task) = expiration {
            task.abort();
            let _ = task.await;
        }
        let (monitors, mut resend_tasks) = {
            let mut state = self.frontier.state();
            state.shutdown = true;
            state.disconnect_all(&self.frontier.sender);
            self.frontier.observations.shutdown();
            let _ = self.frontier.sender.send(NostrSdkNotification::Shutdown);
            let mut monitors = std::mem::take(&mut state.relays)
                .into_values()
                .map(|relay| relay.monitor)
                .collect::<Vec<_>>();
            monitors.extend(state.shutdown_monitor.take());
            for monitor in &monitors {
                monitor.abort();
            }
            let mut resend_tasks = std::mem::take(&mut state.resend_tasks);
            resend_tasks.abort_all();
            (monitors, resend_tasks)
        };
        for monitor in monitors {
            let _ = monitor.await;
        }
        while resend_tasks.join_next().await.is_some() {}
    }

    /// Lower bound on the wire `created_at` of any event whose notification
    /// this client's receiver loses if it lags now: the lowest `since` among
    /// the REQs it issued, live or closed. It only falls over the context's
    /// life, so reading it at the lag gives the tightest bound.
    ///
    /// Only an account context reports bounded floors. A shared or multi-account root
    /// reports [`NostrNotificationLossFloor::Unbounded`]: its receiver's loss
    /// cannot be attributed to one account's REQs.
    pub fn notification_loss_floor(&self) -> NostrNotificationLossFloor {
        self.notification_loss_bounds().floor
    }

    /// [`Self::notification_loss_floor`], and each route's own: the lowest
    /// `since` among the REQs that select it. Routes are known only when
    /// every REQ names its routes and has a floor.
    pub fn notification_loss_bounds(&self) -> NostrNotificationLossBounds {
        if self.account_id.is_none() {
            return NostrNotificationLossBounds::account_wide(
                NostrNotificationLossFloor::Unbounded,
            );
        }
        self.subscription_floors().loss_bounds()
    }

    /// [`Self::notification_loss_floor`] of the account context a
    /// multi-account root holds for `account_id`, or of this client when it is
    /// that account's context. Unbounded for an unknown account.
    pub async fn notification_loss_floor_for_account(
        &self,
        account_id: &MemberId,
    ) -> NostrNotificationLossFloor {
        if self.require_account_context {
            return self
                .account_clients
                .read()
                .await
                .get(account_id)
                .map_or(NostrNotificationLossFloor::Unbounded, |account| {
                    account.notification_loss_floor()
                });
        }
        if self.account_id.as_ref() == Some(account_id) {
            self.notification_loss_floor()
        } else {
            NostrNotificationLossFloor::Unbounded
        }
    }

    /// Recorded transport ownership; shared contexts still report unbounded loss.
    fn subscription_floors(&self) -> MutexGuard<'_, SubscriptionFloors> {
        self.frontier
            .subscription_floors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Remove only one account's sockets and authentication context.
    pub async fn remove_account(&self, account_id: &MemberId) {
        let client = self.account_clients.write().await.remove(account_id);
        if let Some(client) = client {
            self.frontier.observations.changed();
            client.shutdown().await;
        }
    }

    /// Close all registered account clients before the root is shut down.
    pub async fn shutdown_accounts(&self) {
        let clients = self
            .account_clients
            .write()
            .await
            .drain()
            .map(|(_, client)| client)
            .collect::<Vec<_>>();
        if !clients.is_empty() {
            self.frontier.observations.changed();
        }
        for client in clients {
            client.shutdown().await;
        }
    }

    /// Summarize SDK-owned relay health without exposing relay URLs.
    pub async fn relay_health(&self) -> NostrSdkRelayHealth {
        if self.require_account_context {
            let clients = self
                .account_clients
                .read()
                .await
                .values()
                .cloned()
                .collect::<Vec<_>>();
            let mut combined = NostrSdkRelayHealth::default();
            for client in clients {
                combined.add(Box::pin(client.relay_health()).await);
            }
            return combined;
        }
        let mut health = NostrSdkRelayHealth::default();
        for relay in self.client.relays().await.into_values() {
            health.total_relays += 1;
            health.connection_attempts += relay.stats().attempts();
            health.connection_successes += relay.stats().success();
            health.record_status(self.frontier.state().status(&relay));
        }
        health
    }

    /// Drain the per-relay subscription-registration outcomes `account`
    /// accumulated since its previous drain, sorted by relay URL for stable
    /// audit output.
    ///
    /// Draining is account-scoped: it removes and returns only `account`'s
    /// bucket, so concurrent account workers sharing this one relay plane each
    /// attribute their own registrations to their own `subscription_rebuild`
    /// audit row. Each outcome lands on exactly one row for that account; a
    /// subsequent rebuild for the same account starts from an empty bucket.
    /// Returns an empty vec when `account` has registered no subscription since
    /// its last drain. A group shared across accounts registers once, attributed
    /// to whichever account's client subscribed (an acceptable diagnostic
    /// attribution).
    pub async fn take_subscription_registrations(
        &self,
        account: &MemberId,
    ) -> Vec<RelayRegistrationOutcome> {
        if self.require_account_context {
            if let Some(client) = self.account_clients.read().await.get(account).cloned() {
                return Box::pin(client.take_subscription_registrations(account)).await;
            }
            return Vec::new();
        }
        let mut log = self.registration_log.lock().await;
        let mut outcomes: Vec<RelayRegistrationOutcome> = log
            .remove(account)
            .unwrap_or_default()
            .into_iter()
            .map(|(relay, accepted)| RelayRegistrationOutcome {
                relay_url: relay.to_string(),
                accepted,
            })
            .collect();
        outcomes.sort_by(|a, b| a.relay_url.cmp(&b.relay_url));
        outcomes
    }

    /// Classify a relay's `CLOSED` reason as this client's SDK settles the REQ
    /// (see [`sdk_subscription_refusal`]). A client built with
    /// [`Self::from_builder`] knows whether it has an authenticator; an opaque
    /// client does not.
    pub fn subscription_refusal(&self, reason: &str) -> SubscriptionRefusal {
        let authenticator = match &self.publication {
            SdkPublication::OwnedRelay {
                authenticator_available,
                ..
            } => Some(*authenticator_available),
            SdkPublication::OpaqueClient => None,
        };
        sdk_subscription_refusal(reason, authenticator)
    }

    pub fn plan_subscription(
        subscription: &NostrSubscription,
    ) -> Result<NostrSdkSubscriptionPlan, TransportAdapterError> {
        Self::plan_with_id(subscription, subscription.subscription_id())
    }

    fn plan_with_id(
        subscription: &NostrSubscription,
        subscription_id: String,
    ) -> Result<NostrSdkSubscriptionPlan, TransportAdapterError> {
        let account_id = subscription.account_id();
        let h_tag = || SingleLetterTag::from_char('h').expect("h is a tag");
        let (mut filter, since, context) = match subscription {
            NostrSubscription::AccountInbox { since, .. } => {
                let context = "account inbox subscription";
                let pubkey = member_id_to_pubkey(account_id, context)?;
                (
                    Filter::new().kind(Kind::GiftWrap).pubkey(pubkey),
                    since,
                    context,
                )
            }
            NostrSubscription::Group {
                transport_group_id,
                since,
                ..
            } => {
                let filter = Filter::new()
                    .kind(Kind::MlsGroupMessage)
                    .custom_tags(h_tag(), [hex::encode(transport_group_id)]);
                (filter, since, "group subscription")
            }
            NostrSubscription::GroupBatch { routes, since, .. } => {
                let h_tags = routes
                    .iter()
                    .map(|route| hex::encode(&route.transport_group_id));
                let filter = Filter::new()
                    .kind(Kind::MlsGroupMessage)
                    .custom_tags(h_tag(), h_tags);
                (filter, since, "group batch subscription")
            }
        };
        if let Some(since) = since {
            filter = filter.since(NostrTimestamp::from_secs(since.0));
        }
        Ok(NostrSdkSubscriptionPlan {
            account_id: account_id.clone(),
            subscription_id: SubscriptionId::new(subscription_id),
            endpoints: parse_endpoints(subscription.endpoints(), context)?,
            filter,
        })
    }

    async fn subscribe_scoped_reporting(
        &self,
        subscription: NostrSubscription,
        subscription_id: String,
    ) -> Result<NostrSubscribeReport, TransportAdapterError> {
        if let Some(account_client) = self.account_client(subscription.account_id()).await? {
            return Box::pin(
                account_client.subscribe_scoped_reporting(subscription, subscription_id),
            )
            .await;
        }
        let plan = Self::plan_with_id(&subscription, subscription_id)?;
        // Record the floor before any relay can answer, as the adapter records
        // routes before the REQ: a lag can lose the very first reply.
        let id = plan.subscription_id.clone();
        let request = RequestFloor {
            since: plan.filter.since.map(|since| since.as_secs()),
            routes: subscription.delivery_routes(),
        };
        let replaced = self.subscription_floors().open(&id, request);
        let result = self.subscribe_planned(plan).await;
        if result.is_err() {
            // The REQ may have reached a relay before the failure.
            self.subscription_floors().abandon(&id, replaced);
        }
        result
    }

    /// Start every pool relay's connection. `Client::connect` would also dial
    /// the relays `Redial` holds.
    async fn connect_relays(&self) {
        // A removed relay must not be dialed from a stale pool snapshot.
        let _lifecycle = self.publish_relay_cache.lifecycle.lock().await;
        for relay in self.client.relays().all().await.values() {
            self.frontier.connect(relay);
        }
    }

    /// Issue one planned REQ on this client and record where it registered,
    /// and which unreachable relays owe it.
    async fn subscribe_planned(
        &self,
        plan: NostrSdkSubscriptionPlan,
    ) -> Result<NostrSubscribeReport, TransportAdapterError> {
        tracing::debug!(
            target: "transport_nostr_adapter::sdk_client",
            method = "subscribe",
            endpoint_count = plan.endpoints.len(),
            "subscribing SDK relay plan"
        );
        // Track before adding sockets too: cancellation during relay setup
        // must leave the acquired ownership reachable by account teardown.
        self.account_subscriptions
            .write()
            .await
            .entry(plan.account_id.clone())
            .or_default()
            .push_unique(plan.subscription_id.clone());
        for endpoint in &plan.endpoints {
            self.add_subscription_relay(endpoint.clone(), &plan.subscription_id)
                .await?;
        }

        // Let nostr-sdk own connection lifecycle for subscriptions. This
        // starts background connection tasks for any newly added relays and those
        // tasks keep retrying; the subscription below is queued/resubscribed as
        // relays become available instead of blocking activation on a per-relay
        // connection attempt.
        self.connect_relays().await;

        // Track the id before nostr-sdk can register it. The SDK registers the
        // REQ and queues it before this task resumes, and the caller may abort
        // the task at any await after that (a sibling's failure, or a dropped
        // activation). An id tracked only after the SDK call would then be a
        // live REQ that `unsubscribe_account` never closes and every reconnect
        // re-sends. A tracked id the SDK never registered costs one CLOSE.
        let output = self
            .client
            .subscribe(ReqTarget::manual(
                plan.endpoints
                    .iter()
                    .cloned()
                    .map(|endpoint| (endpoint, vec![plan.filter.clone()])),
            ))
            .with_id(plan.subscription_id.clone())
            .await
            .map_err(|_| TransportAdapterError::Subscription("subscribe failed".to_owned()))?;

        // An unreachable relay owes the REQ rather than failing it (#1951).
        let mut owed = Vec::new();
        for endpoint in output.failed.keys() {
            if self.relay_owes(endpoint, &plan.subscription_id).await {
                owed.push(endpoint.clone());
            }
        }
        let report = NostrSubscribeReport {
            owed_relays: owed.len(),
            refused_relays: output.failed.len() - owed.len(),
        };
        if output.success.is_empty() && owed.is_empty() {
            // A failed call registered nothing of its own: nostr-sdk reports
            // each relay's failure, including an id another live REQ already
            // holds, without registering it there. So it closes nothing. A
            // group sync reuses its activation's ids, and closing one here
            // would end the REQ that holds it. The early-tracked id stays
            // tracked; a sweep's CLOSE for it is harmless.
            return Err(TransportAdapterError::Subscription(format!(
                "subscribe registered on 0 of {} relays",
                plan.endpoints.len()
            )));
        }
        self.owed.record(
            &plan.subscription_id,
            &plan.filter,
            output.success.keys(),
            &owed,
        );
        // A relay that connected since it refused may have passed its
        // `Connected` to the frontier before this entry existed.
        for endpoint in &owed {
            if let Some(relay) = self.pool_relay(endpoint).await
                && relay.status() == RelayStatus::Connected
            {
                self.owed.resend(&relay).await;
            }
        }

        if report.is_degraded() {
            tracing::warn!(
                target: "transport_nostr_adapter::sdk_client",
                method = "subscribe",
                registered_count = output.success.len(),
                owed_count = report.owed_relays,
                refused_count = report.refused_relays,
                "SDK relay subscription partially registered"
            );
        }

        tracing::debug!(
            target: "transport_nostr_adapter::sdk_client",
            method = "subscribe",
            endpoint_count = plan.endpoints.len(),
            registered_count = output.success.len(),
            "SDK relay subscription registered"
        );

        // Record which of the requested endpoints acknowledged the registration
        // so the app can surface it in the `subscription_rebuild` audit row.
        // Only reached once some relay registered or owes the REQ: a total
        // failure returned above, aborting activation before any audit row.
        // An owed relay has not acknowledged it.
        let outcomes = plan
            .endpoints
            .iter()
            .map(|endpoint| (endpoint.clone(), output.success.contains_key(endpoint)));
        merge_registration_log(
            self.registration_log
                .lock()
                .await
                .entry(plan.account_id.clone())
                .or_default(),
            outcomes,
        );
        Ok(report)
    }

    /// Whether `endpoint` refused REQ `id` only for want of a connection, which
    /// nostr-sdk's reconnect or [`Redial`] will cure. A relay that is gone,
    /// banned, terminated or shut down, cannot read, or already holds `id`
    /// under another REQ refused it for good. A connected relay can take a fresh
    /// readable id in this client's configuration (no latency limit, no
    /// sleep), so one connected now refused it just before it connected.
    async fn relay_owes(&self, endpoint: &RelayUrl, id: &SubscriptionId) -> bool {
        let Some(relay) = self.pool_relay(endpoint).await else {
            return false;
        };
        matches!(
            self.frontier.state().status(&relay),
            RelayStatus::Connecting | RelayStatus::Connected | RelayStatus::Disconnected
        ) && relay.capabilities().can_read()
            && relay.subscription(id).await.is_none()
    }

    async fn event_for_publish(
        &self,
        event: &NostrTransportEvent,
    ) -> Result<Event, TransportAdapterError> {
        event_for_publish_with_signer(self.signer.as_ref(), event).await
    }

    async fn connect_publish_relay(
        &self,
        endpoint: RelayUrl,
        deadline: tokio::time::Instant,
    ) -> Result<RelayUrl, TransportEndpointFailure> {
        #[cfg(test)]
        {
            *self
                .publish_connect_attempts
                .lock()
                .await
                .entry(endpoint.clone())
                .or_default() += 1;
        }
        let transport_endpoint = TransportEndpoint(endpoint.to_string());
        let started_at = tokio::time::Instant::now();
        // `Client::connect_relay` only starts a background task and returns
        // before the WebSocket handshake completes. Sending immediately after
        // that call can therefore turn a proven offline connection failure
        // into `PossiblyExposed`, putting a message behind the conservative
        // ambiguity clock even though no relay could have received it. Await
        // the SDK's bounded connection attempt so pre-send failures remain
        // explicitly retryable and a host connectivity wake can replay them
        // immediately.
        // Own the relay before awaiting its handshake. The pool helper keeps
        // a read lock that blocks registering other concurrent publish targets.
        let Some(relay) = self.pool_relay(&endpoint).await else {
            tracing::debug!(
                target: "transport_nostr_adapter::sdk_client",
                method = "connect_publish_relay",
                dial_class = "cold",
                elapsed_ms = 0u64,
                outcome = "failed",
                connect_error_class = "missing_relay",
                "publish relay connect failed"
            );
            return Err(publish_connect_failure(transport_endpoint, false));
        };
        let dial_class = if relay.status() == RelayStatus::Connected {
            "warm"
        } else {
            "cold"
        };

        const MAX_CONNECT_ATTEMPTS: usize = 3;
        const MIN_RETRY_REMAINING: Duration = Duration::from_millis(50);

        let mut last_error: Option<SdkError> = None;
        for attempt in 0..MAX_CONNECT_ATTEMPTS {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                last_error = None;
                break;
            }
            let can_read = relay.capabilities().can_read();
            let undialed = || {
                matches!(
                    relay.status(),
                    RelayStatus::Disconnected | RelayStatus::Initialized | RelayStatus::Idle
                )
            };
            if relay.status() == RelayStatus::Disconnected || (can_read && undialed()) {
                // A `Disconnected` relay holds a sleeping `Background`
                // reconnect attempt (5s..60s backoff). `nostr-sdk`'s
                // `try_connect` joins that sleeping attempt without waking it
                // and would time out without dialing. Serialize the wake under
                // `lifecycle` so two concurrent publishers cannot cancel each
                // other's fresh `Connecting` attempt. For READ-capable relays,
                // start a `Background` attempt before joining via
                // `try_connect`, so a failed dial resumes `Disconnected`
                // backoff instead of stranding subscriptions in `Idle`.
                // `Redial` does not take `lifecycle`: while this waits, it can
                // move such a relay from `Disconnected` to `Idle`.
                let _lifecycle = self.publish_relay_cache.lifecycle.lock().await;
                if can_read {
                    if undialed() {
                        self.frontier.restart(&relay);
                    }
                } else if relay.status() == RelayStatus::Disconnected {
                    relay.disconnect();
                }
            }
            match relay.try_connect().timeout(remaining).await {
                Ok(()) => {
                    let elapsed_ms =
                        u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                    tracing::debug!(
                        target: "transport_nostr_adapter::sdk_client",
                        method = "connect_publish_relay",
                        dial_class,
                        elapsed_ms,
                        outcome = "connected",
                        "publish relay connected"
                    );
                    return Ok(endpoint);
                }
                Err(error) => {
                    let remaining_after =
                        deadline.saturating_duration_since(tokio::time::Instant::now());
                    let can_retry = attempt + 1 < MAX_CONNECT_ATTEMPTS
                        && remaining_after >= MIN_RETRY_REMAINING;
                    // Joining an earlier `WaitForResult` attempt inherits its
                    // shorter remaining deadline; if it expires while we still
                    // have budget left, start our own fresh dial. Likewise, if
                    // we joined a `Background` attempt that another caller
                    // woke via `disconnect()`, retry with our remaining budget.
                    let joined_earlier_timeout = error.kind() == SdkErrorKind::Timeout;
                    let joined_woken_attempt = error.kind() == SdkErrorKind::Rejected
                        && !matches!(relay.status(), RelayStatus::Banned | RelayStatus::Shutdown)
                        && error.to_string() == "received termination request";
                    if can_retry && (joined_earlier_timeout || joined_woken_attempt) {
                        continue;
                    }
                    last_error = Some(error);
                    break;
                }
            }
        }

        let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (timed_out, connect_error_class) = match &last_error {
            Some(error) => (
                error.kind() == SdkErrorKind::Timeout,
                classify_publish_connect_error(error),
            ),
            None => (true, "timeout"),
        };
        tracing::debug!(
            target: "transport_nostr_adapter::sdk_client",
            method = "connect_publish_relay",
            dial_class,
            elapsed_ms,
            outcome = "failed",
            connect_error_class,
            "publish relay connect failed"
        );
        Err(publish_connect_failure(transport_endpoint, timed_out))
    }

    /// Wait until `endpoint`'s socket is `Connected`, up to `deadline`.
    /// Pinned `nostr-sdk` (`try_connect`) awaits the shared `ConnectionAttempt`
    /// to `Connected`, and this check additionally guards `connect_for_publish`
    /// if the socket transitions away from `Connected` immediately after the
    /// handshake completes (mdk#2332). A handshake that fails or outlives the
    /// deadline is the same pre-send failure as a connect of its own.
    async fn await_publish_connection(
        &self,
        endpoint: &RelayUrl,
        deadline: tokio::time::Instant,
    ) -> Result<(), TransportEndpointFailure> {
        let transport_endpoint = TransportEndpoint(endpoint.to_string());
        let Some(relay) = self.pool_relay(endpoint).await else {
            return Err(publish_connect_failure(transport_endpoint, false));
        };
        // Subscribe before reading the status, so no change is missed.
        let mut updates = crate::with_gaps(relay.notifications());
        let connected = timeout_at(deadline, async {
            loop {
                match relay.status() {
                    RelayStatus::Connected => return true,
                    RelayStatus::Connecting | RelayStatus::Disconnected => {}
                    _ => return false,
                }
                if updates.next().await.is_none() {
                    return false;
                }
            }
        })
        .await;
        match connected {
            Ok(true) => Ok(()),
            Ok(false) => Err(publish_connect_failure(transport_endpoint, false)),
            Err(_) => Err(publish_connect_failure(transport_endpoint, true)),
        }
    }

    async fn send_event_attempt(
        &self,
        endpoint: &RelayUrl,
        event: &Event,
        transport_endpoint: &TransportEndpoint,
    ) -> Result<Option<TransportEndpointAckKind>, TransportEndpointFailure> {
        let local_failure =
            |reason: &str| ambiguous_publish_failure(transport_endpoint.clone(), reason);
        // Only the event-correlated relay rejection path can attach this
        // coarse measurement. Never parse an SDK socket/error Display here.
        let relay_failure = |message: &str| {
            let mut failure = relay_rejection_endpoint_failure(transport_endpoint.clone(), message);
            if failure.rejection_category == Some(TransportEndpointRejectionCategory::TooLarge) {
                failure.size_class = Some(EventSizeClass::of_bytes(event.as_json().len()));
            }
            failure
        };
        match &self.publication {
            SdkPublication::OpaqueClient => {
                let output = self
                    .client
                    .send_event(event)
                    .to([endpoint.clone()])
                    .ok_timeout(SDK_RELAY_SDK_OK_WAIT)
                    .authentication_timeout(SDK_RELAY_SDK_OK_WAIT)
                    .await
                    .map_err(|error| {
                        if error.kind() == SdkErrorKind::Timeout {
                            local_failure(SEND_TIMED_OUT)
                        } else {
                            local_failure("send event failed")
                        }
                    })?;
                let remote = output.failed.get(endpoint).map(String::as_str);
                if relay_endpoint_publish_accepted(output.success.contains_key(endpoint), remote) {
                    Ok(typed_relay_ack_kind(output.success.get(endpoint)))
                } else if let Some(remote) = remote {
                    Err(relay_failure(remote))
                } else {
                    Err(local_failure("relay did not acknowledge event"))
                }
            }
            SdkPublication::OwnedRelay { gossip, .. } => {
                // Match the fork's Client::send_event storage-before-callback
                // order. The attempt timeout covers this entire sequence.
                self.client
                    .database()
                    .save_event(event)
                    .await
                    .map_err(|_| local_failure("send event failed"))?;
                if let Some(gossip) = gossip {
                    gossip
                        .process(event, None)
                        .await
                        .map_err(|_| local_failure("send event failed"))?;
                }
                let relay = self
                    .pool_relay(endpoint)
                    .await
                    .ok_or_else(|| local_failure("send event failed"))?;
                match relay
                    .send_event(event)
                    .ok_timeout(SDK_RELAY_SDK_OK_WAIT)
                    .authentication_timeout(SDK_RELAY_SDK_OK_WAIT)
                    .await
                {
                    Ok(output) => Ok(typed_relay_ack_kind(Some(output.status()))),
                    Err(error) if error.kind() == SdkErrorKind::Rejected => {
                        let message = error.to_string();
                        if relay_endpoint_publish_accepted(false, Some(&message)) {
                            Ok(None)
                        } else {
                            Err(relay_failure(&message))
                        }
                    }
                    Err(error) if error.kind() == SdkErrorKind::Timeout => {
                        Err(local_failure(SEND_TIMED_OUT))
                    }
                    // Do not classify local transport errors by their Display,
                    // which may contain a URL or describe an ambiguous send.
                    Err(_) => Err(local_failure("send event failed")),
                }
            }
        }
    }

    async fn send_event_to_relay(
        &self,
        endpoint: RelayUrl,
        event: Event,
        deadline: tokio::time::Instant,
        sent_on: &SentOn,
    ) -> Result<TransportEndpointReceipt, TransportEndpointFailure> {
        let transport_endpoint = TransportEndpoint(endpoint.to_string());
        let mut last_failure =
            ambiguous_publish_failure(transport_endpoint.clone(), "send event failed");
        let mut earlier_ambiguous_attempt = false;
        let mut earlier_retryable_answer = false;
        for attempt in 1..=SDK_RELAY_PUBLISH_ATTEMPTS {
            // `nostr-sdk`'s `ensure_operational()` accepts `Disconnected` and
            // `Idle` sockets while attempt count / success rate remain high,
            // which would queue `EVENT` into `channels.nostr` and hang in
            // `wait_for_ok` before misclassifying a post-connect / pre-send
            // drop as `PossiblyExposed`. Verify `Connected` before every send
            // attempt and reconnect cleanly when the socket has dropped.
            let needs_reconnect = self
                .pool_relay(&endpoint)
                .await
                .is_none_or(|relay| relay.status() != RelayStatus::Connected);
            if needs_reconnect {
                // Budget in-loop reconnects against the remaining send
                // attempts and retry backoffs so a slow initial connect plus
                // mid-publish reconnect never starves attempt 2 inside the
                // outer `SDK_RELAY_PUBLISH_OVERALL_WAIT` ceiling.
                let now = tokio::time::Instant::now();
                let remaining_attempts = (SDK_RELAY_PUBLISH_ATTEMPTS - attempt + 1) as u32;
                let reserved_for_sends = SDK_RELAY_PUBLISH_WAIT * remaining_attempts
                    + SDK_RELAY_PUBLISH_RETRY_BACKOFF * remaining_attempts.saturating_sub(1);
                let budget_deadline = deadline.checked_sub(reserved_for_sends).unwrap_or(now);
                let connect_deadline = (now + SDK_RELAY_CONNECT_WAIT).min(budget_deadline);
                if let Err(mut failure) = self
                    .connect_publish_relay(endpoint.clone(), connect_deadline)
                    .await
                {
                    if earlier_ambiguous_attempt {
                        failure.kind = TransportEndpointFailureKind::PossiblyExposed;
                        failure.pre_send = false;
                        failure.size_class = None;
                    } else if earlier_retryable_answer {
                        failure.pre_send = false;
                    }
                    return Err(failure);
                }
            }
            let relay = self.pool_relay(&endpoint).await;
            // Subscribe before the EVENT goes out, so no answer is missed.
            let mut updates = relay
                .as_ref()
                .map(|relay| crate::with_gaps(relay.notifications()));
            let connection = relay.as_ref().and_then(current_connection);
            let note_sent = |unanswered| {
                let mut sent_on = sent_on.lock().unwrap_or_else(PoisonError::into_inner);
                let sent = sent_on.entry(endpoint.clone()).or_default();
                sent.connection = connection.or(sent.connection);
                sent.unanswered = unanswered;
            };
            note_sent(true);
            let sent_at = tokio::time::Instant::now();
            match timeout(
                SDK_RELAY_PUBLISH_WAIT,
                self.send_event_attempt(&endpoint, &event, &transport_endpoint),
            )
            .await
            {
                Ok(Ok(ack_kind)) => {
                    return Ok(TransportEndpointReceipt {
                        endpoint: transport_endpoint,
                        accepted_at: None,
                        // Only a typed SDK ACK can establish this detail. The
                        // legacy failed-map duplicate path remains accepted
                        // but has no preserved ACK status to classify.
                        ack_kind,
                    });
                }
                Ok(Err(mut failure)) => {
                    let timed_out = match self.publication {
                        SdkPublication::OwnedRelay { .. } => failure.reason == SEND_TIMED_OUT,
                        // An opaque client's errors have no kind.
                        SdkPublication::OpaqueClient => sent_at.elapsed() >= SDK_RELAY_SDK_OK_WAIT,
                    };
                    note_sent(timed_out && !answered(updates.as_mut(), &event.id, true));
                    let terminal_rejection =
                        failure.kind == TransportEndpointFailureKind::TerminalRejected;
                    earlier_ambiguous_attempt |=
                        failure.kind == TransportEndpointFailureKind::PossiblyExposed;
                    // A later refusal describes only that attempt: preserve
                    // earlier uncertainty for the owner, and withhold size
                    // proof even when this reply stops internal retries. A
                    // relay that answered an earlier attempt `rate-limited:`
                    // or `auth-required:` received that event, so its later
                    // definitive refusal cannot prove it unseen (mdk#2332).
                    if earlier_ambiguous_attempt || (earlier_retryable_answer && terminal_rejection)
                    {
                        failure.kind = TransportEndpointFailureKind::PossiblyExposed;
                        failure.size_class = None;
                    }
                    earlier_retryable_answer |=
                        failure.kind == TransportEndpointFailureKind::RetryableUnavailable;
                    // An anonymous connection cannot satisfy NIP-42 by waiting
                    // and resending. Return its explicit rejection immediately
                    // instead of retrying or authenticating with the account
                    // key. Opaque clients and all configured authenticators
                    // retain retries because their authentication may be in
                    // flight.
                    if failure.rejection_category
                        == Some(TransportEndpointRejectionCategory::AuthRequired)
                        && matches!(
                            self.publication,
                            SdkPublication::OwnedRelay {
                                authenticator_available: false,
                                ..
                            }
                        )
                    {
                        return Err(failure);
                    }
                    // `blocked:`, `invalid:`, `pow:`, `restricted:` and the
                    // like are the relay's final answer for this event;
                    // resending only repeats the rejection (mdk#2270).
                    if terminal_rejection {
                        return Err(failure);
                    }
                    last_failure = failure;
                }
                Err(_) => {
                    // An EVENT sent again after a login has not had its whole
                    // `SDK_RELAY_SDK_OK_WAIT` here, so its silence proves
                    // nothing yet.
                    note_sent(!answered(updates.as_mut(), &event.id, false));
                    earlier_ambiguous_attempt = true;
                    last_failure.size_class = None;
                    last_failure.reason = SEND_TIMED_OUT.to_owned();
                    last_failure.kind = TransportEndpointFailureKind::PossiblyExposed;
                    last_failure.rejection_category = None;
                }
            }
            if attempt < SDK_RELAY_PUBLISH_ATTEMPTS {
                tokio::time::sleep(SDK_RELAY_PUBLISH_RETRY_BACKOFF).await;
            }
        }

        Err(last_failure)
    }

    async fn publish_prepared_event(
        &self,
        request: PreparedPublish,
        unavailable: &HashMap<RelayUrl, TransportEndpointFailure>,
        connect_before_send: bool,
        deadline: tokio::time::Instant,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        // A configured threshold of zero relaxes the quorum but never permits
        // confirming work that no relay accepted.
        let ack_goal = request.required_acks.max(1);
        let message_id = cgka_traits::MessageId::new(request.event.id.to_bytes().to_vec());
        let attempted_endpoints = request
            .endpoints
            .iter()
            .map(|endpoint| TransportEndpoint(endpoint.to_string()))
            .collect::<Vec<_>>();
        let mut accepted = Vec::new();
        let mut failed = Vec::new();
        let sent_on = Arc::<SentOn>::default();
        let mut publishes = JoinSet::new();
        for endpoint in request.endpoints {
            if let Some(failure) = unavailable.get(&endpoint) {
                failed.push(failure.clone());
                continue;
            }
            let sdk = self.clone();
            let event = request.event.clone();
            let sent_on = sent_on.clone();
            publishes.spawn(async move {
                if connect_before_send {
                    let connect_deadline =
                        (tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT).min(deadline);
                    sdk.connect_publish_relay(endpoint.clone(), connect_deadline)
                        .await?;
                }
                sdk.send_event_to_relay(endpoint, event, deadline, &sent_on)
                    .await
            });
        }

        let timed_out = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break true;
            }
            match timeout(remaining, publishes.join_next()).await {
                Err(_) => break true,
                Ok(None) => break false,
                Ok(Some(Ok(Ok(receipt)))) => {
                    accepted.push(receipt);
                    if accepted.len() >= ack_goal {
                        break false;
                    }
                }
                Ok(Some(Ok(Err(failure)))) => failed.push(failure),
                Ok(Some(Err(_))) => {}
            }
        };
        let quorum = accepted.len() >= ack_goal;
        if timed_out || quorum {
            publishes.abort_all();
        }
        if !quorum {
            append_missing_publish_failures(&mut failed, &accepted, &attempted_endpoints);
        }
        // `JoinSet::abort_all` is non-blocking. Drain aborted tasks before
        // releasing the batch lease so no send future can race cleanup.
        if timed_out || quorum {
            while publishes.join_next().await.is_some() {}
            // On deadline expiry, discard every unfinished relay. On quorum
            // cancellation, keep already-`Connected` sockets warm so slower
            // healthy relays are not torn down and cold-dialed on every send:
            // `nostr-sdk`'s `sender_message_handler` owns full WebSocket frame
            // writes independently of dropped `SendEvent` futures, and
            // `wait_for_ok` filters `OK` frames strictly by `event_id`, so late
            // `OK` frames from a cancelled send cannot corrupt subsequent sends.
            // Any silently half-dead socket is still evicted on its next
            // `PossiblyExposed` timeout (`reset_ambiguous_publish_relays`) or
            // `nostr-sdk`'s 55s WebSocket ping timeout. Discard unfinished
            // relays that are not `Connected` (e.g. still `Connecting`).
            let mut to_discard = Vec::new();
            for endpoint in &attempted_endpoints {
                if accepted.iter().any(|receipt| receipt.endpoint == *endpoint)
                    || failed.iter().any(|failure| failure.endpoint == *endpoint)
                {
                    continue;
                }
                let Ok(relay_url) = RelayUrl::parse(endpoint.as_str()) else {
                    continue;
                };
                let keep_warm = !timed_out
                    && self
                        .pool_relay(&relay_url)
                        .await
                        .is_some_and(|relay| relay.status() == RelayStatus::Connected);
                if !keep_warm {
                    to_discard.push(relay_url);
                }
            }
            if !to_discard.is_empty() {
                let mut state = self.publish_relay_cache.lifecycle.lock().await;
                for endpoint in to_discard {
                    if let Some(entry) = state.relays.get_mut(&endpoint) {
                        entry.discard = true;
                    }
                }
            }
        }
        self.reset_ambiguous_publish_relays(&failed, &sent_on).await;
        Self::finish_publish_outcome(
            message_id,
            accepted,
            failed,
            request.required_acks,
            timed_out,
            &attempted_endpoints,
        )
    }

    async fn prepare_publish(
        &self,
        request: &NostrEventPublishRequest,
    ) -> Result<PreparedPublish, TransportAdapterError> {
        let mut endpoints = parse_endpoints(&request.endpoints, "publish")?;
        let mut seen = HashSet::new();
        endpoints.retain(|endpoint| seen.insert(endpoint.clone()));
        Ok(PreparedPublish {
            endpoints,
            event: self.event_for_publish(&request.event).await?,
            required_acks: request.required_acks,
        })
    }

    async fn publish_prepared_single(
        &self,
        request: PreparedPublish,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        let deadline = tokio::time::Instant::now() + SDK_RELAY_PUBLISH_OVERALL_WAIT;
        let mut lease = ScopedPublishRelayLease::new(self.clone());
        let mut unavailable = HashMap::new();
        for endpoint in &request.endpoints {
            if let Err(failure) = lease.retain(endpoint).await {
                unavailable.insert(endpoint.clone(), failure);
            }
        }

        // Preserve the original single-event latency behavior: each relay
        // races connect + send as one task, and reaching the acknowledgement
        // goal aborts relays that are still connecting. The multi-event path
        // below may pre-connect because it amortizes those connections across
        // the batch.
        let outcome = self
            .publish_prepared_event(request, &unavailable, true, deadline)
            .await;
        lease.release().await;
        outcome
    }

    async fn publish_prepared_batch(
        &self,
        requests: Vec<Result<PreparedPublish, TransportAdapterError>>,
        batch_started_at: std::time::Instant,
    ) -> NostrPublishBatch {
        let publish_started_at = tokio::time::Instant::now();
        // The first concurrent request window starts before shared relay
        // connection. A bounded `try_connect_relay` must not silently extend
        // the existing end-to-end event budget from 25s to 35s.
        let initial_request_deadline = publish_started_at + SDK_RELAY_PUBLISH_OVERALL_WAIT;
        let batch_deadline = publish_started_at + SDK_RELAY_BATCH_OVERALL_WAIT;
        let mut lease = ScopedPublishRelayLease::new(self.clone());
        let mut unavailable = HashMap::new();
        let mut connectable = Vec::new();
        let mut seen = HashSet::new();
        for endpoint in requests
            .iter()
            .flatten()
            .flat_map(|request| &request.endpoints)
        {
            if !seen.insert(endpoint) {
                continue;
            }
            match lease.retain(endpoint).await {
                Ok(()) => connectable.push(endpoint.clone()),
                Err(failure) => {
                    unavailable.insert(endpoint.clone(), failure);
                }
            }
        }

        // Connect the union once. Per-event sends below reuse these scoped
        // write-only relay connections and never install subscriptions.
        let mut connects = JoinSet::new();
        for endpoint in connectable {
            let client = self.clone();
            let connect_deadline =
                (tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT).min(batch_deadline);
            connects.spawn(async move {
                client
                    .connect_publish_relay(endpoint, connect_deadline)
                    .await
            });
        }
        loop {
            let remaining = batch_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                connects.abort_all();
                break;
            }
            match timeout(remaining, connects.join_next()).await {
                Ok(Some(Ok(Err(failure)))) => {
                    if let Ok(endpoint) = RelayUrl::parse(failure.endpoint.as_str()) {
                        unavailable.insert(endpoint, failure);
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    connects.abort_all();
                    break;
                }
            }
        }
        while connects.join_next().await.is_some() {}

        let request_count = requests.len();
        let unavailable = Arc::new(unavailable);
        let mut pending = requests.into_iter().enumerate();
        let mut publishes = JoinSet::new();
        let mut outcomes = std::iter::repeat_with(|| None)
            .take(request_count)
            .collect::<Vec<Option<Result<NostrPublishOutcome, TransportAdapterError>>>>();
        let mut request_durations = vec![Duration::ZERO; request_count];
        let mut admitted_network_requests = 0_usize;
        loop {
            while publishes.len() < SDK_RELAY_BATCH_MAX_IN_FLIGHT {
                let Some((index, request)) = pending.next() else {
                    break;
                };
                let request = match request {
                    Ok(request) => request,
                    Err(error) => {
                        outcomes[index] = Some(Err(error));
                        request_durations[index] = batch_started_at.elapsed();
                        continue;
                    }
                };
                let now = tokio::time::Instant::now();
                if now >= batch_deadline {
                    outcomes[index] = Some(Err(TransportAdapterError::Publish(
                        "publish batch timed out".to_owned(),
                    )));
                    request_durations[index] = batch_started_at.elapsed();
                    continue;
                }
                let request_deadline = Self::batch_request_deadline(
                    now,
                    initial_request_deadline,
                    batch_deadline,
                    admitted_network_requests,
                );
                admitted_network_requests = admitted_network_requests.saturating_add(1);
                let client = self.clone();
                let unavailable = unavailable.clone();
                publishes.spawn(async move {
                    let outcome = match timeout_at(
                        batch_deadline,
                        client.publish_prepared_event(
                            request,
                            &unavailable,
                            false,
                            request_deadline,
                        ),
                    )
                    .await
                    {
                        Ok(outcome) => outcome,
                        Err(_) => Err(TransportAdapterError::Publish(
                            "publish batch timed out".to_owned(),
                        )),
                    };
                    (index, batch_started_at.elapsed(), outcome)
                });
            }
            if publishes.is_empty() {
                break;
            }
            match publishes.join_next().await {
                Some(Ok((index, elapsed, outcome))) => {
                    outcomes[index] = Some(outcome);
                    request_durations[index] = elapsed;
                }
                Some(Err(_)) => {}
                None => break,
            }
        }
        lease.release().await;
        let outcomes = outcomes
            .into_iter()
            .map(|outcome| {
                outcome.unwrap_or_else(|| {
                    Err(TransportAdapterError::Publish(
                        "publish batch task failed".to_owned(),
                    ))
                })
            })
            .collect();
        NostrPublishBatch {
            outcomes,
            request_durations,
        }
    }

    /// Preserve the first cohort's end-to-end budget while giving every
    /// request admitted after backpressure a fresh per-event window, capped by
    /// the whole-batch ceiling.
    fn batch_request_deadline(
        admitted_at: tokio::time::Instant,
        initial_deadline: tokio::time::Instant,
        batch_deadline: tokio::time::Instant,
        admission_index: usize,
    ) -> tokio::time::Instant {
        if admission_index < SDK_RELAY_BATCH_MAX_IN_FLIGHT {
            initial_deadline.min(batch_deadline)
        } else {
            (admitted_at + SDK_RELAY_PUBLISH_OVERALL_WAIT).min(batch_deadline)
        }
    }

    async fn pool_relay(&self, endpoint: &RelayUrl) -> Option<Relay> {
        self.client.relay(endpoint).await.ok().flatten()
    }

    /// Recreate a just-added, not-yet-connected relay with all SDK-composed
    /// options preserved except for the reconnect interval. `Client` has no
    /// supported in-place relay-option update API, so this is intentionally
    /// limited to the caller that observed `add_*_relay == true` while holding
    /// the publish lifecycle lock, before any connection task can start.
    async fn pin_new_relay_retry_interval(&self, endpoint: &RelayUrl) -> Result<(), ()> {
        #[cfg(test)]
        if self.publish_relay_pin_failure_stage.load(Ordering::Relaxed) == 1 {
            return Err(());
        }
        let relay = self.pool_relay(endpoint).await.ok_or(())?;
        let capabilities = relay.capabilities().load();
        let retry = (SDK_RELAY_RETRY_INTERVAL, true);
        #[cfg(test)]
        let retry = self.retry_override.unwrap_or(retry);
        let (retry_interval, adjust_retry_interval) = retry;
        let options = relay
            .opts()
            .clone()
            .retry_interval(retry_interval)
            .adjust_retry_interval(adjust_retry_interval);
        self.client
            .remove_relay(endpoint.clone())
            .await
            .map_err(|_| ())?;
        #[cfg(test)]
        if self.publish_relay_pin_failure_stage.load(Ordering::Relaxed) == 2 {
            return Err(());
        }
        match self
            .client
            .add_relay(endpoint.clone())
            .capabilities(capabilities)
            .opts(options)
            .await
        {
            Ok(true) => {
                #[cfg(test)]
                if self.retry_override.is_some() {
                    return Ok(());
                }
                self.frontier.state().paced.insert(endpoint.clone());
                Ok(())
            }
            Ok(false) | Err(_) => Err(()),
        }
    }

    async fn add_subscription_relay(
        &self,
        endpoint: RelayUrl,
        subscription_id: &SubscriptionId,
    ) -> Result<(), TransportAdapterError> {
        let mut state = self.publish_relay_cache.lifecycle.lock().await;
        let added = self
            .client
            .add_relay(endpoint.clone())
            .capabilities(RelayCapabilities::READ)
            .await
            // The sdk error Display can carry the relay URL; keep the error
            // operation-only so `TransportAdapterError` Display stays URL-free.
            .map_err(|_| TransportAdapterError::Subscription("add relay failed".to_owned()))?;
        if added || state.can_promote(&endpoint) {
            state.subscription_owned.insert(endpoint.clone());
        }
        state
            .subscriptions
            .entry(subscription_id.clone())
            .or_default()
            .insert(endpoint.clone());
        if added && self.pin_new_relay_retry_interval(&endpoint).await.is_err() {
            if self.client.relays().await.contains_key(&endpoint) {
                tracing::warn!(
                    target: "transport_nostr_adapter::sdk_client",
                    method = "add_subscription_relay",
                    "new subscription relay kept SDK retry defaults after configuration failed"
                );
            } else {
                return Err(TransportAdapterError::Subscription(
                    "configure relay failed".to_owned(),
                ));
            }
        }
        let relay = self.pool_relay(&endpoint).await.ok_or_else(|| {
            TransportAdapterError::Subscription("subscription relay unavailable".to_owned())
        })?;
        self.frontier.monitor_shutdown(&self.client);
        self.frontier.attach(
            &relay,
            if added {
                RelayMonitorAttach::Replaced
            } else {
                RelayMonitorAttach::Existing
            },
        );
        Ok(())
    }

    /// Enable READ for history acquisition within this account's pool, and
    /// start the relay's connection unless its reconnect backoff holds it.
    /// Promoted publication sockets outlive idle WRITE eviction. Request subscriptions remain
    /// SDK-owned and close on finish, cancellation, or dropped work; a newly
    /// registered relay stays in this account's compatible connection pool.
    #[doc(hidden)]
    pub async fn ensure_read_relay(&self, endpoint: &RelayUrl) -> bool {
        let mut state = self.publish_relay_cache.lifecycle.lock().await;
        state.subscription_owned.remove(endpoint);
        state.acquisition_retained.insert(endpoint.clone());
        if let Some(relay) = self.pool_relay(endpoint).await {
            relay.capabilities().add(RelayCapabilities::READ);
            self.frontier.monitor_shutdown(&self.client);
            self.frontier.attach(&relay, RelayMonitorAttach::Existing);
            self.frontier.connect(&relay);
            return true;
        }
        let Ok(added) = self
            .client
            .add_relay(endpoint.clone())
            .capabilities(RelayCapabilities::READ)
            .await
        else {
            return false;
        };
        if added && self.pin_new_relay_retry_interval(endpoint).await.is_err() {
            if self.client.relays().await.contains_key(endpoint) {
                tracing::warn!(
                    target: "transport_nostr_adapter::sdk_client",
                    method = "ensure_read_relay",
                    "new acquisition relay kept SDK retry defaults after configuration failed"
                );
            } else {
                return false;
            }
        }
        let Some(relay) = self.pool_relay(endpoint).await else {
            return false;
        };
        self.frontier.monitor_shutdown(&self.client);
        self.frontier.attach(
            &relay,
            if added {
                RelayMonitorAttach::Replaced
            } else {
                RelayMonitorAttach::Existing
            },
        );
        self.frontier.connect(&relay);
        true
    }

    fn observe_socket(&self, relay: &Relay) {
        self.frontier.monitor_shutdown(&self.client);
        self.frontier.observations.attach(
            relay,
            RelayMonitorAttach::Existing,
            ObservationMode::StatusOnly,
        );
    }

    async fn retain_publish_relay(
        &self,
        endpoint: &RelayUrl,
        lease_endpoints: &mut Vec<RelayUrl>,
    ) -> Result<(), TransportEndpointFailure> {
        let mut state = self.publish_relay_cache.lifecycle.lock().await;
        self.publish_relay_cache.evict_idle(&mut state).await;
        if let Some(entry) = state.relays.get_mut(endpoint) {
            entry.retain(endpoint, lease_endpoints);
            if let Some(relay) = self.pool_relay(endpoint).await {
                relay.capabilities().add(RelayCapabilities::WRITE);
                self.observe_socket(&relay);
            }
            return Ok(());
        }

        if let Some(relay) = self.pool_relay(endpoint).await {
            // History may have registered a READ-only relay. Publication adds
            // WRITE only within this same immutable account context.
            relay.capabilities().add(RelayCapabilities::WRITE);
            self.observe_socket(&relay);
            if state.subscription_owned.contains(endpoint) || state.manual_owned.contains(endpoint)
            {
                state
                    .relays
                    .entry(endpoint.clone())
                    .or_default()
                    .retain(endpoint, lease_endpoints);
            }
            return Ok(());
        }

        // WRITE-only relays must never inherit pool subscriptions. Register
        // both cache and scope ownership before the next await, so cancellation
        // during retry-option setup still has an owner to finish cleanup.
        let failure =
            |reason| publish_setup_failure(TransportEndpoint(endpoint.to_string()), reason);
        let added = self
            .client
            .add_relay(endpoint.clone())
            .capabilities(RelayCapabilities::WRITE)
            .await
            .map_err(|_| failure("add publish relay failed"))?;
        if added {
            state
                .relays
                .entry(endpoint.clone())
                .or_default()
                .retain(endpoint, lease_endpoints);
            if self.pin_new_relay_retry_interval(endpoint).await.is_err() {
                if self.pool_relay(endpoint).await.is_none() {
                    return Err(failure("configure publish relay failed"));
                }
                tracing::warn!(
                    target: "transport_nostr_adapter::sdk_client",
                    method = "retain_publish_relay",
                    "new publish relay kept SDK retry defaults after configuration failed"
                );
            }
        }
        if let Some(relay) = self.pool_relay(endpoint).await {
            self.observe_socket(&relay);
        }
        Ok(())
    }

    async fn cleanup_publish_relays(&self, mut endpoints: Vec<RelayUrl>) {
        while !endpoints.is_empty() {
            self.release_publish_relay(&mut endpoints, true).await;
        }
    }

    async fn untrack_subscription(&self, account_id: &MemberId, id: &SubscriptionId) {
        self.release_subscription_relays(id).await;
        if let Some(ids) = self.account_subscriptions.write().await.get_mut(account_id) {
            ids.retain(|tracked| tracked != id);
        }
    }

    async fn release_subscription_relays(&self, id: &SubscriptionId) {
        let mut state = self.publish_relay_cache.lifecycle.lock().await;
        let endpoints = state.subscriptions.remove(id).unwrap_or_default();
        for endpoint in endpoints {
            if !state.subscription_owned.contains(&endpoint) || state.subscribed(&endpoint) {
                continue;
            }
            if state.manual_owned.contains(&endpoint) {
                if let Some(relay) = self.pool_relay(&endpoint).await {
                    relay.capabilities().remove(RelayCapabilities::READ);
                    self.frontier.release_receive(&relay);
                }
                state.subscription_owned.remove(&endpoint);
            }
            state.discard(endpoint);
        }
        self.publish_relay_cache.start_expiration(&mut state);
        self.publish_relay_cache.evict_idle(&mut state).await;
    }

    async fn release_publish_relay(&self, endpoints: &mut Vec<RelayUrl>, cancelled: bool) {
        let mut state = self.publish_relay_cache.lifecycle.lock().await;
        #[cfg(test)]
        let mut attempts = self.publish_release_attempts.lock().await;
        // Once popped, the cache owns cleanup. There must be no await between
        // this transfer, decrementing the lease and arming its weak reaper:
        // cancellation must neither decrement twice nor lose the final socket.
        let Some(endpoint) = endpoints.pop() else {
            return;
        };
        #[cfg(test)]
        {
            *attempts.entry(endpoint.clone()).or_default() += 1;
            drop(attempts);
        }
        let subscription_released =
            state.subscription_owned.contains(&endpoint) && !state.subscribed(&endpoint);
        let Some(entry) = state.relays.get_mut(&endpoint) else {
            return;
        };
        entry.leases -= 1;
        entry.discard |= cancelled || subscription_released;
        if entry.leases != 0 {
            return;
        }
        entry.idle_since = Some(tokio::time::Instant::now());
        self.publish_relay_cache.start_expiration(&mut state);
        self.publish_relay_cache.evict_idle(&mut state).await;
    }

    /// Invalidate sockets whose publish result cannot establish whether the
    /// relay accepted the event. On iOS a network transition can leave an
    /// established WebSocket silently dead while the SDK still reports it as
    /// connected; a later `connect_relay` is then intentionally a no-op.
    /// Disconnecting preserves the relay's registration and subscriptions and
    /// makes the next publish start a fresh connection (mdk#926).
    ///
    /// A relay that can carry subscriptions is reset only when it left the
    /// event unanswered on the connection it still has, and dialed again at
    /// once, because nothing else would before the next publish (mdk#4837).
    /// After any other error its connection works or has dropped by itself. A
    /// full outbound queue is such an error: it outlives the connection, and a
    /// new one could not queue its REQs.
    async fn reset_ambiguous_publish_relays(
        &self,
        failures: &[TransportEndpointFailure],
        sent_on: &SentOn,
    ) {
        let endpoints = failures
            .iter()
            .filter(|failure| failure.kind == TransportEndpointFailureKind::PossiblyExposed)
            .filter_map(|failure| RelayUrl::parse(failure.endpoint.as_str()).ok())
            .collect::<HashSet<_>>();
        if endpoints.is_empty() {
            return;
        }
        // One reset at a time, so that a second one sees the first one's dial.
        let _lifecycle = self.publish_relay_cache.lifecycle.lock().await;
        for endpoint in endpoints {
            let Some(relay) = self.pool_relay(&endpoint).await else {
                continue;
            };
            let can_read = relay.capabilities().can_read();
            let sent = sent_on
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&endpoint)
                .copied()
                .unwrap_or_default();
            if can_read && !sent.unanswered {
                continue;
            }
            match current_connection(&relay) {
                // Another failure already replaced the connection that `sent`
                // names.
                Some(now) if sent.connection.is_some_and(|sent| sent != now) => continue,
                // That connection has ended already. A dial or its backoff
                // brings the next one, and must not be cut short.
                None if can_read => continue,
                _ => {}
            }
            if can_read {
                self.frontier.restart(&relay);
            } else {
                relay.disconnect();
            }
        }
    }

    fn finish_publish_outcome(
        message_id: cgka_traits::MessageId,
        accepted: Vec<TransportEndpointReceipt>,
        failed: Vec<TransportEndpointFailure>,
        required_acks: usize,
        timed_out: bool,
        targets: &[TransportEndpoint],
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        let required_acks = required_acks.max(1);
        if accepted.len() >= required_acks {
            return Ok(NostrPublishOutcome {
                message_id: Some(message_id),
                accepted,
                failed,
            });
        }

        let reason = if timed_out {
            format!(
                "publish timed out after {}s: accepted {} of required {}",
                SDK_RELAY_PUBLISH_OVERALL_WAIT.as_secs(),
                accepted.len(),
                required_acks
            )
        } else if accepted.is_empty() && !failed.is_empty() {
            collapse_publish_failure_summaries(failed.iter().map(|failure| failure.reason.as_str()))
        } else {
            format!(
                "insufficient publish acknowledgements: accepted {} of required {}",
                accepted.len(),
                required_acks
            )
        };
        if failed.is_empty() {
            Err(TransportAdapterError::Publish(reason))
        } else {
            let size_class = if !timed_out && accepted.is_empty() {
                EventSizeClass::from_rejected_targets(targets, &failed)
            } else {
                None
            };
            let mut failure = TransportPublishFailure::with_endpoint_failures(reason, failed)
                .with_message_id(message_id);
            failure.event_size_class = size_class;
            Err(TransportAdapterError::PublishEndpoints(failure))
        }
    }
}

#[async_trait]
impl NostrRelayClient for NostrSdkRelayClient {
    /// A multi-account root answers from the account's own context, which
    /// carries its REQs; a removed or shut-down context, or one the map is
    /// busy registering, names no connection.
    fn relay_connection(
        &self,
        account: &MemberId,
        endpoint: &TransportEndpoint,
    ) -> Option<RelayConnection> {
        let url = RelayUrl::parse(endpoint.as_str()).ok()?;
        if self.require_account_context {
            let clients = self.account_clients.try_read().ok()?;
            return clients.get(account)?.frontier.connection(&url);
        }
        if self.account_id.as_ref().is_some_and(|id| id != account) {
            return None;
        }
        self.frontier.connection(&url)
    }

    async fn reply_sent_nothing(
        &self,
        account: Option<&MemberId>,
        endpoint: &TransportEndpoint,
        subscription_id: &str,
    ) -> bool {
        let Ok(url) = RelayUrl::parse(endpoint.as_str()) else {
            return false;
        };
        if self.require_account_context {
            let Some(account) = account else {
                return false;
            };
            return self
                .account_clients
                .read()
                .await
                .get(account)
                .and_then(|client| client.eose_hints.as_ref())
                .is_some_and(|hints| hints.sent_nothing(&url, subscription_id));
        }
        if self.account_id.is_some() && self.account_id.as_ref() != account {
            return false;
        }
        self.eose_hints
            .as_ref()
            .is_some_and(|hints| hints.sent_nothing(&url, subscription_id))
    }

    async fn subscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        self.subscribe_reporting(subscription).await.map(drop)
    }

    async fn subscribe_reporting(
        &self,
        subscription: NostrSubscription,
    ) -> Result<NostrSubscribeReport, TransportAdapterError> {
        let id = subscription.subscription_id();
        self.subscribe_scoped_reporting(subscription, id).await
    }

    async fn unsubscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        if let Some(account_client) = self.account_client(subscription.account_id()).await? {
            return Box::pin(account_client.unsubscribe(subscription)).await;
        }
        let plan = Self::plan_subscription(&subscription)?;
        tracing::debug!(
            target: "transport_nostr_adapter::sdk_client",
            method = "unsubscribe",
            "unsubscribing SDK relay plan"
        );
        self.owed.forget(&plan.subscription_id).await;
        self.client
            .unsubscribe(&plan.subscription_id)
            .await
            .map_err(|_| TransportAdapterError::Subscription("unsubscribe failed".to_owned()))?;
        // Look the floor up by id: callers may rebuild the subscription
        // without the `since` it was issued with.
        self.subscription_floors().close(&plan.subscription_id);
        self.untrack_subscription(&plan.account_id, &plan.subscription_id)
            .await;
        Ok(())
    }

    async fn unsubscribe_account(
        &self,
        account_id: &MemberId,
        replacements: &[NostrSubscription],
    ) -> Result<(), TransportAdapterError> {
        if self.require_account_context {
            let client = self.account_clients.read().await.get(account_id).cloned();
            return match client {
                Some(client) => {
                    Box::pin(client.unsubscribe_account(account_id, replacements)).await
                }
                None => Ok(()),
            };
        }
        if self
            .account_id
            .as_ref()
            .is_some_and(|registered| registered != account_id)
        {
            return Err(TransportAdapterError::Subscription(
                "account context does not match requested account".to_owned(),
            ));
        }
        let plans = replacements
            .iter()
            .map(|subscription| {
                if subscription.account_id() != account_id {
                    return Err(TransportAdapterError::Subscription(
                        "replacement subscription does not match requested account".to_owned(),
                    ));
                }
                Self::plan_subscription(subscription)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Snapshot old ids first. Every pending id must remain reachable by
        // account teardown if replacement setup or the CLOSE sweep is dropped.
        let ids = {
            let mut accounts = self.account_subscriptions.write().await;
            let ids = accounts.get(account_id).cloned().unwrap_or_default();
            if !plans.is_empty() {
                let tracked = accounts.entry(account_id.clone()).or_default();
                for plan in &plans {
                    tracked.push_unique(plan.subscription_id.clone());
                }
            }
            ids
        };
        if !plans.is_empty() {
            let mut state = self.publish_relay_cache.lifecycle.lock().await;
            let relays = self.client.relays().all().await;
            for plan in &plans {
                for endpoint in &plan.endpoints {
                    // Preserve existing subscription ownership, and promote only
                    // sockets owned by the publication cache or manual configuration. External
                    // and acquisition sockets keep their independent ownership.
                    if relays.contains_key(endpoint) && state.can_promote(endpoint) {
                        state.subscription_owned.insert(endpoint.clone());
                    }
                }
                state
                    .subscriptions
                    .entry(plan.subscription_id.clone())
                    .or_default()
                    .extend(plan.endpoints.iter().cloned());
            }
        }
        // Drop the account's undrained registration bucket along with its
        // subscriptions: a sign-out between a subscribe and the next sync's
        // drain would otherwise orphan the bucket, and a later reactivation
        // would OR-merge fresh registrations into the stale session's relays —
        // misstating the next `subscription_rebuild` audit row.
        self.registration_log.lock().await.remove(account_id);
        tracing::debug!(
            target: "transport_nostr_adapter::sdk_client",
            method = "unsubscribe_account",
            subscription_count = ids.len(),
            "unsubscribing SDK account subscriptions"
        );
        // Untrack each REQ only once its CLOSE went out. Removing every id up
        // front would orphan the not-yet-closed REQs if the caller is dropped
        // mid-sweep (a cancelled activation): still live on the relay, and
        // re-sent on every reconnect, with nothing left to close them.
        let mut failed = Vec::new();
        for id in ids {
            self.owed.forget(&id).await;
            if self.client.unsubscribe(&id).await.is_err() {
                failed.push(id);
                continue;
            }
            if !plans.iter().any(|plan| plan.subscription_id == id) {
                self.untrack_subscription(account_id, &id).await;
            }
            self.subscription_floors().close(&id);
        }
        if self.account_id.is_some() && plans.is_empty() {
            self.subscription_floors().close_all_except(&failed);
        }
        if failed.is_empty() {
            let mut tracked = self.account_subscriptions.write().await;
            if tracked.get(account_id).is_some_and(Vec::is_empty) {
                tracked.remove(account_id);
            }
            return Ok(());
        }
        Err(TransportAdapterError::Subscription(
            "unsubscribe account failed".to_owned(),
        ))
    }

    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        let request = NostrEventPublishRequest {
            endpoints: endpoints.to_vec(),
            event: event.clone(),
            required_acks,
        };
        self.publish_events(std::slice::from_ref(&request))
            .await
            .into_iter()
            .next()
            .expect("single-event batch returns one outcome")
    }

    async fn connect_for_publish(
        &self,
        endpoint: &TransportEndpoint,
    ) -> Result<(), TransportEndpointFailure> {
        let unreachable = || publish_connect_failure(endpoint.clone(), false);
        if self.validate_publish_context().await.is_err() {
            return Err(unreachable());
        }
        let Ok(relay) = RelayUrl::parse(endpoint.as_str()) else {
            return Err(unreachable());
        };
        // The same lease and bounded connect a publish takes, so the socket
        // the next publish to this relay uses is the one judged here. The
        // relay counts as reached only once that socket is connected.
        let deadline = tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT;
        let mut lease = ScopedPublishRelayLease::new(self.clone());
        let connected = async {
            lease.retain(&relay).await?;
            self.connect_publish_relay(relay.clone(), deadline).await?;
            self.await_publish_connection(&relay, deadline).await
        }
        .await;
        lease.release().await;
        connected.map_err(|failure| TransportEndpointFailure {
            endpoint: endpoint.clone(),
            ..failure
        })
    }

    async fn publish_event_for_account(
        &self,
        account_id: &MemberId,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        if self.require_account_context {
            let client = self.account_client(account_id).await.map_err(|_| {
                TransportAdapterError::Publish("account has no authentication context".to_owned())
            })?;
            return Box::pin(
                client
                    .expect("multi-account lookup returns a client")
                    .publish_event_for_account(account_id, endpoints, event, required_acks),
            )
            .await;
        }
        if self.account_id.as_ref() != Some(account_id) {
            return Err(TransportAdapterError::Publish(
                "publication account does not match authentication context".to_owned(),
            ));
        }
        self.publish_event(endpoints, event, required_acks).await
    }

    async fn publish_events_for_account(
        &self,
        account_id: &MemberId,
        requests: &[NostrEventPublishRequest],
    ) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
        self.publish_events_for_account_with_timings(account_id, requests)
            .await
            .outcomes
    }

    async fn publish_events_for_account_with_timings(
        &self,
        account_id: &MemberId,
        requests: &[NostrEventPublishRequest],
    ) -> NostrPublishBatch {
        let started_at = std::time::Instant::now();
        let client = if self.require_account_context {
            self.account_client(account_id).await.ok().flatten()
        } else if self.account_id.as_ref() == Some(account_id) {
            Some(self.clone())
        } else {
            None
        };
        match client {
            Some(client) => client.publish_events_with_timings(requests).await,
            None => NostrPublishBatch {
                outcomes: requests
                    .iter()
                    .map(|_| {
                        Err(TransportAdapterError::Publish(
                            "publication account has no matching authentication context".to_owned(),
                        ))
                    })
                    .collect(),
                request_durations: vec![started_at.elapsed(); requests.len()],
            },
        }
    }

    async fn publish_events(
        &self,
        requests: &[NostrEventPublishRequest],
    ) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
        self.publish_events_with_timings(requests).await.outcomes
    }

    async fn publish_events_with_timings(
        &self,
        requests: &[NostrEventPublishRequest],
    ) -> NostrPublishBatch {
        let batch_started_at = std::time::Instant::now();
        if self.validate_publish_context().await.is_err() {
            return NostrPublishBatch {
                outcomes: requests
                    .iter()
                    .map(|_| {
                        Err(TransportAdapterError::Publish(
                            "invalid publication account context".to_owned(),
                        ))
                    })
                    .collect(),
                request_durations: vec![batch_started_at.elapsed(); requests.len()],
            };
        }
        let mut prepared = Vec::with_capacity(requests.len());
        for request in requests {
            prepared.push(self.prepare_publish(request).await);
        }
        tracing::debug!(
            target: "transport_nostr_adapter::sdk_client",
            method = "publish_events",
            event_count = prepared.len(),
            "publishing SDK relay event batch"
        );
        if prepared.len() == 1 {
            let outcome = match prepared.pop().expect("one prepared publish") {
                Ok(request) => vec![self.publish_prepared_single(request).await],
                Err(error) => vec![Err(error)],
            };
            return NostrPublishBatch {
                request_durations: vec![batch_started_at.elapsed()],
                outcomes: outcome,
            };
        }
        self.publish_prepared_batch(prepared, batch_started_at)
            .await
    }
}

impl NostrSdkRelayHealth {
    fn record_status(&mut self, status: RelayStatus) {
        match status {
            RelayStatus::Initialized => self.initialized += 1,
            RelayStatus::Connecting => self.connecting += 1,
            RelayStatus::Connected => self.connected += 1,
            RelayStatus::Disconnected => self.disconnected += 1,
            RelayStatus::Idle => self.terminated += 1,
            RelayStatus::Banned => self.banned += 1,
            RelayStatus::Sleeping => self.sleeping += 1,
            RelayStatus::Shutdown => self.terminated += 1,
            _ => {}
        }
    }
}

/// Sign an account event with the same validation and tag conversion used by
/// SDK publication, so callers can reuse one exact signed event on many relays.
pub async fn sign_transport_event_for_publish(
    signer: Arc<dyn MarmotNostrSigner>,
    event: &NostrTransportEvent,
) -> Result<NostrTransportEvent, TransportAdapterError> {
    let signer = SdkSigner(signer);
    let signed = event_for_publish_with_signer(Some(&signer), event).await?;
    let signed = NostrTransportEvent::from_nostr_event(&signed)
        .map_err(|_| TransportAdapterError::Publish("invalid signed event".to_owned()))?;
    if !signed.id.eq_ignore_ascii_case(&event.id) || signed.pubkey != event.pubkey {
        return Err(TransportAdapterError::Publish(
            "signed event changed identity".to_owned(),
        ));
    }
    Ok(signed)
}

async fn event_for_publish_with_signer(
    signer: Option<&SdkSigner>,
    event: &NostrTransportEvent,
) -> Result<Event, TransportAdapterError> {
    if event.sig.is_some() {
        return event
            .to_verified_nostr_event()
            .map_err(|e| TransportAdapterError::Publish(format!("invalid signed event: {e}")));
    }

    // An unsigned kind-445 or kind-1059 must never fall through to the account
    // signer: both envelopes require a fresh per-event ephemeral key.
    if event.kind == KIND_MARMOT_GROUP_MESSAGE {
        return Err(TransportAdapterError::Publish(
            "refusing to sign unsigned kind-445 group event with the account identity: \
             kind-445 events must arrive pre-signed by the peeler's per-event ephemeral key"
                .to_owned(),
        ));
    }
    if event.kind == KIND_NIP59_GIFT_WRAP {
        return Err(TransportAdapterError::Publish(
            "refusing to sign unsigned kind-1059 gift-wrap event with the account identity: \
             kind-1059 events must arrive pre-signed by a fresh per-event ephemeral key"
                .to_owned(),
        ));
    }

    let signer = signer.ok_or_else(|| {
        TransportAdapterError::Publish("unsigned event requires an explicit account signer".into())
    })?;
    let kind = u16::try_from(event.kind)
        .map(Kind::from)
        .map_err(|_| TransportAdapterError::Publish(format!("unsupported kind {}", event.kind)))?;
    let tags = event
        .tags
        .iter()
        .map(|tag| nostr_tag_from_vec(tag))
        .collect::<Result<Vec<_>, _>>()?;
    EventBuilder::new(kind, event.content.clone())
        .tags(tags)
        .custom_created_at(NostrTimestamp::from_secs(event.created_at))
        .finalize_async(signer)
        .await
        // Signer text can carry relay URLs or remote detail, and this Display
        // reaches upper-layer logs.
        .map_err(|_| {
            TransportAdapterError::Publish(format!("sign event failed for kind {}", event.kind))
        })
}

fn parse_endpoints(
    endpoints: &[TransportEndpoint],
    context: &str,
) -> Result<Vec<RelayUrl>, TransportAdapterError> {
    endpoints
        .iter()
        .map(|endpoint| {
            // Neither the endpoint nor the parse error (which echoes its
            // input) may appear here: this Display reaches upper-layer logs.
            RelayUrl::parse(endpoint.as_str()).map_err(|_| {
                TransportAdapterError::Subscription(format!("{context}: invalid relay endpoint"))
            })
        })
        .collect()
}

fn member_id_to_pubkey(
    member_id: &MemberId,
    context: &str,
) -> Result<PublicKey, TransportAdapterError> {
    PublicKey::from_slice(member_id.as_slice()).map_err(|e| {
        TransportAdapterError::Subscription(format!(
            "{context}: member id is not a Nostr pubkey: {e}"
        ))
    })
}

fn nostr_tag_from_vec(values: &[String]) -> Result<Tag, TransportAdapterError> {
    let Some(kind) = values.first() else {
        return Err(TransportAdapterError::Publish(
            "cannot publish Nostr event with empty tag".into(),
        ));
    };
    Ok(Tag::custom(kind.clone(), values.iter().skip(1).cloned()))
}

trait PushUnique<T> {
    fn push_unique(&mut self, value: T);
}

impl<T: PartialEq> PushUnique<T> for Vec<T> {
    fn push_unique(&mut self, value: T) {
        if !self.contains(&value) {
            self.push(value);
        }
    }
}

/// Fold one subscribe attempt's per-endpoint outcomes into one account's
/// registration bucket.
///
/// A relay counts as registered for that account's rebuild if it acknowledged
/// *any* of the account's subscriptions (monotonic OR), so a group subscription
/// that lands on a relay after a transient inbox miss still marks that relay
/// accepted for the rebuild as a whole. Kept as a free function operating on a
/// single account's bucket so the merge is unit-testable without a live relay
/// pool.
fn merge_registration_log(
    log: &mut HashMap<RelayUrl, bool>,
    outcomes: impl IntoIterator<Item = (RelayUrl, bool)>,
) {
    for (relay, accepted) in outcomes {
        let entry = log.entry(relay).or_insert(false);
        *entry = *entry || accepted;
    }
}

/// A relay ACK with the NIP-01 `duplicate:` machine prefix reports that the
/// exact event is already held; an `OK:false` duplicate remains idempotent
/// publication success under the existing admission policy.
fn relay_duplicate_acknowledgement(relay_message: &str) -> bool {
    matches!(
        nostr::message::MachineReadablePrefix::parse(relay_message),
        Some(nostr::message::MachineReadablePrefix::Duplicate)
    )
}

fn typed_relay_ack_kind(status: Option<&EventSendStatus>) -> Option<TransportEndpointAckKind> {
    let EventSendStatus::Ack(ack) = status? else {
        return None;
    };
    Some(
        if ack.message().is_some_and(relay_duplicate_acknowledgement) {
            TransportEndpointAckKind::Duplicate
        } else {
            TransportEndpointAckKind::Affirmative
        },
    )
}

fn relay_endpoint_publish_accepted(success: bool, failure_reason: Option<&str>) -> bool {
    success || failure_reason.is_some_and(relay_duplicate_acknowledgement)
}

fn append_missing_publish_failures(
    failed: &mut Vec<TransportEndpointFailure>,
    accepted: &[TransportEndpointReceipt],
    attempted: &[TransportEndpoint],
) {
    for endpoint in attempted {
        if accepted.iter().any(|receipt| &receipt.endpoint == endpoint)
            || failed.iter().any(|failure| &failure.endpoint == endpoint)
        {
            continue;
        }
        failed.push(ambiguous_publish_failure(
            endpoint.clone(),
            "publish acknowledgement unknown",
        ));
    }
}

/// strfry's answer to a NEG-OPEN past its per-connection session cap. It is a
/// NOTICE, not NEG-ERR, and names no session.
const NEG_CAP_NOTICE: &str = "too many concurrent neg requests";

/// What a NIP-77 sync's relay notifications showed.
#[derive(Default)]
struct NegWatch {
    cap_notice: bool,
    /// A NEG-MSG or missed notifications mean a NEG-ERR may not refuse the
    /// NEG-OPEN. An answer to a concurrent session errs in the same direction.
    answered: bool,
    /// The connection the NEG-OPEN went out on has ended.
    disconnected: bool,
}

impl NegWatch {
    /// `connection` is the attempt the comparison began on, and `current` the
    /// one its relay is connected on now.
    fn observe(
        &mut self,
        update: NotificationUpdate<RelayNotification>,
        connection: usize,
        current: impl FnOnce() -> Option<usize>,
    ) {
        let NotificationUpdate::Notification(notification) = update else {
            // A reply, or the end of the connection, may have gone unseen.
            self.answered = true;
            self.disconnected |= current() != Some(connection);
            return;
        };
        // The receiver is older than the connection, so a status can predate it:
        // a reconnect's own `Connecting`. The relay's state tells.
        if matches!(
            &notification,
            RelayNotification::RelayStatus { status } if *status != RelayStatus::Connected
        ) {
            self.disconnected |= current() != Some(connection);
        }
        self.cap_notice |= is_neg_cap_notice(&notification);
        self.answered |= matches!(
            &notification,
            RelayNotification::Message { message }
                if matches!(message.as_ref(), RelayMessage::NegMsg { .. })
        );
    }

    fn timeout(&self) -> NegFailure {
        if self.cap_notice {
            NegFailure::Closed(ClosedReason(Some(
                TransportEndpointRejectionCategory::RateLimited,
            )))
        } else {
            NegFailure::Unreachable(UnreachableKind::TimedOut)
        }
    }

    /// The failure of a comparison whose connection is gone. What the relay
    /// said before that still counts: an answer, or the NOTICE that refused
    /// the NEG-OPEN.
    fn hung_up(&self) -> NegFailure {
        if self.answered {
            NegFailure::Unreachable(UnreachableKind::Disconnected)
        } else if self.cap_notice {
            self.timeout()
        } else {
            NegFailure::HungUp
        }
    }
}

/// Wait while `relay` is opening its connection, no longer than `limit`.
/// Returns at once for a relay in any other state.
pub(crate) async fn while_connecting(relay: &Relay, limit: Duration) {
    // Subscribe before reading the status, so no change is missed.
    let mut updates = crate::with_gaps(relay.notifications());
    let _ = timeout(limit, async {
        while relay.status() == RelayStatus::Connecting && updates.next().await.is_some() {}
    })
    .await;
}

/// How long a NIP-77 comparison may take.
#[derive(Clone, Copy)]
pub(crate) struct NegBounds {
    /// The wait for one of the endpoint's comparison credits.
    pub(crate) credit: tokio::time::Instant,
    /// The whole comparison, that wait included.
    pub(crate) exchange: tokio::time::Instant,
}

/// Run one endpoint's comparison, watching the relay for what nostr-sdk does
/// not act on before the first reply: the negentropy-cap NOTICE, and the end
/// of the connection. It waits out its first-reply timeout after either.
///
/// The NOTICE carries no session id, so it only explains a sync that then
/// fails for want of a first reply; a sync that succeeds was not the one
/// refused. The end of the connection ends the comparison at once: its
/// session went with it. What the relay said first still names the failure
/// ([`NegWatch::hung_up`]). A relay that is not connected is not asked at all,
/// since the SDK would hold the NEG-OPEN for its next connection (mdk#4966).
/// Not having been asked, it refused nothing.
async fn sync_watching_neg_cap(
    relay: &Relay,
    filter: Filter,
    items: Vec<(EventId, NostrTimestamp)>,
    options: SyncOptions,
    credits: Arc<Semaphore>,
    bounds: NegBounds,
) -> Result<nostr_sdk::relay::SyncSummary, NegFailure> {
    if current_connection(relay).is_none() {
        return Err(NegFailure::Unreachable(UnreachableKind::Disconnected));
    }
    // The relay may have left during the wait.
    let waited_too_long = || {
        NegFailure::Unreachable(match current_connection(relay) {
            Some(_) => UnreachableKind::TimedOut,
            None => UnreachableKind::Disconnected,
        })
    };
    let _permit = timeout_at(bounds.credit, credits.acquire_owned())
        .await
        .map_err(|_| waited_too_long())?
        .map_err(|_| NegFailure::Local)?;
    if tokio::time::Instant::now() >= bounds.credit {
        return Err(waited_too_long());
    }
    // Declare the SDK future after the permit: on cancellation it drops first,
    // spawning SyncCleanup's async close task before releasing the credit.
    // The SDK exposes no completion handle for that task; unlike success, this
    // does not guarantee NEG-CLOSE reaches the socket queue before credit reuse.
    // Subscribe before the NEG-OPEN goes out, so the answer cannot be missed,
    // and before reading the connection, so its end cannot be either.
    let mut notifications = crate::with_gaps(relay.notifications());
    let Some(connection) = current_connection(relay) else {
        return Err(NegFailure::Unreachable(UnreachableKind::Disconnected));
    };
    let sync = relay.sync(filter).items(items).opts(options).into_future();
    tokio::pin!(sync);
    // Bound the whole comparison, not just each wait for a reply: a relay that
    // keeps sending non-converging NEG-MSG frames resets the SDK's
    // `idle_timeout` on every round and would otherwise hold the permit forever.
    let deadline_sleep = tokio::time::sleep_until(bounds.exchange);
    tokio::pin!(deadline_sleep);
    let mut watch = NegWatch::default();
    let current = || current_connection(relay);
    // The sync first: an answer the relay sent before it hung up still counts.
    let result = loop {
        tokio::select! {
            biased;
            result = &mut sync => break Ok(result),
            () = &mut deadline_sleep => break Err(()),
            update = notifications.next() => match update {
                Some(update) => watch.observe(update, connection, current),
                // The SDK ends the stream of a relay it shut down or banned.
                None => watch.disconnected = true,
            },
        }
        if watch.disconnected {
            break Err(());
        }
    };
    // The failure and a message already queued can be ready in the same wake.
    if !matches!(result, Ok(Ok(_))) {
        while let Some(Some(update)) = futures::FutureExt::now_or_never(notifications.next()) {
            watch.observe(update, connection, current);
        }
    }
    match result {
        Ok(Ok(summary)) => Ok(summary),
        Err(()) if watch.disconnected => Err(watch.hung_up()),
        Err(()) => Err(watch.timeout()),
        Ok(Err(error)) => Err(match error.kind() {
            SdkErrorKind::Timeout if watch.disconnected => watch.hung_up(),
            SdkErrorKind::Timeout => watch.timeout(),
            SdkErrorKind::Rejected => {
                let reason = ClosedReason::from_message(&error.to_string());
                if watch.answered {
                    NegFailure::Closed(reason)
                } else {
                    NegFailure::Declined(reason)
                }
            }
            // A malformed exchange proves nothing about support for NIP-77.
            SdkErrorKind::Protocol => NegFailure::Inconclusive,
            SdkErrorKind::Unsupported => NegFailure::Unproven,
            SdkErrorKind::State => watch.hung_up(),
            _ => NegFailure::Local,
        }),
    }
}

/// The time-sliced sweep's and comparison driver's per-endpoint NEG credit, so
/// concurrent comparisons never exceed a relay's NEG cap together.
pub(crate) fn sweep_neg_credit(
    client: &NostrSdkRelayClient,
    endpoint: &RelayUrl,
) -> Arc<Semaphore> {
    let mut credits = client
        .neg_credits
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(credit) = credits.get(endpoint) {
        return credit.clone();
    }
    let credit = Arc::new(Semaphore::new(SDK_NEG_CONCURRENT_SESSIONS));
    credits.insert(endpoint.clone(), credit.clone());
    credit
}

/// The client's finite requests, when it was built with them.
pub(crate) fn sweep_finite_requests(client: &NostrSdkRelayClient) -> Option<FiniteRequests> {
    client.finite_requests.clone()
}

/// What a dry-run NIP-77 comparison found.
pub(crate) struct NegCompared {
    /// Ids the relay holds for the filter that the local set lacks.
    pub(crate) remote: HashSet<EventId>,
    /// How many items the relay's set for the filter held, as far as the
    /// filter's limit.
    pub(crate) relay_set: usize,
}

/// A dry-run NIP-77 comparison of `filter` against `items`, the local set.
/// The time-sliced sweep passes no items for one second, so every id the
/// relay holds comes back; the recovery runner's comparisons pass what the
/// account holds.
pub(crate) async fn neg_sync_dry_run(
    relay: &Relay,
    filter: Filter,
    items: Vec<(EventId, NostrTimestamp)>,
    options: SyncOptions,
    credits: Arc<Semaphore>,
    bounds: NegBounds,
) -> Result<NegCompared, NegFailure> {
    let local = items.len();
    let summary = sync_watching_neg_cap(relay, filter, items, options, credits, bounds).await?;
    // Every relay item matches a local one or is missing locally.
    Ok(NegCompared {
        relay_set: local.saturating_sub(summary.local.len()) + summary.remote.len(),
        remote: summary.remote,
    })
}

fn is_neg_cap_notice(notification: &nostr_sdk::relay::RelayNotification) -> bool {
    matches!(
        notification,
        nostr_sdk::relay::RelayNotification::Message { message }
            if matches!(
                message.as_ref(),
                RelayMessage::Notice(notice)
                    if notice.to_ascii_lowercase().contains(NEG_CAP_NOTICE)
            )
    )
}

fn map_relay_rejection_category(
    prefix: nostr::message::MachineReadablePrefix,
) -> TransportEndpointRejectionCategory {
    use nostr::message::MachineReadablePrefix as Prefix;
    match prefix {
        Prefix::Duplicate => TransportEndpointRejectionCategory::Duplicate,
        Prefix::Pow => TransportEndpointRejectionCategory::Pow,
        Prefix::Blocked => TransportEndpointRejectionCategory::Blocked,
        Prefix::RateLimited => TransportEndpointRejectionCategory::RateLimited,
        Prefix::Invalid => TransportEndpointRejectionCategory::Invalid,
        Prefix::Error => TransportEndpointRejectionCategory::Error,
        Prefix::Unsupported => TransportEndpointRejectionCategory::Unsupported,
        Prefix::AuthRequired => TransportEndpointRejectionCategory::AuthRequired,
        Prefix::Restricted => TransportEndpointRejectionCategory::Restricted,
        Prefix::Custom(_) => TransportEndpointRejectionCategory::Error,
    }
}

/// Classify a relay's `CLOSED` the way nostr-sdk settles that one REQ: it keeps
/// a `rate-limited:` REQ, and an `auth-required:` one when the client has an
/// authenticator, to send again later; it drops everything else.
///
/// Decided from this message alone, never from the SDK's registry, which a
/// later re-send and close of the same id may already have changed by the time
/// a queued notification is handled. `authenticator` is `None` when unknown;
/// that keeps an `auth-required:` close pending, so it never settles coverage
/// the relay may still serve after AUTH.
pub fn sdk_subscription_refusal(reason: &str, authenticator: Option<bool>) -> SubscriptionRefusal {
    let category = ClosedReason::from_message(reason).0;
    let kept = match category {
        Some(TransportEndpointRejectionCategory::RateLimited) => true,
        Some(TransportEndpointRejectionCategory::AuthRequired) => authenticator.unwrap_or(true),
        _ => false,
    };
    SubscriptionRefusal {
        category,
        disposition: if kept {
            SubscriptionRefusalDisposition::Pending
        } else {
            SubscriptionRefusalDisposition::Dropped
        },
    }
}

/// Extract the required NIP-13 proof-of-work difficulty from a relay's
/// `pow:` NIP-20 refusal message when stated unambiguously. Returns `None`
/// when the relay omits a difficulty number or the number is ambiguous, so
/// callers fall back to a bounded difficulty ladder.
fn parse_pow_required_difficulty(relay_message: &str) -> Option<u8> {
    let body = relay_message
        .split_once(':')
        .map(|(_, rest)| rest.trim())
        .unwrap_or("");
    if body.is_empty() {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    for marker in [
        "less than",
        "at least",
        "below",
        "minimum",
        "min ",
        "needs",
        "need",
        "requires",
        "require",
        "expected",
        "want",
        "<",
    ] {
        if let Some((_, after)) = lower.split_once(marker)
            && let Some(value) = difficulty_numbers(after).next()
        {
            return Some(value);
        }
    }
    for marker in ["required", "needed"] {
        if let Some((before, _)) = lower.split_once(marker)
            && let Some(value) = difficulty_numbers(before).last()
        {
            return Some(value);
        }
    }
    None
}

fn difficulty_numbers(text: &str) -> impl Iterator<Item = u8> + '_ {
    text.split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|token| {
            let value = token.parse::<u16>().ok()?;
            (1..=256).contains(&value).then_some(value.min(255) as u8)
        })
}

fn relay_rejection_endpoint_failure(
    endpoint: TransportEndpoint,
    relay_message: &str,
) -> TransportEndpointFailure {
    if let Some(prefix) = nostr::message::MachineReadablePrefix::parse(relay_message) {
        // Source-verified strfry OK:false grammar, not a generic Invalid
        // substring heuristic. The count is ignored: measure our own Event.
        let category = if relay_message
            .strip_prefix("invalid: event too large: ")
            .is_some_and(|count| !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()))
        {
            TransportEndpointRejectionCategory::TooLarge
        } else {
            map_relay_rejection_category(prefix)
        };
        // nostr-sdk also uses the generic `error:` prefix for local SDK/send
        // failures. Without a typed SDK distinction, that prefix is not proof
        // of a relay-level OK:false rejection and must remain conservative.
        let kind = match category {
            TransportEndpointRejectionCategory::Error => {
                TransportEndpointFailureKind::PossiblyExposed
            }
            TransportEndpointRejectionCategory::RateLimited
            | TransportEndpointRejectionCategory::AuthRequired => {
                TransportEndpointFailureKind::RetryableUnavailable
            }
            TransportEndpointRejectionCategory::Duplicate
            | TransportEndpointRejectionCategory::Pow
            | TransportEndpointRejectionCategory::Blocked
            | TransportEndpointRejectionCategory::Invalid
            | TransportEndpointRejectionCategory::Unsupported
            | TransportEndpointRejectionCategory::Restricted
            | TransportEndpointRejectionCategory::TooLarge => {
                TransportEndpointFailureKind::TerminalRejected
            }
        };
        let reason = if kind == TransportEndpointFailureKind::PossiblyExposed {
            "publish acknowledgement unknown (error)".to_owned()
        } else {
            format!("relay rejected event ({})", category.as_str())
        };
        let required_pow_difficulty = if category == TransportEndpointRejectionCategory::Pow {
            parse_pow_required_difficulty(relay_message)
        } else {
            None
        };
        return TransportEndpointFailure {
            pre_send: false,
            size_class: None,
            required_pow_difficulty,
            endpoint,
            reason,
            kind,
            rejection_category: Some(category),
        };
    }
    // `nostr-sdk` uses the same `output.failed` map for a relay's NIP-20
    // rejection and for local socket/pool failures such as a disconnected
    // relay. Only a machine-readable prefix proves the former. Treat an
    // unclassified value as ambiguous transport failure so upper layers keep
    // the durable send queued and retry it after connectivity returns. Keep
    // the SDK string out of the reason: it can contain relay URLs.
    ambiguous_publish_failure(endpoint, "publish acknowledgement unknown")
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures dial local relays directly"
)]
mod tests {
    fn spawn_test_forwarder(
        sdk: &NostrSdkRelayClient,
        adapter: NostrTransportAdapter,
    ) -> JoinHandle<()> {
        let mut notifications = sdk.notifications();
        let classifier = sdk.clone();
        tokio::spawn(async move {
            while let Some(update) = notifications.next().await {
                match update {
                    NotificationUpdate::Notification(NostrSdkNotification::Shutdown) => break,
                    NotificationUpdate::Notification(notification) => {
                        if matches!(
                            &notification,
                            NostrSdkNotification::Payload {
                                notification: ClientNotification::Event { .. },
                                ..
                            }
                        ) {
                            continue;
                        }
                        if dispatch_sdk_replay(
                            notification,
                            &adapter,
                            classifier.account_id.as_ref(),
                            &|reason: &str| classifier.subscription_refusal(reason),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    NotificationUpdate::Lagged { .. } => break,
                }
            }
        })
    }

    use super::*;
    use crate::group_receive::{open_ingress, receive_group};
    use crate::{NostrKeyPackagePublication, ReplayBatchTake, SubscriptionAttempt};
    use cgka_traits::engine::KeyPackage;
    use cgka_traits::{Timestamp, TransportAdapter};
    use futures::future::BoxFuture as BoxedFuture;
    use futures::{SinkExt, StreamExt};
    use nostr_gossip::error::Error as GossipError;
    use nostr_gossip::{
        BestRelaySelection, GossipAllowedRelays, GossipListKind, GossipPublicKeyStatus,
        OutdatedPublicKey,
    };
    use nostr_sdk::local_relay::MockRelay;
    use nostr_sdk::prelude::{
        DatabaseEventStatus, EventBuilder, FinalizeEvent, Keys, Kind, NostrDatabase, Tag,
    };
    use std::collections::BTreeSet;
    use std::num::NonZeroUsize;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio::time::{Duration, advance, timeout};
    use transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE;

    /// Whether a group message is ready for the account now.
    async fn group_message_ready(adapter: &NostrTransportAdapter, account: &MemberId) -> bool {
        let mut ingress = open_ingress(adapter, account).await;
        matches!(
            ingress.take_batch(None).await,
            ReplayBatchTake::Ready(batch) if batch.delivery().is_some()
        )
    }

    async fn registered_account() -> (NostrSdkRelayClient, MemberId, NostrSdkRelayClient) {
        let root = NostrSdkRelayClient::multi_account();
        let keys = Keys::generate();
        let account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
        let account = root
            .register_account(account_id.clone(), Arc::new(keys))
            .await
            .unwrap();
        (root, account_id, account)
    }

    async fn mock_endpoint() -> (MockRelay, TransportEndpoint) {
        let relay = MockRelay::run().await.unwrap();
        let endpoint = TransportEndpoint(relay.url().await.to_string());
        (relay, endpoint)
    }

    async fn activate_inbox(
        adapter: &NostrTransportAdapter,
        account_id: MemberId,
        endpoint: TransportEndpoint,
    ) {
        adapter
            .activate_account(crate::TransportAccountActivation {
                account_id,
                inbox_endpoints: vec![endpoint],
                group_subscriptions: Vec::new(),
                since: None,
            })
            .await
            .unwrap();
    }

    fn inbox_subscription(
        account_id: MemberId,
        endpoint: TransportEndpoint,
        since: Option<Timestamp>,
        attempt: SubscriptionAttempt,
    ) -> NostrSubscription {
        NostrSubscription::AccountInbox {
            account_id,
            endpoints: vec![endpoint],
            since,
            attempt,
        }
    }

    async fn listen() -> (TcpListener, TransportEndpoint) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        (listener, endpoint)
    }

    fn json_frame(message: tokio_tungstenite::tungstenite::Message) -> Option<serde_json::Value> {
        serde_json::from_str(&message.into_text().ok()?).ok()
    }

    #[tokio::test]
    async fn invalid_account_contexts_reject_before_publication_io() {
        let root = NostrSdkRelayClient::multi_account();
        let author = Keys::generate();
        let other = Keys::generate();
        let account_id = MemberId::new(author.public_key().to_bytes().to_vec());
        let other_id = MemberId::new(other.public_key().to_bytes().to_vec());
        let signer: Arc<dyn MarmotNostrSigner> = Arc::new(author.clone());
        let wrong = NostrSdkRelayClient::with_account_signer(
            Client::default(),
            account_id.clone(),
            Arc::new(other.clone()),
        );
        let non_root = wrong
            .register_account(account_id.clone(), signer.clone())
            .await;
        assert!(
            matches!(non_root, Err(TransportAdapterError::Subscription(ref reason))
            if reason == "account registration requires a multi-account client")
        );
        let mismatch = root
            .register_account(account_id.clone(), Arc::new(other))
            .await;
        assert!(
            matches!(mismatch, Err(TransportAdapterError::Subscription(ref reason))
            if reason == "account signer does not match account identity")
        );
        let account = root
            .register_account(account_id.clone(), signer.clone())
            .await
            .unwrap();
        let changed = root
            .register_account(account_id.clone(), Arc::new(author))
            .await;
        assert!(
            matches!(changed, Err(TransportAdapterError::Subscription(ref reason))
            if reason == "account signer changed without removing prior context")
        );

        let (listener, endpoint) = listen().await;
        let requests = (0..2)
            .map(|_| group_publish_request(endpoint.clone()))
            .collect::<Vec<_>>();
        for client in [&root, &wrong] {
            let batch = client.publish_events_with_timings(&requests).await;
            assert_eq!(batch.outcomes.len(), requests.len());
            assert_eq!(batch.request_durations.len(), requests.len());
            for result in batch.outcomes {
                assert!(
                    matches!(result, Err(TransportAdapterError::Publish(ref reason))
                    if reason == "invalid publication account context")
                );
            }
        }
        for client in [&root, &account] {
            let batch = client
                .publish_events_for_account_with_timings(&other_id, &requests)
                .await;
            assert_eq!(batch.outcomes.len(), requests.len());
            assert_eq!(batch.request_durations.len(), requests.len());
            for result in batch.outcomes {
                assert!(
                    matches!(result, Err(TransportAdapterError::Publish(ref reason))
                    if reason == "publication account has no matching authentication context")
                );
            }
        }
        for (client, expected) in [
            (&root, "account has no authentication context"),
            (&account, "account context does not match requested account"),
        ] {
            let result = client
                .subscribe(inbox_subscription(
                    other_id.clone(),
                    endpoint.clone(),
                    Some(Timestamp(1)),
                    SubscriptionAttempt::INITIAL,
                ))
                .await;
            assert!(
                matches!(result, Err(TransportAdapterError::Subscription(ref reason)) if reason == expected)
            );
        }
        let unknown = root
            .publish_event_for_account(
                &other_id,
                std::slice::from_ref(&endpoint),
                &requests[0].event,
                1,
            )
            .await;
        assert!(
            matches!(unknown, Err(TransportAdapterError::Publish(ref reason))
            if reason == "account has no authentication context")
        );
        let mismatched = account
            .publish_event_for_account(
                &other_id,
                std::slice::from_ref(&endpoint),
                &requests[0].event,
                1,
            )
            .await;
        assert!(
            matches!(mismatched, Err(TransportAdapterError::Publish(ref reason))
            if reason == "publication account does not match authentication context")
        );
        for client in [&root, &wrong, &account] {
            assert!(client.client().relays().await.is_empty());
        }
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "invalid contexts must never dial the requested endpoint"
        );
        root.shutdown_accounts().await;
        root.shutdown().await;
        wrong.shutdown().await;
    }

    #[test]
    fn notification_loss_floor_is_the_lowest_live_or_closed_since() {
        use NostrNotificationLossFloor::{Since, Unbounded};
        let id = |name: &str| SubscriptionId::new(name);
        let req = |since| RequestFloor {
            since,
            routes: None,
        };
        let mut floors = SubscriptionFloors::default();
        assert_eq!(
            floors.loss_bounds().floor,
            Unbounded,
            "no REQ evidence is not a bound"
        );

        assert_eq!(floors.open(&id("inbox"), req(Some(500))), None);
        floors.open(&id("group"), req(Some(300)));
        assert_eq!(floors.loss_bounds().floor, Since(300));

        // A closed REQ's frames can still arrive however long ago it closed,
        // so its floor stays after later REQs open above it.
        floors.close(&id("group"));
        floors.open(&id("group"), req(Some(800)));
        floors.open(&id("other"), req(Some(900)));
        assert_eq!(floors.loss_bounds().floor, Since(300), "a lower closed REQ");

        // A REQ replaced under its id keeps its earlier filter's floor too.
        let mut replaced = SubscriptionFloors::default();
        replaced.open(&id("inbox"), req(Some(500)));
        assert_eq!(
            replaced.open(&id("inbox"), req(Some(900))),
            Some(req(Some(500)))
        );
        assert_eq!(replaced.loss_bounds().floor, Since(500));

        // A failed REQ may have reached a relay; the one it would have
        // replaced is still live.
        let mut failed = SubscriptionFloors::default();
        failed.open(&id("inbox"), req(Some(900)));
        let previous = failed.open(&id("inbox"), req(Some(700)));
        failed.abandon(&id("inbox"), previous);
        assert_eq!(failed.live.get(&id("inbox")), Some(&req(Some(900))));
        assert_eq!(failed.loss_bounds().floor, Since(700));

        // Account teardown retires everything but a REQ whose CLOSE failed.
        let mut teardown = SubscriptionFloors::default();
        teardown.open(&id("kept"), req(Some(950)));
        teardown.open(&id("orphan"), req(Some(100)));
        teardown.close_all_except(&[id("kept")]);
        assert_eq!(teardown.live.keys().collect::<Vec<_>>(), [&id("kept")]);
        teardown.close(&id("kept"));
        assert_eq!(teardown.loss_bounds().floor, Since(100));

        // An old unfloored REQ that closed while a floored one stays live
        // leaves every later lag on its context unbounded: however long ago
        // it closed, its frames may still be buffered or on their way.
        let mut unfloored = SubscriptionFloors::default();
        unfloored.open(&id("maintenance"), req(None));
        unfloored.open(&id("group"), req(Some(900)));
        unfloored.close(&id("maintenance"));
        unfloored.open(&id("inbox"), req(Some(950)));
        assert_eq!(unfloored.loss_bounds().floor, Unbounded);
        let fresh = unfloored.open(&id("fresh"), req(Some(50)));
        unfloored.abandon(&id("fresh"), fresh);
        assert!(!unfloored.live.contains_key(&id("fresh")));
        assert_eq!(unfloored.retired, Some(Unbounded), "no floor raises it");
    }

    #[test]
    fn notification_loss_routes_are_each_routes_lowest_since() {
        use NostrNotificationLossFloor::{Since, Unbounded};
        let id = |name: &str| SubscriptionId::new(name);
        let group = |byte: u8| DeliveryRoute::Group([byte; 32]);
        let req = |since, routes: &[DeliveryRoute]| RequestFloor {
            since,
            routes: Some(routes.to_vec()),
        };
        let mut floors = SubscriptionFloors::default();
        assert_eq!(floors.loss_bounds().routes, None, "no REQ evidence");
        floors.open(&id("inbox"), req(Some(500), &[DeliveryRoute::Inbox]));
        floors.open(&id("batch"), req(Some(300), &[group(1), group(2)]));
        floors.open(&id("group"), req(Some(800), &[group(3)]));
        assert_eq!(
            floors.loss_bounds(),
            NostrNotificationLossBounds {
                floor: Since(300),
                routes: Some(BTreeMap::from([
                    (DeliveryRoute::Inbox, 500),
                    (group(1), 300),
                    (group(2), 300),
                    (group(3), 800),
                ])),
            }
        );

        // A closed or replaced REQ keeps each of its routes' floors; a route
        // only a later REQ selects starts at that REQ's.
        floors.close(&id("group"));
        floors.open(&id("group"), req(Some(950), &[group(3)]));
        floors.open(&id("batch"), req(Some(900), &[group(2), group(4)]));
        let routes = floors.loss_bounds().routes.unwrap();
        assert_eq!(routes.get(&group(1)), Some(&300));
        assert_eq!(routes.get(&group(2)), Some(&300));
        assert_eq!(routes.get(&group(3)), Some(&800));
        assert_eq!(routes.get(&group(4)), Some(&900));

        // A failed REQ may have reached a relay: its routes keep its floor.
        let previous = floors.open(&id("late"), req(Some(100), &[group(5)]));
        floors.abandon(&id("late"), previous);
        assert_eq!(
            floors.loss_bounds().routes.unwrap().get(&group(5)),
            Some(&100)
        );

        // A REQ with unknown routes, live or closed, leaves every route
        // owing from the floor.
        let mut unknown = SubscriptionFloors::default();
        unknown.open(&id("inbox"), req(Some(500), &[DeliveryRoute::Inbox]));
        unknown.open(
            &id("odd"),
            RequestFloor {
                since: Some(700),
                routes: None,
            },
        );
        assert_eq!(unknown.loss_bounds().floor, Since(500));
        assert_eq!(unknown.loss_bounds().routes, None);
        unknown.close(&id("odd"));
        unknown.open(&id("group"), req(Some(900), &[group(1)]));
        assert_eq!(unknown.loss_bounds().routes, None, "for the context's life");

        // An unfloored REQ bounds no route.
        let mut unfloored = SubscriptionFloors::default();
        unfloored.open(&id("maintenance"), req(None, &[group(1)]));
        unfloored.open(&id("inbox"), req(Some(500), &[DeliveryRoute::Inbox]));
        assert_eq!(
            unfloored.loss_bounds(),
            NostrNotificationLossBounds::account_wide(Unbounded)
        );
        unfloored.close(&id("maintenance"));
        assert_eq!(unfloored.loss_bounds().routes, None);

        // Past the route cap the routes are unknown, live or closed.
        let many = (0..=MAX_DELIVERY_LOSS_ROUTES)
            .map(|index| {
                let mut route = [0_u8; 32];
                route[..8].copy_from_slice(&(index as u64).to_be_bytes());
                DeliveryRoute::Group(route)
            })
            .collect::<Vec<_>>();
        let mut wide = SubscriptionFloors::default();
        wide.open(&id("all"), req(Some(500), &many));
        assert_eq!(wide.loss_bounds().routes, None);
        wide.close(&id("all"));
        assert!(wide.retired_routes_unknown);
        assert_eq!(wide.loss_bounds().routes, None);
        let mut within = SubscriptionFloors::default();
        within.open(&id("all"), req(Some(500), &many[1..]));
        assert_eq!(
            within.loss_bounds().routes.map(|routes| routes.len()),
            Some(MAX_DELIVERY_LOSS_ROUTES)
        );
    }

    #[tokio::test]
    async fn account_context_records_req_floors_from_subscribe_to_teardown() {
        use NostrNotificationLossFloor::{Since, Unbounded};
        let relay = MockRelay::run().await.unwrap();
        let endpoints = vec![TransportEndpoint(relay.url().await.to_string())];
        let (root, account_id, account) = registered_account().await;
        let attempt = SubscriptionAttempt::INITIAL.next();
        let group_id = cgka_traits::GroupId::new(vec![0xC3; 16]);
        let group = |since| NostrSubscription::Group {
            account_id: account_id.clone(),
            group_id: group_id.clone(),
            transport_group_id: vec![0xD4; 32],
            endpoints: endpoints.clone(),
            since,
            attempt,
        };
        assert_eq!(account.notification_loss_floor(), Unbounded);

        root.subscribe(NostrSubscription::AccountInbox {
            account_id: account_id.clone(),
            endpoints: endpoints.clone(),
            since: Some(Timestamp(2_000)),
            attempt,
        })
        .await
        .unwrap();
        root.subscribe(group(Some(Timestamp(1_000)))).await.unwrap();
        assert_eq!(account.notification_loss_floor(), Since(1_000));
        assert_eq!(
            account
                .notification_loss_floor_for_account(&account_id)
                .await,
            Since(1_000)
        );
        assert_eq!(
            account
                .notification_loss_floor_for_account(&MemberId::new(vec![0xEE; 32]))
                .await,
            Unbounded,
            "a direct immutable context must not expose its floor as another account's"
        );
        let routes = BTreeMap::from([
            (DeliveryRoute::Inbox, 2_000),
            (DeliveryRoute::Group([0xD4; 32]), 1_000),
        ]);
        assert_eq!(
            account.notification_loss_bounds().routes.as_ref(),
            Some(&routes)
        );
        assert_eq!(
            root.notification_loss_floor_for_account(&account_id).await,
            Since(1_000)
        );
        assert_eq!(
            root.notification_loss_floor_for_account(&MemberId::new(vec![0xEE; 32]))
                .await,
            Unbounded
        );
        assert_eq!(
            root.notification_loss_floor(),
            Unbounded,
            "a multi-account root cannot attribute its receiver's loss"
        );

        // Group sync rebuilds a removed REQ without its `since`; its floor is
        // found by id, and it keeps counting once the REQ is closed.
        root.unsubscribe(group(None)).await.unwrap();
        assert_eq!(account.notification_loss_floor(), Since(1_000));
        root.unsubscribe_account(&account_id, &[]).await.unwrap();
        assert!(account.subscription_floors().live.is_empty());
        assert_eq!(
            account.notification_loss_floor(),
            Since(1_000),
            "closed REQs keep counting for the context's life"
        );
        assert_eq!(
            account.notification_loss_bounds().routes.as_ref(),
            Some(&routes)
        );

        // A subscribe that fails after its floor was recorded keeps it: the
        // REQ may have reached a relay.
        account.client().shutdown().await;
        let failed = root
            .subscribe(NostrSubscription::AccountInbox {
                account_id: account_id.clone(),
                endpoints: vec![TransportEndpoint("wss://unreachable.example".into())],
                since: Some(Timestamp(50)),
                attempt: attempt.next(),
            })
            .await;
        assert!(failed.is_err());
        assert!(account.subscription_floors().live.is_empty());
        assert_eq!(account.notification_loss_floor(), Since(50));
        assert_eq!(
            account
                .notification_loss_bounds()
                .routes
                .and_then(|routes| routes.get(&DeliveryRoute::Inbox).copied()),
            Some(50)
        );
        root.shutdown_accounts().await;
    }

    enum ReplayWireCmd {
        Send(serde_json::Value),
        Disconnect,
    }

    enum FirstHandshake {
        Accept,
        Reject,
    }

    struct ReplayWire {
        endpoint: TransportEndpoint,
        sender: mpsc::Sender<ReplayWireCmd>,
        received: mpsc::Receiver<serde_json::Value>,
        server: JoinHandle<()>,
    }

    impl Drop for ReplayWire {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl ReplayWire {
        async fn new() -> Self {
            Self::with_first_handshake(FirstHandshake::Accept).await
        }

        async fn with_first_handshake(first: FirstHandshake) -> Self {
            let mut fail_first = matches!(first, FirstHandshake::Reject);
            let (listener, endpoint) = listen().await;
            let (sender, mut commands) = mpsc::channel(64);
            let (received_tx, received) = mpsc::channel(64);
            let server = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    if std::mem::take(&mut fail_first) {
                        drop(stream);
                        continue;
                    }
                    let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                    loop {
                        tokio::select! {
                            command = commands.recv() => match command {
                                Some(ReplayWireCmd::Send(value)) => {
                                    if socket.send(value.to_string().into()).await.is_err() {
                                        break;
                                    }
                                }
                                Some(ReplayWireCmd::Disconnect) => break,
                                None => return,
                            },
                            frame = socket.next() => {
                                let Some(Ok(frame)) = frame else { break };
                                let Ok(text) = frame.into_text() else { continue };
                                let Ok(value) = serde_json::from_str(&text) else { continue };
                                if received_tx.send(value).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            });
            Self {
                endpoint,
                sender,
                received,
                server,
            }
        }

        async fn send(&self, value: serde_json::Value) {
            self.sender.send(ReplayWireCmd::Send(value)).await.unwrap();
        }

        async fn recv_kind(&mut self, kind: &str) -> serde_json::Value {
            timeout(Duration::from_secs(5), async {
                loop {
                    let value = self.received.recv().await.expect("the relay remains open");
                    if value[0] == kind {
                        return value;
                    }
                }
            })
            .await
            .expect("the SDK sends the expected frame")
        }
    }

    /// A real live group REQ whose stored events the adapter has received but
    /// whose EOSE it has not: the relay sent it, and the fixture holds it back
    /// from dispatch. Both signal regressions share the socket and setup.
    struct HeldReplay {
        wire: ReplayWire,
        sdk: NostrSdkRelayClient,
        adapter: NostrTransportAdapter,
        updates: Pin<Box<dyn Stream<Item = NotificationUpdate<NostrSdkNotification>> + Send>>,
        account: MemberId,
        events: Vec<Event>,
        live_id: String,
        old_eose: NostrSdkNotification,
        old_raw: NostrSdkNotification,
    }

    impl HeldReplay {
        async fn new() -> Self {
            let mut wire = ReplayWire::new().await;
            let keys = Keys::generate();
            let account = MemberId::new(keys.public_key().to_bytes().to_vec());
            let sdk = NostrSdkRelayClient::from_builder(Client::builder().authenticator(
                nostr_sdk::authenticator::SignerAuthenticator::new(SdkSigner(Arc::new(keys))),
            ));
            let adapter = NostrTransportAdapter::new(Arc::new(sdk.clone()));
            let mut updates = sdk.notifications();
            let route = vec![0xD7; 32];
            let events = (0..3)
                .map(|index| stored_group_event(&route, 1_000 + index))
                .collect::<Vec<_>>();
            adapter
                .activate_account(crate::TransportAccountActivation {
                    account_id: account.clone(),
                    inbox_endpoints: vec![wire.endpoint.clone()],
                    group_subscriptions: vec![crate::TransportGroupSubscription {
                        group_id: cgka_traits::GroupId::new(vec![0xB7; 16]),
                        transport_group_id: route,
                        endpoints: vec![wire.endpoint.clone()],
                        retained_since: None,
                    }],
                    since: Some(Timestamp(100)),
                })
                .await
                .unwrap();
            let mut live_id = None;
            for _ in 0..2 {
                let request = wire.recv_kind("REQ").await;
                let id = request[1].as_str().unwrap();
                if request[2]["#h"].is_array() {
                    live_id = Some(id.to_owned());
                    for event in events.iter().rev() {
                        wire.send(serde_json::json!(["EVENT", id, event])).await;
                    }
                }
                wire.send(serde_json::json!(["EOSE", id])).await;
            }
            let live_id = live_id.expect("activation sends the group REQ");
            let mut old_raw = None;
            let old_eose = timeout(Duration::from_secs(10), async {
                loop {
                    let NotificationUpdate::Notification(notification) =
                        updates.next().await.unwrap()
                    else {
                        panic!("the initial replay does not lose notifications");
                    };
                    if let NostrSdkNotification::Payload {
                        notification: ClientNotification::Message { message, .. },
                        ..
                    } = &notification
                    {
                        match message.as_ref() {
                            RelayMessage::Event {
                                subscription_id, ..
                            } if subscription_id.as_str() == live_id => {
                                old_raw = Some(notification.clone());
                            }
                            RelayMessage::EndOfStoredEvents {
                                subscription_id: id,
                                ..
                            } if id.as_str() == live_id => {
                                break notification;
                            }
                            _ => {}
                        }
                    }
                    dispatch_sdk_replay(notification.clone(), &adapter, None, &|reason| {
                        sdk.subscription_refusal(reason)
                    })
                    .await;
                }
            })
            .await
            .expect("the relay answers the live group REQ");
            assert!(!adapter.account_subscription_eose(&account).await.complete());
            assert!(!group_message_ready(&adapter, &account).await);
            Self {
                wire,
                sdk,
                adapter,
                updates,
                account,
                events,
                live_id,
                old_eose,
                old_raw: old_raw.unwrap(),
            }
        }

        async fn notice(&mut self, marker: &str) -> [u64; 2] {
            self.wire.send(serde_json::json!(["NOTICE", marker])).await;
            timeout(Duration::from_secs(5), async {
                loop {
                    let NotificationUpdate::Notification(notification) = self.updates.next().await.unwrap() else {
                        panic!("one cutover cannot report its loss twice");
                    };
                    let epoch = match &notification {
                        NostrSdkNotification::Payload {
                            notification: ClientNotification::Message { message, .. }, epoch, ..
                        } if matches!(message.as_ref(), RelayMessage::Notice(text) if text.as_ref() == marker) => Some(*epoch),
                        _ => None,
                    };
                    dispatch_sdk_replay(notification, &self.adapter, None, &|reason| {
                        self.sdk.subscription_refusal(reason)
                    }).await;
                    if let Some(epoch) = epoch {
                        return epoch;
                    }
                }
            }).await.expect("the frontier reaches the ordered marker")
        }

        async fn lose_native(&self) {
            let relay = self
                .sdk
                .client
                .relay(self.wire.endpoint.as_str())
                .await
                .unwrap()
                .unwrap();
            let mut native = crate::with_gaps(relay.notifications());
            let mut cutovers = self.sdk.frontier.cutovers.subscribe();
            let unread = self.sdk.frontier.state().pending_skipped;
            let (held_tx, held_rx) = tokio::sync::oneshot::channel();
            let (release, released) = tokio::sync::oneshot::channel();
            let frontier = self.sdk.frontier.clone();
            // Pause only the native monitor at its real state-lock boundary.
            // The SDK ingester and this independent observer continue running.
            // No epoch, loss counter, or notification is fabricated by the test.
            let holder = std::thread::spawn(move || {
                let _state = frontier.state.lock().unwrap();
                held_tx.send(()).unwrap();
                let _ = released.blocking_recv();
            });
            held_rx.await.unwrap();
            for _ in 0..SDK_NOTIFICATION_CAPACITY {
                self.wire
                    .send(serde_json::json!(["NOTICE", "native backlog"]))
                    .await;
            }
            // A retained old EOSE must be discarded, not relabelled with the
            // replacement reader epoch after the real native ring reports lag.
            self.wire
                .send(serde_json::json!(["EOSE", self.live_id]))
                .await;
            self.wire
                .send(serde_json::json!(["NOTICE", "native backlog end"]))
                .await;
            timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(NotificationUpdate::Notification(RelayNotification::Message { message })) = native.next().await
                        && matches!(message.as_ref(), RelayMessage::Notice(text) if text == "native backlog end") {
                            break;
                        }
                }
            }).await.expect("the SDK ingests the native backlog while its monitor is held");
            release.send(()).unwrap();
            holder.join().unwrap();
            timeout(Duration::from_secs(5), cutovers.changed())
                .await
                .expect("the native monitor detects its actual receiver lag")
                .unwrap();
            assert!(self.sdk.frontier.state().pending_skipped > unread);
        }

        async fn lose_frontend(&self) {
            let mut observer = self.sdk.frontier.sender.subscribe();
            // Drain an independent frontier observer after each bounded burst.
            // This overruns only the paused production reader, not its native
            // monitor, so the broadcast-lag path is exercised independently.
            for _ in 0..(SDK_NOTIFICATION_CAPACITY / 256 + 1) {
                for _ in 0..256 {
                    self.wire
                        .send(serde_json::json!(["NOTICE", "frontend backlog"]))
                        .await;
                }
                self.wire
                    .send(serde_json::json!(["NOTICE", "frontend backlog end"]))
                    .await;
                timeout(Duration::from_secs(5), async {
                    loop {
                        if let NostrSdkNotification::Payload {
                            notification: ClientNotification::Message { message, .. }, ..
                        } = observer.recv().await.unwrap()
                            && matches!(message.as_ref(), RelayMessage::Notice(text) if text == "frontend backlog end") {
                                break;
                            }
                    }
                }).await.expect("the native monitor drains each frontend-only burst");
            }
        }

        /// Dispatch the held EOSE in the epoch it was sent in, then take the
        /// released history until the replay completes.
        async fn finish(&mut self) {
            dispatch_sdk_replay(self.old_eose.clone(), &self.adapter, None, &|reason| {
                self.sdk.subscription_refusal(reason)
            })
            .await;
            let mut received = Vec::new();
            timeout(Duration::from_secs(10), async {
                loop {
                    if received.len() >= self.events.len()
                        && self.adapter.account_subscription_eose(&self.account).await.complete()
                    {
                        break;
                    }
                    tokio::select! {
                        delivery = receive_group(&self.adapter, &self.account) => {
                            received.push(delivery.message);
                        }
                        update = self.updates.next() => {
                            let NotificationUpdate::Notification(notification) = update.unwrap() else {
                                panic!("an isolated replay cannot lose live notifications");
                            };
                            dispatch_sdk_replay(notification, &self.adapter, None, &|reason| {
                                self.sdk.subscription_refusal(reason)
                            }).await;
                        }
                    }
                }
            }).await.expect("the held EOSE completes the replay");
            let mut expected = self
                .events
                .iter()
                .map(|event| {
                    NostrTransportEvent::from_nostr_event(event)
                        .unwrap()
                        .to_transport_message()
                        .unwrap()
                })
                .collect::<Vec<_>>();
            expected.sort_by(|left, right| {
                left.timestamp
                    .cmp(&right.timestamp)
                    .then_with(|| left.id.as_slice().cmp(right.id.as_slice()))
            });
            assert_eq!(
                received, expected,
                "history reaches the consumer once, oldest first"
            );
        }
    }

    fn stored_group_event(transport_group_id: &[u8], created_at: u64) -> Event {
        EventBuilder::new(Kind::MlsGroupMessage, "stored")
            .tags([Tag::custom("h", [hex::encode(transport_group_id)])])
            .custom_created_at(NostrTimestamp::from_secs(created_at))
            .finalize(&Keys::generate())
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn monitor_loss_is_fresh() {
        let mut replay = HeldReplay::new().await;
        let mut previous_epoch = match &replay.old_eose {
            NostrSdkNotification::Payload { epoch, .. } => *epoch,
            _ => unreachable!(),
        };
        for gap in 0..3 {
            if gap < 2 {
                replay.lose_native().await;
                if gap == 1 {
                    // Multiple unseen native cutovers coalesce without an
                    // unbounded control queue or losing their skipped count.
                    replay.lose_native().await;
                }
            } else {
                replay.lose_frontend().await;
            }
            let lost_by_the_monitor = replay.sdk.frontier.state().pending_skipped;
            let update = timeout(Duration::from_secs(5), replay.updates.next())
                .await
                .unwrap()
                .unwrap();
            let NotificationUpdate::Lagged { skipped } = update else {
                panic!("each real gap reaches the production stream before replacement controls");
            };
            assert!(skipped > 0);
            if gap < 2 {
                assert_eq!(skipped, lost_by_the_monitor);
            }
            if gap == 0 {
                // Production consumers exit on Lagged and replace their
                // reader. That handoff must not emit the same gap again.
                replay.updates = replay.sdk.notifications();
            }
            let NotificationUpdate::Notification(boundary) = replay.updates.next().await.unwrap()
            else {
                panic!("one gap emits Lagged exactly once");
            };
            let NostrSdkNotification::Replay {
                epoch,
                reason: ReplayRestart::ReceiverLoss,
                ..
            } = &boundary
            else {
                panic!("loss precedes the replacement replay boundary");
            };
            assert!(epoch[0] > previous_epoch[0]);
            assert_eq!(
                epoch[1], previous_epoch[1],
                "receiver loss is not a websocket reconnect"
            );
            previous_epoch = *epoch;
            dispatch_sdk_replay(boundary, &replay.adapter, None, &|reason| {
                replay.sdk.subscription_refusal(reason)
            })
            .await;
            for stale in [&replay.old_raw, &replay.old_eose] {
                dispatch_sdk_replay(stale.clone(), &replay.adapter, None, &|reason| {
                    replay.sdk.subscription_refusal(reason)
                })
                .await;
            }
            let status = replay.adapter.take_replay_status(&replay.account).await;
            assert!(
                status.sources().all(|source| !source.admitted()),
                "old EOSE cannot certify replacement sources"
            );
            assert_eq!(
                status.loss,
                (gap == 0).then_some(NostrNotificationLossFloor::Since(100)),
                "only the first boundary discards buffered group bytes; an empty inbox cannot invent unbounded loss"
            );
            drop(status);
            assert!(
                replay
                    .adapter
                    .take_replay_status(&replay.account)
                    .await
                    .loss
                    .is_none(),
                "reading the parked owner fence does not invent another gap"
            );
            assert_eq!(replay.notice("after loss").await, previous_epoch);
            let coverage = replay
                .adapter
                .account_subscription_eose(&replay.account)
                .await;
            assert_eq!(
                coverage.relay_subscription_attempts_with_eose, 0,
                "stale raw EOSE cannot certify any replacement source"
            );
            assert!(!coverage.complete());
        }
        assert!(
            timeout(Duration::from_millis(100), replay.wire.recv_kind("REQ"))
                .await
                .is_err(),
            "receiver loss sends no REQ: the recovery runner owns the refetch"
        );
        replay.sdk.shutdown().await;
    }

    #[tokio::test]
    async fn auth_keeps_replay() {
        let mut replay = HeldReplay::new().await;
        let initial_epoch = match &replay.old_eose {
            NostrSdkNotification::Payload { epoch, .. } => *epoch,
            _ => unreachable!(),
        };
        let relay = replay
            .sdk
            .client
            .relay(replay.wire.endpoint.as_str())
            .await
            .unwrap()
            .unwrap();
        let mut native = crate::with_gaps(relay.notifications());
        let connections = replay.sdk.relay_connections();
        let endpoint = replay.wire.endpoint.0.clone();
        let connection = || connections.borrow().get(&endpoint).copied();
        assert_eq!(
            connection(),
            Some(initial_epoch[1]),
            "the open connection is published"
        );
        replay
            .wire
            .send(serde_json::json!(["AUTH", "held active replay"]))
            .await;
        let auth = replay.wire.recv_kind("AUTH").await;
        let event: Event = serde_json::from_value(auth[1].clone()).unwrap();
        event.verify().unwrap();
        replay
            .wire
            .send(serde_json::json!(["OK", event.id.to_hex(), true, ""]))
            .await;
        timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    native.next().await,
                    Some(NotificationUpdate::Notification(
                        RelayNotification::Authenticated
                    ))
                ) {
                    break;
                }
            }
        })
        .await
        .expect("real NIP-42 authentication succeeds while the group's EOSE is held");
        assert_eq!(
            replay.notice("after auth").await,
            initial_epoch,
            "ordinary AUTH is not a connection boundary"
        );
        assert_eq!(connection(), Some(initial_epoch[1]));
        assert_eq!(relay.stats().success(), 1);
        assert_eq!(
            relay
                .subscription(&SubscriptionId::new(replay.live_id.clone()))
                .await
                .map(|data| data.received_eose()),
            Some(true),
            "AUTH did not resend the active live REQ"
        );
        replay.finish().await;

        replay
            .wire
            .sender
            .send(ReplayWireCmd::Disconnect)
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    native.next().await,
                    Some(NotificationUpdate::Notification(
                        RelayNotification::RelayStatus {
                            status: RelayStatus::Disconnected
                        }
                    ))
                ) {
                    break;
                }
            }
        })
        .await
        .expect("the fixture really disconnects the websocket");
        // End the SDK's automatic backoff before requesting an immediate restart.
        relay.disconnect();
        let reconnecting_at = crate::unix_now_seconds();
        relay.connect();
        let mut disconnected = false;
        let replacement = timeout(Duration::from_secs(5), async {
            loop {
                let NotificationUpdate::Notification(notification) = replay.updates.next().await.unwrap() else {
                    panic!("an ordinary reconnect does not lose the frontier");
                };
                if matches!(&notification, NostrSdkNotification::Disconnected { epoch, .. } if *epoch == initial_epoch) {
                    disconnected = true;
                }
                if matches!(&notification, NostrSdkNotification::Replay { epoch, reason: ReplayRestart::Connection, .. } if epoch[1] > initial_epoch[1]) {
                    break notification;
                }
            }
        }).await.expect("a real reconnect still creates a new connection epoch");
        assert!(
            disconnected,
            "the old connection's end precedes the new connection's boundary"
        );
        let NostrSdkNotification::Replay {
            connected_at,
            epoch,
            ..
        } = &replacement
        else {
            unreachable!("the loop breaks on a replay boundary");
        };
        assert_eq!(
            connection(),
            Some(epoch[1]),
            "a reconnect publishes its new connection"
        );
        assert!(
            connected_at
                .is_some_and(|at| (reconnecting_at..=crate::unix_now_seconds()).contains(&at)),
            "the boundary carries the SDK's record of the new connection"
        );
        dispatch_sdk_replay(replacement, &replay.adapter, None, &|reason| {
            replay.sdk.subscription_refusal(reason)
        })
        .await;
        for stale in [&replay.old_raw, &replay.old_eose] {
            dispatch_sdk_replay(stale.clone(), &replay.adapter, None, &|reason| {
                replay.sdk.subscription_refusal(reason)
            })
            .await;
        }
        let mut restored = HashSet::new();
        for _ in 0..2 {
            restored.insert(
                replay.wire.recv_kind("REQ").await[1]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        assert!(
            restored.contains(&replay.live_id),
            "a real reconnect restores the live REQ"
        );
        assert!(
            !replay
                .adapter
                .account_subscription_eose(&replay.account)
                .await
                .complete(),
            "pre-reconnect EOSE cannot complete restored REQs"
        );
        assert!(
            !group_message_ready(&replay.adapter, &replay.account).await,
            "pre-reconnect raw copies cannot re-enter admission"
        );
        assert_eq!(relay.stats().success(), 2);
        replay.sdk.shutdown().await;
    }

    async fn wait_connected(
        sdk: &NostrSdkRelayClient,
        changes: &mut watch::Receiver<u64>,
        reason: &str,
    ) {
        timeout(Duration::from_secs(2), async {
            loop {
                changes.borrow_and_update();
                if sdk.relay_liveness().await[0].status == RelayLivenessStatus::Connected {
                    break;
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect(reason);
    }

    async fn physical_relay(sdk: &NostrSdkRelayClient, endpoint: &TransportEndpoint) -> Relay {
        sdk.client()
            .relay(endpoint.as_str())
            .await
            .unwrap()
            .unwrap()
    }

    async fn yield_until_idle(sdk: &NostrSdkRelayClient) {
        for _ in 0..100 {
            if sdk.relay_health().await.total_relays == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    }

    /// A connected relay, its monitor attached, and the feed's entry for it.
    async fn connected_feed(
        wire: &ReplayWire,
    ) -> (
        NostrSdkRelayClient,
        RelayUrl,
        watch::Receiver<BTreeMap<String, u64>>,
    ) {
        let url = RelayUrl::parse(wire.endpoint.as_str()).unwrap();
        let sdk = NostrSdkRelayClient::new(Client::default());
        sdk.add_subscription_relay(url.clone(), &SubscriptionId::new("live"))
            .await
            .unwrap();
        sdk.client.relay(&url).await.unwrap().unwrap().connect();
        let mut connections = sdk.relay_connections();
        timeout(Duration::from_secs(5), async {
            while !connections
                .borrow_and_update()
                .contains_key(&url.to_string())
            {
                connections.changed().await.unwrap();
            }
        })
        .await
        .expect("the relay connects");
        (sdk, url, connections)
    }

    #[tokio::test]
    async fn liveness_publish_isolation() {
        for owned_relay in [false, true] {
            let relay = MockRelay::run().await.unwrap();
            let url = relay.url().await;
            let endpoint = TransportEndpoint(url.to_string());
            let sdk = if owned_relay {
                NostrSdkRelayClient::from_builder(Client::builder())
            } else {
                NostrSdkRelayClient::new(Client::default())
            };
            let outcome = publish_group_event(&sdk, &endpoint).await.unwrap();
            assert_eq!(outcome.accepted.len(), 1);
            let writer = sdk.client().relay(&url).await.unwrap().unwrap();
            assert!(!writer.capabilities().can_read());
            assert_eq!(writer.status(), RelayStatus::Connected);
            assert_eq!(sdk.relay_health().await.total_relays, 1);

            let mut changes = sdk.liveness_changes();
            changes.borrow_and_update();
            let snapshot = sdk.relay_liveness().await;
            assert!(
                !changes.has_changed().unwrap(),
                "reading liveness must not register a publication socket as a receive source"
            );
            assert_eq!(snapshot.len(), 1);
            assert_eq!(snapshot[0].url, url.to_string());
            assert_eq!(snapshot[0].status, RelayLivenessStatus::Connected);
            let connections = sdk.relay_connections();
            assert!(connections.borrow().is_empty());
            let mut notifications = sdk.notifications();
            assert!(
                futures::poll!(notifications.next()).is_pending(),
                "opening the receive feed must not synthesize a publication replay boundary"
            );
            assert!(!changes.has_changed().unwrap());
            assert!(connections.borrow().is_empty());
            assert!(!writer.capabilities().can_read());
            assert!(writer.subscriptions().await.is_empty());
            let capabilities = writer.capabilities().load();
            let attempts = writer.stats().attempts();
            sdk.reconnect_relay(&endpoint).await.unwrap();
            wait_connected(&sdk, &mut changes, "the WRITE socket reconnects").await;
            assert!(writer.stats().attempts() > attempts);
            assert_eq!(writer.capabilities().load(), capabilities);
            assert!(writer.subscriptions().await.is_empty());
            assert!(connections.borrow().is_empty());
            assert!(futures::poll!(notifications.next()).is_pending());
            tokio::time::pause();
            advance(SDK_PUBLISH_RELAY_IDLE_WAIT + Duration::from_secs(1)).await;
            yield_until_idle(&sdk).await;
            assert_eq!(
                sdk.relay_health().await.total_relays,
                0,
                "reconnect adds no retention owner"
            );
            assert!(sdk.relay_liveness().await.is_empty());
            sdk.shutdown().await;
            relay.shutdown();
            tokio::time::resume();
        }
    }

    #[tokio::test]
    async fn liveness_root_alias_reconnect() {
        for original_has_slash in [true, false] {
            let mut wire = ReplayWire::new().await;
            let slash = TransportEndpoint(format!("{}/", wire.endpoint.as_str()));
            let (original, alias) = if original_has_slash {
                (slash, wire.endpoint.clone())
            } else {
                (wire.endpoint.clone(), slash)
            };
            let sdk = NostrSdkRelayClient::from_builder(Client::builder());
            let keys = Keys::generate();
            let subscription = inbox_subscription(
                MemberId::new(keys.public_key().to_bytes().to_vec()),
                original.clone(),
                None,
                SubscriptionAttempt::INITIAL,
            );
            sdk.sync_liveness_config(std::slice::from_ref(&original))
                .await
                .unwrap();
            let id = subscription.subscription_id();
            sdk.subscribe(subscription.clone()).await.unwrap();
            let live = wire.recv_kind("REQ").await;
            assert_eq!(live[1], id);
            let physical = physical_relay(&sdk, &original).await;
            assert_eq!(physical.status(), RelayStatus::Connected);
            let attempts = physical.stats().attempts();

            let result = sdk.reconnect_relay(&alias).await.unwrap();
            assert!(matches!(
                result.status,
                RelayLivenessStatus::Connecting | RelayLivenessStatus::Connected
            ));
            assert_eq!(
                sdk.client().relays().await.len(),
                1,
                "root aliases share one socket"
            );
            assert!(
                physical.stats().attempts() > attempts,
                "manual reconnect restarts the existing physical relay"
            );
            assert_eq!(
                wire.recv_kind("REQ").await,
                live,
                "the live REQ is restored, filters included"
            );
            sdk.unsubscribe(subscription).await.unwrap();
            assert_eq!(sdk.relay_health().await.total_relays, 0);
            assert!(sdk.relay_connections().borrow().is_empty());
            let closed = sdk.relay_liveness().await;
            assert_eq!(closed.len(), 1);
            assert_eq!(closed[0].status, RelayLivenessStatus::Offline);
            assert!(closed[0].last_attempt_unix.is_some());
            sdk.sync_liveness_config(&[]).await.unwrap();
            assert!(sdk.relay_liveness().await.is_empty());
            sdk.shutdown().await;
        }
    }

    #[tokio::test]
    async fn liveness_failed_reconnect() {
        let wire = ReplayWire::with_first_handshake(FirstHandshake::Reject).await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.sync_liveness_config(std::slice::from_ref(&wire.endpoint))
            .await
            .unwrap();
        let mut changes = sdk.liveness_changes();
        assert!(sdk.relay_liveness().await.is_empty());
        let started = NostrTimestamp::now().as_secs();
        let first = sdk.reconnect_relay(&wire.endpoint).await.unwrap();
        assert!(matches!(
            first.status,
            RelayLivenessStatus::Connecting | RelayLivenessStatus::Offline
        ));
        let failed = timeout(Duration::from_secs(2), async {
            loop {
                changes.borrow_and_update();
                let snapshot = sdk.relay_liveness().await;
                if let Some(row) = snapshot.into_iter().find(|row| {
                    row.status == RelayLivenessStatus::Offline && row.last_error.is_some()
                }) {
                    return row;
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("the real failed websocket handshake is observed");
        assert_eq!(
            failed.url,
            RelayUrl::parse(wire.endpoint.as_str()).unwrap().to_string()
        );
        assert!(failed.last_attempt_unix.unwrap() >= started);
        assert_eq!(failed.last_error.as_deref(), Some("transport error"));
        let diagnostic = format!("{failed:?}");
        assert!(!diagnostic.contains(&failed.url));
        assert!(!diagnostic.contains("transport error"));
        let attempts = physical_relay(&sdk, &wire.endpoint)
            .await
            .stats()
            .attempts();
        let retried = sdk.reconnect_relay(&wire.endpoint).await.unwrap();
        assert!(matches!(
            retried.status,
            RelayLivenessStatus::Connecting | RelayLivenessStatus::Connected
        ));
        timeout(Duration::from_secs(2), async {
            loop {
                changes.borrow_and_update();
                let snapshot = sdk.relay_liveness().await;
                if snapshot[0].status == RelayLivenessStatus::Connected {
                    assert_eq!(snapshot[0].last_error, None);
                    break;
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("manual reconnect establishes the next websocket");
        let relay = physical_relay(&sdk, &wire.endpoint).await;
        assert!(relay.stats().attempts() > attempts);
        drop(changes);
        let mut replacement = sdk.liveness_changes();
        replacement.borrow_and_update();
        sdk.shutdown().await;
        assert!(replacement.has_changed().unwrap());
        assert!(matches!(sdk.reconnect_relay(&wire.endpoint).await,
            Err(TransportAdapterError::Subscription(message)) if message == "relay client is closed"));
    }

    #[tokio::test]
    async fn liveness_account_replacement() {
        let wire = ReplayWire::new().await;
        let root = NostrSdkRelayClient::multi_account();
        let mut changes = root.liveness_changes();
        let alice_keys = Arc::new(Keys::generate());
        let alice_id = MemberId::new(alice_keys.public_key().to_bytes().to_vec());
        let alice = root
            .register_account(alice_id.clone(), alice_keys.clone())
            .await
            .unwrap();
        assert!(changes.has_changed().unwrap());
        let bob = Keys::generate();
        let bob_id = MemberId::new(bob.public_key().to_bytes().to_vec());
        let bob = root.register_account(bob_id, Arc::new(bob)).await.unwrap();
        changes.borrow_and_update();
        alice
            .sync_liveness_config(std::slice::from_ref(&wire.endpoint))
            .await
            .unwrap();
        alice.reconnect_relay(&wire.endpoint).await.unwrap();
        wait_connected(
            &alice,
            &mut changes,
            "the root watch observes its child's relay connection",
        )
        .await;
        assert!(bob.relay_liveness().await.is_empty());
        changes.borrow_and_update();
        root.remove_account(&alice_id).await;
        assert!(changes.has_changed().unwrap());
        assert!(root.account_relay_client(&alice_id).await.is_none());
        changes.borrow_and_update();
        let replacement = root.register_account(alice_id, alice_keys).await.unwrap();
        assert!(changes.has_changed().unwrap());
        assert!(replacement.relay_liveness().await.is_empty());
        changes.borrow_and_update();
        replacement
            .sync_liveness_config(std::slice::from_ref(&wire.endpoint))
            .await
            .unwrap();
        replacement.reconnect_relay(&wire.endpoint).await.unwrap();
        wait_connected(
            &replacement,
            &mut changes,
            "the original root watch follows the replacement account pool",
        )
        .await;
        assert!(bob.relay_liveness().await.is_empty());
        root.shutdown_accounts().await;
        root.shutdown().await;
    }

    #[tokio::test]
    async fn liveness_manual_cleanup() {
        let wire = ReplayWire::new().await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.sync_liveness_config(std::slice::from_ref(&wire.endpoint))
            .await
            .unwrap();
        let attempted = sdk.reconnect_relay(&wire.endpoint).await.unwrap();
        assert!(attempted.last_attempt_unix.is_some());
        let relay = physical_relay(&sdk, &wire.endpoint).await;
        assert_eq!(relay.capabilities().load(), RelayCapabilities::NONE);
        assert!(relay.subscriptions().await.is_empty());
        assert!(sdk.relay_connections().borrow().is_empty());
        sdk.sync_liveness_config(&[]).await.unwrap();
        assert_eq!(sdk.relay_health().await.total_relays, 0);
        assert!(
            sdk.client()
                .relay(wire.endpoint.as_str())
                .await
                .unwrap()
                .is_none()
        );
        assert!(sdk.relay_liveness().await.is_empty());
        let mut changes = sdk.liveness_changes();
        changes.borrow_and_update();
        sdk.sync_liveness_config(&[]).await.unwrap();
        assert!(
            !changes.has_changed().unwrap(),
            "unchanged configuration does not wake observers"
        );
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn liveness_manual_sub_owner() {
        let mut wire = ReplayWire::new().await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.sync_liveness_config(std::slice::from_ref(&wire.endpoint))
            .await
            .unwrap();
        sdk.reconnect_relay(&wire.endpoint).await.unwrap();
        let relay = physical_relay(&sdk, &wire.endpoint).await;
        let subscription = inbox_subscription(
            MemberId::new(Keys::generate().public_key().to_bytes().to_vec()),
            wire.endpoint.clone(),
            None,
            SubscriptionAttempt::INITIAL,
        );
        sdk.subscribe(subscription.clone()).await.unwrap();
        assert_eq!(
            wire.recv_kind("REQ").await[1],
            subscription.subscription_id()
        );
        assert!(relay.capabilities().can_read());
        sdk.unsubscribe(subscription.clone()).await.unwrap();
        assert_eq!(sdk.relay_health().await.total_relays, 0);
        assert_eq!(relay.capabilities().load(), RelayCapabilities::NONE);
        assert!(relay.subscriptions().await.is_empty());
        assert!(
            sdk.client()
                .relay(wire.endpoint.as_str())
                .await
                .unwrap()
                .is_some()
        );
        assert!(sdk.relay_connections().borrow().is_empty());
        let before_retry = relay.stats().attempts();
        sdk.reconnect_relay(&wire.endpoint).await.unwrap();
        assert!(relay.stats().attempts() > before_retry);
        assert_eq!(relay.capabilities().load(), RelayCapabilities::NONE);
        sdk.subscribe(subscription.clone()).await.unwrap();
        assert_eq!(
            wire.recv_kind("REQ").await[1],
            subscription.subscription_id()
        );
        let attempts = relay.stats().attempts();
        sdk.sync_liveness_config(&[]).await.unwrap();
        assert_eq!(sdk.relay_health().await.total_relays, 1);
        assert_eq!(relay.stats().attempts(), attempts);
        assert!(
            relay
                .subscriptions()
                .await
                .contains_key(&SubscriptionId::new(subscription.subscription_id()))
        );
        sdk.unsubscribe(subscription).await.unwrap();
        assert_eq!(sdk.relay_health().await.total_relays, 0);
        assert!(sdk.relay_connections().borrow().is_empty());
        assert!(sdk.relay_liveness().await.is_empty());
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn liveness_manual_pub_owner() {
        let mut wire = ReplayWire::new().await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.sync_liveness_config(std::slice::from_ref(&wire.endpoint))
            .await
            .unwrap();
        sdk.reconnect_relay(&wire.endpoint).await.unwrap();
        let publish_to_wire = |endpoint| {
            let publish_client = sdk.clone();
            tokio::spawn(async move {
                publish_client
                    .publish_event(&[endpoint], &signed_group_event_dto(), 1)
                    .await
                    .unwrap()
            })
        };
        let publishing = publish_to_wire(wire.endpoint.clone());
        let event = wire.recv_kind("EVENT").await;
        let relay = physical_relay(&sdk, &wire.endpoint).await;
        assert!(relay.capabilities().can_write());
        assert!(!relay.capabilities().can_read());
        wire.send(serde_json::json!(["OK", event[1]["id"], true, ""]))
            .await;
        let outcome = publishing.await.unwrap();
        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(relay.capabilities().load(), RelayCapabilities::NONE);
        assert!(relay.subscriptions().await.is_empty());
        assert_eq!(sdk.relay_health().await.total_relays, 0);
        assert!(
            sdk.client()
                .relay(wire.endpoint.as_str())
                .await
                .unwrap()
                .is_some()
        );

        let publishing = publish_to_wire(wire.endpoint.clone());
        let event = wire.recv_kind("EVENT").await;
        sdk.sync_liveness_config(&[]).await.unwrap();
        assert_eq!(
            sdk.relay_health().await.total_relays,
            1,
            "the in-flight publish owns the socket"
        );
        wire.send(serde_json::json!(["OK", event[1]["id"], true, ""]))
            .await;
        let outcome = publishing.await.unwrap();
        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(sdk.relay_health().await.total_relays, 0);
        assert!(sdk.relay_liveness().await.is_empty());
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn liveness_receiver_drop() {
        let wire = ReplayWire::new().await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.client()
            .add_relay(wire.endpoint.as_str())
            .await
            .unwrap();
        let initial = sdk.relay_liveness().await;
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].status, RelayLivenessStatus::Unknown);
        assert_eq!(initial[0].last_attempt_unix, None);
        assert_eq!(initial[0].last_error, None);
        assert_eq!(
            physical_relay(&sdk, &wire.endpoint)
                .await
                .stats()
                .attempts(),
            0
        );
        sdk.reconnect_relay(&wire.endpoint).await.unwrap();
        let mut changes = sdk.liveness_changes();
        wait_connected(
            &sdk,
            &mut changes,
            "the fixture websocket completes before the client is dropped",
        )
        .await;
        let frontier = Arc::downgrade(&sdk.frontier);
        changes.borrow_and_update();
        drop(sdk);
        timeout(Duration::from_secs(2), async {
            while changes.changed().await.is_ok() {}
        })
        .await
        .expect("a watch receiver retains neither the client nor its monitors");
        assert!(frontier.upgrade().is_none());
    }

    /// Only a frame of a live REQ counts as hearing from a relay.
    #[tokio::test]
    async fn a_relay_is_heard_when_it_serves_a_live_request() {
        for frame in ["EOSE", "EVENT"] {
            let mut wire = ReplayWire::new().await;
            let (sdk, url, _) = connected_feed(&wire).await;
            let mut heard = sdk.relays_heard();
            let mut frames = sdk.notifications();
            let floor = crate::unix_now_seconds();
            let account = Keys::generate().public_key();
            let live = inbox_subscription(
                MemberId::new(account.to_bytes().to_vec()),
                wire.endpoint.clone(),
                None,
                SubscriptionAttempt::INITIAL,
            );
            sdk.subscribe(live.clone()).await.unwrap();
            wire.recv_kind("REQ").await;
            wire.send(serde_json::json!(["EOSE", "someone else's"]))
                .await;
            wire.send(serde_json::json!(["NOTICE", "still here"])).await;
            // The monitor notes a frame before it passes it on, so nothing up
            // to the notice counted.
            timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(NotificationUpdate::Notification(NostrSdkNotification::Payload {
                        notification: ClientNotification::Message { message, .. },
                        ..
                    })) = frames.next().await
                        && matches!(message.as_ref(), RelayMessage::Notice(text) if text == "still here")
                    {
                        break;
                    }
                }
            })
            .await
            .expect("the monitor passes the notice on");
            assert!(!heard.has_changed().unwrap());
            let id = live.subscription_id();
            wire.send(if frame == "EOSE" {
                serde_json::json!(["EOSE", id])
            } else {
                let event = EventBuilder::new(Kind::GiftWrap, "live")
                    .tag(Tag::public_key(account))
                    .finalize(&Keys::generate())
                    .unwrap();
                serde_json::json!(["EVENT", id, event])
            })
            .await;
            timeout(Duration::from_secs(5), heard.changed())
                .await
                .unwrap_or_else(|_| panic!("a live {frame} is heard"))
                .unwrap();
            assert!(heard.borrow_and_update()[&url.to_string()] >= floor);
            sdk.frontier.detach(&url);
            assert!(heard.borrow().is_empty());
            sdk.shutdown().await;
        }
    }

    #[tokio::test]
    async fn a_detached_relay_leaves_the_connection_feed() {
        let wire = ReplayWire::new().await;
        let (sdk, url, connections) = connected_feed(&wire).await;
        let mut liveness = sdk.liveness_changes();
        liveness.borrow_and_update();
        sdk.client().remove_relay(url.clone()).await.unwrap();
        sdk.frontier.detach(&url);
        assert!(connections.borrow().is_empty());
        assert!(liveness.has_changed().unwrap());
        assert!(sdk.relay_liveness().await.is_empty());
        sdk.shutdown().await;
    }

    /// The monitor's receiver lags past a reconnect's `Connected`: the lag
    /// still publishes the new connection. Multi-threaded: the held monitor
    /// blocks its worker thread on the state lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lag_that_skips_a_reconnect_still_publishes_it() {
        let wire = ReplayWire::new().await;
        let (sdk, url, mut connections) = connected_feed(&wire).await;
        let before = connections.borrow_and_update()[&url.to_string()];
        let relay = sdk.client.relay(&url).await.unwrap().unwrap();
        let mut native = crate::with_gaps(relay.notifications());
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let frontier = sdk.frontier.clone();
        // Pause only the monitor at its state lock, as `lose_native` does.
        let holder = std::thread::spawn(move || {
            let _state = frontier.state.lock().unwrap();
            held_tx.send(()).unwrap();
            let _ = released.blocking_recv();
        });
        held_rx.await.unwrap();
        let status = |wanted: RelayStatus| {
            move |update: &NotificationUpdate<RelayNotification>| {
                matches!(
                    update,
                    NotificationUpdate::Notification(RelayNotification::RelayStatus { status })
                        if *status == wanted
                )
            }
        };
        wire.sender.send(ReplayWireCmd::Disconnect).await.unwrap();
        let disconnected = status(RelayStatus::Disconnected);
        timeout(Duration::from_secs(5), async {
            while !disconnected(&native.next().await.unwrap()) {}
        })
        .await
        .expect("the fixture disconnects the websocket");
        // End the SDK's automatic backoff before requesting an immediate restart.
        relay.disconnect();
        relay.connect();
        let reconnected = status(RelayStatus::Connected);
        timeout(Duration::from_secs(5), async {
            while !reconnected(&native.next().await.unwrap()) {}
        })
        .await
        .expect("the relay reconnects");
        for _ in 0..SDK_NOTIFICATION_CAPACITY {
            wire.send(serde_json::json!(["NOTICE", "backlog"])).await;
        }
        wire.send(serde_json::json!(["NOTICE", "backlog end"]))
            .await;
        timeout(Duration::from_secs(5), async {
            loop {
                if let Some(NotificationUpdate::Notification(RelayNotification::Message { message })) = native.next().await
                    && matches!(message.as_ref(), RelayMessage::Notice(text) if text == "backlog end") {
                        break;
                    }
            }
        })
        .await
        .expect("the SDK ingests the backlog while the monitor is held");
        assert_eq!(connections.borrow()[&url.to_string()], before);

        release.send(()).unwrap();
        holder.join().unwrap();
        timeout(Duration::from_secs(5), async {
            while connections.borrow_and_update()[&url.to_string()] == before {
                connections.changed().await.unwrap();
            }
        })
        .await
        .expect("the lag publishes the skipped reconnect");
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn reader_respects_relay_removal() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await;
        let sdk = NostrSdkRelayClient::new(Client::default());
        sdk.add_subscription_relay(url.clone(), &SubscriptionId::new("startup"))
            .await
            .unwrap();
        let mut notifications = sdk.notifications();
        let lifecycle = sdk.publish_relay_cache.lifecycle.lock().await;
        let mut next = Box::pin(notifications.next());
        assert!(futures::poll!(next.as_mut()).is_pending());
        sdk.client().remove_relay(url.clone()).await.unwrap();
        sdk.frontier.detach(&url);
        drop(lifecycle);
        assert!(
            timeout(Duration::from_millis(25), next).await.is_err(),
            "reader startup must not revive a removed relay's replay boundary"
        );
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn connecting_the_pool_respects_relay_removal() {
        let url = RelayUrl::parse("wss://relay.example").unwrap();
        let sdk = NostrSdkRelayClient::new(Client::default());
        sdk.add_subscription_relay(url.clone(), &SubscriptionId::new("startup"))
            .await
            .unwrap();
        let relay = sdk.pool_relay(&url).await.unwrap();
        let lifecycle = sdk.publish_relay_cache.lifecycle.lock().await;
        let mut connect = Box::pin(sdk.connect_relays());
        assert!(futures::poll!(connect.as_mut()).is_pending());
        assert_eq!(relay.status(), RelayStatus::Initialized);
        sdk.frontier.detach(&url);
        sdk.client().remove_relay(url.clone()).await.unwrap();
        drop(lifecycle);
        connect.await;
        assert_eq!(
            relay.status(),
            RelayStatus::Idle,
            "a removed relay must not be dialed again"
        );
        sdk.shutdown().await;
    }

    /// Shutting the client down aborts the relay monitors before they can
    /// report their relays leaving `Connected`, so the frontier ends each open
    /// connection itself, once, before the shutdown: otherwise the adapter
    /// keeps a live count, and a tail, for REQs nothing streams any more.
    #[tokio::test]
    async fn shutdown_ends_open_connections_first() {
        for through_client in [true, false] {
            let relay = MockRelay::run().await.unwrap();
            let url = relay.url().await;
            let sdk = NostrSdkRelayClient::new(Client::default());
            sdk.add_subscription_relay(url.clone(), &SubscriptionId::new("live"))
                .await
                .unwrap();
            let mut notifications = sdk.notifications();
            sdk.client()
                .relay(url.clone())
                .await
                .unwrap()
                .unwrap()
                .connect();
            let epoch = timeout(Duration::from_secs(5), async {
                loop {
                    if let NotificationUpdate::Notification(NostrSdkNotification::Replay {
                        epoch,
                        ..
                    }) = notifications.next().await.unwrap()
                    {
                        let state = sdk.frontier.state.lock().unwrap();
                        if state.relays.get(&url).is_some_and(|entry| entry.connected) {
                            break epoch;
                        }
                    }
                }
            })
            .await
            .expect("the relay connects");
            if through_client {
                sdk.client().shutdown().await;
            } else {
                sdk.shutdown().await;
            }
            let mut disconnects = Vec::new();
            timeout(Duration::from_secs(5), async {
                loop {
                    match notifications.next().await {
                        Some(NotificationUpdate::Notification(
                            NostrSdkNotification::Disconnected { endpoint, epoch },
                        )) => disconnects.push((endpoint, epoch)),
                        Some(NotificationUpdate::Notification(NostrSdkNotification::Shutdown))
                        | None => break,
                        Some(_) => {}
                    }
                }
            })
            .await
            .expect("the shutdown is reported");
            assert_eq!(
                disconnects,
                [(TransportEndpoint(url.to_string()), epoch)],
                "through the client: {through_client}"
            );
            sdk.shutdown().await;
            relay.shutdown();
        }
    }

    /// A shutdown can cut short the `Disconnected` that ends a live count, so
    /// the adapter reads the client's own state: once it has shut down, no
    /// REQ streams.
    #[tokio::test]
    async fn a_shut_down_client_streams_nothing() {
        let (relay, endpoint) = mock_endpoint().await;
        let account = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
        let sdk = NostrSdkRelayClient::new(Client::default());
        let adapter = NostrTransportAdapter::new(Arc::new(sdk.clone()));
        let forwarder = spawn_test_forwarder(&sdk, adapter.clone());
        activate_inbox(&adapter, account.clone(), endpoint).await;
        timeout(Duration::from_secs(5), async {
            while streaming_counts(&adapter, &account).await == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the inbox REQ counts its EOSE");
        // Nothing forwards the shutdown's `Disconnected` to the adapter.
        forwarder.abort();
        let _ = forwarder.await;
        sdk.client().shutdown().await;
        assert_eq!(streaming_counts(&adapter, &account).await, 0);
        sdk.shutdown().await;
        relay.shutdown();
    }

    /// A multi-account root answers for each account from its own context,
    /// so removing that context ends its REQs' streaming at once, whatever
    /// notifications the removal cut short.
    #[tokio::test]
    async fn a_removed_account_context_streams_nothing() {
        let (relay, endpoint) = mock_endpoint().await;
        let (root, account_id, account) = registered_account().await;
        let adapter = NostrTransportAdapter::new(Arc::new(root.clone()));
        let forwarder = spawn_test_forwarder(&account, adapter.clone());
        activate_inbox(&adapter, account_id.clone(), endpoint.clone()).await;
        timeout(Duration::from_secs(5), async {
            while streaming_counts(&adapter, &account_id).await == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the account's inbox REQ counts its EOSE");
        assert!(account.relay_connection(&account_id, &endpoint).is_some());
        assert!(
            account
                .relay_connection(&MemberId::new(vec![0xEE; 32]), &endpoint)
                .is_none(),
            "an immutable context must not name its live connection for another account"
        );
        forwarder.abort();
        let _ = forwarder.await;
        root.remove_account(&account_id).await;
        assert_eq!(streaming_counts(&adapter, &account_id).await, 0);
        root.shutdown().await;
        relay.shutdown();
    }

    /// nostr-sdk drops an event frame it cannot verify without a word, so
    /// only the wire tells a live REQ whose relay sent nothing from one whose
    /// relay sent something the SDK dropped (mdk#2660). An account pool reads
    /// its own wire.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_live_count_knows_whether_its_relay_sent_anything() {
        // The group REQ's relay sends one stored event whose content no
        // longer matches its id; the inbox REQ's relay sends none.
        let counts = live_counts_after(|route, group, id| {
            let mut frames = Vec::new();
            if group {
                let mut tampered = serde_json::to_value(stored_group_event(route, 500)).unwrap();
                tampered["content"] = "tampered".into();
                frames.push(serde_json::json!(["EVENT", id, tampered]));
            }
            frames.push(serde_json::json!(["EOSE", id]));
            frames
        })
        .await;
        for (group, count) in counts {
            assert_eq!(
                count.events, 0,
                "the SDK delivered nothing (group: {group})"
            );
            assert_eq!(
                count.sent_nothing, !group,
                "only the wire shows the group's relay sent a frame"
            );
        }
    }

    /// A live REQ's EOSE hints reach its count (mdk#3689): NIP-67 `auth`
    /// says the relay may hold events back until the client authenticates,
    /// whatever it sent, and `more` on an empty reply says it cut everything
    /// it sent. Either count is withheld.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_live_count_keeps_its_eose_hints() {
        // The group REQ's relay sends one stored event, then `auth`; the
        // inbox REQ's relay sends nothing, then `more`.
        let counts = live_counts_after(|route, group, id| {
            if group {
                let stored = serde_json::to_value(stored_group_event(route, 500)).unwrap();
                vec![
                    serde_json::json!(["EVENT", id, stored]),
                    serde_json::json!(["EOSE", id, ["auth"]]),
                ]
            } else {
                vec![serde_json::json!(["EOSE", id, ["more"]])]
            }
        })
        .await;
        for (group, count) in counts {
            assert_eq!(count.events, usize::from(group), "group: {group}");
            assert!(count.withheld, "group: {group}");
        }
    }

    /// The live counts of one account's inbox REQ and group REQ on a scripted
    /// wire, after `answer(route, group, id)` gives each REQ's frames, as
    /// `(group, count)`.
    async fn live_counts_after(
        answer: impl Fn(&[u8], bool, &str) -> Vec<serde_json::Value>,
    ) -> Vec<(bool, crate::ReplayLiveCount)> {
        let mut wire = ReplayWire::new().await;
        let (root, account_id, account) = registered_account().await;
        let adapter = NostrTransportAdapter::new(Arc::new(root.clone()));
        let forwarder = spawn_test_forwarder(&account, adapter.clone());
        let route = vec![0xC4; 32];
        adapter
            .activate_account(crate::TransportAccountActivation {
                account_id: account_id.clone(),
                inbox_endpoints: vec![wire.endpoint.clone()],
                group_subscriptions: vec![crate::TransportGroupSubscription {
                    group_id: cgka_traits::GroupId::new(vec![0xC4; 16]),
                    transport_group_id: route.clone(),
                    endpoints: vec![wire.endpoint.clone()],
                    retained_since: None,
                }],
                since: Some(Timestamp(100)),
            })
            .await
            .unwrap();
        let mut changes = adapter.replay_changes(&account_id).await.unwrap();
        for _ in 0..2 {
            let request = wire.recv_kind("REQ").await;
            let id = request[1].as_str().unwrap();
            for frame in answer(&route, request[2]["#h"].is_array(), id) {
                wire.send(frame).await;
            }
        }
        let counts = timeout(Duration::from_secs(5), async {
            loop {
                changes.borrow_and_update();
                let status = adapter.take_replay_status(&account_id).await;
                let counts = status
                    .sources()
                    .filter_map(|source| {
                        let group = source.group_routes().next().is_some();
                        let count = source.endpoints().next()?.live_count()?;
                        Some((group, count))
                    })
                    .collect::<Vec<_>>();
                if counts.len() == 2 {
                    break counts;
                }
                drop(status);
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("both REQs count their EOSE");
        forwarder.abort();
        let _ = forwarder.await;
        root.shutdown().await;
        counts
    }

    /// Live counts whose REQ the relay client still reports streaming.
    async fn streaming_counts(adapter: &NostrTransportAdapter, account: &MemberId) -> usize {
        let status = adapter.take_replay_status(account).await;
        status
            .sources()
            .map(|source| {
                source
                    .endpoints()
                    .filter(|endpoint| endpoint.live_count().is_some() && endpoint.streaming())
                    .count()
            })
            .sum()
    }

    /// One step the SDK takes on a relay's connection state.
    #[derive(Clone, Copy)]
    enum SdkStep {
        Status(RelayStatus),
        Attempt,
        /// Counts the success and records its time, after `Connected`.
        Success,
    }

    /// A relay whose SDK steps run between the reads of
    /// [`current_connection`], one batch before each read.
    struct ScriptedRelay {
        attempts: std::cell::Cell<usize>,
        status: std::cell::Cell<RelayStatus>,
        /// The attempt the current `Connected` belongs to.
        connected_on: std::cell::Cell<Option<usize>>,
        before_read: std::cell::RefCell<VecDeque<Vec<SdkStep>>>,
        /// What `connected_on` was when the status was read.
        seen: std::cell::Cell<Option<usize>>,
    }

    impl ScriptedRelay {
        fn connected_on(attempt: usize, before_read: [&[SdkStep]; 3]) -> Self {
            Self {
                attempts: attempt.into(),
                status: RelayStatus::Connected.into(),
                connected_on: Some(attempt).into(),
                before_read: before_read
                    .map(<[SdkStep]>::to_vec)
                    .into_iter()
                    .collect::<VecDeque<_>>()
                    .into(),
                seen: None.into(),
            }
        }

        fn run_steps(&self) {
            for step in self
                .before_read
                .borrow_mut()
                .pop_front()
                .unwrap_or_default()
            {
                match step {
                    SdkStep::Attempt => self.attempts.set(self.attempts.get() + 1),
                    SdkStep::Success => {}
                    SdkStep::Status(status) => {
                        self.status.set(status);
                        self.connected_on
                            .set((status == RelayStatus::Connected).then(|| self.attempts.get()));
                    }
                }
            }
        }
    }

    impl ConnectionProbe for ScriptedRelay {
        fn attempts(&self) -> usize {
            self.run_steps();
            self.attempts.get()
        }

        fn status(&self) -> RelayStatus {
            self.run_steps();
            self.seen.set(self.connected_on.get());
            self.status.get()
        }
    }

    /// A status ends a comparison only when the connection it began on is gone.
    /// The receiver is older than that connection, so a status can predate it:
    /// a reconnect queues its own `Connecting` before it connects.
    #[test]
    fn only_losing_its_own_connection_ends_a_comparison() {
        for (status, current, disconnected) in [
            (RelayStatus::Connected, Some(3), false),
            (RelayStatus::Connecting, Some(3), false),
            (RelayStatus::Disconnected, Some(3), false),
            (RelayStatus::Disconnected, None, true),
            (RelayStatus::Connecting, None, true),
            (RelayStatus::Shutdown, None, true),
            (RelayStatus::Disconnected, Some(4), true),
        ] {
            let mut watch = NegWatch::default();
            let update =
                NotificationUpdate::Notification(RelayNotification::RelayStatus { status });
            watch.observe(update, 3, || current);
            assert_eq!(watch.disconnected, disconnected, "{status:?} {current:?}");
            assert!(!watch.answered, "{status:?} {current:?}");
        }
    }

    /// A receiver that fell behind may have missed the end of the connection a
    /// NIP-77 comparison runs on. The relay's own state tells: gone, or
    /// replaced by a later one that never saw the NEG-OPEN.
    #[test]
    fn a_comparison_that_missed_notifications_checks_its_connection() {
        for (current, disconnected) in [(Some(3), false), (None, true), (Some(4), true)] {
            let mut watch = NegWatch::default();
            watch.observe(NotificationUpdate::Lagged { skipped: 1 }, 3, || current);
            assert_eq!(watch.disconnected, disconnected, "{current:?}");
            assert!(watch.answered, "a reply may have gone unseen too");
        }
    }

    /// The SDK marks a new connection `Connected` before it counts the
    /// success, and a reader can interleave anywhere. However the reconnect's
    /// steps fall between the three reads, the connection named is the one
    /// whose `Connected` the status read saw, or none; so a REQ that started
    /// on the old connection never reads as streaming once the status read
    /// comes after that connection dropped.
    #[test]
    fn current_connection_names_only_the_connection_open_at_the_read() {
        use RelayStatus::{Connected, Connecting, Disconnected};
        use SdkStep::{Attempt, Status, Success};
        let reconnects: [&[SdkStep]; 2] = [
            &[
                Status(Disconnected),
                Status(Connecting),
                Attempt,
                Status(Connected),
                Success,
            ],
            &[
                Status(Disconnected),
                Status(Connecting),
                Attempt,
                Status(Disconnected),
                Status(Connecting),
                Attempt,
                Status(Connected),
                Success,
            ],
        ];
        for steps in reconnects {
            let n = steps.len();
            for a in 0..=n {
                for b in a..=n {
                    for c in b..=n {
                        let relay = ScriptedRelay::connected_on(
                            1,
                            [&steps[..a], &steps[a..b], &steps[b..c]],
                        );
                        let named = current_connection(&relay);
                        assert!(
                            named.is_none() || named == relay.seen.get(),
                            "steps split at {a}, {b}, {c}: named {named:?}, saw {:?}",
                            relay.seen.get()
                        );
                        if b > 0 {
                            assert_ne!(named, Some(1), "steps split at {a}, {b}, {c}");
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn removed_relay_has_no_frontier() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await;
        let sdk = NostrSdkRelayClient::new(Client::default());
        let id = SubscriptionId::new("frontier-owner");
        sdk.add_subscription_relay(url.clone(), &id).await.unwrap();
        let mut notifications = sdk.notifications();
        let first = match notifications.next().await.unwrap() {
            NotificationUpdate::Notification(NostrSdkNotification::Replay { epoch, .. }) => epoch,
            update => panic!("expected initial replay boundary: {update:?}"),
        };
        sdk.release_subscription_relays(&id).await;
        let mut replacement = sdk.notifications();
        assert!(
            timeout(Duration::from_millis(25), replacement.next())
                .await
                .is_err(),
            "removed relays must not appear in a replacement receiver's frontier"
        );
        sdk.add_subscription_relay(url, &id).await.unwrap();
        let mut replacement = sdk.notifications();
        let next = match replacement.next().await.unwrap() {
            NotificationUpdate::Notification(NostrSdkNotification::Replay { epoch, .. }) => epoch,
            update => panic!("expected re-added replay boundary: {update:?}"),
        };
        assert!(
            next[1] > first[1],
            "re-added sockets need fresh connection epochs"
        );
        sdk.release_subscription_relays(&id).await;
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn shared_close_keeps_peer() {
        let (relay, endpoint) = mock_endpoint().await;
        let keys = [Keys::generate(), Keys::generate()];
        let accounts = keys
            .each_ref()
            .map(|keys| MemberId::new(keys.public_key().to_bytes().to_vec()));
        let sdk = NostrSdkRelayClient::new(Client::default());
        let adapter = NostrTransportAdapter::new(Arc::new(sdk.clone()));
        let forwarder = spawn_test_forwarder(&sdk, adapter.clone());
        for account in &accounts {
            activate_inbox(&adapter, account.clone(), endpoint.clone()).await;
        }
        timeout(Duration::from_secs(5), async {
            loop {
                let first = adapter.account_subscription_eose(&accounts[0]).await;
                let second = adapter.account_subscription_eose(&accounts[1]).await;
                if first.complete() && second.complete() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both shared-client inboxes are live before one closes");
        adapter.deactivate_account(&accounts[0]).await.unwrap();
        let event = EventBuilder::new(Kind::GiftWrap, "surviving shared inbox")
            .tag(Tag::public_key(keys[1].public_key()))
            .finalize(&keys[0])
            .unwrap();
        let expected_id = event.id.to_bytes();
        relay.add_event(event).await.unwrap();
        let delivery = timeout(Duration::from_secs(5), adapter.receive())
            .await
            .expect("closing one account does not untrack its peer's source")
            .unwrap()
            .unwrap();
        assert_eq!(delivery.account_id, accounts[1]);
        assert_eq!(delivery.message.id.as_slice(), expected_id.as_slice());
        assert!(
            sdk.client()
                .relay(endpoint.as_str())
                .await
                .unwrap()
                .is_some()
        );
        adapter.deactivate_account(&accounts[1]).await.unwrap();
        assert!(
            sdk.client()
                .relay(endpoint.as_str())
                .await
                .unwrap()
                .is_none()
        );
        sdk.shutdown().await;
        timeout(Duration::from_secs(2), forwarder)
            .await
            .unwrap()
            .unwrap();
        relay.shutdown();
    }

    #[tokio::test]
    async fn group_relay_rotation_shrinks_pool() {
        let first = MockRelay::run().await.unwrap();
        let second = MockRelay::run().await.unwrap();
        let first_url = first.url().await;
        let second_url = second.url().await;
        let sdk = NostrSdkRelayClient::new(Client::default());
        let adapter = NostrTransportAdapter::new(Arc::new(sdk.clone()));
        let account_id = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
        let mut group = cgka_traits::TransportGroupSubscription {
            group_id: cgka_traits::GroupId::new(vec![3; 16]),
            transport_group_id: vec![4; 32],
            endpoints: vec![TransportEndpoint(first_url.to_string())],
            retained_since: None,
        };
        adapter
            .activate_account(crate::TransportAccountActivation {
                account_id: account_id.clone(),
                inbox_endpoints: vec![TransportEndpoint(second_url.to_string())],
                group_subscriptions: vec![group.clone()],
                since: None,
            })
            .await
            .unwrap();
        group.endpoints = vec![TransportEndpoint(second_url.to_string())];
        adapter
            .sync_account_groups(cgka_traits::TransportGroupSync {
                account_id: account_id.clone(),
                group_subscriptions: vec![group],
                since: None,
            })
            .await
            .unwrap();
        assert!(sdk.client().relay(first_url).await.unwrap().is_none());
        assert!(sdk.client().relay(second_url).await.unwrap().is_some());
        adapter.deactivate_account(&account_id).await.unwrap();
        assert!(sdk.client().relays().await.is_empty());
    }

    #[tokio::test]
    async fn reactivation_keeps_connections() {
        let inbox = MockRelay::run().await.unwrap();
        let group = MockRelay::run().await.unwrap();
        let urls = [inbox.url().await, group.url().await];
        let (root, account_id, account) = registered_account().await;
        let adapter = NostrTransportAdapter::new(Arc::new(root.clone()));
        let forwarder = spawn_test_forwarder(&account, adapter.clone());
        let activation = crate::TransportAccountActivation {
            account_id: account_id.clone(),
            inbox_endpoints: vec![TransportEndpoint(urls[0].to_string())],
            group_subscriptions: vec![cgka_traits::TransportGroupSubscription {
                group_id: cgka_traits::GroupId::new(vec![3; 16]),
                transport_group_id: vec![4; 32],
                endpoints: vec![TransportEndpoint(urls[1].to_string())],
                retained_since: None,
            }],
            since: Some(Timestamp(100)),
        };
        let await_eose = async |reason: &str| {
            timeout(Duration::from_secs(5), async {
                while !adapter
                    .account_subscription_eose(&account_id)
                    .await
                    .complete()
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect(reason);
        };
        adapter.activate_account(activation.clone()).await.unwrap();
        await_eose("initial inbox and group REQs must reach their real sockets").await;
        let mut connections = Vec::new();
        for url in &urls {
            let relay = account.client().relay(url.clone()).await.unwrap().unwrap();
            assert_eq!(relay.status(), RelayStatus::Connected);
            assert_eq!(relay.stats().success(), 1);
            connections.push(relay);
        }
        let epochs = {
            let state = account.frontier.state.lock().unwrap();
            urls.each_ref().map(|url| {
                let relay = &state.relays[url];
                (state.reader, relay.connection, relay.monitor_id)
            })
        };
        let old_ids = adapter
            .state
            .read()
            .await
            .account_subscription_ids(&account_id);

        adapter.activate_account(activation).await.unwrap();
        await_eose("replacement REQs must finish on the retained sockets").await;
        assert_ne!(
            adapter
                .state
                .read()
                .await
                .account_subscription_ids(&account_id),
            old_ids
        );
        for (index, relay) in connections.iter().enumerate() {
            assert_eq!(relay.status(), RelayStatus::Connected);
            assert_eq!(relay.stats().success(), 1);
            let state = account.frontier.state.lock().unwrap();
            let current = &state.relays[&urls[index]];
            assert_eq!(
                (state.reader, current.connection, current.monitor_id),
                epochs[index],
                "replacement activation must not manufacture a connection boundary"
            );
        }
        assert_eq!(account.subscription_floors().live.len(), 2);

        adapter.deactivate_account(&account_id).await.unwrap();
        assert!(account.client().relays().await.is_empty());
        assert!(account.subscription_floors().live.is_empty());
        account.shutdown().await;
        root.shutdown().await;
        timeout(Duration::from_secs(2), forwarder)
            .await
            .unwrap()
            .unwrap();
        inbox.shutdown();
        group.shutdown();
    }

    #[tokio::test]
    async fn cancelled_replacement_cleans() {
        let (relay, endpoint) = mock_endpoint().await;
        let account_id = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
        let sdk = NostrSdkRelayClient::new(Client::default());
        let old = inbox_subscription(
            account_id.clone(),
            endpoint.clone(),
            Some(Timestamp(100)),
            SubscriptionAttempt::INITIAL,
        );
        let mut replacement = old.clone();
        if let NostrSubscription::AccountInbox { attempt, .. } = &mut replacement {
            *attempt = attempt.next();
        }
        sdk.subscribe(old.clone()).await.unwrap();
        let pending_id = SubscriptionId::new(replacement.subscription_id());
        // Stop after pending ownership is registered, before the old CLOSE.
        let registrations = sdk.registration_log.lock().await;
        let sweep = tokio::spawn({
            let sdk = sdk.clone();
            let account_id = account_id.clone();
            async move { sdk.unsubscribe_account(&account_id, &[replacement]).await }
        });
        timeout(Duration::from_secs(2), async {
            loop {
                if sdk
                    .publish_relay_cache
                    .lifecycle
                    .lock()
                    .await
                    .subscriptions
                    .contains_key(&pending_id)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("replacement ownership must precede closing the old REQ");
        sweep.abort();
        assert!(sweep.await.unwrap_err().is_cancelled());
        drop(registrations);
        let tracked = sdk.account_subscriptions.read().await;
        assert!(tracked[&account_id].contains(&pending_id));
        assert!(tracked[&account_id].contains(&SubscriptionId::new(old.subscription_id())));
        drop(tracked);

        sdk.unsubscribe_account(&account_id, &[]).await.unwrap();
        assert_subscriptions_released(&sdk, &account_id).await;
        assert!(sdk.client().relays().await.is_empty());
        sdk.shutdown().await;
        relay.shutdown();
    }

    #[tokio::test]
    async fn invalid_replacement_keeps_old() {
        let (relay, endpoint) = mock_endpoint().await;
        let account_id = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
        let sdk = NostrSdkRelayClient::new(Client::default());
        let old = inbox_subscription(
            account_id.clone(),
            endpoint.clone(),
            None,
            SubscriptionAttempt::INITIAL,
        );
        sdk.subscribe(old.clone()).await.unwrap();
        let valid = inbox_subscription(
            account_id.clone(),
            endpoint.clone(),
            None,
            SubscriptionAttempt::INITIAL.next(),
        );
        for invalid in [
            inbox_subscription(
                account_id.clone(),
                TransportEndpoint("not a relay URL".to_owned()),
                None,
                SubscriptionAttempt::INITIAL.next(),
            ),
            inbox_subscription(
                MemberId::new(vec![0xAA; 32]),
                endpoint.clone(),
                None,
                SubscriptionAttempt::INITIAL.next(),
            ),
        ] {
            assert!(
                sdk.unsubscribe_account(&account_id, &[valid.clone(), invalid])
                    .await
                    .is_err()
            );
            assert_eq!(
                sdk.account_subscriptions.read().await[&account_id],
                vec![SubscriptionId::new(old.subscription_id())]
            );
            let state = sdk.publish_relay_cache.lifecycle.lock().await;
            assert_eq!(state.subscriptions.len(), 1);
            assert!(
                state
                    .subscriptions
                    .contains_key(&SubscriptionId::new(old.subscription_id()))
            );
            drop(state);
            assert!(
                sdk.client()
                    .relay(endpoint.as_str())
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        sdk.unsubscribe_account(&account_id, &[]).await.unwrap();
        sdk.shutdown().await;
        relay.shutdown();
    }

    #[tokio::test]
    async fn pending_replacement_releases() {
        for owner in ["subscription", "publish"] {
            let relay = MockRelay::run().await.unwrap();
            let url = relay.url().await;
            let account_id = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
            let sdk = NostrSdkRelayClient::new(Client::default());
            let old = inbox_subscription(
                account_id.clone(),
                TransportEndpoint(url.to_string()),
                None,
                SubscriptionAttempt::INITIAL,
            );
            if owner == "subscription" {
                sdk.subscribe(old.clone()).await.unwrap();
            } else {
                sdk.publish_event(
                    &[TransportEndpoint(url.to_string())],
                    &signed_group_event_dto(),
                    1,
                )
                .await
                .unwrap();
            }
            let mut pending = old;
            if let NostrSubscription::AccountInbox { attempt, .. } = &mut pending {
                *attempt = attempt.next();
            }
            let pending_id = SubscriptionId::new(pending.subscription_id());
            sdk.unsubscribe_account(&account_id, &[pending])
                .await
                .unwrap();
            assert!(
                sdk.client().relay(url.clone()).await.unwrap().is_some(),
                "{owner}"
            );
            assert_eq!(
                sdk.account_subscriptions.read().await[&account_id],
                vec![pending_id]
            );
            assert!(
                sdk.publish_relay_cache
                    .lifecycle
                    .lock()
                    .await
                    .subscription_owned
                    .contains(&url)
            );

            // Activation can stop after its opening sweep, without ever
            // subscribing the planned REQ. Final teardown still owns it.
            sdk.unsubscribe_account(&account_id, &[]).await.unwrap();
            assert!(sdk.client().relays().await.is_empty(), "{owner}");
            assert_subscriptions_released(&sdk, &account_id).await;
            sdk.shutdown().await;
            relay.shutdown();
        }
    }

    #[tokio::test]
    async fn missing_relay_keeps_expiry() {
        let relay = MockRelay::run().await.unwrap();
        let sdk = NostrSdkRelayClient::new(Client::default());
        let url = relay.url().await;
        let id = SubscriptionId::new("removed-before-close");
        sdk.add_subscription_relay(url.clone(), &id).await.unwrap();
        sdk.client().remove_relay(url).await.unwrap();
        sdk.release_subscription_relays(&id).await;

        let (_writer, endpoint) = mock_endpoint().await;
        publish_group_event(&sdk, &endpoint).await.unwrap();
        tokio::time::pause();
        advance(SDK_PUBLISH_RELAY_IDLE_WAIT + Duration::from_secs(1)).await;
        assert_relay_removed(&sdk, &endpoint).await;
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn subscriptions_keep_idle_room() {
        let sdk = NostrSdkRelayClient::new(Client::default());
        let id = SubscriptionId::new("shared-publish");
        let mut relays = Vec::new();
        for _ in 0..SDK_PUBLISH_RELAY_IDLE_LIMIT {
            let relay = MockRelay::run().await.unwrap();
            let url = relay.url().await;
            sdk.add_subscription_relay(url.clone(), &id).await.unwrap();
            let mut lease = ScopedPublishRelayLease::new(sdk.clone());
            lease.retain(&url).await.unwrap();
            lease.release().await;
            relays.push(relay);
        }
        let writer = MockRelay::run().await.unwrap();
        let url = writer.url().await;
        let mut lease = ScopedPublishRelayLease::new(sdk.clone());
        lease.retain(&url).await.unwrap();
        sdk.client().connect_relay(url.clone()).await.unwrap();
        timeout(Duration::from_secs(10), async {
            while sdk
                .client()
                .relay(url.clone())
                .await
                .unwrap()
                .unwrap()
                .status()
                != RelayStatus::Connected
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        lease.release().await;
        assert!(
            sdk.client().relay(url.clone()).await.unwrap().is_some(),
            "live subscriptions must not consume the idle publication allowance"
        );
        sdk.release_subscription_relays(&id).await;
        assert!(sdk.client().relay(url).await.unwrap().is_some());
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn subscription_release_preserves_shared_socket_owners() {
        for owner in ["external", "acquisition", "publish"] {
            let relay = MockRelay::run().await.unwrap();
            let url = relay.url().await;
            let sdk = NostrSdkRelayClient::new(Client::default());
            if owner == "external" {
                sdk.client().add_relay(url.clone()).await.unwrap();
            }
            let id = SubscriptionId::new("ownership");
            sdk.add_subscription_relay(url.clone(), &id).await.unwrap();
            let mut lease = ScopedPublishRelayLease::new(sdk.clone());
            if owner == "acquisition" {
                assert!(sdk.ensure_read_relay(&url).await);
            }
            if owner == "publish" {
                lease.retain(&url).await.unwrap();
            }
            sdk.release_subscription_relays(&id).await;
            assert!(
                sdk.client().relay(url.clone()).await.unwrap().is_some(),
                "{owner}"
            );
            lease.release().await;
            if owner == "publish" {
                assert!(sdk.client().relay(url).await.unwrap().is_none());
            }
        }
    }

    /// A lost raw replay and EOSE leave coverage open even though the SDK has
    /// already cached the ciphertext and recorded the EOSE: the SDK's raw
    /// state is not adapter admission, and the live REQ is not resent.
    #[tokio::test]
    async fn sdk_seen_eose_is_not_admission() {
        let (relay, endpoint) = mock_endpoint().await;
        let (root, account_id, account) = registered_account().await;
        let adapter = NostrTransportAdapter::new(Arc::new(root.clone()));
        let group = cgka_traits::TransportGroupSubscription {
            group_id: cgka_traits::GroupId::new(vec![0xC3; 16]),
            transport_group_id: vec![0xD4; 32],
            endpoints: vec![endpoint.clone()],
            retained_since: None,
        };
        let stored = stored_group_event(&group.transport_group_id, 5_000);
        relay.add_event(stored.clone()).await.unwrap();
        relay
            .add_event(stored_group_event(&group.transport_group_id, 500))
            .await
            .unwrap();
        // The activation's only group batch.
        let group_req = NostrSubscription::GroupBatch {
            account_id: account_id.clone(),
            routes: Vec::new(),
            endpoints: group.endpoints.clone(),
            since: None,
            attempt: SubscriptionAttempt::INITIAL.next(),
            batch: 0,
        }
        .subscription_id();
        // Lose the live REQ's raw history and EOSE, but keep the native
        // frontier and dispatch every other payload normally.
        let lost = Arc::new(AtomicU64::new(0));
        let progressed = Arc::new(tokio::sync::Notify::new());
        let mut notifications = account.notifications();
        let consumer = tokio::spawn({
            let adapter = adapter.clone();
            let group_req = group_req.clone();
            let lost = lost.clone();
            let progressed = progressed.clone();
            let account = account.clone();
            let account_id = account_id.clone();
            async move {
                while let Some(notification) = notifications.next().await {
                    let NotificationUpdate::Notification(notification) = notification else {
                        panic!("the native frontier must not lose recovery proof notifications");
                    };
                    if let NostrSdkNotification::Payload {
                        notification: ClientNotification::Message { message, .. },
                        ..
                    } = &notification
                    {
                        match message.as_ref() {
                            RelayMessage::Event {
                                subscription_id, ..
                            } if subscription_id.as_str() == group_req => continue,
                            RelayMessage::EndOfStoredEvents {
                                subscription_id: id,
                                ..
                            } if id.as_str() == group_req => {
                                lost.fetch_add(1, Ordering::SeqCst);
                                progressed.notify_waiters();
                                continue;
                            }
                            _ => {}
                        }
                    }
                    dispatch_sdk_replay(notification, &adapter, Some(&account_id), &|reason| {
                        account.subscription_refusal(reason)
                    })
                    .await;
                    progressed.notify_waiters();
                }
            }
        });
        adapter
            .activate_account(crate::TransportAccountActivation {
                account_id: account_id.clone(),
                inbox_endpoints: vec![endpoint.clone()],
                group_subscriptions: vec![group],
                since: Some(Timestamp(1_000)),
            })
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let notified = progressed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if lost.load(Ordering::SeqCst) > 0
                    && adapter
                        .account_subscription_eose(&account_id)
                        .await
                        .relay_subscription_attempts_with_eose
                        > 0
                {
                    break;
                }
                notified.await;
            }
        })
        .await
        .expect("the relay answered both REQs, and the inbox's answer is recorded");
        let coverage = adapter.account_subscription_eose(&account_id).await;
        assert_eq!(coverage.relay_subscription_attempts, 2);
        assert_eq!(coverage.relay_subscription_attempts_with_eose, 1);
        assert!(!coverage.complete(), "the lost answer leaves coverage open");
        let floor = account.notification_loss_floor();
        assert!(
            adapter.take_replay_status(&account_id).await.loss.is_none(),
            "withheld input is not discarded buffered ciphertext"
        );
        let live_relay = account
            .client
            .relay(endpoint.as_str())
            .await
            .unwrap()
            .unwrap();
        let live_ids = live_relay
            .subscriptions()
            .await
            .into_keys()
            .collect::<HashSet<_>>();
        assert_eq!(live_ids.len(), 2);
        assert_eq!(
            live_relay
                .subscription(&SubscriptionId::new(group_req.clone()))
                .await
                .map(|data| data.received_eose()),
            Some(true),
            "SDK raw EOSE state is not adapter admission of the withheld range"
        );
        assert!(
            timeout(
                Duration::from_millis(100),
                receive_group(&adapter, &account_id)
            )
            .await
            .is_err(),
            "withheld history is not released"
        );
        assert_eq!(
            lost.load(Ordering::SeqCst),
            1,
            "the live REQ was not resent"
        );
        assert_eq!(account.notification_loss_floor(), floor);
        assert!(
            live_relay
                .subscriptions()
                .await
                .into_keys()
                .collect::<HashSet<_>>()
                == live_ids,
            "the SDK live REQ registry is unchanged"
        );
        consumer.abort();
        root.shutdown_accounts().await;
        relay.shutdown();
    }

    /// Each `CLOSED` is classified from its own reason, so a kept refusal
    /// stays pending even when a later close of the same id, after AUTH and a
    /// re-send, drops the REQ before the first notification is handled.
    #[test]
    fn sdk_subscription_refusal_classifies_each_close_on_its_own() {
        use SubscriptionRefusalDisposition::{Dropped, Pending};
        let pending = sdk_subscription_refusal("auth-required: sign in", Some(true));
        let dropped = sdk_subscription_refusal("restricted: members only", Some(true));
        assert_eq!(pending.disposition, Pending);
        assert_eq!(dropped.disposition, Dropped);
        assert_eq!(
            sdk_subscription_refusal("auth-required: sign in", Some(false)).disposition,
            Dropped
        );
        assert_eq!(
            sdk_subscription_refusal("auth-required: sign in", None).disposition,
            Pending
        );
        let custom = sdk_subscription_refusal("paywall: subscribe first", Some(true));
        assert_eq!(custom.category, None);
        assert_eq!(custom.disposition, Dropped);
    }

    fn signed_sdk_from_client(client: Client, keys: Keys) -> NostrSdkRelayClient {
        let account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
        NostrSdkRelayClient::with_account_signer(client, account_id, Arc::new(keys))
    }

    fn signed_sdk(keys: Keys) -> NostrSdkRelayClient {
        let signer = SdkSigner(Arc::new(keys.clone()));
        let client = Client::builder()
            .authenticator(nostr_sdk::authenticator::SignerAuthenticator::new(signer))
            .build();
        signed_sdk_from_client(client, keys)
    }

    #[derive(Debug)]
    struct TestPublishGossip {
        database: Arc<dyn NostrDatabase>,
        reject: AtomicBool,
        observations: Mutex<Vec<(EventId, DatabaseEventStatus)>>,
    }

    impl NostrGossip for TestPublishGossip {
        fn process<'a>(
            &'a self,
            event: &'a Event,
            relay_url: Option<&'a RelayUrl>,
        ) -> BoxedFuture<'a, Result<(), GossipError>> {
            Box::pin(async move {
                assert!(
                    relay_url.is_none(),
                    "outbound callbacks have no source relay"
                );
                let status = self
                    .database
                    .check_id(&event.id)
                    .await
                    .map_err(GossipError::storage)?;
                self.observations.lock().await.push((event.id, status));
                if self.reject.load(Ordering::Relaxed) {
                    Err(GossipError::storage(std::io::Error::other(
                        "custom gossip rejected event",
                    )))
                } else {
                    Ok(())
                }
            })
        }

        fn status<'a>(
            &'a self,
            _public_key: &'a PublicKey,
            _list: GossipListKind,
        ) -> BoxedFuture<'a, Result<GossipPublicKeyStatus, GossipError>> {
            Box::pin(async { Ok(GossipPublicKeyStatus::Updated) })
        }

        fn update_fetch_attempt<'a>(
            &'a self,
            _public_key: &'a PublicKey,
            _list: GossipListKind,
        ) -> BoxedFuture<'a, Result<(), GossipError>> {
            Box::pin(async { Ok(()) })
        }

        fn outdated_public_keys(
            &self,
            _list: GossipListKind,
            _limit: NonZeroUsize,
        ) -> BoxedFuture<'_, Result<BTreeSet<OutdatedPublicKey>, GossipError>> {
            Box::pin(async { Ok(BTreeSet::new()) })
        }

        fn get_best_relays<'a>(
            &'a self,
            _public_key: &'a PublicKey,
            _selection: BestRelaySelection,
            _allowed: GossipAllowedRelays,
        ) -> BoxedFuture<'a, Result<HashSet<RelayUrl>, GossipError>> {
            Box::pin(async { Ok(HashSet::new()) })
        }
    }

    fn group_publish_request(endpoint: TransportEndpoint) -> NostrEventPublishRequest {
        NostrEventPublishRequest {
            endpoints: vec![endpoint],
            event: signed_group_event_dto(),
            required_acks: 1,
        }
    }

    async fn publish_group_event(
        sdk: &NostrSdkRelayClient,
        endpoint: &TransportEndpoint,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        sdk.publish_event(std::slice::from_ref(endpoint), &signed_group_event_dto(), 1)
            .await
    }

    async fn idle_writer() -> (NostrSdkRelayClient, TransportEndpoint) {
        let (endpoint, _, _) = counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        publish_group_event(&sdk, &endpoint).await.unwrap();
        (sdk, endpoint)
    }

    fn key_package_deletion(keys: &Keys) -> NostrTransportEvent {
        use crate::KIND_MARMOT_KEY_PACKAGE;
        NostrTransportEvent::new_unsigned(
            keys.public_key().to_hex(),
            5,
            vec![
                vec!["e".into(), "11".repeat(32)],
                vec!["k".into(), KIND_MARMOT_KEY_PACKAGE.to_string()],
            ],
            String::new(),
            &cgka_traits::SystemWallClock,
        )
    }

    /// Build a kind-445 group event DTO pre-signed by a fresh ephemeral key,
    /// matching the production peeler wrap path (spec/transports/nostr.md:64-66).
    /// The publish path rejects unsigned 445s, so publish tests must pre-sign.
    fn signed_group_event_dto() -> NostrTransportEvent {
        let ephemeral = Keys::generate();
        let signed = EventBuilder::new(Kind::MlsGroupMessage, "outer encrypted body")
            .tags([Tag::custom("h", ["cc".repeat(32)])])
            .custom_created_at(NostrTimestamp::from_secs(1_700_000_010))
            .finalize(&ephemeral)
            .expect("sign ephemeral 445");
        NostrTransportEvent::from_nostr_event(&signed).expect("dto from signed event")
    }

    #[tokio::test]
    async fn three_relay_copies_build_one_ingest_dto() {
        let mut relays = Vec::new();
        let mut endpoints = Vec::new();
        let event = EventBuilder::new(Kind::MlsGroupMessage, "one shared ciphertext")
            .tag(Tag::custom("h", ["c3".repeat(32)]))
            .finalize(&Keys::generate())
            .unwrap();
        for _ in 0..3 {
            let relay = MockRelay::run().await.unwrap();
            relay.add_event(event.clone()).await.unwrap();
            endpoints.push(TransportEndpoint(relay.url().await.to_string()));
            relays.push(relay);
        }
        let account = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
        let group = cgka_traits::GroupId::new(vec![0xb2; 16]);
        let sdk = NostrSdkRelayClient::new(Client::default());
        let adapter = NostrTransportAdapter::new(Arc::new(sdk.clone()));
        let mut notifications = sdk.notifications();
        let activation = crate::TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoints[0].clone()],
            group_subscriptions: vec![crate::TransportGroupSubscription {
                group_id: group.clone(),
                transport_group_id: vec![0xc3; 32],
                endpoints: endpoints.clone(),
                retained_since: None,
            }],
            since: None,
        };
        adapter.activate_account(activation.clone()).await.unwrap();
        let mut copies = Vec::new();
        let mut deferred = Vec::new();
        timeout(Duration::from_secs(10), async {
            while copies.len() != 3 {
                let NotificationUpdate::Notification(notification) =
                    notifications.next().await.unwrap()
                else {
                    panic!("the three-relay proof must not lose notifications")
                };
                if let NostrSdkNotification::Payload {
                    notification: ClientNotification::Message { message, .. },
                    ..
                } = &notification
                {
                    match message.as_ref() {
                        RelayMessage::EndOfStoredEvents { .. } => {
                            deferred.push(notification);
                            continue;
                        }
                        RelayMessage::Event {
                            event: received, ..
                        } if received.id == event.id => {
                            copies.push(notification.clone());
                        }
                        _ => {}
                    }
                }
                dispatch_sdk_replay(notification, &adapter, Some(&account), &|reason| {
                    sdk.subscription_refusal(reason)
                })
                .await;
            }
        })
        .await
        .expect("all three relay copies arrive");
        assert_eq!(adapter.sdk_dto_builds.load(Ordering::Relaxed), 1);
        {
            let state = adapter.state.read().await;
            let coverage = &state.account_replay_coverage[&account];
            let held = &coverage.groups[&group].events[&event.id.to_bytes()];
            assert_eq!(held.owners, 3, "every relay retains its own source claim");
            assert_eq!(
                coverage
                    .stored
                    .values()
                    .flat_map(|relays| relays.values())
                    .map(|stored| stored.tally().events)
                    .sum::<usize>(),
                3
            );
        }
        // SDK's id-only verification cache can emit a later copy with altered
        // bytes. Reuse authenticated body metadata, never its changed payload.
        let mut tampered = copies[0].clone();
        if let NostrSdkNotification::Payload {
            notification: ClientNotification::Message { message, .. },
            ..
        } = &mut tampered
            && let RelayMessage::Event { event, .. } = message.as_mut()
        {
            event.to_mut().content = "tampered duplicate".into();
            event.to_mut().created_at = NostrTimestamp::from_secs(1);
        }
        dispatch_sdk_replay(tampered, &adapter, Some(&account), &|reason| {
            sdk.subscription_refusal(reason)
        })
        .await;
        assert_eq!(adapter.sdk_dto_builds.load(Ordering::Relaxed), 1);
        {
            let state = adapter.state.read().await;
            let coverage = &state.account_replay_coverage[&account];
            assert!(
                coverage
                    .stored
                    .values()
                    .flat_map(|relays| relays.values())
                    .map(|stored| stored.tally())
                    .filter(|tally| tally.events > 0)
                    .all(|tally| tally.oldest == Some(event.created_at.as_secs()))
            );
        }
        for notification in deferred {
            dispatch_sdk_replay(notification, &adapter, Some(&account), &|reason| {
                sdk.subscription_refusal(reason)
            })
            .await;
        }
        let delivery = timeout(Duration::from_secs(10), async {
            loop {
                let update = tokio::select! {
                    delivery = receive_group(&adapter, &account) => break delivery,
                    update = notifications.next() => update.unwrap(),
                };
                let NotificationUpdate::Notification(notification) = update else {
                    panic!("EOSE notifications must remain ordered")
                };
                dispatch_sdk_replay(notification, &adapter, Some(&account), &|reason| {
                    sdk.subscription_refusal(reason)
                })
                .await;
            }
        })
        .await
        .unwrap();
        let dto = NostrTransportEvent::from_transport_message(&delivery.message).unwrap();
        assert_eq!(dto.content, event.content);
        assert_eq!(dto.created_at, event.created_at.as_secs());
        for notification in copies {
            dispatch_sdk_replay(notification, &adapter, Some(&account), &|reason| {
                sdk.subscription_refusal(reason)
            })
            .await;
        }
        assert_eq!(
            adapter.sdk_dto_builds.load(Ordering::Relaxed),
            1,
            "released live duplicates also avoid conversion"
        );
        assert_eq!(adapter.delivery_spread().await.spread.sample_count(), 2);
        // A fresh replay has the SDK-cached id but no held body to trust.
        adapter.deactivate_account(&account).await.unwrap();
        adapter.activate_account(activation).await.unwrap();
        let request = adapter.state.read().await.account_replay_coverage[&account]
            .windows
            .iter()
            .find_map(|(id, window)| {
                matches!(window.scope, crate::ReplayScope::Groups(_)).then(|| id.clone())
            })
            .unwrap();
        let mut altered = event.clone();
        altered.created_at = NostrTimestamp::from_secs(1);
        assert!(matches!(
            adapter
                .handle_sdk_group_copy(
                    &altered,
                    endpoints[0].clone(),
                    request.clone(),
                    Some(&account)
                )
                .await,
            Err(TransportAdapterError::InvalidInboundSignature)
        ));
        altered.kind = Kind::TextNote;
        dispatch_sdk_notification(
            ClientNotification::Message {
                relay_url: RelayUrl::parse(endpoints[0].as_str()).unwrap(),
                message: Box::new(RelayMessage::Event {
                    subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(request)),
                    event: std::borrow::Cow::Owned(altered),
                }),
            },
            &adapter,
            Some(&account),
            &|reason| sdk.subscription_refusal(reason),
        )
        .await;
        {
            let state = adapter.state.read().await;
            assert!(
                state.account_replay_coverage[&account]
                    .stored
                    .values()
                    .flat_map(|relays| relays.values())
                    .map(|stored| stored.tally())
                    .all(|tally| tally.events == 0 && tally.oldest.is_none())
            );
        }
        sdk.client().shutdown().await;
        drop(relays);
    }

    /// The SDK remembers the event before the account has admitted any bytes.
    /// Replacing that activation must recover the exact ciphertext through a
    /// new raw copy, while queued notifications from the old REQ stay fenced.
    #[tokio::test]
    async fn sdk_seen_replay_survives_reset() {
        for account_scoped in [false, true] {
            let (relay, endpoint) = mock_endpoint().await;
            let event = EventBuilder::new(Kind::MlsGroupMessage, "staged old ciphertext")
                .tag(Tag::custom("h", ["c3".repeat(32)]))
                .finalize(&Keys::generate())
                .unwrap();
            relay.add_event(event.clone()).await.unwrap();
            let account = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
            let sdk = NostrSdkRelayClient::new(Client::default());
            let adapter = NostrTransportAdapter::new(Arc::new(sdk.clone()));
            // Install the real SDK receiver before the first REQ can answer.
            let mut notifications = sdk.notifications();
            let scope = account_scoped.then_some(&account);
            let activation = crate::TransportAccountActivation {
                account_id: account.clone(),
                inbox_endpoints: vec![endpoint.clone()],
                group_subscriptions: vec![crate::TransportGroupSubscription {
                    group_id: cgka_traits::GroupId::new(vec![0xb2; 16]),
                    transport_group_id: vec![0xc3; 32],
                    endpoints: vec![endpoint],
                    retained_since: None,
                }],
                since: None,
            };
            adapter.activate_account(activation.clone()).await.unwrap();

            let mut deferred_event = None;
            let mut old_raw = None;
            let mut old_subscription = None;
            let old_eose = timeout(Duration::from_secs(10), async {
                loop {
                    let NotificationUpdate::Notification(notification) =
                        notifications.next().await.unwrap()
                    else {
                        panic!("the real SDK frontier must not lose the reset proof");
                    };
                    match &notification {
                        NostrSdkNotification::Payload {
                            notification:
                                ClientNotification::Event {
                                    event: received, ..
                                },
                            ..
                        } if received.id == event.id => {
                            // Model an SDK Event already queued when its raw
                            // replay is staged, but handled after replacement.
                            deferred_event = Some(notification);
                            continue;
                        }
                        NostrSdkNotification::Payload {
                            notification: ClientNotification::Message { message, .. },
                            ..
                        } => match message.as_ref() {
                            RelayMessage::Event {
                                subscription_id,
                                event: received,
                            } if received.id == event.id => {
                                old_subscription = Some(subscription_id.to_string());
                                old_raw = Some(notification.clone());
                            }
                            RelayMessage::EndOfStoredEvents {
                                subscription_id: id,
                                ..
                            } if old_subscription.as_deref() == Some(id.as_str()) => {
                                // Leave a partial replay staged in the adapter,
                                // although the SDK has already consumed EOSE.
                                break notification;
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                    dispatch_sdk_replay(notification, &adapter, scope, &|reason| {
                        sdk.subscription_refusal(reason)
                    })
                    .await;
                }
            })
            .await
            .expect("the old REQ stages its stored event before EOSE");
            assert!(adapter.take_replay_status(&account).await.pending);
            assert!(!group_message_ready(&adapter, &account).await);
            assert_eq!(
                sdk.client.database().check_id(&event.id).await.unwrap(),
                DatabaseEventStatus::Saved,
                "the SDK already deduplicates this ciphertext"
            );
            assert!(
                sdk.client
                    .database()
                    .event_by_id(&event.id)
                    .await
                    .unwrap()
                    .is_none(),
                "the default SDK cache does not retain bytes for recovery"
            );

            adapter.activate_account(activation).await.unwrap();
            let deferred_event = deferred_event.expect("the SDK emitted the first-seen Event");
            let old_raw = old_raw.expect("the relay emitted its raw copy");
            for notification in [deferred_event.clone(), old_raw.clone(), old_eose] {
                dispatch_sdk_replay(notification, &adapter, scope, &|reason| {
                    sdk.subscription_refusal(reason)
                })
                .await;
            }
            assert!(
                !group_message_ready(&adapter, &account).await,
                "retired Event/raw/EOSE cannot release the cancelled partial replay"
            );

            let mut successor_raw = None;
            let mut successor_subscription = None;
            timeout(Duration::from_secs(10), async {
                loop {
                    let NotificationUpdate::Notification(notification) =
                        notifications.next().await.unwrap()
                    else {
                        panic!("the real SDK frontier must not lose the successor proof");
                    };
                    let mut replay_done = false;
                    match &notification {
                        NostrSdkNotification::Payload {
                            notification:
                                ClientNotification::Event {
                                    event: received, ..
                                },
                            ..
                        } if received.id == event.id => {
                            panic!("the SDK must deduplicate the successor's Event copy");
                        }
                        NostrSdkNotification::Payload {
                            notification: ClientNotification::Message { message, .. },
                            ..
                        } => match message.as_ref() {
                            RelayMessage::Event {
                                subscription_id,
                                event: received,
                            } if received.id == event.id => {
                                assert_ne!(Some(subscription_id.to_string()), old_subscription);
                                successor_subscription = Some(subscription_id.to_string());
                                successor_raw = Some(notification.clone());
                            }
                            RelayMessage::EndOfStoredEvents {
                                subscription_id: id,
                                ..
                            } if successor_subscription.as_deref() == Some(id.as_str()) => {
                                assert!(adapter.take_replay_status(&account).await.pending);
                                assert!(!group_message_ready(&adapter, &account).await);
                                replay_done = true;
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                    dispatch_sdk_replay(notification, &adapter, scope, &|reason| {
                        sdk.subscription_refusal(reason)
                    })
                    .await;
                    if replay_done {
                        break;
                    }
                }
            })
            .await
            .expect("the successor receives a raw copy despite SDK Event dedup");
            let delivery = timeout(Duration::from_secs(5), receive_group(&adapter, &account))
                .await
                .expect("the successor releases the SDK-seen ciphertext");
            assert_eq!(delivery.account_id, account);
            let expected = NostrTransportEvent::from_nostr_event(&event)
                .unwrap()
                .to_transport_message()
                .unwrap();
            assert_eq!(delivery.message, expected);

            // Once live, neither late retired notifications nor repeated raw
            // copies may undo deduplication at the adapter admission boundary.
            for notification in [
                deferred_event,
                old_raw,
                successor_raw.expect("the successor's actual relay copy"),
            ] {
                dispatch_sdk_replay(notification, &adapter, scope, &|reason| {
                    sdk.subscription_refusal(reason)
                })
                .await;
            }
            assert!(
                timeout(
                    Duration::from_millis(100),
                    receive_group(&adapter, &account)
                )
                .await
                .is_err(),
                "the recovered ciphertext reaches the consumer exactly once"
            );
            sdk.client.shutdown().await;
            relay.shutdown();
        }
    }

    #[test]
    fn relay_rejection_endpoint_failure_maps_machine_readable_prefix() {
        for (message, category, kind, summary) in [
            (
                "invalid: event too large: 999999999",
                TransportEndpointRejectionCategory::TooLarge,
                TransportEndpointFailureKind::TerminalRejected,
                "relay rejected event (too-large)",
            ),
            (
                "invalid: payload too large: secret https://evil.example",
                TransportEndpointRejectionCategory::Invalid,
                TransportEndpointFailureKind::TerminalRejected,
                "relay rejected event (invalid)",
            ),
            (
                "invalid: event too large: 42 extra",
                TransportEndpointRejectionCategory::Invalid,
                TransportEndpointFailureKind::TerminalRejected,
                "relay rejected event (invalid)",
            ),
            (
                "invalid: event too large: ",
                TransportEndpointRejectionCategory::Invalid,
                TransportEndpointFailureKind::TerminalRejected,
                "relay rejected event (invalid)",
            ),
            (
                "auth-required: account secret at https://evil.example/auth",
                TransportEndpointRejectionCategory::AuthRequired,
                TransportEndpointFailureKind::RetryableUnavailable,
                "relay rejected event (auth-required)",
            ),
            (
                "restricted: kind 5 disabled at https://evil.example/policy",
                TransportEndpointRejectionCategory::Restricted,
                TransportEndpointFailureKind::TerminalRejected,
                "relay rejected event (restricted)",
            ),
            (
                "invalid: leaked event payload",
                TransportEndpointRejectionCategory::Invalid,
                TransportEndpointFailureKind::TerminalRejected,
                "relay rejected event (invalid)",
            ),
            (
                "unsupported: kind 5",
                TransportEndpointRejectionCategory::Unsupported,
                TransportEndpointFailureKind::TerminalRejected,
                "relay rejected event (unsupported)",
            ),
        ] {
            let failure = relay_rejection_endpoint_failure(
                TransportEndpoint("wss://relay.example".into()),
                message,
            );
            assert_eq!(failure.rejection_category, Some(category));
            assert_eq!(failure.kind, kind);
            assert_eq!(failure.reason, summary);
            assert!(!failure.reason.contains("evil.example"));
            assert!(!failure.reason.contains("leaked event payload"));
        }
    }

    #[test]
    fn generic_error_prefix_is_not_treated_as_proof_of_terminal_rejection() {
        let failure = relay_rejection_endpoint_failure(
            TransportEndpoint("wss://relay.example".into()),
            "error: SDK send failed",
        );

        assert_eq!(failure.kind, TransportEndpointFailureKind::PossiblyExposed);
        assert_eq!(
            failure.rejection_category,
            Some(TransportEndpointRejectionCategory::Error)
        );
        assert_eq!(failure.reason, "publish acknowledgement unknown (error)");
    }

    #[test]
    fn strong_size_failure_requires_every_target_and_no_acceptance() {
        let a = TransportEndpoint("wss://first.example".into());
        let b = TransportEndpoint("wss://second.example".into());
        let targets = vec![a.clone(), b.clone()];
        let failure = |endpoint: &TransportEndpoint| TransportEndpointFailure {
            pre_send: false,
            endpoint: endpoint.clone(),
            reason: "relay rejected event (too-large)".into(),
            kind: TransportEndpointFailureKind::TerminalRejected,
            rejection_category: Some(TransportEndpointRejectionCategory::TooLarge),
            size_class: Some(EventSizeClass::Under64Kib),
            required_pow_difficulty: None,
        };
        let classify = |accepted, failed, timed_out| {
            let error = NostrSdkRelayClient::finish_publish_outcome(
                cgka_traits::MessageId::new(vec![3; 32]),
                accepted,
                failed,
                2,
                timed_out,
                &targets,
            )
            .expect_err("below the two-target acknowledgement goal");
            let TransportAdapterError::PublishEndpoints(failure) = error else {
                panic!("expected endpoint failure")
            };
            failure.event_size_class
        };
        assert_eq!(
            classify(vec![], vec![failure(&a), failure(&b)], false),
            Some(EventSizeClass::Under64Kib)
        );
        assert_eq!(
            classify(vec![], vec![failure(&a)], false),
            None,
            "partial report is no proof"
        );
        let mut offline = failure(&b);
        offline.kind = TransportEndpointFailureKind::RetryableUnavailable;
        offline.rejection_category = None;
        offline.size_class = None;
        assert_eq!(classify(vec![], vec![failure(&a), offline], false), None);
        let mut unknown_size = failure(&b);
        unknown_size.size_class = None;
        assert_eq!(
            classify(vec![], vec![failure(&a), unknown_size], false),
            None
        );
        let mut other_bucket = failure(&b);
        other_bucket.size_class = Some(EventSizeClass::Over4Mib);
        assert_eq!(
            classify(vec![], vec![failure(&a), other_bucket], false),
            None
        );
        assert_eq!(classify(vec![], vec![failure(&a), failure(&b)], true), None);
        assert_eq!(
            classify(
                vec![TransportEndpointReceipt {
                    endpoint: a,
                    accepted_at: None,
                    ack_kind: None
                }],
                vec![failure(&b)],
                false
            ),
            None
        );
    }

    #[test]
    fn finish_publish_outcome_success_retains_failures_supplied_to_helper() {
        // Exercises `finish_publish_outcome` directly. Production fan-out stops
        // once quorum is met and does not append failures from aborted tasks;
        // see `publish_event_does_not_wait_for_silent_relays_once_required_acks_are_met`.
        let message_id = cgka_traits::MessageId::new(vec![0xD7; 32]);
        let accepted = vec![TransportEndpointReceipt {
            endpoint: TransportEndpoint("wss://good.example".into()),
            accepted_at: None,
            ack_kind: None,
        }];
        let failed = vec![TransportEndpointFailure {
            pre_send: false,
            size_class: None,
            required_pow_difficulty: None,
            endpoint: TransportEndpoint("wss://bad.example".into()),
            reason: "relay rejected event (auth-required)".to_owned(),
            kind: TransportEndpointFailureKind::TerminalRejected,
            rejection_category: Some(TransportEndpointRejectionCategory::AuthRequired),
        }];
        let outcome = NostrSdkRelayClient::finish_publish_outcome(
            message_id,
            accepted,
            failed.clone(),
            1,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(outcome.failed, failed);
    }

    #[test]
    fn relay_duplicate_acknowledgement_accepts_only_duplicate_prefix() {
        assert!(relay_duplicate_acknowledgement(
            "duplicate: already have this event"
        ));
        assert!(!relay_duplicate_acknowledgement("blocked: policy"));
        assert!(!relay_duplicate_acknowledgement("relay rejected event"));
        assert!(!relay_duplicate_acknowledgement(
            "not-duplicate: already stored"
        ));
        assert!(!relay_duplicate_acknowledgement(
            "Duplicate: already stored"
        ));
        assert!(!relay_duplicate_acknowledgement(""));
        assert_eq!(typed_relay_ack_kind(None), None);
        assert_eq!(typed_relay_ack_kind(Some(&EventSendStatus::Sent)), None);
    }

    #[test]
    fn relay_endpoint_publish_accepted_treats_duplicate_failure_as_success() {
        assert!(relay_endpoint_publish_accepted(
            false,
            Some("duplicate: already have this event")
        ));
        assert!(!relay_endpoint_publish_accepted(
            false,
            Some("blocked: policy")
        ));
        assert!(!relay_endpoint_publish_accepted(
            false,
            Some("error: unknown")
        ));
        assert!(!relay_endpoint_publish_accepted(false, None));
        assert!(relay_endpoint_publish_accepted(true, None));
    }

    #[test]
    fn publish_failure_error_display_carries_no_relay_url() {
        // Per-endpoint failure reasons are joined into
        // `TransportAdapterError::Publish` Display, which upper layers may
        // log; the privacy invariant forbids relay URLs there. The endpoint
        // stays available on the structured failure record only.
        let endpoint = TransportEndpoint("wss://private-relay.example".into());
        let err = NostrSdkRelayClient::finish_publish_outcome(
            cgka_traits::MessageId::new(vec![0xD4; 32]),
            Vec::new(),
            vec![TransportEndpointFailure {
                pre_send: false,
                size_class: None,
                required_pow_difficulty: None,
                endpoint: endpoint.clone(),
                reason: "connect relay failed".to_owned(),
                kind: TransportEndpointFailureKind::RetryableUnavailable,
                rejection_category: None,
            }],
            1,
            false,
            &[],
        )
        .unwrap_err();

        let rendered = err.to_string();
        assert!(!rendered.contains("private-relay.example"), "{rendered}");
        assert!(rendered.contains("connect relay failed"), "{rendered}");
    }

    #[test]
    fn zero_required_acks_still_requires_one_acceptance() {
        let message_id = cgka_traits::MessageId::new(vec![0xD5; 32]);
        let no_acceptance = NostrSdkRelayClient::finish_publish_outcome(
            message_id.clone(),
            Vec::new(),
            Vec::new(),
            0,
            false,
            &[],
        );
        assert!(matches!(
            no_acceptance,
            Err(TransportAdapterError::Publish(_))
        ));

        let accepted = vec![TransportEndpointReceipt {
            endpoint: TransportEndpoint("wss://relay.example".into()),
            accepted_at: None,
            ack_kind: None,
        }];
        let outcome = NostrSdkRelayClient::finish_publish_outcome(
            message_id,
            accepted.clone(),
            Vec::new(),
            0,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(outcome.accepted, accepted);
    }

    #[test]
    fn group_subscription_plan_uses_mls_group_kind_h_tag_and_since() {
        let account_id = MemberId::new(vec![0xA1; 32]);
        let group_id = cgka_traits::GroupId::new(vec![0xB2; 32]);
        let transport_group_id = vec![0xC3; 32];
        let endpoint = TransportEndpoint("wss://group.example".into());

        let subscription = NostrSubscription::Group {
            account_id: account_id.clone(),
            group_id: group_id.clone(),
            transport_group_id: transport_group_id.clone(),
            endpoints: vec![endpoint.clone()],
            since: Some(Timestamp(1_700_000_000)),
            attempt: SubscriptionAttempt::INITIAL,
        };
        let expected_subscription_id = SubscriptionId::new(subscription.subscription_id());
        let plan = NostrSdkRelayClient::plan_subscription(&subscription).expect("plan");

        assert_eq!(plan.account_id, account_id);
        assert_eq!(plan.endpoints[0].to_string(), endpoint.0);
        assert_eq!(plan.subscription_id, expected_subscription_id);
        assert!(
            plan.subscription_id
                .to_string()
                .starts_with("marmot:group:")
        );
        assert!(plan.subscription_id.to_string().len() <= 64);
        let json = serde_json::to_value(&plan.filter).unwrap();
        assert_eq!(json["kinds"], serde_json::json!([445]));
        assert_eq!(
            json["#h"],
            serde_json::json!([hex::encode(&transport_group_id)])
        );
        assert_eq!(json["since"], serde_json::json!(1_700_000_000));
    }

    fn relay(url: &str) -> RelayUrl {
        RelayUrl::parse(url).expect("relay url")
    }

    #[tokio::test]
    async fn registration_log_pairs_each_endpoint_with_its_acceptance() {
        let up = MockRelay::run().await.unwrap();
        let healthy = up.url().await;
        let (_, down) = unreachable_endpoint().await;
        let sdk = fast_retry_sdk();
        wait_until_refusing(&sdk, &down).await;
        let subscription = group_subscription(0xa1, 0xc3, &[down.clone(), healthy.clone()]);
        let report = sdk.subscribe_reporting(subscription).await.unwrap();
        assert_eq!(report.owed_relays, 1);
        assert_eq!(report.refused_relays, 0);
        let outcomes = sdk
            .take_subscription_registrations(&MemberId::new(vec![0xa1; 32]))
            .await;
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.contains(&RelayRegistrationOutcome {
            relay_url: healthy.to_string(),
            accepted: true
        }));
        assert!(outcomes.contains(&RelayRegistrationOutcome {
            relay_url: down.to_string(),
            accepted: false
        }));
        sdk.shutdown().await;
        up.shutdown();
    }

    #[test]
    fn registration_log_merge_is_monotonic_ok() {
        let one = relay("wss://one.example");
        let mut log = HashMap::new();
        // A first subscription misses the relay, a second lands on it: the
        // relay counts as registered for the rebuild as a whole.
        merge_registration_log(&mut log, [(one.clone(), false)]);
        merge_registration_log(&mut log, [(one.clone(), true)]);
        assert_eq!(log.get(&one), Some(&true));
        // A later miss must not flip an already-accepted relay back to failed.
        merge_registration_log(&mut log, [(one.clone(), false)]);
        assert_eq!(log.get(&one), Some(&true));
    }

    #[tokio::test]
    async fn take_subscription_registrations_drains_sorted_and_resets() {
        let client = Client::builder().build();
        let sdk = NostrSdkRelayClient::new(client);
        let account = MemberId::new(vec![0xA1; 32]);
        // Seed the log directly (the network subscribe path is exercised by the
        // MockRelay tests below); this pins the drain/sort/reset contract the
        // app relies on for one audit row per rebuild.
        merge_registration_log(
            sdk.registration_log
                .lock()
                .await
                .entry(account.clone())
                .or_default(),
            [
                (relay("wss://b.example"), true),
                (relay("wss://a.example"), false),
            ],
        );
        let outcomes = sdk.take_subscription_registrations(&account).await;
        assert_eq!(
            outcomes,
            vec![
                RelayRegistrationOutcome {
                    relay_url: "wss://a.example".into(),
                    accepted: false,
                },
                RelayRegistrationOutcome {
                    relay_url: "wss://b.example".into(),
                    accepted: true,
                },
            ]
        );
        // Draining resets: a subsequent rebuild starts from an empty log.
        assert!(
            sdk.take_subscription_registrations(&account)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn take_subscription_registrations_is_scoped_to_the_draining_account() {
        // The one relay plane per app shares this log across every account while
        // account workers subscribe concurrently. A drain must return only the
        // draining account's registrations: a global drain lets account A's
        // rebuild row absorb account B's relays and leaves B's own drain empty —
        // a misattribution in a trust-critical forensic channel (PR #825).
        let client = Client::builder().build();
        let sdk = NostrSdkRelayClient::new(client);
        let account_a = MemberId::new(vec![0xA1; 32]);
        let account_b = MemberId::new(vec![0xB2; 32]);
        // Interleave two accounts' subscribe outcomes, each landing on its own
        // relay, into the shared log.
        merge_registration_log(
            sdk.registration_log
                .lock()
                .await
                .entry(account_a.clone())
                .or_default(),
            [(relay("wss://a.example"), true)],
        );
        merge_registration_log(
            sdk.registration_log
                .lock()
                .await
                .entry(account_b.clone())
                .or_default(),
            [(relay("wss://b.example"), true)],
        );

        // A's drain returns only A's relay...
        assert_eq!(
            sdk.take_subscription_registrations(&account_a).await,
            vec![RelayRegistrationOutcome {
                relay_url: "wss://a.example".into(),
                accepted: true,
            }]
        );
        // ...leaving B's registration intact for B's own rebuild row.
        assert_eq!(
            sdk.take_subscription_registrations(&account_b).await,
            vec![RelayRegistrationOutcome {
                relay_url: "wss://b.example".into(),
                accepted: true,
            }]
        );
        // Each account's bucket resets independently on its own drain.
        assert!(
            sdk.take_subscription_registrations(&account_a)
                .await
                .is_empty()
        );
        assert!(
            sdk.take_subscription_registrations(&account_b)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn unsubscribe_account_drops_the_undrained_registration_bucket() {
        // A sign-out between a subscribe and the next sync's drain must not
        // orphan the bucket: a later reactivation would OR-merge fresh
        // registrations into the stale session's relays and misstate the next
        // `subscription_rebuild` audit row (PR #825 follow-up).
        let client = Client::builder().build();
        let sdk = NostrSdkRelayClient::new(client);
        let account = MemberId::new(vec![0xC3; 32]);
        merge_registration_log(
            sdk.registration_log
                .lock()
                .await
                .entry(account.clone())
                .or_default(),
            [(relay("wss://stale.example"), true)],
        );

        sdk.unsubscribe_account(&account, &[]).await.unwrap();

        assert!(
            sdk.take_subscription_registrations(&account)
                .await
                .is_empty(),
            "sign-out must drop the account's undrained registrations"
        );
    }

    #[test]
    fn account_inbox_subscription_plan_uses_giftwrap_p_tag() {
        let keys = Keys::generate();
        let account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
        let endpoint = TransportEndpoint("wss://inbox.example".into());

        let subscription = inbox_subscription(
            account_id.clone(),
            endpoint.clone(),
            None,
            SubscriptionAttempt::INITIAL,
        );
        let expected_subscription_id = SubscriptionId::new(subscription.subscription_id());
        let plan = NostrSdkRelayClient::plan_subscription(&subscription).expect("plan");

        assert_eq!(plan.account_id, account_id);
        assert_eq!(plan.endpoints[0].to_string(), endpoint.0);
        assert_eq!(plan.subscription_id, expected_subscription_id);
        assert!(
            plan.subscription_id
                .to_string()
                .starts_with("marmot:inbox:")
        );
        assert!(plan.subscription_id.to_string().len() <= 64);
        let json = serde_json::to_value(&plan.filter).unwrap();
        assert_eq!(json["kinds"], serde_json::json!([1059]));
        assert_eq!(json["#p"], serde_json::json!([keys.public_key().to_hex()]));
    }

    #[test]
    fn subscription_plan_digest_is_endpoint_order_insensitive() {
        let account_id = MemberId::new(vec![0xA1; 32]);
        let group_id = cgka_traits::GroupId::new(vec![0xB2; 32]);
        let transport_group_id = vec![0xC3; 32];
        let endpoint_a = TransportEndpoint("wss://a.example".into());
        let endpoint_b = TransportEndpoint("wss://b.example".into());

        let first = NostrSdkRelayClient::plan_subscription(&NostrSubscription::Group {
            account_id: account_id.clone(),
            group_id: group_id.clone(),
            transport_group_id: transport_group_id.clone(),
            endpoints: vec![endpoint_a.clone(), endpoint_b.clone()],
            since: None,
            attempt: SubscriptionAttempt::INITIAL,
        })
        .expect("first plan");
        let second = NostrSdkRelayClient::plan_subscription(&NostrSubscription::Group {
            account_id,
            group_id,
            transport_group_id,
            endpoints: vec![endpoint_b, endpoint_a],
            since: None,
            attempt: SubscriptionAttempt::INITIAL,
        })
        .expect("second plan");

        assert_eq!(first.subscription_id, second.subscription_id);
    }

    #[tokio::test]
    async fn relay_health_summarizes_sdk_status_without_relay_urls() {
        let client = Client::builder().build();
        client.add_relay("wss://relay-one.example").await.unwrap();
        client.add_relay("wss://relay-two.example").await.unwrap();
        let sdk = NostrSdkRelayClient::new(client);

        let health = sdk.relay_health().await;

        assert_eq!(health.total_relays, 2);
        assert_eq!(health.initialized, 2);
        assert_eq!(health.connected, 0);
        assert_eq!(health.connection_attempts, 0);
        assert_eq!(health.connection_successes, 0);
        let debug = format!("{health:?}");
        assert!(!debug.contains("relay-one"));
        assert!(!debug.contains("relay-two"));
        assert!(!debug.contains("wss://"));
    }

    #[tokio::test]
    async fn unsigned_group_event_is_rejected_not_account_signed() {
        // spec/transports/nostr.md:64-66 — a kind-445 group event's pubkey MUST
        // be a fresh ephemeral key and MUST NOT be the sender's account
        // identity. event_for_publish must fail closed on an unsigned 445
        // rather than stamp the account signer onto the routing-visible
        // envelope.
        let keys = Keys::generate();
        let sdk = signed_sdk(keys.clone());
        let dto = NostrTransportEvent {
            id: "11".repeat(32),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_010,
            kind: KIND_MARMOT_GROUP_MESSAGE,
            tags: vec![vec!["h".into(), "cc".repeat(32)]],
            content: "outer encrypted body".into(),
            sig: None,
        };

        let err = sdk
            .event_for_publish(&dto)
            .await
            .expect_err("unsigned kind-445 must be rejected");

        assert!(matches!(err, TransportAdapterError::Publish(_)));
        assert!(err.to_string().contains("kind-445"));
        assert!(
            sign_transport_event_for_publish(Arc::new(keys.clone()), &dto)
                .await
                .expect_err("shared signing path must reject unsigned kind-445")
                .to_string()
                .contains("kind-445")
        );

        let gift_wrap = NostrTransportEvent {
            id: "33".repeat(32),
            pubkey: "44".repeat(32),
            created_at: 1_700_000_010,
            kind: KIND_NIP59_GIFT_WRAP,
            tags: vec![vec!["p".into(), "55".repeat(32)]],
            content: "outer encrypted gift wrap".into(),
            sig: None,
        };
        let err = sdk
            .event_for_publish(&gift_wrap)
            .await
            .expect_err("unsigned kind-1059 must be rejected");
        assert!(matches!(err, TransportAdapterError::Publish(_)));
        assert!(err.to_string().contains("kind-1059"));
        assert!(
            sign_transport_event_for_publish(Arc::new(keys), &gift_wrap)
                .await
                .expect_err("shared signing path must reject unsigned kind-1059")
                .to_string()
                .contains("kind-1059")
        );
    }

    #[tokio::test]
    async fn shared_signing_path_produces_an_sdk_publishable_event() {
        let keys = Keys::generate();
        let sdk = signed_sdk(keys.clone());
        let unsigned = NostrTransportEvent::new_unsigned(
            keys.public_key().to_hex(),
            10_002,
            vec![vec!["r".into(), "wss://relay.example".into()]],
            String::new(),
            &cgka_traits::SystemWallClock,
        );
        let signed = sign_transport_event_for_publish(Arc::new(keys), &unsigned)
            .await
            .expect("shared signer must produce one signed event");
        let published = sdk.event_for_publish(&signed).await.unwrap();
        assert_eq!(published, signed.to_verified_nostr_event().unwrap());
        assert_eq!(signed.id, unsigned.id);
    }

    #[tokio::test]
    async fn unsigned_marmot_key_package_event_is_signed_as_kind_30443() {
        let keys = Keys::generate();
        let sdk = signed_sdk(keys.clone());
        let dto = NostrKeyPackagePublication {
            client_name: None,
            account_id: MemberId::new(keys.public_key().to_bytes().to_vec()),
            key_package: KeyPackage::new(vec![1, 2, 3, 4]),
            key_package_slot_id: "slot-1".into(),
            key_package_ref: "bb".repeat(32),
            mls_ciphersuite: "0x0001".into(),
            mls_extensions: vec!["0x0006".into(), "0xf2f1".into(), "0x000a".into()],
            mls_proposals: vec!["0x0008".into(), "0x000a".into()],
            app_components: vec!["0x8001".into(), "0x8003".into(), "0x8004".into()],
            publish_endpoints: vec![TransportEndpoint("wss://kp.example".into())],
        }
        .to_event()
        .expect("key package event");

        let event = sdk.event_for_publish(&dto).await.expect("event");

        event.verify().expect("signed event verifies");
        assert_eq!(event.pubkey, keys.public_key());
        assert_eq!(event.kind.as_u16(), 30_443);
        assert_eq!(event.content, dto.content);
    }

    #[tokio::test]
    async fn concurrent_signing_keeps_account_signers_isolated() {
        let keys_a = Keys::generate();
        let keys_b = Keys::generate();
        let sdk_a = signed_sdk(keys_a.clone());
        let sdk_b = signed_sdk(keys_b.clone());
        let event_a = NostrTransportEvent::new_unsigned(
            keys_a.public_key().to_hex(),
            5,
            vec![vec!["e".into(), "11".repeat(32)]],
            String::new(),
            &cgka_traits::SystemWallClock,
        );
        let event_b = NostrTransportEvent::new_unsigned(
            keys_b.public_key().to_hex(),
            5,
            vec![vec!["e".into(), "22".repeat(32)]],
            String::new(),
            &cgka_traits::SystemWallClock,
        );

        let (signed_a, signed_b) = tokio::join!(
            sdk_a.event_for_publish(&event_a),
            sdk_b.event_for_publish(&event_b)
        );

        assert_eq!(signed_a.unwrap().pubkey, keys_a.public_key());
        assert_eq!(signed_b.unwrap().pubkey, keys_b.public_key());
    }

    #[tokio::test]
    async fn shared_signing_rejects_a_changed_account_identity() {
        let author = Keys::generate();
        let other = Keys::generate();
        let unsigned = NostrTransportEvent::new_unsigned(
            author.public_key().to_hex(),
            10_002,
            vec![vec!["r".into(), "wss://relay.example".into()]],
            String::new(),
            &cgka_traits::SystemWallClock,
        );

        // EventBuilder obtains the signer's public key before constructing
        // the event. Real Keys B can sign it, so this reaches MDK's identity
        // check rather than an upstream refusal to sign an A-authored event.
        let error = sign_transport_event_for_publish(Arc::new(other), &unsigned)
            .await
            .expect_err("a different account must not change the event identity");
        assert!(matches!(
            error,
            TransportAdapterError::Publish(ref reason) if reason == "signed event changed identity"
        ));

        // The same account must also reject a caller-supplied identity that
        // does not describe the event it actually signs.
        let mut changed_id = unsigned;
        changed_id.id = "00".repeat(32);
        let error = sign_transport_event_for_publish(Arc::new(author), &changed_id)
            .await
            .expect_err("the declared event id must survive signing exactly");
        assert!(matches!(
            error,
            TransportAdapterError::Publish(ref reason) if reason == "signed event changed identity"
        ));
    }

    #[test]
    fn publish_timeout_exceeds_sdk_ok_wait() {
        assert!(SDK_RELAY_PUBLISH_WAIT > SDK_RELAY_SDK_OK_WAIT);
    }

    #[test]
    fn publish_overall_wait_accommodates_full_per_relay_retry_budget() {
        // Worst case a single relay can occupy: one connect plus every send
        // attempt and the backoffs between them.
        let per_relay_worst = SDK_RELAY_CONNECT_WAIT
            + SDK_RELAY_PUBLISH_WAIT * SDK_RELAY_PUBLISH_ATTEMPTS as u32
            + SDK_RELAY_PUBLISH_RETRY_BACKOFF * (SDK_RELAY_PUBLISH_ATTEMPTS as u32 - 1);
        // Every attempt + backoff + connect must fit strictly inside the outer
        // ceiling so a silent relay completes its retry loop instead of being
        // aborted mid-attempt.
        assert!(per_relay_worst < SDK_RELAY_PUBLISH_OVERALL_WAIT);
    }

    #[tokio::test]
    async fn publish_event_does_not_wait_for_silent_relays_once_required_acks_are_met() {
        let (silent, silent_listener) = publish_listener().await;
        let (reachable, healthy_listener) = publish_listener().await;
        let sdk = signed_sdk(Keys::generate());
        let dto = signed_group_event_dto();
        let endpoints = [silent.clone(), reachable.clone()];
        let publish = sdk.publish_event(&endpoints, &dto, 1);
        tokio::pin!(publish);
        let (_silent_socket, mut healthy_socket) = tokio::select! {
            result = &mut publish => panic!("completed before either relay acknowledged: {result:?}"),
            sockets = timeout(Duration::from_secs(2), async {
                tokio::join!(receive_publish(silent_listener, &dto.id), receive_publish(healthy_listener, &dto.id))
            }) => sockets.expect("both relays must receive the event before quorum"),
        };
        let ok = serde_json::json!(["OK", dto.id, true, ""]);
        healthy_socket.send(ok.to_string().into()).await.unwrap();
        let outcome = timeout(Duration::from_secs(2), publish)
            .await
            .expect("publish should return as soon as the required ack arrives")
            .expect("one good relay should satisfy the publish");
        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(outcome.accepted[0].endpoint, reachable);
        assert!(
            outcome.failed.is_empty(),
            "aborted fan-out tasks must not add failures after quorum"
        );
        // The slower relay was already Connected when quorum finished, so it
        // stays warm in the idle cache rather than forcing a cold dial on the
        // next publish.
        assert_eq!(sdk.relay_health().await.connected, 2);
    }

    #[tokio::test]
    async fn publish_event_does_not_wait_for_hung_connect_once_required_ack_is_met() {
        let (_relay, reachable) = mock_endpoint().await;
        let hung_connect = TransportEndpoint(hanging_connect_relay_url().await);
        let sdk = signed_sdk(Keys::generate());
        let dto = signed_group_event_dto();

        let outcome = timeout(
            Duration::from_secs(2),
            sdk.publish_event(&[hung_connect, reachable.clone()], &dto, 1),
        )
        .await
        .expect("a hung relay connect must not delay a healthy acknowledgement")
        .expect("one healthy relay should satisfy the publish");

        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(outcome.accepted[0].endpoint, reachable);
        assert!(
            outcome.failed.is_empty(),
            "aborted fan-out tasks must not add failures after quorum"
        );
        assert_eq!(sdk.relay_health().await.total_relays, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_writes_independent() {
        let stored = Arc::new(Mutex::new(Vec::new()));
        let (stalled_url, stored_notify) = storing_no_ack_relay_url(stored.clone()).await;
        let stalled = TransportEndpoint(stalled_url);
        let (_relay, healthy) = mock_endpoint().await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let stalled_sdk = sdk.clone();
        let publication = tokio::spawn(async move {
            stalled_sdk
                .publish_event(&[stalled], &signed_group_event_dto(), 1)
                .await
        });
        timeout(Duration::from_secs(2), async {
            loop {
                let notified = stored_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !stored.lock().await.is_empty() {
                    break;
                }
                notified.await;
            }
        })
        .await
        .expect("the first relay must receive the event without acknowledging it");
        let outcome = timeout(
            Duration::from_secs(2),
            sdk.publish_event(std::slice::from_ref(&healthy), &signed_group_event_dto(), 1),
        )
        .await
        .expect("a cold healthy relay must not wait behind another acknowledgement")
        .unwrap();
        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(outcome.accepted[0].endpoint, healthy);
        publication.abort();
        assert!(publication.await.unwrap_err().is_cancelled());
        sdk.client().shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_dials_independent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let (_relay, healthy) = mock_endpoint().await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let stalled_sdk = sdk.clone();
        let publication = tokio::spawn(async move {
            stalled_sdk
                .publish_event(&[stalled], &signed_group_event_dto(), 1)
                .await
        });
        // A connected TCP peer pins the first handshake without completing it.
        let (_peer, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let outcome = timeout(
            Duration::from_secs(2),
            sdk.publish_event(std::slice::from_ref(&healthy), &signed_group_event_dto(), 1),
        )
        .await
        .expect("a cold healthy relay must not wait behind another handshake")
        .unwrap();
        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(outcome.accepted[0].endpoint, healthy);
        publication.abort();
        assert!(publication.await.unwrap_err().is_cancelled());
        sdk.client().shutdown().await;
    }

    #[tokio::test]
    async fn publish_connection_failure_is_retryable_before_exposure() {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", reservation.local_addr().unwrap()));
        drop(reservation);
        let sdk = signed_sdk(Keys::generate());
        let dto = signed_group_event_dto();

        let error = timeout(
            Duration::from_secs(3),
            sdk.publish_event(std::slice::from_ref(&endpoint), &dto, 1),
        )
        .await
        .expect("a refused connection must fail promptly")
        .expect_err("an event cannot be published without a relay connection");

        let failures = error.publish_endpoint_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].kind,
            TransportEndpointFailureKind::RetryableUnavailable,
            "a failed connection proves the event was never exposed to the relay",
        );
        assert!(failures[0].pre_send, "and says so (mdk#2332)");
        assert_eq!(failures[0].reason, "connect relay failed");
        assert_eq!(sdk.relay_health().await.total_relays, 0);
    }

    /// mdk#2264: a handshake that outlives `SDK_RELAY_CONNECT_WAIT` must be
    /// distinguishable from an immediate dial error in the per-relay reason.
    #[tokio::test(start_paused = true)]
    async fn publish_connect_timeout_is_reported_separately_from_dial_errors() {
        // Bound and listening, but never accepted: the kernel completes TCP
        // while the WebSocket handshake waits forever.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", silent.local_addr().unwrap()));
        let sdk = signed_sdk(Keys::generate());
        let dto = signed_group_event_dto();

        let error = sdk
            .publish_event(std::slice::from_ref(&endpoint), &dto, 1)
            .await
            .expect_err("an event cannot be published without a relay connection");

        let failures = error.publish_endpoint_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].reason, "connect relay timed out");
        assert_eq!(
            failures[0].kind,
            TransportEndpointFailureKind::RetryableUnavailable,
            "a connect timeout proves the event was never sent",
        );
        assert!(failures[0].pre_send, "and says so (mdk#2332)");
        drop(silent);
    }

    #[tokio::test(start_paused = true)]
    async fn ambiguous_publish_expires() {
        let stored_ids = Arc::new(Mutex::new(Vec::new()));
        let (endpoint_url, _stored_notify) = storing_no_ack_relay_url(stored_ids.clone()).await;
        let endpoint = TransportEndpoint(endpoint_url);
        let keys = Keys::generate();
        let sdk = signed_sdk(keys.clone());
        // kind-445 events must arrive pre-signed by a fresh ephemeral key; the
        // publish path rejects unsigned 445s (spec/transports/nostr.md:64-66).
        let dto = signed_group_event_dto();
        let expected_id = dto.id.clone();
        let publish_sdk = sdk.clone();
        let publish_endpoint = endpoint.clone();
        let publish = tokio::spawn(async move {
            publish_sdk
                .publish_event(std::slice::from_ref(&publish_endpoint), &dto, 1)
                .await
        });

        for _ in 0..100 {
            if stored_ids.lock().await.contains(&expected_id) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            stored_ids.lock().await.contains(&expected_id),
            "the relay must receive the event before withholding OK"
        );
        let started = tokio::time::Instant::now();
        let err = publish
            .await
            .expect("publish task must not panic")
            .expect_err("a relay withholding OK should miss the required ack deadline");

        let expected_min_elapsed = SDK_RELAY_SDK_OK_WAIT * SDK_RELAY_PUBLISH_ATTEMPTS as u32
            + SDK_RELAY_PUBLISH_RETRY_BACKOFF * (SDK_RELAY_PUBLISH_ATTEMPTS as u32 - 1);
        assert!(
            started.elapsed() >= expected_min_elapsed,
            "all retry attempts and backoffs must run (elapsed {:?}, expected >= {:?})",
            started.elapsed(),
            expected_min_elapsed
        );
        assert!(
            started.elapsed() < SDK_RELAY_PUBLISH_OVERALL_WAIT,
            "all retry attempts must complete before the outer ceiling (elapsed {:?})",
            started.elapsed()
        );
        assert!(
            !err.to_string().contains("publish timed out"),
            "outer ceiling must not abort attempt 2 mid-flight, got: {err}"
        );
        assert_eq!(
            err.publish_message_id().unwrap().as_slice(),
            hex::decode(expected_id).unwrap()
        );
        assert_eq!(err.publish_endpoint_failures().len(), 1);
        assert_eq!(
            err.publish_endpoint_failures()[0].kind,
            TransportEndpointFailureKind::PossiblyExposed
        );
        assert_eq!(sdk.relay_health().await.total_relays, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn ambiguous_publish_timeout_resets_stale_durable_relay_before_retry() {
        let relay = stale_then_healthy_relay().await;
        let endpoint = TransportEndpoint(relay.url);
        let client = Client::builder()
            .authenticator(nostr_sdk::authenticator::SignerAuthenticator::new(
                SdkSigner(Arc::new(Keys::generate())),
            ))
            .build();
        client
            .add_relay(endpoint.as_str())
            .await
            .expect("add durable relay");
        client.connect().await;
        let subscribed = client
            .subscribe(Filter::new().kind(Kind::MlsGroupMessage))
            .await
            .expect("subscribe on the durable relay");
        assert_eq!(subscribed.success.len(), 1);
        let mut received = client
            .relay(endpoint.as_str())
            .await
            .unwrap()
            .unwrap()
            .notifications();
        let sdk = NostrSdkRelayClient::new(client);
        let dto = signed_group_event_dto();
        let first_sdk = sdk.clone();
        let first_endpoint = endpoint.clone();
        let first_dto = dto.clone();
        let mut first_publish = tokio::spawn(async move {
            first_sdk
                .publish_event(std::slice::from_ref(&first_endpoint), &first_dto, 1)
                .await
        });

        tokio::select! {
            result = &mut first_publish => {
                panic!("first publish finished before reaching the stale connection: {result:?}");
            }
            () = relay.first_publish_received.notified() => {}
            () = hold_clock_until_wire_deadline() => {
                panic!("the first publish must reach the stale connection");
            }
        }
        assert_eq!(
            relay.publishing_connections.load(Ordering::Acquire),
            1,
            "the first publish must reach the stale connection"
        );

        advance(SDK_RELAY_PUBLISH_OVERALL_WAIT + Duration::from_secs(1)).await;
        let err = first_publish
            .await
            .expect("first publish task must not panic")
            .expect_err("the stale connection must miss the acknowledgement deadline");
        assert_eq!(
            err.publish_endpoint_failures()[0].kind,
            TransportEndpointFailureKind::PossiblyExposed,
            "the first publish must fail ambiguously after reaching the stale socket"
        );

        let live_message = async {
            loop {
                if let Some(RelayNotification::Message { message }) = received.next().await
                    && let RelayMessage::Event { event, .. } = message.as_ref()
                {
                    break event.id;
                }
            }
        };
        tokio::select! {
            id = live_message => assert_eq!(id, relay.live_message),
            () = hold_clock_until_wire_deadline() => {
                panic!("the subscription must be live again before any other send (mdk#4837)");
            }
        }
        relay.stale_connection_closed.notified().await;
        tokio::time::resume();

        let retry = sdk
            .publish_event(std::slice::from_ref(&endpoint), &dto, 1)
            .await
            .expect("the next publish must reconnect through a fresh socket");
        assert_eq!(retry.accepted.len(), 1);
        assert_eq!(relay.publishing_connections.load(Ordering::Acquire), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn publish_event_retains_relay_promoted_to_durable_during_publish() {
        let (endpoint, listener) = publish_listener().await;
        let sdk = signed_sdk(Keys::generate());
        let dto = signed_group_event_dto();
        let started_at = tokio::time::Instant::now();
        let publish = sdk.publish_event(std::slice::from_ref(&endpoint), &dto, 1);
        tokio::pin!(publish);
        let _socket = tokio::select! {
            result = &mut publish => panic!("publish finished before promotion: {result:?}"),
            socket = receive_publish(listener, &dto.id) => socket,
            () = hold_clock_until_wire_deadline() => panic!("relay must receive EVENT before promotion"),
        };
        sdk.client().add_relay(endpoint.as_str()).await.unwrap();
        let err = publish
            .await
            .expect_err("relay withheld its acknowledgement");
        assert_ack_timeout(&err, &endpoint, &dto.id, started_at.elapsed());
        assert_eq!(sdk.relay_health().await.total_relays, 1);
        assert!(
            sdk.client()
                .relay(endpoint.as_str())
                .await
                .unwrap()
                .unwrap()
                .capabilities()
                .can_read()
        );
    }

    #[tokio::test]
    async fn gossip_controls_delivery() {
        for owned_relay in [false, true] {
            let (endpoint, _, deliveries) =
                counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
            let builder = Client::builder();
            let gossip = Arc::new(TestPublishGossip {
                database: builder.database.clone(),
                reject: AtomicBool::new(false),
                observations: Mutex::new(Vec::new()),
            });
            let builder = builder.gossip(gossip.clone());
            let sdk = if owned_relay {
                NostrSdkRelayClient::from_builder(builder)
            } else {
                NostrSdkRelayClient::new(builder.build())
            };
            let allowed = signed_group_event_dto();
            let allowed_id = EventId::from_hex(&allowed.id).unwrap();
            let outcome = sdk
                .publish_event(std::slice::from_ref(&endpoint), &allowed, 1)
                .await
                .unwrap();
            assert_eq!(outcome.accepted[0].endpoint, endpoint);
            assert_eq!(
                sdk.client().database().check_id(&allowed_id).await.unwrap(),
                DatabaseEventStatus::Saved
            );

            gossip.reject.store(true, Ordering::Relaxed);
            let rejected = signed_group_event_dto();
            let rejected_id = EventId::from_hex(&rejected.id).unwrap();
            let error = sdk
                .publish_event(std::slice::from_ref(&endpoint), &rejected, 1)
                .await
                .expect_err("custom gossip must prevent publication");
            assert_eq!(
                error.publish_endpoint_failures()[0].kind,
                TransportEndpointFailureKind::PossiblyExposed,
                "a local callback error must not masquerade as a relay rejection"
            );
            assert_eq!(
                sdk.client()
                    .database()
                    .check_id(&rejected_id)
                    .await
                    .unwrap(),
                DatabaseEventStatus::Saved,
                "the fork persists outbound events before invoking gossip"
            );
            assert_eq!(
                deliveries.lock().await.len(),
                1,
                "only the allowed event reaches the relay"
            );
            let observations = gossip.observations.lock().await;
            assert_eq!(
                observations[0],
                (allowed_id, DatabaseEventStatus::Saved),
                "the callback observes the fork's persisted outbound event"
            );
            assert_eq!(observations.len(), 1 + SDK_RELAY_PUBLISH_ATTEMPTS);
            assert!(
                observations[1..].iter().all(|observation| {
                    *observation == (rejected_id, DatabaseEventStatus::Saved)
                })
            );
        }
    }

    #[tokio::test]
    async fn publish_event_accepts_republishing_same_signed_replaceable_event() {
        let (_relay, endpoint) = mock_endpoint().await;
        let keys = Keys::generate();
        let sdk = signed_sdk(keys.clone());
        let dto = NostrKeyPackagePublication {
            client_name: None,
            account_id: MemberId::new(keys.public_key().to_bytes().to_vec()),
            key_package: KeyPackage::new(vec![1, 2, 3, 4]),
            key_package_slot_id: "slot-1".into(),
            key_package_ref: "bb".repeat(32),
            mls_ciphersuite: "0x0001".into(),
            mls_extensions: vec!["0x0006".into(), "0xf2f1".into(), "0x000a".into()],
            mls_proposals: vec!["0x0008".into(), "0x000a".into()],
            app_components: vec!["0x8001".into(), "0x8003".into(), "0x8004".into()],
            publish_endpoints: vec![endpoint.clone()],
        }
        .to_event()
        .expect("key package event");

        let first = timeout(
            Duration::from_secs(2),
            sdk.publish_event(std::slice::from_ref(&endpoint), &dto, 1),
        )
        .await
        .expect("first publish should complete")
        .expect("first publish should succeed");
        assert_eq!(first.accepted.len(), 1);
        assert_eq!(
            first.accepted[0].ack_kind,
            Some(TransportEndpointAckKind::Affirmative)
        );

        let republish = timeout(
            Duration::from_secs(2),
            sdk.publish_event(std::slice::from_ref(&endpoint), &dto, 1),
        )
        .await
        .expect("adapter republish should complete")
        .expect("republishing the exact signed key package must be accepted");

        assert_eq!(republish.accepted.len(), 1);
        assert_eq!(republish.accepted[0].endpoint, endpoint);
        assert_eq!(
            republish.accepted[0].ack_kind,
            Some(TransportEndpointAckKind::Duplicate)
        );
        assert_eq!(first.message_id, republish.message_id);
    }

    #[tokio::test]
    async fn adapter_report_preserves_real_sdk_duplicate_ack_kind() {
        let (_relay, endpoint) = mock_endpoint().await;
        let keys = Keys::generate();
        let account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
        let adapter = NostrTransportAdapter::new(Arc::new(signed_sdk(keys)));
        activate_inbox(&adapter, account_id.clone(), endpoint.clone()).await;

        let message = signed_group_event_dto().to_transport_message().unwrap();
        let cgka_traits::TransportEnvelope::GroupMessage { transport_group_id } = &message.envelope
        else {
            unreachable!()
        };
        let request = cgka_traits::TransportPublishRequest {
            account_id: account_id.clone(),
            message: message.clone(),
            target: cgka_traits::TransportPublishTarget::Group {
                group_id: cgka_traits::GroupId::new(vec![0xAB; 16]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
            },
            required_acks: 1,
        };
        let first = timeout(Duration::from_secs(2), adapter.publish(request.clone()))
            .await
            .expect("first adapter publish completes")
            .expect("first adapter publish acknowledged");
        let duplicate = timeout(Duration::from_secs(2), adapter.publish(request))
            .await
            .expect("exact adapter republish completes")
            .expect("exact adapter republish acknowledged");

        assert_eq!(first.message_id, message.id);
        assert_eq!(duplicate.message_id, message.id);
        assert!(first.met_required_acks());
        assert!(duplicate.met_required_acks());
        assert_eq!(first.accepted.len(), 1);
        assert_eq!(duplicate.accepted.len(), 1);
        assert_eq!(first.accepted[0].endpoint, endpoint);
        assert_eq!(duplicate.accepted[0].endpoint, endpoint);
        assert_eq!(
            first.accepted[0].ack_kind,
            Some(TransportEndpointAckKind::Affirmative)
        );
        assert_eq!(
            duplicate.accepted[0].ack_kind,
            Some(TransportEndpointAckKind::Duplicate)
        );
        adapter.deactivate_account(&account_id).await.unwrap();
    }

    #[tokio::test]
    async fn warm_write_socket_isolation() {
        let (endpoint, connections, _) =
            counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let read_relay = MockRelay::run().await.unwrap();
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        sdk.client()
            .add_relay(read_relay.url().await.to_string())
            .await
            .unwrap();
        sdk.client()
            .subscribe(ReqTarget::single(
                read_relay.url().await.as_str(),
                [Filter::new().kind(Kind::GiftWrap)],
            ))
            .with_id(SubscriptionId::new("existing-private-subscription"))
            .await
            .unwrap();
        for _ in 0..2 {
            let outcome = publish_group_event(&sdk, &endpoint)
                .await
                .expect("reachable relay should accept publish");
            assert_eq!(outcome.accepted[0].endpoint, endpoint);
        }
        assert_eq!(connections.load(Ordering::Relaxed), 1);
        let relay = physical_relay(&sdk, &endpoint).await;
        assert!(relay.capabilities().can_write());
        assert!(!relay.capabilities().can_read());
        assert!(relay.subscriptions().await.is_empty());
    }

    #[tokio::test]
    async fn idle_expiry_rechecks_lease() {
        let (endpoint, connections, _) =
            counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        publish_group_event(&sdk, &endpoint).await.unwrap();
        tokio::time::pause();
        advance(Duration::from_secs(30)).await;
        let mut lease = ScopedPublishRelayLease::new(sdk.clone());
        lease
            .retain(&RelayUrl::parse(endpoint.as_str()).unwrap())
            .await
            .unwrap();
        advance(SDK_PUBLISH_RELAY_IDLE_WAIT + Duration::from_secs(1)).await;
        assert_eq!(
            sdk.relay_health().await.connected,
            1,
            "an active lease must not expire"
        );
        lease.release().await;
        advance(SDK_PUBLISH_RELAY_IDLE_WAIT - Duration::from_secs(1)).await;
        assert_eq!(
            sdk.relay_health().await.connected,
            1,
            "release starts a new idle window"
        );
        advance(Duration::from_secs(2)).await;
        yield_until_idle(&sdk).await;
        assert_eq!(sdk.relay_health().await.total_relays, 0);
        assert_eq!(connections.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn idle_cap_protects_active() {
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        let mut servers = Vec::new();
        let mut endpoints = Vec::new();
        let mut active = ScopedPublishRelayLease::new(sdk.clone());
        for index in 0..=SDK_PUBLISH_RELAY_IDLE_LIMIT {
            let (relay, endpoint) = mock_endpoint().await;
            publish_group_event(&sdk, &endpoint).await.unwrap();
            if index == 0 {
                active
                    .retain(&RelayUrl::parse(endpoint.as_str()).unwrap())
                    .await
                    .unwrap();
            }
            endpoints.push(endpoint);
            servers.push(relay);
        }
        assert_eq!(
            sdk.relay_health().await.connected,
            SDK_PUBLISH_RELAY_IDLE_LIMIT + 1
        );
        active.release().await;
        assert_eq!(
            sdk.relay_health().await.connected,
            SDK_PUBLISH_RELAY_IDLE_LIMIT
        );
        assert!(
            sdk.client()
                .relay(endpoints[0].as_str())
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            sdk.client()
                .relay(endpoints[1].as_str())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            sdk.client()
                .relay(endpoints.last().unwrap().as_str())
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn cancelled_overlap_waits_owner() {
        let (endpoint, connections, _) =
            counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        let mut first = ScopedPublishRelayLease::new(sdk.clone());
        let mut second = ScopedPublishRelayLease::new(sdk.clone());
        first.retain(&relay_url).await.unwrap();
        second.retain(&relay_url).await.unwrap();
        sdk.connect_publish_relay(
            relay_url.clone(),
            tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT,
        )
        .await
        .unwrap();
        drop(first);
        for _ in 0..100 {
            if sdk
                .publish_release_attempts
                .lock()
                .await
                .contains_key(&relay_url)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        let outcome = publish_group_event(&sdk, &endpoint)
            .await
            .expect("cancelling one owner must not interrupt another owner's send");
        assert_eq!(outcome.accepted[0].endpoint, endpoint);
        assert_eq!(connections.load(Ordering::Relaxed), 1);
        second.release().await;
        assert_eq!(sdk.relay_health().await.total_relays, 0);
    }

    #[tokio::test]
    async fn cancelled_release_is_reaped() {
        let (endpoint, _, _) = counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        let mut lease = ScopedPublishRelayLease::new(sdk.clone());
        lease.retain(&relay_url).await.unwrap();
        sdk.connect_publish_relay(
            relay_url.clone(),
            tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT,
        )
        .await
        .unwrap();
        sdk.client()
            .disconnect_relay(relay_url.clone())
            .await
            .unwrap();

        // SDK try_connect holds the pool's read lock through the handshake.
        // A stalled handshake makes final-release removal await its write lock.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled = RelayUrl::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        sdk.client().add_relay(stalled.clone()).await.unwrap();
        let client = sdk.client().clone();
        let connect = tokio::spawn(async move {
            client
                .try_connect_relay(stalled)
                .timeout(Duration::from_secs(30))
                .await
        });
        let (_stream, _) = listener.accept().await.unwrap();
        let release = tokio::spawn(lease.release());
        for _ in 0..100 {
            if sdk
                .publish_release_attempts
                .lock()
                .await
                .contains_key(&relay_url)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            sdk.publish_release_attempts
                .lock()
                .await
                .contains_key(&relay_url)
        );
        assert!(!release.is_finished());
        release.abort();
        assert!(release.await.unwrap_err().is_cancelled());
        connect.abort();
        let _ = connect.await;
        assert_relay_removed(&sdk, &endpoint).await;
    }

    #[tokio::test]
    async fn idle_read_promotion_survives() {
        let (sdk, endpoint) = idle_writer().await;
        sdk.add_subscription_relay(
            RelayUrl::parse(endpoint.as_str()).unwrap(),
            &SubscriptionId::new("promotion"),
        )
        .await
        .unwrap();
        tokio::time::pause();
        advance(SDK_PUBLISH_RELAY_IDLE_WAIT + Duration::from_secs(1)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let relay = physical_relay(&sdk, &endpoint).await;
        assert!(relay.capabilities().can_read());
        assert_eq!(relay.status(), RelayStatus::Connected);
    }

    #[tokio::test]
    async fn disconnected_idle_is_removed() {
        let (sdk, endpoint) = idle_writer().await;
        tokio::time::pause();
        sdk.client()
            .disconnect_relay(endpoint.as_str())
            .await
            .unwrap();
        advance(Duration::from_secs(2)).await;
        yield_until_idle(&sdk).await;
        assert_eq!(sdk.relay_health().await.total_relays, 0);
    }

    #[tokio::test]
    async fn idle_timer_is_weak() {
        let (sdk, _) = idle_writer().await;
        let cache = Arc::downgrade(&sdk.publish_relay_cache);
        drop(sdk);
        for _ in 0..100 {
            if cache.upgrade().is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            cache.upgrade().is_none(),
            "the sleeping timer must not own the SDK client"
        );
    }

    async fn wait_for_expiration_passes(sdk: &NostrSdkRelayClient, min_passes: usize) {
        for _ in 0..200 {
            if sdk
                .publish_relay_cache
                .expiration_passes
                .load(Ordering::Relaxed)
                >= min_passes
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            sdk.publish_relay_cache
                .expiration_passes
                .load(Ordering::Relaxed)
                >= min_passes,
            "expiration loop must have completed at least {min_passes} pass(es)"
        );
        // Let the expiration task release `lifecycle` and enter its `select!`.
        let _ = sdk.publish_relay_cache.lifecycle.lock().await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn next_expiration_handles_retry_leased_and_subscribed_entries() {
        let now = tokio::time::Instant::now();
        let active_url = RelayUrl::parse("wss://active.example").unwrap();
        let subscribed_url = RelayUrl::parse("wss://subscribed.example").unwrap();
        let later_url = RelayUrl::parse("wss://later.example").unwrap();
        let earlier_url = RelayUrl::parse("wss://earlier.example").unwrap();

        let mut state = PublishRelayState::default();
        // Leased and subscribed entries are ignored even when marked discard.
        state.relays.insert(
            active_url,
            PublishRelayEntry {
                leases: 1,
                idle_since: None,
                discard: true,
            },
        );
        state
            .subscriptions
            .entry(SubscriptionId::new("sub"))
            .or_default()
            .insert(subscribed_url.clone());
        state.relays.insert(
            subscribed_url,
            PublishRelayEntry {
                leases: 0,
                idle_since: Some(now),
                discard: true,
            },
        );
        assert_eq!(PublishRelayCache::next_expiration(&state, now), None);

        // Earliest unleased, unsubscribed idle deadline wins.
        let later_since = now + Duration::from_secs(30);
        let earlier_since = now + Duration::from_secs(5);
        state.relays.insert(
            later_url,
            PublishRelayEntry {
                leases: 0,
                idle_since: Some(later_since),
                discard: false,
            },
        );
        state.relays.insert(
            earlier_url.clone(),
            PublishRelayEntry {
                leases: 0,
                idle_since: Some(earlier_since),
                discard: false,
            },
        );
        assert_eq!(
            PublishRelayCache::next_expiration(&state, now),
            Some(earlier_since + SDK_PUBLISH_RELAY_IDLE_WAIT)
        );

        // An overdue entry surviving eviction retries after SDK_PUBLISH_RELAY_RETRY_WAIT.
        let overdue_now = earlier_since + SDK_PUBLISH_RELAY_IDLE_WAIT;
        assert_eq!(
            PublishRelayCache::next_expiration(&state, overdue_now),
            Some(overdue_now + SDK_PUBLISH_RELAY_RETRY_WAIT)
        );

        // A discard entry surviving eviction also retries after SDK_PUBLISH_RELAY_RETRY_WAIT.
        state.relays.get_mut(&earlier_url).unwrap().discard = true;
        assert_eq!(
            PublishRelayCache::next_expiration(&state, now),
            Some(now + SDK_PUBLISH_RELAY_RETRY_WAIT)
        );
    }

    #[tokio::test]
    async fn healthy_idle_publish_relay_sleeps_to_expiry_without_polling() {
        let (sdk, _endpoint) = idle_writer().await;
        wait_for_expiration_passes(&sdk, 1).await;
        tokio::time::pause();
        let baseline = sdk
            .publish_relay_cache
            .expiration_passes
            .load(Ordering::Relaxed);
        assert!(
            baseline >= 1,
            "expiration loop must have armed before the idle window starts"
        );

        let idle_secs = SDK_PUBLISH_RELAY_IDLE_WAIT.as_secs();
        for _ in 0..idle_secs.saturating_sub(1) {
            advance(Duration::from_secs(1)).await;
        }
        assert_eq!(
            sdk.relay_health().await.connected,
            1,
            "healthy write-only relay must remain warm until its idle deadline"
        );
        let before_expiry = sdk
            .publish_relay_cache
            .expiration_passes
            .load(Ordering::Relaxed)
            - baseline;
        assert!(
            before_expiry <= 1,
            "healthy idle publish relay must not poll while waiting for expiry (saw {before_expiry} passes)"
        );

        advance(Duration::from_secs(2)).await;
        yield_until_idle(&sdk).await;
        assert_eq!(
            sdk.relay_health().await.total_relays,
            0,
            "healthy write-only relay must evict once the idle deadline passes"
        );
        let total_passes = sdk
            .publish_relay_cache
            .expiration_passes
            .load(Ordering::Relaxed)
            - baseline;
        assert!(
            total_passes <= 2,
            "healthy idle publish relay must wake only for expiry across the full idle window (saw {total_passes} passes)"
        );
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn unhealthy_idle_publish_relay_wakes_and_evicts_before_idle_deadline() {
        // 1. Local disconnect (`RelayStatus::Terminated`) with a paused clock
        // and zero time advanced must wake expiration via the SDK status feed.
        let (sdk, endpoint) = idle_writer().await;
        wait_for_expiration_passes(&sdk, 1).await;
        tokio::time::pause();

        sdk.client()
            .disconnect_relay(endpoint.as_str())
            .await
            .unwrap();
        yield_until_idle(&sdk).await;
        assert_eq!(
            sdk.relay_health().await.total_relays,
            0,
            "local disconnect must wake expiration and evict ahead of the idle deadline"
        );
        sdk.shutdown().await;

        // 2. Remote peer socket close (`RelayStatus::Disconnected`) must also
        // wake expiration and evict well ahead of the 600s idle deadline.
        tokio::time::resume();
        let (listener, remote_endpoint) = listen().await;
        let close_socket = Arc::new(tokio::sync::Notify::new());
        let server_close = close_socket.clone();
        let server = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                return;
            };
            while let Some(Ok(message)) = socket.next().await {
                let Some(value) = json_frame(message) else {
                    continue;
                };
                if value[0] == "EVENT" {
                    let ok = serde_json::json!(["OK", value[1]["id"], true, ""]);
                    let _ = socket.send(ok.to_string().into()).await;
                    break;
                }
            }
            server_close.notified().await;
            let _ = socket.close(None).await;
            drop(socket);
        });

        let remote_sdk = NostrSdkRelayClient::new(Client::builder().build());
        publish_group_event(&remote_sdk, &remote_endpoint)
            .await
            .unwrap();
        wait_for_expiration_passes(&remote_sdk, 1).await;
        let mut liveness = remote_sdk.liveness_changes();
        close_socket.notify_one();

        timeout(Duration::from_secs(5), async {
            while remote_sdk.relay_health().await.total_relays != 0 {
                liveness
                    .changed()
                    .await
                    .expect("liveness channel must stay open while client is alive");
            }
        })
        .await
        .expect("remote socket close must wake expiration and evict before the 600s idle deadline");

        server.abort();
        remote_sdk.shutdown().await;
    }

    #[tokio::test]
    async fn cancelled_release_wakes_existing_expiration_task() {
        // Keep one healthy idle relay so the expiration task is already armed
        // and sleeping toward its 600s deadline when a second release is aborted.
        let (sdk, warm_endpoint) = idle_writer().await;
        wait_for_expiration_passes(&sdk, 1).await;

        let (other_endpoint, _, _) = counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let other_url = RelayUrl::parse(other_endpoint.as_str()).unwrap();
        let mut lease = ScopedPublishRelayLease::new(sdk.clone());
        lease.retain(&other_url).await.unwrap();
        sdk.connect_publish_relay(
            other_url.clone(),
            tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT,
        )
        .await
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled = RelayUrl::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        sdk.client().add_relay(stalled.clone()).await.unwrap();
        let client = sdk.client().clone();
        let connect = tokio::spawn(async move {
            client
                .try_connect_relay(stalled)
                .timeout(Duration::from_secs(30))
                .await
        });
        let (_stream, _) = listener.accept().await.unwrap();

        // Mark the second relay for discard on release (cancelled = true) while
        // the SDK pool write lock is stalled by the handshake above, then abort
        // the release before it can call `remove_relay`.
        let release_sdk = sdk.clone();
        let release = tokio::spawn(async move {
            let mut endpoints = lease.endpoints.split_off(0);
            release_sdk
                .release_publish_relay(&mut endpoints, true)
                .await;
        });
        for _ in 0..100 {
            if sdk
                .publish_release_attempts
                .lock()
                .await
                .contains_key(&other_url)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!release.is_finished());
        release.abort();
        assert!(release.await.unwrap_err().is_cancelled());
        connect.abort();
        let _ = connect.await;

        assert_relay_removed(&sdk, &other_endpoint).await;
        assert!(
            sdk.client()
                .relay(warm_endpoint.as_str())
                .await
                .unwrap()
                .is_some(),
            "unrelated warm healthy write-only relay must remain cached"
        );
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn connectivity_restored_evicts_idle_and_reschedules_next_publish() {
        let (sdk, idle_endpoint) = idle_writer().await;
        wait_for_expiration_passes(&sdk, 1).await;
        let (leased_endpoint, _, _) =
            counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let leased_url = RelayUrl::parse(leased_endpoint.as_str()).unwrap();
        let mut active_lease = ScopedPublishRelayLease::new(sdk.clone());
        active_lease.retain(&leased_url).await.unwrap();
        sdk.connect_publish_relay(
            leased_url,
            tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT,
        )
        .await
        .unwrap();

        let evicted = sdk.evict_idle_publish_relays().await;
        assert_eq!(evicted, 1);
        assert!(
            sdk.client()
                .relay(idle_endpoint.as_str())
                .await
                .unwrap()
                .is_none(),
            "ConnectivityRestored must evict idle write-only relays"
        );
        assert!(
            sdk.client()
                .relay(leased_endpoint.as_str())
                .await
                .unwrap()
                .is_some(),
            "ConnectivityRestored must preserve actively leased publish relays"
        );

        // The existing expiration task must notice no idle entries remain and exit.
        for _ in 0..200 {
            if sdk
                .publish_relay_cache
                .lifecycle
                .lock()
                .await
                .expiration_task
                .is_none()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            sdk.publish_relay_cache
                .lifecycle
                .lock()
                .await
                .expiration_task
                .is_none(),
            "expiration task must exit once ConnectivityRestored clears idle relays"
        );

        // A subsequent publish to the evicted relay must dial fresh and arm
        // bounded idle expiration without 1-second polling.
        let passes_before_republish = sdk
            .publish_relay_cache
            .expiration_passes
            .load(Ordering::Relaxed);
        publish_group_event(&sdk, &idle_endpoint).await.unwrap();
        wait_for_expiration_passes(&sdk, passes_before_republish + 1).await;
        tokio::time::pause();
        let baseline = sdk
            .publish_relay_cache
            .expiration_passes
            .load(Ordering::Relaxed);
        let idle_secs = SDK_PUBLISH_RELAY_IDLE_WAIT.as_secs();
        for _ in 0..idle_secs.saturating_sub(1) {
            advance(Duration::from_secs(1)).await;
        }
        assert!(
            sdk.client()
                .relay(idle_endpoint.as_str())
                .await
                .unwrap()
                .is_some(),
            "re-published relay must stay warm until its new idle deadline"
        );
        advance(Duration::from_secs(2)).await;
        assert_relay_removed(&sdk, &idle_endpoint).await;
        let passes = sdk
            .publish_relay_cache
            .expiration_passes
            .load(Ordering::Relaxed)
            - baseline;
        assert!(
            passes <= 2,
            "post-ConnectivityRestored expiration must not poll every second (saw {passes} passes)"
        );

        active_lease.release().await;
        sdk.shutdown().await;
    }

    #[test]
    fn parse_pow_required_difficulty_handles_common_relay_formats() {
        for (message, expected) in [
            ("pow: difficulty 0 is less than 16", Some(16)),
            ("pow: difficulty 12 is less than 20", Some(20)),
            ("pow: difficulty 0 < 18", Some(18)),
            ("pow: minimum difficulty is 16", Some(16)),
            ("pow: min 20 bits", Some(20)),
            ("pow: at least 16 bits required", Some(16)),
            ("pow: difficulty 16 required", Some(16)),
            ("pow: 20 bits needed", Some(20)),
            ("pow: difficulty 8 insufficient", None),
            ("pow: difficulty 30", None),
            ("pow: insufficient proof of work", None),
            ("pow: difficulty 0", None),
            ("pow: ", None),
        ] {
            let failure = relay_rejection_endpoint_failure(
                TransportEndpoint("wss://relay.example".into()),
                message,
            );
            assert_eq!(
                failure.rejection_category,
                Some(TransportEndpointRejectionCategory::Pow),
                "{message}"
            );
            assert_eq!(failure.required_pow_difficulty, expected, "{message}");
        }
    }

    #[tokio::test]
    async fn terminal_rejection_is_not_retried() {
        for (reason, category) in [
            (
                "invalid: event too large: 999999999",
                TransportEndpointRejectionCategory::TooLarge,
            ),
            (
                "blocked: not allowed",
                TransportEndpointRejectionCategory::Blocked,
            ),
            (
                "invalid: bad event",
                TransportEndpointRejectionCategory::Invalid,
            ),
            (
                "pow: difficulty 30",
                TransportEndpointRejectionCategory::Pow,
            ),
            (
                "restricted: members only",
                TransportEndpointRejectionCategory::Restricted,
            ),
        ] {
            let (endpoint, _, attempts) =
                counting_publish_relay_rejecting(Arc::new(AtomicBool::new(true)), reason).await;
            let sdk = NostrSdkRelayClient::from_builder(Client::builder());
            let error = publish_group_event(&sdk, &endpoint)
                .await
                .expect_err("the relay rejected the event");
            let failures = error.publish_endpoint_failures();
            assert_eq!(failures.len(), 1);
            assert_eq!(
                failures[0].kind,
                TransportEndpointFailureKind::TerminalRejected
            );
            assert_eq!(failures[0].rejection_category, Some(category));
            assert_eq!(
                failures[0].size_class,
                (category == TransportEndpointRejectionCategory::TooLarge)
                    .then_some(EventSizeClass::Under64Kib),
                "bucket the locally signed event, never the relay's count"
            );
            assert_eq!(
                attempts.lock().await.len(),
                1,
                "{reason} is final; resending only repeats it"
            );
        }
    }

    /// Internal retries cannot erase uncertainty, but a later acknowledgement
    /// still confirms publication. A definite refusal still stops sending.
    #[tokio::test]
    async fn publication_retries_preserve_uncertainty_without_hiding_success() {
        for (last_reply, category, expected_attempts) in [
            (
                "invalid: bad event",
                Some(TransportEndpointRejectionCategory::Invalid),
                2,
            ),
            (
                "rate-limited: try later",
                Some(TransportEndpointRejectionCategory::RateLimited),
                SDK_RELAY_PUBLISH_ATTEMPTS,
            ),
            ("", None, 2),
        ] {
            let (endpoint, _, attempts) = counting_publish_relay_rejection_sequence(
                Arc::new(AtomicBool::new(true)),
                vec!["error: publication unavailable", last_reply],
            )
            .await;
            let sdk = NostrSdkRelayClient::from_builder(Client::builder());
            let result = publish_group_event(&sdk, &endpoint).await;
            assert_eq!(attempts.lock().await.len(), expected_attempts);
            if let Some(category) = category {
                let error = result.expect_err("the relay never acknowledged the publication");
                let failures = error.publish_endpoint_failures();
                assert_eq!(failures.len(), 1);
                assert_eq!(failures[0].endpoint, endpoint);
                assert_eq!(failures[0].rejection_category, Some(category));
                assert_eq!(
                    failures[0].kind,
                    TransportEndpointFailureKind::PossiblyExposed,
                    "a later refusal cannot rule out exposure during an earlier attempt"
                );
            } else {
                let outcome = result.expect("a later acknowledgement confirms publication");
                assert_eq!(outcome.accepted.len(), 1);
                assert_eq!(outcome.accepted[0].endpoint, endpoint);
                assert!(outcome.failed.is_empty());
            }
            sdk.client().shutdown().await;
        }
    }

    /// mdk#2332: a relay that answered an earlier attempt `rate-limited:`
    /// received that event. Its later definitive refusal speaks only for the
    /// later attempt, so the publish reports the relay possibly exposed.
    #[tokio::test]
    async fn a_refusal_after_a_retryable_answer_cannot_prove_the_event_unseen() {
        let (endpoint, _, attempts) = counting_publish_relay_rejection_sequence(
            Arc::new(AtomicBool::new(true)),
            vec!["rate-limited: slow down", "invalid: event too large: 70000"],
        )
        .await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let error = publish_group_event(&sdk, &endpoint)
            .await
            .expect_err("both attempts were refused");
        assert_eq!(attempts.lock().await.len(), 2);
        let failures = error.publish_endpoint_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].kind,
            TransportEndpointFailureKind::PossiblyExposed
        );
        assert_eq!(
            failures[0].rejection_category,
            Some(TransportEndpointRejectionCategory::TooLarge)
        );
        assert_eq!(failures[0].size_class, None, "no size proof");
        assert!(!failures[0].pre_send);
        sdk.client().shutdown().await;
    }

    /// mdk#2332: a connect-only probe opens the publish connection and sends
    /// nothing. A relay it cannot reach fails as a publish would before
    /// sending: retryable and pre-send, under the endpoint's own spelling.
    #[tokio::test]
    async fn a_publish_connection_probe_sends_nothing() {
        let (endpoint, connections, attempts) =
            counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.connect_for_publish(&endpoint)
            .await
            .expect("the relay accepts connections");
        assert_eq!(connections.load(Ordering::Relaxed), 1);
        assert!(attempts.lock().await.is_empty(), "no EVENT was sent");
        sdk.client().shutdown().await;

        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = TransportEndpoint(format!("ws://{}/", reservation.local_addr().unwrap()));
        drop(reservation);
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let failure = timeout(Duration::from_secs(3), sdk.connect_for_publish(&closed))
            .await
            .expect("a refused connection fails promptly")
            .expect_err("nothing listens there");
        assert_eq!(failure.endpoint, closed);
        assert_eq!(
            failure.kind,
            TransportEndpointFailureKind::RetryableUnavailable
        );
        assert!(failure.pre_send);
        assert!(failure.proves_nothing_sent());
    }

    /// mdk#2332: a probe that finds the relay's socket already connecting,
    /// another operation's handshake in flight, waits for that handshake
    /// rather than reading the relay as reached. A handshake that completes
    /// connects the waiting probe; one that fails holds it, retryable and
    /// pre-send, so the size floor never refuses a commit at a relay the
    /// probe never reached.
    #[tokio::test]
    async fn a_publish_connection_probe_waits_for_a_handshake_in_flight() {
        for completes in [true, false] {
            let (endpoint, accepted, finish) = stalled_handshake_relay().await;
            let sdk = NostrSdkRelayClient::from_builder(Client::builder());
            let probe = || {
                let sdk = sdk.clone();
                let endpoint = endpoint.clone();
                tokio::spawn(async move { sdk.connect_for_publish(&endpoint).await })
            };
            let first = probe();
            accepted.await.unwrap();
            // The first probe's handshake is in flight and cannot finish
            // until `finish`, so a second probe that reads the relay as
            // reached would complete on its first poll.
            let mut second = Box::pin(sdk.connect_for_publish(&endpoint));
            assert!(
                futures::poll!(second.as_mut()).is_pending(),
                "the second probe waits while the socket is connecting"
            );
            finish.send(completes).unwrap();
            let outcomes = [first.await.unwrap(), second.await];
            for outcome in outcomes {
                if completes {
                    outcome.expect("the finished handshake connects every probe");
                } else {
                    let failure = outcome.expect_err("the handshake failed");
                    assert_eq!(failure.endpoint, endpoint);
                    assert_eq!(
                        failure.kind,
                        TransportEndpointFailureKind::RetryableUnavailable
                    );
                    assert!(failure.proves_nothing_sent());
                }
            }
            sdk.client().shutdown().await;
        }
    }

    /// A relay that accepts one TCP connection and leaves its WebSocket
    /// handshake unfinished until `finish` says to complete it (`true`) or
    /// drop the socket (`false`). `accepted` fires once the connection is in.
    async fn stalled_handshake_relay() -> (
        TransportEndpoint,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<bool>,
    ) {
        let (listener, endpoint) = listen().await;
        let (accepted_tx, accepted) = tokio::sync::oneshot::channel();
        let (finish, finish_rx) = tokio::sync::oneshot::channel::<bool>();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            if finish_rx.await.unwrap_or(false)
                && let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await
            {
                while let Some(Ok(_)) = socket.next().await {}
            }
        });
        (endpoint, accepted, finish)
    }

    #[tokio::test]
    async fn a_size_reply_after_an_ambiguous_attempt_keeps_size_proof_unknown() {
        let (endpoint, _, attempts) = counting_publish_relay_rejection_sequence(
            Arc::new(AtomicBool::new(true)),
            vec![
                "error: publication unavailable",
                "invalid: event too large: 999999999",
            ],
        )
        .await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let error = publish_group_event(&sdk, &endpoint)
            .await
            .expect_err("both attempts were refused");
        let TransportAdapterError::PublishEndpoints(failure) = error else {
            panic!("expected endpoint report")
        };
        assert_eq!(attempts.lock().await.len(), 2);
        assert_eq!(
            failure.endpoint_failures[0].rejection_category,
            Some(TransportEndpointRejectionCategory::TooLarge)
        );
        assert_eq!(
            failure.endpoint_failures[0].kind,
            TransportEndpointFailureKind::PossiblyExposed,
            "the final size refusal cannot erase an earlier ambiguous attempt"
        );
        assert_eq!(
            failure.endpoint_failures[0].size_class, None,
            "the retained endpoint cannot recreate a strong size proof after reopen"
        );
        assert_eq!(failure.event_size_class, None);
    }

    #[tokio::test]
    async fn rate_limit_reuses_socket() {
        let limited = Arc::new(AtomicBool::new(true));
        let (endpoint, connections, attempts) = counting_publish_relay(limited.clone()).await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let event = signed_group_event_dto();
        let error = sdk
            .publish_event(std::slice::from_ref(&endpoint), &event, 1)
            .await
            .expect_err("the relay's finite rate limit must not be bypassed");
        let failures = error.publish_endpoint_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].kind,
            TransportEndpointFailureKind::RetryableUnavailable
        );
        assert_eq!(
            failures[0].rejection_category,
            Some(TransportEndpointRejectionCategory::RateLimited)
        );
        assert!(
            !failures[0].pre_send,
            "the relay answered, so it received the event (mdk#2332)"
        );
        let times = attempts.lock().await;
        assert_eq!(times.len(), SDK_RELAY_PUBLISH_ATTEMPTS);
        assert!(
            times
                .windows(2)
                .all(|pair| pair[1] - pair[0] >= SDK_RELAY_PUBLISH_RETRY_BACKOFF)
        );
        drop(times);
        assert_eq!(connections.load(Ordering::Relaxed), 1);
        assert_eq!(sdk.relay_health().await.connected, 1);
        limited.store(false, Ordering::Relaxed);
        let outcome = sdk
            .publish_event(std::slice::from_ref(&endpoint), &event, 1)
            .await
            .expect("a later retry may recover when the relay policy permits");
        assert_eq!(outcome.accepted[0].endpoint, endpoint);
        assert_eq!(connections.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn publish_relay_pin_failure_tracks_only_a_relay_that_remains_registered() {
        let registered_endpoint = RelayUrl::parse("wss://registered-pin-failure.example").unwrap();
        let registered_sdk = NostrSdkRelayClient::new(Client::builder().build());
        registered_sdk
            .publish_relay_pin_failure_stage
            .store(1, Ordering::Relaxed);

        let mut registered_lease = ScopedPublishRelayLease::new(registered_sdk.clone());
        registered_lease
            .retain(&registered_endpoint)
            .await
            .expect("an unpinned relay that remains registered must stay cleanup-tracked");
        registered_lease.release().await;
        assert!(
            !registered_sdk
                .client
                .relays()
                .await
                .contains_key(&registered_endpoint),
            "the tracked degraded relay must still be removed at lease release"
        );

        let removed_endpoint = RelayUrl::parse("wss://removed-pin-failure.example").unwrap();
        let removed_sdk = NostrSdkRelayClient::new(Client::builder().build());
        removed_sdk
            .publish_relay_pin_failure_stage
            .store(2, Ordering::Relaxed);

        let mut removed_lease = ScopedPublishRelayLease::new(removed_sdk.clone());
        removed_lease
            .retain(&removed_endpoint)
            .await
            .expect_err("a pin failure that removed the relay must remain unavailable");
        removed_lease.release().await;
        assert!(
            !removed_sdk
                .client
                .relays()
                .await
                .contains_key(&removed_endpoint)
        );
    }

    #[tokio::test]
    async fn subscription_relay_pin_failure_uses_registered_relay_defaults_only() {
        let registered_endpoint =
            RelayUrl::parse("wss://registered-subscription-pin-failure.example").unwrap();
        let registered_sdk = NostrSdkRelayClient::new(Client::builder().build());
        registered_sdk
            .publish_relay_pin_failure_stage
            .store(1, Ordering::Relaxed);

        registered_sdk
            .add_subscription_relay(
                registered_endpoint.clone(),
                &SubscriptionId::new("pin-test"),
            )
            .await
            .expect("an unpinned subscription relay that remains registered is usable");
        assert!(
            registered_sdk
                .client
                .relays()
                .await
                .contains_key(&registered_endpoint)
        );

        let removed_endpoint =
            RelayUrl::parse("wss://removed-subscription-pin-failure.example").unwrap();
        let removed_sdk = NostrSdkRelayClient::new(Client::builder().build());
        removed_sdk
            .publish_relay_pin_failure_stage
            .store(2, Ordering::Relaxed);

        removed_sdk
            .add_subscription_relay(removed_endpoint.clone(), &SubscriptionId::new("pin-test"))
            .await
            .expect_err("a pin failure that removed the subscription relay must fail");
        assert!(
            !removed_sdk
                .client
                .relays()
                .await
                .contains_key(&removed_endpoint)
        );
    }

    #[tokio::test]
    async fn publish_event_retains_existing_relay_after_publish() {
        let (_relay, endpoint) = mock_endpoint().await;
        let keys = Keys::generate();
        let client = Client::builder()
            .authenticator(nostr_sdk::authenticator::SignerAuthenticator::new(
                SdkSigner(Arc::new(keys)),
            ))
            .build();
        client.add_relay(endpoint.as_str()).await.unwrap();
        let sdk = NostrSdkRelayClient::new(client);
        // kind-445 events must arrive pre-signed by a fresh ephemeral key; the
        // publish path rejects unsigned 445s (spec/transports/nostr.md:64-66).
        let dto = signed_group_event_dto();

        let outcome = timeout(
            Duration::from_secs(2),
            sdk.publish_event(std::slice::from_ref(&endpoint), &dto, 1),
        )
        .await
        .expect("publish should complete")
        .expect("reachable relay should accept publish");

        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(outcome.accepted[0].endpoint, endpoint);
        assert_eq!(sdk.relay_health().await.total_relays, 1);
    }

    #[tokio::test]
    async fn publish_event_counts_duplicate_endpoint_once_for_required_acks() {
        let (_relay, endpoint) = mock_endpoint().await;
        let keys = Keys::generate();
        let sdk = signed_sdk(keys.clone());
        // kind-445 events must arrive pre-signed by a fresh ephemeral key; the
        // publish path rejects unsigned 445s (spec/transports/nostr.md:64-66).
        let dto = signed_group_event_dto();

        let err = sdk
            .publish_event(&[endpoint.clone(), endpoint], &dto, 2)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("accepted 1 of required 2"));
    }

    #[tokio::test]
    async fn batch_keeps_warm_socket() {
        let (_relay, endpoint) = mock_endpoint().await;
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let sdk = signed_sdk(Keys::generate());
        let requests = [
            group_publish_request(endpoint.clone()),
            group_publish_request(endpoint),
        ];

        let outcomes = sdk.publish_events(&requests).await;

        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.into_iter().all(|outcome| outcome.is_ok()));
        assert_eq!(
            sdk.publish_connect_attempts.lock().await.get(&relay_url),
            Some(&1)
        );
        assert_eq!(
            sdk.publish_release_attempts.lock().await.get(&relay_url),
            Some(&1)
        );
        assert_eq!(sdk.relay_health().await.total_relays, 1);
    }

    #[tokio::test]
    async fn publish_batch_starts_healthy_request_while_another_request_is_stalled() {
        let (_healthy_relay, healthy_endpoint) = mock_endpoint().await;
        let silent_endpoint = TransportEndpoint(silent_relay_url().await);

        let observer = Client::builder().build();
        let mut notifications = observer.notifications();
        observer.add_relay(healthy_endpoint.as_str()).await.unwrap();
        observer.connect().await;
        let subscription_id = SubscriptionId::new("concurrent-batch-observer");
        observer
            .subscribe(ReqTarget::manual(vec![(
                RelayUrl::parse(healthy_endpoint.as_str()).unwrap(),
                vec![Filter::new().kind(Kind::MlsGroupMessage)],
            )]))
            .with_id(subscription_id)
            .await
            .unwrap();

        let stalled_event = signed_group_event_dto();
        let healthy_event = signed_group_event_dto();
        let healthy_event_id = healthy_event.id.clone();
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        let publishing_sdk = sdk.clone();
        let publish = tokio::spawn(async move {
            publishing_sdk
                .publish_events(&[
                    NostrEventPublishRequest {
                        endpoints: vec![silent_endpoint],
                        event: stalled_event,
                        required_acks: 1,
                    },
                    NostrEventPublishRequest {
                        endpoints: vec![healthy_endpoint],
                        event: healthy_event,
                        required_acks: 1,
                    },
                ])
                .await
        });

        timeout(Duration::from_secs(2), async {
            loop {
                match notifications
                    .next()
                    .await
                    .expect("observer notification channel remains open")
                {
                    ClientNotification::Event { event, .. }
                        if event.id.to_hex() == healthy_event_id =>
                    {
                        break;
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("a stalled request must not prevent an independent healthy publish");

        publish.abort();
        let _ = publish.await;
        observer.shutdown().await;
    }

    #[tokio::test]
    async fn publish_batch_preserves_request_order_after_partial_failure() {
        let (_healthy_relay, healthy_endpoint) = mock_endpoint().await;
        let unavailable_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unavailable_endpoint = TransportEndpoint(format!(
            "ws://{}",
            unavailable_listener.local_addr().unwrap()
        ));
        drop(unavailable_listener);
        let sdk = NostrSdkRelayClient::new(Client::builder().build());

        let outcomes = sdk
            .publish_events(&[
                group_publish_request(unavailable_endpoint),
                group_publish_request(healthy_endpoint),
            ])
            .await;

        assert_eq!(outcomes.len(), 2);
        assert!(
            outcomes[0].is_err(),
            "unavailable request must fail in slot zero"
        );
        assert_eq!(
            outcomes[0]
                .as_ref()
                .unwrap_err()
                .publish_endpoint_failures()[0]
                .kind,
            TransportEndpointFailureKind::RetryableUnavailable
        );
        assert!(
            outcomes[1].is_ok(),
            "healthy request must remain successful in slot one"
        );
        assert_eq!(sdk.relay_health().await.total_relays, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn publish_batch_all_stalled_requests_share_one_deadline_window() {
        let (first, first_listener) = publish_listener().await;
        let (second, second_listener) = publish_listener().await;
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        let requests = [first, second].map(|endpoint| NostrEventPublishRequest {
            endpoints: vec![endpoint],
            event: signed_group_event_dto(),
            required_acks: 1,
        });
        let started_at = tokio::time::Instant::now();
        let publish = sdk.publish_events(&requests);
        tokio::pin!(publish);
        let _sockets = tokio::select! {
            result = &mut publish => panic!("batch completed before both EVENTs arrived: {result:?}"),
            sockets = async {
                tokio::join!(
                    receive_publish(first_listener, &requests[0].event.id),
                    receive_publish(second_listener, &requests[1].event.id),
                )
            } => sockets,
            () = hold_clock_until_wire_deadline() => panic!("both sends must be pending in the first attempt window"),
        };
        let outcomes = publish.await;
        assert_eq!(outcomes.len(), requests.len());
        for (request, outcome) in requests.iter().zip(outcomes) {
            let err = outcome.expect_err("relay withheld its acknowledgement");
            assert_ack_timeout(
                &err,
                &request.endpoints[0],
                &request.event.id,
                started_at.elapsed(),
            );
        }
        assert_eq!(sdk.relay_health().await.total_relays, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn fifth_batch_request_gets_a_fresh_deadline_after_backpressure() {
        let started_at = tokio::time::Instant::now();
        let initial_deadline = started_at + SDK_RELAY_PUBLISH_OVERALL_WAIT;
        let batch_deadline = started_at + SDK_RELAY_BATCH_OVERALL_WAIT;

        for admission_index in 0..SDK_RELAY_BATCH_MAX_IN_FLIGHT {
            assert_eq!(
                NostrSdkRelayClient::batch_request_deadline(
                    started_at,
                    initial_deadline,
                    batch_deadline,
                    admission_index,
                ),
                initial_deadline,
                "the first four concurrent requests share the original end-to-end budget"
            );
        }

        tokio::time::advance(SDK_RELAY_PUBLISH_OVERALL_WAIT - Duration::from_millis(1)).await;
        let admitted_at = tokio::time::Instant::now();
        let fifth_deadline = NostrSdkRelayClient::batch_request_deadline(
            admitted_at,
            initial_deadline,
            batch_deadline,
            SDK_RELAY_BATCH_MAX_IN_FLIGHT,
        );

        assert_eq!(
            fifth_deadline,
            admitted_at + SDK_RELAY_PUBLISH_OVERALL_WAIT,
            "a refill must not inherit the first cohort's final millisecond"
        );
        assert!(fifth_deadline > initial_deadline);
    }

    #[tokio::test]
    async fn fifth_batch_publish_waits_for_a_slot_and_keeps_its_fresh_deadline() {
        let mut wire = ReplayWire::new().await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let requests = (0..8)
            .map(|_| group_publish_request(wire.endpoint.clone()))
            .collect::<Vec<_>>();
        let ids = requests
            .iter()
            .map(|request| request.event.id.clone())
            .collect::<Vec<_>>();
        let first_cohort = ids[..4].iter().cloned().collect::<BTreeSet<_>>();
        let publishing = sdk.clone();
        let started = tokio::time::Instant::now();
        let mut publish =
            tokio::spawn(async move { publishing.publish_events_with_timings(&requests).await });
        let mut attempts = BTreeMap::<String, usize>::new();
        while attempts.len() < 4 {
            let frame = wire.recv_kind("EVENT").await;
            let id = frame[1]["id"].as_str().unwrap().to_owned();
            assert!(
                first_cohort.contains(&id),
                "a fifth EVENT cannot enter a full cohort"
            );
            *attempts.entry(id).or_default() += 1;
        }
        assert_eq!(
            attempts.keys().cloned().collect::<BTreeSet<_>>(),
            first_cohort
        );

        // The SDK ends its first ACK wait before MDK's twenty-second budget.
        // Advance that clock, then observe actual retry EVENTs before sending
        // any OK; an expired first SDK wait is never treated as still active.
        tokio::time::pause();
        advance(SDK_RELAY_SDK_OK_WAIT + Duration::from_secs(1)).await;
        advance(SDK_RELAY_PUBLISH_RETRY_BACKOFF).await;
        tokio::time::resume();
        while attempts.values().any(|count| *count < 2) {
            let frame = wire.recv_kind("EVENT").await;
            let id = frame[1]["id"].as_str().unwrap().to_owned();
            assert!(
                first_cohort.contains(&id),
                "backpressure holds the fifth EVENT through a real retry"
            );
            *attempts.entry(id).or_default() += 1;
        }
        assert!(
            timeout(Duration::from_millis(50), wire.recv_kind("EVENT"))
                .await
                .is_err(),
            "four unacknowledged requests must keep the fifth off the wire"
        );
        assert!(!publish.is_finished());

        // Admit the refill while the first cohort's retry attempt is still live,
        // then advance past the first cohort's overall deadline while the refill
        // keeps its own fresh deadline and retry window.
        let release_at = started + Duration::from_secs(11);
        assert!(tokio::time::Instant::now() < release_at);
        tokio::time::pause();
        advance(release_at.saturating_duration_since(tokio::time::Instant::now())).await;
        tokio::time::resume();
        for id in &ids[..4] {
            wire.send(serde_json::json!(["OK", id, true, ""])).await;
        }
        let refill_ids = ids[4..].iter().cloned().collect::<BTreeSet<_>>();
        let mut refilled = BTreeSet::new();
        while refilled.len() < 4 {
            let refill = wire.recv_kind("EVENT").await;
            let id = refill[1]["id"].as_str().unwrap().to_owned();
            assert!(refill_ids.contains(&id));
            refilled.insert(id);
        }
        assert_eq!(refilled, refill_ids);
        // All four actual refill EVENTs can exist only once all four prior
        // requests consumed their OK and freed their production batch slots.
        // Receiving raw OK notifications alone would be an earlier boundary.

        tokio::time::pause();
        advance(SDK_RELAY_SDK_OK_WAIT + Duration::from_secs(1)).await;
        advance(SDK_RELAY_PUBLISH_RETRY_BACKOFF).await;
        advance(
            (started + Duration::from_secs(21))
                .saturating_duration_since(tokio::time::Instant::now()),
        )
        .await;
        tokio::time::resume();
        assert!(
            timeout(Duration::from_millis(50), &mut publish)
                .await
                .is_err(),
            "the fifth request must still await its ACK after the first cohort deadline"
        );
        for id in &ids[4..] {
            wire.send(serde_json::json!(["OK", id, true, ""])).await;
        }
        let batch = timeout(Duration::from_secs(2), publish)
            .await
            .expect("the real late refill ACK completes the batch")
            .unwrap();
        assert_eq!(batch.outcomes.len(), ids.len());
        assert_eq!(batch.request_durations.len(), ids.len());
        for (outcome, id) in batch.outcomes.into_iter().zip(ids) {
            let outcome = outcome.expect("every actual ACK must retain its request slot");
            assert_eq!(
                outcome
                    .message_id
                    .as_ref()
                    .expect("an ACK retains the event identity")
                    .as_slice(),
                hex::decode(id).unwrap()
            );
            assert_eq!(outcome.accepted.len(), 1);
            assert_eq!(outcome.accepted[0].endpoint, wire.endpoint);
            assert!(outcome.failed.is_empty());
        }
        assert_eq!(
            sdk.relay_health().await.total_relays,
            1,
            "one warm owned socket survives the shared lease"
        );
        sdk.shutdown().await;
        assert_eq!(sdk.relay_health().await.connected, 0);
    }

    #[tokio::test]
    async fn publish_batch_deduplicates_mixed_endpoint_sets() {
        let relay_a = MockRelay::run().await.unwrap();
        let relay_b = MockRelay::run().await.unwrap();
        let endpoint_a = TransportEndpoint(relay_a.url().await.to_string());
        let endpoint_b = TransportEndpoint(relay_b.url().await.to_string());
        let relay_url_a = RelayUrl::parse(endpoint_a.as_str()).unwrap();
        let relay_url_b = RelayUrl::parse(endpoint_b.as_str()).unwrap();
        let sdk = signed_sdk(Keys::generate());
        let requests = [
            NostrEventPublishRequest {
                endpoints: vec![endpoint_a.clone(), endpoint_b.clone(), endpoint_a],
                event: signed_group_event_dto(),
                required_acks: 2,
            },
            group_publish_request(endpoint_b),
        ];

        let outcomes = sdk.publish_events(&requests).await;

        assert_eq!(outcomes.len(), requests.len());
        for (request, outcome) in requests.iter().zip(outcomes) {
            let outcome = outcome.expect("all distinct targets acknowledged");
            assert_eq!(
                outcome.message_id.unwrap().as_slice(),
                hex::decode(&request.event.id).unwrap()
            );
            assert!(outcome.failed.is_empty());
            assert_eq!(outcome.accepted.len(), request.required_acks);
            for endpoint in &request.endpoints {
                assert!(
                    outcome
                        .accepted
                        .iter()
                        .any(|receipt| receipt.endpoint == *endpoint)
                );
            }
        }
        let attempts = sdk.publish_connect_attempts.lock().await;
        assert_eq!(attempts.get(&relay_url_a), Some(&1));
        assert_eq!(attempts.get(&relay_url_b), Some(&1));
        drop(attempts);
        assert_eq!(sdk.relay_health().await.total_relays, 2);
    }

    #[tokio::test]
    async fn publish_batch_cleans_write_only_relay_after_error() {
        let (listener, endpoint) = listen().await;
        drop(listener);
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let sdk = signed_sdk(Keys::generate());

        let err = sdk
            .publish_events(&[group_publish_request(endpoint)])
            .await
            .remove(0)
            .expect_err("unreachable relay must fail");

        let failures = err.publish_endpoint_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].endpoint.as_str(), relay_url.as_str());
        assert_eq!(
            failures[0].kind,
            TransportEndpointFailureKind::RetryableUnavailable
        );
        assert_eq!(failures[0].reason, "connect relay failed");
        assert_eq!(failures[0].rejection_category, None);
        assert!(err.publish_message_id().is_some());
        assert_eq!(
            sdk.publish_release_attempts.lock().await.get(&relay_url),
            Some(&1)
        );
        assert_eq!(sdk.relay_health().await.total_relays, 0);
    }

    #[tokio::test]
    async fn cancelled_publication_cleans_inside_runtime_control() {
        assert_cancelled_publication_cleans_in_drop_context(false).await;
    }

    #[tokio::test]
    async fn cancelled_publication_cleans_outside_runtime() {
        assert_cancelled_publication_cleans_in_drop_context(true).await;
    }

    async fn assert_cancelled_publication_cleans_in_drop_context(outside_runtime: bool) {
        let (listener, endpoint) = listen().await;
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let event = signed_group_event_dto();
        let expected_event = serde_json::to_value(&event).unwrap();
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let (closed_tx, mut closed_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let mut received_tx = Some(received_tx);
            while let Some(Ok(message)) = socket.next().await {
                if message.is_close() {
                    break;
                }
                let Some(value) = json_frame(message) else {
                    continue;
                };
                if value[0] == "EVENT" {
                    assert_eq!(value[1], expected_event);
                    let wire_event: Event = serde_json::from_value(value[1].clone()).unwrap();
                    wire_event.verify().unwrap();
                    if let Some(received_tx) = received_tx.take() {
                        received_tx.send(()).unwrap();
                    }
                    // The real SDK remains waiting for this EVENT's OK.
                    // The fixture does not initiate socket cleanup.
                }
            }
            assert!(
                received_tx.is_none(),
                "socket ended before the actual EVENT"
            );
            let _ = closed_tx.send(());
        });

        let publish_sdk = sdk.clone();
        let endpoints = vec![endpoint];
        let mut publication: BoxedFuture<
            'static,
            Result<NostrPublishOutcome, TransportAdapterError>,
        > = Box::pin(async move {
            NostrRelayClient::publish_event(&publish_sdk, &endpoints, &event, 1).await
        });
        tokio::select! {
            result = publication.as_mut() => {
                panic!("publication completed before the wire receipt: {result:?}");
            }
            receipt = timeout(Duration::from_secs(3), received_rx) => {
                receipt.expect("relay must receive the actual signed EVENT").unwrap();
            }
        }
        assert!(
            futures::poll!(publication.as_mut()).is_pending(),
            "the EVENT has no ACK, so the public future must still be pending"
        );
        let relay = sdk
            .client()
            .relay(relay_url.clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(relay.status(), RelayStatus::Connected);
        assert!(relay.capabilities().can_write());
        assert!(!relay.capabilities().can_read());
        assert!(relay.subscriptions().await.is_empty());
        assert_eq!(sdk.relay_health().await.total_relays, 1);
        drop(relay);
        assert!(tokio::runtime::Handle::try_current().is_ok());

        if outside_runtime {
            std::thread::spawn(move || {
                assert!(tokio::runtime::Handle::try_current().is_err());
                drop(publication);
            })
            .join()
            .expect("the supported Send future must be droppable on the host thread");
        } else {
            drop(publication);
        }
        assert!(tokio::runtime::Handle::try_current().is_ok());

        let mut socket_closed_before_shutdown = false;
        let cleanup = timeout(Duration::from_secs(2), async {
            let pool_removed = async {
                while sdk
                    .client()
                    .relay(relay_url.clone())
                    .await
                    .unwrap()
                    .is_some()
                {
                    tokio::task::yield_now().await;
                }
            };
            let socket_closed = async {
                (&mut closed_rx)
                    .await
                    .expect("the socket observer must remain alive");
                socket_closed_before_shutdown = true;
            };
            tokio::join!(pool_removed, socket_closed);
        })
        .await;
        let registered_before_shutdown = sdk.client().relay(relay_url).await.unwrap().is_some();
        let health_before_shutdown = sdk.relay_health().await;
        // Teardown happens after all observations, including on a failing candidate.
        sdk.shutdown().await;
        timeout(Duration::from_secs(2), server)
            .await
            .expect("explicit local teardown must close the fixture socket")
            .unwrap();
        assert!(
            cleanup.is_ok() && !registered_before_shutdown && socket_closed_before_shutdown,
            "cancelling the pending public publication must remove its transient pool relay and close its socket; outside_runtime={outside_runtime} registered_before_shutdown={registered_before_shutdown} pool_total_before_shutdown={} connected_before_shutdown={} socket_closed_before_shutdown={socket_closed_before_shutdown}",
            health_before_shutdown.total_relays,
            health_before_shutdown.connected,
        );
    }

    #[tokio::test]
    async fn cancelled_publish_setup_cleans_write_only_relay() {
        assert_cancelled_publish_setup_cleans_write_only_relay(signed_sdk(Keys::generate())).await;
    }

    /// Account fallbacks use builder-owned authenticated clients. Cancel only
    /// after NIP-42 succeeds and the exact signed EVENT is waiting for its ACK.
    #[tokio::test]
    async fn cancelled_owned_authenticated_publish_cleans_write_only_relay() {
        let (listener, endpoint) = listen().await;
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let keys = Keys::generate();
        let expected_auth_pubkey = keys.public_key();
        let sdk = NostrSdkRelayClient::from_builder(Client::builder().authenticator(
            nostr_sdk::authenticator::SignerAuthenticator::new(SdkSigner(Arc::new(keys))),
        ));
        let event = signed_group_event_dto();
        let expected_event = serde_json::to_value(&event).unwrap();
        let expected_relay_url = relay_url.to_string();
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let challenge = "held-authenticated-publication";
            socket
                .send(serde_json::json!(["AUTH", challenge]).to_string().into())
                .await
                .unwrap();
            let mut authenticated = false;
            let mut received_tx = Some(received_tx);
            while let Some(Ok(message)) = socket.next().await {
                if message.is_close() {
                    break;
                }
                let Some(value) = json_frame(message) else {
                    continue;
                };
                match value[0].as_str() {
                    Some("AUTH") => {
                        let auth: Event = serde_json::from_value(value[1].clone()).unwrap();
                        auth.verify().unwrap();
                        assert_eq!(auth.pubkey, expected_auth_pubkey);
                        assert_eq!(value[1]["kind"], 22242);
                        let tags = value[1]["tags"].as_array().unwrap();
                        assert!(tags.contains(&serde_json::json!(["challenge", challenge])));
                        assert!(tags.contains(&serde_json::json!(["relay", expected_relay_url])));
                        socket
                            .send(
                                serde_json::json!(["OK", auth.id.to_hex(), true, ""])
                                    .to_string()
                                    .into(),
                            )
                            .await
                            .unwrap();
                        authenticated = true;
                    }
                    Some("EVENT") if !authenticated => {
                        socket
                            .send(
                                serde_json::json!([
                                    "OK",
                                    value[1]["id"],
                                    false,
                                    "auth-required: authenticate"
                                ])
                                .to_string()
                                .into(),
                            )
                            .await
                            .unwrap();
                    }
                    Some("EVENT") => {
                        assert_eq!(value[1], expected_event);
                        received_tx
                            .take()
                            .expect("only one authenticated EVENT")
                            .send(())
                            .unwrap();
                        // Deliberately withhold this EVENT's OK. The test may
                        // now cancel an authenticated wire send, not setup.
                    }
                    _ => {}
                }
            }
            assert!(authenticated);
            assert!(received_tx.is_none());
        });
        let publish_sdk = sdk.clone();
        let publish = tokio::spawn(async move {
            publish_sdk
                .publish_events(&[NostrEventPublishRequest {
                    endpoints: vec![endpoint],
                    event,
                    required_acks: 1,
                }])
                .await
        });
        timeout(Duration::from_secs(3), received_rx)
            .await
            .expect("relay must receive the authenticated EVENT")
            .unwrap();
        let relay = sdk
            .client()
            .relay(relay_url.clone())
            .await
            .unwrap()
            .unwrap();
        assert!(relay.capabilities().has_write());
        assert!(!relay.capabilities().has_read());
        assert!(!publish.is_finished(), "no ACK must not become success");
        publish.abort();
        assert!(publish.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(2), async {
            while sdk.relay_health().await.total_relays != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancellation must release the authenticated WRITE relay");
        assert_eq!(
            sdk.publish_release_attempts.lock().await.get(&relay_url),
            Some(&1)
        );
        assert_eq!(sdk.relay_health().await.total_relays, 0);
        timeout(Duration::from_secs(2), server)
            .await
            .expect("cancelled publication must close its socket")
            .unwrap();
        sdk.client().shutdown().await;
    }

    async fn assert_cancelled_publish_setup_cleans_write_only_relay(sdk: NostrSdkRelayClient) {
        let endpoint = TransportEndpoint(silent_relay_url().await);
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let publish_sdk = sdk.clone();
        let publish = tokio::spawn(async move {
            publish_sdk
                .publish_events(&[group_publish_request(endpoint)])
                .await
        });

        timeout(Duration::from_secs(2), async {
            while !sdk
                .publish_connect_attempts
                .lock()
                .await
                .contains_key(&relay_url)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("publication connection setup must start before cancellation");
        let relay = sdk
            .client()
            .relays()
            .await
            .get(&relay_url)
            .cloned()
            .expect("batch must retain its transient relay");
        assert!(relay.capabilities().has_write());
        assert!(
            !relay.capabilities().has_read(),
            "publish-only relay must not inherit subscriptions"
        );

        publish.abort();
        assert!(publish.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(2), async {
            while sdk.relay_health().await.total_relays != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled publication must release its transient relay");

        assert_eq!(
            sdk.publish_release_attempts.lock().await.get(&relay_url),
            Some(&1)
        );
        assert_eq!(sdk.relay_health().await.total_relays, 0);
    }

    #[tokio::test]
    async fn sdk_does_not_cache_failed_signature_verification() {
        let transport_group_id = vec![0xCC; 32];
        let event = EventBuilder::new(Kind::MlsGroupMessage, "outer encrypted body")
            .tags([Tag::custom("h", [hex::encode(&transport_group_id)])])
            .finalize(&Keys::generate())
            .expect("sign test event");
        let mut first_invalid = event.clone();
        first_invalid.sig = EventBuilder::new(Kind::TextNote, "wrong signature")
            .finalize(&Keys::generate())
            .expect("sign replacement signature")
            .sig;
        let mut second_invalid = event.clone();
        second_invalid.sig = EventBuilder::new(Kind::TextNote, "another wrong signature")
            .finalize(&Keys::generate())
            .expect("sign second replacement signature")
            .sig;
        assert!(first_invalid.verify().is_err());
        assert!(second_invalid.verify().is_err());
        assert_eq!(first_invalid.id, second_invalid.id);
        let mut unsigned = serde_json::to_value(&event).unwrap();
        unsigned.as_object_mut().unwrap().remove("sig");
        let mut tampered = serde_json::to_value(&event).unwrap();
        tampered["content"] = "body altered after signing".into();
        let invalid_frames = [
            unsigned,
            tampered,
            serde_json::to_value(&first_invalid).unwrap(),
            serde_json::to_value(&second_invalid).unwrap(),
        ];

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint_text = format!("ws://{}", listener.local_addr().unwrap());
        let endpoint = RelayUrl::parse(&endpoint_text).unwrap();
        let (relay_done_tx, relay_done_rx) = tokio::sync::oneshot::channel();
        let relay = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(message) = socket.next().await {
                let Ok(tokio_tungstenite::tungstenite::Message::Text(message)) = message else {
                    continue;
                };
                let request: serde_json::Value = serde_json::from_str(&message).unwrap();
                if request[0] != "REQ" {
                    continue;
                }
                let subscription_id = request[1].as_str().unwrap();
                for invalid in &invalid_frames {
                    socket
                        .send(
                            serde_json::json!(["EVENT", subscription_id, invalid])
                                .to_string()
                                .into(),
                        )
                        .await
                        .unwrap();
                }
                socket
                    .send(
                        serde_json::json!(["EOSE", subscription_id])
                            .to_string()
                            .into(),
                    )
                    .await
                    .unwrap();
                let _ = relay_done_rx.await;
                return;
            }
        });

        let client = Client::builder().build();
        // Subscribe before the relay connects: unlike `handle_notifications`,
        // this synchronous receiver is installed before the first event can
        // arrive and cannot race the test relay's immediate response.
        let mut notifications = crate::with_gaps(client.notifications());
        let sdk = NostrSdkRelayClient::new(client.clone());

        sdk.add_subscription_relay(endpoint.clone(), &SubscriptionId::new("cache-test"))
            .await
            .unwrap();
        client.connect().await;
        let subscription_id = SubscriptionId::new("cache-poisoning-regression");
        client
            .subscribe(ReqTarget::manual(vec![(
                endpoint,
                vec![Filter::new().kind(Kind::MlsGroupMessage).custom_tags(
                    SingleLetterTag::from_char('h').unwrap(),
                    [hex::encode(&transport_group_id)],
                )],
            )]))
            .with_id(subscription_id)
            .await
            .unwrap();

        const RELAY_EOSE_TIMEOUT: Duration = Duration::from_secs(30);
        timeout(RELAY_EOSE_TIMEOUT, async {
            loop {
                match notifications
                    .next()
                    .await
                    .expect("notification channel remains open")
                {
                    NotificationUpdate::Notification(ClientNotification::Event { .. }) => {
                        panic!("failed signature verification must not emit a trusted event")
                    }
                    NotificationUpdate::Notification(ClientNotification::Message {
                        message,
                        ..
                    }) if matches!(*message, RelayMessage::Event { .. }) => {
                        panic!("failed signature verification must not emit a raw event")
                    }
                    NotificationUpdate::Notification(ClientNotification::Message {
                        message,
                        ..
                    }) if matches!(*message, RelayMessage::EndOfStoredEvents { .. }) => {
                        break;
                    }
                    NotificationUpdate::Lagged { .. } => {
                        panic!("the verification proof must not lose SDK notifications")
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("the relay EOSE must arrive within the CI-safe timeout");
        assert_eq!(
            client.database().check_id(&event.id).await.unwrap(),
            DatabaseEventStatus::NotExistent,
            "events that fail verification must not be stored"
        );

        let _ = relay_done_tx.send(());
        timeout(Duration::from_secs(5), relay)
            .await
            .unwrap()
            .unwrap();
        sdk.shutdown().await;
    }

    #[test]
    fn invalid_endpoint_is_rejected_during_planning() {
        let err = NostrSdkRelayClient::plan_subscription(&NostrSubscription::Group {
            account_id: MemberId::new(vec![0xA1; 32]),
            group_id: cgka_traits::GroupId::new(vec![0xB2; 32]),
            transport_group_id: vec![0xC3; 32],
            endpoints: vec![TransportEndpoint("not a relay url".into())],
            since: None,
            attempt: SubscriptionAttempt::INITIAL,
        })
        .unwrap_err();

        let rendered = err.to_string();
        assert!(rendered.contains("invalid relay endpoint"), "{rendered}");
        // The privacy invariant forbids relay URLs in error Display: the bad
        // endpoint itself must not be echoed back.
        assert!(!rendered.contains("not a relay url"), "{rendered}");
    }

    #[tokio::test]
    async fn subscription_relay_reconnects_within_durable_retry_budget() {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);

        let endpoint = RelayUrl::parse(&format!("ws://{addr}")).unwrap();
        let client = Client::builder().build();
        let sdk = NostrSdkRelayClient::new(client.clone());
        let mut liveness = sdk.liveness_changes();
        sdk.add_subscription_relay(endpoint.clone(), &SubscriptionId::new("cache-test"))
            .await
            .unwrap();
        client.connect_relay(endpoint.clone()).await.unwrap();

        timeout(Duration::from_secs(3), async {
            loop {
                liveness.borrow_and_update();
                let status = client
                    .relays()
                    .await
                    .get(&endpoint)
                    .expect("relay remains in the pool")
                    .status();
                if status == RelayStatus::Disconnected {
                    break;
                }
                liveness.changed().await.unwrap();
            }
        })
        .await
        .expect("the first unavailable connection attempt must fail promptly");

        let listener = TcpListener::bind(addr).await.unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            std::future::pending::<()>().await;
        });

        timeout(Duration::from_secs(12), async {
            loop {
                liveness.borrow_and_update();
                let status = client
                    .relays()
                    .await
                    .get(&endpoint)
                    .expect("relay remains in the pool")
                    .status();
                if status == RelayStatus::Connected {
                    break;
                }
                liveness.changed().await.unwrap();
            }
        })
        .await
        .expect("relay must reconnect within the first adaptive retry window");

        server.abort();
        client.shutdown().await;
    }

    /// What a [`WebSocketStream`] yields; nostr-sdk does not re-export it.
    type WireMessage = <<WebSocketStream as futures::Stream>::Item as IntoIterator>::Item;

    /// A relay that serves each dial's connection for `.0(dial)`, or refuses
    /// it, and records when each dial came.
    #[derive(Debug)]
    struct DialedRelay {
        serves: fn(usize) -> Option<Duration>,
        dials: mpsc::UnboundedSender<tokio::time::Instant>,
        dialed: AtomicUsize,
    }

    impl WebSocketTransport for DialedRelay {
        fn support_ping(&self) -> bool {
            false
        }

        fn connect<'a>(
            &'a self,
            _: &'a nostr_sdk::prelude::Url,
            _: Option<std::net::SocketAddr>,
        ) -> LivenessConnectFuture<'a> {
            let _ = self.dials.send(tokio::time::Instant::now());
            let served = (self.serves)(self.dialed.fetch_add(1, Ordering::Relaxed));
            Box::pin(async move {
                let served = served.ok_or_else(|| {
                    nostr_sdk::error::Error::transport(std::io::Error::other("refused"))
                })?;
                let sink: WebSocketSink =
                    Box::pin(futures::sink::drain().sink_map_err(|never| match never {}));
                // Two messages at a time, late in the connection and at its end:
                // more than a channel of one keeps for the monitor.
                let stream: WebSocketStream = Box::pin(
                    futures::stream::iter([served * 19 / 20, served / 20])
                        .then(tokio::time::sleep)
                        .flat_map(|()| {
                            futures::stream::iter([(); 2])
                                .map(|()| Ok(WireMessage::Text(r#"["NOTICE","busy"]"#.into())))
                        }),
                );
                Ok((sink, stream))
            })
        }
    }

    /// Subscribe through a [`DialedRelay`] and return the wait before each of
    /// its first `count` redials, from the end of the connection before it.
    async fn redial_waits(serves: fn(usize) -> Option<Duration>, count: usize) -> Vec<Duration> {
        let (dials, mut dialed) = mpsc::unbounded_channel();
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(DialedRelay {
                serves,
                dials,
                dialed: AtomicUsize::new(0),
            }));
        sdk.add_subscription_relay(
            RelayUrl::parse("wss://relay.example.com").unwrap(),
            &SubscriptionId::new("redial"),
        )
        .await
        .unwrap();
        sdk.client().connect().await;
        let mut waits = Vec::new();
        let mut last = dialed.recv().await.unwrap();
        for dial in 0..count {
            let next = dialed.recv().await.unwrap();
            waits.push(next - last - serves(dial).unwrap_or_default());
            last = next;
        }
        sdk.shutdown().await;
        waits
    }

    const STABLE_CONNECTION: Duration = Duration::from_secs(10 * 60);

    /// mdk#4838: failed dials count until a connection holds, not for the
    /// relay object's life.
    #[tokio::test(start_paused = true)]
    async fn a_drop_after_a_stable_connection_redials_promptly_despite_an_earlier_outage() {
        let waits = redial_waits(|dial| (dial >= 22).then_some(STABLE_CONNECTION), 23).await;
        assert!(waits[21] >= Duration::from_secs(52), "{waits:?}");
        assert!(waits[22] <= Duration::from_secs(8), "{waits:?}");
    }

    /// A relay object outlives its monitor: a subscription can return to one
    /// with any number of dials behind it, successful or not.
    #[tokio::test(start_paused = true)]
    async fn a_returning_subscription_does_not_inherit_the_relays_dials() {
        const EARLIER: usize = 22;
        let histories: [fn(usize) -> Option<Duration>; 2] = [
            |_| Some(Duration::ZERO),
            |dial| (dial >= EARLIER).then_some(Duration::ZERO),
        ];
        for serves in histories {
            let (dials, mut dialed) = mpsc::unbounded_channel();
            let sdk = NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(
                DialedRelay {
                    serves,
                    dials,
                    dialed: AtomicUsize::new(0),
                },
            ));
            let url = RelayUrl::parse("wss://relay.example.com").unwrap();
            assert!(sdk.ensure_read_relay(&url).await);
            let relay = sdk.client().relay(url.clone()).await.unwrap().unwrap();
            sdk.frontier.release_receive(&relay);
            sdk.client().connect().await;
            for _ in 0..EARLIER {
                dialed.recv().await.unwrap();
            }
            while relay.status() != RelayStatus::Disconnected {
                tokio::time::advance(Duration::from_millis(1)).await;
            }

            let mut last = tokio::time::Instant::now();
            assert!(sdk.ensure_read_relay(&url).await);
            for _ in 0..2 {
                let dial = dialed.recv().await.unwrap();
                assert!(dial - last <= Duration::from_secs(8), "{:?}", dial - last);
                last = dial;
            }
            sdk.shutdown().await;
        }
    }

    /// The next outage spaces its dials out again, up to the ceiling.
    #[tokio::test(start_paused = true)]
    async fn an_outage_after_a_stable_connection_backs_off_to_the_ceiling() {
        let waits = redial_waits(|dial| (dial == 22).then_some(STABLE_CONNECTION), 60).await;
        assert_backs_off(&waits[22..]);
    }

    /// nostr-sdk alone redials such a relay every five seconds.
    #[tokio::test(start_paused = true)]
    async fn a_relay_that_closes_each_connection_backs_off_to_the_ceiling() {
        assert_backs_off(&redial_waits(|_| Some(Duration::ZERO), 30).await);
        // Holding a connection for seconds is not stable either.
        assert_backs_off(&redial_waits(|_| Some(Duration::from_secs(5)), 30).await);
    }

    /// A wake can dial just as the backoff takes the relay over, which cancels
    /// that dial. Its late notice must not drop the scheduled one.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_dials_late_notice_keeps_the_scheduled_dial() {
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let url = RelayUrl::parse("wss://relay.example.com").unwrap();
        sdk.client().add_relay(url.clone()).await.unwrap();
        let relay = sdk.client().relay(url).await.unwrap().unwrap();
        relay.connect();
        relay.disconnect();
        assert_eq!(relay.status(), RelayStatus::Idle);

        for late in [RelayStatus::Connecting, RelayStatus::Connected] {
            let mut redial = Redial::new(RelayStatus::Idle, 0);
            redial.due = Some(tokio::time::Instant::now());
            redial.observe(&relay, late);
            assert!(redial.due.is_some(), "{late:?}");
        }
        sdk.shutdown().await;
    }

    /// A lag that hid a replacement connection starts its age anew. Any other
    /// lag keeps what is known: a connection's age or the scheduled dial.
    #[tokio::test(start_paused = true)]
    async fn a_lag_restarts_only_a_replaced_connections_age() {
        let (dials, mut dialed) = mpsc::unbounded_channel();
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(DialedRelay {
                serves: |_| Some(STABLE_CONNECTION),
                dials,
                dialed: AtomicUsize::new(0),
            }));
        let url = RelayUrl::parse("wss://relay.example.com").unwrap();
        assert!(sdk.ensure_read_relay(&url).await);
        sdk.client().connect().await;
        dialed.recv().await.unwrap();
        tokio::time::sleep(2 * SDK_RELAY_STABLE_CONNECTION).await;
        let relay = sdk.client().relay(url.clone()).await.unwrap().unwrap();
        assert_eq!(relay.status(), RelayStatus::Connected);
        let monitor = sdk.frontier.state().relays[&url].monitor_id;
        let lag = |redial: &mut Redial, connections| {
            assert!(sdk.frontier.cutover_relay(
                &relay,
                &url,
                monitor,
                1,
                connections,
                Some(redial)
            ));
        };

        let now = tokio::time::Instant::now();
        let earlier = now - 2 * SDK_RELAY_STABLE_CONNECTION;
        let mut redial = Redial::new(RelayStatus::Connected, 0);
        redial.connected_since = Some(earlier);
        lag(&mut redial, 1);
        assert_eq!(redial.connected_since, Some(earlier));
        lag(&mut redial, 2);
        assert_eq!(redial.connected_since, Some(now));

        tokio::time::sleep(STABLE_CONNECTION - Duration::from_secs(2 * 60 - 1)).await;
        assert_eq!(relay.status(), RelayStatus::Disconnected);
        let due = tokio::time::Instant::now() + Duration::from_secs(1);
        redial = Redial::new(RelayStatus::Idle, 0);
        redial.due = Some(due);
        lag(&mut redial, 2);
        assert_eq!(redial.due, Some(due));
        // Only `due` dials a relay held `Idle`, whatever the lag hid.
        relay.disconnect();
        assert_eq!(relay.status(), RelayStatus::Idle);
        lag(&mut redial, 3);
        assert_eq!(redial.due, Some(due));
        sdk.shutdown().await;
    }

    /// Two sends go unanswered on one connection. The later failure must not
    /// reset the connection the earlier one already replaced.
    #[tokio::test(start_paused = true)]
    async fn a_later_failure_keeps_the_connection_an_earlier_one_replaced() {
        let (dials, mut dialed) = mpsc::unbounded_channel();
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(DialedRelay {
                serves: |_| Some(STABLE_CONNECTION),
                dials,
                dialed: AtomicUsize::new(0),
            }));
        let endpoint = TransportEndpoint("wss://relay.example.com".into());
        sdk.client().add_relay(endpoint.as_str()).await.unwrap();
        sdk.client().connect().await;
        dialed.recv().await.unwrap();
        let dto = signed_group_event_dto();
        let send = |delay| {
            let (sdk, endpoint, dto) = (&sdk, &endpoint, &dto);
            async move {
                tokio::time::sleep(delay).await;
                sdk.publish_event(std::slice::from_ref(endpoint), dto, 1)
                    .await
                    .unwrap_err();
            }
        };
        tokio::join!(send(Duration::ZERO), send(Duration::from_secs(3)));
        tokio::time::sleep(Duration::from_secs(1)).await;
        dialed.try_recv().expect("the unanswered send reconnects");
        assert!(dialed.try_recv().is_err(), "one fresh connection is enough");
        sdk.shutdown().await;
    }

    /// A relay that takes no frame, so that its outbound queue fills up.
    #[derive(Debug)]
    struct StuckRelay {
        dialed: Arc<AtomicUsize>,
    }

    impl WebSocketTransport for StuckRelay {
        fn support_ping(&self) -> bool {
            false
        }

        fn connect<'a>(
            &'a self,
            _: &'a nostr_sdk::prelude::Url,
            _: Option<std::net::SocketAddr>,
        ) -> LivenessConnectFuture<'a> {
            self.dialed.fetch_add(1, Ordering::Relaxed);
            let sink: WebSocketSink = Box::pin(futures::sink::unfold((), |(), _: WireMessage| {
                std::future::pending()
            }));
            let stream: WebSocketStream = Box::pin(futures::stream::pending());
            Box::pin(std::future::ready(Ok((sink, stream))))
        }
    }

    /// The outbound queue outlives a connection. Were a send that finds it full
    /// to restart the relay, the new connection could not queue the live REQs.
    #[tokio::test(start_paused = true)]
    async fn a_send_that_finds_the_queue_full_keeps_the_subscriptions_connection() {
        let dialed = Arc::new(AtomicUsize::new(0));
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(StuckRelay {
                dialed: Arc::clone(&dialed),
            }));
        let endpoint = TransportEndpoint("wss://relay.example.com".into());
        sdk.client().add_relay(endpoint.as_str()).await.unwrap();
        sdk.client().connect().await;
        let relay = sdk.client().relay(endpoint.as_str()).await.unwrap();
        let relay = relay.unwrap();
        let id = relay.subscribe(Filter::new()).await.unwrap();
        while relay.status() != RelayStatus::Connected {
            tokio::task::yield_now().await;
        }
        let filler = nostr_sdk::prelude::ClientMessage::Close(std::borrow::Cow::Owned(
            SubscriptionId::new("filler"),
        ));
        // The connection takes frames off the queue until one is stuck.
        for _ in 0..8 {
            while relay.send_msg(filler.clone()).await.is_ok() {}
            tokio::task::yield_now().await;
        }

        let error = sdk
            .publish_event(
                std::slice::from_ref(&endpoint),
                &signed_group_event_dto(),
                1,
            )
            .await
            .unwrap_err();
        let failure = &error.publish_endpoint_failures()[0];
        assert_eq!(failure.kind, TransportEndpointFailureKind::PossiblyExposed);
        assert_eq!(failure.reason, "send event failed");
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(dialed.load(Ordering::Relaxed), 1, "no new connection");
        assert_eq!(relay.status(), RelayStatus::Connected);
        assert!(!relay.subscription(&id).await.unwrap().is_closed());
        sdk.shutdown().await;
    }

    /// A subscribed relay that its backoff holds `Idle`, and its later dials.
    /// Needs paused time.
    async fn relay_held_in_backoff() -> (
        NostrSdkRelayClient,
        Relay,
        mpsc::UnboundedReceiver<tokio::time::Instant>,
    ) {
        const DIALS: usize = 20;
        let (dials, mut dialed) = mpsc::unbounded_channel();
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(DialedRelay {
                serves: |_| Some(Duration::ZERO),
                dials,
                dialed: AtomicUsize::new(0),
            }));
        let url = RelayUrl::parse("wss://relay.example.com").unwrap();
        assert!(sdk.ensure_read_relay(&url).await);
        sdk.client().connect().await;
        for _ in 0..DIALS {
            dialed.recv().await.unwrap();
        }
        let relay = sdk.client().relay(url).await.unwrap().unwrap();
        // Let the last connection close.
        while relay.status() != RelayStatus::Idle {
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        (sdk, relay, dialed)
    }

    /// `Redial` can take a dropped relay over while a publish waits to wake it.
    /// The publish's dial must still leave the relay reconnecting if it fails.
    #[tokio::test(start_paused = true)]
    async fn a_failed_publish_dial_keeps_a_relay_that_backoff_took_over_reconnecting() {
        let (dials, mut dialed) = mpsc::unbounded_channel();
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(DialedRelay {
                serves: |_| None,
                dials,
                dialed: AtomicUsize::new(0),
            }));
        let url = RelayUrl::parse("wss://relay.example.com").unwrap();
        assert!(sdk.ensure_read_relay(&url).await);
        sdk.client().connect().await;
        dialed.recv().await.unwrap();
        let relay = sdk.client().relay(url.clone()).await.unwrap().unwrap();
        while relay.status() != RelayStatus::Disconnected {
            tokio::task::yield_now().await;
        }

        let lifecycle = sdk.publish_relay_cache.lifecycle.lock().await;
        let deadline = tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT;
        let mut connecting = std::pin::pin!(sdk.connect_publish_relay(url, deadline));
        assert!(futures::poll!(connecting.as_mut()).is_pending());
        // `Redial::observe` cancels nostr-sdk's dial.
        relay.disconnect();
        drop(lifecycle);
        connecting.await.expect_err("the relay refuses each dial");
        dialed.try_recv().expect("the publish dials at once");

        timeout(2 * SDK_RELAY_RETRY_CEILING, dialed.recv())
            .await
            .expect("the relay keeps reconnecting");
        sdk.shutdown().await;
    }

    /// A publish can dial a relay by itself: `Redial` held the relay `Idle`
    /// just before, or the relay became a subscription's during the dial. When
    /// that dial fails, nostr-sdk stops, whether or not the publish still waits.
    #[tokio::test(start_paused = true)]
    async fn a_subscribed_relay_reconnects_after_a_publishs_own_dial_fails() {
        for (subscribed_first, dropped) in
            [(true, false), (true, true), (false, false), (false, true)]
        {
            let (dials, mut dialed) = mpsc::unbounded_channel();
            let sdk = NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(
                DialedRelay {
                    serves: |_| None,
                    dials,
                    dialed: AtomicUsize::new(0),
                },
            ));
            let url = RelayUrl::parse("wss://relay.example.com").unwrap();
            if subscribed_first {
                assert!(sdk.ensure_read_relay(&url).await);
            } else {
                sdk.retain_publish_relay(&url, &mut Vec::new())
                    .await
                    .unwrap();
            }
            let relay = sdk.client().relay(url.clone()).await.unwrap().unwrap();
            // As `Redial::observe` leaves it.
            relay.disconnect();
            let mut dialing = Box::pin(
                relay
                    .try_connect()
                    .timeout(SDK_RELAY_CONNECT_WAIT)
                    .into_future(),
            );
            assert!(futures::poll!(dialing.as_mut()).is_pending());
            if !subscribed_first {
                assert!(sdk.ensure_read_relay(&url).await);
            }
            assert_eq!(relay.status(), RelayStatus::Connecting);
            if dropped {
                drop(dialing);
            } else {
                dialing.await.expect_err("the relay refuses each dial");
            }

            for dial in 0..3 {
                timeout(2 * SDK_RELAY_RETRY_CEILING, dialed.recv())
                    .await
                    .unwrap_or_else(|_| panic!("{subscribed_first} {dropped}: no dial {dial}"));
            }
            sdk.shutdown().await;
        }
    }

    /// Only a failed dial is made again. A caller that closes a connection
    /// keeps it closed until it connects.
    #[tokio::test(start_paused = true)]
    async fn a_relay_disconnected_on_purpose_stays_closed() {
        let (dials, mut dialed) = mpsc::unbounded_channel();
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(DialedRelay {
                serves: |_| Some(Duration::from_secs(60 * 60)),
                dials,
                dialed: AtomicUsize::new(0),
            }));
        let url = RelayUrl::parse("wss://relay.example.com").unwrap();
        assert!(sdk.ensure_read_relay(&url).await);
        let relay = sdk.client().relay(url).await.unwrap().unwrap();
        for _ in 0..2 {
            relay.connect();
            dialed.recv().await.unwrap();
            while relay.status() != RelayStatus::Connected {
                tokio::task::yield_now().await;
            }
            relay.disconnect();
            timeout(2 * SDK_RELAY_RETRY_CEILING, dialed.recv())
                .await
                .expect_err("nothing dials the relay");
            assert_eq!(relay.status(), RelayStatus::Idle);
        }
        sdk.shutdown().await;
    }

    /// A scheduled dial can come due while the relay is released, restarted or
    /// shut down. Only the relay's current monitor may make it, and it must not
    /// cancel another dial.
    #[tokio::test(start_paused = true)]
    async fn a_scheduled_dial_is_made_only_for_the_monitors_own_waiting_relay() {
        type Before = fn(&SdkNotificationFrontier, &Relay);
        let cases: [(&str, Before, bool, RelayStatus); 5] = [
            ("waiting", |_, _| {}, true, RelayStatus::Connecting),
            (
                "restarted",
                |frontier, relay| frontier.restart(relay),
                true,
                RelayStatus::Connecting,
            ),
            (
                "released",
                |frontier, relay| frontier.release_receive(relay),
                false,
                RelayStatus::Idle,
            ),
            (
                "detached",
                |frontier, relay| frontier.detach(relay.url()),
                false,
                RelayStatus::Idle,
            ),
            (
                "shut down",
                |frontier, _| frontier.state().shutdown = true,
                false,
                RelayStatus::Idle,
            ),
        ];
        for (case, before, made, status) in cases {
            let (sdk, relay, mut dialed) = relay_held_in_backoff().await;
            let monitor = sdk.frontier.state().relays[relay.url()].monitor_id;
            let mut redial = Redial::new(RelayStatus::Idle, 0);
            redial.due = Some(tokio::time::Instant::now());

            before(&sdk.frontier, &relay);
            let changes = relay.notifications();
            assert_eq!(
                sdk.frontier.redial(&relay, monitor, &mut redial),
                made,
                "{case}"
            );
            assert_eq!(relay.status(), status, "{case}");
            if case == "restarted" {
                let changed =
                    futures::FutureExt::now_or_never(futures::StreamExt::into_future(changes));
                assert!(changed.is_none(), "the restart's dial goes on");
            }
            if made {
                let state = sdk.frontier.state();
                assert!(!state.relays[relay.url()].redial_due, "{case}");
            } else {
                assert!(dialed.try_recv().is_err(), "{case}");
            }
            sdk.shutdown().await;
        }
    }

    /// An unanswered send says nothing about a relay whose connection has
    /// ended since: its next dial keeps the time its backoff gave it.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_send_leaves_a_dropped_relay_to_its_backoff() {
        let (sdk, relay, mut dialed) = relay_held_in_backoff().await;
        let url = relay.url().clone();
        let failure = ambiguous_publish_failure(TransportEndpoint(url.to_string()), SEND_TIMED_OUT);
        let sent = SentAttempt {
            connection: Some(relay.stats().attempts()),
            unanswered: true,
        };
        let sent_on = SentOn::new(HashMap::from([(url, sent)]));

        sdk.reset_ambiguous_publish_relays(std::slice::from_ref(&failure), &sent_on)
            .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(relay.status(), RelayStatus::Idle);
        assert!(
            dialed.try_recv().is_err(),
            "no dial before the backoff ends"
        );
        timeout(2 * SDK_RELAY_RETRY_CEILING, dialed.recv())
            .await
            .expect("the backoff still dials the relay");
        sdk.shutdown().await;
    }

    /// Nothing receives on a publish-only relay, so its next send dials it.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_send_leaves_a_publish_only_relay_closed() {
        let (dials, mut dialed) = mpsc::unbounded_channel();
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(DialedRelay {
                serves: |_| Some(Duration::from_secs(60 * 60)),
                dials,
                dialed: AtomicUsize::new(0),
            }));
        let url = RelayUrl::parse("wss://relay.example.com").unwrap();
        sdk.retain_publish_relay(&url, &mut Vec::new())
            .await
            .unwrap();
        let relay = sdk.client().relay(url.clone()).await.unwrap().unwrap();
        relay.connect();
        dialed.recv().await.unwrap();
        while relay.status() != RelayStatus::Connected {
            tokio::task::yield_now().await;
        }
        let failure = ambiguous_publish_failure(TransportEndpoint(url.to_string()), SEND_TIMED_OUT);
        let sent = SentAttempt {
            connection: Some(relay.stats().attempts()),
            unanswered: true,
        };
        let sent_on = SentOn::new(HashMap::from([(url, sent)]));

        sdk.reset_ambiguous_publish_relays(std::slice::from_ref(&failure), &sent_on)
            .await;
        assert_eq!(relay.status(), RelayStatus::Idle);
        timeout(2 * SDK_RELAY_RETRY_CEILING, dialed.recv())
            .await
            .expect_err("nothing dials the relay");
        sdk.shutdown().await;
    }

    /// A relay that answers a second EVENT only after a slow login, and
    /// refuses every EVENT it answers with a reason that does not settle it.
    #[derive(Debug)]
    struct SlowLoginRelay {
        dialed: Arc<AtomicUsize>,
        /// How long the login takes. None: it never ends.
        login: Option<Duration>,
        /// Leave each EVENT after the login unanswered.
        silent: bool,
    }

    impl WebSocketTransport for SlowLoginRelay {
        fn support_ping(&self) -> bool {
            false
        }

        fn connect<'a>(
            &'a self,
            _: &'a nostr_sdk::prelude::Url,
            _: Option<std::net::SocketAddr>,
        ) -> LivenessConnectFuture<'a> {
            self.dialed.fetch_add(1, Ordering::Relaxed);
            let (login, silent) = (self.login, self.silent);
            let (frames, mut received) = mpsc::unbounded_channel();
            let (answers, answered) = mpsc::unbounded_channel();
            tokio::spawn(async move {
                let mut events = 0;
                while let Some(message) = received.recv().await {
                    let WireMessage::Text(text) = message else {
                        continue;
                    };
                    let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                    let id = &frame[1]["id"];
                    let mut replies = Vec::new();
                    if frame[0] == "AUTH" {
                        let Some(login) = login else {
                            continue;
                        };
                        tokio::time::advance(login).await;
                        replies.push(serde_json::json!(["OK", id, true, ""]));
                    } else if frame[0] == "EVENT" {
                        events += 1;
                        if events == 2 {
                            replies.push(serde_json::json!(["AUTH", "challenge"]));
                            replies.push(serde_json::json!(["OK", id, false, "auth-required: "]));
                        } else if events < 2 || !silent {
                            if events > 2 {
                                tokio::time::advance(Duration::from_secs(3)).await;
                            }
                            replies.push(serde_json::json!(["OK", id, false, "error: busy"]));
                        }
                    }
                    for reply in replies {
                        let _ = answers.send(reply.to_string());
                    }
                }
            });
            let sink: WebSocketSink = Box::pin(futures::sink::unfold(
                frames,
                |frames, message: WireMessage| async move {
                    let _ = frames.send(message);
                    Ok(frames)
                },
            ));
            let stream: WebSocketStream = Box::pin(futures::stream::unfold(
                answered,
                |mut answered| async move {
                    let text = answered.recv().await?;
                    Some((Ok(WireMessage::Text(text)), answered))
                },
            ));
            Box::pin(std::future::ready(Ok((sink, stream))))
        }
    }

    /// `auth-required:` is an answer, whether the login it asks for ends late
    /// or not at all. The EVENT sent again after the login needs its own answer,
    /// once it has had the whole wait for one.
    #[tokio::test(start_paused = true)]
    async fn a_slow_login_keeps_the_subscriptions_connection() {
        for (login, silent, category, dials) in [
            (
                Some(Duration::from_millis(3_500)),
                false,
                Some(TransportEndpointRejectionCategory::Error),
                1,
            ),
            (None, false, None, 1),
            (Some(Duration::from_millis(3_500)), true, None, 1),
            (Some(Duration::from_millis(500)), true, None, 2),
        ] {
            let dialed = Arc::new(AtomicUsize::new(0));
            let sdk = NostrSdkRelayClient::from_builder(
                Client::builder()
                    .websocket_transport(SlowLoginRelay {
                        dialed: Arc::clone(&dialed),
                        login,
                        silent,
                    })
                    .authenticator(nostr_sdk::authenticator::SignerAuthenticator::new(
                        Keys::generate(),
                    )),
            );
            let endpoint = TransportEndpoint("wss://relay.example.com".into());
            sdk.client().add_relay(endpoint.as_str()).await.unwrap();
            sdk.client().connect().await;
            let relay = physical_relay(&sdk, &endpoint).await;
            while relay.status() != RelayStatus::Connected {
                tokio::task::yield_now().await;
            }

            let started = tokio::time::Instant::now();
            let error = publish_group_event(&sdk, &endpoint).await.unwrap_err();
            assert!(started.elapsed() >= SDK_RELAY_SDK_OK_WAIT);
            let failure = &error.publish_endpoint_failures()[0];
            assert_eq!(failure.kind, TransportEndpointFailureKind::PossiblyExposed);
            assert_eq!(failure.rejection_category, category);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(dialed.load(Ordering::Relaxed), dials, "login {login:?}");
            assert_eq!(relay.status(), RelayStatus::Connected);
            sdk.shutdown().await;
        }
    }

    /// A banned relay never connects again, so its backoff ends and it owes no
    /// subscription.
    #[tokio::test(start_paused = true)]
    async fn a_ban_ends_a_relays_backoff() {
        let (sdk, relay, _dialed) = relay_held_in_backoff().await;
        let id = SubscriptionId::new("owed");
        assert!(sdk.relay_owes(relay.url(), &id).await);
        relay.ban();
        assert!(!sdk.relay_owes(relay.url(), &id).await);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!sdk.frontier.state().relays[relay.url()].redial_due);
        sdk.shutdown().await;
    }

    /// The host's relay health counts a relay waiting for its next dial as
    /// disconnected, whoever dials it.
    #[tokio::test(start_paused = true)]
    async fn relay_health_counts_a_relay_held_in_backoff_as_disconnected() {
        let (sdk, relay, _dialed) = relay_held_in_backoff().await;
        let health = sdk.relay_health().await;
        assert_eq!((health.disconnected, health.terminated), (1, 0));
        // Nothing dials a relay left `Idle` by a release.
        sdk.frontier.release_receive(&relay);
        let health = sdk.relay_health().await;
        assert_eq!((health.disconnected, health.terminated), (0, 1));
        sdk.shutdown().await;
    }

    /// The host's signal dials a relay at once that its backoff holds `Idle`.
    #[tokio::test(start_paused = true)]
    async fn restored_connectivity_dials_a_relay_held_in_backoff() {
        let (sdk, _relay, mut dialed) = relay_held_in_backoff().await;

        let signaled = tokio::time::Instant::now();
        assert_eq!(sdk.wake_disconnected_relays().await, 1);
        assert_eq!(dialed.recv().await, Some(signaled));
        sdk.shutdown().await;
    }

    /// `Redial` cancels nostr-sdk's dial under the frontier lock. The host's
    /// signal waits for it, so its own dial is not the one cancelled.
    #[tokio::test(start_paused = true)]
    async fn restored_connectivity_waits_for_redial_to_finish_with_a_drop() {
        let (sdk, relay, mut dialed) = relay_held_in_backoff().await;

        let (held, holding) = std::sync::mpsc::channel();
        let (woken, waking) = std::sync::mpsc::channel();
        let frontier = Arc::clone(&sdk.frontier);
        let redial = std::thread::spawn(move || {
            let _state = frontier.state();
            held.send(()).unwrap();
            let early = waking.recv_timeout(Duration::from_secs(1));
            // `Redial::observe` cancels nostr-sdk's dial.
            relay.disconnect();
            early
        });
        holding.recv().unwrap();
        let signaled = tokio::time::Instant::now();
        assert_eq!(sdk.wake_disconnected_relays().await, 1);
        let _ = woken.send(());
        redial.join().unwrap().expect_err("the signal waits");
        assert_eq!(dialed.recv().await, Some(signaled));
        sdk.shutdown().await;
    }

    /// A drop whose notice the monitor lost to a full channel still ends the
    /// stable connection.
    #[tokio::test(start_paused = true)]
    async fn a_drop_the_monitor_missed_redials_promptly_after_a_stable_connection() {
        const REFUSED: usize = 22;
        let (dials, mut dialed) = mpsc::unbounded_channel();
        let sdk =
            NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(DialedRelay {
                serves: |dial| (dial >= REFUSED).then_some(STABLE_CONNECTION),
                dials,
                dialed: AtomicUsize::new(0),
            }));
        let url = RelayUrl::parse("wss://relay.example.com").unwrap();
        // One slot: a drop's notice pushes out the message before it, and the
        // monitor reads neither.
        sdk.client()
            .add_relay(url.clone())
            .capabilities(RelayCapabilities::READ)
            .notification_channel_size(1)
            .await
            .unwrap();
        sdk.pin_new_relay_retry_interval(&url).await.unwrap();
        assert!(sdk.ensure_read_relay(&url).await);
        sdk.client().connect().await;
        for _ in 0..REFUSED {
            dialed.recv().await.unwrap();
        }
        let connected = dialed.recv().await.unwrap();
        let redialed = dialed.recv().await.unwrap();
        let waited = redialed - connected - STABLE_CONNECTION;
        assert!(waited <= Duration::from_secs(8), "{waited:?}");
        assert!(sdk.frontier.state().pending_skipped > 0);
        sdk.shutdown().await;
    }

    /// Setting up a subscription dials the relays it adds, not one that waits
    /// for its next dial, even when it asks that relay too.
    #[tokio::test(start_paused = true)]
    async fn a_new_subscription_leaves_a_waiting_relay_its_backoff() {
        const DIALS: usize = 20;
        type Serves = fn(usize) -> Option<Duration>;
        // Either the waiting relay's every dial connected, or too few did for
        // nostr-sdk to take a REQ for it, which the relay then owes.
        let serves: [(Serves, usize); 2] = [
            (
                |dial| {
                    Some(if dial < DIALS {
                        Duration::ZERO
                    } else {
                        STABLE_CONNECTION
                    })
                },
                0,
            ),
            (
                |dial| match dial {
                    0..2 => Some(Duration::ZERO),
                    2..DIALS => None,
                    _ => Some(STABLE_CONNECTION),
                },
                1,
            ),
        ];
        for (serves, owed) in serves {
            let (dials, mut dialed) = mpsc::unbounded_channel();
            let sdk = NostrSdkRelayClient::from_builder(Client::builder().websocket_transport(
                DialedRelay {
                    serves,
                    dials,
                    dialed: AtomicUsize::new(0),
                },
            ));
            let waiting = RelayUrl::parse("wss://waiting.example.com").unwrap();
            let added = RelayUrl::parse("wss://added.example.com").unwrap();
            let subscription =
                |route, endpoints: &[RelayUrl]| group_subscription(0xA1, route, endpoints);
            sdk.subscribe(subscription(1, std::slice::from_ref(&waiting)))
                .await
                .unwrap();
            let mut last = dialed.recv().await.unwrap();
            for _ in 1..DIALS {
                last = dialed.recv().await.unwrap();
            }
            // Let the last connection close.
            timeout(Duration::from_secs(1), dialed.recv())
                .await
                .unwrap_err();

            let report = sdk
                .subscribe_reporting(subscription(2, std::slice::from_ref(&waiting)))
                .await
                .unwrap();
            assert_eq!((report.owed_relays, report.refused_relays), (owed, 0));
            assert!(sdk.ensure_read_relay(&waiting).await);
            timeout(Duration::from_secs(1), dialed.recv())
                .await
                .expect_err("the waiting relay keeps its wait");

            let asked = tokio::time::Instant::now();
            sdk.subscribe(subscription(3, &[waiting, added]))
                .await
                .unwrap();
            assert_eq!(dialed.recv().await, Some(asked), "the added relay");
            let redialed = dialed.recv().await.unwrap();
            assert!(
                redialed - last >= Duration::from_secs(52),
                "the waiting relay was dialed after {:?}",
                redialed - last
            );
            sdk.shutdown().await;
        }
    }

    /// Five seconds, five more after every second dial, 60 at most, each up
    /// to three seconds off. Dials that connected are one step ahead.
    #[track_caller]
    fn assert_backs_off(waits: &[Duration]) {
        for (dial, wait) in waits.iter().enumerate() {
            let step = 5 * (dial as u64 / 2 + 1);
            assert!(
                (step.min(60) - 3..=(step + 5).min(60) + 3).contains(&wait.as_secs()),
                "dial {dial} waited {wait:?} of {waits:?}"
            );
        }
        assert!(waits.last().unwrap().as_secs() >= 57, "{waits:?}");
    }

    #[derive(Debug)]
    struct RejectAllWrites;

    impl nostr_sdk::local_relay::WritePolicy for RejectAllWrites {
        fn admit_event<'a>(
            &'a self,
            _event: &'a nostr::prelude::Event,
            _addr: &'a std::net::SocketAddr,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = nostr_sdk::local_relay::WritePolicyResult>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                nostr_sdk::local_relay::WritePolicyResult::reject(
                    nostr::prelude::MachineReadablePrefix::Blocked,
                    "injected write rejection",
                )
            })
        }
    }

    #[tokio::test]
    async fn publish_event_nip42_write_relay_authenticates_kind5_key_package_deletion() {
        use nostr_sdk::local_relay::LocalRelay;
        use nostr_sdk::local_relay::LocalRelayBuilderNip42;

        let relay = LocalRelay::builder()
            .nip42(LocalRelayBuilderNip42::write())
            .build();
        relay.run().await.unwrap();
        let endpoint = TransportEndpoint(relay.url().await.to_string());
        let keys = Keys::generate();
        let sdk = signed_sdk(keys.clone());
        let deletion = key_package_deletion(&keys);

        let outcome = sdk
            .publish_event(&[endpoint], &deletion, 1)
            .await
            .expect("signer-backed SDK client must complete NIP-42 auth and publish");

        assert_eq!(outcome.accepted.len(), 1);
        assert!(outcome.failed.is_empty());
    }

    /// A known anonymous publisher must hand authentication-required evidence
    /// back to its owner after one wire attempt, including on a reused socket.
    #[tokio::test]
    async fn anonymous_auth_required_does_not_retry_before_account_fallback() {
        let (endpoint, attempts, server) = auth_required_publish_relay().await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let keys = Keys::generate();
        let mut expected = Vec::new();
        for content in [
            "first anonymous publication",
            "second anonymous publication",
        ] {
            let signed = EventBuilder::new(Kind::TextNote, content)
                .finalize(&keys)
                .unwrap();
            expected.push(signed.id.to_hex());
            let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
            let error = timeout(
                Duration::from_secs(5),
                sdk.publish_event(std::slice::from_ref(&endpoint), &event, 1),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(
                error.publish_message_id(),
                Some(&cgka_traits::MessageId::new(signed.id.to_bytes().to_vec()))
            );
            let failures = error.publish_endpoint_failures();
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].endpoint, endpoint);
            assert_eq!(
                failures[0].rejection_category,
                Some(TransportEndpointRejectionCategory::AuthRequired)
            );
            assert_eq!(
                failures[0].kind,
                TransportEndpointFailureKind::RetryableUnavailable
            );
        }
        sdk.client().shutdown().await;
        server.abort();
        let _ = server.await;
        assert_eq!(
            *attempts.lock().await,
            expected,
            "anonymous retries cannot authenticate; return the first rejection for account fallback"
        );
    }

    /// An opaque client's authenticator is unknown, so it keeps its existing
    /// retry opportunity even when this test client happens to be anonymous.
    #[tokio::test]
    async fn opaque_auth_required_preserves_existing_retry_attempts() {
        let (endpoint, attempts, server) = auth_required_publish_relay().await;
        let sdk = NostrSdkRelayClient::new(Client::builder().build());
        let signed = EventBuilder::new(Kind::TextNote, "opaque authentication")
            .finalize(&Keys::generate())
            .unwrap();
        let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
        let error = timeout(
            Duration::from_secs(5),
            sdk.publish_event(&[endpoint], &event, 1),
        )
        .await
        .unwrap()
        .unwrap_err();
        sdk.client().shutdown().await;
        server.abort();
        let _ = server.await;
        assert_eq!(
            error.publish_endpoint_failures()[0].rejection_category,
            Some(TransportEndpointRejectionCategory::AuthRequired)
        );
        assert_eq!(
            *attempts.lock().await,
            vec![signed.id.to_hex(); SDK_RELAY_PUBLISH_ATTEMPTS]
        );
    }

    /// A builder authenticator works even without an adapter account signer;
    /// signer absence must never classify this client as anonymous.
    #[tokio::test]
    async fn owned_authenticator_publishes_without_adapter_signer() {
        use nostr_sdk::local_relay::LocalRelay;
        use nostr_sdk::local_relay::LocalRelayBuilderNip42;

        let relay = LocalRelay::builder()
            .nip42(LocalRelayBuilderNip42::write())
            .build();
        relay.run().await.unwrap();
        let endpoint = TransportEndpoint(relay.url().await.to_string());
        let keys = Keys::generate();
        let sdk = NostrSdkRelayClient::from_builder(Client::builder().authenticator(
            nostr_sdk::authenticator::SignerAuthenticator::new(SdkSigner(Arc::new(keys.clone()))),
        ));
        let signed = EventBuilder::new(Kind::TextNote, "builder authentication")
            .finalize(&keys)
            .unwrap();
        let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
        let outcome = sdk
            .publish_event(std::slice::from_ref(&endpoint), &event, 1)
            .await
            .unwrap();
        sdk.client().shutdown().await;
        relay.shutdown();
        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(outcome.accepted[0].endpoint, endpoint);
        assert!(outcome.failed.is_empty());
    }

    /// Real SDK EVENT/OK traffic, without an authenticator or an accepting path.
    async fn auth_required_publish_relay() -> (
        TransportEndpoint,
        Arc<Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let (listener, endpoint) = listen().await;
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let observed = attempts.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = socket.next().await {
                let Some(value) = json_frame(message) else {
                    continue;
                };
                if value[0] != "EVENT" {
                    continue;
                }
                let event_id = value[1]["id"].as_str().unwrap().to_owned();
                observed.lock().await.push(event_id.clone());
                let response =
                    serde_json::json!(["OK", event_id, false, "auth-required: authenticate"]);
                if socket.send(response.to_string().into()).await.is_err() {
                    return;
                }
            }
        });
        (endpoint, attempts, server)
    }

    #[tokio::test]
    async fn publish_event_reports_per_relay_rejection_categories_with_collapsed_display() {
        use nostr_sdk::local_relay::LocalRelay;

        let relay_a = LocalRelay::builder().write_policy(RejectAllWrites).build();
        relay_a.run().await.unwrap();
        let relay_b = LocalRelay::builder().write_policy(RejectAllWrites).build();
        relay_b.run().await.unwrap();
        let endpoint_a = TransportEndpoint(relay_a.url().await.to_string());
        let endpoint_b = TransportEndpoint(relay_b.url().await.to_string());
        let keys = Keys::generate();
        let sdk = signed_sdk(keys.clone());
        let deletion = key_package_deletion(&keys);

        let err = sdk
            .publish_event(&[endpoint_a, endpoint_b], &deletion, 1)
            .await
            .expect_err("both relays reject writes");

        let rendered = err.to_string();
        assert_eq!(rendered, "publish failed: relay rejected event (blocked)");
        assert!(!rendered.contains("injected write rejection"));
        if let TransportAdapterError::PublishEndpoints(failure) = err {
            assert_eq!(failure.endpoint_failures.len(), 2);
            assert!(failure.endpoint_failures.iter().all(|endpoint_failure| {
                endpoint_failure.rejection_category
                    == Some(TransportEndpointRejectionCategory::Blocked)
            }));
        } else {
            panic!("expected structured publish failure");
        }
    }

    async fn counting_publish_relay(
        limited: Arc<AtomicBool>,
    ) -> (
        TransportEndpoint,
        Arc<AtomicUsize>,
        Arc<Mutex<Vec<tokio::time::Instant>>>,
    ) {
        counting_publish_relay_rejecting(limited, "rate-limited: try later").await
    }

    /// A relay that counts connections and EVENT attempts, and answers each
    /// EVENT with `OK false` and `reason` while `limited` is set.
    async fn counting_publish_relay_rejecting(
        limited: Arc<AtomicBool>,
        reason: &'static str,
    ) -> (
        TransportEndpoint,
        Arc<AtomicUsize>,
        Arc<Mutex<Vec<tokio::time::Instant>>>,
    ) {
        counting_publish_relay_rejection_sequence(limited, vec![reason]).await
    }

    async fn counting_publish_relay_rejection_sequence(
        limited: Arc<AtomicBool>,
        reasons: Vec<&'static str>,
    ) -> (
        TransportEndpoint,
        Arc<AtomicUsize>,
        Arc<Mutex<Vec<tokio::time::Instant>>>,
    ) {
        assert!(!reasons.is_empty());
        let reasons = Arc::new(reasons);
        let (listener, endpoint) = listen().await;
        let connections = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let server_connections = connections.clone();
        let server_attempts = attempts.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let connections = server_connections.clone();
                let attempts = server_attempts.clone();
                let limited = limited.clone();
                let reasons = reasons.clone();
                tokio::spawn(async move {
                    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    connections.fetch_add(1, Ordering::Relaxed);
                    while let Some(Ok(message)) = socket.next().await {
                        let Some(value) = json_frame(message) else {
                            continue;
                        };
                        if value[0] != "EVENT" {
                            continue;
                        }
                        let index = {
                            let mut attempts = attempts.lock().await;
                            let index = attempts.len();
                            attempts.push(tokio::time::Instant::now());
                            index
                        };
                        let reason = reasons[index.min(reasons.len() - 1)];
                        let rejected = limited.load(Ordering::Relaxed) && !reason.is_empty();
                        let reason = if rejected { reason } else { "" };
                        let response = serde_json::json!(["OK", value[1]["id"], !rejected, reason]);
                        if socket.send(response.to_string().into()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (endpoint, connections, attempts)
    }

    async fn silent_relay_url() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if tokio_tungstenite::accept_async(stream).await.is_ok() {
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        format!("ws://{addr}")
    }

    async fn assert_subscriptions_released(sdk: &NostrSdkRelayClient, account_id: &MemberId) {
        assert!(
            sdk.account_subscriptions
                .read()
                .await
                .get(account_id)
                .is_none()
        );
        assert!(
            sdk.publish_relay_cache
                .lifecycle
                .lock()
                .await
                .subscriptions
                .is_empty()
        );
    }

    async fn assert_relay_removed(sdk: &NostrSdkRelayClient, endpoint: &TransportEndpoint) {
        for _ in 0..100 {
            if sdk
                .client()
                .relay(endpoint.as_str())
                .await
                .unwrap()
                .is_none()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            sdk.client()
                .relay(endpoint.as_str())
                .await
                .unwrap()
                .is_none()
        );
    }

    async fn hold_clock_until_wire_deadline() {
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            tokio::task::yield_now().await;
        }
    }

    async fn publish_listener() -> (TransportEndpoint, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        (
            TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap())),
            listener,
        )
    }

    async fn receive_publish(
        listener: TcpListener,
        expected_id: &str,
    ) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        assert_eq!(
            next_publish_id(&mut socket).await.as_deref(),
            Some(expected_id)
        );
        socket
    }

    fn assert_ack_timeout(
        err: &TransportAdapterError,
        endpoint: &TransportEndpoint,
        id: &str,
        elapsed: Duration,
    ) {
        let attempts = SDK_RELAY_PUBLISH_ATTEMPTS as u32;
        let minimum =
            SDK_RELAY_SDK_OK_WAIT * attempts + SDK_RELAY_PUBLISH_RETRY_BACKOFF * (attempts - 1);
        assert!(
            (minimum..SDK_RELAY_PUBLISH_OVERALL_WAIT).contains(&elapsed),
            "expected all ACK waits in one publish window, got {elapsed:?}"
        );
        assert_eq!(
            err.publish_message_id().unwrap().as_slice(),
            hex::decode(id).unwrap()
        );
        let failures = err.publish_endpoint_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(&failures[0].endpoint, endpoint);
        assert_eq!(failures[0].reason, "publish acknowledgement unknown");
        assert_eq!(
            failures[0].kind,
            TransportEndpointFailureKind::PossiblyExposed
        );
        assert!(!failures[0].pre_send);
    }

    async fn next_publish_id(
        websocket: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    ) -> Option<String> {
        while let Some(Ok(message)) = websocket.next().await {
            let Some(mut value) = json_frame(message) else {
                continue;
            };
            if value[0] == "EVENT"
                && let Some(id) = value.get_mut(1).and_then(|event| event.get_mut("id"))
                && let serde_json::Value::String(id) = id.take()
            {
                return Some(id);
            }
        }
        None
    }

    async fn storing_no_ack_relay_url(
        stored_ids: Arc<Mutex<Vec<String>>>,
    ) -> (String, Arc<tokio::sync::Notify>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let notify = Arc::new(tokio::sync::Notify::new());
        let server_notify = notify.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let stored_ids = stored_ids.clone();
                let server_notify = server_notify.clone();
                tokio::spawn(async move {
                    let Ok(mut websocket) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    while let Some(id) = next_publish_id(&mut websocket).await {
                        stored_ids.lock().await.push(id);
                        server_notify.notify_waiters();
                    }
                });
            }
        });
        (format!("ws://{addr}"), notify)
    }

    struct StaleThenHealthyRelay {
        url: String,
        /// The message each connection after the first serves to a REQ.
        live_message: EventId,
        first_publish_received: Arc<tokio::sync::Notify>,
        publishing_connections: Arc<AtomicUsize>,
        stale_connection_closed: Arc<tokio::sync::Notify>,
    }

    async fn stale_then_healthy_relay() -> StaleThenHealthyRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let first_publish_received = Arc::new(tokio::sync::Notify::new());
        let server_first_publish_received = first_publish_received.clone();
        let publishing_connections = Arc::new(AtomicUsize::new(0));
        let server_publishing_connections = publishing_connections.clone();
        let stale_connection_closed = Arc::new(tokio::sync::Notify::new());
        let server_stale_connection_closed = stale_connection_closed.clone();
        let live_event = group_event(0xcc);
        let live_message = live_event.id;
        tokio::spawn(async move {
            let mut connection_number = 0usize;
            while let Ok((stream, _)) = listener.accept().await {
                connection_number += 1;
                let first_publish_received = server_first_publish_received.clone();
                let publishing_connections = server_publishing_connections.clone();
                let stale_connection_closed = server_stale_connection_closed.clone();
                let live_event = live_event.clone();
                tokio::spawn(async move {
                    let Ok(mut websocket) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let mut notified_first_publish = false;
                    while let Some(Ok(message)) = websocket.next().await {
                        let Some(frame) = json_frame(message) else {
                            continue;
                        };
                        if frame[0] == "REQ" && connection_number > 1 {
                            let event = serde_json::json!(["EVENT", frame[1], live_event]);
                            if websocket.send(event.to_string().into()).await.is_err() {
                                return;
                            }
                        }
                        if frame[0] != "EVENT" {
                            continue;
                        }
                        let id = &frame[1]["id"];
                        publishing_connections.fetch_max(connection_number, Ordering::AcqRel);
                        if connection_number == 1 && !notified_first_publish {
                            notified_first_publish = true;
                            first_publish_received.notify_one();
                        }
                        // The first WebSocket models iOS's silently dead socket:
                        // writes appear to work but no OK or disconnect arrives.
                        // A fresh connection after MDK invalidates that socket is
                        // healthy and acknowledges the byte-identical retry.
                        if connection_number > 1 {
                            let ok = serde_json::json!(["OK", id, true, ""]);
                            if websocket.send(ok.to_string().into()).await.is_err() {
                                return;
                            }
                        }
                    }
                    if connection_number == 1 {
                        stale_connection_closed.notify_one();
                    }
                });
            }
        });
        StaleThenHealthyRelay {
            url: format!("ws://{addr}"),
            live_message,
            first_publish_received,
            publishing_connections,
            stale_connection_closed,
        }
    }

    async fn hanging_connect_relay_url() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _stream = stream;
                    std::future::pending::<()>().await;
                });
            }
        });
        format!("ws://{addr}")
    }

    /// A loopback endpoint with nothing listening on it.
    async fn unreachable_endpoint() -> (std::net::SocketAddr, RelayUrl) {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        (addr, RelayUrl::parse(&format!("ws://{addr}")).unwrap())
    }

    /// A client whose new relays retry every 200 ms instead of every five
    /// seconds, so nostr-sdk refuses an unreachable relay's REQs sooner.
    fn fast_retry_sdk() -> NostrSdkRelayClient {
        let mut sdk = NostrSdkRelayClient::new(Client::default());
        sdk.retry_override = Some((Duration::from_millis(200), false));
        sdk
    }

    /// Add `endpoint` and wait until nostr-sdk refuses REQs for it, which it
    /// does once a relay that never connected has failed two attempts.
    async fn wait_until_refusing(sdk: &NostrSdkRelayClient, endpoint: &RelayUrl) {
        let mut liveness = sdk.liveness_changes();
        sdk.add_subscription_relay(endpoint.clone(), &SubscriptionId::new("warm-up"))
            .await
            .unwrap();
        sdk.client().connect().await;
        let relay = sdk.client().relay(endpoint.clone()).await.unwrap().unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                liveness.borrow_and_update();
                if relay.stats().attempts() >= 2 {
                    break;
                }
                liveness.changed().await.unwrap();
            }
        })
        .await
        .expect("the unreachable relay fails two connect attempts");
        assert_ne!(relay.status(), RelayStatus::Connected);
    }

    /// Serve `events` from a relay bound to `addr`.
    async fn relay_on(
        addr: std::net::SocketAddr,
        events: &[Event],
    ) -> nostr_sdk::local_relay::LocalRelay {
        use nostr_memory::MemoryDatabase;
        use nostr_sdk::prelude::NostrDatabase;
        let database = MemoryDatabase::bounded(std::num::NonZeroUsize::new(16).unwrap());
        for event in events {
            database.save_event(event).await.unwrap();
        }
        let relay = nostr_sdk::local_relay::LocalRelay::builder()
            .addr(addr.ip())
            .port(addr.port())
            .database(database)
            .build();
        relay.run().await.unwrap();
        relay
    }

    fn group_event(transport_group_id: u8) -> Event {
        EventBuilder::new(Kind::MlsGroupMessage, "stored while the relay was owed")
            .tag(Tag::custom("h", [hex::encode([transport_group_id; 32])]))
            .finalize(&Keys::generate())
            .unwrap()
    }

    fn group_subscription(
        account: u8,
        transport_group_id: u8,
        endpoints: &[RelayUrl],
    ) -> NostrSubscription {
        NostrSubscription::Group {
            account_id: MemberId::new(vec![account; 32]),
            group_id: cgka_traits::GroupId::new(vec![transport_group_id; 16]),
            transport_group_id: vec![transport_group_id; 32],
            endpoints: endpoints
                .iter()
                .map(|endpoint| TransportEndpoint(endpoint.to_string()))
                .collect(),
            since: None,
            attempt: SubscriptionAttempt::INITIAL,
        }
    }

    /// Wait for `endpoint` to serve REQ `id`'s stored `event`, then its EOSE.
    async fn receive_owed_replay(
        notifications: &mut Pin<
            Box<dyn Stream<Item = NotificationUpdate<NostrSdkNotification>> + Send>,
        >,
        endpoint: &RelayUrl,
        id: &SubscriptionId,
        event: EventId,
    ) {
        let mut stored = false;
        timeout(Duration::from_secs(10), async {
            loop {
                let Some(NotificationUpdate::Notification(NostrSdkNotification::Payload {
                    notification: ClientNotification::Message { relay_url, message },
                    ..
                })) = notifications.next().await
                else {
                    continue;
                };
                if relay_url != *endpoint {
                    continue;
                }
                match message.as_ref() {
                    RelayMessage::Event {
                        subscription_id,
                        event: received,
                    } if subscription_id.as_ref() == id && received.id == event => stored = true,
                    RelayMessage::EndOfStoredEvents {
                        subscription_id, ..
                    } if subscription_id.as_ref() == id => {
                        return;
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("the recovered relay serves the owed REQ");
        assert!(stored, "the owed REQ replays its stored event before EOSE");
    }

    /// nostr-sdk refuses a REQ outright on a relay that failed two connect
    /// attempts, and its reconnect re-sends only the REQs it registered. The
    /// client keeps that relay's REQ owed instead of failing the subscription
    /// and sends it, with its id and filter, once the relay is up (#1951).
    #[tokio::test]
    async fn unreachable_relay_gets_its_owed_req_on_reconnect() {
        let (addr, endpoint) = unreachable_endpoint().await;
        let sdk = fast_retry_sdk();
        wait_until_refusing(&sdk, &endpoint).await;
        let mut notifications = sdk.notifications();
        let subscription = group_subscription(0xa1, 0xc3, std::slice::from_ref(&endpoint));
        let id = SubscriptionId::new(subscription.subscription_id());
        let report = sdk
            .subscribe_reporting(subscription)
            .await
            .expect("an unreachable relay owes the REQ instead of failing it");
        assert_eq!(
            report,
            NostrSubscribeReport {
                owed_relays: 1,
                refused_relays: 0
            }
        );
        // Without the owed entry the REQ would be lost: the refusal left
        // nothing for nostr-sdk's reconnect to re-send.
        let relay = sdk.client().relay(endpoint.clone()).await.unwrap().unwrap();
        assert!(relay.subscription(&id).await.is_none());
        let bypassed = SubscriptionId::new("refused-without-owing");
        let refused = sdk
            .client()
            .subscribe(ReqTarget::manual([(
                endpoint.clone(),
                vec![Filter::new().kind(Kind::MlsGroupMessage)],
            )]))
            .with_id(bypassed.clone())
            .await
            .unwrap();
        assert!(refused.success.is_empty());

        let event = group_event(0xc3);
        let server = relay_on(addr, std::slice::from_ref(&event)).await;
        receive_owed_replay(&mut notifications, &endpoint, &id, event.id).await;
        assert!(relay.subscription(&id).await.is_some());
        assert!(!sdk.owed.owes(&endpoint));
        assert!(
            relay.subscription(&bypassed).await.is_none(),
            "nostr-sdk never re-sends a REQ it refused"
        );
        sdk.shutdown().await;
        server.shutdown();
    }

    /// One unreachable relay of three: the two up take the REQ at once, and
    /// the third gets it when it recovers.
    #[tokio::test]
    async fn one_unreachable_relay_of_three_gets_its_req_on_reconnect() {
        let up = [
            MockRelay::run().await.unwrap(),
            MockRelay::run().await.unwrap(),
        ];
        let (addr, down) = unreachable_endpoint().await;
        let sdk = fast_retry_sdk();
        wait_until_refusing(&sdk, &down).await;
        let mut notifications = sdk.notifications();
        let endpoints = [up[0].url().await, up[1].url().await, down.clone()];
        let subscription = group_subscription(0xa1, 0xc3, &endpoints);
        let id = SubscriptionId::new(subscription.subscription_id());
        assert_eq!(
            sdk.subscribe_reporting(subscription).await.unwrap(),
            NostrSubscribeReport {
                owed_relays: 1,
                refused_relays: 0
            }
        );
        for endpoint in &endpoints[..2] {
            let relay = sdk.client().relay(endpoint.clone()).await.unwrap().unwrap();
            assert!(relay.subscription(&id).await.is_some());
        }

        let event = group_event(0xc3);
        let server = relay_on(addr, std::slice::from_ref(&event)).await;
        receive_owed_replay(&mut notifications, &down, &id, event.id).await;
        assert!(!sdk.owed.owes(&down));
        sdk.shutdown().await;
        server.shutdown();
        for relay in up {
            relay.shutdown();
        }
    }

    /// Records the id of every REQ a relay at `addr` receives, answering each
    /// with EOSE.
    async fn recording_relay(
        addr: std::net::SocketAddr,
        flush_marker: String,
    ) -> (
        JoinHandle<()>,
        Arc<StdMutex<Vec<String>>>,
        Arc<tokio::sync::Notify>,
    ) {
        let listener = TcpListener::bind(addr).await.unwrap();
        let received = Arc::new(StdMutex::new(Vec::new()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let recorder = received.clone();
        let server_notify = notify.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let recorder = recorder.clone();
                let server_notify = server_notify.clone();
                let flush_marker = flush_marker.clone();
                tokio::spawn(async move {
                    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(message)) = socket.next().await {
                        let Some(value) = json_frame(message) else {
                            continue;
                        };
                        if value[0] == "CLOSE" && value[1].as_str() == Some(flush_marker.as_str()) {
                            recorder.lock().unwrap().push(flush_marker.clone());
                            server_notify.notify_waiters();
                            continue;
                        }
                        if value[0] != "REQ" {
                            continue;
                        }
                        recorder
                            .lock()
                            .unwrap()
                            .push(value[1].as_str().unwrap_or_default().to_owned());
                        server_notify.notify_waiters();
                        let eose = serde_json::json!(["EOSE", value[1]]);
                        if socket.send(eose.to_string().into()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (server, received, notify)
    }

    /// A REQ closed while its relay owed it is never sent when the relay
    /// recovers, whether `unsubscribe` closed it or `unsubscribe_account`
    /// swept its account.
    #[tokio::test]
    async fn closed_owed_req_is_not_sent_on_reconnect() {
        let (addr, endpoint) = unreachable_endpoint().await;
        let sdk = fast_retry_sdk();
        wait_until_refusing(&sdk, &endpoint).await;
        let endpoints = std::slice::from_ref(&endpoint);
        let kept = group_subscription(0xa1, 0xc1, endpoints);
        let unsubscribed = group_subscription(0xa2, 0xc2, endpoints);
        let swept = group_subscription(0xa3, 0xc3, endpoints);
        for subscription in [&kept, &unsubscribed, &swept] {
            assert_eq!(
                sdk.subscribe_reporting(subscription.clone())
                    .await
                    .unwrap()
                    .owed_relays,
                1
            );
        }
        sdk.unsubscribe(unsubscribed.clone()).await.unwrap();
        sdk.unsubscribe_account(swept.account_id(), &[])
            .await
            .unwrap();
        assert!(sdk.owed.owes(&endpoint), "the kept REQ is still owed");

        let flush_marker = SubscriptionId::generate();
        let (server, received, received_notify) =
            recording_relay(addr, flush_marker.to_string()).await;
        timeout(Duration::from_secs(10), async {
            loop {
                let notified = received_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if received.lock().unwrap().contains(&kept.subscription_id()) {
                    break;
                }
                notified.await;
            }
        })
        .await
        .expect("the recovered relay gets the kept REQ");
        // The re-send lock settles all owed registrations. A CLOSE marker on
        // that same FIFO socket then proves their frames reached the relay.
        let resend = sdk.owed.resend.lock().await;
        assert!(!sdk.owed.owes(&endpoint));
        sdk.client()
            .relay(endpoint.clone())
            .await
            .unwrap()
            .unwrap()
            .send_msg(nostr_sdk::prelude::ClientMessage::Close(
                std::borrow::Cow::Owned(flush_marker.clone()),
            ))
            .await
            .unwrap();
        timeout(Duration::from_secs(2), async {
            loop {
                let notified = received_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if received.lock().unwrap().contains(&flush_marker.to_string()) {
                    break;
                }
                notified.await;
            }
        })
        .await
        .expect("the relay handles the marker after every owed REQ");
        assert_eq!(
            *received.lock().unwrap(),
            vec![kept.subscription_id(), flush_marker.to_string()]
        );
        drop(resend);
        sdk.shutdown().await;
        server.abort();
    }

    /// #1951: one unreachable route no longer rolls back the account. Beside
    /// a healthy inbox and group, activation succeeds degraded, the healthy
    /// REQs replay at once, the unreachable route's relay waits like one that
    /// queued its REQ while disconnected, and its REQ replays once the relay
    /// recovers. An unreachable inbox degrades activation the same way as an
    /// unreachable group.
    #[tokio::test]
    async fn unreachable_route_degrades_activation_until_its_relay_recovers() {
        for inbox_down in [false, true] {
            let up = [
                MockRelay::run().await.unwrap(),
                MockRelay::run().await.unwrap(),
            ];
            let up_urls = [up[0].url().await, up[1].url().await];
            let (addr, down) = unreachable_endpoint().await;
            let sdk = fast_retry_sdk();
            wait_until_refusing(&sdk, &down).await;
            let adapter = NostrTransportAdapter::new(Arc::new(sdk.clone()));
            let forwarder = spawn_test_forwarder(&sdk, adapter.clone());
            let account_id = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
            let endpoints = |url: &RelayUrl| vec![TransportEndpoint(url.to_string())];
            let group = |index: u8, url: &RelayUrl| cgka_traits::TransportGroupSubscription {
                group_id: cgka_traits::GroupId::new(vec![index; 16]),
                transport_group_id: vec![index; 32],
                endpoints: endpoints(url),
                retained_since: None,
            };
            let (inbox_endpoints, group_subscriptions) = if inbox_down {
                (
                    endpoints(&down),
                    vec![group(1, &up_urls[0]), group(2, &up_urls[1])],
                )
            } else {
                (
                    endpoints(&up_urls[0]),
                    vec![group(1, &up_urls[1]), group(2, &down)],
                )
            };
            adapter
                .activate_account(crate::TransportAccountActivation {
                    account_id: account_id.clone(),
                    inbox_endpoints,
                    group_subscriptions,
                    since: Some(Timestamp(100)),
                })
                .await
                .expect("an unreachable route leaves the account active");
            let metrics = adapter.metrics().await;
            assert_eq!(
                (
                    metrics.active_accounts,
                    metrics.activations_full,
                    metrics.activations_degraded,
                    metrics.activations_failed
                ),
                (1, 0, 1, 0)
            );

            let mut changes = adapter.replay_changes(&account_id).await.unwrap();
            let progress = || async { adapter.account_subscription_eose(&account_id).await };
            timeout(Duration::from_secs(10), async {
                loop {
                    changes.borrow_and_update();
                    let eose = progress().await;
                    if eose.relay_subscription_attempts_with_eose + 1
                        == eose.relay_subscription_attempts
                    {
                        break;
                    }
                    changes.changed().await.unwrap();
                }
            })
            .await
            .expect("the healthy inbox and group REQs replay at once");
            assert_eq!(progress().await.relay_subscription_attempts, 3);
            {
                let state = adapter.state.read().await;
                let relay = state
                    .relay_index
                    .existing_index_for(&TransportEndpoint(down.to_string()))
                    .unwrap();
                let owed = state.account_replay_coverage[&account_id]
                    .subscriptions
                    .values()
                    .filter_map(|relays| relays.get(&relay))
                    .collect::<Vec<_>>();
                assert_eq!(owed, [&crate::RelayReplay::Awaiting]);
            }

            let server = relay_on(addr, &[]).await;
            timeout(Duration::from_secs(10), async {
                loop {
                    changes.borrow_and_update();
                    if progress().await.complete() {
                        break;
                    }
                    changes.changed().await.unwrap();
                }
            })
            .await
            .expect("the owed REQ replays once its relay recovers");

            adapter.deactivate_account(&account_id).await.unwrap();
            sdk.shutdown().await;
            timeout(Duration::from_secs(2), forwarder)
                .await
                .unwrap()
                .unwrap();
            server.shutdown();
            for relay in up {
                relay.shutdown();
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_inbox_admission_uses_verified_raw_relay_messages_and_rejects_forged_or_retired_copies()
     {
        use cgka_traits::{GroupId, TransportAccountActivation, TransportGroupSubscription};

        #[derive(Default)]
        struct NoopRelayClient;

        passive_subscriptions! {
            NoopRelayClient,
            async fn publish_event(
                &self,
                _endpoints: &[TransportEndpoint],
                _event: &NostrTransportEvent,
                _required_acks: usize,
            ) -> Result<NostrPublishOutcome, TransportAdapterError> {
                Ok(NostrPublishOutcome::default())
            }
        }

        let keys = Keys::generate();
        let account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
        let group_id = GroupId::new(vec![0x42; 16]);
        let transport_group_id = vec![0x77; 32];
        let relay_a = TransportEndpoint("wss://inbox-a.example".into());
        let relay_b = TransportEndpoint("wss://inbox-b.example".into());
        let group_relay = TransportEndpoint("wss://group.example".into());

        let sdk = NostrSdkRelayClient::from_builder_with_account_signer(
            ClientBuilder::default(),
            account_id.clone(),
            Arc::new(keys.clone()),
        );
        assert!(
            matches!(sdk.publication, SdkPublication::OwnedRelay { .. }),
            "from_builder_with_account_signer must install the owned-relay publish path"
        );
        assert_eq!(sdk.account_id.as_ref(), Some(&account_id));

        let adapter = NostrTransportAdapter::new(Arc::new(NoopRelayClient));
        adapter
            .activate_account(TransportAccountActivation {
                account_id: account_id.clone(),
                inbox_endpoints: vec![relay_a.clone(), relay_b.clone()],
                group_subscriptions: vec![TransportGroupSubscription {
                    group_id: group_id.clone(),
                    transport_group_id: transport_group_id.clone(),
                    endpoints: vec![group_relay.clone()],
                    retained_since: None,
                }],
                since: None,
            })
            .await
            .unwrap();

        let (inbox_sub, group_sub) = {
            let state = adapter.state.read().await;
            let coverage = &state.account_replay_coverage[&account_id];
            let inbox_sub = coverage
                .windows
                .iter()
                .find_map(|(id, window)| {
                    matches!(window.scope, crate::ReplayScope::Inbox).then(|| id.clone())
                })
                .unwrap();
            let group_sub = coverage
                .windows
                .iter()
                .find_map(|(id, window)| {
                    matches!(window.scope, crate::ReplayScope::Groups(_)).then(|| id.clone())
                })
                .unwrap();
            (inbox_sub, group_sub)
        };

        let wrap = EventBuilder::new(Kind::GiftWrap, "encrypted-welcome")
            .tag(Tag::public_key(keys.public_key()))
            .finalize(&Keys::generate())
            .unwrap();
        let relay_a_url = RelayUrl::parse(relay_a.as_str()).unwrap();
        let relay_b_url = RelayUrl::parse(relay_b.as_str()).unwrap();
        let group_url = RelayUrl::parse(group_relay.as_str()).unwrap();
        let classify = |reason: &str| sdk.subscription_refusal(reason);

        // 1. SDK first-seen `ClientNotification::Event` is ignored.
        dispatch_sdk_notification(
            ClientNotification::Event {
                relay_url: relay_a_url.clone(),
                subscription_id: SubscriptionId::new(&inbox_sub),
                event: Box::new(wrap.clone()),
            },
            &adapter,
            Some(&account_id),
            &classify,
        )
        .await;
        assert!(adapter.delivery_rx.lock().await.try_recv().is_err());

        // 2. Forged/tampered raw copy (`event.verify()` fails) is rejected.
        let mut forged = wrap.clone();
        forged.content = "tampered-welcome".into();
        dispatch_sdk_notification(
            ClientNotification::Message {
                relay_url: relay_a_url.clone(),
                message: Box::new(RelayMessage::Event {
                    subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(&inbox_sub)),
                    event: std::borrow::Cow::Owned(forged),
                }),
            },
            &adapter,
            Some(&account_id),
            &classify,
        )
        .await;
        assert!(adapter.delivery_rx.lock().await.try_recv().is_err());

        // 3. Retired inbox REQ id and group REQ id both reject kind-1059 copies.
        for (url, sub_id) in [
            (relay_a_url.clone(), "retired-inbox-sub"),
            (group_url, group_sub.as_str()),
        ] {
            dispatch_sdk_notification(
                ClientNotification::Message {
                    relay_url: url,
                    message: Box::new(RelayMessage::Event {
                        subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(sub_id)),
                        event: std::borrow::Cow::Owned(wrap.clone()),
                    }),
                },
                &adapter,
                Some(&account_id),
                &classify,
            )
            .await;
        }
        assert!(adapter.delivery_rx.lock().await.try_recv().is_err());

        // 4. Verified raw copies from BOTH inbox relays are admitted independently.
        for (url, expected_endpoint) in [
            (relay_a_url, relay_a.clone()),
            (relay_b_url, relay_b.clone()),
        ] {
            dispatch_sdk_notification(
                ClientNotification::Message {
                    relay_url: url,
                    message: Box::new(RelayMessage::Event {
                        subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(&inbox_sub)),
                        event: std::borrow::Cow::Owned(wrap.clone()),
                    }),
                },
                &adapter,
                Some(&account_id),
                &classify,
            )
            .await;
            let delivery = adapter
                .delivery_rx
                .lock()
                .await
                .try_recv()
                .expect("verified per-message inbox copy must be admitted");
            assert_eq!(delivery.account_id, account_id);
            assert_eq!(delivery.source.endpoint, Some(expected_endpoint));
            assert_eq!(delivery.message.id.as_slice(), wrap.id.as_bytes());
        }

        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn subscription_relay_enables_adaptive_retry_backoff_and_wakes_on_connectivity_restored()
    {
        // 1. Default subscription relays enable adaptive backoff with jitter so
        //    persistently dead relays do not hammer connects every 5s forever.
        let default_endpoint = RelayUrl::parse("ws://127.0.0.1:9").unwrap();
        let default_client = Client::builder().build();
        let default_sdk = NostrSdkRelayClient::new(default_client.clone());
        default_sdk
            .add_subscription_relay(
                default_endpoint.clone(),
                &SubscriptionId::new("backoff-test"),
            )
            .await
            .unwrap();
        let default_relay = default_client
            .relay(default_endpoint)
            .await
            .unwrap()
            .expect("subscription relay registered");
        let opts = format!("{:?}", default_relay.opts());
        assert!(
            opts.contains("adjust_retry_interval: true"),
            "subscription relays must enable adaptive retry backoff so unreachable relays do not hammer connects every 5s: {opts}"
        );
        default_client.shutdown().await;

        // 2. `wake_disconnected_relays` immediately wakes a relay sleeping in
        //    long backoff without disturbing an already-connected relay.
        let healthy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy_listener.local_addr().unwrap();
        let healthy_server = tokio::spawn(async move {
            let (stream, _) = healthy_listener.accept().await.unwrap();
            let _socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            std::future::pending::<()>().await;
        });

        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let waking_addr = reservation.local_addr().unwrap();
        drop(reservation);

        let healthy_url = RelayUrl::parse(&format!("ws://{healthy_addr}")).unwrap();
        let waking_url = RelayUrl::parse(&format!("ws://{waking_addr}")).unwrap();

        let client = Client::builder().build();
        let mut sdk = NostrSdkRelayClient::new(client.clone());
        sdk.retry_override = Some((Duration::from_secs(60), true));
        sdk.add_subscription_relay(healthy_url.clone(), &SubscriptionId::new("healthy"))
            .await
            .unwrap();
        sdk.add_subscription_relay(waking_url.clone(), &SubscriptionId::new("waking"))
            .await
            .unwrap();
        let healthy_relay = client.relay(healthy_url.clone()).await.unwrap().unwrap();
        let waking_relay = client.relay(waking_url.clone()).await.unwrap().unwrap();
        async fn wait_for_relay_status(relay: &Relay, expected: RelayStatus) {
            let mut notifications = crate::with_gaps(relay.notifications());
            while relay.status() != expected {
                match notifications.next().await {
                    Some(NotificationUpdate::Notification(RelayNotification::RelayStatus {
                        status,
                    })) if status == expected => break,
                    Some(_) => {}
                    None => break,
                }
            }
            assert_eq!(relay.status(), expected);
        }

        client.connect_relay(healthy_url.clone()).await.unwrap();
        client.connect_relay(waking_url.clone()).await.unwrap();

        timeout(Duration::from_secs(5), async {
            wait_for_relay_status(&healthy_relay, RelayStatus::Connected).await;
            wait_for_relay_status(&waking_relay, RelayStatus::Disconnected).await;
        })
        .await
        .expect("healthy relay connects and unavailable relay enters Disconnected backoff");

        let healthy_attempts_before = healthy_relay.stats().attempts();

        let waking_listener = TcpListener::bind(waking_addr).await.unwrap();
        let waking_server = tokio::spawn(async move {
            let (stream, _) = waking_listener.accept().await.unwrap();
            let _socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            std::future::pending::<()>().await;
        });

        assert_eq!(sdk.wake_disconnected_relays().await, 1);

        timeout(
            Duration::from_secs(3),
            wait_for_relay_status(&waking_relay, RelayStatus::Connected),
        )
        .await
        .expect(
            "wake_disconnected_relays must reconnect a sleeping relay well before its 60s backoff",
        );

        assert_eq!(healthy_relay.status(), RelayStatus::Connected);
        assert_eq!(
            healthy_relay.stats().attempts(),
            healthy_attempts_before,
            "already-connected relays must not be disconnected or redialed"
        );

        waking_server.abort();
        healthy_server.abort();
        client.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn injected_wall_clock_drives_relays_heard_and_omits_reconnect_stamp_across_clock_advance()
     {
        struct AtomicClock(std::sync::atomic::AtomicU64);
        impl cgka_traits::WallClock for AtomicClock {
            fn now(&self) -> cgka_traits::Timestamp {
                cgka_traits::Timestamp(self.0.load(Ordering::SeqCst))
            }

            fn now_ms(&self) -> u64 {
                self.0.load(Ordering::SeqCst) * 1_000
            }
        }

        let mut replay = HeldReplay::new().await;
        let system_now = crate::unix_now_seconds();
        let initial_clock = system_now.saturating_sub(600);
        let clock = Arc::new(AtomicClock(std::sync::atomic::AtomicU64::new(
            initial_clock,
        )));
        replay.sdk.set_wall_clock_for_test(clock.clone());
        replay.adapter.set_wall_clock_for_test(clock.clone());

        let relay_url = RelayUrl::parse(&replay.wire.endpoint.0).unwrap();
        let url = relay_url.to_string();
        let heard = replay.sdk.relays_heard();

        // 1. Live activity stamps `relays_heard` with the injected clock even
        //    when it is 600s behind system time.
        replay.sdk.frontier.note_heard(&relay_url);
        assert_eq!(
            heard.borrow().get(&url).copied(),
            Some(initial_clock),
            "relays_heard must follow the injected wall clock when behind system time"
        );

        // 2. Finish initial replay, then force a real reconnect and advance the
        //    injected clock by +1,200s (+600s ahead of system time) before
        //    dispatching the reconnect boundary. `connection_stamp` must omit
        //    `connected_at` so delayed notification handling never raises
        //    `requested_at` past the actual REQ resend.
        let initial_epoch = match &replay.old_eose {
            NostrSdkNotification::Payload { epoch, .. } => *epoch,
            _ => unreachable!(),
        };
        let relay = replay.sdk.client.relay(relay_url).await.unwrap().unwrap();
        let mut native = crate::with_gaps(relay.notifications());
        replay.finish().await;

        let before_reconnect = replay.adapter.take_replay_status(&replay.account).await;
        let requested_before: Vec<u64> = before_reconnect
            .sources()
            .flat_map(|s| {
                s.endpoints()
                    .filter_map(|e| e.live_count().map(|c| c.requested_at))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert!(
            !requested_before.is_empty(),
            "initial replay must establish live counts before reconnect"
        );
        drop(before_reconnect);

        replay
            .wire
            .sender
            .send(ReplayWireCmd::Disconnect)
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    native.next().await,
                    Some(NotificationUpdate::Notification(
                        RelayNotification::RelayStatus {
                            status: RelayStatus::Disconnected
                        }
                    ))
                ) {
                    break;
                }
            }
        })
        .await
        .expect("fixture disconnects websocket");

        relay.disconnect();
        relay.connect();

        // Wait for the SDK to actually reconnect and resend before advancing
        // the manual clock, simulating delayed frontier processing.
        timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    native.next().await,
                    Some(NotificationUpdate::Notification(
                        RelayNotification::RelayStatus {
                            status: RelayStatus::Connected
                        }
                    ))
                ) {
                    break;
                }
            }
        })
        .await
        .expect("fixture reconnects websocket");

        let jumped_to = initial_clock + 1_200;
        clock.0.store(jumped_to, Ordering::SeqCst);

        let replacement = timeout(Duration::from_secs(5), async {
            loop {
                let NotificationUpdate::Notification(notification) =
                    replay.updates.next().await.unwrap()
                else {
                    panic!("an ordinary reconnect does not lose the frontier");
                };
                if matches!(
                    &notification,
                    NostrSdkNotification::Replay {
                        epoch,
                        reason: ReplayRestart::Connection,
                        ..
                    } if epoch[1] > initial_epoch[1]
                ) {
                    break notification;
                }
            }
        })
        .await
        .expect("reconnect emits a new connection boundary");

        let NostrSdkNotification::Replay { connected_at, .. } = &replacement else {
            unreachable!();
        };
        assert_eq!(
            *connected_at, None,
            "connection_stamp must omit connected_at under an injected clock so delayed handling cannot stamp past a resent REQ"
        );

        dispatch_sdk_replay(replacement, &replay.adapter, None, &|reason| {
            replay.sdk.subscription_refusal(reason)
        })
        .await;

        let mut restored_ids = Vec::new();
        for _ in 0..2 {
            restored_ids.push(
                replay.wire.recv_kind("REQ").await[1]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        for sub_id in &restored_ids {
            replay.wire.send(serde_json::json!(["EOSE", sub_id])).await;
        }
        let mut eoses_seen = 0usize;
        timeout(Duration::from_secs(5), async {
            while eoses_seen < restored_ids.len() {
                if let Some(NotificationUpdate::Notification(notification)) =
                    replay.updates.next().await
                {
                    if matches!(
                        &notification,
                        NostrSdkNotification::Payload {
                            notification: ClientNotification::Message { message, .. },
                            ..
                        } if matches!(message.as_ref(), RelayMessage::EndOfStoredEvents { .. })
                    ) {
                        eoses_seen += 1;
                    }
                    dispatch_sdk_replay(notification, &replay.adapter, None, &|reason| {
                        replay.sdk.subscription_refusal(reason)
                    })
                    .await;
                }
            }
        })
        .await
        .expect("restored REQs reach EOSE");

        let after_reconnect = replay.adapter.take_replay_status(&replay.account).await;
        let requested_after: Vec<u64> = after_reconnect
            .sources()
            .flat_map(|s| {
                s.endpoints()
                    .filter_map(|e| e.live_count().map(|c| c.requested_at))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            requested_after, requested_before,
            "delayed reconnect handling across a manual clock jump must not raise requested_at to {jumped_to}"
        );
    }

    #[tokio::test]
    async fn publish_during_slow_connect_waits_for_connected_and_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let tcp_accepted = Arc::new(tokio::sync::Notify::new());
        let allow_handshake = Arc::new(tokio::sync::Notify::new());
        let connections = Arc::new(AtomicUsize::new(0));
        let server_tcp_accepted = tcp_accepted.clone();
        let server_allow_handshake = allow_handshake.clone();
        let server_connections = connections.clone();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                server_tcp_accepted.notify_waiters();
                let allow = server_allow_handshake.clone();
                let connections = server_connections.clone();
                tokio::spawn(async move {
                    allow.notified().await;
                    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    connections.fetch_add(1, Ordering::Relaxed);
                    while let Some(Ok(message)) = socket.next().await {
                        let Ok(text) = message.into_text() else {
                            continue;
                        };
                        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        if value[0] == "EVENT" {
                            let ok = serde_json::json!(["OK", value[1]["id"], true, ""]);
                            if socket.send(ok.to_string().into()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });

        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let first_sdk = sdk.clone();
        let first_endpoint = endpoint.clone();
        let first =
            tokio::spawn(async move { publish_group_event(&first_sdk, &first_endpoint).await });

        timeout(Duration::from_secs(2), tcp_accepted.notified())
            .await
            .expect("first publish must start TCP dial");
        let relay = physical_relay(&sdk, &endpoint).await;
        assert_eq!(relay.status(), RelayStatus::Connecting);

        let second_sdk = sdk.clone();
        let second_endpoint = endpoint.clone();
        let second =
            tokio::spawn(async move { publish_group_event(&second_sdk, &second_endpoint).await });
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(
            !second.is_finished(),
            "second publish must wait for the in-flight handshake instead of failing early"
        );

        allow_handshake.notify_waiters();
        let (first_outcome, second_outcome) = timeout(Duration::from_secs(3), async {
            tokio::join!(first, second)
        })
        .await
        .expect("both concurrent publishes must complete once handshake finishes");
        assert_eq!(first_outcome.unwrap().unwrap().accepted.len(), 1);
        assert_eq!(second_outcome.unwrap().unwrap().accepted.len(), 1);
        assert_eq!(connections.load(Ordering::Relaxed), 1);

        server.abort();
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn publish_joining_sleeping_disconnected_reconnect_wakes_and_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let server_connections = connections.clone();
        let server = tokio::spawn(async move {
            // First connection closes immediately after handshake so the relay
            // enters `Disconnected` sleeping in its 60s reconnect backoff.
            let (stream, _) = listener.accept().await.unwrap();
            let mut first = tokio_tungstenite::accept_async(stream).await.unwrap();
            server_connections.fetch_add(1, Ordering::Relaxed);
            let _ = first.close(None).await;
            drop(first);

            // Second connection stays open and acknowledges events.
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    continue;
                };
                server_connections.fetch_add(1, Ordering::Relaxed);
                while let Some(Ok(message)) = socket.next().await {
                    let Ok(text) = message.into_text() else {
                        continue;
                    };
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    if value[0] == "EVENT" {
                        let ok = serde_json::json!(["OK", value[1]["id"], true, ""]);
                        if socket.send(ok.to_string().into()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let mut sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.retry_override = Some((Duration::from_secs(60), false));
        let mut lease = ScopedPublishRelayLease::new(sdk.clone());
        lease.retain(&relay_url).await.unwrap();
        sdk.connect_publish_relay(
            relay_url.clone(),
            tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT,
        )
        .await
        .unwrap();
        let relay = physical_relay(&sdk, &endpoint).await;
        let mut notifications = crate::with_gaps(relay.notifications());
        timeout(Duration::from_secs(3), async {
            while relay.status() != RelayStatus::Disconnected {
                if notifications.next().await.is_none() {
                    break;
                }
            }
        })
        .await
        .expect("relay must transition to Disconnected backoff after peer close");
        assert_eq!(relay.status(), RelayStatus::Disconnected);

        let outcome = timeout(
            Duration::from_secs(3),
            publish_group_event(&sdk, &endpoint),
        )
        .await
        .expect("publish must wake a sleeping Disconnected relay instead of waiting out 60s backoff")
        .expect("publish must succeed after waking Disconnected relay");
        assert_eq!(outcome.accepted.len(), 1);
        assert_eq!(connections.load(Ordering::Relaxed), 2);

        lease.release().await;
        server.abort();
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn publish_joining_expiring_connect_attempt_uses_own_budget_and_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let first_accepted = Arc::new(tokio::sync::Notify::new());
        let server_first_accepted = first_accepted.clone();
        let server = tokio::spawn(async move {
            // First dial hangs the WebSocket handshake until the first caller times out.
            let (_stalled_stream, _) = listener.accept().await.unwrap();
            server_first_accepted.notify_waiters();

            // Second dial completes immediately and acknowledges the event.
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = socket.next().await {
                let Ok(text) = message.into_text() else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                if value[0] == "EVENT" {
                    let ok = serde_json::json!(["OK", value[1]["id"], true, ""]);
                    let _ = socket.send(ok.to_string().into()).await;
                }
            }
        });

        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let mut lease = ScopedPublishRelayLease::new(sdk.clone());
        lease.retain(&relay_url).await.unwrap();
        let relay = physical_relay(&sdk, &endpoint).await;

        // Caller 1 starts a short 2s try_connect that stalls on the first dial.
        let short_relay = relay.clone();
        let short_connect = tokio::spawn(async move {
            short_relay
                .try_connect()
                .timeout(Duration::from_secs(2))
                .await
        });
        timeout(Duration::from_secs(2), first_accepted.notified())
            .await
            .expect("first caller must start TCP dial");
        assert_eq!(relay.status(), RelayStatus::Connecting);

        // Pause the clock once the first TCP handshake is stalled, advance 1s,
        // and start Publish 2 which joins Caller 1's expiring attempt while
        // still having its full connect budget remaining.
        tokio::time::pause();
        advance(Duration::from_secs(1)).await;
        let publish_sdk = sdk.clone();
        let publish_endpoint = endpoint.clone();
        let publish =
            tokio::spawn(async move { publish_group_event(&publish_sdk, &publish_endpoint).await });
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }

        // Caller 1 times out at t=2s; resume real time for the fast second
        // loopback dial and verify Publish 2 redials with its remaining budget.
        advance(Duration::from_secs(2)).await;
        tokio::time::resume();
        let short_err = timeout(Duration::from_secs(2), short_connect)
            .await
            .expect("first caller must finish")
            .unwrap()
            .expect_err("first caller's 2s connect must time out");
        assert_eq!(short_err.kind(), SdkErrorKind::Timeout);

        let outcome = timeout(Duration::from_secs(3), publish)
            .await
            .expect("second publisher must finish promptly after redialing")
            .unwrap()
            .expect(
                "second publisher must retry with its own remaining connect budget and succeed",
            );
        assert_eq!(outcome.accepted.len(), 1);

        lease.release().await;
        server.abort();
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn post_connect_pre_send_drop_reconnects_and_reports_pre_send_when_down() {
        // Part A: post-connect / pre-send drop while relay is reachable recovers cleanly
        // even when `connect_before_send = false` (batch publish between items).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut first = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = first.close(None).await;
            drop(first);

            let (stream, _) = listener.accept().await.unwrap();
            let mut second = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = second.next().await {
                let Ok(text) = message.into_text() else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                if value[0] == "EVENT" {
                    let ok = serde_json::json!(["OK", value[1]["id"], true, ""]);
                    let _ = second.send(ok.to_string().into()).await;
                }
            }
        });

        let mut sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.retry_override = Some((Duration::from_secs(60), false));
        let mut lease = ScopedPublishRelayLease::new(sdk.clone());
        lease.retain(&relay_url).await.unwrap();
        sdk.connect_publish_relay(
            relay_url.clone(),
            tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT,
        )
        .await
        .unwrap();
        let relay = physical_relay(&sdk, &endpoint).await;
        let mut notifications = crate::with_gaps(relay.notifications());
        timeout(Duration::from_secs(3), async {
            while relay.status() != RelayStatus::Disconnected {
                if notifications.next().await.is_none() {
                    break;
                }
            }
        })
        .await
        .expect("relay must drop to Disconnected before send");

        let request = sdk
            .prepare_publish(&NostrEventPublishRequest {
                endpoints: vec![endpoint.clone()],
                event: signed_group_event_dto(),
                required_acks: 1,
            })
            .await
            .unwrap();
        let unavailable = HashMap::new();
        let deadline = tokio::time::Instant::now() + SDK_RELAY_PUBLISH_OVERALL_WAIT;
        let outcome = timeout(
            Duration::from_secs(3),
            sdk.publish_prepared_event(request, &unavailable, false, deadline),
        )
        .await
        .expect("pre-send drop must reconnect immediately instead of hanging in wait_for_ok")
        .expect("pre-send drop to a reachable relay must recover and succeed");
        assert_eq!(outcome.accepted.len(), 1);
        lease.release().await;
        server.abort();
        sdk.shutdown().await;

        // Part B: post-connect / pre-send drop when relay is now down must report
        // pre_send RetryableUnavailable rather than PossiblyExposed.
        let down_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let down_endpoint =
            TransportEndpoint(format!("ws://{}", down_listener.local_addr().unwrap()));
        let down_url = RelayUrl::parse(down_endpoint.as_str()).unwrap();
        let down_server = tokio::spawn(async move {
            let (stream, _) = down_listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = socket.close(None).await;
            drop(socket);
            drop(down_listener);
        });

        let mut down_sdk = NostrSdkRelayClient::from_builder(Client::builder());
        down_sdk.retry_override = Some((Duration::from_secs(60), false));
        let mut down_lease = ScopedPublishRelayLease::new(down_sdk.clone());
        down_lease.retain(&down_url).await.unwrap();
        down_sdk
            .connect_publish_relay(
                down_url.clone(),
                tokio::time::Instant::now() + SDK_RELAY_CONNECT_WAIT,
            )
            .await
            .unwrap();
        let down_relay = physical_relay(&down_sdk, &down_endpoint).await;
        let mut down_notifications = crate::with_gaps(down_relay.notifications());
        timeout(Duration::from_secs(3), async {
            while down_relay.status() != RelayStatus::Disconnected {
                if down_notifications.next().await.is_none() {
                    break;
                }
            }
        })
        .await
        .expect("relay must drop to Disconnected before send");
        down_server.await.unwrap();

        let request = down_sdk
            .prepare_publish(&NostrEventPublishRequest {
                endpoints: vec![down_endpoint.clone()],
                event: signed_group_event_dto(),
                required_acks: 1,
            })
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + SDK_RELAY_PUBLISH_OVERALL_WAIT;
        let err = timeout(
            Duration::from_secs(3),
            down_sdk.publish_prepared_event(request, &HashMap::new(), false, deadline),
        )
        .await
        .expect("pre-send drop to a down relay must fail promptly without waiting for OK")
        .expect_err("down relay must fail publish");
        let failures = err.publish_endpoint_failures();
        assert_eq!(failures.len(), 1);
        assert!(
            failures[0].pre_send,
            "dropped socket before send proves event was never sent: {:?}",
            failures[0]
        );
        assert_eq!(
            failures[0].kind,
            TransportEndpointFailureKind::RetryableUnavailable,
            "pre-send drop must not be misclassified as PossiblyExposed: {:?}",
            failures[0]
        );
        down_lease.release().await;
        down_sdk.shutdown().await;
    }

    #[tokio::test]
    async fn quorum_cancelled_connected_publish_relay_stays_warm_and_ignores_late_ok() {
        let (fast, fast_listener) = publish_listener().await;
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow = TransportEndpoint(format!("ws://{}", slow_listener.local_addr().unwrap()));
        let slow_connections = Arc::new(AtomicUsize::new(0));
        let slow_first_received = Arc::new(tokio::sync::Notify::new());
        let slow_second_received = Arc::new(tokio::sync::Notify::new());
        let slow_send_late_ok = Arc::new(tokio::sync::Notify::new());
        let slow_send_second_ok = Arc::new(tokio::sync::Notify::new());
        let server_connections = slow_connections.clone();
        let server_first_received = slow_first_received.clone();
        let server_second_received = slow_second_received.clone();
        let server_send_late_ok = slow_send_late_ok.clone();
        let server_send_second_ok = slow_send_second_ok.clone();
        let slow_server = tokio::spawn(async move {
            while let Ok((stream, _)) = slow_listener.accept().await {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    continue;
                };
                server_connections.fetch_add(1, Ordering::Relaxed);
                let mut first_id: Option<String> = None;
                while let Some(Ok(message)) = socket.next().await {
                    let Ok(text) = message.into_text() else {
                        continue;
                    };
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    if value[0] != "EVENT" {
                        continue;
                    }
                    let id = value[1]["id"].as_str().unwrap().to_owned();
                    if first_id.is_none() {
                        first_id = Some(id);
                        server_first_received.notify_waiters();
                        continue;
                    }
                    // Second event arrived on the reused socket: hold both OKs
                    // so the test can deliver event #1's late OK first, verify
                    // publish #2 ignores it, then deliver event #2's OK.
                    server_second_received.notify_waiters();
                    server_send_late_ok.notified().await;
                    let late_ok = serde_json::json!(["OK", first_id.as_deref().unwrap(), true, ""]);
                    if socket.send(late_ok.to_string().into()).await.is_err() {
                        break;
                    }
                    server_send_second_ok.notified().await;
                    let second_ok = serde_json::json!(["OK", id, true, ""]);
                    if socket.send(second_ok.to_string().into()).await.is_err() {
                        break;
                    }
                }
            }
        });

        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let first_dto = signed_group_event_dto();
        let endpoints = [slow.clone(), fast.clone()];
        let publish = sdk.publish_event(&endpoints, &first_dto, 1);
        tokio::pin!(publish);
        let mut fast_socket = tokio::select! {
            result = &mut publish => panic!("completed before fast relay acked: {result:?}"),
            sockets = timeout(Duration::from_secs(2), async {
                let (fast_socket, ()) = tokio::join!(
                    receive_publish(fast_listener, &first_dto.id),
                    slow_first_received.notified(),
                );
                fast_socket
            }) => sockets.expect("both relays must connect and receive the first event"),
        };
        let ok = serde_json::json!(["OK", first_dto.id, true, ""]);
        fast_socket.send(ok.to_string().into()).await.unwrap();
        let first_outcome = timeout(Duration::from_secs(2), publish)
            .await
            .expect("publish must finish once quorum is met")
            .expect("fast relay satisfies quorum");
        assert_eq!(first_outcome.accepted.len(), 1);
        assert_eq!(first_outcome.accepted[0].endpoint, fast);

        // Slower Connected relay must remain warm in the pool.
        assert_eq!(sdk.relay_health().await.connected, 2);

        // Start publish #2 on the slower relay, wait until the relay receives
        // event #2, deliver event #1's late OK first, verify publish #2 stays
        // pending (does not consume event #1's OK), then deliver event #2's OK.
        let second_sdk = sdk.clone();
        let second_endpoint = slow.clone();
        let second_publish =
            tokio::spawn(async move { publish_group_event(&second_sdk, &second_endpoint).await });
        timeout(Duration::from_secs(2), slow_second_received.notified())
            .await
            .expect("slower relay must receive event #2 over the warm socket");
        slow_send_late_ok.notify_waiters();
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(
            !second_publish.is_finished(),
            "late OK for cancelled event #1 must not satisfy publish #2"
        );
        slow_send_second_ok.notify_waiters();
        let second_outcome = timeout(Duration::from_secs(2), second_publish)
            .await
            .expect("second publish to slower relay must complete promptly")
            .unwrap()
            .expect("second publish to slower relay must succeed");
        assert_eq!(second_outcome.accepted.len(), 1);
        assert_eq!(second_outcome.accepted[0].endpoint, slow);
        assert_eq!(
            slow_connections.load(Ordering::Relaxed),
            1,
            "slower healthy relay must stay warm across quorum cancel instead of cold-dialing"
        );

        slow_server.abort();
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn warm_write_socket_survives_past_sixty_seconds() {
        let (endpoint, connections, _) =
            counting_publish_relay(Arc::new(AtomicBool::new(false))).await;
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        publish_group_event(&sdk, &endpoint).await.unwrap();
        assert_eq!(connections.load(Ordering::Relaxed), 1);

        tokio::time::pause();
        advance(Duration::from_secs(120)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            sdk.relay_health().await.connected,
            1,
            "healthy write-only relay must stay warm past the old 60s idle limit"
        );
        tokio::time::resume();

        publish_group_event(&sdk, &endpoint).await.unwrap();
        assert_eq!(
            connections.load(Ordering::Relaxed),
            1,
            "sparse mobile sends past 60s must reuse the warm write-only socket"
        );

        tokio::time::pause();
        advance(SDK_PUBLISH_RELAY_IDLE_WAIT + Duration::from_secs(2)).await;
        yield_until_idle(&sdk).await;
        assert_eq!(sdk.relay_health().await.total_relays, 0);
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn cold_dial_connect_budget_exceeds_five_seconds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let tcp_accepted = Arc::new(tokio::sync::Notify::new());
        let allow_handshake = Arc::new(tokio::sync::Notify::new());
        let server_tcp_accepted = tcp_accepted.clone();
        let server_allow_handshake = allow_handshake.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            server_tcp_accepted.notify_waiters();
            server_allow_handshake.notified().await;
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = socket.next().await {
                let Ok(text) = message.into_text() else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                if value[0] == "EVENT" {
                    let ok = serde_json::json!(["OK", value[1]["id"], true, ""]);
                    let _ = socket.send(ok.to_string().into()).await;
                }
            }
        });

        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let publish_sdk = sdk.clone();
        let publish_endpoint = endpoint.clone();
        let publish =
            tokio::spawn(async move { publish_group_event(&publish_sdk, &publish_endpoint).await });

        timeout(Duration::from_secs(2), tcp_accepted.notified())
            .await
            .expect("cold dial must reach TCP accept");
        tokio::time::pause();
        advance(Duration::from_secs(7)).await;
        tokio::time::resume();
        allow_handshake.notify_waiters();

        let outcome = timeout(Duration::from_secs(3), publish)
            .await
            .expect("cold dial must complete once handshake finishes")
            .unwrap()
            .expect("a 7s mobile cold dial must succeed within the enlarged connect budget");
        assert_eq!(outcome.accepted.len(), 1);

        server.abort();
        sdk.shutdown().await;
    }

    #[test]
    fn classify_publish_connect_error_distinguishes_dial_failure_classes() {
        assert_eq!(
            classify_publish_connect_error(&SdkError::simple(SdkErrorKind::Timeout)),
            "timeout"
        );
        assert_eq!(
            classify_publish_connect_error(&SdkError::simple(SdkErrorKind::Rejected)),
            "rejected"
        );
        assert_eq!(
            classify_publish_connect_error(&SdkError::simple(SdkErrorKind::State)),
            "state"
        );

        let refused = SdkError::transport(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        ));
        assert_eq!(
            classify_publish_connect_error(&refused),
            "connection_refused"
        );

        // Joined `try_connect` attempts wrap `Arc<SdkError>` inside a fresh
        // `SdkError`, so classification must walk the source chain.
        let joined = SdkError::new(refused.kind(), Arc::new(refused));
        assert_eq!(
            classify_publish_connect_error(&joined),
            "connection_refused"
        );

        let dns = SdkError::transport(std::io::Error::other(process_proxy::DnsLookupError::new(
            std::io::Error::other("nxdomain"),
        )));
        assert_eq!(classify_publish_connect_error(&dns), "dns");

        let proxy = SdkError::transport(std::io::Error::other(
            process_proxy::ProxyConnectError::new("proxy failed"),
        ));
        assert_eq!(classify_publish_connect_error(&proxy), "proxy");

        let reset = SdkError::transport(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset",
        ));
        assert_eq!(classify_publish_connect_error(&reset), "connection_reset");

        let denied = SdkError::transport(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "non-public ip",
        ));
        assert_eq!(classify_publish_connect_error(&denied), "policy_denied");

        let socks = SdkError::transport(tokio_socks::Error::ProxyServerUnreachable);
        assert_eq!(classify_publish_connect_error(&socks), "proxy");

        let tls_io = SdkError::transport(tokio_tungstenite::tungstenite::Error::Io(
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::InappropriateHandshakeMessage {
                    expect_types: Vec::new(),
                    got_type: rustls::HandshakeType::ClientHello,
                },
            ),
        ));
        assert_eq!(classify_publish_connect_error(&tls_io), "tls");

        let ws_proto = SdkError::transport(tokio_tungstenite::tungstenite::Error::Protocol(
            tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
        ));
        assert_eq!(classify_publish_connect_error(&ws_proto), "websocket");
    }

    #[tokio::test]
    async fn publish_waking_disconnected_read_relay_preserves_background_reconnect_on_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = TransportEndpoint(format!("ws://{addr}"));
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let first_server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = socket.close(None).await;
            drop(socket);
            drop(listener);
        });

        let mut sdk = NostrSdkRelayClient::from_builder(Client::builder());
        sdk.retry_override = Some((Duration::from_millis(100), false));
        let sub_id = SubscriptionId::new("read-sub-recovery");
        sdk.add_subscription_relay(relay_url.clone(), &sub_id)
            .await
            .unwrap();
        let relay = physical_relay(&sdk, &endpoint).await;
        assert!(relay.capabilities().can_read());
        relay.connect();

        // Wait until first connection closes and relay enters Disconnected backoff.
        let mut notifications = crate::with_gaps(relay.notifications());
        timeout(Duration::from_secs(3), async {
            while relay.status() != RelayStatus::Disconnected {
                if notifications.next().await.is_none() {
                    break;
                }
            }
        })
        .await
        .expect("subscription relay must enter Disconnected after peer close");
        first_server.await.unwrap();

        // Publish while the relay is down: waking the Disconnected READ relay
        // must fail cleanly AND keep it in Disconnected (Background reconnect),
        // never stranding it Idle.
        let err = timeout(Duration::from_secs(3), publish_group_event(&sdk, &endpoint))
            .await
            .expect("failed dial to down relay must return promptly")
            .expect_err("down relay cannot accept publish");
        assert_eq!(
            err.publish_endpoint_failures()[0].kind,
            TransportEndpointFailureKind::RetryableUnavailable
        );
        assert_eq!(
            relay.status(),
            RelayStatus::Disconnected,
            "failed publish dial on a READ-capable relay must preserve Background reconnect instead of leaving it Idle"
        );

        // Bring the relay back up and verify automatic subscription reconnect succeeds.
        let recovery_listener = TcpListener::bind(addr).await.unwrap();
        let recovery_server = tokio::spawn(async move {
            let (stream, _) = recovery_listener.accept().await.unwrap();
            let _socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            std::future::pending::<()>().await;
        });
        timeout(Duration::from_secs(3), async {
            while relay.status() != RelayStatus::Connected {
                if notifications.next().await.is_none() {
                    break;
                }
            }
        })
        .await
        .expect("READ-capable relay must automatically reconnect after a failed publish wake");
        assert_eq!(relay.status(), RelayStatus::Connected);

        recovery_server.abort();
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn publish_joining_woken_connect_attempt_retries_and_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let relay_url = RelayUrl::parse(endpoint.as_str()).unwrap();
        let first_accepted = Arc::new(tokio::sync::Notify::new());
        let server_first_accepted = first_accepted.clone();
        let server = tokio::spawn(async move {
            // First dial hangs until woken via `relay.disconnect()`.
            let (_stalled_stream, _) = listener.accept().await.unwrap();
            server_first_accepted.notify_waiters();

            // Second dial completes immediately and acknowledges the event.
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = socket.next().await {
                let Ok(text) = message.into_text() else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                if value[0] == "EVENT" {
                    let ok = serde_json::json!(["OK", value[1]["id"], true, ""]);
                    let _ = socket.send(ok.to_string().into()).await;
                }
            }
        });

        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let mut lease = ScopedPublishRelayLease::new(sdk.clone());
        lease.retain(&relay_url).await.unwrap();
        let relay = physical_relay(&sdk, &endpoint).await;

        let publish_sdk = sdk.clone();
        let publish_endpoint = endpoint.clone();
        let publish =
            tokio::spawn(async move { publish_group_event(&publish_sdk, &publish_endpoint).await });
        timeout(Duration::from_secs(2), first_accepted.notified())
            .await
            .expect("publish must enter stalled first dial");
        assert_eq!(relay.status(), RelayStatus::Connecting);

        // Simulate a concurrent wake terminating the stalled attempt.
        relay.disconnect();

        let outcome = timeout(Duration::from_secs(3), publish)
            .await
            .expect("publish must recover after its joined connect attempt is woken")
            .unwrap()
            .expect("publish must retry with remaining budget and succeed");
        assert_eq!(outcome.accepted.len(), 1);

        lease.release().await;
        server.abort();
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn post_attempt_one_drop_and_failed_reconnect_preserves_exposure_flags() {
        for (mode, expected_kind) in [
            ("silent_drop", TransportEndpointFailureKind::PossiblyExposed),
            (
                "rate_limited_drop",
                TransportEndpointFailureKind::RetryableUnavailable,
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                while let Some(Ok(message)) = socket.next().await {
                    let Ok(text) = message.into_text() else {
                        continue;
                    };
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    if value[0] == "EVENT" {
                        if mode == "rate_limited_drop" {
                            let ok = serde_json::json!([
                                "OK",
                                value[1]["id"],
                                false,
                                "rate-limited: try later"
                            ]);
                            let _ = socket.send(ok.to_string().into()).await;
                        }
                        let _ = socket.close(None).await;
                        drop(socket);
                        drop(listener);
                        return;
                    }
                }
            });

            let sdk = NostrSdkRelayClient::from_builder(Client::builder());
            let err = timeout(Duration::from_secs(4), publish_group_event(&sdk, &endpoint))
                .await
                .expect("post-attempt-1 drop and refused reconnect must finish promptly")
                .expect_err("down relay cannot accept attempt 2");
            server.await.unwrap();

            let failures = err.publish_endpoint_failures();
            assert_eq!(failures.len(), 1, "{mode}: {failures:?}");
            assert!(
                !failures[0].pre_send,
                "{mode}: failed reconnect after attempt 1 reached the relay must never claim pre_send: {:?}",
                failures[0]
            );
            assert_eq!(
                failures[0].kind, expected_kind,
                "{mode}: unexpected failure kind: {:?}",
                failures[0]
            );
            sdk.shutdown().await;
        }
    }

    #[tokio::test]
    async fn slow_initial_dial_and_attempt_one_drop_caps_reconnect_to_preserve_attempt_two_window()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let first_tcp_accepted = Arc::new(tokio::sync::Notify::new());
        let allow_first_handshake = Arc::new(tokio::sync::Notify::new());
        let first_event_received = Arc::new(tokio::sync::Notify::new());
        let close_first_socket = Arc::new(tokio::sync::Notify::new());
        let second_tcp_accepted = Arc::new(tokio::sync::Notify::new());
        let s_first_tcp = first_tcp_accepted.clone();
        let s_allow_first = allow_first_handshake.clone();
        let s_first_event = first_event_received.clone();
        let s_close_first = close_first_socket.clone();
        let s_second_tcp = second_tcp_accepted.clone();

        let server = tokio::spawn(async move {
            // Connection 1: slow 9s handshake, receives event #1 without OK, then closes.
            let (stream, _) = listener.accept().await.unwrap();
            s_first_tcp.notify_waiters();
            s_allow_first.notified().await;
            let mut first = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = first.next().await {
                let Ok(text) = message.into_text() else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                if value[0] == "EVENT" {
                    s_first_event.notify_waiters();
                    s_close_first.notified().await;
                    let _ = first.close(None).await;
                    drop(first);
                    break;
                }
            }

            // Connection 2: stalls TCP handshake so reconnect hits its capped
            // budget (2.5s) instead of running 10s past the 25s outer ceiling.
            let (_stalled_second, _) = listener.accept().await.unwrap();
            s_second_tcp.notify_waiters();
            std::future::pending::<()>().await;
        });

        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let publish_sdk = sdk.clone();
        let publish_endpoint = endpoint.clone();
        let publish =
            tokio::spawn(async move { publish_group_event(&publish_sdk, &publish_endpoint).await });

        // 9s initial cold dial (inside 10s connect wait).
        timeout(Duration::from_secs(2), first_tcp_accepted.notified())
            .await
            .expect("initial dial must reach TCP accept");
        tokio::time::pause();
        let started_at = tokio::time::Instant::now();
        advance(Duration::from_secs(9)).await;
        tokio::time::resume();
        allow_first_handshake.notify_waiters();

        timeout(Duration::from_secs(2), first_event_received.notified())
            .await
            .expect("attempt 1 must send EVENT on first connection");

        // Attempt 1 withholds OK for 6s (`SDK_RELAY_SDK_OK_WAIT`), then closes
        // during the 500ms retry backoff before attempt 2.
        tokio::time::pause();
        advance(SDK_RELAY_SDK_OK_WAIT + Duration::from_millis(100)).await;
        tokio::time::resume();
        close_first_socket.notify_waiters();

        timeout(Duration::from_secs(2), second_tcp_accepted.notified())
            .await
            .expect("attempt 2 must start reconnect after post-attempt-1 drop");

        // Reconnect budget is capped at `deadline - SDK_RELAY_PUBLISH_WAIT`
        // (~2.4s left), so advancing 3s must finish the publish cleanly as
        // `PossiblyExposed` well before the 25s overall ceiling fires.
        tokio::time::pause();
        advance(Duration::from_secs(3)).await;
        tokio::time::resume();
        let err = timeout(Duration::from_secs(2), publish)
            .await
            .expect("capped reconnect must complete before the outer ceiling")
            .unwrap()
            .expect_err("stalled reconnect cannot confirm publish");

        assert!(
            started_at.elapsed() < SDK_RELAY_PUBLISH_OVERALL_WAIT,
            "capped reconnect must leave room for attempt 2 instead of hitting outer ceiling (elapsed {:?})",
            started_at.elapsed()
        );
        assert!(
            !err.to_string().contains("publish timed out"),
            "outer ceiling must not abort the retry loop mid-flight: {err}"
        );
        let failures = err.publish_endpoint_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].kind,
            TransportEndpointFailureKind::PossiblyExposed
        );
        assert!(!failures[0].pre_send);

        server.abort();
        sdk.shutdown().await;
    }

    #[tokio::test]
    async fn publish_relay_cache_expiration_task_aborts_on_shutdown_and_drop() {
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let endpoint = RelayUrl::parse("wss://publish-expire.example").unwrap();

        // Arm the expiration task against a retained idle relay entry and
        // verify `shutdown()` aborts and reaps it, then refuses restarts.
        {
            let mut state = sdk.publish_relay_cache.lifecycle.lock().await;
            state.manual_owned.insert(endpoint.clone());
            state.relays.insert(
                endpoint.clone(),
                PublishRelayEntry {
                    leases: 0,
                    idle_since: Some(tokio::time::Instant::now()),
                    discard: false,
                },
            );
            sdk.publish_relay_cache.start_expiration(&mut state);
            assert!(
                state.expiration_task.is_some(),
                "start_expiration must record the expiration task handle"
            );
        }

        // Replace with an observable pending task to confirm `shutdown()`
        // aborts and awaits cancellation before returning.
        let (aborted_tx, mut aborted_rx) = tokio::sync::oneshot::channel::<()>();
        {
            let mut state = sdk.publish_relay_cache.lifecycle.lock().await;
            if let Some(prev) = state.expiration_task.take() {
                prev.abort();
                let _ = prev.await;
            }
            state.expiration_task = Some(tokio::spawn(async move {
                let _guard = aborted_tx;
                std::future::pending::<()>().await;
            }));
        }
        sdk.shutdown().await;
        assert!(
            matches!(
                aborted_rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed)
            ),
            "shutdown must abort and join the expiration task before returning"
        );
        {
            let mut state = sdk.publish_relay_cache.lifecycle.lock().await;
            assert!(state.shutdown);
            assert!(state.expiration_task.is_none());
            sdk.publish_relay_cache.start_expiration(&mut state);
            assert!(
                state.expiration_task.is_none(),
                "start_expiration must not spawn after shutdown"
            );
        }

        // Dropping `PublishRelayState` aborts its owned expiration task.
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
        let mut state = PublishRelayState::default();
        state.expiration_task = Some(tokio::spawn(async move {
            let _guard = drop_tx;
            std::future::pending::<()>().await;
        }));
        drop(state);
        assert!(
            timeout(Duration::from_secs(2), drop_rx)
                .await
                .expect("dropping PublishRelayState must abort expiration_task promptly")
                .is_err()
        );
    }

    #[tokio::test]
    async fn frontier_resend_owed_tasks_are_owned_and_aborted_on_shutdown_and_drop() {
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let endpoint = RelayUrl::parse("wss://owed-resend.example").unwrap();
        sdk.client().add_relay(endpoint.clone()).await.unwrap();
        let relay = sdk.client().relay(endpoint.clone()).await.unwrap().unwrap();
        let sub_id = SubscriptionId::new("owed-sub-1");
        sdk.owed
            .record(&sub_id, &Filter::new(), [], std::slice::from_ref(&endpoint));

        // Hold `owed.resend` so the real `owed.resend(&relay)` task blocks
        // deterministically until aborted.
        let resend_lock = sdk.owed.resend.lock().await;
        sdk.frontier.resend_owed(&relay);
        assert_eq!(
            sdk.frontier.state().resend_tasks.len(),
            1,
            "resend_owed must track the spawned resend task in FrontierState"
        );

        // Also exercise the locked helper used by the `Connected` monitor
        // branch while holding `frontier.state()`.
        {
            let mut state = sdk.frontier.state();
            SdkNotificationFrontier::resend_owed_locked(&mut state, &sdk.owed, &relay);
            assert_eq!(state.resend_tasks.len(), 2);
        }

        // Add a drop-probe task so we verify `shutdown()` aborts and reaps
        // every resend task before returning (without deadlocking on `resend_lock`).
        let (aborted_tx, mut aborted_rx) = tokio::sync::oneshot::channel::<()>();
        sdk.frontier.state().resend_tasks.spawn(async move {
            let _guard = aborted_tx;
            std::future::pending::<()>().await;
        });

        timeout(Duration::from_secs(2), sdk.shutdown())
            .await
            .expect("shutdown must abort blocked resend tasks instead of deadlocking");
        assert!(
            matches!(
                aborted_rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed)
            ),
            "shutdown must abort and reap resend_tasks before returning"
        );
        assert!(sdk.frontier.state().resend_tasks.is_empty());

        // Post-shutdown calls must not spawn new resend tasks.
        sdk.frontier.resend_owed(&relay);
        assert!(
            sdk.frontier.state().resend_tasks.is_empty(),
            "resend_owed must not spawn after frontier shutdown"
        );
        drop(resend_lock);

        // Dropping `SdkNotificationFrontier` without calling `shutdown()`
        // aborts remaining `resend_tasks`.
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
        sdk.frontier.state().resend_tasks.spawn(async move {
            let _guard = drop_tx;
            std::future::pending::<()>().await;
        });
        drop(sdk);
        assert!(
            timeout(Duration::from_secs(2), drop_rx)
                .await
                .expect("dropping SdkNotificationFrontier must abort resend_tasks promptly")
                .is_err()
        );
    }
}

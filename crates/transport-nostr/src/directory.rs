use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::marker::PhantomData;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::TransportEndpoint;
use futures::{FutureExt, StreamExt};
use nostr_sdk::authenticator::{Authenticator, SignerAuthenticator};
use nostr_sdk::prelude::{
    Client as NostrSdkClient, ClientBuilder, Event, EventId, Filter, Kind, PublicKey, RelayMessage,
    RelayUrl, SingleLetterTag, Timestamp,
};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::{
    FiniteEnd, FiniteLimits, FiniteReply, FiniteRequests, FiniteSharedBudget,
    KIND_MARMOT_KEY_PACKAGE, RELAY_REPLAY_PAGE_LIMIT,
};
use transport_nostr_peeler::{NostrPeelerError, NostrTransportEvent, SdkSigner};

use super::{DIRECTORY_RELAY_CONNECT_WAIT, RELAY_PLANE_SHUTDOWN_WAIT, RELAY_PLANE_TASK_ABORT_WAIT};

const DIRECTORY_RELAY_FETCH_WAIT: Duration = Duration::from_secs(3);
/// How long a settling read ([`DirectoryFetchRequest::settling`]) still waits
/// for the other relays once one relay finished its read with records
/// (mdk#1813). A relay still reading then is left out.
const DIRECTORY_SETTLE_GRACE: Duration = Duration::from_secs(1);

/// How long an onboarding inspection waits, once connected, for its REQs to
/// reach EOSE, including a retry after NIP-42 authentication. Longer than the
/// pooled directory reads: an inspection is onboarding's only proof that a
/// declared route works, and a healthy relay has been measured taking over
/// 7 s to finish a gift-wrap query with a handful of matching events
/// (mdk#3439).
const DIRECTORY_INSPECTION_EOSE_WAIT: Duration = Duration::from_secs(8);

/// The longest one onboarding inspection takes: its connect wait, then its
/// EOSE window. A caller's per-relay budget must be longer, or it reports a
/// slow healthy relay as timed out before the inspection does.
pub const DIRECTORY_INSPECTION_WAIT: Duration =
    match DIRECTORY_RELAY_CONNECT_WAIT.checked_add(DIRECTORY_INSPECTION_EOSE_WAIT) {
        Some(wait) => wait,
        None => panic!("directory inspection wait overflows"),
    };
const DIRECTORY_QUERY_CONCURRENCY: usize = 4;
/// Serialized event JSON one relay's reply to one directory read may carry.
const DIRECTORY_REPLY_MAX_BYTES: usize = 16 * 1024 * 1024;

/// A plain directory lookup a relay's reply cut: past the byte budget, at a
/// frame that could not be read, or deferred by local queue backpressure.
const DIRECTORY_READ_OVER_BUDGET: &str = "directory read exceeded its byte budget";
const DIRECTORY_READ_UNREADABLE: &str = "directory read stopped at an unreadable frame";
const DIRECTORY_READ_LOCAL_BUSY: &str = "directory read deferred by local queue backpressure";
const DIRECTORY_FETCH_CANCELLED: &str = "directory fetch cancelled";
const DIRECTORY_PLANE_SHUTTING_DOWN: &str = "directory relay plane is shutting down";

/// The most filters one strict directory REQ carries. strfry allows 3 per
/// REQ and refuses more with `CLOSED invalid:`, so a request with more
/// queries is split into several REQs on the same connection (mdk#2269).
const DIRECTORY_MAX_FILTERS_PER_REQ: usize = 3;

/// The addressable kinds (NIP-01), whose events one `d` value addresses.
const ADDRESSABLE_KINDS: std::ops::Range<u64> = 30_000..40_000;

/// Stable errors for a bounded, isolated relay inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryInspectionError {
    Unreachable,
    TimedOut,
    AuthenticationRequired,
    /// A requested NIP-42 signature was still pending when the read expired.
    AuthenticationTimedOut,
    /// The signer failed to produce a valid NIP-42 event during inbox onboarding.
    AuthenticationSignerFailed,
    /// The relay rejected the matching signed AUTH event for a policy reason.
    AuthenticationRejected,
    PaymentRequired,
    RateLimited,
    Restricted,
    InvalidRequest,
    /// The relay answered but said it holds more than it sent.
    Incomplete,
    /// Local finite-request queue capacity stayed full before any REQ went out;
    /// the relay was never asked.
    LocalBusy,
    /// Relay health's inbox check only ([`DirectoryFetchRequest::verifying_inbox`]):
    /// the relay ended the read without naming a refusal (a CLOSED reason
    /// other than `restricted:`, `blocked:`, `payment-required:`,
    /// `rate-limited:` or `auth-required:`), or sent more than asked.
    Unexplained,
    /// Relay health's inbox check only: the relay asked for authentication
    /// and refused the signer's AUTH only as `rate-limited:`.
    AuthenticationRateLimited,
    /// Relay health's inbox check only: the relay asked for authentication,
    /// and what it then answered the signer's AUTH names no policy: it
    /// accepted it and still refused or withheld, refused it for an
    /// unexplained or `error:` reason, never answered it or never completed
    /// the challenge, or the notifications that could hold its reply were
    /// dropped.
    AuthenticationUnconfirmed,
    /// The relay returned one or more verified records before failing or ending
    /// incompletely.
    Partial {
        records: Vec<DirectoryRelayEventRecord>,
        cause: Box<DirectoryInspectionError>,
    },
}

impl DirectoryInspectionError {
    /// Wrap `cause` with any verified records returned before it failed.
    pub fn partial(records: Vec<DirectoryRelayEventRecord>, cause: Self) -> Self {
        if records.is_empty() {
            cause
        } else {
            Self::Partial {
                records,
                cause: Box::new(cause),
            }
        }
    }

    /// Unpack a partial inspection failure into any verified records it
    /// returned before failing and its underlying cause.
    pub fn into_parts(self) -> (Vec<DirectoryRelayEventRecord>, Self) {
        match self {
            Self::Partial { records, cause } => (records, *cause),
            cause => (Vec::new(), cause),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectoryRelayConnectOutcome {
    Connected,
    TimedOut,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DirectoryEventQuery {
    pub kind: u64,
    pub authors: Vec<String>,
    pub limit: usize,
    pub reference: Option<(char, String)>,
    pub(crate) since: Option<u64>,
    external_inbox_auth: bool,
}

pub(crate) const VERIFIED_SIGNATURE_CACHE_CAPACITY: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct VerifiedSignatureKey {
    event_id: [u8; 32],
    pubkey: [u8; 32],
    sig: [u8; 64],
}

impl VerifiedSignatureKey {
    fn from_event(event: &Event) -> Self {
        Self {
            event_id: event.id.to_bytes(),
            pubkey: event.pubkey.to_bytes(),
            sig: event.sig.to_bytes(),
        }
    }
}

/// Bounded FIFO cache of Schnorr-verified `(event_id, pubkey, sig)` tuples
/// used by a single directory notification forwarder task.
///
/// [`Event::verify_id`] still runs unconditionally on every call so forged
/// content or tags reusing a cached `(id, pubkey, sig)` tuple (`mdk#2521`,
/// `mdk#709`) are always rejected before consulting the cache.
#[derive(Debug)]
pub(crate) struct VerifiedEventSignatureCache {
    capacity: usize,
    entries: HashSet<VerifiedSignatureKey>,
    order: VecDeque<VerifiedSignatureKey>,
    #[cfg(test)]
    schnorr_verifications: usize,
}

impl VerifiedEventSignatureCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashSet::with_capacity(capacity),
            order: VecDeque::with_capacity(capacity),
            #[cfg(test)]
            schnorr_verifications: 0,
        }
    }

    pub(crate) fn verify(&mut self, event: &Event) -> bool {
        // Canonical ID verification must run on every event copy before
        // consulting the cached signature set; otherwise tampered body/tags
        // could reuse a valid `(id, pubkey, sig)` tuple.
        if !event.verify_id() {
            return false;
        }
        let key = VerifiedSignatureKey::from_event(event);
        if self.entries.contains(&key) {
            return true;
        }
        #[cfg(test)]
        {
            self.schnorr_verifications += 1;
        }
        if !event.verify_signature() {
            return false;
        }
        if self.capacity > 0 {
            if self.order.len() == self.capacity
                && let Some(evicted) = self.order.pop_front()
            {
                self.entries.remove(&evicted);
            }
            if self.entries.insert(key) {
                self.order.push_back(key);
            }
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn contains_event(&self, event: &Event) -> bool {
        self.entries
            .contains(&VerifiedSignatureKey::from_event(event))
    }

    #[cfg(test)]
    pub(crate) fn schnorr_verifications(&self) -> usize {
        self.schnorr_verifications
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRelayEventRecord {
    pub endpoints: Vec<TransportEndpoint>,
    pub event: NostrTransportEvent,
}

/// Directory relay event record whose canonical ID hash and Schnorr signature
/// have already been verified at the `transport-nostr` boundary.
///
/// Intentionally does not implement `Deserialize` or expose mutable fields so
/// callers cannot bypass [`Self::try_from_nostr_event`] (or the forwarder's
/// `VerifiedEventSignatureCache`) before feeding `nostr-directory`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDirectoryRelayEventRecord(DirectoryRelayEventRecord);

impl VerifiedDirectoryRelayEventRecord {
    /// Verify `event`'s canonical ID hash and Schnorr signature
    /// (`Event::verify`) and wrap the boundary DTO.
    pub fn try_from_nostr_event(
        endpoints: Vec<TransportEndpoint>,
        event: &Event,
    ) -> Result<Self, NostrPeelerError> {
        event
            .verify()
            .map_err(|_| NostrPeelerError::InvalidSignature)?;
        let event = NostrTransportEvent::from_nostr_event(event)?;
        Ok(Self(DirectoryRelayEventRecord { endpoints, event }))
    }

    pub(crate) fn verify_with_cache(
        endpoints: Vec<TransportEndpoint>,
        event: &Event,
        cache: &mut VerifiedEventSignatureCache,
    ) -> Result<Self, NostrPeelerError> {
        if !cache.verify(event) {
            return Err(NostrPeelerError::InvalidSignature);
        }
        let event = NostrTransportEvent::from_nostr_event(event)?;
        Ok(Self(DirectoryRelayEventRecord { endpoints, event }))
    }

    /// Verified boundary transport event payload.
    pub fn event(&self) -> &NostrTransportEvent {
        &self.0.event
    }

    /// Borrow the underlying directory relay record.
    pub fn as_record(&self) -> &DirectoryRelayEventRecord {
        &self.0
    }

    /// Unwrap into the underlying directory relay record.
    pub fn into_record(self) -> DirectoryRelayEventRecord {
        self.0
    }
}

/// The directory subscriptions the plane keeps live: the relays to read and
/// one batch per REQ. The app decides the batching policy and builds it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectorySyncPlan {
    pub endpoints: Vec<TransportEndpoint>,
    pub watched_user_count: usize,
    pub batches: Vec<DirectorySyncBatch>,
}

/// One directory REQ: its subscription id, authors, kinds and floor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectorySyncBatch {
    pub subscription_id: String,
    pub authors: Vec<String>,
    pub kinds: Vec<u64>,
    pub reference: Option<(char, String)>,
    pub since: Option<u64>,
}

/// The `(authors, kinds)` an active directory subscription was issued with.
///
/// A live SDK relay event is only forwarded into the directory cache when its
/// `subscription_id` is still active and its author/kind match the filter that
/// subscription was created with. This prevents a malicious or buggy relay from
/// injecting unsolicited directory-shaped events (e.g. arbitrary kind-3 contact
/// lists) into the persistent directory search graph (mdk#709). Authors
/// and kinds are kept as the canonical hex / `u64` already present in the
/// [`DirectorySyncBatch`], so matching is a plain membership check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectorySubscriptionFilter {
    authors: HashSet<String>,
    kinds: HashSet<u64>,
    pub(crate) reference: Option<(char, String)>,
}

fn tag_matches_reference(reference: &(char, String), tag: &[String]) -> bool {
    tag.first().and_then(|name| name.parse::<char>().ok()) == Some(reference.0)
        && tag.get(1) == Some(&reference.1)
}

impl DirectorySubscriptionFilter {
    pub fn new(authors: Vec<String>, kinds: Vec<u64>) -> Self {
        Self {
            authors: authors.into_iter().collect(),
            kinds: kinds.into_iter().collect(),
            reference: None,
        }
    }

    #[cfg(test)]
    fn accepts(&self, author: &str, kind: u64) -> bool {
        self.authors.contains(author) && self.kinds.contains(&kind)
    }

    fn accepts_nostr_event(&self, event: &Event) -> bool {
        let kind = u64::from(event.kind.as_u16());
        if !self.kinds.contains(&kind) {
            return false;
        }
        let mut author_hex = [0u8; 64];
        hex::encode_to_slice(event.pubkey.as_bytes(), &mut author_hex)
            .expect("32-byte public key always encodes into 64 hex bytes");
        let author = std::str::from_utf8(&author_hex).expect("hex output is valid ASCII UTF-8");
        self.authors.contains(author)
            && self.reference.as_ref().is_none_or(|reference| {
                event
                    .tags
                    .iter()
                    .any(|tag| tag_matches_reference(reference, tag.as_slice()))
            })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryFetchRequest {
    pub endpoints: Vec<TransportEndpoint>,
    pub queries: Vec<DirectoryEventQuery>,
    /// Optional total deadline for one-shot `inspect_directory_events`, so a
    /// caller with a shorter remaining budget gets `Partial { records, TimedOut }`
    /// from the collector instead of cancelling it from outside.
    pub(crate) inspection_budget: Option<Duration>,
    /// Relay health's inbox check: classify the answer strictly (see
    /// [`Self::verifying_inbox`]).
    pub(crate) verify_inbox: bool,
    pub(crate) wait: DirectoryReadWait,
    /// Optional caller stage cut-off for strict completion reads so the
    /// collector returns already-finished relays' verified records instead of
    /// letting an outer timeout discard the whole request.
    pub(crate) cut_off: Option<Instant>,
}

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirectoryReadWait {
    Complete,
    AfterRecords,
    Brief,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DirectoryFetchKey {
    endpoints: Vec<TransportEndpoint>,
    queries: Vec<DirectoryEventQuery>,
    wait: DirectoryReadWait,
}

#[derive(Clone)]
pub struct DirectoryRelayPlane {
    fetcher: Arc<dyn DirectoryRelayFetcher>,
    state: Arc<Mutex<DirectoryRelayPlaneState>>,
}

struct InflightFetch<T> {
    id: u64,
    cancel: CancellationToken,
    waiters: Vec<(u64, oneshot::Sender<T>)>,
}

trait CoalescedMap {
    type Output: Clone + Send + 'static;

    fn map(state: &mut DirectoryRelayPlaneState) -> &mut InflightMap<Self::Output>;
}

struct PlainFetchMap;

impl CoalescedMap for PlainFetchMap {
    type Output = Vec<DirectoryRelayEventRecord>;

    fn map(state: &mut DirectoryRelayPlaneState) -> &mut InflightMap<Self::Output> {
        &mut state.inflight
    }
}

struct CompletionFetchMap;

impl CoalescedMap for CompletionFetchMap {
    type Output = DirectoryFetchOutcome;

    fn map(state: &mut DirectoryRelayPlaneState) -> &mut InflightMap<Self::Output> {
        &mut state.inflight_completion
    }
}

#[derive(Default)]
struct DirectoryRelayPlaneState {
    next_id: u64,
    shutting_down: bool,
    shutdown_cancel: CancellationToken,
    inflight: HashMap<DirectoryFetchKey, InflightFetch<DirectoryFetchResult>>,
    inflight_completion: HashMap<DirectoryFetchKey, InflightFetch<DirectoryCompletionResult>>,
    active_tasks: HashMap<u64, JoinHandle<()>>,
    strict_lookups: HashMap<u64, HashMap<RelayUrl, StrictConnection>>,
    idle_plain: HashMap<RelayUrl, VecDeque<IdlePlainConnection>>,
    plain_reaper: Option<JoinHandle<()>>,
    plain_shutdown_tasks: JoinSet<()>,
    active_subscriptions: HashMap<String, DirectorySubscriptionFilter>,
    active_endpoints: HashSet<String>,
    auth_required: HashSet<(String, String)>,
    pending_rebuild: HashSet<String>,
    completed_fetches: usize,
    coalesced_waiters: usize,
    failed_fetches: usize,
    completed_subscription_syncs: usize,
    subscriptions_created: usize,
    subscriptions_removed: usize,
}

impl DirectoryRelayPlaneState {
    fn finish_subscription_sync(
        &mut self,
        desired: HashMap<String, DirectorySubscriptionFilter>,
        subscriptions_created: usize,
    ) -> DirectorySubscriptionSyncSummary {
        let removed = self
            .active_subscriptions
            .keys()
            .filter(|id| !desired.contains_key(*id))
            .count();
        self.completed_subscription_syncs += 1;
        self.subscriptions_removed += removed;
        self.auth_required
            .retain(|(id, _)| desired.contains_key(id));
        self.pending_rebuild.retain(|id| desired.contains_key(id));
        self.active_subscriptions = desired;
        DirectorySubscriptionSyncSummary {
            active_subscriptions: self.active_subscriptions.len(),
            subscriptions_created,
            subscriptions_removed: removed,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    fn idle_plain_count(&self) -> usize {
        self.idle_plain.values().map(VecDeque::len).sum()
    }

    fn earliest_plain_expiry_locked(&self) -> Option<Instant> {
        self.idle_plain
            .values()
            .flat_map(VecDeque::iter)
            .map(|entry| entry.returned_at + PLAIN_CONNECTION_IDLE_TTL)
            .min()
    }

    fn prune_expired_plain_locked(&mut self, now: Instant) -> Vec<StrictConnection> {
        let mut evicted = Vec::new();
        self.idle_plain.retain(|_, queue| {
            let mut kept = VecDeque::with_capacity(queue.len());
            while let Some(mut entry) = queue.pop_front() {
                let expired =
                    now.saturating_duration_since(entry.returned_at) >= PLAIN_CONNECTION_IDLE_TTL;
                if expired || entry.connection.is_disconnected() {
                    entry.connection.client.stop_relays();
                    evicted.push(entry.connection);
                } else {
                    kept.push_back(entry);
                }
            }
            *queue = kept;
            !queue.is_empty()
        });
        evicted
    }

    fn take_idle_plain_locked(
        &mut self,
        relay_url: &RelayUrl,
        now: Instant,
    ) -> (Option<StrictConnection>, Vec<StrictConnection>) {
        let evicted = self.prune_expired_plain_locked(now);
        let taken = self.idle_plain.get_mut(relay_url).and_then(|queue| {
            // LIFO: prefer the most recently used live socket.
            queue.pop_back().map(|entry| entry.connection)
        });
        if self
            .idle_plain
            .get(relay_url)
            .is_some_and(VecDeque::is_empty)
        {
            self.idle_plain.remove(relay_url);
        }
        (taken, evicted)
    }

    fn return_idle_plain_locked(
        &mut self,
        relay_url: RelayUrl,
        mut connection: StrictConnection,
        now: Instant,
    ) -> Vec<StrictConnection> {
        let mut evicted = self.prune_expired_plain_locked(now);
        if self.shutting_down || connection.is_disconnected() {
            connection.client.stop_relays();
            evicted.push(connection);
            return evicted;
        }
        if let Some(queue) = self.idle_plain.get_mut(&relay_url) {
            while queue.len() >= MAX_IDLE_PLAIN_PER_RELAY {
                if let Some(mut oldest) = queue.pop_front() {
                    oldest.connection.client.stop_relays();
                    evicted.push(oldest.connection);
                }
            }
        }
        while self.idle_plain_count() >= MAX_IDLE_PLAIN_CONNECTIONS {
            let oldest_url = self
                .idle_plain
                .iter()
                .filter_map(|(url, queue)| {
                    queue.front().map(|entry| (url.clone(), entry.returned_at))
                })
                .min_by_key(|(_, returned_at)| *returned_at)
                .map(|(url, _)| url);
            let Some(oldest_url) = oldest_url else {
                break;
            };
            if let Some(queue) = self.idle_plain.get_mut(&oldest_url)
                && let Some(mut oldest) = queue.pop_front()
            {
                oldest.connection.client.stop_relays();
                evicted.push(oldest.connection);
                if queue.is_empty() {
                    self.idle_plain.remove(&oldest_url);
                }
            }
        }
        self.idle_plain
            .entry(relay_url)
            .or_default()
            .push_back(IdlePlainConnection {
                connection,
                returned_at: now,
            });
        evicted
    }

    /// Track background shutdown of evicted or replaced plain-pool sockets so
    /// [`DirectoryRelayPlane::shutdown`] drains them and `Drop` aborts them.
    /// Disarms [`ScopedDirectoryClient`]'s detached `Drop` fallback before
    /// spawning so aborting a tracked task (even before its first poll) never
    /// spawns an untracked replacement task. Once shutdown has begun, returns
    /// the connections for the caller to shut down inline outside the lock
    /// rather than spawning an untracked task.
    fn spawn_plain_shutdown_locked(
        &mut self,
        mut connections: Vec<StrictConnection>,
    ) -> Vec<StrictConnection> {
        while self.plain_shutdown_tasks.try_join_next().is_some() {}
        if connections.is_empty() {
            return Vec::new();
        }
        for connection in &mut connections {
            connection.client.suppress_drop_spawn();
        }
        if self.shutting_down {
            return connections;
        }
        self.plain_shutdown_tasks
            .spawn(shutdown_connections(connections));
        Vec::new()
    }
}

impl Drop for DirectoryRelayPlaneState {
    fn drop(&mut self) {
        if let Some(reaper) = self.plain_reaper.take() {
            reaper.abort();
        }
        // `plain_shutdown_tasks` (`JoinSet`) aborts remaining tasks on drop.
    }
}

/// Drops a waiter from its coalesced entry synchronously if the caller future
/// is cancelled mid-await. Losing the final waiter removes the key and cancels
/// the shared fetch immediately; remaining waiters keep the fetch running.
struct CoalescedWaiterGuard<M: CoalescedMap> {
    state: Arc<Mutex<DirectoryRelayPlaneState>>,
    key: DirectoryFetchKey,
    entry_id: u64,
    waiter_id: u64,
    armed: bool,
    _map: PhantomData<M>,
}

impl<M: CoalescedMap> CoalescedWaiterGuard<M> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<M: CoalescedMap> Drop for CoalescedWaiterGuard<M> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let map = M::map(&mut state);
        let cancel = {
            let empty = map.get_mut(&self.key).is_some_and(|entry| {
                if entry.id != self.entry_id {
                    return false;
                }
                entry.waiters.retain(|(id, _)| *id != self.waiter_id);
                entry.waiters.is_empty()
            });
            empty
                .then(|| map.remove(&self.key).map(|entry| entry.cancel))
                .flatten()
        };
        drop(state);
        if let Some(cancel) = cancel {
            cancel.cancel();
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryRelayStats {
    pub(crate) inflight_fetches: usize,
    pub(crate) active_subscriptions: usize,
    pub(crate) auth_required_routes: usize,
    pub(crate) completed_fetches: usize,
    pub(crate) coalesced_waiters: usize,
    pub(crate) failed_fetches: usize,
    pub(crate) completed_subscription_syncs: usize,
    pub(crate) subscriptions_created: usize,
    pub(crate) subscriptions_removed: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectorySubscriptionSyncSummary {
    pub active_subscriptions: usize,
    pub subscriptions_created: usize,
    pub subscriptions_removed: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryFetchOutcome {
    pub records: Vec<DirectoryRelayEventRecord>,
    /// Every requested relay reached its end of stored events for every
    /// query, and no page came back full.
    pub complete: bool,
    /// The relays whose own read finished that way, whether or not the
    /// others did: what one of them did not return, it does not serve.
    pub complete_endpoints: Vec<TransportEndpoint>,
    /// The relays that timed out or were still stalled when the fetch's
    /// budget or settle grace elapsed (disjoint from `complete_endpoints`,
    /// and excluding relays that answered with `CLOSED`, `more`, `auth`, or
    /// a full/truncated page).
    pub stalled_endpoints: Vec<TransportEndpoint>,
}

type DirectoryFetchResult = Result<Vec<DirectoryRelayEventRecord>, String>;
type DirectoryCompletionResult = Result<DirectoryFetchOutcome, String>;
type InflightMap<T> = HashMap<DirectoryFetchKey, InflightFetch<Result<T, String>>>;

#[async_trait]
pub trait DirectoryRelayFetcher: Send + Sync {
    async fn fetch_directory_events(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String>;

    /// Cancellable variant of [`Self::fetch_directory_events`] used by
    /// [`DirectoryRelayPlane`] when the final waiter leaves or the plane shuts
    /// down. Custom fetchers inherit a default that drops the fetch future on
    /// cancellation.
    async fn fetch_directory_events_cancellable(
        &self,
        request: DirectoryFetchRequest,
        cancel: CancellationToken,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(DIRECTORY_FETCH_CANCELLED.to_owned()),
            result = self.fetch_directory_events(request) => result,
        }
    }

    /// Per-relay failures produce incomplete outcomes. Return an error for
    /// invalid requests or failures of the fetch resource itself.
    async fn fetch_directory_events_with_completion(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<DirectoryFetchOutcome, String> {
        self.fetch_directory_events(request)
            .await
            .map(|records| DirectoryFetchOutcome {
                records,
                ..DirectoryFetchOutcome::default()
            })
    }

    /// Cancellable variant of [`Self::fetch_directory_events_with_completion`]
    /// used by [`DirectoryRelayPlane`] when the final waiter leaves or the
    /// plane shuts down.
    async fn fetch_directory_events_with_completion_cancellable(
        &self,
        request: DirectoryFetchRequest,
        cancel: CancellationToken,
    ) -> Result<DirectoryFetchOutcome, String> {
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(DIRECTORY_FETCH_CANCELLED.to_owned()),
            result = self.fetch_directory_events_with_completion(request) => result,
        }
    }

    /// A single-relay read that must reach EOSE. Pool fetches may silently
    /// aggregate partial results and cannot establish absence for onboarding.
    async fn inspect_directory_events(
        &self,
        _request: DirectoryFetchRequest,
        _signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>>,
    ) -> Result<Vec<DirectoryRelayEventRecord>, DirectoryInspectionError> {
        Err(DirectoryInspectionError::Unreachable)
    }
}

/// Stateless factory for bounded SDK directory reads. No idle SDK pool is
/// retained outside a member lookup.
#[derive(Clone, Copy, Debug, Default)]
pub struct NostrSdkDirectoryRelayFetcher;

const MAX_IDLE_STRICT_CONNECTIONS: usize = 8;
const MAX_IDLE_PLAIN_CONNECTIONS: usize = 16;
const MAX_IDLE_PLAIN_PER_RELAY: usize = 4;
const PLAIN_CONNECTION_IDLE_TTL: Duration = Duration::from_secs(30);

struct IdlePlainConnection {
    connection: StrictConnection,
    returned_at: Instant,
}

#[derive(Clone)]
struct LookupSocketKey {
    state: Weak<Mutex<DirectoryRelayPlaneState>>,
    id: u64,
}

tokio::task_local! {
    static STRICT_LOOKUP: Option<LookupSocketKey>;
    static PLAIN_POOL: Option<Weak<Mutex<DirectoryRelayPlaneState>>>;
}

struct LookupSockets<'a> {
    plane: &'a DirectoryRelayPlane,
    id: u64,
}

impl Drop for LookupSockets<'_> {
    fn drop(&mut self) {
        let mut state = self.plane.lock_state();
        let mut idle = state.strict_lookups.remove(&self.id);
        if let Some(idle) = &mut idle {
            // Stop the sockets before a concurrent plane shutdown can miss them.
            for connection in idle.values_mut() {
                connection.client.stop_relays();
            }
        }
        drop(state);
        drop(idle);
    }
}

impl super::MarmotRelayPlane {
    /// Reuse anonymous strict-read sockets until this member lookup ends.
    /// Each read still admits its own endpoints and issues fresh queries.
    #[doc(hidden)]
    pub async fn with_member_lookup<T>(&self, lookup: impl Future<Output = T>) -> T {
        self.inner.directory.with_member_lookup(lookup).await
    }
}

/// An isolated SDK client for a directory or public read.
/// Explicit [`Self::shutdown`] awaits teardown inside the caller's task; if
/// the future is dropped early, `Drop` shuts down tracked relays synchronously
/// and spawns client shutdown as a safety net.
struct ScopedDirectoryClient {
    client: NostrSdkClient,
    finite: FiniteRequests,
    relays: Vec<nostr_sdk::prelude::Relay>,
    shut_down: bool,
    spawn_on_drop: bool,
}

impl ScopedDirectoryClient {
    fn new() -> Self {
        Self::from_builder(super::nostr_builder())
    }

    fn from_builder(builder: ClientBuilder) -> Self {
        let (builder, finite) = FiniteRequests::install(builder);
        Self {
            client: builder.build(),
            finite,
            relays: Vec::new(),
            shut_down: false,
            spawn_on_drop: true,
        }
    }

    fn from_builder_single_connection(builder: ClientBuilder) -> Self {
        let (builder, finite) = FiniteRequests::install_single_connection(builder);
        Self {
            client: builder.build(),
            finite,
            relays: Vec::new(),
            shut_down: false,
            spawn_on_drop: true,
        }
    }

    async fn shutdown(mut self) {
        let deadline = Instant::now() + RELAY_PLANE_SHUTDOWN_WAIT;
        let _ = timeout_at(deadline, self.finite.shutdown()).await;
        self.stop_relays();
        let _ = timeout_at(deadline, self.client.shutdown()).await;
        self.shut_down = true;
    }

    fn stop_relays(&mut self) {
        for relay in self.relays.drain(..) {
            relay.shutdown();
        }
    }

    /// Stop relays synchronously and disable `Drop`'s detached `runtime.spawn`
    /// fallback for clients whose shutdown is owned by a tracked task or
    /// bounded shutdown future.
    fn suppress_drop_spawn(&mut self) {
        self.stop_relays();
        self.spawn_on_drop = false;
    }
}

impl Drop for ScopedDirectoryClient {
    fn drop(&mut self) {
        if self.shut_down {
            return;
        }
        self.stop_relays();
        if !self.spawn_on_drop {
            return;
        }
        let finite = self.finite.clone();
        let client = self.client.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let deadline = Instant::now() + RELAY_PLANE_SHUTDOWN_WAIT;
                let _ = timeout_at(deadline, finite.shutdown()).await;
                let _ = timeout_at(deadline, client.shutdown()).await;
            });
        }
    }
}

impl DirectoryEventQuery {
    pub fn new(kind: u64, mut authors: Vec<String>, limit: usize) -> Self {
        authors.sort();
        authors.dedup();
        Self {
            kind,
            authors,
            limit,
            reference: None,
            since: None,
            external_inbox_auth: false,
        }
    }

    /// Use the external-signer AUTH policy for a standalone inbox inspection.
    /// Once a signature is requested, another challenge waits for the next
    /// inspection. An AUTH-hinted EOSE cannot verify this signed inbox route.
    pub fn with_external_inbox_auth(mut self) -> Self {
        self.external_inbox_auth = true;
        self
    }

    pub fn deletion_reference(
        account: &str,
        name: char,
        value: String,
        since: Option<u64>,
    ) -> Self {
        let mut query = Self::new(5, vec![account.to_owned()], 1);
        query.reference = Some((name, value));
        query.since = since;
        query
    }

    /// The authors' kind 5 deletion requests that name kind `30443` in a `k`
    /// tag, read alongside their KeyPackages. `k` is only a fetch filter: a
    /// request without it is still honoured when another lookup finds it.
    pub fn key_package_deletions(authors: Vec<String>, limit: usize) -> Self {
        let mut query = Self::new(5, authors, limit);
        query.reference = Some(('k', KIND_MARMOT_KEY_PACKAGE.to_string()));
        query
    }

    /// One author's publications in one KeyPackage slot, the `d` value of
    /// kind `30443`.
    pub fn key_package_slot(author: &str, slot: String, limit: usize) -> Self {
        Self::address(KIND_MARMOT_KEY_PACKAGE, author, slot, limit)
    }

    /// One author's publications at one address: the `d` value `d` of the
    /// addressable kind `kind`. Unlike a read of the author's whole account,
    /// a busy account cannot page the address out.
    pub fn address(kind: u64, author: &str, d: String, limit: usize) -> Self {
        let mut query = Self::new(kind, vec![author.to_owned()], limit);
        query.reference = Some(('d', d));
        query
    }

    fn validate_reference(&self) -> Result<(), String> {
        let Some((name, value)) = &self.reference else {
            return if self.since.is_none() {
                Ok(())
            } else {
                Err("invalid directory since constraint".into())
            };
        };
        if ADDRESSABLE_KINDS.contains(&self.kind) && *name == 'd' {
            return if self.authors.len() == 1 && self.since.is_none() && !value.is_empty() {
                Ok(())
            } else {
                Err("invalid address query".into())
            };
        }
        if self.kind == 5
            && *name == 'k'
            && self.since.is_none()
            && *value == KIND_MARMOT_KEY_PACKAGE.to_string()
        {
            return Ok(());
        }
        if self.kind != 5 || self.authors.len() != 1 {
            return Err("invalid deletion query scope".into());
        }
        let author = PublicKey::parse(&self.authors[0])
            .map_err(|_| "invalid query author")?
            .to_hex();
        match name {
            'e' if self.since.is_none()
                && value.len() == 64
                && value
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) =>
            {
                Ok(())
            }
            'a' if self.since.is_some() => {
                let mut parts = value.splitn(3, ':');
                if parts.next() == Some("30443")
                    && parts.next() == Some(author.as_str())
                    && parts.next().is_some_and(|slot| !slot.is_empty())
                {
                    Ok(())
                } else {
                    Err("invalid deletion coordinate".into())
                }
            }
            _ => Err("invalid deletion reference".into()),
        }
    }

    pub fn matches(&self, event: &NostrTransportEvent) -> bool {
        self.kind == event.kind
            && self.authors.contains(&event.pubkey)
            && self.since.is_none_or(|since| event.created_at >= since)
            && self.reference.as_ref().is_none_or(|(name, value)| {
                event
                    .tag_values(&name.to_string())
                    .contains(&value.as_str())
            })
    }
}

impl DirectoryFetchRequest {
    pub fn new(
        mut endpoints: Vec<TransportEndpoint>,
        mut queries: Vec<DirectoryEventQuery>,
    ) -> Result<Self, String> {
        endpoints.sort();
        endpoints.dedup();
        queries.sort();
        queries.dedup();
        if endpoints.is_empty() {
            return Err("directory fetch: no relay endpoints".to_owned());
        }
        if queries.is_empty() {
            return Err("directory fetch: no queries".to_owned());
        }
        for query in &queries {
            query.validate_reference()?;
            if query.authors.is_empty() {
                return Err("directory fetch: no query authors".to_owned());
            }
            if query.limit == 0 {
                return Err("directory fetch: query limit must be greater than zero".to_owned());
            }
        }
        Ok(Self {
            endpoints,
            queries,
            inspection_budget: None,
            verify_inbox: false,
            wait: DirectoryReadWait::Complete,
            cut_off: None,
        })
    }

    /// Classify an inbox read (kind 1059) for relay health: only a refusal the
    /// relay names (`restricted:`, `blocked:`, `payment-required:`, or an AUTH
    /// refused for one of those reasons) stays a refusal; an answer that
    /// cannot be verified (an auth-gated EOSE, an AUTH whose outcome names no
    /// policy or never completes) is [`DirectoryInspectionError::AuthenticationUnconfirmed`],
    /// and any other close [`DirectoryInspectionError::Unexplained`].
    pub fn verifying_inbox(mut self) -> Self {
        self.verify_inbox = true;
        self
    }

    /// End a strict read one second after the first relay that finished its
    /// read with records, instead of waiting out every relay's deadline. A
    /// relay still reading then is left out: the outcome is incomplete and
    /// names only the relays that finished, so what it returned can be used
    /// but proves no absence. A relay that finished with nothing starts no
    /// grace, so an empty answer still waits for the others (mdk#1813).
    pub fn settling(mut self) -> Self {
        self.wait = DirectoryReadWait::AfterRecords;
        self
    }

    /// Bound one-shot `inspect_directory_events` to at most `budget` across
    /// connect and EOSE so the collector returns any verified prefix on expiry.
    pub fn with_inspection_budget(mut self, budget: Duration) -> Self {
        self.inspection_budget = Some(budget);
        self
    }

    fn key(&self) -> DirectoryFetchKey {
        DirectoryFetchKey {
            endpoints: self.endpoints.clone(),
            queries: self.queries.clone(),
            wait: self.wait,
        }
    }
}

impl DirectoryRelayPlane {
    fn lock_state(&self) -> MutexGuard<'_, DirectoryRelayPlaneState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) async fn inspect_events(
        &self,
        request: DirectoryFetchRequest,
        signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>>,
    ) -> Result<Vec<DirectoryRelayEventRecord>, DirectoryInspectionError> {
        self.fetcher.inspect_directory_events(request, signer).await
    }

    pub fn new(fetcher: Arc<dyn DirectoryRelayFetcher>) -> Self {
        Self {
            fetcher,
            state: Arc::new(Mutex::new(DirectoryRelayPlaneState::default())),
        }
    }

    async fn with_member_lookup<T>(&self, lookup: impl Future<Output = T>) -> T {
        let sockets = {
            let mut state = self.lock_state();
            (!state.shutting_down).then(|| {
                let id = state.alloc_id();
                state.strict_lookups.insert(id, HashMap::new());
                LookupSockets { plane: self, id }
            })
        };
        let key = sockets.as_ref().map(|scope| LookupSocketKey {
            state: Arc::downgrade(&self.state),
            id: scope.id,
        });
        STRICT_LOOKUP.scope(key, lookup).await
    }

    /// Cancel all in-flight coalesced directory fetches, notify waiting
    /// callers, and join their supervisor tasks within `wait`.
    pub(crate) async fn shutdown(&self, wait: Duration) {
        let (
            plain_waiters,
            completion_waiters,
            cancels,
            handles,
            idle,
            idle_plain,
            reaper,
            mut plain_shutdowns,
        ) = {
            let mut state = self.lock_state();
            state.shutting_down = true;
            let reaper = state.plain_reaper.take();
            let plain_shutdowns = std::mem::take(&mut state.plain_shutdown_tasks);
            let mut cancels = vec![state.shutdown_cancel.clone()];
            let mut plain_waiters = Vec::new();
            for (_, entry) in state.inflight.drain() {
                cancels.push(entry.cancel);
                plain_waiters.extend(entry.waiters.into_iter().map(|(_, tx)| tx));
            }
            let mut completion_waiters = Vec::new();
            for (_, entry) in state.inflight_completion.drain() {
                cancels.push(entry.cancel);
                completion_waiters.extend(entry.waiters.into_iter().map(|(_, tx)| tx));
            }
            let handles = state
                .active_tasks
                .drain()
                .map(|(_, handle)| handle)
                .collect::<Vec<_>>();
            for connection in state
                .strict_lookups
                .values_mut()
                .flat_map(HashMap::values_mut)
            {
                connection.client.suppress_drop_spawn();
            }
            let idle = std::mem::take(&mut state.strict_lookups);
            for entry in state.idle_plain.values_mut().flat_map(VecDeque::iter_mut) {
                entry.connection.client.suppress_drop_spawn();
            }
            let idle_plain = std::mem::take(&mut state.idle_plain);
            (
                plain_waiters,
                completion_waiters,
                cancels,
                handles,
                idle,
                idle_plain,
                reaper,
                plain_shutdowns,
            )
        };
        if let Some(reaper) = reaper {
            reaper.abort();
        }
        for cancel in cancels {
            cancel.cancel();
        }
        for tx in plain_waiters {
            let _ = tx.send(Err(DIRECTORY_PLANE_SHUTTING_DOWN.to_owned()));
        }
        for tx in completion_waiters {
            let _ = tx.send(Err(DIRECTORY_PLANE_SHUTTING_DOWN.to_owned()));
        }
        let deadline = Instant::now() + wait;
        let workers = futures::future::join_all(handles.into_iter().map(|mut handle| async move {
            if timeout_at(deadline, &mut handle).await.is_err() {
                handle.abort();
                let _ = timeout(RELAY_PLANE_TASK_ABORT_WAIT, &mut handle).await;
            }
        }));
        let idle = futures::future::join_all(
            idle.into_values()
                .flat_map(|group| group.into_values())
                .chain(
                    idle_plain
                        .into_values()
                        .flat_map(|queue| queue.into_iter().map(|entry| entry.connection)),
                )
                .map(|connection| connection.client.shutdown()),
        );
        let plain_shutdown_drain = async move {
            if timeout_at(deadline, async {
                while plain_shutdowns.join_next().await.is_some() {}
            })
            .await
            .is_err()
            {
                plain_shutdowns.abort_all();
                let _ = timeout(RELAY_PLANE_TASK_ABORT_WAIT, async {
                    while plain_shutdowns.join_next().await.is_some() {}
                })
                .await;
            }
        };
        let _ = tokio::join!(workers, timeout_at(deadline, idle), plain_shutdown_drain);
    }

    async fn coalesce_fetch<M, F, Fut, S>(
        &self,
        request: DirectoryFetchRequest,
        run_fetch: F,
        is_complete: S,
    ) -> Result<M::Output, String>
    where
        M: CoalescedMap,
        F: FnOnce(Arc<dyn DirectoryRelayFetcher>, DirectoryFetchRequest, CancellationToken) -> Fut
            + Send
            + 'static,
        Fut: Future<Output = Result<M::Output, String>> + Send + 'static,
        S: FnOnce(&Result<M::Output, String>) -> bool + Send + 'static,
    {
        let key = request.key();
        let (tx, rx) = oneshot::channel();
        let (entry_id, waiter_id) = {
            let mut state = self.lock_state();
            if state.shutting_down {
                return Err(DIRECTORY_PLANE_SHUTTING_DOWN.to_owned());
            }
            let waiter_id = state.alloc_id();
            if let Some(entry) = M::map(&mut state).get_mut(&key) {
                let entry_id = entry.id;
                entry.waiters.push((waiter_id, tx));
                state.coalesced_waiters += 1;
                (entry_id, waiter_id)
            } else {
                let entry_id = state.alloc_id();
                let cancel = CancellationToken::new();
                M::map(&mut state).insert(
                    key.clone(),
                    InflightFetch {
                        id: entry_id,
                        cancel: cancel.clone(),
                        waiters: vec![(waiter_id, tx)],
                    },
                );
                let fetcher = self.fetcher.clone();
                let state_arc = self.state.clone();
                let task_key = key.clone();
                let supervisor_cancel = cancel.clone();
                let handle = tokio::spawn(async move {
                    // Run the fetch directly inside the single supervisor task
                    // with `catch_unwind` so panics still clear the coalescing
                    // key and aborting this handle during plane shutdown
                    // drops the fetch future directly without detaching a child.
                    let fetch =
                        AssertUnwindSafe(run_fetch(fetcher, request, cancel)).catch_unwind();
                    let result = tokio::select! {
                        biased;
                        joined = fetch => match joined {
                            Ok(result) => Some(result),
                            Err(_) => Some(Err("directory fetch task failed".to_owned())),
                        },
                        () = async {
                            supervisor_cancel.cancelled().await;
                            tokio::time::sleep(RELAY_PLANE_SHUTDOWN_WAIT).await;
                        } => None,
                    };
                    let waiters = {
                        let mut state = state_arc
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        state.active_tasks.remove(&entry_id);
                        let matches_entry = M::map(&mut state)
                            .get(&task_key)
                            .is_some_and(|entry| entry.id == entry_id);
                        if matches_entry {
                            let entry = M::map(&mut state).remove(&task_key);
                            if let Some(ref outcome) = result {
                                if is_complete(outcome) {
                                    state.completed_fetches += 1;
                                } else {
                                    state.failed_fetches += 1;
                                }
                            }
                            entry.map(|entry| entry.waiters).unwrap_or_default()
                        } else {
                            Vec::new()
                        }
                    };
                    if let Some(result) = result {
                        for (_, waiter) in waiters {
                            let _ = waiter.send(result.clone());
                        }
                    }
                });
                state.active_tasks.insert(entry_id, handle);
                (entry_id, waiter_id)
            }
        };

        let mut guard = CoalescedWaiterGuard::<M> {
            state: self.state.clone(),
            key,
            entry_id,
            waiter_id,
            armed: true,
            _map: PhantomData,
        };
        let result = rx
            .await
            .map_err(|_| "directory fetch owner dropped before completing".to_owned())?;
        guard.disarm();
        result
    }

    pub(crate) async fn fetch_events(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        let pool = Some(Arc::downgrade(&self.state));
        self.coalesce_fetch::<PlainFetchMap, _, _, _>(
            request,
            |fetcher, request, cancel| async move {
                PLAIN_POOL
                    .scope(
                        pool,
                        fetcher.fetch_directory_events_cancellable(request, cancel),
                    )
                    .await
            },
            Result::is_ok,
        )
        .await
    }

    pub(crate) async fn fetch_events_with_completion(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<DirectoryFetchOutcome, String> {
        let key = STRICT_LOOKUP
            .try_with(|key| {
                key.as_ref()
                    .filter(|key| key.state.as_ptr() == Arc::as_ptr(&self.state))
                    .cloned()
            })
            .unwrap_or_default();
        if request.cut_off.is_some() {
            // Run cut-off-bounded reads inline so the collector returns any
            // partial outcome synchronously at the stage cut-off without
            // racing a spawned supervisor task or coalescing different
            // callers' deadlines.
            let cancel = {
                let state = self.lock_state();
                if state.shutting_down {
                    return Err(DIRECTORY_PLANE_SHUTTING_DOWN.to_owned());
                }
                state.shutdown_cancel.child_token()
            };
            let fetcher = Arc::clone(&self.fetcher);
            let result = STRICT_LOOKUP
                .scope(key, async move {
                    fetcher
                        .fetch_directory_events_with_completion_cancellable(request, cancel)
                        .await
                })
                .await;
            let mut state = self.lock_state();
            let result = if state.shutting_down
                && matches!(&result, Err(err) if err == DIRECTORY_FETCH_CANCELLED)
            {
                Err(DIRECTORY_PLANE_SHUTTING_DOWN.to_owned())
            } else {
                result
            };
            if matches!(&result, Ok(outcome) if outcome.complete) {
                state.completed_fetches += 1;
            } else {
                state.failed_fetches += 1;
            }
            return result;
        }
        self.coalesce_fetch::<CompletionFetchMap, _, _, _>(
            request,
            |fetcher, request, cancel| async move {
                STRICT_LOOKUP
                    .scope(
                        key,
                        fetcher.fetch_directory_events_with_completion_cancellable(request, cancel),
                    )
                    .await
            },
            |result| matches!(result, Ok(outcome) if outcome.complete),
        )
        .await
    }

    pub(crate) async fn stats(&self) -> DirectoryRelayStats {
        let state = self.lock_state();
        DirectoryRelayStats {
            inflight_fetches: state.inflight.len() + state.inflight_completion.len(),
            active_subscriptions: state
                .active_subscriptions
                .keys()
                .filter(|id| {
                    !state.pending_rebuild.contains(*id)
                        && state.active_endpoints.iter().any(|endpoint| {
                            !state
                                .auth_required
                                .contains(&((*id).clone(), endpoint.clone()))
                        })
                })
                .count(),
            auth_required_routes: state.auth_required.len(),
            completed_fetches: state.completed_fetches,
            coalesced_waiters: state.coalesced_waiters,
            failed_fetches: state.failed_fetches,
            completed_subscription_syncs: state.completed_subscription_syncs,
            subscriptions_created: state.subscriptions_created,
            subscriptions_removed: state.subscriptions_removed,
        }
    }

    pub(crate) async fn subscription_diff(
        &self,
        desired_ids: &HashSet<String>,
    ) -> (HashSet<String>, HashSet<String>) {
        let state = self.lock_state();
        let active_ids = state
            .active_subscriptions
            .keys()
            .cloned()
            .collect::<HashSet<_>>();
        let to_add = desired_ids
            .difference(&active_ids)
            .cloned()
            .chain(desired_ids.intersection(&state.pending_rebuild).cloned())
            .collect::<HashSet<_>>();
        let to_remove = active_ids
            .difference(desired_ids)
            .cloned()
            .collect::<HashSet<_>>();
        (to_add, to_remove)
    }

    pub(crate) async fn set_subscription_endpoints(&self, endpoints: &[RelayUrl]) -> bool {
        let mut state = self.lock_state();
        let next = endpoints.iter().map(ToString::to_string).collect();
        let changed = !state.active_subscriptions.is_empty() && state.active_endpoints != next;
        state.active_endpoints = next;
        let active_endpoints = state.active_endpoints.clone();
        state
            .auth_required
            .retain(|(_, endpoint)| active_endpoints.contains(endpoint));
        changed
    }

    pub(crate) async fn clear_auth_required(&self, subscription_id: &str) {
        self.lock_state()
            .auth_required
            .retain(|(id, _)| id != subscription_id);
    }

    pub(crate) async fn mark_rebuild_pending(&self, ids: &HashSet<String>) {
        self.lock_state()
            .pending_rebuild
            .extend(ids.iter().cloned());
    }

    pub(crate) async fn mark_subscription_installed(&self, subscription_id: &str) {
        self.lock_state().pending_rebuild.remove(subscription_id);
    }

    pub(crate) async fn mark_auth_required(&self, subscription_id: &str, endpoint: &str) -> bool {
        let mut state = self.lock_state();
        if !state.active_endpoints.contains(endpoint)
            || !state.active_subscriptions.contains_key(subscription_id)
        {
            return false;
        }
        state
            .auth_required
            .insert((subscription_id.to_owned(), endpoint.to_owned()))
    }

    /// Record the validation filter before issuing the SDK subscription so an
    /// immediate EVENT cannot race ahead of local admission. A failed subscribe
    /// restores the previous filter or removes a newly created one.
    pub(crate) async fn record_subscription_filter(
        &self,
        subscription_id: String,
        filter: DirectorySubscriptionFilter,
    ) -> Option<DirectorySubscriptionFilter> {
        let mut state = self.lock_state();
        let previous = state.active_subscriptions.insert(subscription_id, filter);
        if previous.is_none() {
            state.subscriptions_created += 1;
        }
        previous
    }

    pub(crate) async fn restore_failed_subscription_filter(
        &self,
        subscription_id: &str,
        previous: Option<DirectorySubscriptionFilter>,
    ) {
        let mut state = self.lock_state();
        if let Some(previous) = previous {
            state
                .active_subscriptions
                .insert(subscription_id.to_owned(), previous);
        } else if state.active_subscriptions.remove(subscription_id).is_some() {
            state.subscriptions_created -= 1;
        }
    }

    /// Complete a subscription sync whose newly created filters were already
    /// recorded as their SDK subscriptions succeeded.
    pub(crate) async fn complete_subscription_sync(
        &self,
        desired: HashMap<String, DirectorySubscriptionFilter>,
        subscriptions_created: usize,
    ) -> Result<DirectorySubscriptionSyncSummary, String> {
        Ok(self
            .lock_state()
            .finish_subscription_sync(desired, subscriptions_created))
    }

    /// Replace the active directory subscriptions with the supplied
    /// `(subscription_id, filter)` plan, returning the lifecycle summary.
    ///
    /// The filters are what [`Self::accepts_live_event`] later checks live SDK
    /// notifications against, so a subscription that is no longer in the plan
    /// can no longer admit events into the directory cache.
    pub(crate) async fn replace_subscriptions(
        &self,
        desired: HashMap<String, DirectorySubscriptionFilter>,
    ) -> Result<DirectorySubscriptionSyncSummary, String> {
        let mut state = self.lock_state();
        let created = desired
            .keys()
            .filter(|id| !state.active_subscriptions.contains_key(*id))
            .count();
        state.subscriptions_created += created;
        Ok(state.finish_subscription_sync(desired, created))
    }

    /// Decide whether a live SDK relay event may be forwarded into the
    /// directory cache.
    ///
    /// Only events whose `subscription_id` is still an active directory
    /// subscription, and whose author and kind match that subscription's
    /// issued filter, are accepted. An unknown/stale subscription id, an author
    /// the subscription never requested, or a kind outside its filter is
    /// rejected so a malicious or buggy relay cannot inject unsolicited
    /// directory-shaped events into the persistent search graph
    /// (mdk#709).
    #[cfg(test)]
    pub(crate) async fn accepts_live_event(
        &self,
        subscription_id: &str,
        author: &str,
        kind: u64,
    ) -> bool {
        self.lock_state()
            .active_subscriptions
            .get(subscription_id)
            .is_some_and(|filter| filter.accepts(author, kind))
    }

    pub(crate) async fn accepts_live_nostr_event_from(
        &self,
        subscription_id: &str,
        endpoint: &str,
        event: &Event,
    ) -> bool {
        let state = self.lock_state();
        // Pending rebuild means coverage is unknown and a retry is still owed.
        // A signed, filter-matching EVENT can arrive before SDK subscribe
        // returns; retain that positive observation without claiming coverage.
        state.active_endpoints.contains(endpoint)
            && state
                .active_subscriptions
                .get(subscription_id)
                .is_some_and(|filter| filter.accepts_nostr_event(event))
            && !state
                .auth_required
                .contains(&(subscription_id.to_owned(), endpoint.to_owned()))
    }
}

// Public directory reads have no account signer. An optional NIP-42
// challenge must not trigger a failed authentication attempt that
// closes the SDK's active fetch before its events arrive.
pub(super) fn anonymous_directory_client() -> NostrSdkClient {
    super::nostr_builder().build()
}

impl NostrSdkDirectoryRelayFetcher {
    /// A stateless fetcher that creates and shuts down an isolated anonymous
    /// finite-request client per read.
    pub fn standalone() -> Self {
        Self
    }
}

impl ScopedDirectoryClient {
    /// Each of `relay_urls`' finite reply to `filters`, in order; `None` for
    /// a relay missing from the pool. A relay's every EVENT frame would count
    /// toward an item cap, matching or not, so none is set: one relay that
    /// ignores the filter cannot crowd out the events asked for. The relays
    /// share one byte budget for the events they keep, however their replies
    /// divide it, and the deadline bounds them. Frames not yet read are
    /// bounded per relay request, as for every finite request: its queue holds
    /// at most that budget plus one frame and drains as it is read, so with
    /// the batch its collector is reading, at most twice that is held.
    async fn fetch_each(
        &self,
        relay_urls: &[RelayUrl],
        filters: &[Filter],
        cancel: &CancellationToken,
    ) -> Vec<Option<FiniteReply>> {
        let limits = FiniteLimits {
            max_items: usize::MAX,
            max_event_bytes: DIRECTORY_REPLY_MAX_BYTES,
            timeout: DIRECTORY_RELAY_FETCH_WAIT,
        };
        let finite = &self.finite.sharing(DIRECTORY_REPLY_MAX_BYTES);
        futures::future::join_all(relay_urls.iter().map(|url| async move {
            let relay = self.client.relay(url.clone()).await.ok().flatten()?;
            Some(finite.fetch(&relay, filters.to_vec(), limits, cancel).await)
        }))
        .await
    }
}

fn validated_directory_event(
    event: &Event,
    query: &DirectoryEventQuery,
) -> Option<NostrTransportEvent> {
    if event.verify().is_err() {
        return None;
    }
    let event = NostrTransportEvent::from_nostr_event(event).ok()?;
    query.matches(&event).then_some(event)
}

/// Shared wire-filter construction, including the inbox inspection probe.
fn directory_query_filter(query: &DirectoryEventQuery, recipient: bool) -> Result<Filter, String> {
    query.validate_reference()?;
    let kind = u16::try_from(query.kind)
        .map(Kind::from)
        .map_err(|_| "unsupported Nostr kind")?;
    let keys = query
        .authors
        .iter()
        .map(|author| PublicKey::parse(author).map_err(|_| "invalid query author"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut filter = if recipient {
        Filter::new().pubkeys(keys)
    } else {
        Filter::new().authors(keys)
    }
    .kind(kind)
    .limit(query.limit);
    if let Some((name, value)) = &query.reference {
        filter = filter.custom_tag(
            SingleLetterTag::from_char(*name).map_err(|_| "invalid reference tag")?,
            value.clone(),
        );
    }
    if let Some(since) = query.since {
        filter = filter.since(Timestamp::from_secs(since));
    }
    Ok(filter)
}

impl ScopedDirectoryClient {
    /// Add and connect `relay_urls`, returning those that connected within
    /// the connect wait. Relays that did not connect are removed again.
    async fn connect_relays(
        &mut self,
        relay_urls: Vec<RelayUrl>,
        cancel: &CancellationToken,
    ) -> Result<Vec<RelayUrl>, String> {
        if cancel.is_cancelled() {
            return Err(DIRECTORY_FETCH_CANCELLED.to_owned());
        }
        let mut connect_candidates = Vec::new();
        let mut added = vec![false; relay_urls.len()];
        let mut add_failure_count = 0usize;
        for (index, relay_url) in relay_urls.iter().cloned().enumerate() {
            if self.client.add_relay(relay_url.clone()).await.is_ok() {
                added[index] = true;
                if let Ok(Some(relay)) = self.client.relay(relay_url.clone()).await {
                    self.relays.push(relay);
                }
                connect_candidates.push((index, relay_url));
            } else {
                add_failure_count += 1;
            }
        }
        let mut connects = JoinSet::new();
        for (index, relay_url) in connect_candidates {
            let client = self.client.clone();
            connects.spawn(async move {
                let outcome = match timeout(
                    DIRECTORY_RELAY_CONNECT_WAIT,
                    client.connect_relay(relay_url),
                )
                .await
                {
                    Ok(Ok(())) => DirectoryRelayConnectOutcome::Connected,
                    Ok(Err(_)) => DirectoryRelayConnectOutcome::Failed,
                    Err(_) => DirectoryRelayConnectOutcome::TimedOut,
                };
                (index, outcome)
            });
        }
        let mut connected = vec![false; relay_urls.len()];
        let mut connect_timeout_count = 0usize;
        let mut connect_failure_count = 0usize;
        let mut task_failure_count = 0usize;
        loop {
            let next = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    connects.abort_all();
                    while connects.join_next().await.is_some() {}
                    return Err(DIRECTORY_FETCH_CANCELLED.to_owned());
                }
                next = connects.join_next() => next,
            };
            let Some(result) = next else {
                break;
            };
            match result {
                Ok((index, DirectoryRelayConnectOutcome::Connected)) => connected[index] = true,
                Ok((_index, DirectoryRelayConnectOutcome::TimedOut)) => {
                    connect_timeout_count += 1;
                }
                Ok((_index, DirectoryRelayConnectOutcome::Failed)) => {
                    connect_failure_count += 1;
                }
                Err(_) => task_failure_count += 1,
            }
        }
        // A task that panics or is cancelled never flips its index to
        // connected, so this also removes relays from failed JoinSet tasks.
        for (index, relay_url) in relay_urls.iter().cloned().enumerate() {
            if added[index] && !connected[index] {
                let _ = self.client.remove_relay(relay_url).await;
            }
        }
        let relay_urls = relay_urls
            .into_iter()
            .zip(connected)
            .filter_map(|(relay_url, connected)| connected.then_some(relay_url))
            .collect::<Vec<_>>();
        if relay_urls.is_empty() {
            return Err(format!(
                "connect relays failed: add_failures={add_failure_count}, connect_timeouts={connect_timeout_count}, connect_failures={connect_failure_count}, task_failures={task_failure_count}"
            ));
        }
        Ok(relay_urls)
    }
}

/// Verified events from one public-event read, whether every requested relay
/// connected and reached its end of stored events, and which relays sent each
/// event.
pub struct PublicEventFetch {
    pub events: Vec<Event>,
    pub complete: bool,
    /// The relays that sent each verified event, by event id, in their parsed
    /// relay-URL spelling. A relay that sent only a copy failing signature
    /// verification is not listed.
    pub sources: HashMap<EventId, Vec<TransportEndpoint>>,
}

impl PublicEventFetch {
    /// The relays that sent `id`, or none for an event this read did not
    /// return.
    pub fn sources_of(&self, id: &EventId) -> &[TransportEndpoint] {
        self.sources.get(id).map_or(&[], Vec::as_slice)
    }
}

/// One bounded, anonymous read of public events matching `filters`.
///
/// Uses an isolated owned client so hint relays never join a long-lived pool
/// (unlike plane-managed [`DirectoryRelayFetcher::fetch_directory_events`]
/// reads, which may reuse short-lived idle sockets for up to 30 s). Each
/// relay's reply is its own finite request, verified as it arrives, so the
/// relay behind each copy is known and a relay's forged copy can neither
/// displace a genuine copy from another relay nor count toward `max_events`;
/// callers still match every event against the reference they asked for.
///
/// It returns at most `max_events` distinct events, the newest first. A read
/// with more than that, or a relay that did not connect, did not reach its end
/// of stored events or said it has more, is incomplete; one relay's failure
/// does not stop the others.
pub async fn fetch_public_events(
    endpoints: &[TransportEndpoint],
    filters: Vec<Filter>,
    max_events: usize,
) -> Result<PublicEventFetch, String> {
    let mut owned = ScopedDirectoryClient::new();
    let cancel = CancellationToken::new();
    let result = async {
        let requested = parsed_directory_relay_urls(endpoints)?;
        let requested_count = requested.len();
        let relay_urls = owned.connect_relays(requested, &cancel).await?;
        let replies = owned.fetch_each(&relay_urls, &filters, &cancel).await;
        let mut complete = relay_urls.len() == requested_count;
        let mut events = BTreeSet::new();
        let mut sources: HashMap<EventId, Vec<TransportEndpoint>> = HashMap::new();
        for (url, reply) in relay_urls.iter().zip(replies) {
            let Some(reply) = reply else {
                complete = false;
                continue;
            };
            // NIP-67 `more` or `auth`: the relay cut its own answer short, or
            // holds events back until the client authenticates.
            complete &= reply.end == FiniteEnd::Eose && !reply.more && !reply.auth;
            for event in reply.events {
                let from = sources.entry(event.id).or_default();
                let relay = TransportEndpoint(url.to_string());
                if !from.contains(&relay) {
                    from.push(relay);
                }
                events.insert(event);
            }
        }
        if events.len() > max_events {
            complete = false;
            events = events.into_iter().take(max_events).collect();
            let kept = events.iter().map(|event| event.id).collect::<HashSet<_>>();
            sources.retain(|id, _| kept.contains(id));
        }
        Ok(PublicEventFetch {
            events: events.into_iter().collect(),
            complete,
            sources,
        })
    }
    .await;
    owned.shutdown().await;
    result
}

const SIGNATURE_IDLE: u8 = 0;
const SIGNATURE_PENDING: u8 = 1;
const SIGNATURE_SIGNED: u8 = 2;
const SIGNATURE_FAILED: u8 = 3;

#[derive(Debug)]
struct InspectionAuthenticator {
    signer: SignerAuthenticator<SdkSigner>,
    signing: Arc<AtomicU8>,
    single_signature: bool,
    /// The AUTH events it signed, so a relay's reply is matched to them.
    signed: Arc<std::sync::Mutex<Vec<EventId>>>,
}

impl Authenticator for InspectionAuthenticator {
    fn make_auth_event<'a>(
        &'a self,
        relay_url: &'a RelayUrl,
        challenge: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Event, nostr_sdk::prelude::Error>> + Send + 'a>> {
        Box::pin(async move {
            struct PendingSignature<'a> {
                state: &'a AtomicU8,
                cancelled: u8,
            }
            impl Drop for PendingSignature<'_> {
                fn drop(&mut self) {
                    let _ = self.state.compare_exchange(
                        SIGNATURE_PENDING,
                        self.cancelled,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
            }

            if self.single_signature {
                if self
                    .signing
                    .compare_exchange(
                        SIGNATURE_IDLE,
                        SIGNATURE_PENDING,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_err()
                {
                    return Err(nostr_sdk::prelude::Error::other(
                        "inbox inspection already requested an AUTH signature",
                    ));
                }
            } else {
                self.signing.store(SIGNATURE_PENDING, Ordering::Relaxed);
            }
            let _pending = PendingSignature {
                state: &self.signing,
                cancelled: if self.single_signature {
                    SIGNATURE_FAILED
                } else {
                    SIGNATURE_IDLE
                },
            };
            let result = self.signer.make_auth_event(relay_url, challenge).await;
            let state = if let Ok(event) = &result
                && nostr::nips::nip42::is_valid_auth_event(event, relay_url, challenge)
            {
                self.signed
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(event.id);
                SIGNATURE_SIGNED
            } else {
                SIGNATURE_FAILED
            };
            self.signing.store(state, Ordering::Relaxed);
            result
        })
    }
}

#[async_trait]
impl DirectoryRelayFetcher for NostrSdkDirectoryRelayFetcher {
    async fn inspect_directory_events(
        &self,
        request: DirectoryFetchRequest,
        signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>>,
    ) -> Result<Vec<DirectoryRelayEventRecord>, DirectoryInspectionError> {
        use DirectoryInspectionError::*;
        // The signer belongs to this request only, never to a shared mutable
        // directory client that could authenticate as another account.
        let signing = Arc::new(AtomicU8::new(SIGNATURE_IDLE));
        let auth_signed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let signed = signer.is_some();
        let external_inbox_auth = signed
            && !request.verify_inbox
            && matches!(request.queries.as_slice(), [query] if query.kind == 1059 && query.external_inbox_auth);
        let builder = match signer {
            Some(signer) => super::nostr_builder().authenticator(InspectionAuthenticator {
                signer: SignerAuthenticator::new(SdkSigner(signer)),
                signing: signing.clone(),
                single_signature: external_inbox_auth,
                signed: auth_signed.clone(),
            }),
            None => super::nostr_builder(),
        };
        let mut scoped = ScopedDirectoryClient::from_builder(builder);
        let client = scoped.client.clone();
        let finite = scoped.finite.clone();
        let urls = parsed_directory_relay_urls(&request.endpoints).map_err(|_| InvalidRequest)?;
        if urls.len() != 1 {
            return Err(InvalidRequest);
        }
        let url = urls[0].clone();
        client
            .add_relay(url.clone())
            .await
            .map_err(|_| Unreachable)?;
        let relay = client
            .relay(url.clone())
            .await
            .map_err(|_| Unreachable)?
            .ok_or(Unreachable)?;
        scoped.relays.push(relay.clone());
        // Relay health reads the relay's own answers to the signer's AUTH,
        // watched from before the dial too.
        let mut auth_replies = relay.notifications().with_gaps();
        // Watched before the dial, so an authentication a challenge on
        // connect starts is seen however early it ends. Opt into the short
        // challenge grace so a bare `auth-required:` CLOSED with no AUTH
        // challenge ends as `AuthenticationRequired` rather than waiting out
        // the whole EOSE window (mdk#3724). One retry per inspection: the watch
        // goes with it.
        let mut auth = finite
            .watch_auth(&relay)
            .map(|watch| watch.with_challenge_wait(transport_nostr_adapter::AUTH_CHALLENGE_WAIT));
        // `connect_relay` only queues the dial. Await the handshake, so the
        // EOSE window below is the relay's answer time alone.
        let started = tokio::time::Instant::now();
        let overall_deadline = request.inspection_budget.map(|budget| started + budget);
        let connect_wait = match overall_deadline {
            Some(overall) => {
                DIRECTORY_RELAY_CONNECT_WAIT.min(overall.saturating_duration_since(started))
            }
            None => DIRECTORY_RELAY_CONNECT_WAIT,
        };
        if connect_wait.is_zero() {
            return Err(TimedOut);
        }
        match timeout(
            connect_wait,
            client.try_connect_relay(url.clone()).timeout(connect_wait),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) if error.kind() == nostr_sdk::prelude::ErrorKind::Timeout => {
                return Err(TimedOut);
            }
            Ok(Err(_)) => return Err(Unreachable),
            Err(_) => return Err(TimedOut),
        }
        let eose_deadline = tokio::time::Instant::now() + DIRECTORY_INSPECTION_EOSE_WAIT;
        let deadline = match overall_deadline {
            Some(overall) => eose_deadline.min(overall),
            None => eose_deadline,
        };
        let cancel = CancellationToken::new();
        let mut records = Vec::new();
        for query in request.queries {
            let filter =
                directory_query_filter(&query, query.kind == 1059).map_err(|_| InvalidRequest)?;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(DirectoryInspectionError::partial(records, TimedOut));
            }
            // A successful empty read can hide a CLOSED terminal; the finite
            // reply keeps its wire reason. With a signer, a relay that
            // requires NIP-42 is asked once more after the SDK authenticates,
            // whether or not its reason is wrapped (mdk#3439).
            let limits = FiniteLimits {
                max_items: query.limit.saturating_add(1).max(1),
                max_event_bytes: DIRECTORY_REPLY_MAX_BYTES,
                timeout: remaining,
            };
            let auth_watch_available = auth.is_some();
            let result = finite
                .fetch_watching(&relay, vec![filter], limits, &cancel, &mut auth)
                .await;
            let waited_for_auth = auth_watch_available && auth.is_none();
            let preserve_partial = matches!(query.kind, 10002 | 10050);
            let collect_verified = |target: &mut Vec<DirectoryRelayEventRecord>| {
                if query.kind == 1059 {
                    return;
                }
                for event in &result.events {
                    if let Some(event) = validated_directory_event(event, &query) {
                        target.push(DirectoryRelayEventRecord {
                            endpoints: request.endpoints.clone(),
                            event,
                        });
                    }
                }
            };
            if request.verify_inbox {
                let evidence = signed.then(|| auth_evidence(&mut auth_replies, &auth_signed));
                let answer = verified_inbox_answer(
                    &result,
                    evidence,
                    signing.load(Ordering::Relaxed) == SIGNATURE_PENDING,
                );
                return match answer {
                    Err(cause) if preserve_partial => {
                        collect_verified(&mut records);
                        Err(DirectoryInspectionError::partial(records, cause))
                    }
                    other => other,
                };
            }
            match &result.end {
                FiniteEnd::Eose if !result.auth && !result.more => {
                    collect_verified(&mut records);
                }
                end => {
                    // NIP-67 `auth`: `FiniteRequests` already retried once after
                    // authenticating when a signer was available; a persistent
                    // `auth` hint means the relay still withholds events behind
                    // authentication. NIP-67 `more`: the relay cut its answer.
                    // Legacy inbox probes use EOSE for reachability. An
                    // external-signer probe must see the auth gate clear.
                    let use_auth_evidence = match end {
                        FiniteEnd::Eose => external_inbox_auth && waited_for_auth && result.auth,
                        FiniteEnd::Closed(reason) => {
                            waited_for_auth
                                && directory_closed_reason(reason) == AuthenticationRequired
                        }
                        // A relay can challenge on connect and then leave the
                        // inbox request unanswered. The finite read never takes
                        // its watch in that case, but still has AUTH evidence.
                        FiniteEnd::TimedOut => auth_watch_available,
                        _ => false,
                    };
                    let signing_state = signing.load(Ordering::Relaxed);
                    if query.kind == 1059 && use_auth_evidence && !result.retried {
                        match signing_state {
                            SIGNATURE_PENDING => return Err(AuthenticationTimedOut),
                            SIGNATURE_FAILED => return Err(AuthenticationSignerFailed),
                            _ => {}
                        }
                        let evidence = auth_evidence(&mut auth_replies, &auth_signed);
                        match evidence.reply {
                            AuthReply::Refused => return Err(AuthenticationRejected),
                            AuthReply::RateLimited => return Err(RateLimited),
                            _ => {}
                        }
                    }
                    let cause = match end {
                        FiniteEnd::Eose
                            if result.auth && (query.kind != 1059 || external_inbox_auth) =>
                        {
                            AuthenticationRequired
                        }
                        FiniteEnd::Eose if result.more && query.kind != 1059 => Incomplete,
                        FiniteEnd::Eose => continue,
                        FiniteEnd::Closed(reason) => directory_closed_reason(reason),
                        FiniteEnd::TimedOut if signing_state == SIGNATURE_PENDING => {
                            AuthenticationTimedOut
                        }
                        FiniteEnd::TimedOut => TimedOut,
                        FiniteEnd::ItemLimit | FiniteEnd::ByteLimit if query.kind == 1059 => {
                            Incomplete
                        }
                        FiniteEnd::ItemLimit | FiniteEnd::ByteLimit => Restricted,
                        FiniteEnd::Busy => LocalBusy,
                        _ => Unreachable,
                    };
                    if preserve_partial {
                        collect_verified(&mut records);
                        return Err(DirectoryInspectionError::partial(records, cause));
                    }
                    return Err(cause);
                }
            }
        }
        Ok(records)
    }

    async fn fetch_directory_events(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        self.fetch_directory_events_cancellable(request, CancellationToken::new())
            .await
    }

    async fn fetch_directory_events_cancellable(
        &self,
        request: DirectoryFetchRequest,
        cancel: CancellationToken,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        let pool = PLAIN_POOL
            .try_with(|state| state.as_ref().and_then(Weak::upgrade))
            .ok()
            .flatten();
        fetch_plain_directory_events(pool, request, cancel).await
    }

    async fn fetch_directory_events_with_completion(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<DirectoryFetchOutcome, String> {
        self.fetch_directory_events_with_completion_cancellable(request, CancellationToken::new())
            .await
    }

    async fn fetch_directory_events_with_completion_cancellable(
        &self,
        request: DirectoryFetchRequest,
        cancel: CancellationToken,
    ) -> Result<DirectoryFetchOutcome, String> {
        if cancel.is_cancelled() {
            return Err(DIRECTORY_FETCH_CANCELLED.to_owned());
        }
        let relay_urls = parsed_directory_relay_urls(&request.endpoints)?;
        // Discovered targets never enter the long-lived client pool.
        let key = STRICT_LOOKUP.try_with(Clone::clone).unwrap_or_default();
        // Give the endpoint collectors the deadline so a relay that sent
        // records without ending its reply does not lose the verified prefix.
        let brief_deadline = (request.wait == DirectoryReadWait::Brief)
            .then(|| Instant::now() + DIRECTORY_SETTLE_GRACE);
        let endpoint_deadline = match (brief_deadline, request.cut_off) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let mut tasks = JoinSet::new();
        for relay_url in relay_urls.iter().cloned() {
            let queries = request.queries.clone();
            let task_cancel = cancel.clone();
            let key = key.clone();
            tasks.spawn(async move {
                let outcome = strict_fetch_endpoint(
                    relay_url.clone(),
                    queries,
                    task_cancel,
                    key,
                    endpoint_deadline,
                )
                .await;
                (relay_url, outcome)
            });
        }

        let mut outcome = DirectoryFetchOutcome {
            complete: true,
            ..DirectoryFetchOutcome::default()
        };
        let mut finished_urls = HashSet::with_capacity(relay_urls.len());
        let mut settle_by = request.cut_off;
        let mut grace_armed = false;
        loop {
            let joined = match settle_by {
                Some(settle_by) => match timeout_at(settle_by, tasks.join_next()).await {
                    Ok(joined) => joined,
                    Err(_) => {
                        // Aborting a relay's task drops its client, which
                        // stops its socket (`ScopedDirectoryClient`'s drop).
                        tasks.abort_all();
                        outcome.complete = false;
                        for relay_url in &relay_urls {
                            if !finished_urls.contains(relay_url) {
                                outcome
                                    .stalled_endpoints
                                    .push(TransportEndpoint(relay_url.to_string()));
                            }
                        }
                        break;
                    }
                },
                None => tasks.join_next().await,
            };
            let Some(result) = joined else {
                break;
            };
            match result {
                Ok((relay_url, endpoint)) => {
                    finished_urls.insert(relay_url);
                    if request.wait == DirectoryReadWait::AfterRecords
                        && !grace_armed
                        && endpoint.complete
                        && !endpoint.records.is_empty()
                    {
                        grace_armed = true;
                        let grace = Instant::now() + DIRECTORY_SETTLE_GRACE;
                        settle_by = Some(settle_by.map_or(grace, |current| current.min(grace)));
                    }
                    outcome.complete &= endpoint.complete;
                    outcome.records.extend(endpoint.records);
                    outcome
                        .complete_endpoints
                        .extend(endpoint.complete_endpoints);
                    outcome.stalled_endpoints.extend(endpoint.stalled_endpoints);
                }
                Err(_) => return Err("directory relay fetch task failed".to_owned()),
            }
        }
        if cancel.is_cancelled() {
            return Err(DIRECTORY_FETCH_CANCELLED.to_owned());
        }
        if relay_urls.is_empty() {
            outcome.complete = false;
        }
        Ok(outcome)
    }
}

/// What the signer's AUTH met, from the relay's messages read so far.
struct AuthEvidence {
    /// The relay sent an AUTH challenge.
    challenged: bool,
    /// What it answered the latest AUTH this read signed.
    reply: AuthReply,
}

enum AuthReply {
    /// No reply to an AUTH this read signed was read, or the notifications
    /// that could hold one were dropped.
    Unread,
    Accepted,
    /// Refused for a policy reason it names: `restricted:`, `blocked:` or
    /// `payment-required:`.
    Refused,
    /// Refused as `rate-limited:` (behind one `error:` wrapper or none).
    RateLimited,
    /// Refused for a reason that names no policy.
    Unexplained,
}

/// The relay's challenges and its latest reply to an AUTH in `signed` among
/// the messages already buffered: the SDK reports an authentication's end
/// after its OK, and an OK for any other event is not this AUTH's answer.
fn auth_evidence<Gap>(
    replies: &mut (
             impl futures::Stream<Item = Result<nostr_sdk::prelude::RelayNotification, Gap>> + Unpin
         ),
    signed: &std::sync::Mutex<Vec<EventId>>,
) -> AuthEvidence {
    use futures::FutureExt;
    use nostr_sdk::prelude::RelayNotification;
    let signed = signed
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let (mut challenged, mut dropped, mut reply) = (false, false, AuthReply::Unread);
    while let Some(Some(notification)) = replies.next().now_or_never() {
        let Ok(notification) = notification else {
            dropped = true;
            continue;
        };
        let RelayNotification::Message { message } = notification else {
            continue;
        };
        match *message {
            RelayMessage::Auth { .. } => challenged = true,
            RelayMessage::Ok {
                event_id,
                status,
                message,
            } if signed.contains(&event_id) => {
                let reason = unwrapped_reason(&message);
                reply = if status {
                    AuthReply::Accepted
                } else if reason.starts_with("rate-limited:") {
                    AuthReply::RateLimited
                } else if ["restricted:", "blocked:", "payment-required:"]
                    .iter()
                    .any(|policy| reason.starts_with(policy))
                {
                    AuthReply::Refused
                } else {
                    AuthReply::Unexplained
                };
            }
            _ => {}
        }
    }
    if dropped {
        reply = AuthReply::Unread;
    }
    AuthEvidence { challenged, reply }
}

/// Relay health's reading of an inbox read's end: a refusal only where the
/// relay named one, an answer it withheld or could not verify as
/// `AuthenticationUnconfirmed`, never `Ok`.
fn verified_inbox_answer(
    result: &transport_nostr_adapter::FiniteReply,
    evidence: Option<AuthEvidence>,
    signing_pending: bool,
) -> Result<Vec<DirectoryRelayEventRecord>, DirectoryInspectionError> {
    use DirectoryInspectionError::*;
    let challenged = evidence
        .as_ref()
        .is_some_and(|evidence| evidence.challenged);
    Err(match &result.end {
        // An EOSE still saying it withholds events until authentication
        // proves the relay answered, not that it serves the inbox.
        FiniteEnd::Eose if result.auth => AuthenticationUnconfirmed,
        FiniteEnd::Eose => return Ok(Vec::new()),
        FiniteEnd::Closed(reason) => match inbox_closed_reason(reason) {
            AuthenticationRequired => match evidence.map(|evidence| evidence.reply) {
                // No signer answered: nothing about this account's key.
                None => AuthenticationUnconfirmed,
                Some(AuthReply::Refused) => AuthenticationRequired,
                Some(AuthReply::RateLimited) => AuthenticationRateLimited,
                Some(AuthReply::Unread | AuthReply::Accepted | AuthReply::Unexplained) => {
                    AuthenticationUnconfirmed
                }
            },
            error => error,
        },
        FiniteEnd::TimedOut if signing_pending => AuthenticationTimedOut,
        // A challenge the relay sent and never saw through: it answered.
        FiniteEnd::TimedOut if challenged => AuthenticationUnconfirmed,
        FiniteEnd::TimedOut => TimedOut,
        FiniteEnd::ItemLimit | FiniteEnd::ByteLimit => Unexplained,
        FiniteEnd::Busy => LocalBusy,
        _ => Unreachable,
    })
}

/// A CLOSED reason as relay health reads it: only a refusal the relay names
/// is one (behind one `error:` wrapper or none).
fn inbox_closed_reason(reason: &str) -> DirectoryInspectionError {
    use DirectoryInspectionError::*;
    let reason = unwrapped_reason(reason);
    if reason.starts_with("auth-required:") {
        AuthenticationRequired
    } else if reason.starts_with("payment-required:") {
        PaymentRequired
    } else if reason.starts_with("rate-limited:") {
        RateLimited
    } else if reason.starts_with("restricted:") || reason.starts_with("blocked:") {
        Restricted
    } else {
        Unexplained
    }
}

/// `reason` without one leading `error:` wrapper (mdk#3439).
pub(crate) fn unwrapped_reason(reason: &str) -> &str {
    reason
        .get(..6)
        .filter(|wrapper| wrapper.eq_ignore_ascii_case("error:"))
        .map_or(reason, |_| reason[6..].trim_start())
}

/// Classifies a relay's CLOSED reason by its NIP-01 machine-readable prefix.
/// Some relays put that prefix behind one `error:` wrapper (`ERROR:
/// auth-required: ...`, mdk#3439); that wrapper alone is looked through.
/// `rate-limited:` and bare `error: <other>` are transient (`RateLimited` and
/// `Unreachable`); permanent policy prefixes stay `Restricted`.
fn has_closed_prefix(reason: &str, prefix: &str) -> bool {
    reason == prefix
        || reason
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(':'))
}

fn directory_closed_reason(reason: &str) -> DirectoryInspectionError {
    use DirectoryInspectionError::*;
    let wrapped = reason
        .get(..6)
        .filter(|wrapper| wrapper.eq_ignore_ascii_case("error:"))
        .map(|_| reason[6..].trim_start());
    let unwrapped = wrapped.unwrap_or(reason);
    if has_closed_prefix(unwrapped, "auth-required") {
        AuthenticationRequired
    } else if has_closed_prefix(unwrapped, "payment-required") {
        PaymentRequired
    } else if has_closed_prefix(unwrapped, "rate-limited") {
        RateLimited
    } else if wrapped.is_some()
        && !has_closed_prefix(unwrapped, "blocked")
        && !has_closed_prefix(unwrapped, "restricted")
        && !has_closed_prefix(unwrapped, "invalid")
        && !has_closed_prefix(unwrapped, "bad req")
        && !unwrapped
            .get(..6)
            .is_some_and(|nested| nested.eq_ignore_ascii_case("error:"))
    {
        Unreachable
    } else {
        Restricted
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StrictConnectError {
    TimedOut,
    Failed,
}

struct StrictConnection {
    client: ScopedDirectoryClient,
}

impl StrictConnection {
    async fn connect(
        relay: &RelayUrl,
        pooled: bool,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Self, StrictConnectError> {
        let builder = super::nostr_builder();
        let mut client = if pooled {
            ScopedDirectoryClient::from_builder_single_connection(builder)
        } else {
            ScopedDirectoryClient::from_builder(builder)
        };
        if client
            .client
            .add_relay(relay)
            .reconnect(!pooled)
            .await
            .is_err()
        {
            client.shutdown().await;
            return Err(StrictConnectError::Failed);
        }
        let Ok(Some(relay_handle)) = client.client.relay(relay).await else {
            client.shutdown().await;
            return Err(StrictConnectError::Failed);
        };
        client.relays.push(relay_handle);
        let wait =
            DIRECTORY_RELAY_CONNECT_WAIT.min(deadline.saturating_duration_since(Instant::now()));
        if wait.is_zero() {
            client.shutdown().await;
            return Err(StrictConnectError::TimedOut);
        }
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(StrictConnectError::Failed),
            res = timeout(wait, client.client.try_connect_relay(relay).timeout(wait)) => match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) if error.kind() == nostr_sdk::prelude::ErrorKind::Timeout => {
                    Err(StrictConnectError::TimedOut)
                }
                Ok(Err(_)) => Err(StrictConnectError::Failed),
                Err(_) => Err(StrictConnectError::TimedOut),
            },
        };
        if let Err(err) = outcome {
            client.shutdown().await;
            return Err(err);
        }
        Ok(Self { client })
    }

    fn is_disconnected(&self) -> bool {
        self.client.finite.is_single_connection_disconnected()
    }
}

async fn shutdown_connections(connections: Vec<StrictConnection>) {
    if connections.is_empty() {
        return;
    }
    futures::future::join_all(
        connections
            .into_iter()
            .map(|connection| connection.client.shutdown()),
    )
    .await;
}

/// Ensure one lightweight timer task is armed for the earliest idle expiry in
/// `state.idle_plain`. Holds only a `Weak` reference so dropping the plane
/// without calling `shutdown()` never leaks the reaper.
fn schedule_plain_reaper(state: &Arc<Mutex<DirectoryRelayPlaneState>>) {
    let mut guard = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.shutting_down {
        return;
    }
    let Some(earliest) = guard.earliest_plain_expiry_locked() else {
        if let Some(reaper) = guard.plain_reaper.take() {
            reaper.abort();
        }
        return;
    };
    if guard
        .plain_reaper
        .as_ref()
        .is_some_and(|handle| !handle.is_finished())
    {
        return;
    }
    let weak = Arc::downgrade(state);
    guard.plain_reaper = Some(tokio::spawn(async move {
        let mut wake_at = earliest;
        loop {
            tokio::time::sleep_until(wake_at).await;
            let Some(state) = weak.upgrade() else {
                break;
            };
            let next_wake = {
                let mut guard = state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if guard.shutting_down {
                    guard.plain_reaper = None;
                    break;
                }
                let expired = guard.prune_expired_plain_locked(Instant::now());
                let inline = guard.spawn_plain_shutdown_locked(expired);
                debug_assert!(inline.is_empty(), "shutting_down checked above");
                let next_wake = guard.earliest_plain_expiry_locked();
                if next_wake.is_none() {
                    guard.plain_reaper = None;
                }
                next_wake
            };
            drop(state);
            match next_wake {
                Some(next) => wake_at = next,
                None => break,
            }
        }
    }));
}

struct PlainConnectionSlot {
    connection: StrictConnection,
    reused: bool,
    redialed: bool,
    generation: u64,
    healthy: AtomicBool,
    timed_out: AtomicBool,
}

struct PlainEndpointConnection {
    relay_url: RelayUrl,
    slot: tokio::sync::RwLock<PlainConnectionSlot>,
}

fn check_plain_reply_terminal(
    reply: &FiniteReply,
    cancel: &CancellationToken,
) -> Result<(), String> {
    match reply.end {
        FiniteEnd::Cancelled if cancel.is_cancelled() => Err(DIRECTORY_FETCH_CANCELLED.to_owned()),
        FiniteEnd::ByteLimit => Err(DIRECTORY_READ_OVER_BUDGET.to_owned()),
        FiniteEnd::InvalidMessage => Err(DIRECTORY_READ_UNREADABLE.to_owned()),
        // Plain lookups have no partial-result signal; fail explicitly on local
        // deferral rather than silently skipping a relay whose records could
        // then read as absent.
        FiniteEnd::Busy => Err(DIRECTORY_READ_LOCAL_BUSY.to_owned()),
        _ => Ok(()),
    }
}

fn reply_keeps_connection_healthy(reply: &FiniteReply) -> bool {
    !matches!(
        reply.end,
        FiniteEnd::Disconnected
            | FiniteEnd::Cancelled
            | FiniteEnd::ByteLimit
            | FiniteEnd::InvalidMessage
            | FiniteEnd::SetupFailed
    )
}

fn plain_reused_reply_needs_redial(
    reply: &FiniteReply,
    socket_closed: bool,
    cancel: &CancellationToken,
) -> bool {
    // Plain directory reads are idempotent and do not carry strict absence
    // proofs, so a zero-byte failure on a reused socket known to have closed
    // (even after REQ was written) can safely redial once — unlike
    // `strict_fetch_endpoint`, which restricts redial to pre-REQ failures.
    // Require evidence of socket closure so a live, silent relay gets a single
    // read attempt instead of doubling warm lookup latency. Also require zero
    // bytes so a mid-stream disconnect preserves partial replies without
    // double-charging `FiniteSharedBudget`.
    !cancel.is_cancelled()
        && reply.fetched_bytes == 0
        && reply.kept_event_bytes == 0
        && (reply.end == FiniteEnd::Disconnected || socket_closed)
        && matches!(
            reply.end,
            FiniteEnd::Disconnected | FiniteEnd::SetupFailed | FiniteEnd::TimedOut
        )
}

async fn read_slot_until<'a>(
    slot: &'a tokio::sync::RwLock<PlainConnectionSlot>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Option<tokio::sync::RwLockReadGuard<'a, PlainConnectionSlot>> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        res = timeout_at(deadline, slot.read()) => res.ok(),
    }
}

async fn write_slot_until<'a>(
    slot: &'a tokio::sync::RwLock<PlainConnectionSlot>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Option<tokio::sync::RwLockWriteGuard<'a, PlainConnectionSlot>> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        res = timeout_at(deadline, slot.write()) => res.ok(),
    }
}

fn record_plain_slot_reply_health(slot: &PlainConnectionSlot, reply: &FiniteReply) {
    if !reply_keeps_connection_healthy(reply) {
        slot.healthy.store(false, Ordering::Release);
    }
    if reply.end == FiniteEnd::TimedOut {
        slot.timed_out.store(true, Ordering::Release);
    }
}

async fn fetch_plain_query_on_endpoint(
    entry: &PlainEndpointConnection,
    filter: Filter,
    limits: FiniteLimits,
    budget: &FiniteSharedBudget,
    deadline: Instant,
    cancel: &CancellationToken,
    pool: Option<&Arc<Mutex<DirectoryRelayPlaneState>>>,
) -> Option<FiniteReply> {
    let reply_generation = {
        let guard = read_slot_until(&entry.slot, deadline, cancel).await?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let seen_generation = guard.generation;
        let reused_unredialed = guard.reused && !guard.redialed;
        if !guard.healthy.load(Ordering::Acquire) {
            if reused_unredialed {
                seen_generation
            } else {
                return None;
            }
        } else {
            let reply = guard
                .connection
                .client
                .finite
                .with_shared_budget(budget)
                .fetch(
                    &guard.connection.client.relays[0],
                    vec![filter.clone()],
                    FiniteLimits {
                        timeout: limits.timeout.min(remaining),
                        ..limits
                    },
                    cancel,
                )
                .await;
            let should_redial = reused_unredialed
                && plain_reused_reply_needs_redial(
                    &reply,
                    guard.connection.is_disconnected(),
                    cancel,
                )
                && Instant::now() < deadline;
            if !should_redial {
                record_plain_slot_reply_health(&guard, &reply);
                return Some(reply);
            }
            seen_generation
        }
    };
    // Coordinate one shared redial across all concurrent sibling queries on
    // this endpoint so every affected query retries on the replacement socket
    // instead of silently returning empty records.
    let mut stale_to_shutdown = None;
    let recovered = {
        let mut guard = write_slot_until(&entry.slot, deadline, cancel).await?;
        if Instant::now() >= deadline {
            return None;
        }
        if guard.generation == reply_generation && !guard.redialed {
            guard.redialed = true;
            match StrictConnection::connect(&entry.relay_url, true, deadline, cancel).await {
                Ok(fresh) => {
                    stale_to_shutdown = Some(std::mem::replace(&mut guard.connection, fresh));
                    guard.reused = false;
                    guard.generation += 1;
                    guard.healthy.store(true, Ordering::Release);
                    guard.timed_out.store(false, Ordering::Release);
                    true
                }
                Err(_) => {
                    guard.generation += 1;
                    guard.healthy.store(false, Ordering::Release);
                    false
                }
            }
        } else {
            guard.generation > reply_generation && guard.healthy.load(Ordering::Acquire)
        }
    };
    if let Some(mut stale) = stale_to_shutdown {
        // Stop the stale socket synchronously before handing off client
        // shutdown so this query's deadline never waits up to
        // `RELAY_PLANE_SHUTDOWN_WAIT`.
        stale.client.stop_relays();
        let inline_shutdown = if let Some(pool) = pool {
            let mut state = pool.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            state.spawn_plain_shutdown_locked(vec![stale])
        } else {
            vec![stale]
        };
        if !inline_shutdown.is_empty() {
            shutdown_connections(inline_shutdown).await;
        }
    }
    if !recovered {
        return None;
    }
    let guard = read_slot_until(&entry.slot, deadline, cancel).await?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() || !guard.healthy.load(Ordering::Acquire) {
        return None;
    }
    let reply = guard
        .connection
        .client
        .finite
        .with_shared_budget(budget)
        .fetch(
            &guard.connection.client.relays[0],
            vec![filter],
            FiniteLimits {
                timeout: limits.timeout.min(remaining),
                ..limits
            },
            cancel,
        )
        .await;
    record_plain_slot_reply_health(&guard, &reply);
    Some(reply)
}

impl PlainEndpointConnection {
    fn new(relay_url: RelayUrl, connection: StrictConnection, reused: bool) -> Self {
        Self {
            relay_url,
            slot: tokio::sync::RwLock::new(PlainConnectionSlot {
                connection,
                reused,
                redialed: false,
                generation: 0,
                healthy: AtomicBool::new(true),
                timed_out: AtomicBool::new(false),
            }),
        }
    }
}

fn reply_counts_as_endpoint_answer(reply: &FiniteReply) -> bool {
    reply.fetched_bytes > 0
        || !matches!(
            reply.end,
            FiniteEnd::Disconnected | FiniteEnd::SetupFailed | FiniteEnd::TimedOut
        )
}

#[derive(Clone)]
enum PlainEndpointState {
    Connecting,
    Ready(Arc<PlainEndpointConnection>),
    Failed(StrictConnectError),
}

struct PlainEndpointHandle {
    state: tokio::sync::watch::Receiver<PlainEndpointState>,
}

impl PlainEndpointHandle {
    async fn wait_ready_until(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Option<Arc<PlainEndpointConnection>> {
        let mut rx = self.state.clone();
        let mut sleep = std::pin::pin!(tokio::time::sleep_until(deadline));
        loop {
            match &*rx.borrow_and_update() {
                PlainEndpointState::Ready(entry) => return Some(entry.clone()),
                PlainEndpointState::Failed(_) => return None,
                PlainEndpointState::Connecting => {}
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return None,
                () = &mut sleep => return None,
                changed = rx.changed() => {
                    if changed.is_err() {
                        return None;
                    }
                }
            }
        }
    }
}

async fn fetch_plain_directory_events(
    pool: Option<Arc<Mutex<DirectoryRelayPlaneState>>>,
    request: DirectoryFetchRequest,
    cancel: CancellationToken,
) -> Result<Vec<DirectoryRelayEventRecord>, String> {
    if cancel.is_cancelled() {
        return Err(DIRECTORY_FETCH_CANCELLED.to_owned());
    }
    let relay_urls = parsed_directory_relay_urls(&request.endpoints)?;
    let mut prepared_queries = Vec::with_capacity(request.queries.len());
    for query in request.queries {
        let filter = directory_query_filter(&query, false)?;
        prepared_queries.push((query, filter));
    }

    // Acquire warm pooled sockets synchronously (when a plane pool is active)
    // and kick off cold dials in the background so warm and fast relays start
    // serving the request-wide query window immediately while slow VPN/Tor/
    // mobile handshakes still receive their full `DIRECTORY_RELAY_CONNECT_WAIT`.
    let connect_deadline = Instant::now() + DIRECTORY_RELAY_CONNECT_WAIT;
    let mut handles: Vec<PlainEndpointHandle> = Vec::with_capacity(relay_urls.len());
    let mut dial_tasks: JoinSet<()> = JoinSet::new();
    for relay_url in relay_urls {
        let cached = if let Some(pool) = pool.as_ref() {
            let (cached, inline_shutdown) = {
                let mut state = pool.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let (cached, evicted) = state.take_idle_plain_locked(&relay_url, Instant::now());
                let inline_shutdown = state.spawn_plain_shutdown_locked(evicted);
                (cached, inline_shutdown)
            };
            if !inline_shutdown.is_empty() {
                shutdown_connections(inline_shutdown).await;
            }
            cached
        } else {
            None
        };
        if let Some(connection) = cached {
            let entry = Arc::new(PlainEndpointConnection::new(relay_url, connection, true));
            let (_tx, rx) = tokio::sync::watch::channel(PlainEndpointState::Ready(entry));
            handles.push(PlainEndpointHandle { state: rx });
        } else {
            let (tx, rx) = tokio::sync::watch::channel(PlainEndpointState::Connecting);
            handles.push(PlainEndpointHandle { state: rx });
            let dial_cancel = cancel.clone();
            dial_tasks.spawn(async move {
                let outcome = match StrictConnection::connect(
                    &relay_url,
                    true,
                    connect_deadline,
                    &dial_cancel,
                )
                .await
                {
                    Ok(connection) => PlainEndpointState::Ready(Arc::new(
                        PlainEndpointConnection::new(relay_url, connection, false),
                    )),
                    Err(err) => PlainEndpointState::Failed(err),
                };
                let _ = tx.send_replace(outcome);
            });
        }
    }

    let limits = FiniteLimits {
        max_items: usize::MAX,
        max_event_bytes: DIRECTORY_REPLY_MAX_BYTES,
        timeout: DIRECTORY_RELAY_FETCH_WAIT,
    };

    let query_result: Result<(Vec<DirectoryRelayEventRecord>, bool), String> = async {
        let handles_ref = &handles;
        let cancel_ref = &cancel;
        let pool_ref = pool.as_ref();
        let mut queries = futures::stream::iter(prepared_queries)
            .map(|(query, filter)| async move {
                if cancel_ref.is_cancelled() {
                    return Err(DIRECTORY_FETCH_CANCELLED.to_owned());
                }
                let budget = FiniteSharedBudget::new(DIRECTORY_REPLY_MAX_BYTES);
                let replies = futures::future::join_all(handles_ref.iter().map(|handle| {
                    let filter = filter.clone();
                    let budget = &budget;
                    async move {
                        // Give each endpoint its own `DIRECTORY_RELAY_FETCH_WAIT`
                        // read window starting once it is ready (up to
                        // `connect_deadline`): warm relays start immediately,
                        // and cold relays on slow 3–5 s VPN/Tor/mobile links
                        // still connect, answer, and populate the pool.
                        let entry = handle
                            .wait_ready_until(connect_deadline, cancel_ref)
                            .await?;
                        let read_deadline = Instant::now() + DIRECTORY_RELAY_FETCH_WAIT;
                        fetch_plain_query_on_endpoint(
                            &entry,
                            filter,
                            limits,
                            budget,
                            read_deadline,
                            cancel_ref,
                            pool_ref,
                        )
                        .await
                    }
                }))
                .await;
                if cancel_ref.is_cancelled() {
                    return Err(DIRECTORY_FETCH_CANCELLED.to_owned());
                }
                let had_answer = replies
                    .iter()
                    .flatten()
                    .any(reply_counts_as_endpoint_answer);
                for reply in replies.iter().flatten() {
                    check_plain_reply_terminal(reply, cancel_ref)?;
                }
                let events = replies
                    .into_iter()
                    .flatten()
                    .flat_map(|reply| reply.events)
                    .collect::<BTreeSet<_>>();
                Ok::<_, String>((query, events, had_answer))
            })
            .buffered(DIRECTORY_QUERY_CONCURRENCY);
        let mut records = Vec::new();
        let mut any_answer = false;
        while let Some(step) = queries.next().await {
            let (query, events, had_answer) = step?;
            any_answer |= had_answer;
            for event in events.into_iter().take(query.limit) {
                if let Some(event) = validated_directory_event(&event, &query) {
                    records.push(DirectoryRelayEventRecord {
                        endpoints: request.endpoints.clone(),
                        event,
                    });
                }
            }
        }
        Ok((records, any_answer))
    }
    .await;

    // `DirectoryFetchRequest::new` requires at least one query, so any cold
    // dial still unfinished here missed every query's deadline; abort at once.
    let mut task_failure_count = 0usize;
    dial_tasks.abort_all();
    while let Some(joined) = dial_tasks.join_next().await {
        if let Err(err) = joined
            && !err.is_cancelled()
        {
            task_failure_count += 1;
        }
    }

    let mut connect_timeout_count = 0usize;
    let mut connect_failure_count = 0usize;
    let mut acquired_arcs: Vec<Arc<PlainEndpointConnection>> = Vec::new();
    for handle in handles {
        match &*handle.state.borrow() {
            PlainEndpointState::Ready(entry) => acquired_arcs.push(entry.clone()),
            PlainEndpointState::Failed(StrictConnectError::TimedOut)
            | PlainEndpointState::Connecting => {
                connect_timeout_count += 1;
            }
            PlainEndpointState::Failed(StrictConnectError::Failed) => {
                connect_failure_count += 1;
            }
        }
    }
    let ready_count = acquired_arcs.len();
    let acquired: Vec<PlainEndpointConnection> = acquired_arcs
        .into_iter()
        .filter_map(Arc::into_inner)
        .collect();
    debug_assert_eq!(acquired.len(), ready_count);

    let result = if cancel.is_cancelled() {
        Err(DIRECTORY_FETCH_CANCELLED.to_owned())
    } else {
        match query_result {
            Err(err) => Err(err),
            Ok((records, any_answer)) => {
                if acquired.is_empty() {
                    Err(format!(
                        "connect relays failed: connect_timeouts={connect_timeout_count}, connect_failures={connect_failure_count}, task_failures={task_failure_count}"
                    ))
                } else if !any_answer {
                    // Fail with an unresolved connect error when NO query in
                    // the request received any bytes or definitive relay end
                    // (EOSE/CLOSED) from any endpoint (e.g., every pooled
                    // socket was closed or stranded/timed out empty, or every
                    // fresh relay disconnected empty).
                    Err("connect relays failed: no directory relay answered during read".to_owned())
                } else {
                    Ok(records)
                }
            }
        }
    };

    // Return healthy, non-timed-out, connected sockets to the pool even on an
    // `Err` result (such as `DIRECTORY_READ_LOCAL_BUSY` during bursts) unless
    // the caller cancelled; per-slot checks below already evict unhealthy ones.
    let can_return = !cancel.is_cancelled();
    let mut to_shutdown = Vec::new();
    if can_return && let Some(pool) = pool.as_ref() {
        let inline_shutdown = {
            let mut state = pool.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let now = Instant::now();
            for entry in acquired {
                let mut slot = entry.slot.into_inner();
                if slot.healthy.load(Ordering::Acquire)
                    && !slot.timed_out.load(Ordering::Acquire)
                    && !slot.connection.is_disconnected()
                {
                    let evicted =
                        state.return_idle_plain_locked(entry.relay_url, slot.connection, now);
                    to_shutdown.extend(evicted);
                } else {
                    slot.connection.client.stop_relays();
                    to_shutdown.push(slot.connection);
                }
            }
            state.spawn_plain_shutdown_locked(to_shutdown)
        };
        schedule_plain_reaper(pool);
        if !inline_shutdown.is_empty() {
            shutdown_connections(inline_shutdown).await;
        }
    } else {
        to_shutdown.extend(
            acquired
                .into_iter()
                .map(|entry| entry.slot.into_inner().connection),
        );
        shutdown_connections(to_shutdown).await;
    }
    result
}

async fn strict_fetch_endpoint(
    relay_url: RelayUrl,
    queries: Vec<DirectoryEventQuery>,
    cancel: CancellationToken,
    key: Option<LookupSocketKey>,
    brief_deadline: Option<Instant>,
) -> DirectoryFetchOutcome {
    if cancel.is_cancelled() {
        return DirectoryFetchOutcome::default();
    }
    let deadline = brief_deadline.unwrap_or_else(|| {
        Instant::now() + DIRECTORY_RELAY_CONNECT_WAIT + DIRECTORY_RELAY_FETCH_WAIT
    });
    let cached = key
        .as_ref()
        .and_then(|key| {
            key.state.upgrade().and_then(|state| {
                state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .strict_lookups
                    .get_mut(&key.id)?
                    .remove(&relay_url)
            })
        })
        .filter(|cached| !cached.is_disconnected());
    let reused = cached.is_some();
    let endpoint = TransportEndpoint(relay_url.to_string());
    let mut connection = match cached {
        Some(cached) => cached,
        None => {
            match StrictConnection::connect(&relay_url, key.is_some(), deadline, &cancel).await {
                Ok(connection) => connection,
                Err(StrictConnectError::TimedOut) => {
                    return DirectoryFetchOutcome {
                        stalled_endpoints: vec![endpoint],
                        ..DirectoryFetchOutcome::default()
                    };
                }
                Err(StrictConnectError::Failed) => return DirectoryFetchOutcome::default(),
            }
        }
    };
    let outcome = async {
        let mut filters = Vec::with_capacity(queries.len());
        for query in &queries {
            let Ok(filter) = directory_query_filter(query, false) else {
                return DirectoryFetchOutcome::default();
            };
            filters.push(filter);
        }

        let max_records = queries.iter().map(|query| query.limit).sum::<usize>();
        let limits = FiniteLimits {
            max_items: usize::MAX,
            max_event_bytes: DIRECTORY_REPLY_MAX_BYTES,
            timeout: DIRECTORY_RELAY_FETCH_WAIT,
        };
        let mut records = Vec::new();
        let mut seen_event_ids = HashSet::new();
        let mut complete = true;
        let mut stalled = false;
        for (chunk, (queries, filters)) in queries
            .chunks(DIRECTORY_MAX_FILTERS_PER_REQ)
            .zip(filters.chunks(DIRECTORY_MAX_FILTERS_PER_REQ))
            .enumerate()
        {
            if cancel.is_cancelled() {
                complete = false;
                break;
            }
            if brief_deadline.is_some_and(|at| Instant::now() >= at) {
                complete = false;
                stalled = true;
                break;
            }
            let fetch = async |connection: &StrictConnection, deadline: Option<Instant>| {
                let relay = &connection.client.relays[0];
                let finite = &connection.client.finite;
                let filters = filters.to_vec();
                if let Some(deadline) = deadline {
                    finite
                        .fetch_until(relay, filters, limits, deadline, &cancel)
                        .await
                } else {
                    finite.fetch(relay, filters, limits, &cancel).await
                }
            };
            let mut reply = fetch(&connection, brief_deadline).await;
            if reused
                && chunk == 0
                && reply.fetched_bytes == 0
                && !reply.req_sent
                && !cancel.is_cancelled()
                && matches!(
                    reply.end,
                    FiniteEnd::Disconnected | FiniteEnd::TimedOut | FiniteEnd::SetupFailed
                )
                && (reply.end == FiniteEnd::Disconnected || connection.is_disconnected())
                && Instant::now() < deadline
            {
                // Disconnected can include a frame the transport could not
                // decode. Only replace a read whose REQ never reached the sink.
                let fresh =
                    match StrictConnection::connect(&relay_url, key.is_some(), deadline, &cancel)
                        .await
                    {
                        Ok(fresh) => fresh,
                        Err(StrictConnectError::TimedOut) => {
                            return DirectoryFetchOutcome {
                                stalled_endpoints: vec![endpoint],
                                ..DirectoryFetchOutcome::default()
                            };
                        }
                        Err(StrictConnectError::Failed) => return DirectoryFetchOutcome::default(),
                    };
                connection = fresh;
                reply = fetch(&connection, Some(deadline)).await;
            }
            // Counted per REQ: an event an earlier chunk already returned still
            // fills this chunk's queries toward their limits. Only the returned
            // records are deduplicated across chunks.
            let mut query_counts = vec![0usize; queries.len()];
            let mut converted_all_matched = true;
            let mut record_cap_hit = false;
            for event in &reply.events {
                let Ok(converted) = NostrTransportEvent::from_nostr_event(event) else {
                    converted_all_matched = false;
                    continue;
                };
                if !queries.iter().any(|query| query.matches(&converted)) {
                    converted_all_matched = false;
                    continue;
                }
                for (query, count) in queries.iter().zip(&mut query_counts) {
                    if query.matches(&converted) {
                        *count += 1;
                    }
                }
                if !seen_event_ids.insert(converted.id.clone()) {
                    continue;
                }
                if records.len() < max_records {
                    records.push(DirectoryRelayEventRecord {
                        endpoints: vec![endpoint.clone()],
                        event: converted,
                    });
                } else {
                    record_cap_hit = true;
                }
            }
            // A chunk establishes absence only when:
            // - it ended at EOSE without NIP-67 `more` or `auth` withholding hints,
            // - every wire EVENT frame for the REQ passed SDK limits, signature
            //   verification, and filter matching (`raw_items == received_items`),
            // - every kept event converted and matched one of this chunk's queries
            //   without overflowing `max_records`, and
            // - no query reached its requested limit or the silent relay clamp.
            let chunk_complete = reply.end == FiniteEnd::Eose
                && !reply.more
                && !reply.auth
                && reply.raw_items == reply.received_items
                && converted_all_matched
                && !record_cap_hit
                && queries
                    .iter()
                    .zip(&query_counts)
                    .all(|(query, count)| *count < query.limit.min(RELAY_REPLAY_PAGE_LIMIT));
            complete &= chunk_complete;
            if reply.end == FiniteEnd::TimedOut {
                stalled = true;
            }
            if matches!(reply.end, FiniteEnd::Disconnected | FiniteEnd::Cancelled) {
                break;
            }
        }
        let (complete_endpoints, stalled_endpoints) = if complete {
            (vec![endpoint], Vec::new())
        } else if stalled {
            (Vec::new(), vec![endpoint])
        } else {
            (Vec::new(), Vec::new())
        };
        DirectoryFetchOutcome {
            records,
            complete,
            complete_endpoints,
            stalled_endpoints,
        }
    }
    .await;
    if outcome.complete
        && !cancel.is_cancelled()
        && !connection.is_disconnected()
        && let Some(key) = key
        && let Some(state) = key.state.upgrade()
    {
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(idle) = state.strict_lookups.get_mut(&key.id)
            && idle.len() < MAX_IDLE_STRICT_CONNECTIONS
            && !idle.contains_key(&relay_url)
        {
            idle.insert(relay_url, connection);
            return outcome;
        }
    }
    connection.client.shutdown().await;
    outcome
}

fn parsed_directory_relay_urls(endpoints: &[TransportEndpoint]) -> Result<Vec<RelayUrl>, String> {
    let mut relay_urls = endpoints
        .iter()
        .map(|endpoint| {
            RelayUrl::parse(endpoint.as_str()).map_err(|_| "invalid relay URL".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    // RelayUrl equality canonicalizes trailing slashes even though its display
    // form preserves them. Collapse equivalent candidates before concurrent
    // connection attempts so one failed twin cannot remove a successful one.
    relay_urls.sort();
    relay_urls.dedup();
    Ok(relay_urls)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use futures::SinkExt;
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys, Tag};
    use serde_json::{Value, json};
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    use super::*;
    use crate::tests::{
        loopback_listener, next_request, next_text_frame, send_frames, send_stored_events,
    };

    fn author_request(
        endpoints: Vec<TransportEndpoint>,
        author: &str,
        kinds: &[u16],
        limit: usize,
    ) -> DirectoryFetchRequest {
        let queries = kinds
            .iter()
            .map(|&kind| DirectoryEventQuery::new(kind.into(), vec![author.to_owned()], limit))
            .collect();
        DirectoryFetchRequest::new(endpoints, queries).unwrap()
    }

    fn signed_event(keys: &Keys, kind: Kind, content: &str) -> Event {
        EventBuilder::new(kind, content).finalize(keys).unwrap()
    }

    async fn strict_fetch(request: DirectoryFetchRequest) -> DirectoryFetchOutcome {
        timeout(
            Duration::from_secs(20),
            NostrSdkDirectoryRelayFetcher::standalone()
                .fetch_directory_events_with_completion(request),
        )
        .await
        .expect("strict fetch completes")
        .unwrap()
    }

    fn assert_only_completed(outcome: &DirectoryFetchOutcome, finished: &TransportEndpoint) {
        assert!(!outcome.complete);
        let [named] = outcome.complete_endpoints.as_slice() else {
            panic!("{:?}", outcome.complete_endpoints);
        };
        assert!(crate::same_relay(named.as_str(), finished.as_str()));
    }

    enum QueryRelayEnd {
        Eose,
        /// EOSE with NIP-67's `more`: the relay cut its answer short.
        More,
        /// EOSE with NIP-67's `auth` and `finish`: the relay holds events back
        /// until the client authenticates.
        Auth,
        /// Relay explicitly rejects the REQ with `CLOSED`.
        Closed,
        /// Stalls the first REQ (triggers `FiniteEnd::TimedOut`), then answers
        /// subsequent REQs with `EOSE`.
        StallFirstReqThenEose,
        Stalled,
        DelayedHandshakeThenStalled,
    }

    async fn spawn_query_relay(
        stored: Vec<Event>,
        completion: QueryRelayEnd,
    ) -> (TransportEndpoint, tokio::task::JoinHandle<()>) {
        let (listener, endpoint) = loopback_listener().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if matches!(completion, QueryRelayEnd::DelayedHandshakeThenStalled) {
                // Spend part of the dial budget without sleeping on wall time.
                tokio::time::pause();
                tokio::time::advance(Duration::from_millis(600)).await;
                tokio::time::resume();
            }
            let mut socket = accept_async(stream).await.unwrap();
            let mut answered = false;
            while let Some(Ok(message)) = socket.next().await {
                let request: Value = match message {
                    Message::Text(text) => serde_json::from_str(&text).unwrap(),
                    Message::Binary(bytes) => serde_json::from_slice(&bytes).unwrap(),
                    Message::Ping(payload) => {
                        socket.send(Message::Pong(payload)).await.unwrap();
                        continue;
                    }
                    _ => continue,
                };
                if request[0] != "REQ" {
                    continue;
                }
                if matches!(completion, QueryRelayEnd::Stalled) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                let kind = request[2]["kinds"][0].as_u64().unwrap();
                let mut replies = stored
                    .iter()
                    .filter(|event| u64::from(event.kind.as_u16()) == kind)
                    .map(|event| json!(["EVENT", request[1], event]))
                    .collect::<Vec<_>>();
                match completion {
                    QueryRelayEnd::Eose => replies.push(json!(["EOSE", request[1]])),
                    QueryRelayEnd::DelayedHandshakeThenStalled if !answered => {
                        replies.push(json!(["EOSE", request[1]]));
                    }
                    QueryRelayEnd::DelayedHandshakeThenStalled => {}
                    QueryRelayEnd::More => {
                        replies.push(json!(["EOSE", request[1], ["more"]]));
                    }
                    QueryRelayEnd::Auth => {
                        replies.push(json!(["EOSE", request[1], ["auth", "finish"]]));
                    }
                    QueryRelayEnd::Closed => {
                        replies.push(json!(["CLOSED", request[1], "error: batch unsupported"]));
                    }
                    QueryRelayEnd::StallFirstReqThenEose if !answered => {}
                    QueryRelayEnd::StallFirstReqThenEose => {
                        replies.push(json!(["EOSE", request[1]]));
                    }
                    QueryRelayEnd::Stalled => {}
                }
                if send_frames(&mut socket, replies).await.is_err() {
                    return;
                }
                answered = true;
            }
        });
        (endpoint, server)
    }

    // mdk#1813: two independent three-second reads share the relay wait,
    // retaining delayed events instead of returning the first relay's answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn query_waits_overlap() {
        let keys = Keys::generate();
        let events = ["healthy", "stalled"]
            .into_iter()
            .flat_map(|content| {
                [1_u16, 7]
                    .into_iter()
                    .map(move |kind| EventBuilder::new(Kind::from(kind), content))
            })
            .map(|builder| builder.finalize(&keys).unwrap())
            .collect::<Vec<_>>();
        let mut expected = events
            .iter()
            .map(|event| event.id.to_hex())
            .collect::<Vec<_>>();
        expected.sort();
        let (healthy, healthy_server) =
            spawn_query_relay(events[..2].to_vec(), QueryRelayEnd::Eose).await;
        let (stalled, stalled_server) =
            spawn_query_relay(events[2..].to_vec(), QueryRelayEnd::Stalled).await;
        let request = author_request(
            vec![healthy, stalled],
            &keys.public_key().to_hex(),
            &[1, 7],
            4,
        );
        let result = timeout(
            Duration::from_secs(5),
            NostrSdkDirectoryRelayFetcher::standalone().fetch_directory_events(request),
        )
        .await;
        healthy_server.abort();
        stalled_server.abort();
        let _ = healthy_server.await;
        let _ = stalled_server.await;
        let mut actual = result
            .expect("independent query waits must overlap")
            .unwrap()
            .into_iter()
            .map(|record| record.event.id)
            .collect::<Vec<_>>();
        actual.sort();
        assert_eq!(actual, expected);
    }

    // The relay advances Tokio time during the dial, which requires one worker.
    #[tokio::test]
    async fn a_brief_read_shares_its_deadline_with_dial_and_later_queries() {
        let keys = Keys::generate();
        let note = signed_event(&keys, Kind::from(4_u16), "second request");
        let (endpoint, server) = spawn_query_relay(
            vec![note.clone()],
            QueryRelayEnd::DelayedHandshakeThenStalled,
        )
        .await;
        let request_endpoint = endpoint.clone();
        let mut request = author_request(
            vec![endpoint],
            &keys.public_key().to_hex(),
            &[1, 2, 3, 4],
            4,
        );
        request.wait = DirectoryReadWait::Brief;
        let result = timeout(
            DIRECTORY_SETTLE_GRACE + Duration::from_millis(400),
            NostrSdkDirectoryRelayFetcher::standalone()
                .fetch_directory_events_with_completion(request),
        )
        .await;
        server.abort();
        let _ = server.await;

        let outcome = result
            .expect("the dial must not restart the brief read budget")
            .unwrap();
        assert!(!outcome.complete);
        assert!(outcome.complete_endpoints.is_empty());
        assert_eq!(outcome.stalled_endpoints.len(), 1);
        assert!(crate::same_relay(
            outcome.stalled_endpoints[0].as_str(),
            request_endpoint.as_str(),
        ));
        let [record] = outcome.records.as_slice() else {
            panic!("{:?}", outcome.records)
        };
        assert_eq!(record.event.id, note.id.to_hex());
    }

    // mdk#1813: a settling strict read ends a grace after a relay that
    // answered with records, leaving a stalled relay out instead of waiting
    // out its deadline. It stays incomplete and names only the relay that
    // finished. An empty answer starts no grace, so absence still waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_settling_read_stops_waiting_for_a_stalled_relay_after_an_answer() {
        let keys = Keys::generate();
        let note = signed_event(&keys, Kind::from(1_u16), "healthy");
        for (stored, settles) in [(vec![note.clone()], true), (Vec::new(), false)] {
            let (healthy, healthy_server) = spawn_query_relay(stored, QueryRelayEnd::Eose).await;
            let (stalled, stalled_server) =
                spawn_query_relay(Vec::new(), QueryRelayEnd::Stalled).await;
            let request = author_request(
                vec![healthy.clone(), stalled.clone()],
                &keys.public_key().to_hex(),
                &[1],
                4,
            )
            .settling();
            let started = Instant::now();
            let outcome = timeout(
                Duration::from_secs(10),
                NostrSdkDirectoryRelayFetcher::standalone()
                    .fetch_directory_events_with_completion(request),
            )
            .await
            .expect("strict fetch ends")
            .unwrap();
            let elapsed = started.elapsed();
            healthy_server.abort();
            stalled_server.abort();
            let _ = healthy_server.await;
            let _ = stalled_server.await;

            assert!(!outcome.complete, "settles={settles}");
            let [named] = outcome.complete_endpoints.as_slice() else {
                panic!("settles={settles}: {:?}", outcome.complete_endpoints);
            };
            assert!(crate::same_relay(named.as_str(), healthy.as_str()));
            let [stalled_named] = outcome.stalled_endpoints.as_slice() else {
                panic!("settles={settles}: {:?}", outcome.stalled_endpoints);
            };
            assert!(crate::same_relay(stalled_named.as_str(), stalled.as_str()));
            if settles {
                assert!(
                    elapsed < DIRECTORY_RELAY_FETCH_WAIT,
                    "the stalled relay was waited out: {elapsed:?}"
                );
                let [record] = outcome.records.as_slice() else {
                    panic!("{:?}", outcome.records);
                };
                assert_eq!(record.event.id, note.id.to_hex());
            } else {
                assert!(
                    elapsed >= DIRECTORY_RELAY_FETCH_WAIT,
                    "an empty answer ended the read: {elapsed:?}"
                );
                assert!(outcome.records.is_empty());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settling_listed_directory_read_shares_the_grace_past_the_ordinary_route_limit() {
        let keys = Keys::generate();
        let note = signed_event(&keys, Kind::from(1_u16), "healthy");
        let (healthy, healthy_server) =
            spawn_query_relay(vec![note.clone()], QueryRelayEnd::Eose).await;
        let mut endpoints = vec![healthy];
        let mut servers = vec![healthy_server];
        for _ in 1..crate::safety::MAX_RELAY_ENDPOINTS_PER_ROUTE {
            let (endpoint, server) = spawn_query_relay(Vec::new(), QueryRelayEnd::Eose).await;
            endpoints.push(endpoint);
            servers.push(server);
        }
        let (stalled, server) = spawn_query_relay(Vec::new(), QueryRelayEnd::Stalled).await;
        endpoints.push(stalled.clone());
        servers.push(server);

        let plane =
            crate::MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(120), true);
        let queries = vec![DirectoryEventQuery::new(
            1,
            vec![keys.public_key().to_hex()],
            4,
        )];
        // Ordinary strict reads still keep the 16-endpoint route limit.
        let ordinary_err = plane
            .fetch_directory_events_settling(endpoints.clone(), queries.clone())
            .await
            .expect_err("ordinary directory reads must keep the 16-endpoint limit");
        assert!(
            ordinary_err.contains("exceeds limit 16"),
            "unexpected error: {ordinary_err}"
        );

        let started = Instant::now();
        let outcome = plane
            .fetch_listed_directory_events(
                endpoints,
                queries,
                DirectoryReadWait::AfterRecords,
                None,
            )
            .await
            .unwrap();
        let elapsed = started.elapsed();
        plane.shutdown().await;
        for server in servers {
            server.abort();
            let _ = server.await;
        }

        assert!(
            elapsed < DIRECTORY_RELAY_FETCH_WAIT,
            "listed read waited out stalled relay past shared grace: {elapsed:?}"
        );
        assert!(!outcome.complete);
        assert_eq!(
            outcome.complete_endpoints.len(),
            crate::safety::MAX_RELAY_ENDPOINTS_PER_ROUTE
        );
        let [stalled_endpoint] = outcome.stalled_endpoints.as_slice() else {
            panic!(
                "expected exactly one stalled relay: {:?}",
                outcome.stalled_endpoints
            );
        };
        assert!(crate::same_relay(
            stalled_endpoint.as_str(),
            stalled.as_str()
        ));
        assert_eq!(outcome.records.len(), 1);
        assert_eq!(outcome.records[0].event.id, note.id.to_hex());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn listed_directory_read_returns_completed_records_at_cut_off() {
        let keys = Keys::generate();
        let note = signed_event(&keys, Kind::from(1_u16), "before-cut-off");
        let (healthy, healthy_server) =
            spawn_query_relay(vec![note.clone()], QueryRelayEnd::Eose).await;
        let (stalled, stalled_server) = spawn_query_relay(Vec::new(), QueryRelayEnd::Stalled).await;

        let plane =
            crate::MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(120), true);
        let cut_off = Instant::now() + Duration::from_millis(350);
        let outcome = timeout_at(
            cut_off,
            plane.fetch_listed_directory_events(
                vec![healthy, stalled.clone()],
                vec![DirectoryEventQuery::new(
                    1,
                    vec![keys.public_key().to_hex()],
                    4,
                )],
                DirectoryReadWait::AfterRecords,
                Some(cut_off),
            ),
        )
        .await
        .expect(
            "collector must return its partial outcome at cut_off before outer timeout drops it",
        )
        .unwrap();
        plane.shutdown().await;
        healthy_server.abort();
        stalled_server.abort();
        let _ = healthy_server.await;
        let _ = stalled_server.await;

        assert!(!outcome.complete);
        assert_eq!(outcome.records.len(), 1);
        assert_eq!(outcome.records[0].event.id, note.id.to_hex());
        assert_eq!(outcome.stalled_endpoints.len(), 1);
        assert!(crate::same_relay(
            outcome.stalled_endpoints[0].as_str(),
            stalled.as_str()
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn listed_directory_read_with_cut_off_cancels_on_shutdown() {
        let keys = Keys::generate();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let accepted = Arc::new(tokio::sync::Notify::new());
        let stalled_server = tokio::spawn({
            let accepted = Arc::clone(&accepted);
            async move {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                accepted.notify_one();
                std::future::pending::<()>().await;
                drop(stream);
            }
        });
        let plane =
            crate::MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(120), true);
        let read = tokio::spawn({
            let plane = plane.clone();
            let pubkey = keys.public_key().to_hex();
            let stalled = stalled.clone();
            async move {
                plane
                    .fetch_listed_directory_events(
                        vec![stalled],
                        vec![DirectoryEventQuery::new(1, vec![pubkey], 4)],
                        DirectoryReadWait::AfterRecords,
                        Some(Instant::now() + Duration::from_secs(30)),
                    )
                    .await
            }
        });
        accepted.notified().await;
        plane.shutdown().await;
        let err = read
            .await
            .unwrap()
            .expect_err("shutdown must cancel inline cut-off listed reads");
        stalled_server.abort();
        let _ = stalled_server.await;
        assert_eq!(err, DIRECTORY_PLANE_SHUTTING_DOWN);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_fetch_distinguishes_stalled_endpoints_from_closed_and_truncated() {
        let keys = Keys::generate();
        let note_a = signed_event(&keys, Kind::from(1_u16), "a");
        let note_b = signed_event(&keys, Kind::from(1_u16), "b");

        let (healthy, healthy_server) =
            spawn_query_relay(vec![note_a.clone()], QueryRelayEnd::Eose).await;
        let (closed, closed_server) = spawn_query_relay(Vec::new(), QueryRelayEnd::Closed).await;
        let (truncated, truncated_server) =
            spawn_query_relay(vec![note_a.clone(), note_b.clone()], QueryRelayEnd::Eose).await;
        let (stalled, stalled_server) = spawn_query_relay(Vec::new(), QueryRelayEnd::Stalled).await;

        let request = author_request(
            vec![
                healthy.clone(),
                closed.clone(),
                truncated.clone(),
                stalled.clone(),
            ],
            &keys.public_key().to_hex(),
            &[1],
            2,
        )
        .settling();
        let outcome = timeout(
            Duration::from_secs(10),
            NostrSdkDirectoryRelayFetcher::standalone()
                .fetch_directory_events_with_completion(request),
        )
        .await
        .expect("strict fetch settles")
        .unwrap();

        for server in [
            healthy_server,
            closed_server,
            truncated_server,
            stalled_server,
        ] {
            server.abort();
            let _ = server.await;
        }

        assert!(!outcome.complete);
        assert_eq!(outcome.complete_endpoints.len(), 1);
        assert!(crate::same_relay(
            outcome.complete_endpoints[0].as_str(),
            healthy.as_str(),
        ));
        assert_eq!(outcome.stalled_endpoints.len(), 1);
        assert!(crate::same_relay(
            outcome.stalled_endpoints[0].as_str(),
            stalled.as_str(),
        ));
        assert!(
            !outcome.stalled_endpoints.iter().any(|ep| crate::same_relay(
                ep.as_str(),
                closed.as_str()
            ) || crate::same_relay(
                ep.as_str(),
                truncated.as_str()
            ) || crate::same_relay(
                ep.as_str(),
                healthy.as_str()
            )),
            "CLOSED, truncated, and healthy endpoints must not be marked stalled: {:?}",
            outcome.stalled_endpoints
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_fetch_timeout_on_first_chunk_continues_to_later_chunks() {
        let keys = Keys::generate();
        let later_note = signed_event(&keys, Kind::from(4_u16), "second chunk record");
        let (endpoint, server) = spawn_query_relay(
            vec![later_note.clone()],
            QueryRelayEnd::StallFirstReqThenEose,
        )
        .await;

        // 4 kinds split across two chunks (`DIRECTORY_MAX_FILTERS_PER_REQ == 3`):
        // chunk 0 (kinds 1, 2, 3) times out; chunk 1 (kind 4) must still run and return records.
        let request = author_request(
            vec![endpoint.clone()],
            &keys.public_key().to_hex(),
            &[1, 2, 3, 4],
            4,
        );
        let outcome = timeout(
            Duration::from_secs(10),
            NostrSdkDirectoryRelayFetcher::standalone()
                .fetch_directory_events_with_completion(request),
        )
        .await
        .expect("strict fetch finishes both chunks")
        .unwrap();

        server.abort();
        let _ = server.await;

        assert!(!outcome.complete);
        assert!(outcome.complete_endpoints.is_empty());
        assert_eq!(outcome.stalled_endpoints.len(), 1);
        assert!(crate::same_relay(
            outcome.stalled_endpoints[0].as_str(),
            endpoint.as_str(),
        ));
        let [record] = outcome.records.as_slice() else {
            panic!(
                "expected second-chunk record after first-chunk timeout: {:?}",
                outcome.records
            );
        };
        assert_eq!(record.event.id, later_note.id.to_hex());
    }

    // A public read names every relay that sent each event, so a caller can
    // tell the relays holding a pack from the ones merely queried. A relay
    // that sent a forged copy is never named, and its copy never displaces
    // the genuine one another relay sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn public_fetch_names_the_relays_behind_each_verified_event() {
        let keys = Keys::generate();
        let [only_a, shared, only_b] = ["a", "shared", "b"].map(|content| {
            EventBuilder::new(Kind::from(1), content)
                .finalize(&keys)
                .unwrap()
        });
        let mut forged = only_b.clone();
        forged.sig = only_a.sig;
        let (relay_a, server_a) = spawn_query_relay(
            vec![only_a.clone(), shared.clone(), forged],
            QueryRelayEnd::Eose,
        )
        .await;
        let (relay_b, server_b) =
            spawn_query_relay(vec![shared.clone(), only_b.clone()], QueryRelayEnd::Eose).await;
        let fetched = timeout(
            Duration::from_secs(5),
            fetch_public_events(
                &[relay_a.clone(), relay_b.clone()],
                vec![Filter::new().kind(Kind::from(1)).author(keys.public_key())],
                16,
            ),
        )
        .await
        .expect("both relays answer")
        .unwrap();
        server_a.abort();
        server_b.abort();
        let _ = server_a.await;
        let _ = server_b.await;

        let spelled = |endpoint: &TransportEndpoint| {
            TransportEndpoint(RelayUrl::parse(endpoint.as_str()).unwrap().to_string())
        };
        let (a, b) = (spelled(&relay_a), spelled(&relay_b));
        let mut ids = fetched
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>();
        ids.sort();
        let mut expected = vec![only_a.id, shared.id, only_b.id];
        expected.sort();
        assert_eq!(ids, expected);
        assert!(
            fetched.events.iter().all(|event| event.verify().is_ok()),
            "the genuine copy is kept"
        );
        assert!(fetched.complete);
        assert_eq!(fetched.sources_of(&only_a.id), std::slice::from_ref(&a));
        let mut shared_from = fetched.sources_of(&shared.id).to_vec();
        shared_from.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        let mut both = vec![a, b.clone()];
        both.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        assert_eq!(shared_from, both);
        assert_eq!(
            fetched.sources_of(&only_b.id),
            [b],
            "the relay that sent a forged copy is not a source"
        );
    }

    // More distinct events than the read may return: it keeps the bound,
    // names sources only for what it kept, and is not complete.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_public_fetch_past_its_bound_is_incomplete() {
        let keys = Keys::generate();
        let events = (0..3)
            .map(|n| {
                EventBuilder::new(Kind::from(1), n.to_string())
                    .custom_created_at(Timestamp::from_secs(1_700_000_000 + n))
                    .finalize(&keys)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let (relay, server) = spawn_query_relay(events.clone(), QueryRelayEnd::Eose).await;
        let fetched = timeout(
            Duration::from_secs(5),
            fetch_public_events(
                std::slice::from_ref(&relay),
                vec![Filter::new().kind(Kind::from(1)).author(keys.public_key())],
                2,
            ),
        )
        .await
        .expect("the relay answers")
        .unwrap();
        server.abort();
        let _ = server.await;
        let kept = fetched
            .events
            .iter()
            .map(|event| event.id)
            .collect::<HashSet<_>>();
        assert_eq!(
            kept,
            HashSet::from([events[1].id, events[2].id]),
            "the newest"
        );
        assert!(!fetched.complete);
        assert_eq!(
            fetched.sources.keys().copied().collect::<HashSet<_>>(),
            kept
        );
    }

    // A relay that sends events the filter does not match before the one it
    // asks for still delivers it, and the read is complete: those frames count
    // toward no cap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_public_fetch_finds_its_event_behind_ones_it_did_not_ask_for() {
        let (other, keys) = (Keys::generate(), Keys::generate());
        let mut stored = (0..2)
            .map(|n| {
                EventBuilder::new(Kind::from(1), n.to_string())
                    .finalize(&other)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let wanted = signed_event(&keys, Kind::from(1), "wanted");
        stored.push(wanted.clone());
        let (relay, server) = spawn_query_relay(stored, QueryRelayEnd::Eose).await;
        let fetched = timeout(
            Duration::from_secs(5),
            fetch_public_events(
                std::slice::from_ref(&relay),
                vec![
                    Filter::new()
                        .kind(Kind::from(1))
                        .author(keys.public_key())
                        .limit(1),
                ],
                1,
            ),
        )
        .await
        .expect("the relay answers")
        .unwrap();
        server.abort();
        let _ = server.await;
        assert_eq!(fetched.events, vec![wanted]);
        assert!(fetched.complete);
    }

    // The relays of one read share its byte budget: one relay may take more
    // than an even share while the others send nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_public_fetch_lets_one_relay_use_the_read_budget() {
        let keys = Keys::generate();
        let page = (0..30)
            .map(|n| {
                EventBuilder::new(Kind::from(1), format!("{n}{}", "x".repeat(100 * 1024)))
                    .finalize(&keys)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let relays = 8;
        assert!(
            page.iter().map(|e| e.as_json().len()).sum::<usize>()
                > DIRECTORY_REPLY_MAX_BYTES / relays
        );
        let (mut endpoints, mut servers) = (Vec::new(), Vec::new());
        for n in 0..relays {
            let stored = if n == 0 { page.clone() } else { Vec::new() };
            let (endpoint, server) = spawn_query_relay(stored, QueryRelayEnd::Eose).await;
            endpoints.push(endpoint);
            servers.push(server);
        }
        let fetched = timeout(
            Duration::from_secs(10),
            fetch_public_events(
                &endpoints,
                vec![Filter::new().kind(Kind::from(1)).author(keys.public_key())],
                page.len(),
            ),
        )
        .await
        .expect("the relays answer")
        .unwrap();
        for server in servers {
            server.abort();
        }
        assert_eq!(fetched.events.len(), page.len());
        assert!(fetched.complete);
    }

    // A relay that says it has more cut its own answer: what it sent is kept,
    // and the read does not prove it has nothing else.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_public_fetch_a_relay_cut_short_is_incomplete() {
        let keys = Keys::generate();
        let event = signed_event(&keys, Kind::from(1), "kept");
        // `auth` too: the relay may hold events back from an anonymous read.
        for end in [QueryRelayEnd::More, QueryRelayEnd::Auth] {
            let (relay, server) = spawn_query_relay(vec![event.clone()], end).await;
            let fetched = timeout(
                Duration::from_secs(5),
                fetch_public_events(
                    std::slice::from_ref(&relay),
                    vec![Filter::new().kind(Kind::from(1)).author(keys.public_key())],
                    8,
                ),
            )
            .await
            .expect("the relay answers")
            .unwrap();
            server.abort();
            let _ = server.await;
            assert_eq!(fetched.events, vec![event.clone()]);
            assert!(!fetched.complete);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anonymous_directory_fetch_accepts_profiles_after_optional_auth_challenge() {
        assert_anonymous_profiles_after_optional_auth_challenge(false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anonymous_directory_fetch_completes_after_optional_auth_challenge() {
        assert_anonymous_profiles_after_optional_auth_challenge(true).await;
    }

    async fn assert_anonymous_profiles_after_optional_auth_challenge(with_completion: bool) {
        let keys = Keys::generate();
        let profile = signed_event(&keys, Kind::Metadata, r#"{"name":"jack"}"#);
        let expected_id = profile.id.to_hex();
        let fetcher = NostrSdkDirectoryRelayFetcher::standalone();
        // Pin the anonymous policy independently of AUTH/event scheduling.
        let (listener, endpoint) = loopback_listener().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            while let Some(request) = next_request(&mut socket).await {
                let subscription = request[1].as_str().unwrap();
                socket
                    .send(Message::Text(r#"["AUTH","optional-challenge"]"#.into()))
                    .await
                    .unwrap();
                let replies = [
                    json!(["EVENT", subscription, profile]),
                    json!(["EOSE", subscription]),
                ];
                if send_frames(&mut socket, replies).await.is_err() {
                    return;
                }
                // Keep the connection alive until the bounded fetch shuts down.
            }
        });
        let request = author_request(vec![endpoint], &keys.public_key().to_hex(), &[0], 4);
        let result = timeout(Duration::from_secs(5), async {
            if with_completion {
                let outcome = fetcher
                    .fetch_directory_events_with_completion(request)
                    .await?;
                assert!(outcome.complete, "public read must reach EOSE after AUTH");
                Ok(outcome.records)
            } else {
                fetcher.fetch_directory_events(request).await
            }
        })
        .await;
        server.abort();
        let _ = server.await;
        let records = result.unwrap().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].event.id, expected_id);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lookup_reuses_only_its_socket() {
        use tokio::sync::mpsc;
        let (listener, endpoint) = loopback_listener().await;
        let keys = Keys::generate();
        let newer = signed_event(&keys, Kind::Metadata, r#"{"name":"new"}"#);
        let older = signed_event(&keys, Kind::Metadata, r#"{"name":"old"}"#);
        let expected = [older.id.to_hex(), newer.id.to_hex()];
        let (seen, mut requests) = mpsc::unbounded_channel();
        let (closed, mut disconnects) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut sockets = JoinSet::new();
            for connection in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let (seen, closed) = (seen.clone(), closed.clone());
                let (older, newer) = (older.clone(), newer.clone());
                sockets.spawn(async move {
                    let mut socket = accept_async(stream).await.unwrap();
                    let mut round = 0;
                    while let Some(frame) = next_request(&mut socket).await {
                        let id = frame[1].as_str().unwrap();
                        seen.send((connection, id.to_owned())).unwrap();
                        round += 1;
                        if connection == 0 && round == 3 {
                            break;
                        }
                        if connection == 1 && round == 2 {
                            continue;
                        }
                        let event = if connection == 0 && round == 1 {
                            &older
                        } else {
                            &newer
                        };
                        send_frames(
                            &mut socket,
                            [json!(["EVENT", id, event]), json!(["EOSE", id])],
                        )
                        .await
                        .unwrap();
                    }
                    closed.send(connection).unwrap();
                });
            }
            while let Some(result) = sockets.join_next().await {
                result.unwrap();
            }
        });

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let request = author_request(vec![endpoint], &keys.public_key().to_hex(), &[0], 4);
        let fetch = || plane.fetch_events_with_completion(request.clone());
        let result = timeout(Duration::from_secs(8), async {
            tokio::select! {
                () = plane.with_member_lookup(async {
                    for expected in &expected {
                        let reply = fetch().await.unwrap();
                        assert!(reply.complete);
                        assert_eq!(&reply.records[0].event.id, expected);
                    }
                    let lost = fetch().await.unwrap();
                    assert!(!lost.complete, "a sent REQ lost before EOSE stays incomplete");
                    assert!(lost.complete_endpoints.is_empty());
                    let reply = fetch().await.unwrap();
                    assert!(reply.complete, "the next read uses a fresh connection");
                    assert_eq!(reply.records[0].event.id, expected[1]);
                    fetch().await.unwrap();
                }) => panic!("the last read must remain pending"),
                () = async {
                    let mut ids = HashSet::new();
                    for expected in [0, 0, 0, 1, 1] {
                        let (connection, id) = requests.recv().await.unwrap();
                        assert_eq!(connection, expected);
                        assert!(ids.insert((connection, id)), "each read needs a fresh REQ");
                    }
                } => {}
            }
            assert_eq!(disconnects.recv().await, Some(0));
            assert_eq!(disconnects.recv().await, Some(1));

            plane
                .with_member_lookup(async {
                    let reply = fetch().await.unwrap();
                    assert!(reply.complete);
                    assert_eq!(reply.records[0].event.id, expected[1]);
                    assert_eq!(requests.recv().await.unwrap().0, 2);
                    plane.shutdown(Duration::from_secs(2)).await;
                    assert_eq!(
                        disconnects.recv().await,
                        Some(2),
                        "shutdown closes idle lookup sockets"
                    );
                    assert_eq!(fetch().await.unwrap_err(), DIRECTORY_PLANE_SHUTTING_DOWN);
                })
                .await;
        })
        .await;
        server.abort();
        result.unwrap();
    }

    #[derive(Clone, Copy)]
    enum PlainPoolRelayAction {
        Answer,
        DropBeforeReply,
        SendEventThenDrop,
        StaySilent,
    }

    fn drop_mid_reply(connection: usize, reqs: usize) -> PlainPoolRelayAction {
        if connection == 0 && reqs == 2 {
            PlainPoolRelayAction::SendEventThenDrop
        } else {
            PlainPoolRelayAction::Answer
        }
    }

    fn relay_lists(keys: &Keys) -> [Event; 2] {
        [10002_u16, 10050].map(|kind| signed_event(keys, Kind::from(kind), ""))
    }

    struct PlainPoolTestRelay {
        endpoint: TransportEndpoint,
        req_rx: tokio::sync::mpsc::UnboundedReceiver<usize>,
        closed_rx: tokio::sync::mpsc::UnboundedReceiver<usize>,
        server: JoinHandle<()>,
    }

    impl PlainPoolTestRelay {
        fn assert_shared_redial(
            &mut self,
            fetched: Vec<DirectoryRelayEventRecord>,
            expected_ids: Vec<String>,
            replacement_requests: usize,
        ) {
            let mut got_ids: Vec<_> = fetched.into_iter().map(|r| r.event.id).collect();
            got_ids.sort();
            assert_eq!(got_ids, expected_ids, "every sibling query must recover");
            let conns: Vec<_> = std::iter::from_fn(|| self.req_rx.try_recv().ok()).collect();
            assert_eq!(conns.first(), Some(&0));
            let replacement = &conns[conns.partition_point(|&connection| connection == 0)..];
            assert_eq!(
                replacement.len(),
                replacement_requests,
                "only unanswered siblings need a replacement REQ"
            );
            assert!(
                replacement.iter().all(|&connection| connection == 1),
                "siblings share one replacement"
            );
        }
    }

    async fn spawn_plain_pool_relay(
        events_by_kind: HashMap<u64, Event>,
        drop_conn0_after_reqs: Option<(usize, oneshot::Receiver<()>)>,
        on_req: impl Fn(usize, usize) -> PlainPoolRelayAction + Send + Sync + 'static,
    ) -> PlainPoolTestRelay {
        use tokio::sync::mpsc::unbounded_channel;
        let (listener, endpoint) = loopback_listener().await;
        let (req_tx, req_rx) = unbounded_channel::<usize>();
        let (closed_tx, closed_rx) = unbounded_channel::<usize>();
        let events_by_kind = Arc::new(events_by_kind);
        let on_req = Arc::new(on_req);
        let drop_conn0 = Arc::new(tokio::sync::Mutex::new(drop_conn0_after_reqs));

        let server = tokio::spawn(async move {
            let mut conn_idx = 0usize;
            let mut tasks = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let connection = conn_idx;
                conn_idx += 1;
                let req_tx = req_tx.clone();
                let closed_tx = closed_tx.clone();
                let events_by_kind = events_by_kind.clone();
                let on_req = on_req.clone();
                let drop_conn0 = drop_conn0.clone();
                tasks.spawn(async move {
                    let mut socket = accept_async(stream).await.unwrap();
                    let mut drop_gate = if connection == 0 {
                        drop_conn0.lock().await.take()
                    } else {
                        None
                    };
                    let mut reqs = 0usize;
                    loop {
                        let next = if let Some((after_reqs, rx)) = drop_gate.as_mut()
                            && reqs == *after_reqs
                        {
                            tokio::select! {
                                biased;
                                _ = rx => break,
                                frame = socket.next() => frame,
                            }
                        } else {
                            socket.next().await
                        };
                        let Some(Ok(message)) = next else {
                            break;
                        };
                        let Message::Text(text) = message else {
                            continue;
                        };
                        let frame: Value = serde_json::from_str(&text).unwrap();
                        if frame[0] != "REQ" {
                            continue;
                        }
                        reqs += 1;
                        let _ = req_tx.send(connection);
                        let action = on_req(connection, reqs);
                        if matches!(action, PlainPoolRelayAction::DropBeforeReply) {
                            break;
                        }
                        if matches!(action, PlainPoolRelayAction::StaySilent) {
                            continue;
                        }
                        let id = frame[1].as_str().unwrap();
                        let kind = frame[2]["kinds"][0].as_u64().unwrap();
                        let event = events_by_kind.get(&kind).expect("event fixture for kind");
                        send_frames(&mut socket, [json!(["EVENT", id, event])])
                            .await
                            .unwrap();
                        if matches!(action, PlainPoolRelayAction::SendEventThenDrop) {
                            // Dropping TCP with unread sibling REQs can reset the socket before
                            // the client reads the EVENT. Its pong proves the frame arrived.
                            socket
                                .send(Message::Ping(b"after-event".as_slice().into()))
                                .await
                                .unwrap();
                            loop {
                                match socket.next().await.unwrap().unwrap() {
                                    Message::Pong(data) if data.as_ref() == b"after-event" => break,
                                    Message::Text(text) => {
                                        let frame: Value = serde_json::from_str(&text).unwrap();
                                        if frame[0] == "REQ" {
                                            let _ = req_tx.send(connection);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            break;
                        }
                        send_frames(&mut socket, [json!(["EOSE", id])])
                            .await
                            .unwrap();
                    }
                    let _ = closed_tx.send(connection);
                });
            }
            while let Some(res) = tasks.join_next().await {
                res.unwrap();
            }
        });

        PlainPoolTestRelay {
            endpoint,
            req_rx,
            closed_rx,
            server,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_directory_fetch_reuses_idle_socket_redials_on_close_and_closes_on_shutdown() {
        let keys = Keys::generate();
        let profile = signed_event(&keys, Kind::Metadata, r#"{"name":"alice"}"#);
        let expected_id = profile.id.to_hex();
        let (drop_conn0_tx, drop_conn0_rx) = oneshot::channel::<()>();
        let mut relay = spawn_plain_pool_relay(
            HashMap::from([(0, profile)]),
            Some((2, drop_conn0_rx)),
            |_, _| PlainPoolRelayAction::Answer,
        )
        .await;

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let request = author_request(
            vec![relay.endpoint.clone()],
            &keys.public_key().to_hex(),
            &[0],
            4,
        );

        let result = timeout(Duration::from_secs(8), async {
            // First two sequential fetches share TCP connection 0.
            let first = plane.fetch_events(request.clone()).await.unwrap();
            assert_eq!(first.len(), 1);
            assert_eq!(first[0].event.id, expected_id);
            assert_eq!(relay.req_rx.recv().await, Some(0));

            let second = plane.fetch_events(request.clone()).await.unwrap();
            assert_eq!(second.len(), 1);
            assert_eq!(second[0].event.id, expected_id);
            assert_eq!(
                relay.req_rx.recv().await,
                Some(0),
                "second plain fetch must reuse the pooled socket"
            );

            // Drop connection 0 while idle; next fetch must transparently redial connection 1.
            let _ = drop_conn0_tx.send(());
            assert_eq!(relay.closed_rx.recv().await, Some(0));

            let third = plane.fetch_events(request.clone()).await.unwrap();
            assert_eq!(third.len(), 1);
            assert_eq!(third[0].event.id, expected_id);
            assert_eq!(
                relay.req_rx.recv().await,
                Some(1),
                "fetch after idle disconnect must redial on a fresh socket"
            );

            // Plane shutdown closes idle pooled connection 1 immediately.
            plane.shutdown(Duration::from_secs(2)).await;
            assert_eq!(
                relay.closed_rx.recv().await,
                Some(1),
                "plane shutdown must close idle pooled plain sockets"
            );
            assert_eq!(
                plane.fetch_events(request).await.unwrap_err(),
                DIRECTORY_PLANE_SHUTTING_DOWN
            );
        })
        .await;
        relay.server.abort();
        result.unwrap();
    }

    #[tokio::test]
    async fn plain_directory_fetch_idle_reaper_closes_socket_after_ttl() {
        let keys = Keys::generate();
        let profile = signed_event(&keys, Kind::Metadata, r#"{"name":"ttl"}"#);
        let mut relay = spawn_plain_pool_relay(HashMap::from([(0, profile)]), None, |_, _| {
            PlainPoolRelayAction::Answer
        })
        .await;

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let request = author_request(
            vec![relay.endpoint.clone()],
            &keys.public_key().to_hex(),
            &[0],
            4,
        );

        let fetched = timeout(Duration::from_secs(4), plane.fetch_events(request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.len(), 1);
        assert_eq!(plane.lock_state().idle_plain_count(), 1);

        // Advance paused Tokio time past the production 30 s idle TTL so the
        // reaper fires without needing any test-only TTL seam on production state.
        tokio::time::pause();
        tokio::time::advance(PLAIN_CONNECTION_IDLE_TTL + Duration::from_secs(1)).await;
        tokio::time::resume();

        let closed = timeout(Duration::from_secs(4), relay.closed_rx.recv())
            .await
            .unwrap();
        assert_eq!(
            closed,
            Some(0),
            "idle reaper must close pooled socket after PLAIN_CONNECTION_IDLE_TTL elapses"
        );
        assert_eq!(plane.lock_state().idle_plain_count(), 0);
        assert!(
            !plane.lock_state().plain_shutdown_tasks.is_empty(),
            "idle reaper must hand TTL-expired sockets to plain_shutdown_tasks"
        );
        plane.shutdown(Duration::from_secs(2)).await;
        relay.server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_directory_fetch_redials_all_sibling_queries_on_stale_pooled_socket() {
        let keys = Keys::generate();
        let pubkey_hex = keys.public_key().to_hex();
        let [nip65, inbox] = relay_lists(&keys);
        let mut expected_ids = vec![nip65.id.to_hex(), inbox.id.to_hex()];
        expected_ids.sort();

        // Connection 0 answers warmup (reqs == 1), then drops immediately on pooled 2-query read.
        let mut relay = spawn_plain_pool_relay(
            HashMap::from([(10002, nip65), (10050, inbox)]),
            None,
            |connection, reqs| {
                if connection == 0 && reqs >= 2 {
                    PlainPoolRelayAction::DropBeforeReply
                } else {
                    PlainPoolRelayAction::Answer
                }
            },
        )
        .await;

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let warmup = author_request(vec![relay.endpoint.clone()], &pubkey_hex, &[10002], 4);
        let multi = author_request(
            vec![relay.endpoint.clone()],
            &pubkey_hex,
            &[10002, 10050],
            4,
        );

        let result = timeout(Duration::from_secs(8), async {
            assert_eq!(plane.fetch_events(warmup).await.unwrap().len(), 1);
            assert_eq!(relay.req_rx.recv().await, Some(0));

            let fetched = plane.fetch_events(multi).await.unwrap();
            relay.assert_shared_redial(fetched, expected_ids, 2);
            plane.shutdown(Duration::from_secs(2)).await;
        })
        .await;
        relay.server.abort();
        result.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_directory_fetch_does_not_redial_after_mid_stream_disconnect() {
        let keys = Keys::generate();
        let pubkey_hex = keys.public_key().to_hex();
        let event = EventBuilder::new(Kind::from(10002_u16), "")
            .finalize(&keys)
            .unwrap();
        let expected_id = event.id.to_hex();
        let mut relay =
            spawn_plain_pool_relay(HashMap::from([(10002, event)]), None, drop_mid_reply).await;

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let make_request =
            || author_request(vec![relay.endpoint.clone()], &pubkey_hex, &[10002], 4);

        let result = timeout(Duration::from_secs(8), async {
            assert_eq!(plane.fetch_events(make_request()).await.unwrap().len(), 1);
            assert_eq!(relay.req_rx.recv().await, Some(0));

            // Second read reuses connection 0, receives an event, and sees a mid-stream
            // disconnect. It must keep that partial reply without redialing or double-charging
            // the shared query budget, and evict the unhealthy socket from the pool.
            let mid_stream = plane.fetch_events(make_request()).await.unwrap();
            assert_eq!(mid_stream.len(), 1);
            assert_eq!(mid_stream[0].event.id, expected_id);
            assert_eq!(relay.req_rx.recv().await, Some(0));
            assert!(
                relay.req_rx.try_recv().is_err(),
                "mid-stream disconnect after kept bytes must not trigger a redial"
            );
            assert_eq!(
                plane.lock_state().plain_shutdown_tasks.len(),
                1,
                "evicting an unhealthy socket at return must track its shutdown in plain_shutdown_tasks"
            );

            // A subsequent fetch must dial a fresh connection because connection 0 was evicted.
            let next = plane.fetch_events(make_request()).await.unwrap();
            assert_eq!(next.len(), 1);
            assert_eq!(relay.req_rx.recv().await, Some(1));
            plane.shutdown(Duration::from_secs(2)).await;
        })
        .await;
        relay.server.abort();
        result.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_directory_fetch_sibling_redial_restores_health_and_preserves_partial_reply() {
        let keys = Keys::generate();
        let pubkey_hex = keys.public_key().to_hex();
        let kinds = [10002_u16, 10050, 10000, 10001, 10003];
        let mut events_by_kind = HashMap::new();
        let mut expected_ids = Vec::new();
        for kind in kinds {
            let ev = signed_event(&keys, Kind::from(kind), "");
            expected_ids.push(ev.id.to_hex());
            events_by_kind.insert(u64::from(kind), ev);
        }
        expected_ids.sort();

        // Connection 0 answers warmup (reqs == 1), then on the 5-query batch sends one event
        // to the first sibling and disconnects mid-stream so concurrent siblings + the 5th
        // buffered query must coordinate one redial onto connection 1 without false cancel or
        // sticky-unhealthy poisoning.
        let mut relay = spawn_plain_pool_relay(events_by_kind, None, drop_mid_reply).await;

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let warmup = author_request(vec![relay.endpoint.clone()], &pubkey_hex, &[10002], 4);
        let five_queries = author_request(vec![relay.endpoint.clone()], &pubkey_hex, &kinds, 4);

        let result = timeout(Duration::from_secs(8), async {
            assert_eq!(plane.fetch_events(warmup.clone()).await.unwrap().len(), 1);
            assert_eq!(relay.req_rx.recv().await, Some(0));

            let fetched = plane.fetch_events(five_queries).await.unwrap();
            relay.assert_shared_redial(fetched, expected_ids, 4);

            // Replacement connection 1 must have restored health and returned to the pool.
            let after = plane.fetch_events(warmup).await.unwrap();
            assert_eq!(after.len(), 1);
            assert_eq!(
                relay.req_rx.recv().await,
                Some(1),
                "healthy replacement connection 1 must be pooled and reused by the next fetch"
            );
            plane.shutdown(Duration::from_secs(2)).await;
        })
        .await;
        relay.server.abort();
        result.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_directory_fetch_failed_redial_preserves_sibling_records() {
        let keys = Keys::generate();
        let pubkey_hex = keys.public_key().to_hex();
        let [nip65, inbox] = relay_lists(&keys);
        let expected_ids: HashSet<String> = [nip65.id.to_hex(), inbox.id.to_hex()].into();
        let events_by_kind = HashMap::from([(10002_u64, nip65), (10050, inbox)]);

        let (listener, endpoint) = loopback_listener().await;

        // Accept ONLY connection 0 and drop the listener immediately after so
        // any replacement dial fails with ECONNREFUSED. Connection 0 answers
        // warmup (reqs == 1), then on the 2-query lookup answers whichever
        // sibling arrives first (`reqs == 2`) and drops the socket before
        // answering the second sibling.
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(listener);
            let mut socket = accept_async(stream).await.unwrap();
            let mut reqs = 0usize;
            while let Some(frame) = next_request(&mut socket).await {
                reqs += 1;
                let id = frame[1].as_str().unwrap();
                let kind = frame[2]["kinds"][0].as_u64().unwrap();
                let event = events_by_kind.get(&kind).unwrap();
                send_frames(
                    &mut socket,
                    [json!(["EVENT", id, event]), json!(["EOSE", id])],
                )
                .await
                .unwrap();
                if reqs == 2 {
                    let _ = socket.close(None).await;
                    break;
                }
            }
        });

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let warmup = author_request(vec![endpoint.clone()], &pubkey_hex, &[10002], 4);
        let two_queries = author_request(vec![endpoint], &pubkey_hex, &[10002, 10050], 4);

        let result = timeout(Duration::from_secs(8), async {
            assert_eq!(plane.fetch_events(warmup).await.unwrap().len(), 1);
            let fetched = plane
                .fetch_events(two_queries)
                .await
                .expect("failed redial on one sibling must preserve the verified sibling record");
            assert_eq!(fetched.len(), 1);
            assert!(expected_ids.contains(&fetched[0].event.id));
            plane.shutdown(Duration::from_secs(2)).await;
        })
        .await;
        server.abort();
        result.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_directory_fetch_silent_reused_relay_does_not_redial() {
        let keys = Keys::generate();
        let profile = signed_event(&keys, Kind::Metadata, r#"{"name":"silent"}"#);
        let events_by_kind = HashMap::from([(0, profile)]);

        // Connection 0 answers warmup (reqs == 1), then stays open and silent
        // on reqs == 2. Connection 1 answers normally.
        let mut relay = spawn_plain_pool_relay(events_by_kind, None, |connection, reqs| {
            if connection == 0 && reqs == 2 {
                PlainPoolRelayAction::StaySilent
            } else {
                PlainPoolRelayAction::Answer
            }
        })
        .await;

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let request = author_request(
            vec![relay.endpoint.clone()],
            &keys.public_key().to_hex(),
            &[0],
            4,
        );

        let result = timeout(Duration::from_secs(10), async {
            assert_eq!(plane.fetch_events(request.clone()).await.unwrap().len(), 1);
            assert_eq!(relay.req_rx.recv().await, Some(0));

            let started = Instant::now();
            let err = plane
                .fetch_events(request.clone())
                .await
                .expect_err("zero-byte timeout on the only warm relay must fail as unresolved instead of returning Ok([])");
            let elapsed = started.elapsed();
            assert!(
                err.contains("no directory relay answered during read"),
                "unexpected error: {err}"
            );
            assert_eq!(
                relay.req_rx.recv().await,
                Some(0),
                "warm fetch must send once on reused connection 0"
            );
            assert!(
                relay.req_rx.try_recv().is_err(),
                "a live, silent relay must not trigger a redial"
            );
            assert!(
                elapsed < DIRECTORY_RELAY_FETCH_WAIT + Duration::from_secs(1),
                "silent reused relay must stay within the 3 s query budget (elapsed={elapsed:?})"
            );

            // The timed-out connection 0 must not be returned to the idle pool,
            // so the next fetch dials connection 1 and succeeds.
            let recovered = plane.fetch_events(request).await.unwrap();
            assert_eq!(recovered.len(), 1);
            assert_eq!(relay.req_rx.recv().await, Some(1));
            plane.shutdown(Duration::from_secs(2)).await;
        })
        .await;
        relay.server.abort();
        result.unwrap();
    }

    #[tokio::test]
    async fn plain_idle_pool_enforces_per_relay_and_total_caps() {
        let mut state = DirectoryRelayPlaneState::default();
        let base = Instant::now();
        let make_conn = || StrictConnection {
            client: ScopedDirectoryClient::new(),
        };

        let relay_a = RelayUrl::parse("wss://relay-a.example").unwrap();
        let mut evicted_total = Vec::new();
        for idx in 0..=MAX_IDLE_PLAIN_PER_RELAY {
            evicted_total.extend(state.return_idle_plain_locked(
                relay_a.clone(),
                make_conn(),
                base + Duration::from_millis(idx as u64),
            ));
        }
        assert_eq!(evicted_total.len(), 1);
        assert_eq!(state.idle_plain_count(), MAX_IDLE_PLAIN_PER_RELAY);

        for idx in 0..(MAX_IDLE_PLAIN_CONNECTIONS + 2) {
            let url = RelayUrl::parse(&format!("wss://relay-{idx}.example")).unwrap();
            evicted_total.extend(state.return_idle_plain_locked(
                url,
                make_conn(),
                base + Duration::from_secs(1) + Duration::from_millis(idx as u64),
            ));
        }
        assert_eq!(state.idle_plain_count(), MAX_IDLE_PLAIN_CONNECTIONS);
        assert!(
            !state.idle_plain.contains_key(&relay_a),
            "oldest idle relay must be evicted first when total cap is reached"
        );
        shutdown_connections(evicted_total).await;
        let remaining: Vec<StrictConnection> = state
            .idle_plain
            .drain()
            .flat_map(|(_, q)| q.into_iter().map(|e| e.connection))
            .collect();
        shutdown_connections(remaining).await;
    }

    #[tokio::test]
    async fn plain_shutdown_tasks_reap_refuse_after_shutdown_and_abort_on_drop() {
        let mut state = DirectoryRelayPlaneState::default();
        let make_conn = || StrictConnection {
            client: ScopedDirectoryClient::new(),
        };

        // Background shutdown tasks are tracked in `plain_shutdown_tasks` and
        // completed handles are reaped on the next call.
        let inline = state.spawn_plain_shutdown_locked(vec![make_conn()]);
        assert!(inline.is_empty());
        assert_eq!(state.plain_shutdown_tasks.len(), 1);
        let (done_tx, done_rx) = oneshot::channel::<()>();
        state.plain_shutdown_tasks.spawn(async move {
            let _ = done_tx.send(());
        });
        done_rx.await.unwrap();
        // Yield until the spawned shutdown task completes, then confirm reaping.
        timeout(Duration::from_secs(2), async {
            loop {
                let inline = state.spawn_plain_shutdown_locked(Vec::new());
                assert!(inline.is_empty());
                if state.plain_shutdown_tasks.is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completed plain shutdown tasks must be reaped");

        // Once shutting_down is set, no new tasks are spawned; connections are
        // returned for inline shutdown outside the lock.
        state.shutting_down = true;
        let inline = state.spawn_plain_shutdown_locked(vec![make_conn()]);
        assert_eq!(inline.len(), 1);
        assert!(state.plain_shutdown_tasks.is_empty());
        shutdown_connections(inline).await;

        // Aborting a tracked `ScopedDirectoryClient` shutdown before its first
        // poll must not invoke `ScopedDirectoryClient::drop`'s detached
        // `runtime.spawn` fallback.
        let metrics = tokio::runtime::Handle::current().metrics();
        let baseline_tasks = metrics.num_alive_tasks();
        // First confirm the metric detects the detached fallback on an
        // untracked `ScopedDirectoryClient::drop`.
        drop(ScopedDirectoryClient::new());
        assert_eq!(
            metrics.num_alive_tasks(),
            baseline_tasks + 1,
            "untracked ScopedDirectoryClient::drop must spawn its safety-net task"
        );
        timeout(Duration::from_secs(2), async {
            while metrics.num_alive_tasks() > baseline_tasks {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("untracked drop safety-net task must finish");

        let mut tracked_state = DirectoryRelayPlaneState::default();
        assert!(
            tracked_state
                .spawn_plain_shutdown_locked(vec![make_conn()])
                .is_empty()
        );
        assert_eq!(metrics.num_alive_tasks(), baseline_tasks + 1);
        // Drop immediately before yielding so the JoinSet task is cancelled
        // before its first poll.
        drop(tracked_state);
        tokio::task::yield_now().await;
        assert_eq!(
            metrics.num_alive_tasks(),
            baseline_tasks,
            "aborting a tracked plain shutdown task must not spawn a detached Drop fallback"
        );

        // Dropping `DirectoryRelayPlaneState` aborts any in-flight shutdown task.
        let (aborted_tx, aborted_rx) = oneshot::channel::<()>();
        state.plain_shutdown_tasks.spawn(async move {
            let _guard = aborted_tx;
            std::future::pending::<()>().await;
        });
        drop(state);
        assert!(
            timeout(Duration::from_secs(2), aborted_rx)
                .await
                .expect("drop must abort in-flight plain shutdown task promptly")
                .is_err()
        );
    }

    #[tokio::test]
    async fn directory_plane_shutdown_drains_and_aborts_plain_shutdown_tasks() {
        // Case 1: `shutdown` awaits in-flight plain shutdown tasks within its budget.
        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let completed = Arc::new(AtomicBool::new(false));
        let completed_clone = Arc::clone(&completed);
        plane.lock_state().plain_shutdown_tasks.spawn(async move {
            let _ = release_rx.await;
            completed_clone.store(true, Ordering::Release);
        });

        let shutdown_plane = plane.clone();
        let mut shutdown_task = tokio::spawn(async move {
            shutdown_plane.shutdown(Duration::from_secs(2)).await;
        });
        tokio::task::yield_now().await;
        assert!(
            !shutdown_task.is_finished(),
            "shutdown must wait for in-flight plain shutdown tasks"
        );
        let _ = release_tx.send(());
        timeout(Duration::from_secs(2), &mut shutdown_task)
            .await
            .expect("shutdown must complete once plain shutdown tasks finish")
            .unwrap();
        assert!(completed.load(Ordering::Acquire));

        // Case 2: `shutdown` aborts plain shutdown tasks that exceed its budget
        // and waits for them to finish before returning.
        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let (aborted_tx, mut aborted_rx) = oneshot::channel::<()>();
        plane.lock_state().plain_shutdown_tasks.spawn(async move {
            let _guard = aborted_tx;
            std::future::pending::<()>().await;
        });
        plane.shutdown(Duration::from_millis(20)).await;
        assert!(
            matches!(
                aborted_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            ),
            "timed-out plain shutdown task must already be aborted and dropped before shutdown returns"
        );

        // Case 3: timing out a tracked `ScopedDirectoryClient` shutdown does
        // not leave a detached `Drop` fallback task running after `shutdown`.
        let metrics = tokio::runtime::Handle::current().metrics();
        let baseline_tasks = metrics.num_alive_tasks();
        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let inline = plane
            .lock_state()
            .spawn_plain_shutdown_locked(vec![StrictConnection {
                client: ScopedDirectoryClient::new(),
            }]);
        assert!(inline.is_empty());
        plane.shutdown(Duration::ZERO).await;
        assert_eq!(
            metrics.num_alive_tasks(),
            baseline_tasks,
            "timed-out plane shutdown must not leave detached ScopedDirectoryClient drop tasks"
        );
    }

    #[tokio::test]
    async fn plain_redial_tracks_stale_socket_shutdown_in_pool() {
        let keys = Keys::generate();
        let profile = signed_event(&keys, Kind::Metadata, r#"{"name":"redial"}"#);
        let relay = spawn_plain_pool_relay(HashMap::from([(0, profile)]), None, |connection, _| {
            if connection == 0 {
                PlainPoolRelayAction::DropBeforeReply
            } else {
                PlainPoolRelayAction::Answer
            }
        })
        .await;

        let relay_url = RelayUrl::parse(&relay.endpoint.0).unwrap();
        let cancel = CancellationToken::new();
        let conn = StrictConnection::connect(
            &relay_url,
            true,
            Instant::now() + DIRECTORY_RELAY_CONNECT_WAIT,
            &cancel,
        )
        .await
        .unwrap();
        let entry = PlainEndpointConnection::new(relay_url, conn, true);
        let query = DirectoryEventQuery::new(0, vec![keys.public_key().to_hex()], 4);
        let filter = directory_query_filter(&query, false).unwrap();
        let limits = FiniteLimits {
            max_items: usize::MAX,
            max_event_bytes: DIRECTORY_REPLY_MAX_BYTES,
            timeout: DIRECTORY_RELAY_FETCH_WAIT,
        };
        let budget = FiniteSharedBudget::new(DIRECTORY_REPLY_MAX_BYTES);
        let pool = Arc::new(Mutex::new(DirectoryRelayPlaneState::default()));

        let reply = fetch_plain_query_on_endpoint(
            &entry,
            filter,
            limits,
            &budget,
            Instant::now() + DIRECTORY_RELAY_FETCH_WAIT,
            &cancel,
            Some(&pool),
        )
        .await
        .expect("redial on empty reused disconnect must succeed");
        assert_eq!(reply.events.len(), 1);
        assert_eq!(
            pool.lock().unwrap().plain_shutdown_tasks.len(),
            1,
            "redial must track the stale socket's shutdown in the pool's plain_shutdown_tasks"
        );

        let mut drained = std::mem::take(&mut pool.lock().unwrap().plain_shutdown_tasks);
        while drained.join_next().await.is_some() {}
        entry.slot.into_inner().connection.client.shutdown().await;
        relay.server.abort();
    }

    #[tokio::test]
    async fn plain_directory_fetch_warm_relay_reads_while_cold_relay_handshake_stalls() {
        let keys = Keys::generate();
        let pubkey_hex = keys.public_key().to_hex();
        let profile = signed_event(&keys, Kind::Metadata, r#"{"name":"warm"}"#);
        let expected_id = profile.id.to_hex();
        let cold = signed_event(&keys, Kind::Metadata, r#"{"name":"cold"}"#);
        let cold_id = cold.id.to_hex();

        let mut warm_relay = spawn_plain_pool_relay(HashMap::from([(0, profile)]), None, |_, _| {
            PlainPoolRelayAction::Answer
        })
        .await;

        // Cold relay accepts TCP and holds its WebSocket handshake until
        // released so the test verifies BOTH that the warm relay receives its
        // REQ immediately AND that a slow cold handshake still gets its full
        // `DIRECTORY_RELAY_CONNECT_WAIT` + `DIRECTORY_RELAY_FETCH_WAIT` window.
        let (cold_listener, cold_endpoint) = loopback_listener().await;
        let (accepted_tx, accepted_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let (requested_tx, requested_rx) = oneshot::channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        let cold_server = tokio::spawn(async move {
            let (stream, _) = cold_listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            let _ = release_rx.await;
            let Ok(mut socket) = accept_async(stream).await else {
                return;
            };
            let frame = next_request(&mut socket).await.unwrap();
            requested_tx.send(()).unwrap();
            reply_rx.await.unwrap();
            send_frames(
                &mut socket,
                [json!(["EVENT", frame[1], cold]), json!(["EOSE", frame[1]])],
            )
            .await
            .unwrap();
        });

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let warmup = author_request(vec![warm_relay.endpoint.clone()], &pubkey_hex, &[0], 4);
        let mixed = author_request(
            vec![warm_relay.endpoint.clone(), cold_endpoint],
            &pubkey_hex,
            &[0],
            4,
        );

        let result = timeout(Duration::from_secs(10), async {
            assert_eq!(plane.fetch_events(warmup).await.unwrap().len(), 1);
            assert_eq!(warm_relay.req_rx.recv().await, Some(0));

            let fetch_task = tokio::spawn({
                let plane = plane.clone();
                async move { plane.fetch_events(mixed).await }
            });

            // Wait until the cold relay has accepted TCP (handshake still
            // stalled), then verify the warm relay receives its REQ right away
            // BEFORE the cold handshake is released.
            accepted_rx.await.unwrap();
            let warm_conn = timeout(Duration::from_secs(2), warm_relay.req_rx.recv())
                .await
                .expect("warm relay must receive its REQ while cold relay handshake is stalled");
            assert_eq!(warm_conn, Some(0));

            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(4)).await;
            tokio::time::resume();
            release_tx.send(()).unwrap();
            requested_rx.await.unwrap();
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::time::resume();
            reply_tx.send(()).unwrap();
            let fetched = fetch_task.await.unwrap().unwrap();
            assert_eq!(fetched.len(), 2);
            assert_eq!(
                fetched
                    .into_iter()
                    .map(|r| r.event.id)
                    .collect::<HashSet<_>>(),
                HashSet::from([expected_id, cold_id])
            );
            plane.shutdown(Duration::from_secs(2)).await;
        })
        .await;
        warm_relay.server.abort();
        cold_server.abort();
        result.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_directory_fetch_stalled_redial_respects_query_deadline() {
        let keys = Keys::generate();
        let pubkey_hex = keys.public_key().to_hex();
        let profile = signed_event(&keys, Kind::Metadata, r#"{"name":"fast"}"#);
        let expected_id = profile.id.to_hex();

        let mut healthy_relay =
            spawn_plain_pool_relay(HashMap::from([(0, profile)]), None, |_, _| {
                PlainPoolRelayAction::Answer
            })
            .await;

        // Second relay answers warmup on connection 0, drops connection 0
        // without replying on the next REQ, and stalls connection 1's
        // replacement WebSocket handshake indefinitely.
        let (redial_listener, redial_endpoint) = loopback_listener().await;
        let (redial_accepted_tx, redial_accepted_rx) = oneshot::channel::<()>();
        let redial_server = tokio::spawn(async move {
            let (stream0, _) = redial_listener.accept().await.unwrap();
            let mut socket0 = accept_async(stream0).await.unwrap();
            let mut reqs = 0usize;
            while let Some(frame) = next_request(&mut socket0).await {
                reqs += 1;
                if reqs == 1 {
                    let id = frame[1].as_str().unwrap();
                    send_frames(&mut socket0, [json!(["EOSE", id])])
                        .await
                        .unwrap();
                } else {
                    // Drop reused connection 0 with zero bytes so the client
                    // attempts a replacement dial onto connection 1.
                    let _ = socket0.close(None).await;
                    break;
                }
            }
            drop(socket0);

            // Accept connection 1 TCP and stall its WebSocket handshake forever.
            let (_stream1, _) = redial_listener.accept().await.unwrap();
            let _ = redial_accepted_tx.send(());
            std::future::pending::<()>().await;
        });

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let endpoints = vec![healthy_relay.endpoint.clone(), redial_endpoint];
        let warmup = author_request(endpoints.clone(), &pubkey_hex, &[0], 4);
        let second = author_request(endpoints, &pubkey_hex, &[0], 4);

        let result = timeout(Duration::from_secs(8), async {
            assert_eq!(plane.fetch_events(warmup).await.unwrap().len(), 1);
            assert_eq!(healthy_relay.req_rx.recv().await, Some(0));

            let started = Instant::now();
            let fetched = plane.fetch_events(second).await.unwrap();
            let elapsed = started.elapsed();

            // Verify the replacement dial was actually attempted and stalled,
            // yet the caller still received the healthy relay's record inside
            // the 3 s query deadline (never waiting 8 s).
            assert!(
                redial_accepted_rx.await.is_ok(),
                "stale peer must attempt its replacement dial"
            );
            assert_eq!(fetched.len(), 1);
            assert_eq!(fetched[0].event.id, expected_id);
            assert!(
                elapsed < DIRECTORY_RELAY_FETCH_WAIT + Duration::from_secs(1),
                "stalled redial must not hold healthy relay's result past 3 s query budget (elapsed={elapsed:?})"
            );
            plane.shutdown(Duration::from_secs(2)).await;
        })
        .await;
        healthy_relay.server.abort();
        redial_server.abort();
        result.unwrap();
    }

    #[tokio::test]
    async fn plain_directory_fetch_slot_lock_wait_subtracts_from_query_deadline() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        // Live relay that accepts REQ and stays completely silent so the finite
        // read is bounded solely by `remaining` computed after `slot.read()`.
        let relay = spawn_plain_pool_relay(HashMap::new(), None, |_, _| {
            PlainPoolRelayAction::StaySilent
        })
        .await;
        let relay_url = RelayUrl::parse(relay.endpoint.as_str()).unwrap();
        let cancel = CancellationToken::new();
        let connection = StrictConnection::connect(
            &relay_url,
            true,
            Instant::now() + DIRECTORY_RELAY_CONNECT_WAIT,
            &cancel,
        )
        .await
        .unwrap();
        let entry = Arc::new(PlainEndpointConnection::new(relay_url, connection, false));
        let filter = Filter::new().kind(Kind::Metadata).author(pubkey).limit(4);
        let limits = FiniteLimits {
            max_items: usize::MAX,
            max_event_bytes: DIRECTORY_REPLY_MAX_BYTES,
            timeout: DIRECTORY_RELAY_FETCH_WAIT,
        };
        let budget = FiniteSharedBudget::new(DIRECTORY_REPLY_MAX_BYTES);

        // Pause Tokio time after TCP/WS connect so the 2 s simulated sibling
        // redial lock hold + remaining 1 s silent read run deterministically.
        tokio::time::pause();

        // Case 1: Sibling holds `slot.write()` for 2 s of the 3 s query
        // deadline, then releases onto a silent relay. The finite read must get
        // only the remaining ~1 s and end at ~3 s total (never 5 s).
        let write_guard = entry.slot.write().await;
        let started = Instant::now();
        let deadline = started + DIRECTORY_RELAY_FETCH_WAIT;
        let ((), reply) = tokio::join!(
            async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                drop(write_guard);
            },
            fetch_plain_query_on_endpoint(
                &entry,
                filter.clone(),
                limits,
                &budget,
                deadline,
                &cancel,
                None,
            ),
        );
        let reply =
            reply.expect("silent read after 2 s lock wait must still return TimedOut reply");
        let elapsed = started.elapsed();
        assert_eq!(reply.end, FiniteEnd::TimedOut);
        assert!(
            elapsed <= DIRECTORY_RELAY_FETCH_WAIT + Duration::from_millis(50),
            "lock wait + silent read must stay inside the 3 s deadline (elapsed={elapsed:?})"
        );
        assert!(
            entry.slot.read().await.timed_out.load(Ordering::Acquire),
            "timed-out slot must be marked timed_out without a follow-up write lock"
        );

        // Case 2: Sibling holds `slot.write()` past the entire 3 s deadline.
        // The waiting query must bail at 3 s without waiting for the writer.
        let write_guard = entry.slot.write().await;
        let started = Instant::now();
        let deadline = started + DIRECTORY_RELAY_FETCH_WAIT;
        let timed_out_on_lock =
            fetch_plain_query_on_endpoint(&entry, filter, limits, &budget, deadline, &cancel, None)
                .await;
        let elapsed = started.elapsed();
        drop(write_guard);
        assert!(timed_out_on_lock.is_none());
        assert!(
            elapsed <= DIRECTORY_RELAY_FETCH_WAIT + Duration::from_millis(50),
            "slot lock wait must not exceed the 3 s deadline (elapsed={elapsed:?})"
        );

        tokio::time::resume();
        let entry = Arc::into_inner(entry).unwrap();
        entry.slot.into_inner().connection.client.shutdown().await;
        relay.server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_directory_fetch_all_empty_disconnects_return_error() {
        let keys = Keys::generate();
        let mut relay = spawn_plain_pool_relay(HashMap::new(), None, |_, _| {
            PlainPoolRelayAction::DropBeforeReply
        })
        .await;

        let plane = DirectoryRelayPlane::new(Arc::new(NostrSdkDirectoryRelayFetcher));
        let request = author_request(
            vec![relay.endpoint.clone()],
            &keys.public_key().to_hex(),
            &[10002],
            4,
        );

        let result = timeout(Duration::from_secs(6), async {
            let err = plane
                .fetch_events(request)
                .await
                .expect_err("empty disconnect on only relay must fail instead of returning Ok([])");
            assert!(
                err.contains("no directory relay answered during read"),
                "unexpected error: {err}"
            );
            assert_eq!(
                relay.req_rx.recv().await,
                Some(0),
                "fresh relay must get only one attempt"
            );
            assert!(
                relay.req_rx.try_recv().is_err(),
                "fresh relay empty disconnect must not trigger an extra redial"
            );
            plane.shutdown(Duration::from_secs(2)).await;
        })
        .await;
        relay.server.abort();
        result.unwrap();
    }

    #[test]
    fn standalone_directory_fetcher_holds_no_client() {
        assert_eq!(
            std::mem::size_of::<NostrSdkDirectoryRelayFetcher>(),
            0,
            "standalone directory fetcher must not hold an idle shared SDK client"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn directory_plane_shutdown_aborts_uncooperative_cancellable_fetcher() {
        use tokio::sync::watch;

        struct UncooperativeFetcher {
            started: watch::Sender<bool>,
            active: Arc<AtomicUsize>,
        }

        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        #[async_trait]
        impl DirectoryRelayFetcher for UncooperativeFetcher {
            async fn fetch_directory_events(
                &self,
                _request: DirectoryFetchRequest,
            ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
                unreachable!("coalesced fetch uses the cancellable override")
            }

            async fn fetch_directory_events_cancellable(
                &self,
                _request: DirectoryFetchRequest,
                _cancel: CancellationToken,
            ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
                self.active.fetch_add(1, Ordering::SeqCst);
                let _guard = ActiveGuard(self.active.clone());
                let _ = self.started.send(true);
                // Intentionally ignore `_cancel` to prove shutdown aborts the
                // single supervisor task and drops this future before returning.
                std::future::pending::<()>().await;
                unreachable!()
            }
        }

        let (started_tx, mut started_rx) = watch::channel(false);
        let active = Arc::new(AtomicUsize::new(0));
        let plane = DirectoryRelayPlane::new(Arc::new(UncooperativeFetcher {
            started: started_tx,
            active: active.clone(),
        }));
        let request = DirectoryFetchRequest::new(
            vec![TransportEndpoint("wss://relay.example".into())],
            vec![DirectoryEventQuery::new(0, vec!["11".repeat(32)], 1)],
        )
        .unwrap();
        let waiter = tokio::spawn({
            let plane = plane.clone();
            async move { plane.fetch_events(request).await }
        });
        timeout(Duration::from_secs(2), started_rx.wait_for(|&s| s))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.load(Ordering::SeqCst), 1);

        plane.shutdown(Duration::from_millis(50)).await;
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "shutdown must abort and drop an uncooperative cancellable fetcher before returning"
        );
        assert!(
            waiter
                .await
                .unwrap()
                .expect_err("waiter receives shutdown error")
                .contains("shutting down")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signerless_inspection_handles_valid_and_invalid_queries() {
        let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let endpoint = TransportEndpoint(relay.url().await.to_string());
        let fetcher = NostrSdkDirectoryRelayFetcher::standalone();
        let author = Keys::generate().public_key().to_hex();
        for (author, expected) in [
            (author, Ok(Vec::new())),
            (
                "invalid-author".into(),
                Err(DirectoryInspectionError::InvalidRequest),
            ),
        ] {
            let result = fetcher
                .inspect_directory_events(
                    DirectoryFetchRequest::new(
                        vec![endpoint.clone()],
                        vec![DirectoryEventQuery::new(0, vec![author], 1)],
                    )
                    .unwrap(),
                    None,
                )
                .await;
            assert_eq!(result, expected);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inspection_preserves_auth_and_payment_closed_reasons() {
        for (reason, expected) in [
            (
                "auth-required: sign in",
                DirectoryInspectionError::AuthenticationRequired,
            ),
            (
                "payment-required: pay",
                DirectoryInspectionError::PaymentRequired,
            ),
            // mdk#3439: a public relay wraps the NIP-01 prefix in `ERROR: `.
            (
                "ERROR: auth-required: requested filter requires auth",
                DirectoryInspectionError::AuthenticationRequired,
            ),
            (
                "error: payment-required: pay",
                DirectoryInspectionError::PaymentRequired,
            ),
            (
                "rate-limited: slow down",
                DirectoryInspectionError::RateLimited,
            ),
            (
                "error: rate-limited: slow down",
                DirectoryInspectionError::RateLimited,
            ),
            // Unwrapped permanent prefixes stay Restricted; bare `error: <other>`
            // is a transient relay error, while `error:` wrapping a permanent
            // prefix keeps that classification.
            (
                "error: shutting down",
                DirectoryInspectionError::Unreachable,
            ),
            (
                "error: internal failure",
                DirectoryInspectionError::Unreachable,
            ),
            (
                "blocked: auth-required: sign in",
                DirectoryInspectionError::Restricted,
            ),
            (
                "restricted: members only",
                DirectoryInspectionError::Restricted,
            ),
            (
                "bad req: kind not allowed: 10050",
                DirectoryInspectionError::Restricted,
            ),
            (
                "invalid: filter rejected",
                DirectoryInspectionError::Restricted,
            ),
            ("error: blocked: no", DirectoryInspectionError::Restricted),
            ("error: restricted", DirectoryInspectionError::Restricted),
            ("error: blocked", DirectoryInspectionError::Restricted),
            (
                "error: error: auth-required: sign in",
                DirectoryInspectionError::Restricted,
            ),
        ] {
            let (listener, endpoint) = loopback_listener().await;
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut socket = accept_async(stream).await.unwrap();
                while let Some(request) = next_request(&mut socket).await {
                    send_frames(&mut socket, [json!(["CLOSED", request[1], reason])])
                        .await
                        .unwrap();
                }
            });
            let author = Keys::generate().public_key().to_hex();
            let request = author_request(vec![endpoint], &author, &[0], 1);
            let result = timeout(
                Duration::from_secs(5),
                NostrSdkDirectoryRelayFetcher::standalone().inspect_directory_events(request, None),
            )
            .await
            .expect("inspection completes");
            server.abort();
            assert_eq!(result, Err(expected));
        }
    }

    /// How [`spawn_inspection_relay`] answers each REQ.
    #[derive(Clone, Copy)]
    enum InspectionRelay {
        /// Close every REQ until the client authenticates, the way a relay
        /// that wraps the NIP-01 prefix does, sending its challenge (if
        /// `challenge`) after the CLOSED. Answer EOSE once authenticated.
        WrappedAuthRequired { challenge: bool },
        /// Challenge on connect and refuse the client's AUTH, then answer a
        /// REQ with EOSE once it has refused, and either close an inbox REQ
        /// as `auth-required:` or leave it unanswered.
        RefusesAuthOnConnect { closes_inbox: bool },
        /// Answer each REQ with an EOSE carrying this NIP-67 hint.
        SaysHint(&'static str),
        /// After the first authenticated retry, challenge again and hold its REQ open.
        RepeatsChallenge,
        /// After accepting AUTH, answer the retried inbox REQ with an auth hint.
        AuthHintAfterAuthentication,
        /// Accept the WebSocket handshake after the first delay, then answer
        /// each REQ's EOSE after the second.
        Slow { handshake: Duration, eose: Duration },
    }

    /// A loopback relay for one inspection. Returns its endpoint and the
    /// number of REQs it received.
    async fn spawn_inspection_relay(
        script: InspectionRelay,
    ) -> (
        TransportEndpoint,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let (listener, endpoint) = loopback_listener().await;
        let reqs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = reqs.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if let InspectionRelay::Slow { handshake, .. } = script {
                tokio::time::sleep(handshake).await;
            }
            let mut socket = accept_async(stream).await.unwrap();
            let mut authenticated = false;
            let (mut refused, mut held) = (false, Vec::new());
            if matches!(script, InspectionRelay::RefusesAuthOnConnect { .. }) {
                let _ = send_frames(&mut socket, [json!(["AUTH", "connect-challenge"])]).await;
            }
            while let Some(request) = next_text_frame(&mut socket).await {
                if request[0].as_str() == Some("REQ") {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
                let replies = match (request[0].as_str(), script) {
                    (Some("AUTH"), InspectionRelay::RefusesAuthOnConnect { .. }) => {
                        refused = true;
                        let mut replies =
                            vec![json!(["OK", request[1]["id"], false, "restricted: no"])];
                        replies.append(&mut held);
                        replies
                    }
                    (Some("REQ"), InspectionRelay::RefusesAuthOnConnect { closes_inbox }) => {
                        if request[2]["kinds"][0] == 1059 {
                            if !closes_inbox {
                                continue;
                            }
                            vec![json!(["CLOSED", request[1], "auth-required: sign in"])]
                        } else if refused {
                            vec![json!(["EOSE", request[1]])]
                        } else {
                            held.push(json!(["EOSE", request[1]]));
                            continue;
                        }
                    }
                    (Some("AUTH"), _) => {
                        authenticated = true;
                        vec![json!(["OK", request[1]["id"], true, ""])]
                    }
                    (Some("REQ"), InspectionRelay::AuthHintAfterAuthentication) => {
                        if authenticated {
                            vec![json!(["EOSE", request[1], ["auth"]])]
                        } else {
                            vec![
                                json!(["CLOSED", request[1], "auth-required: sign in"]),
                                json!(["AUTH", "inspection-challenge"]),
                                json!(["AUTH", "inspection-challenge"]),
                            ]
                        }
                    }
                    (Some("REQ"), InspectionRelay::RepeatsChallenge) => {
                        if authenticated {
                            vec![json!(["AUTH", "second-challenge"])]
                        } else {
                            vec![
                                json!(["CLOSED", request[1], "auth-required: sign in"]),
                                json!(["AUTH", "first-challenge"]),
                            ]
                        }
                    }
                    (Some("REQ"), InspectionRelay::WrappedAuthRequired { challenge })
                        if !authenticated =>
                    {
                        let mut replies = vec![json!([
                            "CLOSED",
                            request[1],
                            "ERROR: auth-required: requested filter requires auth"
                        ])];
                        if challenge {
                            replies.push(json!(["AUTH", "inspection-challenge"]));
                        }
                        replies
                    }
                    (Some("REQ"), InspectionRelay::SaysHint(hint)) => {
                        vec![json!(["EOSE", request[1], [hint]])]
                    }
                    (Some("REQ"), script) => {
                        if let InspectionRelay::Slow { eose, .. } = script {
                            tokio::time::sleep(eose).await;
                        }
                        vec![json!(["EOSE", request[1]])]
                    }
                    _ => continue,
                };
                if send_frames(&mut socket, replies).await.is_err() {
                    return;
                }
            }
        });
        (endpoint, reqs, server)
    }

    async fn inspect_inbox(
        endpoint: TransportEndpoint,
        signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>>,
        external_inbox_auth: bool,
    ) -> Result<Vec<DirectoryRelayEventRecord>, DirectoryInspectionError> {
        let recipient = Keys::generate().public_key().to_hex();
        let mut query = DirectoryEventQuery::new(1059, vec![recipient], 32);
        if external_inbox_auth {
            query = query.with_external_inbox_auth();
        }
        let request = DirectoryFetchRequest::new(vec![endpoint], vec![query]).unwrap();
        timeout(
            DIRECTORY_INSPECTION_WAIT + Duration::from_secs(1),
            NostrSdkDirectoryRelayFetcher::standalone().inspect_directory_events(request, signer),
        )
        .await
        .expect("inspection ends within its own budget")
    }

    // mdk#3439: the SDK re-sends a REQ after NIP-42 only for a CLOSED whose
    // reason starts with `auth-required:`. The inspection must authenticate
    // and retry a wrapped one itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signed_inspection_retries_a_wrapped_auth_required_close_after_authenticating() {
        let (endpoint, reqs, server) =
            spawn_inspection_relay(InspectionRelay::WrappedAuthRequired { challenge: true }).await;
        let signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner> = Arc::new(Keys::generate());
        let result = inspect_inbox(endpoint.clone(), Some(signer), false).await;
        server.abort();
        assert_eq!(result, Ok(Vec::new()));
        assert_eq!(reqs.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Without a signer there is nothing to retry with.
        let (endpoint, reqs, server) =
            spawn_inspection_relay(InspectionRelay::WrappedAuthRequired { challenge: true }).await;
        let result = inspect_inbox(endpoint, None, false).await;
        server.abort();
        assert_eq!(
            result,
            Err(DirectoryInspectionError::AuthenticationRequired)
        );
        assert_eq!(reqs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // mdk#3724: a bare `auth-required:` CLOSED without any AUTH challenge
    // ends as `AuthenticationRequired` after the short challenge grace instead
    // of waiting out the whole EOSE window as `TimedOut`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signed_inspection_refuses_quickly_when_no_auth_challenge_arrives() {
        let (endpoint, reqs, server) =
            spawn_inspection_relay(InspectionRelay::WrappedAuthRequired { challenge: false }).await;
        let signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner> = Arc::new(Keys::generate());
        let started = tokio::time::Instant::now();
        let result = inspect_inbox(endpoint, Some(signer), true).await;
        server.abort();
        assert_eq!(
            result,
            Err(DirectoryInspectionError::AuthenticationRequired)
        );
        assert_eq!(reqs.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            started.elapsed() < DIRECTORY_INSPECTION_EOSE_WAIT / 2,
            "no-challenge auth-required waited {:?}",
            started.elapsed()
        );
    }

    // Verified kind-10002 / kind-10050 records returned before an incomplete
    // NIP-67 hint or CLOSED end are preserved in `Partial { records, cause }`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inspection_preserves_verified_records_returned_before_incomplete_or_closed_end() {
        let keys = Keys::generate();
        let author = keys.public_key().to_hex();
        let event = EventBuilder::new(Kind::from(10002u16), "")
            .tags([Tag::parse(["r", "wss://relay.example"]).unwrap()])
            .finalize(&keys)
            .unwrap();
        let event_id = event.id.to_hex();

        for (end_frame, budget, expected_cause) in [
            (
                Some(json!(["EOSE", "SUB", ["more"]])),
                None,
                DirectoryInspectionError::Incomplete,
            ),
            (
                Some(json!(["EOSE", "SUB", ["auth"]])),
                None,
                DirectoryInspectionError::AuthenticationRequired,
            ),
            (
                Some(json!(["CLOSED", "SUB", "rate-limited: slow down"])),
                None,
                DirectoryInspectionError::RateLimited,
            ),
            (
                None,
                Some(Duration::from_millis(250)),
                DirectoryInspectionError::TimedOut,
            ),
        ] {
            let (listener, endpoint) = loopback_listener().await;
            let event_json = serde_json::to_value(&event).unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut socket = accept_async(stream).await.unwrap();
                while let Some(request) = next_request(&mut socket).await {
                    send_frames(&mut socket, [json!(["EVENT", request[1], event_json])])
                        .await
                        .unwrap();
                    if let Some(mut end) = end_frame.clone() {
                        end[1] = request[1].clone();
                        send_frames(&mut socket, [end]).await.unwrap();
                    }
                }
            });
            let mut request = author_request(vec![endpoint], &author, &[10002], 4);
            if let Some(budget) = budget {
                request = request.with_inspection_budget(budget);
            }
            let result = timeout(
                Duration::from_secs(5),
                NostrSdkDirectoryRelayFetcher::standalone().inspect_directory_events(request, None),
            )
            .await
            .expect("inspection completes");
            server.abort();
            let (records, cause) = result.unwrap_err().into_parts();
            assert_eq!(cause, expected_cause);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].event.id, event_id);
        }
    }

    // A relay that says it holds more may hold a newer declaration than it sent:
    // `more` is incomplete, while a persistent NIP-67 `auth` hint is an
    // authentication refusal. The inbox probe needs only an answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inspection_of_a_relay_that_withholds_events_is_incomplete() {
        let author = Keys::generate().public_key().to_hex();
        for (hint, expected) in [
            ("more", DirectoryInspectionError::Incomplete),
            ("auth", DirectoryInspectionError::AuthenticationRequired),
        ] {
            let (endpoint, _, server) =
                spawn_inspection_relay(InspectionRelay::SaysHint(hint)).await;
            let request = author_request(vec![endpoint], &author, &[10002], 4);
            let result = timeout(
                Duration::from_secs(5),
                NostrSdkDirectoryRelayFetcher::standalone().inspect_directory_events(request, None),
            )
            .await
            .expect("inspection completes");
            server.abort();
            assert_eq!(result, Err(expected), "{hint}");

            let (endpoint, _, server) =
                spawn_inspection_relay(InspectionRelay::SaysHint(hint)).await;
            let result = inspect_inbox(endpoint, None, false).await;
            server.abort();
            assert_eq!(result, Ok(Vec::new()), "{hint}");
        }
    }

    use nostr::prelude::UnsignedEvent;
    use transport_nostr_peeler::{MarmotNostrSigner, MarmotSignerError, SignerFuture};

    type SignatureReply<'a, T> = SignerFuture<'a, Result<T, MarmotSignerError>>;

    #[derive(Debug)]
    struct InspectionTestSigner {
        keys: Keys,
        calls: std::sync::atomic::AtomicUsize,
        rejects: bool,
    }

    impl MarmotNostrSigner for InspectionTestSigner {
        fn get_public_key(&self) -> SignatureReply<'_, PublicKey> {
            MarmotNostrSigner::get_public_key(&self.keys)
        }

        fn sign_event(&self, event: UnsignedEvent) -> SignatureReply<'_, Event> {
            assert_eq!(event.kind, Kind::from(22242));
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.rejects {
                Box::pin(std::future::ready(Err("signature rejected".into())))
            } else {
                MarmotNostrSigner::sign_event(&self.keys, event)
            }
        }

        fn nip04_encrypt<'a>(&'a self, _: &'a PublicKey, _: &'a str) -> SignatureReply<'a, String> {
            unreachable!("NIP-42 does not encrypt")
        }

        fn nip04_decrypt<'a>(&'a self, _: &'a PublicKey, _: &'a str) -> SignatureReply<'a, String> {
            unreachable!("NIP-42 does not decrypt")
        }

        fn nip44_encrypt<'a>(&'a self, _: &'a PublicKey, _: &'a str) -> SignatureReply<'a, String> {
            unreachable!("NIP-42 does not encrypt")
        }

        fn nip44_decrypt<'a>(&'a self, _: &'a PublicKey, _: &'a str) -> SignatureReply<'a, String> {
            unreachable!("NIP-42 does not decrypt")
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signed_inspection_reports_a_rejected_signer_request() {
        for relay in [
            InspectionRelay::WrappedAuthRequired { challenge: true },
            InspectionRelay::RefusesAuthOnConnect {
                closes_inbox: false,
            },
        ] {
            let (endpoint, requests, server) = spawn_inspection_relay(relay).await;
            let signer = InspectionTestSigner {
                keys: Keys::generate(),
                calls: Default::default(),
                rejects: true,
            };
            let result = inspect_inbox(endpoint, Some(Arc::new(signer)), true).await;
            server.abort();
            assert_eq!(
                result,
                Err(DirectoryInspectionError::AuthenticationSignerFailed)
            );
            assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signed_inspection_reports_a_matching_auth_refusal_on_timeout() {
        let (endpoint, requests, server) =
            spawn_inspection_relay(InspectionRelay::RefusesAuthOnConnect {
                closes_inbox: false,
            })
            .await;
        let signer = Arc::new(Keys::generate());
        let result = inspect_inbox(endpoint, Some(signer), true).await;
        server.abort();
        assert_eq!(
            result,
            Err(DirectoryInspectionError::AuthenticationRejected)
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signed_inspection_requests_one_signature_when_the_relay_challenges_again() {
        let (endpoint, requests, server) =
            spawn_inspection_relay(InspectionRelay::RepeatsChallenge).await;
        let signer = Arc::new(InspectionTestSigner {
            keys: Keys::generate(),
            calls: Default::default(),
            rejects: false,
        });
        let result = inspect_inbox(endpoint, Some(signer.clone()), true).await;
        server.abort();
        assert_eq!(result, Err(DirectoryInspectionError::TimedOut));
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inbox_inspection_checks_auth_hints_for_external_signers_only() {
        for (external, expected) in [
            (false, Ok(Vec::new())),
            (true, Err(DirectoryInspectionError::AuthenticationRequired)),
        ] {
            let (endpoint, requests, server) =
                spawn_inspection_relay(InspectionRelay::AuthHintAfterAuthentication).await;
            let signer = Arc::new(Keys::generate());
            let result = inspect_inbox(endpoint, Some(signer), external).await;
            server.abort();
            assert_eq!(result, expected);
            assert_eq!(requests.load(Ordering::SeqCst), 2);
        }
    }

    // An authentication the relay refused while the client connected, before
    // any query, still decides a later `auth-required:` close: the route is
    // refused, not undecided.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn signed_inspection_sees_an_authentication_refused_on_connect() {
        let (endpoint, reqs, server) =
            spawn_inspection_relay(InspectionRelay::RefusesAuthOnConnect { closes_inbox: true })
                .await;
        let keys = Keys::generate();
        let request = DirectoryFetchRequest::new(
            vec![endpoint],
            vec![
                DirectoryEventQuery::new(0, vec![keys.public_key().to_hex()], 1),
                DirectoryEventQuery::new(1059, vec![keys.public_key().to_hex()], 32),
            ],
        )
        .unwrap();
        let result = timeout(
            DIRECTORY_INSPECTION_EOSE_WAIT / 2,
            NostrSdkDirectoryRelayFetcher::standalone()
                .inspect_directory_events(request, Some(Arc::new(keys))),
        )
        .await
        .expect("a refused authentication is not waited out");
        server.abort();
        assert_eq!(
            result,
            Err(DirectoryInspectionError::AuthenticationRejected)
        );
        assert_eq!(reqs.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    // mdk#3439: a healthy relay can take several seconds to finish a gift-wrap
    // query. Onboarding inspection waits longer than the pooled directory
    // reads, and its EOSE window starts once the slow handshake is done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inspection_waits_past_the_directory_read_window_for_a_slow_eose() {
        // Real time: paused time auto-advances past the connect wait while
        // the loopback handshake is still in flight. Each bound keeps a
        // second or more of slack for a loaded machine.
        let handshake = (DIRECTORY_INSPECTION_EOSE_WAIT - DIRECTORY_RELAY_FETCH_WAIT) * 2 / 5;
        let eose = DIRECTORY_INSPECTION_EOSE_WAIT - handshake / 2;
        assert!(handshake < DIRECTORY_RELAY_CONNECT_WAIT);
        assert!(eose > DIRECTORY_RELAY_FETCH_WAIT);
        assert!(handshake + eose > DIRECTORY_INSPECTION_EOSE_WAIT);
        let (endpoint, _, server) =
            spawn_inspection_relay(InspectionRelay::Slow { handshake, eose }).await;
        let result = inspect_inbox(endpoint, None, false).await;
        server.abort();
        assert_eq!(result, Ok(Vec::new()));
    }

    /// A loopback relay that enforces strfry's REQ shape: it refuses a REQ
    /// with more than `max_filters` filters with `CLOSED invalid:`, and
    /// otherwise answers with `stored` and EOSE. Returns its endpoint and the
    /// filter count of every REQ it received.
    async fn spawn_filter_limited_relay(
        max_filters: usize,
        stored: Vec<Value>,
    ) -> (
        TransportEndpoint,
        Arc<Mutex<Vec<usize>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let (listener, endpoint) = loopback_listener().await;
        let filter_counts = Arc::new(Mutex::new(Vec::new()));
        let seen = filter_counts.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            while let Some(request) = next_request(&mut socket).await {
                let filters = request.as_array().unwrap().len() - 2;
                seen.lock().unwrap().push(filters);
                let result = if filters > max_filters {
                    send_frames(
                        &mut socket,
                        [json!(["CLOSED", request[1], "invalid: too many filters"])],
                    )
                    .await
                } else {
                    send_stored_events(&mut socket, &request[1], &stored).await
                };
                if result.is_err() {
                    return;
                }
            }
        });
        (endpoint, filter_counts, server)
    }

    /// A lookup whose relays send more than its byte budget fails rather than
    /// return what fit: a record past the cut would read as absent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_directory_read_past_its_byte_budget_fails() {
        let keys = Keys::generate();
        let filler = "x".repeat(1024 * 1024);
        let stored = (0..17)
            .map(|n| {
                let event = EventBuilder::new(Kind::Metadata, format!("{n}{filler}"))
                    .custom_created_at(Timestamp::from_secs(1_700_000_000 + n))
                    .finalize(&keys)
                    .unwrap();
                serde_json::to_value(event).unwrap()
            })
            .collect::<Vec<_>>();
        let (endpoint, _, server) = spawn_filter_limited_relay(3, stored).await;
        let request = author_request(vec![endpoint], &keys.public_key().to_hex(), &[0], 1);
        let result = timeout(
            Duration::from_secs(10),
            NostrSdkDirectoryRelayFetcher::standalone().fetch_directory_events(request),
        )
        .await
        .expect("the relay answers");
        server.abort();
        assert_eq!(result.unwrap_err(), DIRECTORY_READ_OVER_BUDGET);
    }

    /// A relay that sends an unreadable EVENT before the record asked for
    /// fails the lookup: the record would otherwise read as absent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_directory_read_stopped_by_an_unreadable_frame_fails() {
        let keys = Keys::generate();
        let relays = signed_event(&keys, Kind::RelayList, "");
        let stored = vec![
            json!({"id": "not an event"}),
            serde_json::to_value(&relays).unwrap(),
        ];
        let (endpoint, _, server) = spawn_filter_limited_relay(3, stored).await;
        let request = author_request(vec![endpoint], &keys.public_key().to_hex(), &[10002], 1);
        let result = timeout(
            Duration::from_secs(5),
            NostrSdkDirectoryRelayFetcher::standalone().fetch_directory_events(request),
        )
        .await
        .expect("the relay answers");
        server.abort();
        assert_eq!(result.unwrap_err(), DIRECTORY_READ_UNREADABLE);
    }

    /// A relay that ignores the filter and sends other events first still
    /// delivers the event asked for: they count toward no cap of the read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_directory_read_finds_its_event_behind_ones_it_did_not_ask_for() {
        let keys = Keys::generate();
        let mut stored = (0..12)
            .map(|n| {
                let note = EventBuilder::new(Kind::from(1), n.to_string());
                serde_json::to_value(note.finalize(&keys).unwrap()).unwrap()
            })
            .collect::<Vec<_>>();
        let relays = signed_event(&keys, Kind::RelayList, "");
        stored.push(serde_json::to_value(&relays).unwrap());
        let (endpoint, _, server) = spawn_filter_limited_relay(3, stored).await;
        let request = author_request(vec![endpoint], &keys.public_key().to_hex(), &[10002], 1);
        let records = timeout(
            Duration::from_secs(5),
            NostrSdkDirectoryRelayFetcher::standalone().fetch_directory_events(request),
        )
        .await
        .expect("the relay answers")
        .unwrap();
        server.abort();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].event.id, relays.id.to_hex());
    }

    /// Production relays allow at most 3 filters per REQ and refuse more with
    /// `invalid: too many filters`. The strict directory fetch splits a
    /// request's queries into REQs of at most 3 filters on one connection, so
    /// a request with more queries still completes (mdk#2269).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_directory_fetch_splits_queries_into_reqs_of_three_filters() {
        let author = Keys::generate().public_key().to_hex();
        for (query_count, expected_reqs) in [
            (2_usize, vec![2_usize]),
            (4, vec![3, 1]),
            (7, vec![3, 3, 1]),
        ] {
            let (endpoint, filter_counts, server) = spawn_filter_limited_relay(3, Vec::new()).await;
            let kinds = [0, 3, 10002, 10050, 10000, 10019, 30000];
            let request = author_request(vec![endpoint], &author, &kinds[..query_count], 4);
            let outcome = strict_fetch(request).await;
            server.abort();
            assert_eq!(*filter_counts.lock().unwrap(), expected_reqs);
            assert!(
                outcome.complete,
                "{query_count} queries split under the filter limit establish absence"
            );
        }
    }

    /// An event an earlier REQ already returned still counts toward a later
    /// REQ's queries. Three `[A]` queries fill the first REQ; an `[A, X]` query
    /// with limit 1 sorts into the second. The relay returns A's one event for
    /// both, so the second REQ's query reaches its limit and cannot establish
    /// absence (mdk#2269).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_directory_fetch_counts_events_shared_across_reqs_per_req() {
        let mut authors = [Keys::generate(), Keys::generate()];
        authors.sort_by_key(Keys::public_key);
        let [author, other] = authors;
        let author_hex = author.public_key().to_hex();
        let other = other.public_key().to_hex();
        assert!(author_hex < other);
        let event = signed_event(&author, Kind::TextNote, "shared");
        let (endpoint, filter_counts, server) =
            spawn_filter_limited_relay(3, vec![serde_json::to_value(&event).unwrap()]).await;
        let author = author_hex;
        let mut queries = [10, 11, 12]
            .into_iter()
            .map(|limit| DirectoryEventQuery::new(1, vec![author.clone()], limit))
            .collect::<Vec<_>>();
        queries.push(DirectoryEventQuery::new(1, vec![author, other], 1));
        let request = DirectoryFetchRequest::new(vec![endpoint], queries).unwrap();
        assert_eq!(
            request.queries[3].limit, 1,
            "the limit-1 query sorts into the second REQ"
        );
        let outcome = strict_fetch(request).await;
        server.abort();
        assert_eq!(*filter_counts.lock().unwrap(), vec![3, 1]);
        assert_eq!(outcome.records.len(), 1, "records stay deduplicated");
        assert_eq!(outcome.records[0].event.id, event.id.to_hex());
        assert!(
            !outcome.complete,
            "the second REQ's query reached its limit"
        );
    }

    fn full_page() -> (Vec<Value>, DirectoryEventQuery) {
        let keys = Keys::generate();
        let events = (0..RELAY_REPLAY_PAGE_LIMIT)
            .map(|index| {
                let event = EventBuilder::new(Kind::TextNote, format!("note {index}"))
                    .finalize(&keys)
                    .unwrap();
                serde_json::to_value(event).unwrap()
            })
            .collect();
        let query = DirectoryEventQuery::new(
            1,
            vec![keys.public_key().to_hex()],
            RELAY_REPLAY_PAGE_LIMIT + 100,
        );
        (events, query)
    }

    /// strfry silently clamps every REQ to 500 stored events and then sends
    /// EOSE. A query whose limit is above the clamp and that receives exactly
    /// the clamp's worth of events may have been cut short, so it cannot
    /// establish absence; one event fewer can (mdk#2269).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_directory_fetch_treats_a_clamp_sized_answer_as_incomplete() {
        let (events, query) = full_page();
        for (stored, expect_complete) in [
            (RELAY_REPLAY_PAGE_LIMIT, false),
            (RELAY_REPLAY_PAGE_LIMIT - 1, true),
        ] {
            let (endpoint, _, server) =
                spawn_filter_limited_relay(3, events[..stored].to_vec()).await;
            let request = DirectoryFetchRequest::new(vec![endpoint], vec![query.clone()]).unwrap();
            let outcome = strict_fetch(request).await;
            server.abort();
            assert_eq!(outcome.records.len(), stored);
            assert_eq!(outcome.complete, expect_complete, "{stored} stored events");
        }
    }

    /// Each relay's read is judged on its own: one that reached its end of
    /// stored events is named even when another was cut short, so a caller
    /// can tell what the finished relay does not serve (mdk#2628 3.4).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_directory_fetch_names_each_relay_that_finished() {
        let (events, query) = full_page();
        let first = events[..1].to_vec();
        let (cut_short, _, cut_short_server) = spawn_filter_limited_relay(3, events).await;
        let (finished, _, finished_server) = spawn_filter_limited_relay(3, first).await;
        let request =
            DirectoryFetchRequest::new(vec![cut_short, finished.clone()], vec![query]).unwrap();
        let outcome = strict_fetch(request).await;
        cut_short_server.abort();
        finished_server.abort();
        assert_only_completed(&outcome, &finished);
    }

    /// A relay whose EOSE says NIP-67 `more` or `auth` may not have sent all
    /// it holds: its records are kept, but it does not establish absence.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_directory_fetch_does_not_count_a_relay_that_withholds_events() {
        let keys = Keys::generate();
        let note = signed_event(&keys, Kind::TextNote, "kept");
        for end in [QueryRelayEnd::More, QueryRelayEnd::Auth] {
            // Only the withholding relay holds the note, so it survives only if
            // that relay's partial page is kept.
            let (partial, partial_server) = spawn_query_relay(vec![note.clone()], end).await;
            let (finished, finished_server) =
                spawn_query_relay(Vec::new(), QueryRelayEnd::Eose).await;
            let request = author_request(
                vec![partial.clone(), finished.clone()],
                &keys.public_key().to_hex(),
                &[1],
                4,
            );
            let outcome = strict_fetch(request).await;
            partial_server.abort();
            finished_server.abort();
            assert_only_completed(&outcome, &finished);
            let [record] = outcome.records.as_slice() else {
                panic!("{} records", outcome.records.len());
            };
            assert_eq!(record.event.id, note.id.to_hex());
            let [source] = record.endpoints.as_slice() else {
                panic!("{:?}", record.endpoints);
            };
            assert!(crate::same_relay(source.as_str(), partial.as_str()));
        }
    }

    #[test]
    fn directory_event_validation_rejects_invalid_signatures_and_wrong_authors() {
        let expected = Keys::generate();
        let wrong = Keys::generate();
        let query = DirectoryEventQuery::new(0, vec![expected.public_key().to_hex()], 1);
        let valid = signed_event(&expected, Kind::Metadata, r#"{"name":"agent"}"#);
        assert!(validated_directory_event(&valid, &query).is_some());

        let wrong_author = signed_event(&wrong, Kind::Metadata, r#"{"name":"other"}"#);
        assert!(validated_directory_event(&wrong_author, &query).is_none());

        let mut tampered = serde_json::to_value(&valid).unwrap();
        tampered["content"] = Value::String(r#"{"name":"tampered"}"#.to_owned());
        let tampered = Event::from_json(tampered.to_string()).unwrap();
        assert!(tampered.verify().is_err());
        assert!(validated_directory_event(&tampered, &query).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_directory_exact_filter_limit_keeps_records_but_not_absence_proof() {
        use nostr_sdk::local_relay::MockRelay;

        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        let client = NostrSdkClient::default();
        client.add_relay(url.clone()).await.unwrap();
        client.connect_relay(url.clone()).await.unwrap();
        client
            .send_event(&signed_event(&keys, Kind::Metadata, "{}"))
            .await
            .unwrap();
        let request = DirectoryFetchRequest::new(
            vec![TransportEndpoint(url.to_string())],
            vec![
                DirectoryEventQuery::new(0, vec![keys.public_key().to_hex()], 1),
                DirectoryEventQuery::new(10050, vec![keys.public_key().to_hex()], 12),
            ],
        )
        .unwrap();
        let result = NostrSdkDirectoryRelayFetcher::standalone()
            .fetch_directory_events_with_completion(request)
            .await
            .unwrap();
        client.shutdown().await;
        assert_eq!(result.records.len(), 1);
        assert!(
            !result.complete,
            "one saturated filter must not be hidden by the combined limit"
        );
    }

    async fn strict_read_with_discarded_frame(
        stored: Vec<Value>,
        query: DirectoryEventQuery,
    ) -> DirectoryFetchOutcome {
        let (listener, endpoint) = loopback_listener().await;
        let reqs_seen = Arc::new(AtomicUsize::new(0));
        let reqs_seen_server = reqs_seen.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = socket.next().await {
                let text = match message {
                    Message::Text(text) => text,
                    Message::Ping(payload) => {
                        let _ = socket.send(Message::Pong(payload)).await;
                        continue;
                    }
                    _ => continue,
                };
                let request: Value = serde_json::from_str(&text).unwrap();
                if request[0] != "REQ" {
                    continue;
                }
                reqs_seen_server.fetch_add(1, Ordering::Relaxed);
                if send_stored_events(&mut socket, &request[1], &stored)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        let request = DirectoryFetchRequest::new(vec![endpoint], vec![query]).unwrap();
        let outcome = timeout(
            Duration::from_secs(8),
            NostrSdkDirectoryRelayFetcher::standalone()
                .fetch_directory_events_with_completion(request),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reqs_seen.load(Ordering::Relaxed), 1);
        server.abort();
        let _ = server.await;
        outcome
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_directory_sdk_tag_drop_cannot_certify_deletion_absence() {
        let keys = Keys::generate();
        let target = "ab".repeat(32);
        let mut tags = vec![Tag::custom("e", [target.clone()])];
        tags.extend((0..2000).map(|_| Tag::custom("x", ["padding"])));
        let deletion = EventBuilder::new(Kind::from(5), "")
            .tags(tags)
            .finalize(&keys)
            .unwrap();
        assert!(deletion.verify().is_ok());
        assert_eq!(deletion.tags.len(), 2001);
        let query =
            DirectoryEventQuery::deletion_reference(&keys.public_key().to_hex(), 'e', target, None);
        let outcome =
            strict_read_with_discarded_frame(vec![serde_json::to_value(deletion).unwrap()], query)
                .await;
        assert!(
            outcome.records.is_empty(),
            "SDK tag admission limit stays enabled"
        );
        assert!(
            !outcome.complete,
            "a discarded signed deletion cannot become complete empty evidence"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strict_directory_invalid_signature_frame_keeps_valid_records_but_not_absence_proof() {
        let keys = Keys::generate();
        let valid = signed_event(&keys, Kind::Metadata, r#"{"name":"ok"}"#);
        let mut forged =
            serde_json::to_value(signed_event(&keys, Kind::Metadata, r#"{"name":"forged"}"#))
                .unwrap();
        forged["content"] = Value::String(r#"{"name":"tampered"}"#.to_owned());

        let query = DirectoryEventQuery::new(0, vec![keys.public_key().to_hex()], 4);
        let outcome = strict_read_with_discarded_frame(
            vec![serde_json::to_value(&valid).unwrap(), forged],
            query,
        )
        .await;
        assert_eq!(outcome.records.len(), 1);
        assert_eq!(outcome.records[0].event.id, valid.id.to_hex());
        assert!(
            !outcome.complete,
            "an invalid-signature EVENT frame must prevent establishing absence"
        );
        assert!(outcome.complete_endpoints.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sdk_fetcher_errors_do_not_echo_invalid_relay_urls() {
        let secret_url = "not-a-relay-with-secret-token";
        let request = DirectoryFetchRequest::new(
            vec![TransportEndpoint(secret_url.to_owned())],
            vec![DirectoryEventQuery::new(0, vec!["11".repeat(32)], 1)],
        )
        .unwrap();

        let error = NostrSdkDirectoryRelayFetcher::standalone()
            .fetch_directory_events(request)
            .await
            .unwrap_err();

        assert_eq!(error, "invalid relay URL");
        assert!(!error.contains(secret_url));
    }

    #[test]
    fn parsed_directory_relay_urls_deduplicate_trailing_slash_variants() {
        let relay_urls = parsed_directory_relay_urls(&[
            TransportEndpoint("wss://relay.example".to_owned()),
            TransportEndpoint("wss://relay.example/".to_owned()),
        ])
        .unwrap();

        assert_eq!(relay_urls.len(), 1);
    }

    #[test]
    fn scoped_deletion_queries_match_full_predicate_and_keep_distinct_keys() {
        let keys = Keys::generate();
        let author = keys.public_key().to_hex();
        let id = "12".repeat(32);
        let coordinate = format!("30443:{author}:slot:with:colons");
        let exact = DirectoryEventQuery::deletion_reference(&author, 'e', id.clone(), None);
        let address =
            DirectoryEventQuery::deletion_reference(&author, 'a', coordinate.clone(), Some(100));
        let later =
            DirectoryEventQuery::deletion_reference(&author, 'a', coordinate.clone(), Some(101));
        let endpoint = vec![TransportEndpoint("wss://relay.example".into())];
        assert_ne!(
            DirectoryFetchRequest::new(endpoint.clone(), vec![address.clone()])
                .unwrap()
                .key(),
            DirectoryFetchRequest::new(endpoint.clone(), vec![later.clone()])
                .unwrap()
                .key()
        );
        assert_ne!(
            DirectoryFetchRequest::new(endpoint.clone(), vec![exact.clone()])
                .unwrap()
                .key(),
            DirectoryFetchRequest::new(
                endpoint.clone(),
                vec![DirectoryEventQuery::deletion_reference(
                    &author,
                    'e',
                    "13".repeat(32),
                    None
                )]
            )
            .unwrap()
            .key()
        );
        for timestamp in [99, 100, 101] {
            let event = EventBuilder::new(Kind::from(5), "")
                .tags([
                    Tag::custom("e", [id.clone()]),
                    Tag::custom("a", [coordinate.clone()]),
                ])
                .custom_created_at(Timestamp::from_secs(timestamp))
                .finalize(&keys)
                .unwrap();
            assert!(validated_directory_event(&event, &exact).is_some());
            assert_eq!(
                validated_directory_event(&event, &address).is_some(),
                timestamp >= 100
            );
            assert_eq!(
                validated_directory_event(&event, &later).is_some(),
                timestamp >= 101
            );
        }
        for invalid in [
            DirectoryEventQuery::deletion_reference(&author, 'p', id.clone(), None),
            DirectoryEventQuery::deletion_reference(&author, 'e', id.clone(), Some(1)),
            DirectoryEventQuery::deletion_reference(&author, 'e', "invalid".into(), None),
            DirectoryEventQuery::deletion_reference(
                &author,
                'a',
                format!("30443:{}:slot", "55".repeat(32)),
                Some(1),
            ),
        ] {
            assert!(DirectoryFetchRequest::new(endpoint.clone(), vec![invalid]).is_err());
        }
    }

    #[test]
    fn an_address_query_matches_only_its_author_kind_and_address() {
        let (alice, bob) = (Keys::generate(), Keys::generate());
        let author = alice.public_key().to_hex();
        let slot = "ab".repeat(32);
        let query = DirectoryEventQuery::key_package_slot(&author, slot.clone(), 4);
        let endpoint = vec![TransportEndpoint("wss://relay.example".into())];
        assert!(DirectoryFetchRequest::new(endpoint.clone(), vec![query.clone()]).is_ok());
        let publication = |keys: &Keys, kind: u16, slot: &str| {
            EventBuilder::new(Kind::from(kind), "")
                .tags([Tag::custom("d", [slot])])
                .finalize(keys)
                .unwrap()
        };
        assert!(validated_directory_event(&publication(&alice, 30443, &slot), &query).is_some());
        let other_slot = "cd".repeat(32);
        assert!(
            validated_directory_event(&publication(&alice, 30443, &other_slot), &query).is_none()
        );
        assert!(validated_directory_event(&publication(&bob, 30443, &slot), &query).is_none());
        assert!(validated_directory_event(&publication(&alice, 1, &slot), &query).is_none());
        let app_data = DirectoryEventQuery::address(30078, &author, slot.clone(), 4);
        assert!(DirectoryFetchRequest::new(endpoint.clone(), vec![app_data.clone()]).is_ok());
        assert!(validated_directory_event(&publication(&alice, 30078, &slot), &app_data).is_some());
        assert!(validated_directory_event(&publication(&alice, 30443, &slot), &app_data).is_none());
        let mut two_authors = query.clone();
        two_authors.authors.push(bob.public_key().to_hex());
        let mut bounded = query.clone();
        bounded.since = Some(1);
        let empty = DirectoryEventQuery::key_package_slot(&author, String::new(), 4);
        let not_addressable = DirectoryEventQuery::address(10002, &author, slot.clone(), 4);
        for invalid in [two_authors, bounded, empty, not_addressable] {
            assert!(DirectoryFetchRequest::new(endpoint.clone(), vec![invalid]).is_err());
        }
    }

    #[test]
    fn key_package_deletion_query_spans_authors_and_matches_only_kind_tagged_requests() {
        let (alice, bob) = (Keys::generate(), Keys::generate());
        let authors = vec![alice.public_key().to_hex(), bob.public_key().to_hex()];
        let query = DirectoryEventQuery::key_package_deletions(authors, 8);
        let endpoint = vec![TransportEndpoint("wss://relay.example".into())];
        assert!(DirectoryFetchRequest::new(endpoint.clone(), vec![query.clone()]).is_ok());
        let deletion = |keys: &Keys, kind: &str| {
            EventBuilder::new(Kind::from(5), "")
                .tags([
                    Tag::custom("e", ["12".repeat(32)]),
                    Tag::custom("k", [kind]),
                ])
                .finalize(keys)
                .unwrap()
        };
        assert!(validated_directory_event(&deletion(&alice, "30443"), &query).is_some());
        assert!(validated_directory_event(&deletion(&bob, "30443"), &query).is_some());
        assert!(validated_directory_event(&deletion(&bob, "1"), &query).is_none());
        let stranger = deletion(&Keys::generate(), "30443");
        assert!(validated_directory_event(&stranger, &query).is_none());
        let mut other_kind = query.clone();
        other_kind.reference = Some(('k', "1".into()));
        let mut bounded = query;
        bounded.since = Some(1);
        for invalid in [other_kind, bounded] {
            assert!(DirectoryFetchRequest::new(endpoint.clone(), vec![invalid]).is_err());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scoped_deletion_filters_reach_all_sdk_fetch_paths() {
        // Fresh clients for each single filter avoid satisfying a second read
        // from the SDK's local copy instead of inspecting its actual wire REQ.
        for (mode, scope) in [
            (0, 'e'),
            (0, 'a'),
            (1, 'e'),
            (1, 'a'),
            (2, 'e'),
            (2, 'a'),
            (2, 'b'),
            (3, 'b'),
        ] {
            let keys = Keys::generate();
            let author = keys.public_key().to_hex();
            let target = "22".repeat(32);
            let coordinate = format!("30443:{author}:slot");
            let deletion = EventBuilder::new(Kind::from(5), "")
                .tags([
                    Tag::custom(
                        "e",
                        [if mode == 3 {
                            "33".repeat(32)
                        } else {
                            target.clone()
                        }],
                    ),
                    Tag::custom(
                        "a",
                        [if mode == 3 {
                            format!("30443:{author}:other-slot")
                        } else {
                            coordinate.clone()
                        }],
                    ),
                ])
                .custom_created_at(Timestamp::from_secs(100))
                .finalize(&keys)
                .unwrap();
            let expected_id = deletion.id.to_hex();
            let (listener, endpoint) = loopback_listener().await;
            let (sender, mut received) = tokio::sync::mpsc::channel(4);
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut socket = accept_async(stream).await.unwrap();
                while let Some(request) = next_request(&mut socket).await {
                    sender.send(request.clone()).await.unwrap();
                    let mut responses = vec![json!(["EVENT", request[1], deletion])];
                    if mode >= 2 {
                        responses.push(json!(["EVENT", request[1], deletion]));
                    }
                    responses.push(json!(["EOSE", request[1]]));
                    if send_frames(&mut socket, responses).await.is_err() {
                        return;
                    }
                }
            });
            let queries = [
                DirectoryEventQuery::deletion_reference(&author, 'e', target.clone(), None),
                DirectoryEventQuery::deletion_reference(
                    &author,
                    'a',
                    coordinate.clone(),
                    Some(100),
                ),
            ]
            .into_iter()
            .filter(|query| scope == 'b' || query.reference.as_ref().unwrap().0 == scope)
            .collect();
            let request = DirectoryFetchRequest::new(vec![endpoint], queries).unwrap();
            let fetcher = NostrSdkDirectoryRelayFetcher::standalone();
            let records = timeout(Duration::from_secs(8), async {
                match mode {
                    0 => fetcher.fetch_directory_events(request).await.unwrap(),
                    1 => fetcher
                        .inspect_directory_events(request, None)
                        .await
                        .unwrap(),
                    _ => {
                        let outcome = fetcher
                            .fetch_directory_events_with_completion(request)
                            .await
                            .unwrap();
                        assert!(
                            !outcome.complete,
                            "positive limit or ignored scoped filter cannot prove absence"
                        );
                        assert_eq!(
                            outcome.records.len(),
                            if mode == 3 { 0 } else { 1 },
                            "duplicates retained once; unrelated records rejected"
                        );
                        outcome.records
                    }
                }
            })
            .await
            .unwrap();
            assert!(records.iter().all(|record| record.event.id == expected_id));
            assert_eq!(records.is_empty(), mode == 3);
            let wire = timeout(Duration::from_secs(5), received.recv())
                .await
                .unwrap()
                .unwrap();
            let filters = &wire.as_array().unwrap()[2..];
            assert_eq!(filters.len(), if scope == 'b' { 2 } else { 1 });
            for filter in filters {
                assert_eq!(filter["limit"], 1);
                assert_eq!(filter["authors"], json!([author]));
                if let Some(value) = filter.get("#e") {
                    assert_eq!(*value, json!([target]));
                    assert!(filter.get("#a").is_none() && filter.get("since").is_none());
                } else {
                    assert_eq!(filter["#a"], json!([coordinate]));
                    assert_eq!(filter["since"], 100);
                }
            }
            server.abort();
            let _ = server.await;
        }
    }

    /// How [`spawn_inbox_relay`] answers.
    #[derive(Clone, Copy)]
    struct InboxRelay {
        /// Every REQ: CLOSED with this reason, or `None` for an EOSE carrying
        /// NIP-67 `auth`.
        req: Option<&'static str>,
        /// An AUTH challenge after each answer.
        challenge: bool,
        /// The OKs answering each AUTH, in order: whether it names the AUTH
        /// (else some other event), and `None` to accept or the refusal.
        auth_replies: &'static [(bool, Option<&'static str>)],
    }

    async fn spawn_inbox_relay(
        script: InboxRelay,
    ) -> (TransportEndpoint, tokio::task::JoinHandle<()>) {
        let (listener, endpoint) = loopback_listener().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            while let Some(frame) = next_text_frame(&mut socket).await {
                let mut replies = Vec::new();
                match frame[0].as_str() {
                    Some("REQ") => {
                        replies.push(match script.req {
                            Some(reason) => json!(["CLOSED", frame[1], reason]),
                            None => json!(["EOSE", frame[1], ["auth"]]),
                        });
                        if script.challenge {
                            replies.push(json!(["AUTH", "inbox-challenge"]));
                        }
                    }
                    Some("AUTH") => {
                        let other = json!("0".repeat(64));
                        for (names_auth, refusal) in script.auth_replies {
                            let id = if *names_auth { &frame[1]["id"] } else { &other };
                            replies.push(match refusal {
                                None => json!(["OK", id, true, ""]),
                                Some(reason) => json!(["OK", id, false, reason]),
                            });
                        }
                    }
                    _ => {}
                }
                if send_frames(&mut socket, replies).await.is_err() {
                    return;
                }
            }
        });
        (endpoint, server)
    }

    async fn inspect_inbox_strictly(
        endpoint: TransportEndpoint,
    ) -> Result<Vec<DirectoryRelayEventRecord>, DirectoryInspectionError> {
        let keys = Keys::generate();
        let request = author_request(vec![endpoint], &keys.public_key().to_hex(), &[1059], 1)
            .verifying_inbox();
        timeout(
            DIRECTORY_INSPECTION_WAIT + Duration::from_secs(1),
            NostrSdkDirectoryRelayFetcher::standalone()
                .inspect_directory_events(request, Some(Arc::new(keys))),
        )
        .await
        .expect("an inbox check ends within its own budget")
    }

    /// Relay health's inbox check calls a relay's answer a refusal only where
    /// the relay names one about this account, and never calls an answer it
    /// could not verify served: a close that names no refusal is
    /// `Unexplained`; an AUTH refused for no named policy, an unrelated
    /// refusal before the AUTH's own answer, and an auth-gated EOSE whose AUTH
    /// was refused are all `AuthenticationUnconfirmed`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_inbox_check_names_a_refusal_only_when_the_relay_does() {
        use DirectoryInspectionError::*;
        const NONE: &[(bool, Option<&str>)] = &[];
        let cases: [(&str, InboxRelay, Result<(), DirectoryInspectionError>); 12] = [
            (
                "a close that names nothing",
                InboxRelay {
                    req: Some("ignored"),
                    challenge: false,
                    auth_replies: NONE,
                },
                Err(Unexplained),
            ),
            (
                "restricted",
                InboxRelay {
                    req: Some("restricted: members only"),
                    challenge: false,
                    auth_replies: NONE,
                },
                Err(Restricted),
            ),
            (
                "blocked, wrapped",
                InboxRelay {
                    req: Some("ERROR: blocked: no"),
                    challenge: false,
                    auth_replies: NONE,
                },
                Err(Restricted),
            ),
            (
                "payment",
                InboxRelay {
                    req: Some("payment-required: pay"),
                    challenge: false,
                    auth_replies: NONE,
                },
                Err(PaymentRequired),
            ),
            (
                "rate limit",
                InboxRelay {
                    req: Some("rate-limited: slow down"),
                    challenge: false,
                    auth_replies: NONE,
                },
                Err(RateLimited),
            ),
            (
                "invalid",
                InboxRelay {
                    req: Some("invalid: bad filter"),
                    challenge: false,
                    auth_replies: NONE,
                },
                Err(Unexplained),
            ),
            (
                "AUTH refused for a policy",
                InboxRelay {
                    req: Some("ERROR: auth-required: sign in"),
                    challenge: true,
                    auth_replies: &[(true, Some("restricted: not a member"))],
                },
                Err(AuthenticationRequired),
            ),
            (
                "AUTH refused for a policy, wrapped",
                InboxRelay {
                    req: Some("ERROR: auth-required: sign in"),
                    challenge: true,
                    auth_replies: &[(true, Some("ERROR: restricted: not a member"))],
                },
                Err(AuthenticationRequired),
            ),
            (
                "AUTH rate-limited",
                InboxRelay {
                    req: Some("ERROR: auth-required: sign in"),
                    challenge: true,
                    auth_replies: &[(true, Some("ERROR: rate-limited: slow down"))],
                },
                Err(AuthenticationRateLimited),
            ),
            (
                "AUTH refused for no named policy",
                InboxRelay {
                    req: Some("ERROR: auth-required: sign in"),
                    challenge: true,
                    auth_replies: &[(true, Some("error: temporary backend failure"))],
                },
                Err(AuthenticationUnconfirmed),
            ),
            (
                "an unrelated refusal before the AUTH's own answer",
                InboxRelay {
                    req: Some("ERROR: auth-required: sign in"),
                    challenge: true,
                    auth_replies: &[
                        (false, Some("restricted: not a member")),
                        (true, Some("error: temporary backend failure")),
                    ],
                },
                Err(AuthenticationUnconfirmed),
            ),
            (
                "an auth-gated EOSE whose AUTH was refused",
                InboxRelay {
                    req: None,
                    challenge: true,
                    auth_replies: &[(true, Some("restricted: not a member"))],
                },
                Err(AuthenticationUnconfirmed),
            ),
        ];
        for (case, script, expected) in cases {
            let (endpoint, server) = spawn_inbox_relay(script).await;
            let result = inspect_inbox_strictly(endpoint).await.map(drop);
            server.abort();
            assert_eq!(result, expected, "{case}");
        }
    }

    /// An AUTH challenge the relay sends and never sees through leaves the
    /// read `AuthenticationUnconfirmed` at its deadline: the relay answered,
    /// so the check must not read it as offline. Real time, as for the
    /// slow-EOSE test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_inbox_check_whose_challenge_never_completes_is_unconfirmed() {
        let (endpoint, server) = spawn_inbox_relay(InboxRelay {
            req: Some("ERROR: auth-required: sign in"),
            challenge: true,
            auth_replies: &[],
        })
        .await;
        let result = inspect_inbox_strictly(endpoint).await.map(drop);
        server.abort();
        assert_eq!(
            result,
            Err(DirectoryInspectionError::AuthenticationUnconfirmed)
        );
    }

    /// The latest reply to an AUTH this read signed decides, and a reply to
    /// any other event, or a dropped notification, is no evidence. The SDK
    /// acts on the first reply to an AUTH, so a relay that refuses and then
    /// accepts the same AUTH cannot be ordered deterministically on the wire;
    /// this reads the notification stream directly.
    #[test]
    fn the_latest_reply_to_a_signed_auth_decides() {
        use nostr_sdk::prelude::RelayNotification;
        let auth = EventId::from_slice(&[0; 32]).unwrap();
        let other = EventId::from_slice(&[1; 32]).unwrap();
        let ok = |event_id: EventId, status: bool, reason: &'static str| {
            Ok(RelayNotification::Message {
                message: Box::new(RelayMessage::Ok {
                    event_id,
                    status,
                    message: std::borrow::Cow::Borrowed(reason),
                }),
            })
        };
        let signed = std::sync::Mutex::new(vec![auth]);
        // `Err` is a dropped notification.
        let read = |items: Vec<Result<RelayNotification, ()>>| {
            auth_evidence(&mut futures::stream::iter(items), &signed).reply
        };
        assert!(matches!(
            read(vec![ok(auth, false, "restricted: no"), ok(auth, true, "")]),
            AuthReply::Accepted
        ));
        assert!(matches!(
            read(vec![ok(auth, true, ""), ok(auth, false, "restricted: no")]),
            AuthReply::Refused
        ));
        assert!(matches!(
            read(vec![ok(other, false, "restricted: no")]),
            AuthReply::Unread
        ));
        assert!(matches!(
            read(vec![ok(auth, false, "restricted: no"), Err(()),]),
            AuthReply::Unread
        ));
    }

    /// Local finite-request queue backpressure (`FiniteEnd::Busy`) maps to
    /// `DirectoryInspectionError::LocalBusy`, never `Unreachable` or `TimedOut`.
    #[test]
    fn finite_busy_maps_to_local_busy_not_unreachable() {
        let reply = FiniteReply {
            events: Vec::new(),
            raw_items: 0,
            retried: false,
            received_items: 0,
            duplicates: 0,
            event_bytes: 0,
            kept_event_bytes: 0,
            fetched_bytes: 0,
            more: false,
            auth: false,
            req_sent: false,
            end: FiniteEnd::Busy,
        };
        assert_eq!(
            verified_inbox_answer(&reply, None, false),
            Err(DirectoryInspectionError::LocalBusy)
        );
    }
}

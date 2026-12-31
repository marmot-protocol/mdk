//! Finite requests whose replies never reach nostr-sdk's reader (#2885).
//!
//! nostr-sdk reads each connection's frames one at a time and verifies every
//! EVENT before it reads the next, so a history reply delays every live
//! message queued behind it. A finite request (one REQ, read until its
//! EOSE) goes out instead through `Relay::send_msg` under an id in a reserved
//! namespace ([`ID_PREFIX`]), which the SDK never registers or resends.
//! [`DivertTransport`], installed under the SDK's transport, takes that id's
//! EVENT, EOSE and CLOSED frames off the connection before the SDK sees them
//! and queues them for the request. The caller's task parses, verifies and
//! counts them ([`FiniteRequests::fetch`]). Every other frame passes through
//! unchanged.
//!
//! A request binds to the connection its REQ goes out on. A reply on any
//! other connection, or after the request ended, is dropped unread. When that
//! connection ends, the request ends `Disconnected`. A REQ the request retired
//! before it went out never goes out.
//!
//! Each request's queue holds at most its byte budget plus one frame. The
//! queue counts whole frames as they came, envelope and padding included,
//! while the budget counts the serialized JSON of the valid events kept; one
//! frame of room covers the envelopes of an ordinary page, however slow the
//! caller. Only what the collector does not count against the budget can fill
//! it: rejected events, or more than a frame of padding or escaping. A full
//! queue ends the request as a byte-budget cut, never a short page. Frames past the item
//! budget are dropped unparsed. A frame the wrapper cannot attribute to any
//! request (a binary frame, or one whose verb or EVENT id it cannot read) ends
//! every request on its connection `InvalidMessage`, as it might have been one
//! of theirs.
//!
//! The collector applies the checks the SDK applies to subscription input: the
//! client's relay limits on frame size, event size and tags (a frame never
//! past nostr-sdk's default 5 MiB, the queue's ceiling), expiry, the event id and signature of the
//! bytes supplied, the database's id-level deletion check and the client's
//! admission policy. It also drops an event outside the request's filter. A
//! pair of id and signature it already verified skips only the signature
//! check; the id is recomputed from the supplied bytes every time. None of
//! these checks saves, notifies or gossips anything.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use crate::NotificationUpdate;
use crate::lock_order::{FiniteLockRank, OrderedMutex, OrderedMutexGuard};
use async_wsocket::Message;
use futures::{SinkExt, Stream, StreamExt, stream};
use nostr::filter::MatchEventOptions;
use nostr::message::relay::RelayMessage;
use nostr::nips::nip67::EoseHint;
use nostr_sdk::prelude::{
    AdmitPolicy, AdmitStatus, ClientBuilder, ClientMessage, DatabaseEventStatus, Event, EventId,
    Filter, NostrDatabase, Relay, RelayUrl, Signature, SubscriptionId, Url,
};
use nostr_sdk::relay::{RelayEventLimits, RelayNotification};
use nostr_sdk::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::sweep::hint_tap::{head_verb, second_string};

/// Starts every finite request's subscription id. No id the SDK or the
/// adapter makes starts with `~`.
pub(crate) const ID_PREFIX: &str = "~f";

/// The largest frame any request takes, whatever the client's message limit:
/// nostr-sdk's default message ceiling. Each request's queue holds this much
/// past its byte budget, however low the client's own message limit.
pub(crate) const MAX_FRAME_BYTES: usize = 5 * 1024 * 1024;

/// Global cap on queued bytes reserved concurrently across all active finite
/// requests (byte budget plus one frame per unshared request, or one shared
/// group budget plus one frame per active relay under [`FiniteRequests::sharing`]).
/// Large enough for four concurrent 5-relay directory reads (`4 × (16 + 5×5) =
/// 164 MiB`) plus concurrent history sweeps without serializing, while bounding
/// worst-case queued frame memory under fan-out. A single request larger than
/// this capacity still runs exclusively when nothing else is active so it never
/// deadlocks.
pub(crate) const DEFAULT_GLOBAL_QUEUE_BYTES: usize = 192 * 1024 * 1024;

/// Bounded wait for tracked `send_msg(req)` and `CLOSE` cleanup tasks during
/// [`FiniteRequests::shutdown`].
const FINITE_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);
const FINITE_TASK_ABORT_WAIT: Duration = Duration::from_millis(250);

static GLOBAL_QUEUE_BUDGET: LazyLock<Arc<QueueBudget>> =
    LazyLock::new(|| Arc::new(QueueBudget::new(DEFAULT_GLOBAL_QUEUE_BYTES)));

/// Id and signature pairs the client remembers as verified. A duplicate
/// copy, from another relay or an overlapping request, then costs one hash
/// instead of a signature check. About 1 MiB at capacity.
const VERIFIED_CAPACITY: usize = 8_192;

/// The SDK's filter matching, which leaves NIP-50 search to the relay.
const MATCH: MatchEventOptions = MatchEventOptions::new().nip50(false);

/// How long an inspection waits after an `auth-required:` refusal or NIP-67
/// `auth` hint for a relay to send a NIP-42 `AUTH` challenge before treating
/// the refusal as final (mdk#3724).
pub const AUTH_CHALLENGE_WAIT: Duration = Duration::from_secs(1);

/// The longest the rest of one cut reply counts, so a relay that trickles a
/// closed request forever is judged by its silence again.
const LEFTOVER_LIMIT: Duration = Duration::from_secs(5 * 60);

/// What one request may take from its relay.
#[derive(Clone, Copy, Debug)]
pub struct FiniteLimits {
    /// EVENT frames, valid or not, before the request is cut.
    pub max_items: usize,
    /// Serialized JSON of valid events, duplicates included, before it is cut.
    pub max_event_bytes: usize,
    pub timeout: Duration,
}

/// How a request ended. Only `Eose` is a complete reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FiniteEnd {
    Eose,
    /// The relay sent more EVENT frames than `max_items`.
    ItemLimit,
    /// The relay sent more valid event JSON than `max_event_bytes`, more
    /// cumulative event wire bytes than a budgeted slice request's `max_bytes`
    /// allowance, or more than the request's queue holds.
    ByteLimit,
    /// The relay refused or ended the request with `CLOSED` and this reason.
    Closed(String),
    TimedOut,
    Cancelled,
    /// The connection the REQ went out on ended first.
    Disconnected,
    /// A frame that may have belonged to the request could not be read.
    InvalidMessage,
    /// The REQ could not be queued.
    SetupFailed,
    /// Not the relay's silence: local finite-request queue capacity stayed
    /// full until the request's deadline before any REQ went out, or the
    /// connection was still taking in the rest of a history reply cut earlier.
    Busy,
}

/// What one request read.
#[derive(Debug)]
pub struct FiniteReply {
    /// Distinct valid events within the budgets, in the order they came.
    pub events: Vec<Event>,
    /// EVENT frames read for the request, valid or not, duplicates and the
    /// first one over the item budget included.
    pub raw_items: usize,
    /// The relay asked for authentication and the request was asked again
    /// after it. Non-slice requests (`fetch`, `fetch_until`, `fetch_watching`,
    /// and exact-ID history fetches) keep pre-AUTH events and run the retry on
    /// the remaining budget, joining both pages when the first attempt
    /// received EVENT frames; unbounded history slice queries
    /// (`AuthRetryMode::CleanFullBudget`) discard pre-AUTH events and run the
    /// retry on the full budget as one clean authenticated page, while budgeted
    /// slice queries (`AuthRetryMode::CleanRemainingBudget`) discard pre-AUTH
    /// events and cap the clean retry to the remaining slice allowance. Both
    /// clean modes still meter pre-AUTH wire bytes in `fetched_bytes` and raw
    /// frames in [`FiniteFetchOutcome::discarded_raw_items`].
    pub retried: bool,
    /// Valid copies read, duplicates and the first one over a budget
    /// included.
    pub received_items: usize,
    /// Valid copies of an event already kept.
    pub duplicates: usize,
    /// Serialized JSON of every valid copy read, duplicates and the first one
    /// over a budget included: what the byte budget counts.
    pub event_bytes: usize,
    /// Serialized JSON of the events kept.
    pub kept_event_bytes: usize,
    /// Event bytes the relay sent for the request: the serialized JSON of
    /// each valid copy, and the whole frame of every other EVENT taken off
    /// the wire for it, read or not. A cut or cancelled reply reports them too.
    pub fetched_bytes: u64,
    /// Its EOSE carried NIP-67 `more`.
    pub more: bool,
    /// Its EOSE carried NIP-67 `auth`: the relay may hold back stored events
    /// until the client authenticates, so the reply proves nothing absent.
    pub auth: bool,
    /// Whether this request's own REQ frame was written to the relay socket
    /// (`Binding::Sent`), independent of sibling requests on the same socket.
    pub req_sent: bool,
    pub end: FiniteEnd,
}

impl FiniteReply {
    /// This refused attempt's reply, continued by the retry after it: one
    /// reply, with the first attempt's events kept and its counts carried.
    fn then(mut self, retry: Self) -> Self {
        let kept = self
            .events
            .iter()
            .map(|event| event.id)
            .collect::<HashSet<_>>();
        for event in retry.events {
            if kept.contains(&event.id) {
                self.duplicates += 1;
            } else {
                self.kept_event_bytes += event.as_json().len();
                self.events.push(event);
            }
        }
        Self {
            raw_items: self.raw_items + retry.raw_items,
            retried: true,
            received_items: self.received_items + retry.received_items,
            duplicates: self.duplicates + retry.duplicates,
            event_bytes: self.event_bytes + retry.event_bytes,
            fetched_bytes: self.fetched_bytes + retry.fetched_bytes,
            more: retry.more,
            auth: retry.auth,
            req_sent: self.req_sent || retry.req_sent,
            end: retry.end,
            ..self
        }
    }

    pub(crate) fn ended(end: FiniteEnd) -> Self {
        Self {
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
            end,
        }
    }
}

/// How a finite request handles the post-AUTH retry after NIP-42 authentication.
#[expect(
    clippy::enum_variant_names,
    reason = "each mode names the exact retry budget policy (merge remaining, clean full, clean remaining)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthRetryMode {
    /// Keep pre-AUTH events and run the retry on the remaining item/byte
    /// budget, merging both attempts into one reply.
    MergeRemainingBudget,
    /// Discard pre-AUTH events (retaining their `fetched_bytes` wire accounting
    /// and [`FiniteFetchOutcome::discarded_raw_items`]) and run the retry on
    /// the full budget as one clean authenticated page.
    CleanFullBudget,
    /// Enforce `max_bytes` against cumulative `fetched_bytes` (both admitted
    /// and discarded EVENT frames) on the initial request and any retry,
    /// discard pre-AUTH events (retaining their `fetched_bytes` wire accounting
    /// and [`FiniteFetchOutcome::discarded_raw_items`]), and run the retry as
    /// one clean authenticated page capped to the remaining event and byte
    /// allowance after subtracting the first attempt's `raw_items` and
    /// `fetched_bytes`. When the first attempt already spent the allowance, no
    /// second REQ is sent.
    CleanRemainingBudget {
        /// Remaining event allowance across the first attempt and retry.
        max_events: usize,
        /// Remaining wire-byte allowance across the first attempt and retry.
        max_bytes: usize,
    },
}

/// Internal per-attempt limits for [`FiniteRequests::request`].
#[derive(Clone, Copy)]
struct RequestBounds {
    limits: FiniteLimits,
    /// Optional cap on cumulative `fetched_bytes` (including discarded EVENT
    /// frames), enforced for budgeted slice requests.
    max_fetched_bytes: Option<u64>,
}

impl RequestBounds {
    fn new(limits: FiniteLimits, max_fetched_bytes: Option<u64>) -> Self {
        Self {
            limits,
            max_fetched_bytes,
        }
    }
}

/// One finite request's reply together with its partial-reply flag and queue
/// wait.
#[derive(Debug)]
pub(crate) struct FiniteFetchOutcome {
    pub(crate) reply: FiniteReply,
    /// Raw EVENT frames discarded from an unauthenticated first attempt before
    /// a clean post-AUTH retry (or budget-exhausted stop). Kept separate from
    /// `reply.raw_items` so single-page coverage proof inspects only the clean
    /// authenticated page while callers can still meter every raw EVENT frame
    /// received across both attempts via [`Self::total_raw_items`].
    pub(crate) discarded_raw_items: usize,
    /// Its last attempt kept at least one event and then ran out of time, or
    /// was cancelled after a whole wait: the relay was sending, and a smaller
    /// request may complete. An authentication that ran out of time after a
    /// complete page is not this.
    pub(crate) partial: bool,
    /// How long it waited for the queue budget.
    pub(crate) queued: Duration,
}

impl FiniteFetchOutcome {
    /// Total raw EVENT frames read across every attempt of this request
    /// (including pre-AUTH frames discarded before a clean retry).
    pub(crate) fn total_raw_items(&self) -> usize {
        self.reply
            .raw_items
            .saturating_add(self.discarded_raw_items)
    }
}

/// The finite requests of one client, shared by its clones and its
/// transport. Build it with the client, and install [`Self::transport`]
/// under the SDK's transport.
#[derive(Clone)]
pub struct FiniteRequests(Arc<Registry>, Option<Arc<SharedBudget>>);

impl fmt::Debug for FiniteRequests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiniteRequests").finish_non_exhaustive()
    }
}

struct ActiveRequest {
    slot: Arc<Slot>,
    relay: Option<Relay>,
}

struct Registry {
    /// Whether the client has a NIP-42 authenticator. Without one, an
    /// `auth-required` refusal is final.
    can_authenticate: bool,
    /// The client's admission policy and database, consulted as the SDK
    /// consults them for subscription input.
    policy: Option<Arc<dyn AdmitPolicy>>,
    database: Arc<dyn NostrDatabase>,
    /// The client's relay limits on a frame and on an event, which the SDK
    /// applies to subscription input before admitting it. Limits set on one
    /// relay (`add_relay(..).limits(..)`) are not applied: nostr-sdk offers no
    /// way to read them back, and nothing in MDK sets them.
    max_frame: usize,
    event_limits: RelayEventLimits,
    /// Shared queued-byte admission budget bounding concurrent request queues.
    queue_budget: Arc<QueueBudget>,
    next_id: AtomicU64,
    next_connection: AtomicU64,
    requests: OrderedMutex<HashMap<String, ActiveRequest>>,
    verified: OrderedMutex<Verified>,
    /// Cut history replies whose rest may still come in, or came lately, by
    /// request id.
    leftovers: OrderedMutex<HashMap<String, Leftover>>,
    /// Wakes [`FiniteRequests::drained`] when one of them ends.
    leftover_ended: Notify,
    /// The most events a slice REQ asks a relay for, by relay URL, while its
    /// connection carries less than the relay's own page in one wait.
    pages: OrderedMutex<HashMap<String, usize>>,
    /// Synchronizes `shutdown.cancel()` with tracked `send_msg(req)` and
    /// `Registered::drop` `CLOSE` tasks so no cleanup task can be spawned
    /// after [`FiniteRequests::begin_shutdown`] or missed by `join_shutdown`.
    cleanup: OrderedMutex<Vec<JoinHandle<()>>>,
    shutdown: CancellationToken,
    /// When true (`FiniteRequests::install_single_connection`, used for
    /// `reconnect(false)` pooled sockets), the first connection drop cancels
    /// `single_disconnected` and ends every unsent request immediately instead
    /// of waiting for an SDK reconnect that will never happen.
    single_connection: bool,
    single_disconnected: CancellationToken,
}

/// The rest of a history reply cut while its relay was still sending it. A
/// relay usually has the whole page queued on the connection by then, and a
/// CLOSE does not take it back, so on a slow connection the next reply waits
/// behind it, and a relay that is sending would read as silent (mdk#5118).
/// Only a reply that delivered an event has one: a relay that answers too late
/// every time is still judged by its silence.
struct Leftover {
    /// The relay URL as the transport connects to it.
    relay: String,
    connection: u64,
    /// Later history requests wait for it. Not once its end came.
    waited_for: bool,
    /// When the last frame of it came, or it was cut.
    last_frame: Instant,
    /// It is over once this long passes without a frame of it.
    quiet: Duration,
    /// [`LEFTOVER_LIMIT`] after the cut.
    limit: Instant,
}

impl Leftover {
    /// When it is over unless another frame comes first.
    fn until(&self) -> Instant {
        (self.last_frame + self.quiet).min(self.limit)
    }
}

/// How long a request waits for its relay.
#[derive(Clone, Copy)]
struct Patience {
    /// The end of the current wait: for the queue budget, then for the REQ and
    /// the first event.
    wait: Instant,
    /// Each event kept restarts the wait for this long, never past this
    /// instant. `None` ends the request at `wait` whatever came.
    renewal: Option<(Duration, Instant)>,
}

impl Patience {
    fn until(deadline: Instant) -> Self {
        Self {
            wait: deadline,
            renewal: None,
        }
    }

    /// The wait as an event kept now restarts it.
    fn renewed(self) -> Self {
        match self.renewal {
            Some((wait, end)) => Self {
                wait: (Instant::now() + wait).min(end),
                ..self
            },
            None => self,
        }
    }

    /// The wait of a history request that waited `queued` for the queue budget:
    /// this client's other requests held it up, not its relay.
    fn after_queue(self, queued: Duration) -> Self {
        match self.renewal {
            Some((wait, end)) => Self {
                wait: self.wait + queued,
                renewal: Some((wait, end + queued)),
            },
            None => self,
        }
    }
}

/// Shared kept-event and queued-frame budget for one [`FiniteRequests::sharing`]
/// fan-out group.
///
/// The group reserves its `max_kept_event_bytes` once from [`QueueBudget`]
/// while at least one request in the group is active; each active relay in the
/// group reserves only one private [`MAX_FRAME_BYTES`] frame buffer. Bytes
/// buffered beyond a slot's private frame draw from `queue_used` (capped at
/// `max_kept_event_bytes`), so worst-case queued RAM matches the global
/// reservation exactly without multiplying the shared budget across every relay.
struct SharedBudget {
    max_kept_event_bytes: usize,
    kept_left: AtomicUsize,
    queue_used: AtomicUsize,
    permit_state: OrderedMutex<SharedPermitState>,
    init_lock: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct SharedPermitState {
    active: usize,
    permit: Option<QueuePermit>,
}

struct SharedGroupGuard {
    shared: Arc<SharedBudget>,
}

impl Drop for SharedGroupGuard {
    fn drop(&mut self) {
        let released = {
            let mut state = self.shared.permits();
            state.active = state.active.saturating_sub(1);
            if state.active == 0 {
                state.permit.take()
            } else {
                None
            }
        };
        drop(released);
    }
}

struct RequestPermit {
    _relay_permit: QueuePermit,
    _group_guard: Option<SharedGroupGuard>,
}

impl SharedBudget {
    fn new(max_kept_event_bytes: usize) -> Self {
        Self {
            max_kept_event_bytes,
            kept_left: AtomicUsize::new(max_kept_event_bytes),
            queue_used: AtomicUsize::new(0),
            permit_state: OrderedMutex::new(
                FiniteLockRank::SharedPermit,
                SharedPermitState::default(),
            ),
            init_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn permits(&self) -> OrderedMutexGuard<'_, SharedPermitState> {
        self.permit_state.lock()
    }

    fn try_reserve_queue_bytes(&self, delta: usize) -> bool {
        self.queue_used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                let next = used.checked_add(delta)?;
                (next <= self.max_kept_event_bytes).then_some(next)
            })
            .is_ok()
    }

    fn release_queue_bytes(&self, delta: usize) {
        self.queue_used.fetch_sub(delta, Ordering::Relaxed);
    }

    async fn admit(
        self: &Arc<Self>,
        deadline: Instant,
        cancel: &CancellationToken,
        registry: &Registry,
    ) -> Result<RequestPermit, FiniteEnd> {
        let budget = &registry.queue_budget;
        let relay_permit = loop {
            registry.check_admission(cancel)?;
            if self.permits().permit.is_some() {
                // Never hold `active` while waiting in the FIFO queue: if the
                // group's last active request exits before we are admitted, it
                // must release `group_permit` rather than deadlocking against a
                // larger waiter ahead of us in FIFO.
                let relay_permit = budget
                    .admit(MAX_FRAME_BYTES, deadline, cancel, registry)
                    .await?;
                let mut state = self.permits();
                if state.permit.is_some() {
                    state.active += 1;
                    break relay_permit;
                }
                drop(state);
                // The group permit dropped while we waited; release our frame
                // permit and loop to acquire group + frame atomically.
                drop(relay_permit);
                continue;
            }
            let mut deadline_sleep = std::pin::pin!(tokio::time::sleep_until(deadline));
            let _init = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(FiniteEnd::Cancelled),
                () = registry.shutdown.cancelled() => return Err(FiniteEnd::Disconnected),
                () = registry.single_disconnected.cancelled(), if registry.single_connection => {
                    return Err(FiniteEnd::Disconnected);
                }
                () = &mut deadline_sleep => return Err(FiniteEnd::Busy),
                guard = self.init_lock.lock() => guard,
            };
            if self.permits().permit.is_some() {
                continue;
            }
            let total = self.max_kept_event_bytes.saturating_add(MAX_FRAME_BYTES);
            let combined = budget.admit(total, deadline, cancel, registry).await?;
            let (relay_permit, group_permit) = combined.split(MAX_FRAME_BYTES);
            let mut state = self.permits();
            state.permit = Some(group_permit);
            state.active = 1;
            break relay_permit;
        };
        Ok(RequestPermit {
            _relay_permit: relay_permit,
            _group_guard: Some(SharedGroupGuard {
                shared: self.clone(),
            }),
        })
    }
}

/// FIFO reservation budget bounding total queued bytes reserved across active
/// finite requests. Once admitted, a request owns its full reservation until it
/// retires or drops so a slowed collector never loses frames mid-page to
/// another request's traffic.
struct QueueBudget {
    capacity: usize,
    state: OrderedMutex<QueueBudgetState>,
    notify: Notify,
}

#[derive(Default)]
struct QueueBudgetState {
    reserved: usize,
    next_ticket: u64,
    waiters: VecDeque<u64>,
}

struct QueuePermit {
    budget: Arc<QueueBudget>,
    reserved: usize,
}

impl QueuePermit {
    fn split(mut self, first: usize) -> (Self, Self) {
        let first = first.min(self.reserved);
        let second = self.reserved - first;
        self.reserved = first;
        let other = Self {
            budget: self.budget.clone(),
            reserved: second,
        };
        (self, other)
    }
}

impl Drop for QueuePermit {
    fn drop(&mut self) {
        let mut state = self.budget.state.lock();
        state.reserved = state.reserved.saturating_sub(self.reserved);
        drop(state);
        self.budget.notify.notify_waiters();
    }
}

struct WaiterTicket<'a> {
    budget: &'a QueueBudget,
    ticket: u64,
    active: bool,
}

impl Drop for WaiterTicket<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = self.budget.state.lock();
        if let Some(pos) = state.waiters.iter().position(|t| *t == self.ticket) {
            state.waiters.remove(pos);
        }
        drop(state);
        self.budget.notify.notify_waiters();
    }
}

impl QueueBudget {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            state: OrderedMutex::new(FiniteLockRank::QueueBudget, QueueBudgetState::default()),
            notify: Notify::new(),
        }
    }

    async fn admit(
        self: &Arc<Self>,
        requested_bytes: usize,
        admit_deadline: Instant,
        cancel: &CancellationToken,
        registry: &Registry,
    ) -> Result<QueuePermit, FiniteEnd> {
        registry.check_admission(cancel)?;
        // Clamp an individual oversized request to `self.capacity` so it runs
        // exclusively when `reserved == 0` instead of deadlocking forever.
        let reservation = requested_bytes.min(self.capacity);
        let ticket = {
            let mut state = self.state.lock();
            if state.waiters.is_empty()
                && state.reserved.saturating_add(reservation) <= self.capacity
            {
                state.reserved += reservation;
                return Ok(QueuePermit {
                    budget: self.clone(),
                    reserved: reservation,
                });
            }
            let ticket = state.next_ticket;
            state.next_ticket = state.next_ticket.wrapping_add(1);
            state.waiters.push_back(ticket);
            ticket
        };
        let mut waiter = WaiterTicket {
            budget: self,
            ticket,
            active: true,
        };
        let mut admit_sleep = std::pin::pin!(tokio::time::sleep_until(admit_deadline));
        loop {
            let budget_notified = self.notify.notified();
            tokio::pin!(budget_notified);
            budget_notified.as_mut().enable();
            registry.check_admission(cancel)?;
            {
                let mut state = self.state.lock();
                if state.waiters.front() == Some(&waiter.ticket)
                    && state.reserved.saturating_add(reservation) <= self.capacity
                {
                    state.waiters.pop_front();
                    state.reserved += reservation;
                    waiter.active = false;
                    drop(state);
                    self.notify.notify_waiters();
                    return Ok(QueuePermit {
                        budget: self.clone(),
                        reserved: reservation,
                    });
                }
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(FiniteEnd::Cancelled),
                // Failing to obtain local queue-budget capacity before any REQ
                // is sent is local backpressure (`Busy`), never a relay timeout.
                () = &mut admit_sleep => return Err(FiniteEnd::Busy),
                () = registry.shutdown.cancelled() => return Err(FiniteEnd::Disconnected),
                () = registry.single_disconnected.cancelled(), if registry.single_connection => {
                    return Err(FiniteEnd::Disconnected);
                }
                () = budget_notified => {}
            }
        }
    }
}

#[derive(Default)]
struct Verified {
    pairs: HashSet<(EventId, Signature)>,
    order: VecDeque<(EventId, Signature)>,
}

impl Verified {
    fn contains(&self, pair: &(EventId, Signature)) -> bool {
        self.pairs.contains(pair)
    }

    fn insert(&mut self, pair: (EventId, Signature)) {
        if self.pairs.insert(pair) {
            self.order.push_back(pair);
            while self.order.len() > VERIFIED_CAPACITY {
                if let Some(oldest) = self.order.pop_front() {
                    self.pairs.remove(&oldest);
                }
            }
        }
    }
}

/// One request, as its connection's reader sees it.
struct Slot {
    /// The relay URL as the transport connects to it.
    relay: String,
    max_items: usize,
    max_frame: usize,
    queue_bytes: usize,
    shared_queue: Option<Arc<SharedBudget>>,
    state: OrderedMutex<SlotState>,
    ready: Notify,
}

#[derive(Default)]
struct SlotState {
    binding: Binding,
    frames: VecDeque<String>,
    queued_bytes: usize,
    /// EVENT frames queued, at most one past the item budget.
    event_frames: usize,
    /// EVENT frames dropped at the wrapper, unread.
    dropped_event_bytes: u64,
    /// An end the wrapper decided, after every frame already queued.
    end: Option<FiniteEnd>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Binding {
    /// Its REQ has not gone out yet.
    #[default]
    Unsent,
    /// Its REQ went out on this connection.
    Sent(u64),
    /// The request ended. A REQ still queued is suppressed.
    Retired,
}

impl Slot {
    fn lock(&self) -> OrderedMutexGuard<'_, SlotState> {
        self.state.lock()
    }

    /// A frame for this request, read on `connection`; `event` for an EVENT.
    fn receive(&self, connection: u64, event: bool, text: String) {
        let mut state = self.lock();
        if state.binding != Binding::Sent(connection) {
            return;
        }
        let bytes = text.len();
        if state.end.is_some() {
            if event {
                state.dropped_event_bytes += bytes as u64;
            }
            return;
        }
        // The SDK checks its message limit on the trimmed frame; the queue
        // takes no frame past its own ceiling, whatever that limit is.
        if bytes > MAX_FRAME_BYTES || text.trim().len() > self.max_frame {
            state.end = Some(FiniteEnd::InvalidMessage);
        } else if event && state.event_frames > self.max_items {
            // The collector stops at the first frame over the budget.
            state.dropped_event_bytes += bytes as u64;
            return;
        } else if !self.reserve_queue_bytes(&mut state, bytes) {
            state.end = Some(FiniteEnd::ByteLimit);
        } else {
            state.event_frames += usize::from(event);
            state.frames.push_back(text);
        }
        if state.end.is_some() && event {
            state.dropped_event_bytes += bytes as u64;
        }
        drop(state);
        self.ready.notify_one();
    }

    fn reserve_queue_bytes(&self, state: &mut SlotState, bytes: usize) -> bool {
        let next = state.queued_bytes + bytes;
        if next > self.queue_bytes {
            return false;
        }
        // Only the part of this frame above the private allowance is shared.
        if let Some(shared) = &self.shared_queue
            && next > MAX_FRAME_BYTES
            && !shared.try_reserve_queue_bytes(bytes.min(next - MAX_FRAME_BYTES))
        {
            return false;
        }
        state.queued_bytes = next;
        true
    }

    fn release_queue_bytes(&self, state: &mut SlotState) {
        let bytes = std::mem::take(&mut state.queued_bytes);
        if let Some(shared) = &self.shared_queue
            && bytes > MAX_FRAME_BYTES
        {
            shared.release_queue_bytes(bytes - MAX_FRAME_BYTES);
        }
    }

    fn end_from_wire(&self, connection: u64, end: FiniteEnd, fail_unsent: bool) {
        let mut state = self.lock();
        if state.end.is_some() {
            return;
        }
        match state.binding {
            Binding::Sent(id) if id == connection => {}
            Binding::Unsent if fail_unsent => state.binding = Binding::Retired,
            _ => return,
        }
        state.end = Some(end);
        drop(state);
        self.ready.notify_one();
    }

    /// Atomically retire an unsent slot so a late `DivertTransport::sending`
    /// cannot put its REQ on the wire, returning `true` if no REQ went out.
    fn cancel_if_unsent(&self) -> bool {
        let mut state = self.lock();
        match state.binding {
            Binding::Unsent => {
                state.binding = Binding::Retired;
                if state.end.is_none() {
                    state.end = Some(FiniteEnd::Disconnected);
                }
                true
            }
            Binding::Retired => true,
            Binding::Sent(_) => false,
        }
    }

    /// Retire this slot during shutdown: suppress any unsent REQ, count cleared
    /// unread EVENT frames into `dropped_event_bytes` (preserving interrupted
    /// `fetched_bytes` accounting), release shared queue bytes, and return
    /// whether its REQ had already gone out on a connection.
    fn retire_for_shutdown(&self) -> bool {
        let mut state = self.lock();
        let was_sent = matches!(state.binding, Binding::Sent(_));
        state.binding = Binding::Retired;
        let dropped = unread_event_bytes(state.frames.drain(..));
        state.dropped_event_bytes += dropped;
        self.release_queue_bytes(&mut state);
        drop(state);
        self.ready.notify_one();
        was_sent
    }

    /// The frames queued so far, or the wrapper's end once none are left.
    fn take(&self) -> Result<VecDeque<String>, Option<FiniteEnd>> {
        let mut state = self.lock();
        if state.frames.is_empty() {
            return Err(state.end.clone());
        }
        self.release_queue_bytes(&mut state);
        Ok(std::mem::take(&mut state.frames))
    }
}

/// Shared kept-event and queued-frame budget that can be bound across multiple
/// [`FiniteRequests`] instances participating in one multi-relay read.
#[derive(Clone)]
pub struct FiniteSharedBudget(Arc<SharedBudget>);

impl fmt::Debug for FiniteSharedBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiniteSharedBudget").finish_non_exhaustive()
    }
}

impl FiniteSharedBudget {
    /// Allocate a shared budget of `max_kept_event_bytes`.
    pub fn new(max_kept_event_bytes: usize) -> Self {
        Self(Arc::new(SharedBudget::new(max_kept_event_bytes)))
    }
}

impl FiniteRequests {
    /// `builder` with finite requests installed under its transport, and
    /// those requests, for a client that is not a `NostrSdkRelayClient`.
    pub fn install(builder: ClientBuilder) -> (ClientBuilder, Self) {
        let finite = Self::for_builder(&builder);
        let transport = Arc::new(finite.transport(builder.websocket_transport.clone()));
        (builder.websocket_transport(transport), finite)
    }

    /// Like [`Self::install`], for a `reconnect(false)` single-connection
    /// client: once its WebSocket ends, any unsent request fails immediately
    /// with [`FiniteEnd::Disconnected`] (instead of waiting for a reconnect
    /// that will never occur), while requests whose REQ already went out still
    /// drain buffered frames before ending.
    pub fn install_single_connection(builder: ClientBuilder) -> (ClientBuilder, Self) {
        let finite =
            Self::for_builder_with_budget_and_mode(&builder, GLOBAL_QUEUE_BUDGET.clone(), true);
        let transport = Arc::new(finite.transport(builder.websocket_transport.clone()));
        (builder.websocket_transport(transport), finite)
    }

    /// Whether a [`Self::install_single_connection`] client's connection has
    /// ended. Always `false` for non-single-connection clients.
    pub fn is_single_connection_disconnected(&self) -> bool {
        self.0.is_single_disconnected()
    }

    /// These requests, keeping at most `max_kept_event_bytes` of events
    /// between every request made through the copy returned: one read's
    /// budget, however its relays' replies divide it. A request that would
    /// keep more ends [`FiniteEnd::ByteLimit`].
    pub fn sharing(&self, max_kept_event_bytes: usize) -> Self {
        self.with_shared_budget(&FiniteSharedBudget::new(max_kept_event_bytes))
    }

    /// These requests bound to an existing [`FiniteSharedBudget`] shared with
    /// sibling per-relay clients in the same query.
    pub fn with_shared_budget(&self, budget: &FiniteSharedBudget) -> Self {
        Self(self.0.clone(), Some(budget.0.clone()))
    }

    /// The finite requests of the client `builder` builds, under its
    /// authenticator, admission policy and database.
    pub(crate) fn for_builder(builder: &ClientBuilder) -> Self {
        Self::for_builder_with_budget(builder, GLOBAL_QUEUE_BUDGET.clone())
    }

    fn for_builder_with_budget(builder: &ClientBuilder, queue_budget: Arc<QueueBudget>) -> Self {
        Self::for_builder_with_budget_and_mode(builder, queue_budget, false)
    }

    /// With a queue budget of its own that holds one request.
    #[cfg(test)]
    pub(crate) fn one_at_a_time(builder: &ClientBuilder) -> Self {
        Self::for_builder_with_budget(builder, Arc::new(QueueBudget::new(1)))
    }

    /// Take the whole queue budget until the permit is dropped.
    #[cfg(test)]
    pub(crate) async fn fill_queue(&self) -> Box<dyn Send> {
        let budget = &self.0.queue_budget;
        let cancel = CancellationToken::new();
        let permit = budget
            .admit(budget.capacity, Instant::now(), &cancel, &self.0)
            .await;
        Box::new(permit.unwrap_or_else(|end| panic!("the queue budget is not free: {end:?}")))
    }

    fn for_builder_with_budget_and_mode(
        builder: &ClientBuilder,
        queue_budget: Arc<QueueBudget>,
        single_connection: bool,
    ) -> Self {
        Self(
            Arc::new(Registry {
                can_authenticate: builder.authenticator.is_some(),
                policy: builder.admit_policy.clone(),
                database: builder.database.clone(),
                max_frame: builder
                    .relay_limits
                    .messages
                    .max_size
                    .map_or(MAX_FRAME_BYTES, |max| (max as usize).min(MAX_FRAME_BYTES)),
                event_limits: builder.relay_limits.events.clone(),
                queue_budget,
                next_id: AtomicU64::new(0),
                next_connection: AtomicU64::new(0),
                requests: OrderedMutex::new(FiniteLockRank::Requests, HashMap::new()),
                verified: OrderedMutex::new(FiniteLockRank::Verified, Verified::default()),
                leftovers: OrderedMutex::new(FiniteLockRank::Leftovers, HashMap::new()),
                leftover_ended: Notify::new(),
                pages: OrderedMutex::new(FiniteLockRank::Pages, HashMap::new()),
                cleanup: OrderedMutex::new(FiniteLockRank::Cleanup, Vec::new()),
                shutdown: CancellationToken::new(),
                single_connection,
                single_disconnected: CancellationToken::new(),
            }),
            None,
        )
    }

    /// Reject new finite requests, wake any request waiting on the global
    /// queued-byte budget or NIP-42 authentication, retire all active slots
    /// (suppressing any unsent REQs), and return `(id, relay)` pairs whose REQs
    /// had already gone out on a live connection.
    pub(crate) fn begin_shutdown(&self) -> Vec<(String, Relay)> {
        let mut to_close = Vec::new();
        // Strict lock order: `cleanup` -> `requests` -> `slot` (matching
        // `Registered::drop`). Holding `cleanup` across slot retirement ensures
        // a concurrent `Registered::drop()` cannot mark a `Sent` slot `Retired`
        // and skip spawning `CLOSE` before we capture every `CLOSE` obligation.
        let _cleanup = self.0.cleanup.lock();
        self.0.shutdown.cancel();
        let active = {
            let mut requests = self.0.requests.lock();
            std::mem::take(&mut *requests)
        };
        for (id, entry) in active {
            if entry.slot.retire_for_shutdown()
                && let Some(relay) = entry.relay
            {
                to_close.push((id, relay));
            }
        }
        to_close
    }

    /// Join every tracked `send_msg(req)` and `CLOSE` cleanup task spawned
    /// before [`Self::begin_shutdown`], up to one shared
    /// [`FINITE_SHUTDOWN_WAIT`] deadline and one shared abort wait.
    pub(crate) async fn join_shutdown(&self) {
        let deadline = Instant::now() + FINITE_SHUTDOWN_WAIT;
        let tasks = {
            let mut cleanup = self.0.cleanup.lock();
            std::mem::take(&mut *cleanup)
        };
        if tasks.is_empty() {
            return;
        }
        let mut timed_out = Vec::new();
        for mut handle in tasks {
            if tokio::time::timeout_at(deadline, &mut handle)
                .await
                .is_err()
            {
                timed_out.push(handle);
            }
        }
        if !timed_out.is_empty() {
            for handle in &timed_out {
                handle.abort();
            }
            let _ =
                tokio::time::timeout(FINITE_TASK_ABORT_WAIT, futures::future::join_all(timed_out))
                    .await;
        }
    }

    /// Stop admitting new requests, end active/waiting requests as
    /// [`FiniteEnd::Disconnected`], send `CLOSE` for every already-sent active
    /// request (for callers keeping the SDK `Client` connected), and join
    /// tracked `send_msg(req)` and `CLOSE` cleanup tasks.
    pub async fn shutdown(&self) {
        let to_close = self.begin_shutdown();
        if !to_close.is_empty() {
            let _ = tokio::time::timeout(
                FINITE_SHUTDOWN_WAIT,
                futures::future::join_all(to_close.into_iter().map(|(id, relay)| async move {
                    let close = ClientMessage::close(SubscriptionId::new(&id));
                    let _ = relay.send_msg(close).await;
                })),
            )
            .await;
        }
        self.join_shutdown().await;
    }

    /// `transport`, with this client's finite requests' replies taken off it.
    pub(crate) fn transport(&self, transport: Arc<dyn WebSocketTransport>) -> DivertTransport {
        DivertTransport {
            transport,
            registry: self.0.clone(),
        }
    }

    /// `relay`'s authentication outcomes from now on, for [`Self::fetch_watching`];
    /// `None` when this client cannot authenticate.
    pub fn watch_auth(&self, relay: &Relay) -> Option<AuthWatch> {
        self.0.can_authenticate.then(|| AuthWatch {
            notifications: Box::pin(crate::with_gaps(relay.notifications())),
            challenge_wait: None,
        })
    }

    /// Ask `relay` for `filter`'s events until its EOSE, within `limits`. A
    /// relay that requires NIP-42 authentication (an `auth-required:`
    /// refusal, or an EOSE carrying NIP-67 `auth`) is asked once more under a
    /// new id after the client authenticates, within what the first attempt
    /// left of `limits`; the reply carries both attempts' events and counts.
    pub async fn fetch(
        &self,
        relay: &Relay,
        filters: Vec<Filter>,
        limits: FiniteLimits,
        cancel: &CancellationToken,
    ) -> FiniteReply {
        // Subscribed before the REQ, so an authentication the SDK finishes
        // while the relay answers is still in the stream.
        let mut auth = self.watch_auth(relay);
        self.fetch_watching(relay, filters, limits, cancel, &mut auth)
            .await
    }

    /// Like [`Self::fetch`], but cannot spend time beyond an outer deadline
    /// shared with connection setup or earlier requests. Retains the verified
    /// prefix if the read times out.
    pub async fn fetch_until(
        &self,
        relay: &Relay,
        filters: Vec<Filter>,
        limits: FiniteLimits,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> FiniteReply {
        let mut auth = self.watch_auth(relay);
        let patience = Patience::until(deadline.min(Instant::now() + limits.timeout));
        self.fetch_watching_outcome(
            relay,
            filters,
            limits,
            cancel,
            &mut auth,
            patience,
            AuthRetryMode::MergeRemainingBudget,
        )
        .await
        .reply
    }

    /// [`Self::fetch`] for history, returning [`FiniteFetchOutcome`].
    ///
    /// History slice queries that require single-page coverage proof pass
    /// [`AuthRetryMode::CleanFullBudget`] so a post-AUTH retry after nonzero
    /// pre-AUTH events runs on the full budget as one clean authenticated page
    /// instead of merging and forcing a third REQ (mdk#5203).
    ///
    /// `limits.timeout` bounds each wait for the relay, not the reply: every
    /// event kept restarts it, up to `total` in all, so a slow connection that
    /// keeps delivering is not cut like a silent relay (mdk#5118).
    ///
    /// The rest of a reply cut earlier is waited out first, and then a place
    /// in the queue budget, each up to one more `limits.timeout`. Neither
    /// counts against the relay. A request that cannot start by then, or that
    /// heard nothing while such a rest kept coming, ends [`FiniteEnd::Busy`].
    pub(crate) async fn fetch_history(
        &self,
        relay: &Relay,
        filters: Vec<Filter>,
        limits: FiniteLimits,
        total: Duration,
        cancel: &CancellationToken,
        auth_retry: AuthRetryMode,
    ) -> FiniteFetchOutcome {
        if !self.drained(relay, limits.timeout, cancel).await {
            return FiniteFetchOutcome {
                reply: FiniteReply::ended(FiniteEnd::Busy),
                discarded_raw_items: 0,
                partial: false,
                queued: Duration::ZERO,
            };
        }
        // Subscribed before the REQ, so an authentication the SDK finishes
        // while the relay answers is still in the stream.
        let mut auth = self.watch_auth(relay);
        let now = Instant::now();
        let patience = Patience {
            wait: now + limits.timeout,
            renewal: Some((limits.timeout, now + total.max(limits.timeout))),
        };
        self.fetch_watching_outcome(
            relay, filters, limits, cancel, &mut auth, patience, auth_retry,
        )
        .await
    }

    /// Wait up to `wait` for the rest of `relay`'s cut history replies. False
    /// when it is still coming in; true when `cancel` fires or this client
    /// shuts down first, which the request that follows reports itself.
    pub(crate) async fn drained(
        &self,
        relay: &Relay,
        wait: Duration,
        cancel: &CancellationToken,
    ) -> bool {
        let relay = transport_url(relay);
        let deadline = Instant::now() + wait;
        loop {
            let ended = self.0.leftover_ended.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            let now = Instant::now();
            let Some(until) = self.0.draining_until(relay, now) else {
                return true;
            };
            if now >= deadline {
                return false;
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return true,
                () = self.0.shutdown.cancelled() => return true,
                () = ended => {}
                () = tokio::time::sleep_until(until.min(deadline)) => {}
            }
        }
    }

    /// Whether a frame of a cut history reply came in from `relay` after
    /// `since`: its silence since then may be the connection's.
    pub(crate) fn heard_leftovers_since(&self, relay: &Relay, since: Instant) -> bool {
        self.0.heard_leftovers_since(transport_url(relay), since)
    }

    /// The most events a slice REQ should ask `relay` for: about what its
    /// connection lately carried, so a cut leaves little on it.
    pub(crate) fn page(&self, relay: &Relay) -> Option<usize> {
        self.0.pages().get(transport_url(relay)).copied()
    }

    /// Ask `relay` for at most `page` events in a slice REQ.
    pub(crate) fn set_page(&self, relay: &Relay, page: usize) {
        self.0
            .pages()
            .insert(transport_url(relay).to_owned(), page.max(1));
    }

    /// `relay`'s connection carries more again: ask for whole pages.
    pub(crate) fn forget_page(&self, relay: &Relay) {
        self.0.pages().remove(transport_url(relay));
    }

    /// [`Self::fetch`], reading the authentication outcome from `auth`, a
    /// watch the caller started earlier (before connecting, say, to see an
    /// authentication that finished then). A retry takes the watch, so a
    /// later refusal under it is final.
    pub async fn fetch_watching(
        &self,
        relay: &Relay,
        filters: Vec<Filter>,
        limits: FiniteLimits,
        cancel: &CancellationToken,
        auth: &mut Option<AuthWatch>,
    ) -> FiniteReply {
        let patience = Patience::until(Instant::now() + limits.timeout);
        self.fetch_watching_outcome(
            relay,
            filters,
            limits,
            cancel,
            auth,
            patience,
            AuthRetryMode::MergeRemainingBudget,
        )
        .await
        .reply
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal finite-request helper threading patience, auth watch, and retry mode"
    )]
    async fn fetch_watching_outcome(
        &self,
        relay: &Relay,
        filters: Vec<Filter>,
        limits: FiniteLimits,
        cancel: &CancellationToken,
        auth: &mut Option<AuthWatch>,
        mut patience: Patience,
        auth_retry: AuthRetryMode,
    ) -> FiniteFetchOutcome {
        // Admission, wire execution and any NIP-42 retry share this patience.
        let mut queued = Duration::ZERO;
        let initial_max_fetched_bytes = match auth_retry {
            AuthRetryMode::CleanRemainingBudget { max_bytes, .. } => {
                Some(limits.max_event_bytes.min(max_bytes) as u64)
            }
            AuthRetryMode::MergeRemainingBudget | AuthRetryMode::CleanFullBudget => None,
        };
        let (reply, partial) = self
            .request(
                relay,
                &filters,
                RequestBounds::new(limits, initial_max_fetched_bytes),
                &mut patience,
                &mut queued,
                cancel,
            )
            .await;
        let mut outcome = FiniteFetchOutcome {
            reply,
            discarded_raw_items: 0,
            partial,
            queued,
        };
        let first = &outcome.reply;
        // A first attempt that delivered may have outrun its own wait.
        let mut patience = if first.events.is_empty() {
            patience
        } else {
            patience.renewed()
        };
        let auth_required = match &first.end {
            FiniteEnd::Closed(reason) => is_auth_required(reason),
            FiniteEnd::Eose => first.auth,
            _ => false,
        };
        let Some(mut watch) = auth.take_if(|_| auth_required && self.0.can_authenticate) else {
            return outcome;
        };
        match authenticated(
            &mut watch.notifications,
            patience.wait,
            watch.challenge_wait,
            cancel,
            &self.0.shutdown,
        )
        .await
        {
            Ok(()) => match auth_retry {
                AuthRetryMode::MergeRemainingBudget => {
                    // The retry spends what the refused attempt left of the budget.
                    let left = FiniteLimits {
                        max_items: limits.max_items.saturating_sub(first.raw_items),
                        max_event_bytes: limits.max_event_bytes.saturating_sub(first.event_bytes),
                        ..limits
                    };
                    let (retry, partial) = self
                        .request(
                            relay,
                            &filters,
                            RequestBounds::new(left, None),
                            &mut patience,
                            &mut queued,
                            cancel,
                        )
                        .await;
                    outcome.partial = partial;
                    outcome.queued = queued;
                    outcome.reply = outcome.reply.then(retry);
                }
                AuthRetryMode::CleanFullBudget => {
                    // Discard the unauthenticated page before retrying on the full
                    // budget so the post-AUTH reply stands alone as one clean page,
                    // while preserving wire-byte and raw-frame accounting from the
                    // first attempt.
                    let first_raw_items = outcome.reply.raw_items;
                    let first_fetched_bytes = outcome.reply.fetched_bytes;
                    let first_req_sent = outcome.reply.req_sent;
                    let first_kept_bytes = outcome.reply.kept_event_bytes;
                    outcome.reply.events.clear();
                    if let Some(shared) = &self.1
                        && first_kept_bytes > 0
                    {
                        shared
                            .kept_left
                            .fetch_add(first_kept_bytes, Ordering::Relaxed);
                    }
                    let (mut retry, partial) = self
                        .request(
                            relay,
                            &filters,
                            RequestBounds::new(limits, None),
                            &mut patience,
                            &mut queued,
                            cancel,
                        )
                        .await;
                    retry.retried = true;
                    retry.fetched_bytes = retry.fetched_bytes.saturating_add(first_fetched_bytes);
                    retry.req_sent = first_req_sent || retry.req_sent;
                    outcome.discarded_raw_items = first_raw_items;
                    outcome.partial = partial;
                    outcome.queued = queued;
                    outcome.reply = retry;
                }
                AuthRetryMode::CleanRemainingBudget {
                    max_events,
                    max_bytes,
                } => {
                    // Discard the unauthenticated page while metering both its
                    // raw frames and wire bytes, then cap the clean post-AUTH
                    // retry to what remains of the caller's slice allowance.
                    let first_raw_items = outcome.reply.raw_items;
                    let first_fetched_bytes = outcome.reply.fetched_bytes;
                    let first_req_sent = outcome.reply.req_sent;
                    let first_kept_bytes = outcome.reply.kept_event_bytes;
                    outcome.reply.events.clear();
                    if let Some(shared) = &self.1
                        && first_kept_bytes > 0
                    {
                        shared
                            .kept_left
                            .fetch_add(first_kept_bytes, Ordering::Relaxed);
                    }
                    outcome.discarded_raw_items = first_raw_items;
                    let remaining_events = max_events.saturating_sub(first_raw_items);
                    let first_bytes = usize::try_from(first_fetched_bytes).unwrap_or(usize::MAX);
                    let remaining_bytes = max_bytes.saturating_sub(first_bytes);
                    if remaining_events == 0 || remaining_bytes == 0 {
                        let end = if remaining_events == 0 {
                            FiniteEnd::ItemLimit
                        } else {
                            FiniteEnd::ByteLimit
                        };
                        outcome.partial = false;
                        outcome.queued = queued;
                        outcome.reply = FiniteReply {
                            fetched_bytes: first_fetched_bytes,
                            req_sent: first_req_sent,
                            ..FiniteReply::ended(end)
                        };
                    } else {
                        let mut retry_limit_clamped = false;
                        let retry_filters: Vec<Filter> = filters
                            .iter()
                            .cloned()
                            .map(|filter| {
                                if filter.limit.is_none_or(|orig| orig > remaining_events) {
                                    retry_limit_clamped = true;
                                    filter.limit(remaining_events)
                                } else {
                                    filter
                                }
                            })
                            .collect();
                        let retry_limits = FiniteLimits {
                            max_items: limits.max_items.min(remaining_events),
                            max_event_bytes: limits.max_event_bytes.min(remaining_bytes),
                            ..limits
                        };
                        let (mut retry, partial) = self
                            .request(
                                relay,
                                &retry_filters,
                                RequestBounds::new(
                                    retry_limits,
                                    Some(retry_limits.max_event_bytes as u64),
                                ),
                                &mut patience,
                                &mut queued,
                                cancel,
                            )
                            .await;
                        if retry_limit_clamped
                            && retry.end == FiniteEnd::Eose
                            && retry.raw_items >= remaining_events
                        {
                            retry.more = true;
                        }
                        retry.retried = true;
                        retry.fetched_bytes =
                            retry.fetched_bytes.saturating_add(first_fetched_bytes);
                        retry.req_sent = first_req_sent || retry.req_sent;
                        outcome.partial = partial;
                        outcome.queued = queued;
                        outcome.reply = retry;
                    }
                }
            },
            // The refusal stands unless the wait was cut while undecided.
            Err(None) => {}
            Err(Some(end)) => outcome.reply.end = end,
        }
        outcome
    }

    /// One REQ and its reply, and whether the reply is
    /// [`FiniteFetchOutcome::partial`]. Adds its wait for the queue budget to
    /// `queued`.
    async fn request(
        &self,
        relay: &Relay,
        filters: &[Filter],
        bounds: RequestBounds,
        patience: &mut Patience,
        queued: &mut Duration,
        cancel: &CancellationToken,
    ) -> (FiniteReply, bool) {
        let limits = bounds.limits;
        let request_deadline = patience.wait;
        if let Err(end) = self.0.check_admission(cancel) {
            return (FiniteReply::ended(end), false);
        }
        // Expiry before local queue admission reports `FiniteEnd::Busy` (never
        // a relay timeout); expiry after admission reports `FiniteEnd::TimedOut`.
        if Instant::now() >= request_deadline {
            return (FiniteReply::ended(FiniteEnd::Busy), false);
        }
        let admitting = Instant::now();
        let admission = match &self.1 {
            Some(shared) => shared.admit(request_deadline, cancel, &self.0).await,
            None => {
                let queue_bytes = limits.max_event_bytes.saturating_add(MAX_FRAME_BYTES);
                self.0
                    .queue_budget
                    .admit(queue_bytes, request_deadline, cancel, &self.0)
                    .await
                    .map(|permit| RequestPermit {
                        _relay_permit: permit,
                        _group_guard: None,
                    })
            }
        };
        let permit = match admission {
            Ok(permit) => permit,
            Err(end) => return (FiniteReply::ended(end), false),
        };
        let waited = admitting.elapsed();
        *queued += waited;
        *patience = patience.after_queue(waited);
        let request_deadline = patience.wait;
        if Instant::now() >= request_deadline {
            return (FiniteReply::ended(FiniteEnd::TimedOut), false);
        }
        let mut deadline = std::pin::pin!(tokio::time::sleep_until(request_deadline));
        let id = format!(
            "{ID_PREFIX}{:x}",
            self.0.next_id.fetch_add(1, Ordering::Relaxed)
        );
        let slot = self.0.new_slot(
            <&Url>::from(relay.url()).as_str().to_owned(),
            limits,
            self.1.clone(),
        );
        let Some(registered) = Registered::new(&self.0, id, slot, relay.clone(), permit) else {
            return (FiniteReply::ended(FiniteEnd::Disconnected), false);
        };
        let slot = &registered.slot;
        let subscription_id = SubscriptionId::new(&registered.id);
        let req = ClientMessage::req(subscription_id.clone(), filters.to_vec());
        let mut collector = Collector::new(
            filters,
            limits,
            bounds.max_fetched_bytes,
            self,
            relay.url(),
            &subscription_id,
        );
        // Queued on its own task and registered atomically with `cleanup` at
        // spawn time: the SDK queues a REQ under its relay's subscription lock,
        // so a caller that stops polling does not hold up live frames, and
        // `shutdown()` cannot miss an in-flight send task on any scheduler.
        let (send_tx, mut send_rx) = oneshot::channel();
        // Before the REQ goes out: the rest of a cut reply can come in before
        // this task learns that it did.
        let sending = Instant::now();
        let spawned = self.0.spawn_cleanup(&tokio::runtime::Handle::current(), {
            let relay = relay.clone();
            async move {
                let sent = if Instant::now() >= request_deadline {
                    Err(FiniteEnd::TimedOut)
                } else {
                    relay
                        .send_msg(req)
                        .await
                        .map_err(|_| FiniteEnd::SetupFailed)
                };
                let _ = send_tx.send(sent);
            }
        });
        let sent = if !spawned {
            Err(FiniteEnd::Disconnected)
        } else {
            let mut watch_disconnect = self.0.single_connection;
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break Err(FiniteEnd::Cancelled),
                    () = &mut deadline => break Err(FiniteEnd::TimedOut),
                    () = self.0.shutdown.cancelled() => break Err(FiniteEnd::Disconnected),
                    () = self.0.single_disconnected.cancelled(), if watch_disconnect => {
                        if slot.cancel_if_unsent() {
                            break Err(FiniteEnd::Disconnected);
                        }
                        // A sent REQ still owns its buffered frames.
                        watch_disconnect = false;
                    }
                    queued = &mut send_rx => break queued.unwrap_or(Err(FiniteEnd::SetupFailed)),
                }
            }
        };
        // Whether the collector read the frame that ended the request. What
        // the relay sent past that frame is not read and not charged, as the
        // SDK's own requests discard it. A request something else ended (a
        // cancellation, its deadline, its connection) is charged for every
        // EVENT frame it was sent and did not finish reading, the frame it was
        // reading and the rest of its batch included. Each frame races the
        // cancellation and the deadline, so neither waits on a slow admission
        // check or a long page.
        let mut rest = VecDeque::<String>::new();
        let asked = Instant::now();
        let mut kept = 0;
        let (end, read_to_end) = match sent {
            Err(end) => (end, false),
            Ok(()) => loop {
                if let Some(frame) = rest.front() {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break (FiniteEnd::Cancelled, false),
                        () = &mut deadline => break (FiniteEnd::TimedOut, false),
                        () = self.0.shutdown.cancelled() => break (FiniteEnd::Disconnected, false),
                        end = collector.frame(frame) => {
                            rest.pop_front();
                            if let Some(end) = end {
                                break (end, true);
                            }
                            if patience.renewal.is_some() && collector.events.len() > kept {
                                kept = collector.events.len();
                                *patience = patience.renewed();
                                deadline.as_mut().reset(patience.wait);
                            }
                            tokio::task::coop::consume_budget().await;
                        }
                    }
                    continue;
                }
                match slot.take() {
                    Ok(frames) => rest = frames,
                    Err(Some(end)) => break (end, false),
                    Err(None) => tokio::select! {
                        biased;
                        () = cancel.cancelled() => break (FiniteEnd::Cancelled, false),
                        () = &mut deadline => break (FiniteEnd::TimedOut, false),
                        () = self.0.shutdown.cancelled() => break (FiniteEnd::Disconnected, false),
                        () = slot.ready.notified() => {}
                    },
                }
            },
        };
        let history = patience.renewal.is_some();
        let cut = history
            && !collector.events.is_empty()
            && matches!(end, FiniteEnd::TimedOut | FiniteEnd::Cancelled);
        let partial = cut && (end == FiniteEnd::TimedOut || asked.elapsed() >= limits.timeout);
        let end = if history
            && end == FiniteEnd::TimedOut
            && collector.raw_items == 0
            && self.0.heard_leftovers_since(&slot.relay, sending)
        {
            FiniteEnd::Busy
        } else {
            end
        };
        let id = registered.id.clone();
        if cut {
            // Before the request retires, so no frame of its reply, and not
            // its end, can go by unseen in between.
            //
            // Two fifths of a wait (2 of 5 seconds) tell a slow relay from a
            // quick one cut early, which has little left to send, and a rest
            // that is over from one still coming in.
            let quiet = limits.timeout.mul_f64(0.4);
            self.0
                .leave_rest(&id, slot, asked.elapsed() >= quiet, quiet);
        }
        let (req_sent, unread) = registered.retire().await;
        if cut
            && rest
                .iter()
                .chain(&unread.frames)
                .any(|frame| head_verb(frame).as_deref() != Some("EVENT"))
        {
            // The reply had ended, unread: nothing more of it will come.
            self.0.end_leftover(&id);
        }
        if !read_to_end {
            collector.fetched_bytes += unread_event_bytes(rest);
            collector.fetched_bytes += unread_event_bytes(unread.frames);
            collector.fetched_bytes += unread.dropped_event_bytes;
        }
        (collector.reply(end, req_sent), partial)
    }
}

/// `relay`'s URL as the transport connects to it.
fn transport_url(relay: &Relay) -> &str {
    <&Url>::from(relay.url()).as_str()
}

/// Whether a `CLOSED` reason asks for NIP-42 authentication. Some relays put
/// the prefix behind one `error:` wrapper (mdk#3439).
pub(crate) fn is_auth_required(reason: &str) -> bool {
    let reason = reason
        .get(..6)
        .filter(|wrapper| wrapper.eq_ignore_ascii_case("error:"))
        .map_or(reason, |_| reason[6..].trim_start());
    reason.starts_with("auth-required:")
}

/// Wait until `deadline` for the SDK to authenticate to the relay whose
/// notifications these are. Ok when it did, or when lost notifications may
/// have hidden it; `Err(None)` when it failed, no longer can, or (with
/// `challenge_wait` set) no `AUTH` challenge arrived within the grace period;
/// and the request's end when the wait was cut first.
async fn authenticated(
    notifications: &mut (impl Stream<Item = NotificationUpdate<RelayNotification>> + Unpin),
    deadline: Instant,
    challenge_wait: Option<Duration>,
    cancel: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(), Option<FiniteEnd>> {
    if cancel.is_cancelled() {
        return Err(Some(FiniteEnd::Cancelled));
    }
    if shutdown.is_cancelled() {
        return Err(Some(FiniteEnd::Disconnected));
    }
    let mut challenge_seen = false;
    let challenge_deadline = challenge_wait.map(|wait| Instant::now() + wait);
    let mut deadline_sleep = std::pin::pin!(tokio::time::sleep_until(deadline));
    let mut challenge_sleep = std::pin::pin!(tokio::time::sleep_until(
        challenge_deadline.unwrap_or(deadline)
    ));
    loop {
        let wait_for_challenge =
            !challenge_seen && challenge_deadline.is_some_and(|at| at < deadline);
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(Some(FiniteEnd::Cancelled)),
            () = shutdown.cancelled() => return Err(Some(FiniteEnd::Disconnected)),
            () = &mut deadline_sleep => return Err(Some(FiniteEnd::TimedOut)),
            () = &mut challenge_sleep, if wait_for_challenge => return Err(None),
            update = notifications.next() => match update {
                Some(
                    NotificationUpdate::Notification(RelayNotification::Authenticated)
                    | NotificationUpdate::Lagged { .. },
                ) => return Ok(()),
                Some(NotificationUpdate::Notification(
                    RelayNotification::AuthenticationFailed,
                )) => return Err(None),
                Some(NotificationUpdate::Notification(RelayNotification::Message {
                    message,
                })) if matches!(message.as_ref(), RelayMessage::Auth { .. }) => {
                    challenge_seen = true;
                }
                Some(NotificationUpdate::Notification(_)) => {}
                None => return Err(None),
            }
        }
    }
}

/// A relay's authentication outcomes, from [`FiniteRequests::watch_auth`].
pub struct AuthWatch {
    notifications: Pin<Box<dyn Stream<Item = NotificationUpdate<RelayNotification>> + Send>>,
    challenge_wait: Option<Duration>,
}

impl AuthWatch {
    /// End the wait as refused if no NIP-42 `AUTH` challenge arrives within
    /// `wait` of the refusal. Once a challenge arrives, the wait continues
    /// until the request's deadline (mdk#3724).
    pub fn with_challenge_wait(mut self, wait: Duration) -> Self {
        self.challenge_wait = Some(wait);
        self
    }
}

impl fmt::Debug for AuthWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthWatch").finish_non_exhaustive()
    }
}

/// A registered request. Dropping it retires the request, as [`Self::retire`]
/// does, and tracks the spawned CLOSE task for [`FiniteRequests::shutdown`]
/// unless shutdown has already begun.
struct Registered {
    registry: Arc<Registry>,
    id: String,
    slot: Arc<Slot>,
    relay: Relay,
    retired: bool,
    // Held until `unregister()` clears queued frames so budget bytes are
    // returned only after the slot can no longer accept frames.
    _permit: RequestPermit,
}

/// What a request left unread when it retired.
struct Unread {
    frames: VecDeque<String>,
    dropped_event_bytes: u64,
}

fn unread_event_bytes(frames: impl IntoIterator<Item = String>) -> u64 {
    frames
        .into_iter()
        .filter(|frame| head_verb(frame).as_deref() == Some("EVENT"))
        .map(|frame| frame.len() as u64)
        .sum()
}

impl Registered {
    fn new(
        registry: &Arc<Registry>,
        id: String,
        slot: Arc<Slot>,
        relay: Relay,
        permit: RequestPermit,
    ) -> Option<Self> {
        let mut requests = registry.requests.lock();
        if registry.is_shutting_down() || registry.is_single_disconnected() {
            return None;
        }
        requests.insert(
            id.clone(),
            ActiveRequest {
                slot: slot.clone(),
                relay: Some(relay.clone()),
            },
        );
        drop(requests);
        Some(Self {
            registry: registry.clone(),
            id,
            slot,
            relay,
            retired: false,
            _permit: permit,
        })
    }

    /// Stop taking frames for the request, and close it on the relay if its
    /// REQ went out. Returns whether its REQ was sent and whatever it had not
    /// read yet.
    async fn retire(mut self) -> (bool, Unread) {
        let (sent, unread) = self.unregister();
        if sent {
            let close = ClientMessage::close(SubscriptionId::new(&self.id));
            let _ = tokio::time::timeout(FINITE_SHUTDOWN_WAIT, self.relay.send_msg(close)).await;
        }
        (sent, unread)
    }

    fn unregister(&mut self) -> (bool, Unread) {
        self.retired = true;
        self.registry.requests.lock().remove(&self.id);
        let mut state = self.slot.lock();
        let sent = matches!(state.binding, Binding::Sent(_));
        state.binding = Binding::Retired;
        self.slot.release_queue_bytes(&mut state);
        let unread = Unread {
            frames: std::mem::take(&mut state.frames),
            dropped_event_bytes: state.dropped_event_bytes,
        };
        (sent, unread)
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        if self.retired {
            return;
        }
        // Hold `cleanup` across `unregister` + spawn (matching `begin_shutdown`'s
        // `cleanup` -> `requests` lock order) so a concurrent shutdown cannot
        // miss a `Sent` slot removed here before its `CLOSE` task is registered.
        let registry = self.registry.clone();
        let mut cleanup = registry.cleanup.lock();
        let (sent, _) = self.unregister();
        if sent
            && !registry.is_shutting_down()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let close = ClientMessage::close(SubscriptionId::new(&self.id));
            let relay = self.relay.clone();
            cleanup.retain(|existing| !existing.is_finished());
            cleanup.push(runtime.spawn(async move {
                let _ = relay.send_msg(close).await;
            }));
        }
    }
}

/// Reads one request's frames in order.
struct Collector<'a> {
    filters: &'a [Filter],
    limits: FiniteLimits,
    /// Optional cap on cumulative `fetched_bytes` (both admitted and discarded
    /// EVENT frames), enforced for budgeted slice requests.
    max_fetched_bytes: Option<u64>,
    registry: &'a Registry,
    /// What the requests sharing a budget may still keep, when they do.
    kept_left: Option<&'a AtomicUsize>,
    relay: &'a RelayUrl,
    subscription_id: &'a SubscriptionId,
    seen: HashSet<EventId>,
    events: Vec<Event>,
    raw_items: usize,
    received_items: usize,
    duplicates: usize,
    event_bytes: usize,
    kept_event_bytes: usize,
    fetched_bytes: u64,
    more: bool,
    auth: bool,
}

impl<'a> Collector<'a> {
    fn new(
        filters: &'a [Filter],
        limits: FiniteLimits,
        max_fetched_bytes: Option<u64>,
        finite: &'a FiniteRequests,
        relay: &'a RelayUrl,
        subscription_id: &'a SubscriptionId,
    ) -> Self {
        Self {
            filters,
            limits,
            max_fetched_bytes,
            registry: &finite.0,
            kept_left: finite.1.as_deref().map(|shared| &shared.kept_left),
            relay,
            subscription_id,
            seen: HashSet::new(),
            events: Vec::new(),
            raw_items: 0,
            received_items: 0,
            duplicates: 0,
            event_bytes: 0,
            kept_event_bytes: 0,
            fetched_bytes: 0,
            more: false,
            auth: false,
        }
    }

    fn exceeds_fetched_bytes(&self) -> bool {
        self.max_fetched_bytes
            .is_some_and(|max| self.fetched_bytes > max)
    }

    /// Read one frame; the request's end, when this frame ends it.
    async fn frame(&mut self, text: &str) -> Option<FiniteEnd> {
        // The SDK parses the trimmed frame; the counts keep its whole length.
        let json = text.trim();
        let Ok(message) = RelayMessage::from_json(json) else {
            if head_verb(text).as_deref() == Some("EVENT") {
                self.raw_items += 1;
                self.fetched_bytes += text.len() as u64;
            }
            return Some(FiniteEnd::InvalidMessage);
        };
        match message {
            RelayMessage::Event { event, .. } => self.event(event.into_owned(), text.len()).await,
            RelayMessage::EndOfStoredEvents { hints, .. } => {
                let hints = hints.unwrap_or_default();
                self.more = hints.contains(&EoseHint::More);
                self.auth = hints.contains(&EoseHint::Auth);
                Some(FiniteEnd::Eose)
            }
            RelayMessage::Closed { message, .. } => Some(FiniteEnd::Closed(message.into_owned())),
            // The wrapper diverts nothing else.
            _ => Some(FiniteEnd::InvalidMessage),
        }
    }

    async fn event(&mut self, event: Event, frame_bytes: usize) -> Option<FiniteEnd> {
        self.raw_items += 1;
        let bytes = event.as_json().len();
        if !(self.checked(&event, bytes) && self.admitted(&event).await) {
            self.fetched_bytes = self.fetched_bytes.saturating_add(frame_bytes as u64);
            if self.raw_items > self.limits.max_items {
                return Some(FiniteEnd::ItemLimit);
            }
            if self.exceeds_fetched_bytes() {
                return Some(FiniteEnd::ByteLimit);
            }
            return None;
        }
        self.received_items += 1;
        self.fetched_bytes = self.fetched_bytes.saturating_add(bytes as u64);
        self.event_bytes = self.event_bytes.saturating_add(bytes);
        if self.raw_items > self.limits.max_items {
            return Some(FiniteEnd::ItemLimit);
        }
        if self.event_bytes > self.limits.max_event_bytes || self.exceeds_fetched_bytes() {
            return Some(FiniteEnd::ByteLimit);
        }
        if self.seen.contains(&event.id) {
            self.duplicates += 1;
            return None;
        }
        let charged = self.kept_left.is_none_or(|left| {
            left.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(bytes)
            })
            .is_ok()
        });
        if !charged {
            return Some(FiniteEnd::ByteLimit);
        }
        self.seen.insert(event.id);
        self.kept_event_bytes += bytes;
        self.events.push(event);
        None
    }

    /// The SDK's own checks of an event's size, shape and authenticity.
    fn checked(&self, event: &Event, bytes: usize) -> bool {
        let limits = &self.registry.event_limits;
        if limits
            .get_max_size(&event.kind)
            .is_some_and(|max| bytes > max as usize)
            || limits
                .get_max_num_tags(&event.kind)
                .is_some_and(|max| event.tags.len() > usize::from(max))
            || event.is_expired()
            || !self
                .filters
                .iter()
                .any(|filter| filter.match_event(event, MATCH))
            || !event.verify_id()
        {
            return false;
        }
        let pair = (event.id, event.sig);
        let lock = || self.registry.verified.lock();
        if lock().contains(&pair) {
            return true;
        }
        if !event.verify_signature() {
            return false;
        }
        lock().insert(pair);
        true
    }

    /// The client's database has not deleted it, and its admission policy
    /// takes it. A failed lookup admits nothing.
    async fn admitted(&self, event: &Event) -> bool {
        if !matches!(
            self.registry.database.check_id(&event.id).await,
            Ok(DatabaseEventStatus::Saved | DatabaseEventStatus::NotExistent)
        ) {
            return false;
        }
        let Some(policy) = &self.registry.policy else {
            return true;
        };
        matches!(
            policy
                .admit_event(self.relay, self.subscription_id, event)
                .await,
            Ok(AdmitStatus::Success)
        )
    }

    fn reply(self, end: FiniteEnd, req_sent: bool) -> FiniteReply {
        FiniteReply {
            events: self.events,
            raw_items: self.raw_items,
            retried: false,
            received_items: self.received_items,
            duplicates: self.duplicates,
            event_bytes: self.event_bytes,
            kept_event_bytes: self.kept_event_bytes,
            fetched_bytes: self.fetched_bytes,
            more: self.more,
            auth: self.auth,
            req_sent,
            end,
        }
    }
}

/// How the wrapper reads a frame the relay sent.
#[derive(Debug, PartialEq, Eq)]
enum Inbound {
    /// An EVENT, EOSE or CLOSED under a finite request's id.
    Owned { event: bool, id: String },
    /// Anyone else's frame, or one under a verb that carries no EVENT.
    Other,
    /// A frame whose verb, or EVENT id, cannot be read as JSON reads it: it
    /// may have been any request's EVENT.
    Unattributed,
}

/// Read a frame's verb and subscription id the way the SDK's parser reads
/// them, without parsing the rest. Wherever the SDK could take a frame as an
/// EVENT, this reads the same verb and id, so no finite request's EVENT
/// reaches the SDK unseen.
fn classify(text: &str) -> Inbound {
    let Some(verb) = head_verb(text) else {
        return Inbound::Unattributed;
    };
    let event = verb == "EVENT";
    if !event && verb != "EOSE" && verb != "CLOSED" {
        return Inbound::Other;
    }
    match second_string(text) {
        Some(id) if id.starts_with(ID_PREFIX) => Inbound::Owned { event, id },
        Some(_) => Inbound::Other,
        None if event => Inbound::Unattributed,
        // An unreadable EOSE or CLOSED ends nothing: its request waits out its
        // deadline rather than completing.
        None => Inbound::Other,
    }
}

impl Registry {
    fn is_shutting_down(&self) -> bool {
        self.shutdown.is_cancelled()
    }

    fn is_single_disconnected(&self) -> bool {
        self.single_connection && self.single_disconnected.is_cancelled()
    }

    fn check_admission(&self, cancel: &CancellationToken) -> Result<(), FiniteEnd> {
        if cancel.is_cancelled() {
            Err(FiniteEnd::Cancelled)
        } else if self.is_shutting_down() || self.is_single_disconnected() {
            Err(FiniteEnd::Disconnected)
        } else {
            Ok(())
        }
    }

    fn spawn_cleanup(
        &self,
        runtime: &tokio::runtime::Handle,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> bool {
        let mut cleanup = self.cleanup.lock();
        if self.is_shutting_down() {
            return false;
        }
        cleanup.retain(|existing| !existing.is_finished());
        cleanup.push(runtime.spawn(task));
        true
    }

    /// A new request's slot for `relay`, within `limits`.
    fn new_slot(
        &self,
        relay: String,
        limits: FiniteLimits,
        shared_queue: Option<Arc<SharedBudget>>,
    ) -> Arc<Slot> {
        let queue_bytes = limits.max_event_bytes.saturating_add(MAX_FRAME_BYTES);
        Arc::new(Slot {
            relay,
            max_items: limits.max_items,
            max_frame: self.max_frame,
            queue_bytes,
            shared_queue,
            state: OrderedMutex::new(FiniteLockRank::Slot, SlotState::default()),
            ready: Notify::new(),
        })
    }

    fn slot(&self, id: &str) -> Option<Arc<Slot>> {
        self.requests.lock().get(id).map(|entry| entry.slot.clone())
    }

    fn slots(&self) -> Vec<Arc<Slot>> {
        self.requests
            .lock()
            .values()
            .map(|entry| entry.slot.clone())
            .collect()
    }

    /// A text frame `relay` sent on `connection`: `None` when it was a
    /// finite request's, ended or not, and must not reach the SDK. A relay
    /// keeps answering a REQ until it reads the CLOSE, and nothing in the SDK
    /// expects those frames.
    fn received(&self, connection: u64, text: String) -> Option<String> {
        match classify(&text) {
            Inbound::Other => Some(text),
            Inbound::Unattributed => {
                self.unattributed(connection);
                Some(text)
            }
            Inbound::Owned { event, id } => {
                self.leftover_frame(connection, &id, event);
                // Unknown: a request that already ended. Dropped unread.
                if let Some(slot) = self.slot(&id) {
                    slot.receive(connection, event, text);
                }
                None
            }
        }
    }

    fn pages(&self) -> OrderedMutexGuard<'_, HashMap<String, usize>> {
        self.pages.lock()
    }

    fn leftovers(&self) -> OrderedMutexGuard<'_, HashMap<String, Leftover>> {
        self.leftovers.lock()
    }

    /// The request `id` was cut while its relay was still sending its reply.
    fn leave_rest(&self, id: &str, slot: &Slot, waited_for: bool, quiet: Duration) {
        let Binding::Sent(connection) = slot.lock().binding else {
            return;
        };
        let now = Instant::now();
        let mut leftovers = self.leftovers();
        leftovers.retain(|_, leftover| leftover.limit > now);
        leftovers.insert(
            id.to_owned(),
            Leftover {
                relay: slot.relay.clone(),
                connection,
                waited_for,
                last_frame: now,
                quiet,
                limit: now + LEFTOVER_LIMIT,
            },
        );
    }

    /// Nothing more of the reply to `id` will come. It keeps its last frame: a
    /// request sent meanwhile heard nothing because of it (mdk#5118).
    fn end_leftover(&self, id: &str) {
        let ended = self
            .leftovers()
            .get_mut(id)
            .map(|leftover| leftover.waited_for = false);
        if ended.is_some() {
            self.leftover_ended.notify_waiters();
        }
    }

    /// A frame under a finite request's id: on the connection its reply was cut
    /// on, an EVENT is one more of the rest, and an EOSE or CLOSED ends it.
    fn leftover_frame(&self, connection: u64, id: &str, event: bool) {
        match self.leftovers().get_mut(id) {
            Some(leftover) if leftover.connection == connection => {
                leftover.last_frame = Instant::now();
                if event {
                    return;
                }
            }
            _ => return,
        }
        self.end_leftover(id);
    }

    /// When a request to `relay` should look again whether its cut replies are
    /// over; `None` when none is still coming in.
    fn draining_until(&self, relay: &str, now: Instant) -> Option<Instant> {
        self.leftovers()
            .values()
            .filter(|leftover| leftover.waited_for && leftover.relay == relay)
            .map(Leftover::until)
            .filter(|until| *until > now)
            .min()
    }

    fn heard_leftovers_since(&self, relay: &str, since: Instant) -> bool {
        let now = Instant::now();
        self.leftovers().values().any(|leftover| {
            leftover.relay == relay && leftover.last_frame > since && leftover.limit > now
        })
    }

    /// A frame on `connection` that may have been any request's.
    fn unattributed(&self, connection: u64) {
        for slot in self.slots() {
            slot.end_from_wire(connection, FiniteEnd::InvalidMessage, false);
        }
    }

    /// A text frame the client sends `relay` on `connection`: false for a
    /// finite request's REQ that must not go out, because the request ended
    /// before it did.
    fn sending(&self, relay: &str, connection: u64, text: &str) -> bool {
        if head_verb(text).as_deref() != Some("REQ") {
            return true;
        }
        let Some(id) = second_string(text).filter(|id| id.starts_with(ID_PREFIX)) else {
            return true;
        };
        let Some(slot) = self.slot(&id).filter(|slot| slot.relay == relay) else {
            return false;
        };
        let mut state = slot.lock();
        if state.binding != Binding::Unsent {
            return false;
        }
        state.binding = Binding::Sent(connection);
        true
    }

    /// `connection` ended: so did every request whose REQ went out on it, and
    /// on a `single_connection` client every unsent request too.
    fn disconnected(&self, connection: u64) {
        let slots = {
            let requests = self.requests.lock();
            if self.single_connection {
                self.single_disconnected.cancel();
            }
            requests
                .values()
                .map(|entry| entry.slot.clone())
                .collect::<Vec<_>>()
        };
        for slot in slots {
            slot.end_from_wire(connection, FiniteEnd::Disconnected, self.single_connection);
        }
        self.leftovers()
            .retain(|_, leftover| leftover.connection != connection);
        self.leftover_ended.notify_waiters();
    }
}

type ConnectFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<(WebSocketSink, WebSocketStream), nostr_sdk::error::Error>>
            + Send
            + 'a,
    >,
>;

/// A client's transport, with its finite requests' replies taken off every
/// connection. See the module docs.
#[derive(Clone)]
pub(crate) struct DivertTransport {
    transport: Arc<dyn WebSocketTransport>,
    registry: Arc<Registry>,
}

impl fmt::Debug for DivertTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DivertTransport")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl WebSocketTransport for DivertTransport {
    fn support_ping(&self) -> bool {
        self.transport.support_ping()
    }

    fn connect<'a>(&'a self, url: &'a Url, proxy: Option<SocketAddr>) -> ConnectFuture<'a> {
        Box::pin(async move {
            let (sink, stream) = self.transport.connect(url, proxy).await?;
            let connection = self
                .registry
                .next_connection
                .fetch_add(1, Ordering::Relaxed);
            let relay: Arc<str> = Arc::from(url.as_str());
            let registry = self.registry.clone();
            let sink: WebSocketSink = Box::pin(sink.with_flat_map(move |message: Message| {
                let send = match &message {
                    Message::Text(text) => registry.sending(&relay, connection, text),
                    _ => true,
                };
                stream::iter(send.then_some(Ok(message)))
            }));
            let stream: WebSocketStream = Box::pin(Diverted {
                stream,
                registry: self.registry.clone(),
                connection,
                ended: false,
            });
            Ok((sink, stream))
        })
    }
}

/// One connection's incoming frames, less its finite requests' replies. When
/// it ends, errs or is dropped, so does every request bound to it.
struct Diverted {
    stream: WebSocketStream,
    registry: Arc<Registry>,
    connection: u64,
    ended: bool,
}

impl Diverted {
    fn end(&mut self) {
        if !self.ended {
            self.ended = true;
            self.registry.disconnected(self.connection);
        }
    }
}

impl Stream for Diverted {
    type Item = Result<Message, nostr_sdk::error::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match self.stream.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    if let Some(text) = self.registry.received(self.connection, text) {
                        return Poll::Ready(Some(Ok(Message::Text(text))));
                    }
                }
                // The SDK drops a binary frame unread, and it may have been
                // any request's EVENT: it ends the connection's requests.
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    self.registry.unattributed(self.connection);
                    return Poll::Ready(Some(Ok(Message::Binary(data))));
                }
                Poll::Ready(Some(Err(error))) => {
                    self.end();
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    self.end();
                    return Poll::Ready(None);
                }
                other => return other,
            }
        }
    }
}

impl Drop for Diverted {
    fn drop(&mut self) {
        self.end();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use nostr_sdk::authenticator::SignerAuthenticator;
    use nostr_sdk::local_relay::{LocalRelay, LocalRelayBuilderNip42};
    use nostr_sdk::prelude::{Client, ClientNotification, RelayUrl};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::tungstenite::Message as Ws;

    use super::*;
    use crate::sweep::hint_tap::escaped;

    const RELAY: &str = "wss://relay.example.com/";

    fn limits(max_items: usize, max_event_bytes: usize) -> FiniteLimits {
        FiniteLimits {
            max_items,
            max_event_bytes,
            timeout: Duration::from_secs(10),
        }
    }

    fn note(keys: &Keys, content: &str) -> Event {
        EventBuilder::new(Kind::TextNote, content)
            .finalize(keys)
            .unwrap()
    }

    fn event_frame(event: &Event) -> String {
        RelayMessage::event(SubscriptionId::new("~f0"), event.clone()).as_json()
    }

    fn eose(hints: &str) -> String {
        format!(r#"["EOSE","~f0"{hints}]"#)
    }

    /// The finite requests of a client built the way production builds one.
    fn requests() -> FiniteRequests {
        FiniteRequests::for_builder(&crate::network_proxy::nostr_builder(Ok(None)))
    }

    fn relay_url() -> RelayUrl {
        RelayUrl::parse(RELAY).unwrap()
    }

    /// Read `frames` in order as one request of `filter` from `finite` would.
    async fn collect_with_max_fetched_bytes(
        finite: &FiniteRequests,
        filter: &Filter,
        limits: FiniteLimits,
        max_fetched_bytes: Option<u64>,
        frames: &[String],
    ) -> FiniteReply {
        let (relay, id) = (relay_url(), SubscriptionId::new("~f0"));
        let mut collector = Collector::new(
            std::slice::from_ref(filter),
            limits,
            max_fetched_bytes,
            finite,
            &relay,
            &id,
        );
        for frame in frames {
            if let Some(end) = collector.frame(frame).await {
                return collector.reply(end, true);
            }
        }
        collector.reply(FiniteEnd::TimedOut, true)
    }

    async fn collect_with(
        finite: &FiniteRequests,
        filter: &Filter,
        limits: FiniteLimits,
        frames: &[String],
    ) -> FiniteReply {
        collect_with_max_fetched_bytes(finite, filter, limits, None, frames).await
    }

    async fn collect(filter: &Filter, limits: FiniteLimits, frames: &[String]) -> FiniteReply {
        collect_with(&requests(), filter, limits, frames).await
    }

    /// An event the SDK would drop never reaches the result, but its frame
    /// still counts toward the relay's reply, so a page of them is not a
    /// short page.
    #[tokio::test]
    async fn only_valid_matching_events_are_kept_and_every_frame_counts() {
        let keys = Keys::generate();
        let good = note(&keys, "good");
        let expired = EventBuilder::new(Kind::TextNote, "expired")
            .tag(Tag::expiration(Timestamp::from_secs(1)))
            .finalize(&keys)
            .unwrap();
        let off_filter = EventBuilder::new(Kind::Metadata, "{}")
            .finalize(&keys)
            .unwrap();
        // One tag past the SDK's default ceiling.
        let crowded = EventBuilder::new(Kind::TextNote, "crowded")
            .tags((0..=2_000).map(|n| Tag::parse(["x", &n.to_string()]).unwrap()))
            .finalize(&keys)
            .unwrap();
        // Another event's valid signature on this one's id and content.
        let mut forged = serde_json::to_value(note(&keys, "forged")).unwrap();
        forged["sig"] = serde_json::to_value(good.sig).unwrap();
        let forged = format!(r#"["EVENT","~f0",{forged}]"#);
        // This one's id and signature on other content.
        let mut tampered = serde_json::to_value(&good).unwrap();
        tampered["content"] = "tampered".into();
        let tampered = format!(r#"["EVENT","~f0",{tampered}]"#);

        let filter = Filter::new().kind(Kind::TextNote);
        let reply = collect(
            &filter,
            limits(10, 1 << 20),
            &[
                event_frame(&expired),
                event_frame(&off_filter),
                event_frame(&crowded),
                forged,
                tampered,
                event_frame(&good),
                eose(""),
            ],
        )
        .await;
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert_eq!(reply.raw_items, 6);
        assert_eq!(reply.events, vec![good]);

        // A frame that names the request but cannot be read ends it: a later
        // EOSE cannot turn the lost event into a short page.
        let reply = collect(
            &filter,
            limits(10, 1 << 20),
            &[r#"["EVENT","~f0",{"id":7}]"#.to_owned(), eose("")],
        )
        .await;
        assert_eq!(reply.end, FiniteEnd::InvalidMessage);
        assert_eq!(reply.raw_items, 1);
    }

    /// Budgets count duplicates and the first event over them, which is not
    /// kept. A reply exactly at its budget still completes at its EOSE.
    #[tokio::test]
    async fn budgets_count_the_first_overflow_and_keep_it_out() {
        let keys = Keys::generate();
        let events: Vec<Event> = (0..3).map(|n| note(&keys, &n.to_string())).collect();
        let filter = Filter::new().kind(Kind::TextNote);
        let one = events[0].as_json().len();

        let frames: Vec<String> = events.iter().map(event_frame).chain([eose("")]).collect();
        let at_limit = collect(&filter, limits(3, 3 * one + 3), &frames).await;
        assert_eq!(at_limit.end, FiniteEnd::Eose);
        assert_eq!(at_limit.events.len(), 3);

        let over_items = collect(&filter, limits(2, 1 << 20), &frames).await;
        assert_eq!(over_items.end, FiniteEnd::ItemLimit);
        assert_eq!(over_items.raw_items, 3);
        assert_eq!(over_items.events, events[..2]);

        // A duplicate is charged like any copy; the third event crosses the
        // byte budget and is left out.
        let with_duplicate = [
            event_frame(&events[0]),
            event_frame(&events[0]),
            event_frame(&events[1]),
            eose(""),
        ];
        let over_bytes = collect(&filter, limits(10, 2 * one + one / 2), &with_duplicate).await;
        assert_eq!(over_bytes.end, FiniteEnd::ByteLimit);
        assert_eq!(over_bytes.events, events[..1]);
        assert_eq!(
            over_bytes.fetched_bytes,
            (2 * one + events[1].as_json().len()) as u64
        );
    }

    /// When `max_fetched_bytes` is set (budgeted slice requests), cumulative
    /// `fetched_bytes` is enforced on both discarded and admitted EVENT frames,
    /// cutting immediately at the first crossing while still allowing an
    /// exact-fit reply to complete cleanly at EOSE.
    #[tokio::test]
    async fn max_fetched_bytes_cuts_on_discarded_and_mixed_frames_and_allows_exact_fit() {
        let keys = Keys::generate();
        let good = note(&keys, "good");
        let second_good = note(&keys, "second");
        let expired = EventBuilder::new(Kind::TextNote, "expired")
            .tag(Tag::expiration(Timestamp::from_secs(1)))
            .finalize(&keys)
            .unwrap();
        let expired_frame = event_frame(&expired);
        let expired_bytes = expired_frame.len();
        let good_bytes = good.as_json().len();
        let filter = Filter::new().kind(Kind::TextNote);
        let finite = requests();

        // 1. Discarded frames alone crossing `max_fetched_bytes` cut at the
        //    first crossing without reading subsequent frames.
        let discarded_limit = 2 * expired_bytes - 1;
        let cut_discarded = collect_with_max_fetched_bytes(
            &finite,
            &filter,
            limits(10, discarded_limit),
            Some(discarded_limit as u64),
            &[
                expired_frame.clone(),
                expired_frame.clone(),
                expired_frame.clone(),
                event_frame(&good),
                eose(""),
            ],
        )
        .await;
        assert_eq!(cut_discarded.end, FiniteEnd::ByteLimit);
        assert_eq!(cut_discarded.raw_items, 2);
        assert!(cut_discarded.events.is_empty());
        assert_eq!(cut_discarded.fetched_bytes, (2 * expired_bytes) as u64);

        // 2. Discarded frame followed by a valid frame whose `event_bytes` alone
        //    fits `max_event_bytes` still cuts at the valid frame once
        //    cumulative `fetched_bytes` exceeds `max_fetched_bytes`.
        let mixed_limit = expired_bytes + good_bytes - 1;
        let cut_mixed = collect_with_max_fetched_bytes(
            &finite,
            &filter,
            limits(10, mixed_limit),
            Some(mixed_limit as u64),
            &[
                expired_frame.clone(),
                event_frame(&good),
                event_frame(&second_good),
                eose(""),
            ],
        )
        .await;
        assert_eq!(cut_mixed.end, FiniteEnd::ByteLimit);
        assert_eq!(cut_mixed.raw_items, 2);
        assert!(cut_mixed.events.is_empty());
        assert_eq!(cut_mixed.fetched_bytes, (expired_bytes + good_bytes) as u64);

        // 3. Exact-fit (`fetched_bytes == max_fetched_bytes`) completes cleanly
        //    at EOSE for both mixed and all-discarded replies.
        let exact_mixed_limit = expired_bytes + good_bytes;
        let exact_mixed = collect_with_max_fetched_bytes(
            &finite,
            &filter,
            limits(10, exact_mixed_limit),
            Some(exact_mixed_limit as u64),
            &[expired_frame.clone(), event_frame(&good), eose("")],
        )
        .await;
        assert_eq!(exact_mixed.end, FiniteEnd::Eose);
        assert_eq!(exact_mixed.raw_items, 2);
        assert_eq!(exact_mixed.events, vec![good.clone()]);
        assert_eq!(exact_mixed.fetched_bytes, exact_mixed_limit as u64);

        let exact_discarded_limit = 2 * expired_bytes;
        let exact_discarded = collect_with_max_fetched_bytes(
            &finite,
            &filter,
            limits(10, exact_discarded_limit),
            Some(exact_discarded_limit as u64),
            &[expired_frame.clone(), expired_frame.clone(), eose("")],
        )
        .await;
        assert_eq!(exact_discarded.end, FiniteEnd::Eose);
        assert_eq!(exact_discarded.raw_items, 2);
        assert!(exact_discarded.events.is_empty());
        assert_eq!(exact_discarded.fetched_bytes, exact_discarded_limit as u64);

        // 4. Without `max_fetched_bytes`, non-budgeted calls keep prior behavior
        //    (discarded frames do not trip `max_event_bytes`).
        let unbudgeted = collect_with_max_fetched_bytes(
            &finite,
            &filter,
            limits(10, good_bytes),
            None,
            &[
                expired_frame.clone(),
                expired_frame,
                event_frame(&good),
                eose(""),
            ],
        )
        .await;
        assert_eq!(unbudgeted.end, FiniteEnd::Eose);
        assert_eq!(unbudgeted.raw_items, 3);
        assert_eq!(unbudgeted.events, vec![good]);
    }

    /// A copy whose id and signature the client verified before skips only
    /// the signature check. Its id is recomputed from the bytes supplied, so
    /// a copy with other content fails.
    #[test]
    fn a_verified_copy_skips_only_the_signature_check() {
        let keys = Keys::generate();
        let good = note(&keys, "good");
        let finite = requests();
        let filter = Filter::new().kind(Kind::TextNote);
        let (relay, id) = (relay_url(), SubscriptionId::new("~f0"));
        let collector = Collector::new(
            std::slice::from_ref(&filter),
            limits(10, 1 << 20),
            None,
            &finite,
            &relay,
            &id,
        );
        assert!(collector.checked(&good, good.as_json().len()));
        assert!(finite.0.verified.lock().contains(&(good.id, good.sig)));
        let mut tampered = good.clone();
        tampered.content = "tampered".to_owned();
        assert!(!collector.checked(&tampered, tampered.as_json().len()));
        let mut resigned = good.clone();
        resigned.sig = note(&keys, "other").sig;
        assert!(
            !collector.checked(&resigned, resigned.as_json().len()),
            "an unverified pair is checked"
        );
    }

    #[derive(Debug)]
    struct RejectContent(&'static str);

    impl AdmitPolicy for RejectContent {
        fn admit_event<'a>(
            &'a self,
            _: &'a RelayUrl,
            _: &'a SubscriptionId,
            event: &'a Event,
        ) -> Pin<Box<dyn Future<Output = Result<AdmitStatus, nostr_sdk::error::Error>> + Send + 'a>>
        {
            let rejected = event.content == self.0;
            Box::pin(async move {
                Ok(if rejected {
                    AdmitStatus::Rejected { reason: None }
                } else {
                    AdmitStatus::Success
                })
            })
        }
    }

    /// The client's admission policy and its database's deletions keep an
    /// event out of a finite reply as they keep it out of a subscription. It
    /// still counts as a frame the relay sent.
    #[tokio::test]
    async fn the_clients_policy_and_deletions_apply() {
        let keys = Keys::generate();
        let kept = note(&keys, "kept");
        let rejected = note(&keys, "rejected");
        let deleted = note(&keys, "deleted");
        let database = nostr_memory::MemoryDatabase::unbounded();
        database.save_event(&deleted).await.unwrap();
        let deletion = EventBuilder::new(Kind::EventDeletion, "")
            .tag(Tag::event(deleted.id))
            .finalize(&keys)
            .unwrap();
        database.save_event(&deletion).await.unwrap();
        let builder = crate::network_proxy::nostr_builder(Ok(None))
            .admit_policy(RejectContent("rejected"))
            .database(database);
        let finite = FiniteRequests::for_builder(&builder);
        let filter = Filter::new().kind(Kind::TextNote);
        let reply = collect_with(
            &finite,
            &filter,
            limits(10, 1 << 20),
            &[
                event_frame(&rejected),
                event_frame(&deleted),
                event_frame(&kept),
                eose(""),
            ],
        )
        .await;
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert_eq!(reply.raw_items, 3);
        assert_eq!(reply.events, vec![kept]);
    }

    /// A shared allowance bounds what its requests keep between them,
    /// whichever request takes it.
    #[tokio::test]
    async fn requests_sharing_an_allowance_keep_no_more_between_them() {
        let keys = Keys::generate();
        let (first, second) = (note(&keys, "first"), note(&keys, "second"));
        let bytes = first.as_json().len();
        let finite = requests().sharing(bytes + bytes / 2);
        let filter = Filter::new().kind(Kind::TextNote);
        let frames = |event: &Event| [event_frame(event), event_frame(event), eose("")];
        let reply = collect_with(&finite, &filter, limits(4, 1 << 20), &frames(&first)).await;
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert_eq!((reply.events, reply.duplicates), (vec![first], 1));
        let reply = collect_with(&finite, &filter, limits(4, 1 << 20), &frames(&second)).await;
        assert_eq!(reply.end, FiniteEnd::ByteLimit);
        assert!(reply.events.is_empty());
    }

    #[tokio::test]
    async fn eose_hints_and_closed_reasons_are_kept() {
        let filter = Filter::new().kind(Kind::TextNote);
        let reply = collect(&filter, limits(1, 1), &[eose(r#",["auth","more"]"#)]).await;
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert!(reply.more && reply.auth);
        let reply = collect(&filter, limits(1, 1), &[eose(r#",["auth","finish"]"#)]).await;
        assert!(reply.auth && !reply.more);
        let reply = collect(&filter, limits(1, 1), &[eose(r#",["finish"]"#)]).await;
        assert!(!reply.more && !reply.auth);
        // The hints are the SDK's own reading of the frame, whatever follows
        // them.
        for (hints, more) in [
            (r#",["finish"],1e400"#, false),
            (r#",["more"],1e400"#, true),
        ] {
            let frame = eose(hints);
            assert!(RelayMessage::from_json(frame.as_str()).is_ok());
            let reply = collect(&filter, limits(1, 1), &[frame]).await;
            assert_eq!(reply.end, FiniteEnd::Eose);
            assert_eq!(reply.more, more, "{hints}");
        }
        let closed =
            RelayMessage::closed(SubscriptionId::new("~f0"), "rate-limited: slow").as_json();
        let reply = collect(&filter, limits(1, 1), &[closed]).await;
        assert_eq!(
            reply.end,
            FiniteEnd::Closed("rate-limited: slow".to_owned())
        );
        // The SDK trims Unicode whitespace before it parses a frame.
        let keys = Keys::generate();
        let kept = note(&keys, "padded");
        let pad = |frame: String| format!("\u{2003}\n{frame}\u{2003}");
        let reply = collect(
            &filter,
            limits(2, 1 << 20),
            &[pad(event_frame(&kept)), pad(eose(r#",["more"]"#))],
        )
        .await;
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert!(reply.more);
        assert_eq!(reply.events, vec![kept]);
        assert!(is_auth_required("auth-required: sign in"));
        assert!(is_auth_required("ERROR: auth-required: sign in"));
        assert!(!is_auth_required("restricted: auth-required: no"));
    }

    /// A request registered under `id` for [`RELAY`], as `fetch` registers
    /// one before queuing its REQ.
    fn register(registry: &Registry, id: &str, limits: FiniteLimits) -> Arc<Slot> {
        let slot = registry.new_slot(RELAY.to_owned(), limits, None);
        registry.requests.lock().insert(
            id.to_owned(),
            ActiveRequest {
                slot: slot.clone(),
                relay: None,
            },
        );
        slot
    }

    fn req(id: &str) -> String {
        ClientMessage::req(SubscriptionId::new(id), vec![Filter::new()]).as_json()
    }

    fn frame(verb: &str, id: &str) -> String {
        format!(r#"["{verb}","{id}",{{}}]"#)
    }

    fn queued(slot: &Slot) -> usize {
        slot.lock().frames.len()
    }

    async fn wait_for_frames(slot: &Slot, count: usize, seconds: u64) {
        tokio::time::timeout(Duration::from_secs(seconds), async {
            while slot.lock().event_frames < count {
                slot.ready.notified().await;
            }
        })
        .await
        .expect("entire page must buffer inside the reserved queue");
    }

    /// Only frames on the connection a history reply was cut on are its rest:
    /// ids are easy to guess, and another relay may send them.
    #[test]
    fn a_cut_replys_rest_comes_only_on_its_own_connection() {
        let registry = requests().0;
        let slot = register(&registry, "~f1", limits(10, 1 << 20));
        assert!(registry.sending(RELAY, 2, &req("~f1")));
        registry.leave_rest("~f1", &slot, true, Duration::from_secs(2));
        let asked = Instant::now();
        let draining = || registry.draining_until(RELAY, Instant::now()).is_some();

        registry.received(1, frame("EVENT", "~f1"));
        registry.received(1, frame("EOSE", "~f1"));
        assert!(!registry.heard_leftovers_since(RELAY, asked));
        assert!(draining(), "another connection ended it");
        registry.received(2, frame("EVENT", "~f1"));
        assert!(registry.heard_leftovers_since(RELAY, asked));
        registry.received(2, frame("EOSE", "~f1"));
        assert!(!draining());
        assert!(
            registry.heard_leftovers_since(RELAY, asked),
            "its end hid it"
        );
        assert!(!registry.heard_leftovers_since(RELAY, Instant::now()));
    }

    /// The rest of a cut reply comes to its end while the next request waits
    /// behind it: that request ends as busy, and its relay is not blamed. One
    /// sent after that end finds the relay silent (mdk#5118).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_end_of_a_cut_reply_still_excuses_the_request_behind_it() {
        let (listener, url) = listen().await;
        let server = tokio::spawn(async move {
            let mut socket = accept(&listener).await;
            let keys = Keys::generate();
            let mut cut: Option<String> = None;
            while let Some(frame) = next_frame(&mut socket).await {
                let (Some("REQ"), Some(id)) = (frame[0].as_str(), frame[1].as_str()) else {
                    continue;
                };
                let rest = cut.is_some();
                let first = cut.get_or_insert_with(|| id.to_owned());
                let mut frames = vec![serde_json::json!(["EVENT", first, note(&keys, "slow")])];
                if rest {
                    frames.push(serde_json::json!(["EOSE", first]));
                }
                for frame in frames {
                    let _ = socket.send(Ws::Text(frame.to_string().into())).await;
                }
                if rest {
                    break;
                }
            }
            // Silent from here on.
            while next_frame(&mut socket).await.is_some() {}
        });
        let (finite, client) = client_on(None, &url).await;
        let relay = client.relay(&url).await.unwrap().unwrap();
        let wait = Duration::from_millis(1_500);
        let history = FiniteLimits {
            timeout: wait,
            ..limits(10, 1 << 20)
        };
        let cancel = CancellationToken::new();
        let mut ends = Vec::new();
        for _ in 0..3 {
            let notes = vec![Filter::new().kind(Kind::TextNote)];
            let outcome = finite
                .fetch_history(
                    &relay,
                    notes,
                    history,
                    wait,
                    &cancel,
                    AuthRetryMode::MergeRemainingBudget,
                )
                .await;
            ends.push((outcome.reply.end, outcome.partial));
        }
        client.shutdown().await;
        server.abort();
        assert_eq!(
            ends,
            [
                (FiniteEnd::TimedOut, true),
                (FiniteEnd::Busy, false),
                (FiniteEnd::TimedOut, false),
            ]
        );
    }

    /// A request that waits behind a cut reply whose rest keeps coming ends with
    /// the client's shutdown, not when its own wait is over (mdk#5118).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_ends_a_request_waiting_behind_a_cut_reply() {
        let (listener, url) = listen().await;
        let server = tokio::spawn(async move {
            let mut socket = accept(&listener).await;
            let keys = Keys::generate();
            let id = loop {
                let frame = next_frame(&mut socket).await.unwrap();
                if frame[0] == "REQ" {
                    break frame[1].clone();
                }
            };
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tick.tick().await;
                let event = serde_json::json!(["EVENT", id, note(&keys, "slow")]);
                if socket
                    .send(Ws::Text(event.to_string().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let (finite, client) = client_on(None, &url).await;
        let relay = client.relay(&url).await.unwrap().unwrap();
        let wait = Duration::from_millis(1_500);
        let history = FiniteLimits {
            timeout: wait,
            ..limits(1_000, 1 << 20)
        };
        let cancel = CancellationToken::new();
        let notes = || vec![Filter::new().kind(Kind::TextNote)];
        let cut = finite
            .fetch_history(
                &relay,
                notes(),
                history,
                wait,
                &cancel,
                AuthRetryMode::MergeRemainingBudget,
            )
            .await;
        assert_eq!(
            (cut.reply.end, cut.partial),
            (FiniteEnd::TimedOut, true),
            "the relay's reply is cut"
        );

        let mut waiting = std::pin::pin!(finite.fetch_history(
            &relay,
            notes(),
            history,
            wait,
            &cancel,
            AuthRetryMode::MergeRemainingBudget,
        ));
        assert!(futures::poll!(waiting.as_mut()).is_pending());
        finite.begin_shutdown();
        let ended = waiting.await.reply.end;
        client.shutdown().await;
        server.abort();
        assert_eq!(ended, FiniteEnd::Disconnected);
    }

    /// A request takes frames only from the connection its REQ went out on,
    /// ends when that connection does, and frames under a finite id never
    /// reach the SDK, whether or not their request is still registered.
    #[test]
    fn frames_reach_only_the_request_on_the_connection_its_req_went_out_on() {
        let registry = requests().0;
        let slot = register(&registry, "~f1", limits(10, 1 << 20));
        assert!(registry.sending(RELAY, 2, &req("~f1")));
        assert!(!registry.sending(RELAY, 3, &req("~f1")), "sent once only");
        assert!(registry.sending(RELAY, 2, &req("live")));

        assert_eq!(registry.received(1, frame("EVENT", "~f1")), None);
        assert_eq!(queued(&slot), 0, "another connection's reply is dropped");
        assert_eq!(registry.received(2, frame("EVENT", "~f1")), None);
        assert_eq!(queued(&slot), 1);
        assert_eq!(
            registry.received(2, frame("EVENT", "~f9")),
            None,
            "an ended request's reply"
        );
        let live = frame("EVENT", "live");
        assert_eq!(registry.received(2, live.clone()), Some(live));
        let notice = r#"["NOTICE","~f1"]"#.to_owned();
        assert_eq!(registry.received(2, notice.clone()), Some(notice));

        registry.disconnected(1);
        assert_eq!(slot.lock().end, None);
        registry.disconnected(2);
        assert_eq!(slot.lock().end, Some(FiniteEnd::Disconnected));
        // The frame read before the connection ended is still read first.
        assert_eq!(slot.take().unwrap().len(), 1);
        assert_eq!(slot.take().unwrap_err(), Some(FiniteEnd::Disconnected));
    }

    /// The wrapper reads every frame's verb and id as the SDK's parser does.
    /// A frame the SDK takes as a finite request's EVENT, EOSE or CLOSED is
    /// that request's, under the same id; one it takes as anything else
    /// passes on. A frame whose verb or EVENT id is not JSON, which the SDK
    /// drops unread, may have been any request's EVENT: it ends the
    /// connection's requests rather than passing on unseen.
    #[test]
    fn frames_are_classified_as_the_sdk_parses_them() {
        let event = serde_json::to_string(&note(&Keys::generate(), "x")).unwrap();
        let owned = |event: bool| Inbound::Owned {
            event,
            id: "~f1".to_owned(),
        };
        let cases = [
            (format!(r#"["EVENT","~f1",{event}]"#), owned(true)),
            (
                format!(" \n [ \"EVENT\" ,\t\"~f1\" , {event} ] "),
                owned(true),
            ),
            (format!(r#"["\u0045VENT","~f1",{event}]"#), owned(true)),
            (format!(r#"["EVENT","\u007ef1",{event}]"#), owned(true)),
            (format!(r#"["EVENT","live",{event}]"#), Inbound::Other),
            (r#"["EOSE","~f1"]"#.to_owned(), owned(false)),
            (r#"["EOSE","~f1",["more"]]"#.to_owned(), owned(false)),
            (
                r#"["CLOSED","~f1","error: refused"]"#.to_owned(),
                owned(false),
            ),
            (r#"["NOTICE","~f1"]"#.to_owned(), Inbound::Other),
            (r#"["OK","~f1",true,""]"#.to_owned(), Inbound::Other),
            (r#"["AUTH","~f1"]"#.to_owned(), Inbound::Other),
            // Every verb read whole however it is escaped.
            (
                format!(r#"["{}","~f1","error: refused"]"#, escaped("CLOSED")),
                owned(false),
            ),
            (
                format!(r#"["{}","~f1"]"#, escaped("NOTICE")),
                Inbound::Other,
            ),
            (
                format!(r#"["{}","~f1","00"]"#, escaped("NEG-MSG")),
                Inbound::Other,
            ),
            (
                format!(r#"["{}","~f1","blocked"]"#, escaped("NEG-ERR")),
                Inbound::Other,
            ),
            // A readable EVENT id with a body that is not: its own request
            // reads it and ends `InvalidMessage`.
            (r#"["EVENT","~f1",{"id":7}]"#.to_owned(), owned(true)),
            // Not JSON where the verb or EVENT id is.
            (
                format!("[\"EV\nENT\",\"~f1\",{event}]"),
                Inbound::Unattributed,
            ),
            (
                format!("[\"EVENT\",\"~f1\t\",{event}]"),
                Inbound::Unattributed,
            ),
            (
                format!("[\"EVENT\",\"~\u{1}f1\",{event}]"),
                Inbound::Unattributed,
            ),
            (r#"["EVENT",7,{}]"#.to_owned(), Inbound::Unattributed),
            (r#"[1,"~f1"]"#.to_owned(), Inbound::Unattributed),
            ("not json".to_owned(), Inbound::Unattributed),
        ];
        for (frame, expected) in cases {
            let class = classify(&frame);
            assert_eq!(class, expected, "{frame:?}");
            let agrees = |event: bool, id: &str| {
                if id.starts_with(ID_PREFIX) {
                    class
                        == Inbound::Owned {
                            event,
                            id: id.to_owned(),
                        }
                } else {
                    class == Inbound::Other
                }
            };
            match RelayMessage::from_json(frame.as_str()) {
                Ok(RelayMessage::Event {
                    subscription_id, ..
                }) => assert!(agrees(true, subscription_id.as_str()), "{frame:?}"),
                Ok(RelayMessage::EndOfStoredEvents {
                    subscription_id: id,
                    ..
                }) => {
                    assert!(agrees(false, id.as_str()), "{frame:?}");
                }
                Ok(RelayMessage::Closed {
                    subscription_id, ..
                }) => assert!(agrees(false, subscription_id.as_str()), "{frame:?}"),
                Ok(_) => assert_eq!(class, Inbound::Other, "{frame:?}"),
                Err(_) => assert!(
                    class != Inbound::Other || !frame.contains("EVENT"),
                    "a frame the SDK drops passed as someone else's: {frame:?}"
                ),
            }
            if class == Inbound::Unattributed {
                assert!(
                    RelayMessage::from_json(frame.as_str()).is_err(),
                    "the SDK reads {frame:?}"
                );
            }
        }
    }

    /// A REQ still queued when its request ended, or one for no registered
    /// request, never goes out.
    #[test]
    fn a_retired_request_sends_no_req() {
        let registry = requests().0;
        let slot = register(&registry, "~f1", limits(10, 1 << 20));
        slot.lock().binding = Binding::Retired;
        assert!(!registry.sending(RELAY, 1, &req("~f1")));
        assert!(!registry.sending(RELAY, 1, &req("~f2")));
        register(&registry, "~f3", limits(10, 1 << 20));
        assert!(!registry.sending("wss://other.example.com/", 1, &req("~f3")));
    }

    /// A frame the wrapper cannot attribute may have been any request's: it
    /// ends those on its connection, and still reaches the SDK.
    #[test]
    fn an_unattributed_frame_ends_only_its_connections_requests() {
        let registry = requests().0;
        let here = register(&registry, "~f1", limits(10, 1 << 20));
        let there = register(&registry, "~f2", limits(10, 1 << 20));
        assert!(registry.sending(RELAY, 1, &req("~f1")));
        assert!(registry.sending(RELAY, 2, &req("~f2")));
        for garbage in [r#"["EVENT",7,{}]"#, "not json", r#"[1,"~f1"]"#] {
            assert_eq!(
                registry.received(1, garbage.to_owned()).as_deref(),
                Some(garbage)
            );
        }
        assert_eq!(here.lock().end, Some(FiniteEnd::InvalidMessage));
        assert_eq!(there.lock().end, None);
    }

    /// A binary frame may have been any request's EVENT, and the SDK drops
    /// it unread: it ends the requests on its connection, and still reaches
    /// the SDK. The text EOSE after it cannot then read as a short page.
    #[tokio::test]
    async fn a_binary_frame_ends_its_connections_requests() {
        let finite = requests();
        let slot = register(&finite.0, "~f1", limits(10, 1 << 20));
        let binary = frame("EVENT", "~f1").into_bytes();
        let transport = finite.transport(Arc::new(Scripted(Mutex::new(vec![
            Message::Binary(binary.clone()),
            Message::Text(eose_for("~f1")),
        ]))));
        let url = Url::parse(RELAY).unwrap();
        let (mut sink, mut stream) = transport.connect(&url, None).await.unwrap();
        sink.send(Message::Text(req("~f1"))).await.unwrap();
        assert!(
            matches!(stream.next().await, Some(Ok(Message::Binary(data))) if data == binary),
            "the binary frame reaches the SDK"
        );
        assert!(
            futures::FutureExt::now_or_never(stream.next()).is_none(),
            "the request's EOSE does not"
        );
        assert_eq!(slot.lock().end, Some(FiniteEnd::InvalidMessage));
    }

    fn eose_for(id: &str) -> String {
        format!(r#"["EOSE","{id}"]"#)
    }

    /// A transport whose one connection sends `.0`, then waits.
    #[derive(Debug)]
    struct Scripted(Mutex<Vec<Message>>);

    impl WebSocketTransport for Scripted {
        fn support_ping(&self) -> bool {
            false
        }

        fn connect<'a>(&'a self, _: &'a Url, _: Option<SocketAddr>) -> ConnectFuture<'a> {
            let frames = std::mem::take(&mut *self.0.lock().unwrap());
            Box::pin(async move {
                let sink: WebSocketSink =
                    Box::pin(futures::sink::drain().sink_map_err(|never| match never {}));
                let stream: WebSocketStream =
                    Box::pin(stream::iter(frames.into_iter().map(Ok)).chain(stream::pending()));
                Ok((sink, stream))
            })
        }
    }

    /// The reader never waits on a request: frames past its item budget are
    /// dropped unread, and a queue past its byte budget cuts it.
    #[test]
    fn wire_bounds_cut_a_request_without_holding_the_reader() {
        let registry = requests().0;
        let slot = register(&registry, "~f1", limits(1, 0));
        assert!(registry.sending(RELAY, 1, &req("~f1")));
        for _ in 0..3 {
            registry.received(1, frame("EVENT", "~f1"));
        }
        assert_eq!(queued(&slot), 2, "the first frame over the budget is read");
        assert_eq!(
            slot.lock().dropped_event_bytes,
            frame("EVENT", "~f1").len() as u64
        );

        let slot = register(&registry, "~f2", limits(100, 0));
        assert!(registry.sending(RELAY, 1, &req("~f2")));
        // Two fit in the one frame of room a zero budget leaves; a third does not.
        let big = format!(r#"["EVENT","~f2","{}"]"#, "x".repeat(MAX_FRAME_BYTES / 3));
        registry.received(1, big.clone());
        registry.received(1, big.clone());
        registry.received(1, big);
        assert_eq!(queued(&slot), 2);
        assert_eq!(slot.lock().end, Some(FiniteEnd::ByteLimit));

        // A page within its event budget fits however much envelope its
        // frames carry: the queue's one frame of room is far more than any
        // page's envelopes.
        queue_page(&registry, "~f3", 200, "  ");
    }

    fn queue_page(registry: &Registry, id: &str, count: usize, prefix: &str) -> Arc<Slot> {
        let keys = Keys::generate();
        let page: Vec<Event> = (0..count).map(|n| note(&keys, &n.to_string())).collect();
        let budget = page.iter().map(|event| event.as_json().len()).sum();
        let slot = register(registry, id, limits(count, budget));
        assert!(registry.sending(RELAY, 1, &req(id)));
        for event in page {
            let frame = RelayMessage::event(SubscriptionId::new(id), event).as_json();
            registry.received(1, format!("{prefix}{frame}  "));
        }
        assert_eq!(queued(&slot), count);
        assert_eq!(slot.lock().end, None);
        slot
    }

    /// A low message limit refuses a frame over it, and leaves a page within
    /// its event budget the queue's whole room for envelopes.
    #[test]
    fn a_low_message_limit_bounds_frames_not_the_queue() {
        let mut relay_limits = nostr_sdk::relay::RelayLimits::default();
        relay_limits.messages.max_size = Some(500);
        let registry = FiniteRequests::for_builder(
            &crate::network_proxy::nostr_builder(Ok(None)).relay_limits(relay_limits),
        )
        .0;
        let slot = queue_page(&registry, "~f1", 100, "");
        // At the limit once trimmed, as the SDK measures it.
        let at_limit = format!(r#"["EOSE","~f1","{}"]"#, "x".repeat(500 - 17));
        assert_eq!(at_limit.len(), 500);
        registry.received(1, format!("\n{at_limit}\n"));
        assert_eq!(slot.lock().end, None);
        registry.received(1, format!(r#"["EVENT","~f1","{}"]"#, "x".repeat(500)));
        assert_eq!(slot.lock().end, Some(FiniteEnd::InvalidMessage));
    }

    fn build_client(builder: ClientBuilder, finite: &FiniteRequests) -> Client {
        let transport = finite.transport(builder.websocket_transport.clone());
        builder.websocket_transport(transport).build()
    }

    async fn connect(client: &Client, url: &RelayUrl) {
        client.add_relay(url).await.unwrap();
        client
            .try_connect_relay(url)
            .timeout(Duration::from_secs(5))
            .await
            .unwrap();
    }

    async fn client_with(
        builder: ClientBuilder,
        finite: &FiniteRequests,
        url: &RelayUrl,
    ) -> Client {
        let client = build_client(builder, finite);
        connect(&client, url).await;
        client
    }

    fn spawn_notes(
        finite: &FiniteRequests,
        relay: &Relay,
        limits: FiniteLimits,
        cancel: &CancellationToken,
    ) -> JoinHandle<FiniteReply> {
        let finite = finite.clone();
        let relay = relay.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            finite
                .fetch(
                    &relay,
                    vec![Filter::new().kind(Kind::TextNote)],
                    limits,
                    &cancel,
                )
                .await
        })
    }

    type Socket = tokio_tungstenite::WebSocketStream<TcpStream>;

    async fn listen() -> (TcpListener, RelayUrl) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = RelayUrl::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        (listener, url)
    }

    async fn accept(listener: &TcpListener) -> Socket {
        let (stream, _) = listener.accept().await.unwrap();
        tokio_tungstenite::accept_async(stream).await.unwrap()
    }

    async fn next_frame(socket: &mut Socket) -> Option<serde_json::Value> {
        while let Some(Ok(message)) = socket.next().await {
            if let Ws::Text(text) = message {
                return Some(serde_json::from_str(&text).unwrap());
            }
        }
        None
    }

    /// A client connected to `url` with finite requests installed, as
    /// `NostrSdkRelayClient::from_builder` installs them.
    async fn client_on(keys: Option<Keys>, url: &RelayUrl) -> (FiniteRequests, Client) {
        let builder = crate::network_proxy::nostr_builder(Ok(None));
        let builder = match keys {
            Some(keys) => builder.authenticator(SignerAuthenticator::new(keys)),
            None => builder,
        };
        let finite = FiniteRequests::for_builder(&builder);
        let client = client_with(builder, &finite, url).await;
        (finite, client)
    }

    #[tokio::test]
    async fn an_expired_outer_deadline_is_local_busy_before_admission() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let (finite, client) = client_on(None, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let reply = finite
            .fetch_until(
                &sdk_relay,
                vec![Filter::new().kind(Kind::TextNote)],
                limits(1, 1_500),
                Instant::now(),
                &CancellationToken::new(),
            )
            .await;
        finite.shutdown().await;
        client.shutdown().await;
        assert_eq!(reply.end, FiniteEnd::Busy);
        assert!(!reply.req_sent);
    }

    /// History replies never reach the SDK: no notification, before or after
    /// the request ends. While the caller is not reading them, they wait in
    /// the request's queue, and a live event on the same connection is
    /// delivered at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn history_never_reaches_the_sdk_or_holds_up_live_events() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        let history: HashSet<EventId> = {
            let mut ids = HashSet::new();
            for n in 0..400 {
                let event = note(&keys, &format!("history {n}"));
                ids.insert(event.id);
                relay.add_event(event).await.unwrap();
            }
            ids
        };
        let (finite, client) = client_on(None, &url).await;
        let mut notifications = client.notifications();
        client
            .subscribe(Filter::new().kind(Kind::Metadata).since(Timestamp::now()))
            .await
            .unwrap();
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();

        let cancel = CancellationToken::new();
        let filter = Filter::new().kind(Kind::TextNote);
        let mut fetch =
            std::pin::pin!(finite.fetch(&sdk_relay, vec![filter], limits(1_000, 1 << 24), &cancel));
        // One poll queues the REQ; the caller then stops reading.
        assert!(futures::poll!(fetch.as_mut()).is_pending());

        let live = EventBuilder::new(Kind::Metadata, "{}")
            .finalize(&keys)
            .unwrap();
        relay.add_event(live.clone()).await.unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match notifications.next().await {
                    Some(ClientNotification::Event { event, .. }) if event.id == live.id => break,
                    Some(ClientNotification::Event { event, .. }) => {
                        assert!(!history.contains(&event.id), "history reached the SDK");
                    }
                    Some(ClientNotification::Message { message, .. }) => {
                        assert!(!message.as_json().contains(ID_PREFIX), "{message:?}");
                    }
                    Some(_) => {}
                    None => panic!("notifications ended"),
                }
            }
        })
        .await;
        assert!(delivered.is_ok(), "the live event waited for history");

        let reply = fetch.await;
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert_eq!(
            reply
                .events
                .iter()
                .map(|event| event.id)
                .collect::<HashSet<_>>(),
            history
        );

        // Nothing of the request reaches the SDK afterwards either. The relay
        // answers one connection's frames in order, so every frame it sent
        // for the request, up to its CLOSE, comes before a later REQ's EOSE.
        let barrier = client
            .subscribe(Filter::new().kind(Kind::Metadata).limit(0))
            .await
            .unwrap()
            .value;
        let barrier_reached = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match notifications.next().await.expect("notifications ended") {
                ClientNotification::Message { message, .. } => {
                    assert!(!message.as_json().contains(ID_PREFIX), "{message:?}");
                    if matches!(message.as_ref(), RelayMessage::EndOfStoredEvents { subscription_id: id, .. } if **id == barrier)
                    {
                        break;
                    }
                }
                ClientNotification::Event { event, .. } => {
                    assert!(!history.contains(&event.id), "history reached the SDK");
                }
                _ => {}
            }
            }
        })
        .await;
        assert!(barrier_reached.is_ok(), "the later REQ's EOSE never came");
        client.shutdown().await;
    }

    /// Signals `0` when asked to admit an event, and never answers: an
    /// admission check that stalls part-way through a page.
    #[derive(Debug)]
    struct Stalled(Arc<Notify>);

    impl AdmitPolicy for Stalled {
        fn admit_event<'a>(
            &'a self,
            _: &'a RelayUrl,
            _: &'a SubscriptionId,
            _: &'a Event,
        ) -> Pin<Box<dyn Future<Output = Result<AdmitStatus, nostr_sdk::error::Error>> + Send + 'a>>
        {
            self.0.notify_one();
            Box::pin(futures::future::pending())
        }
    }

    /// A cancellation stops a request at once, even part-way through a page
    /// and while an admission check is still pending, and charges every EVENT
    /// frame it was sent and did not finish reading, so a sweep cut mid-page
    /// still meters the page.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancellation_mid_page_charges_the_unread_frames() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        // The request is the registry's first, so its id is `~f0`.
        let mut page_bytes = 0;
        for n in 0..300 {
            let event = note(&keys, &format!("history {n}"));
            page_bytes += event_frame(&event).len() as u64;
            relay.add_event(event).await.unwrap();
        }
        let started = Arc::new(Notify::new());
        let builder =
            crate::network_proxy::nostr_builder(Ok(None)).admit_policy(Stalled(started.clone()));
        let finite = FiniteRequests::for_builder(&builder);
        let client = client_with(builder, &finite, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let cancel = CancellationToken::new();
        let filter = Filter::new().kind(Kind::TextNote);
        let mut fetch =
            std::pin::pin!(finite.fetch(&sdk_relay, vec![filter], limits(1_000, 1 << 24), &cancel));
        tokio::select! {
            reply = &mut fetch => panic!("ended before its first admission: {reply:?}"),
            () = started.notified() => {}
        }
        // The collector is stuck on the first event; wait for the rest of the
        // page to reach the request behind it.
        let slot = finite.0.slots().pop().expect("the request is registered");
        wait_for_frames(&slot, 300, 10).await;
        cancel.cancel();
        let reply = fetch.await;
        assert_eq!(reply.end, FiniteEnd::Cancelled);
        // Every frame is charged once, whole, the one held in admission
        // included.
        assert_eq!(reply.fetched_bytes, page_bytes);
        client.shutdown().await;
    }

    /// A refusal partway through a page keeps that page: the retry's reply
    /// continues the refused attempt's, within what it left of the budget. An
    /// EOSE carrying NIP-67 `auth` asks for authentication as the refusal
    /// does (mdk#3689).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retry_after_authentication_continues_the_refused_page() {
        let keys = Keys::generate();
        let [a, b] = ["a", "b"].map(|content| note(&keys, content));
        for (asks, max_items, end, kept) in [
            (
                AuthAsk::Refusal,
                10,
                FiniteEnd::Eose,
                vec![a.clone(), b.clone()],
            ),
            (AuthAsk::Refusal, 1, FiniteEnd::ItemLimit, vec![a.clone()]),
            (
                AuthAsk::Hint,
                10,
                FiniteEnd::Eose,
                vec![a.clone(), b.clone()],
            ),
        ] {
            let (url, server) = refusing_relay(asks, a.clone(), b.clone()).await;
            let (finite, client) = client_on(Some(Keys::generate()), &url).await;
            let relay = client.relay(&url).await.unwrap().unwrap();
            let outcome = finite
                .fetch_history(
                    &relay,
                    vec![Filter::new().kind(Kind::TextNote)],
                    limits(max_items, 1 << 20),
                    Duration::ZERO,
                    &CancellationToken::new(),
                    AuthRetryMode::MergeRemainingBudget,
                )
                .await;
            let reply = outcome.reply;
            let case = format!("{asks:?}, budget {max_items}");
            assert_eq!(reply.end, end, "{case}");
            assert_eq!(reply.events, kept, "{case}");
            assert_eq!(reply.raw_items, 2, "{case}");
            assert!(reply.retried, "{case}");
            assert!(!reply.auth, "{case}: the retry's reply holds nothing back");
            client.shutdown().await;
            server.abort();
        }
    }

    /// With `AuthRetryMode::CleanFullBudget`, a post-AUTH retry discards the
    /// pre-AUTH page, runs on the full item and byte budgets, keeps only the
    /// authenticated page's counts/retained bytes, and still meters both
    /// attempts' wire bytes in `fetched_bytes` (mdk#5203).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clean_auth_retry_uses_full_budget_and_meters_both_attempts() {
        let keys = Keys::generate();
        let [a, b] = ["a", "b"].map(|content| note(&keys, content));
        let a_bytes = a.as_json().len();
        let b_bytes = b.as_json().len();
        for asks in [AuthAsk::Refusal, AuthAsk::Hint] {
            let (url, server) = refusing_relay(asks, a.clone(), b.clone()).await;
            let (finite, client) = client_on(Some(Keys::generate()), &url).await;
            let relay = client.relay(&url).await.unwrap().unwrap();
            // Budget fits only `b` (1 item, exact `b_bytes`): a reduced-budget
            // retry would hit ItemLimit/ByteLimit, while CleanFullBudget succeeds.
            let outcome = finite
                .fetch_history(
                    &relay,
                    vec![Filter::new().kind(Kind::TextNote)],
                    limits(1, b_bytes),
                    Duration::ZERO,
                    &CancellationToken::new(),
                    AuthRetryMode::CleanFullBudget,
                )
                .await;
            assert_eq!(outcome.discarded_raw_items, 1, "{asks:?}");
            assert_eq!(outcome.total_raw_items(), 2, "{asks:?}");
            let reply = outcome.reply;
            assert_eq!(reply.end, FiniteEnd::Eose, "{asks:?}");
            assert_eq!(reply.events, vec![b.clone()], "{asks:?}");
            assert_eq!(reply.raw_items, 1, "{asks:?}");
            assert_eq!(reply.received_items, 1, "{asks:?}");
            assert_eq!(reply.event_bytes, b_bytes, "{asks:?}");
            assert_eq!(reply.kept_event_bytes, b_bytes, "{asks:?}");
            assert_eq!(reply.fetched_bytes, (a_bytes + b_bytes) as u64, "{asks:?}");
            assert!(reply.retried, "{asks:?}");
            assert!(!reply.auth, "{asks:?}");
            client.shutdown().await;
            server.abort();
        }
    }

    /// With `AuthRetryMode::CleanRemainingBudget`, pre-AUTH items and bytes
    /// reduce the clean post-AUTH retry's allowance (marking a clamped full
    /// retry `more = true`, skipping the second REQ when nothing remains, and
    /// accounting both attempts' raw frames in `total_raw_items`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clean_remaining_budget_auth_retry_caps_retry_and_accounts_discarded_items() {
        let keys = Keys::generate();
        let [a, b] = ["a", "b"].map(|content| note(&keys, content));
        let a_bytes = a.as_json().len();
        let b_bytes = b.as_json().len();
        for asks in [AuthAsk::Refusal, AuthAsk::Hint] {
            // 1. Remaining allowance fits `b` exactly (max_events=2, max_bytes=a+b):
            //    retry clamps Filter::limit to 1, receives `b`, marks `more=true`,
            //    and accounts both raw items and wire bytes.
            let (url, server) = refusing_relay(asks, a.clone(), b.clone()).await;
            let (finite, client) = client_on(Some(Keys::generate()), &url).await;
            let relay = client.relay(&url).await.unwrap().unwrap();
            let outcome = finite
                .fetch_history(
                    &relay,
                    vec![Filter::new().kind(Kind::TextNote).limit(5)],
                    limits(2, a_bytes + b_bytes),
                    Duration::ZERO,
                    &CancellationToken::new(),
                    AuthRetryMode::CleanRemainingBudget {
                        max_events: 2,
                        max_bytes: a_bytes + b_bytes,
                    },
                )
                .await;
            assert_eq!(outcome.discarded_raw_items, 1, "{asks:?}");
            assert_eq!(outcome.total_raw_items(), 2, "{asks:?}");
            assert_eq!(outcome.reply.end, FiniteEnd::Eose, "{asks:?}");
            assert_eq!(outcome.reply.events, vec![b.clone()], "{asks:?}");
            assert_eq!(outcome.reply.raw_items, 1, "{asks:?}");
            assert!(
                outcome.reply.more,
                "{asks:?}: clamped retry hitting remaining_events=1 must set more=true"
            );
            assert_eq!(
                outcome.reply.fetched_bytes,
                (a_bytes + b_bytes) as u64,
                "{asks:?}"
            );
            assert!(outcome.reply.retried, "{asks:?}");
            client.shutdown().await;
            server.abort();

            // 2. Pre-AUTH alone spends the event or byte allowance: no second REQ
            //    is sent and the request ends cleanly as ItemLimit / ByteLimit.
            for (max_events, max_bytes, expected_end) in [
                (1, a_bytes + b_bytes, FiniteEnd::ItemLimit),
                (5, a_bytes, FiniteEnd::ByteLimit),
            ] {
                let (url, server) = refusing_relay(asks, a.clone(), b.clone()).await;
                let (finite, client) = client_on(Some(Keys::generate()), &url).await;
                let relay = client.relay(&url).await.unwrap().unwrap();
                let outcome = finite
                    .fetch_history(
                        &relay,
                        vec![Filter::new().kind(Kind::TextNote).limit(5)],
                        limits(max_events, max_bytes),
                        Duration::ZERO,
                        &CancellationToken::new(),
                        AuthRetryMode::CleanRemainingBudget {
                            max_events,
                            max_bytes,
                        },
                    )
                    .await;
                assert_eq!(outcome.discarded_raw_items, 1, "{asks:?} {expected_end:?}");
                assert_eq!(outcome.total_raw_items(), 1, "{asks:?} {expected_end:?}");
                assert_eq!(outcome.reply.end, expected_end, "{asks:?}");
                assert!(outcome.reply.events.is_empty(), "{asks:?} {expected_end:?}");
                assert_eq!(outcome.reply.raw_items, 0, "{asks:?} {expected_end:?}");
                assert_eq!(
                    outcome.reply.fetched_bytes, a_bytes as u64,
                    "{asks:?} {expected_end:?}"
                );
                assert!(!outcome.reply.retried, "{asks:?} {expected_end:?}");
                client.shutdown().await;
                server.abort();
            }
        }
    }

    /// How a relay asks the client to authenticate.
    #[derive(Clone, Copy, Debug)]
    enum AuthAsk {
        /// `CLOSED` with an `auth-required:` reason.
        Refusal,
        /// EOSE with NIP-67 `auth`.
        Hint,
    }

    /// A relay that answers its first REQ with `first` and asks for
    /// authentication as `asks` says, authenticates the client, and answers
    /// the next REQ with `second` and EOSE. A REQ sent again before the
    /// client authenticated is refused again.
    async fn refusing_relay(
        asks: AuthAsk,
        first: Event,
        second: Event,
    ) -> (RelayUrl, tokio::task::JoinHandle<()>) {
        let (listener, url) = listen().await;
        let server = tokio::spawn(async move {
            let mut socket = accept(&listener).await;
            let mut reqs = 0;
            let mut authenticated = false;
            while let Some(frame) = next_frame(&mut socket).await {
                let replies = match (frame[0].as_str(), frame[1].as_str()) {
                    (Some("REQ"), Some(id)) => {
                        reqs += 1;
                        if reqs == 1 {
                            // NIP-67: the challenge comes before the hint.
                            vec![
                                serde_json::json!(["EVENT", id, first]),
                                serde_json::json!(["AUTH", "challenge"]),
                                match asks {
                                    AuthAsk::Refusal => {
                                        serde_json::json!(["CLOSED", id, "auth-required: sign in"])
                                    }
                                    AuthAsk::Hint => serde_json::json!(["EOSE", id, ["auth"]]),
                                },
                            ]
                        } else if !authenticated {
                            vec![serde_json::json!([
                                "CLOSED",
                                id,
                                "auth-required: too early"
                            ])]
                        } else {
                            vec![
                                serde_json::json!(["EVENT", id, second]),
                                serde_json::json!(["EOSE", id]),
                            ]
                        }
                    }
                    (Some("AUTH"), _) => {
                        authenticated = true;
                        vec![serde_json::json!(["OK", frame[1]["id"], true, ""])]
                    }
                    _ => Vec::new(),
                };
                for reply in replies {
                    socket
                        .send(Ws::Text(reply.to_string().into()))
                        .await
                        .unwrap();
                }
            }
        });
        (url, server)
    }

    /// The client's own relay limits apply, as the SDK applies them to its
    /// subscriptions.
    #[tokio::test]
    async fn the_clients_relay_limits_apply() {
        let keys = Keys::generate();
        let small = note(&keys, "small");
        let large = note(&keys, &"x".repeat(1_000));
        let mut relay_limits = nostr_sdk::relay::RelayLimits::default();
        relay_limits.events.max_size = Some(500);
        let finite = FiniteRequests::for_builder(
            &crate::network_proxy::nostr_builder(Ok(None)).relay_limits(relay_limits),
        );
        let reply = collect_with(
            &finite,
            &Filter::new().kind(Kind::TextNote),
            limits(10, 1 << 20),
            &[event_frame(&small), event_frame(&large), eose("")],
        )
        .await;
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert_eq!(reply.events, vec![small]);
        assert_eq!(reply.raw_items, 2);
    }

    /// A relay that requires NIP-42 for reads is asked again, under a new id,
    /// once the client authenticates. A client that cannot authenticate gets
    /// the refusal at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_auth_required_refusal_is_retried_after_authentication() {
        let relay = LocalRelay::builder()
            .nip42(LocalRelayBuilderNip42::read())
            .build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        let stored = note(&keys, "stored");
        relay.add_event(stored.clone()).await.unwrap();
        let filter = Filter::new().kind(Kind::TextNote);
        let cancel = CancellationToken::new();

        let (finite, client) = client_on(Some(keys.clone()), &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let outcome = finite
            .fetch_history(
                &sdk_relay,
                vec![filter.clone()],
                limits(10, 1 << 20),
                Duration::ZERO,
                &cancel,
                AuthRetryMode::MergeRemainingBudget,
            )
            .await;
        assert_eq!(outcome.reply.end, FiniteEnd::Eose);
        assert_eq!(outcome.reply.events, vec![stored]);
        assert!(outcome.reply.retried);
        client.shutdown().await;

        let (finite, client) = client_on(None, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let started = Instant::now();
        let reply = finite
            .fetch(&sdk_relay, vec![filter], limits(10, 1 << 20), &cancel)
            .await;
        assert!(matches!(&reply.end, FiniteEnd::Closed(reason) if is_auth_required(reason)));
        assert!(started.elapsed() < Duration::from_secs(5));
        client.shutdown().await;
    }

    async fn spawn_auth_stall_relay(
        send_challenge: bool,
    ) -> (RelayUrl, JoinHandle<()>, Arc<Notify>) {
        let (listener, url) = listen().await;
        let auth_sent = Arc::new(Notify::new());
        let sent = auth_sent.clone();
        let server = tokio::spawn(async move {
            let mut socket = accept(&listener).await;
            while let Some(frame) = next_frame(&mut socket).await {
                if let (Some("REQ"), Some(id)) = (frame[0].as_str(), frame[1].as_str()) {
                    let closed = serde_json::json!(["CLOSED", id, "auth-required: sign in"]);
                    let _ = socket.send(Ws::Text(closed.to_string().into())).await;
                    if send_challenge {
                        let challenge = serde_json::json!(["AUTH", "stalled-challenge"]);
                        let _ = socket.send(Ws::Text(challenge.to_string().into())).await;
                        sent.notify_one();
                    }
                }
                // Intentionally never answer `AUTH` with `OK`.
            }
        });
        (url, server, auth_sent)
    }

    /// mdk#3724: opting into `with_challenge_wait` ends a bare `auth-required:`
    /// CLOSED with no `AUTH` challenge as the refusal after the grace period,
    /// while a real `AUTH` challenge still waits until the request deadline,
    /// and default `fetch` (used by history sweeps) keeps its existing timeout
    /// contract.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn challenge_wait_refuses_bare_auth_required_but_waits_after_challenge() {
        let filter = Filter::new().kind(Kind::TextNote);
        let cancel = CancellationToken::new();
        let long_limits = FiniteLimits {
            max_items: 10,
            max_event_bytes: 1 << 20,
            timeout: Duration::from_secs(3),
        };
        let grace = Duration::from_millis(200);

        let short_limits = FiniteLimits {
            timeout: Duration::from_millis(600),
            ..long_limits
        };
        // 1. Bare CLOSED with no challenge + opt-in challenge_wait -> refused quickly.
        // 2. Real AUTH challenge sent + stalled OK -> still waits until deadline (TimedOut).
        for (challenge, limits) in [(false, long_limits), (true, short_limits)] {
            let (url, server, _) = spawn_auth_stall_relay(challenge).await;
            let (finite, client) = client_on(Some(Keys::generate()), &url).await;
            let relay = client.relay(&url).await.unwrap().unwrap();
            let mut auth = finite
                .watch_auth(&relay)
                .map(|watch| watch.with_challenge_wait(grace));
            let started = Instant::now();
            let reply = finite
                .fetch_watching(&relay, vec![filter.clone()], limits, &cancel, &mut auth)
                .await;
            if challenge {
                assert_eq!(reply.end, FiniteEnd::TimedOut);
            } else {
                assert!(
                    matches!(&reply.end, FiniteEnd::Closed(reason) if is_auth_required(reason))
                );
                assert!(started.elapsed() < Duration::from_secs(2));
            }
            client.shutdown().await;
            server.abort();
        }

        // 3. Default `fetch` (no challenge_wait) keeps the #3667 TimedOut contract.
        let (url, server, _) = spawn_auth_stall_relay(false).await;
        let (finite, client) = client_on(Some(Keys::generate()), &url).await;
        let relay = client.relay(&url).await.unwrap().unwrap();
        let reply = finite
            .fetch(&relay, vec![filter], short_limits, &cancel)
            .await;
        assert_eq!(reply.end, FiniteEnd::TimedOut);
        client.shutdown().await;
        server.abort();
    }

    #[derive(Debug, Default)]
    struct GateFirst {
        gated: AtomicBool,
        entered: Arc<Notify>,
        release: Arc<Notify>,
        yields: usize,
    }

    impl AdmitPolicy for GateFirst {
        fn admit_event<'a>(
            &'a self,
            _: &'a RelayUrl,
            _: &'a SubscriptionId,
            _: &'a Event,
        ) -> Pin<Box<dyn Future<Output = Result<AdmitStatus, nostr_sdk::error::Error>> + Send + 'a>>
        {
            let first = !self.gated.swap(true, Ordering::SeqCst);
            Box::pin(async move {
                if first {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                for _ in 0..self.yields {
                    tokio::task::yield_now().await;
                }
                Ok(AdmitStatus::Success)
            })
        }
    }

    /// Holds every event until it is released.
    #[derive(Debug, Default)]
    struct GateEach {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl AdmitPolicy for GateEach {
        fn admit_event<'a>(
            &'a self,
            _: &'a RelayUrl,
            _: &'a SubscriptionId,
            _: &'a Event,
        ) -> Pin<Box<dyn Future<Output = Result<AdmitStatus, nostr_sdk::error::Error>> + Send + 'a>>
        {
            Box::pin(async move {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(AdmitStatus::Success)
            })
        }
    }

    /// A history request that waited for this client's own requests still
    /// gives its relay a whole wait (mdk#5118).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_history_request_does_not_charge_its_relay_for_the_queue() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let event = note(&Keys::generate(), "queued");
        relay.add_event(event.clone()).await.unwrap();

        let gate = GateEach::default();
        let (entered, release) = (gate.entered.clone(), gate.release.clone());
        // Room for one request at a time.
        let budget = Arc::new(QueueBudget::new(MAX_FRAME_BYTES + 2_048));
        let builder = crate::network_proxy::nostr_builder(Ok(None)).admit_policy(gate);
        let finite = FiniteRequests::for_builder_with_budget(&builder, budget.clone());
        let client = client_with(builder, &finite, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let cancel = CancellationToken::new();
        let all = limits(10, 1_500);
        let first = spawn_notes(&finite, &sdk_relay, all, &cancel);
        entered.notified().await;

        let wait = Duration::from_millis(1_500);
        let history = FiniteLimits {
            timeout: wait,
            ..all
        };
        let second = tokio::spawn({
            let (finite, sdk_relay, cancel) = (finite.clone(), sdk_relay.clone(), cancel.clone());
            async move {
                let notes = vec![Filter::new().kind(Kind::TextNote)];
                finite
                    .fetch_history(
                        &sdk_relay,
                        notes,
                        history,
                        wait,
                        &cancel,
                        AuthRetryMode::MergeRemainingBudget,
                    )
                    .await
            }
        });
        while budget.state.lock().waiters.is_empty() {
            tokio::task::yield_now().await;
        }
        // Two thirds of a wait: a request that gets no place in that time.
        let most_of_a_wait = async || {
            let short = FiniteLimits {
                timeout: wait * 2 / 3,
                ..all
            };
            let reply = spawn_notes(&finite, &sdk_relay, short, &cancel).await;
            assert_eq!(reply.unwrap().end, FiniteEnd::Busy);
        };

        most_of_a_wait().await;
        release.notify_one();
        assert_eq!(first.await.unwrap().end, FiniteEnd::Eose);
        entered.notified().await;
        most_of_a_wait().await;
        release.notify_one();
        let outcome = second.await.unwrap();
        assert_eq!(outcome.reply.end, FiniteEnd::Eose);
        assert_eq!(outcome.reply.events, [event]);
        assert!(outcome.queued >= wait / 2);
    }

    /// Global queued-byte admission bounds concurrent reservations in FIFO
    /// order, lets a cancelled or timed-out waiter step aside without stalling
    /// later waiters, and runs a single request larger than the global cap
    /// exclusively without deadlocking (#2895/#2897).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn global_queue_budget_serializes_over_capacity_and_recovers_on_cancel_or_timeout() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        let event = note(&keys, "budgeted");
        relay.add_event(event.clone()).await.unwrap();

        let gate = GateFirst::default();
        let first_admitting = gate.entered.clone();
        let first_release = gate.release.clone();

        // One request reserves `max_event_bytes + MAX_FRAME_BYTES`. Set global
        // capacity to `MAX_FRAME_BYTES + 2_048`, so two `1_500`-byte requests
        // cannot overlap, while one oversized request (> capacity) still runs
        // exclusively once `reserved == 0`.
        let budget = Arc::new(QueueBudget::new(MAX_FRAME_BYTES + 2_048));
        let builder = crate::network_proxy::nostr_builder(Ok(None)).admit_policy(gate);
        let finite = FiniteRequests::for_builder_with_budget(&builder, budget.clone());
        let client = client_with(builder, &finite, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let filter = Filter::new().kind(Kind::TextNote);
        let req_limits = limits(10, 1_500);

        let cancel_all = CancellationToken::new();
        let first_task = spawn_notes(&finite, &sdk_relay, req_limits, &cancel_all);
        tokio::time::timeout(Duration::from_secs(5), first_admitting.notified())
            .await
            .expect("first request must enter admission");

        // Second request queues behind the first on the global budget and gets
        // cancelled while waiting; third queues with a short admission timeout
        // and must end `Busy` (local backpressure, never blaming the healthy
        // relay as `TimedOut`); fourth queues behind them and must still
        // proceed once the first finishes.
        let cancel_second = CancellationToken::new();
        let second_task = spawn_notes(&finite, &sdk_relay, req_limits, &cancel_second);
        let short = FiniteLimits {
            timeout: Duration::from_millis(80),
            ..req_limits
        };
        let timed_out_task = spawn_notes(&finite, &sdk_relay, short, &cancel_all);
        let third_task = spawn_notes(&finite, &sdk_relay, req_limits, &cancel_all);
        tokio::time::timeout(Duration::from_secs(5), async {
            while budget.state.lock().waiters.len() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("later requests must wait on the global queue budget");

        cancel_second.cancel();
        let second_reply = tokio::time::timeout(Duration::from_secs(5), second_task)
            .await
            .expect("cancelled waiter must return promptly")
            .unwrap();
        assert_eq!(second_reply.end, FiniteEnd::Cancelled);

        let timed_out_reply = tokio::time::timeout(Duration::from_secs(5), timed_out_task)
            .await
            .expect("timed-out budget waiter must return promptly")
            .unwrap();
        assert_eq!(
            timed_out_reply.end,
            FiniteEnd::Busy,
            "local queue-budget wait expiry must report FiniteEnd::Busy, never TimedOut"
        );
        assert!(!third_task.is_finished());

        first_release.notify_one();
        let (first_reply, third_reply) = tokio::time::timeout(Duration::from_secs(5), async {
            (first_task.await.unwrap(), third_task.await.unwrap())
        })
        .await
        .expect("first and third requests must complete once permit releases");
        assert_eq!(first_reply.end, FiniteEnd::Eose);
        assert_eq!(first_reply.events, vec![event.clone()]);
        assert_eq!(third_reply.end, FiniteEnd::Eose);
        assert_eq!(third_reply.events, vec![event.clone()]);
        assert_eq!(budget.state.lock().reserved, 0);

        // Single request larger than global capacity runs exclusively without
        // deadlocking.
        let oversized = finite
            .fetch(
                &sdk_relay,
                vec![filter],
                limits(10, MAX_FRAME_BYTES * 2),
                &cancel_all,
            )
            .await;
        assert_eq!(oversized.end, FiniteEnd::Eose);
        assert_eq!(oversized.events, vec![event]);
        assert_eq!(budget.state.lock().reserved, 0);

        finite.shutdown().await;
        client.shutdown().await;
    }

    /// A collector slowed well past 10× the relay's wire rate (held until the
    /// entire page and EOSE have buffered in the slot, then yielding repeatedly
    /// on every event) still completes a limit-respecting page within its
    /// reserved queue without hitting `ByteLimit` (#2895/#2897).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slowed_collector_completes_limit_respecting_page_within_reserved_queue() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        let mut expected = HashSet::new();
        let mut page_event_bytes = 0usize;
        for n in 0..200 {
            let event = note(&keys, &format!("slow-collector-page-item-{n:04}"));
            page_event_bytes += event.as_json().len();
            expected.insert(event.id);
            relay.add_event(event).await.unwrap();
        }

        let gate = GateFirst {
            yields: 8,
            ..GateFirst::default()
        };
        let first_entered = gate.entered.clone();
        let page_buffered = gate.release.clone();
        let builder = crate::network_proxy::nostr_builder(Ok(None)).admit_policy(gate);
        let finite = FiniteRequests::for_builder(&builder);
        let client = client_with(builder, &finite, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();

        let cancel = CancellationToken::new();
        let fetch = spawn_notes(&finite, &sdk_relay, limits(200, page_event_bytes), &cancel);

        tokio::time::timeout(Duration::from_secs(5), first_entered.notified())
            .await
            .expect("collector must enter first admission");
        let slot = finite.0.slots().pop().expect("request must be registered");
        // Wait until the relay has delivered all 200 EVENT frames and EOSE into
        // the request's reserved queue while the collector is still stalled on
        // the first event.
        wait_for_frames(&slot, 200, 10).await;
        assert_eq!(
            slot.lock().end,
            None,
            "reserved queue must absorb a full limit-respecting page and its envelopes"
        );

        page_buffered.notify_one();
        let reply = tokio::time::timeout(Duration::from_secs(10), fetch)
            .await
            .expect("slowed collector must finish the page")
            .unwrap();
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert_eq!(reply.raw_items, 200);
        assert_eq!(reply.events.len(), 200);
        assert_eq!(reply.event_bytes, page_event_bytes);
        assert_eq!(
            reply.events.iter().map(|e| e.id).collect::<HashSet<_>>(),
            expected
        );

        finite.shutdown().await;
        client.shutdown().await;
    }

    /// Reconnecting mid-request ends the in-flight request `Disconnected`
    /// without hanging, and a subsequent request after reconnect completes
    /// cleanly on the new connection (#2895/#2897).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconnect_mid_request_ends_inflight_and_succeeds_on_new_connection() {
        let keys = Keys::generate();
        let partial_event = note(&keys, "before-drop");
        let complete_event = note(&keys, "after-reconnect");
        let (listener, url) = listen().await;
        let reconnected = Arc::new(Notify::new());
        let server = tokio::spawn({
            let partial = partial_event.clone();
            let complete = complete_event.clone();
            let reconnected = reconnected.clone();
            async move {
                // Connection 1: answer the first REQ with one EVENT, then drop
                // the TCP stream abruptly without sending EOSE.
                let mut socket1 = accept(&listener).await;
                while let Some(frame) = next_frame(&mut socket1).await {
                    if let (Some("REQ"), Some(id)) = (frame[0].as_str(), frame[1].as_str()) {
                        let _ = socket1
                            .send(Ws::Text(
                                serde_json::json!(["EVENT", id, partial]).to_string().into(),
                            ))
                            .await;
                        drop(socket1);
                        break;
                    }
                }
                // Connection 2: answer the next REQ with both events and EOSE.
                let mut socket2 = accept(&listener).await;
                reconnected.notify_one();
                while let Some(frame) = next_frame(&mut socket2).await {
                    if let (Some("REQ"), Some(id)) = (frame[0].as_str(), frame[1].as_str()) {
                        for reply in [
                            serde_json::json!(["EVENT", id, partial]),
                            serde_json::json!(["EVENT", id, complete]),
                            serde_json::json!(["EOSE", id]),
                        ] {
                            let _ = socket2.send(Ws::Text(reply.to_string().into())).await;
                        }
                    }
                }
            }
        });

        let builder = crate::network_proxy::nostr_builder(Ok(None));
        let finite = FiniteRequests::for_builder(&builder);
        let client = build_client(builder, &finite);
        client
            .add_relay(&url)
            .opts(
                nostr_sdk::prelude::RelayOptions::new()
                    .retry_interval(Duration::from_millis(50))
                    .adjust_retry_interval(false),
            )
            .await
            .unwrap();
        client
            .try_connect_relay(&url)
            .timeout(Duration::from_secs(5))
            .await
            .unwrap();
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let filter = Filter::new().kind(Kind::TextNote);
        let cancel = CancellationToken::new();

        let first = finite
            .fetch(
                &sdk_relay,
                vec![filter.clone()],
                limits(10, 1 << 20),
                &cancel,
            )
            .await;
        assert_eq!(first.end, FiniteEnd::Disconnected);

        tokio::time::timeout(Duration::from_secs(10), reconnected.notified())
            .await
            .expect("relay must automatically reconnect on connection 2");
        tokio::time::timeout(Duration::from_secs(5), async {
            while sdk_relay.status() != nostr_sdk::prelude::RelayStatus::Connected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("SDK relay must mark connection 2 connected");
        let second = finite
            .fetch(&sdk_relay, vec![filter], limits(10, 1 << 20), &cancel)
            .await;
        assert_eq!(second.end, FiniteEnd::Eose);
        assert_eq!(second.events, vec![partial_event, complete_event]);

        finite.shutdown().await;
        client.shutdown().await;
        server.abort();
    }

    /// `FiniteRequests::shutdown()` immediately ends active and budget-waiting
    /// requests with `Disconnected`, joins tracked `send_msg(req)` and dropped
    /// `CLOSE` cleanup tasks, and rejects subsequent requests (#2895/#2897).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn joined_shutdown_ends_active_and_waiting_requests_and_joins_cleanup_tasks() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        let target_event = note(&keys, "shutdown-target");
        let second_event = note(&keys, "shutdown-queued-unread");
        let expected_queued_bytes =
            event_frame(&target_event).len() as u64 + event_frame(&second_event).len() as u64;
        relay.add_event(target_event).await.unwrap();
        relay.add_event(second_event).await.unwrap();

        let started = Arc::new(Notify::new());
        let budget = Arc::new(QueueBudget::new(MAX_FRAME_BYTES + 2_048));
        let builder =
            crate::network_proxy::nostr_builder(Ok(None)).admit_policy(Stalled(started.clone()));
        let finite = FiniteRequests::for_builder_with_budget(&builder, budget.clone());
        let client = client_with(builder, &finite, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let filter = Filter::new().kind(Kind::TextNote);
        let cancel = CancellationToken::new();

        // 1. Drop a mid-flight fetch future after its REQ went out so
        // `Registered::drop` spawns a tracked `CLOSE` cleanup task.
        {
            let mut dropped_fetch = std::pin::pin!(finite.fetch(
                &sdk_relay,
                vec![filter.clone()],
                limits(10, 1_500),
                &cancel,
            ));
            tokio::select! {
                reply = &mut dropped_fetch => panic!("stalled fetch ended early: {reply:?}"),
                () = started.notified() => {}
            }
        }
        assert!(
            !finite.0.cleanup.lock().is_empty(),
            "dropping a live fetch must track its background CLOSE task"
        );

        // 2. Start an active stalled request and a second request waiting on
        // the global queued-byte budget.
        let active_task = spawn_notes(&finite, &sdk_relay, limits(10, 1_500), &cancel);
        tokio::time::timeout(Duration::from_secs(5), started.notified())
            .await
            .expect("active request must reach stalled admission");
        let active_slot = finite
            .0
            .slots()
            .pop()
            .expect("active request must be registered");
        wait_for_frames(&active_slot, 2, 5).await;

        let waiting_task = spawn_notes(&finite, &sdk_relay, limits(10, 1_500), &cancel);
        tokio::time::timeout(Duration::from_secs(5), async {
            while budget.state.lock().waiters.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("second request must wait on global queue budget");

        // 3. Shutdown must end both active and waiting requests immediately,
        // join all tracked cleanup tasks, release all reserved bytes, and
        // reject new fetches.
        finite.begin_shutdown();
        client.shutdown().await;
        finite.join_shutdown().await;

        let (active_reply, waiting_reply) = tokio::time::timeout(Duration::from_secs(5), async {
            (active_task.await.unwrap(), waiting_task.await.unwrap())
        })
        .await
        .expect("shutdown must end active and waiting requests");
        assert_eq!(active_reply.end, FiniteEnd::Disconnected);
        assert_eq!(
            active_reply.fetched_bytes, expected_queued_bytes,
            "shutdown must preserve unread queued EVENT bytes in fetched_bytes"
        );
        assert_eq!(waiting_reply.end, FiniteEnd::Disconnected);
        assert!(
            finite.0.cleanup.lock().is_empty(),
            "joined shutdown must drain and join all tracked cleanup tasks"
        );
        assert_eq!(budget.state.lock().reserved, 0);

        let after_shutdown = finite
            .fetch(&sdk_relay, vec![filter], limits(10, 1_500), &cancel)
            .await;
        assert_eq!(after_shutdown.end, FiniteEnd::Disconnected);
    }

    /// Even on a single-threaded runtime with no yield before shutdown, a
    /// pending `send_msg(req)` task is already registered in `cleanup` at spawn
    /// time so `FiniteRequests::shutdown()` joins it before returning (#2895/#2897).
    #[tokio::test]
    async fn shutdown_joins_pending_req_send_on_single_thread_runtime() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let (finite, client) = client_on(None, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let cancel = CancellationToken::new();

        // Poll `fetch` once: it acquires its permit, spawns `send_msg(req)`
        // atomically into `cleanup.tasks`, and yields on `send_rx` before the
        // spawned task has run on this single-threaded runtime.
        let mut pending_fetch = std::pin::pin!(finite.fetch(
            &sdk_relay,
            vec![Filter::new().kind(Kind::TextNote)],
            limits(10, 1 << 20),
            &cancel,
        ));
        assert!(futures::poll!(pending_fetch.as_mut()).is_pending());
        assert_eq!(
            finite.0.cleanup.lock().len(),
            1,
            "send_msg(req) task must be tracked immediately at spawn time"
        );
        assert!(
            !finite.0.cleanup.lock()[0].is_finished(),
            "send_msg(req) has not yet executed on the single-threaded runtime"
        );

        // Calling shutdown immediately without yielding must still find and
        // join the pending `send_msg(req)` task, and dropping `pending_fetch`
        // afterwards must not spawn any post-shutdown cleanup task.
        finite.shutdown().await;
        assert!(finite.0.cleanup.lock().is_empty());

        let reply = pending_fetch.await;
        assert_eq!(reply.end, FiniteEnd::Disconnected);
        assert!(
            finite.0.cleanup.lock().is_empty(),
            "no cleanup task may be spawned after shutdown"
        );
        client.shutdown().await;
    }

    /// Calling `FiniteRequests::shutdown()` while a request is waiting for
    /// NIP-42 authentication ends the fetch immediately as `Disconnected`
    /// instead of waiting until its original deadline (`TimedOut`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_ends_request_waiting_for_authentication() {
        let (url, server, auth_sent) = spawn_auth_stall_relay(true).await;
        let (finite, client) = client_on(Some(Keys::generate()), &url).await;
        let relay = client.relay(&url).await.unwrap().unwrap();
        let cancel = CancellationToken::new();
        let long = FiniteLimits {
            timeout: Duration::from_secs(30),
            ..limits(10, 1 << 20)
        };
        let fetch = spawn_notes(&finite, &relay, long, &cancel);

        tokio::time::timeout(Duration::from_secs(5), auth_sent.notified())
            .await
            .expect("relay must send auth-required refusal and AUTH challenge");
        // Wait for the first attempt's slot to unregister so `fetch` is now
        // waiting inside `authenticated()`.
        tokio::time::timeout(Duration::from_secs(5), async {
            while !finite.0.slots().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first attempt must retire into authentication wait");

        let started = Instant::now();
        finite.shutdown().await;
        let reply = tokio::time::timeout(Duration::from_secs(5), fetch)
            .await
            .expect("shutdown must interrupt authentication wait promptly")
            .unwrap();
        assert_eq!(reply.end, FiniteEnd::Disconnected);
        assert!(started.elapsed() < Duration::from_secs(5));

        client.shutdown().await;
        server.abort();
    }

    /// Under `FiniteRequests::sharing(16 MiB)`, a 4-relay directory fan-out
    /// reserves the shared 16 MiB budget once plus 1 private frame per active
    /// relay (`16 + 4×5 = 36 MiB`), rather than multiplying `16 + 5 = 21 MiB`
    /// per relay (`84 MiB`). With a 64 MiB global budget and one stalled relay,
    /// all three healthy relays still complete and return their records while
    /// the stalled relay remains active until cancelled, and all reserved bytes
    /// release.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sharing_group_reserves_shared_budget_once_so_stalled_relay_does_not_starve_peers() {
        #[derive(Debug)]
        struct HoldReplies(Arc<tokio::sync::Barrier>);

        impl AdmitPolicy for HoldReplies {
            fn admit_event<'a>(
                &'a self,
                _: &'a RelayUrl,
                _: &'a SubscriptionId,
                _: &'a Event,
            ) -> Pin<
                Box<dyn Future<Output = Result<AdmitStatus, nostr_sdk::error::Error>> + Send + 'a>,
            > {
                Box::pin(async move {
                    self.0.wait().await;
                    self.0.wait().await;
                    Ok(AdmitStatus::Success)
                })
            }
        }

        let (stalled_url, stalled_server, stalled_log) = recording_relay().await;
        let keys = Keys::generate();
        let mut healthy_relays = Vec::new();
        let mut healthy_urls = Vec::new();
        let mut expected_events = Vec::new();
        for idx in 1..=3 {
            let relay = LocalRelay::builder().build();
            relay.run().await.unwrap();
            let ev = note(&keys, &format!("healthy-relay-{idx}"));
            relay.add_event(ev.clone()).await.unwrap();
            healthy_urls.push(relay.url().await);
            expected_events.push(ev);
            healthy_relays.push(relay);
        }

        // 64 MiB cap: per-relay 21 MiB × 4 = 84 MiB would have serialized relay 3
        // behind the stalled relay; shared-group reservation is 16 + 4×5 = 36 MiB.
        const SHARED_BUDGET: usize = 16 * 1024 * 1024;
        let budget = Arc::new(QueueBudget::new(64 * 1024 * 1024));
        let replies = Arc::new(tokio::sync::Barrier::new(healthy_urls.len() + 1));
        let builder = crate::network_proxy::nostr_builder(Ok(None))
            .admit_policy(HoldReplies(replies.clone()));
        let finite = FiniteRequests::for_builder_with_budget(&builder, budget.clone());
        let client = build_client(builder, &finite);
        for url in std::iter::once(&stalled_url).chain(&healthy_urls) {
            connect(&client, url).await;
        }

        let sharing = finite.sharing(SHARED_BUDGET);
        let cancel = CancellationToken::new();
        let filter = Filter::new().kind(Kind::TextNote);
        let req_limits = FiniteLimits {
            max_items: usize::MAX,
            max_event_bytes: SHARED_BUDGET,
            timeout: Duration::from_secs(5),
        };

        // Start stalled relay first so it claims the sharing group's shared
        // 16 MiB permit and stays active on the wire.
        let stalled_sdk_relay = client.relay(&stalled_url).await.unwrap().unwrap();
        let stalled_cancel = CancellationToken::new();
        let stalled_task = tokio::spawn({
            let sharing = sharing.clone();
            let filter = filter.clone();
            let stalled_cancel = stalled_cancel.clone();
            async move {
                sharing
                    .fetch(
                        &stalled_sdk_relay,
                        vec![filter],
                        req_limits,
                        &stalled_cancel,
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), stalled_log.req_seen.notified())
            .await
            .expect("stalled relay must receive REQ");
        assert_eq!(
            budget.state.lock().reserved,
            SHARED_BUDGET + MAX_FRAME_BYTES,
            "first relay in a sharing group reserves group budget + 1 frame"
        );

        // Fetch all 3 healthy relays concurrently in the same sharing group
        // while the stalled relay remains active.
        let fetches = healthy_urls.iter().map(|url| {
            let client = client.clone();
            let sharing = sharing.clone();
            let filter = filter.clone();
            let cancel = cancel.clone();
            let url = url.clone();
            async move {
                let relay = client.relay(&url).await.unwrap().unwrap();
                sharing
                    .fetch(&relay, vec![filter], req_limits, &cancel)
                    .await
            }
        });
        let observe_peak = async {
            replies.wait().await;
            assert_eq!(budget.state.lock().reserved, 36 * 1024 * 1024);
            replies.wait().await;
        };
        let (healthy_replies, ()) = tokio::time::timeout(
            Duration::from_secs(5),
            futures::future::join(futures::future::join_all(fetches), observe_peak),
        )
        .await
        .expect("all healthy replies must overlap while the stalled request is active");
        for (reply, expected) in healthy_replies.into_iter().zip(expected_events) {
            assert_eq!(reply.end, FiniteEnd::Eose);
            assert_eq!(reply.events, vec![expected]);
        }

        // Cancel the stalled relay and verify full budget & shared queue release.
        stalled_cancel.cancel();
        let stalled_reply = stalled_task.await.unwrap();
        assert_eq!(stalled_reply.end, FiniteEnd::Cancelled);
        assert_eq!(budget.state.lock().reserved, 0);
        assert_eq!(
            sharing
                .1
                .as_ref()
                .unwrap()
                .queue_used
                .load(Ordering::Relaxed),
            0
        );

        finite.shutdown().await;
        client.shutdown().await;
        stalled_server.abort();
        drop(healthy_relays);
    }

    #[derive(Default)]
    struct WireLog {
        req_seen: Notify,
        close_seen: Notify,
        reqs: Mutex<Vec<String>>,
        closes: Mutex<Vec<String>>,
    }

    async fn recording_relay() -> (RelayUrl, JoinHandle<()>, Arc<WireLog>) {
        let (listener, url) = listen().await;
        let log = Arc::new(WireLog::default());
        let wire = log.clone();
        let server = tokio::spawn(async move {
            let mut socket = accept(&listener).await;
            while let Some(frame) = next_frame(&mut socket).await {
                match (frame[0].as_str(), frame[1].as_str()) {
                    (Some("REQ"), Some(id)) => {
                        wire.reqs.lock().unwrap().push(id.to_owned());
                        wire.req_seen.notify_one();
                    }
                    (Some("CLOSE"), Some(id)) => {
                        wire.closes.lock().unwrap().push(id.to_owned());
                        wire.close_seen.notify_one();
                    }
                    _ => {}
                }
            }
        });
        (url, server, log)
    }

    /// Standalone `FiniteRequests::shutdown()` on a still-connected SDK `Client`
    /// sends `CLOSE` for every already-sent active request and suppresses any
    /// still-unsent REQ so it never reaches the relay wire (#2895/#2897).
    #[tokio::test]
    async fn standalone_shutdown_on_live_client_sends_close_for_active_and_suppresses_unsent_req() {
        let (url, server, wire) = recording_relay().await;
        let (finite, client) = client_on(None, &url).await;
        let sdk_relay = client.relay(&url).await.unwrap().unwrap();
        let filter = Filter::new().kind(Kind::TextNote);
        let cancel = CancellationToken::new();

        // 1. Start a live request whose REQ goes out on the wire and stays open
        // (relay never sends EOSE).
        let active_task = spawn_notes(&finite, &sdk_relay, limits(10, 1 << 20), &cancel);
        tokio::time::timeout(Duration::from_secs(5), wire.req_seen.notified())
            .await
            .expect("first request's REQ must reach the relay");
        let sent_id = wire.reqs.lock().unwrap()[0].clone();

        // 2. Poll a second request once on this single-threaded runtime so it
        // registers `Binding::Unsent` and spawns `send_msg(req)`, without yet
        // delivering its REQ onto the wire.
        let mut unsent_fetch =
            std::pin::pin!(finite.fetch(&sdk_relay, vec![filter], limits(10, 1 << 20), &cancel,));
        assert!(futures::poll!(unsent_fetch.as_mut()).is_pending());

        // 3. Call standalone `finite.shutdown().await` while keeping `client`
        // connected: the already-sent request must receive `CLOSE`, and the
        // unsent request must be suppressed and never reach the relay.
        finite.shutdown().await;
        tokio::time::timeout(Duration::from_secs(5), wire.close_seen.notified())
            .await
            .expect("standalone shutdown must send CLOSE for active Sent requests");

        let active_reply = tokio::time::timeout(Duration::from_secs(5), active_task)
            .await
            .expect("active request must end promptly")
            .unwrap();
        let unsent_reply = unsent_fetch.await;
        assert_eq!(active_reply.end, FiniteEnd::Disconnected);
        assert_eq!(unsent_reply.end, FiniteEnd::Disconnected);

        assert!(!unsent_reply.req_sent);
        let marker = "shutdown-barrier";
        sdk_relay
            .send_msg(ClientMessage::close(SubscriptionId::new(marker)))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), wire.close_seen.notified())
            .await
            .expect("the live socket must deliver the post-shutdown CLOSE");
        assert_eq!(
            *wire.reqs.lock().unwrap(),
            vec![sent_id.clone()],
            "unsent REQ must be suppressed by shutdown and never reach the relay"
        );
        assert_eq!(
            *wire.closes.lock().unwrap(),
            vec![sent_id, marker.to_owned()],
            "standalone shutdown must send CLOSE for the already-sent request"
        );

        client.shutdown().await;
        server.abort();
    }

    /// Dropping an active fetch concurrently with standalone
    /// `FiniteRequests::shutdown()` on a multi-threaded runtime must never lose
    /// the `CLOSE` frame for an already-sent REQ while the SDK `Client` stays
    /// connected (#2895/#2897).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn standalone_shutdown_concurrent_with_fetch_drop_never_loses_close() {
        for _ in 0..8 {
            let (url, server, wire) = recording_relay().await;
            let (finite, client) = client_on(None, &url).await;
            let sdk_relay = client.relay(&url).await.unwrap().unwrap();
            let cancel = CancellationToken::new();
            let fetch_task = spawn_notes(&finite, &sdk_relay, limits(10, 1 << 20), &cancel);
            tokio::time::timeout(Duration::from_secs(5), wire.req_seen.notified())
                .await
                .expect("REQ must reach the relay");
            let sent_id = wire.reqs.lock().unwrap()[0].clone();

            // Race aborting (dropping) the active fetch against standalone
            // `finite.shutdown()` on a multi-threaded runtime.
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let drop_task = tokio::spawn({
                let barrier = barrier.clone();
                async move {
                    barrier.wait().await;
                    fetch_task.abort();
                    let _ = fetch_task.await;
                }
            });
            let shutdown_task = tokio::spawn({
                let barrier = barrier.clone();
                let finite = finite.clone();
                async move {
                    barrier.wait().await;
                    finite.shutdown().await;
                }
            });
            let (drop_res, shutdown_res) = tokio::join!(drop_task, shutdown_task);
            drop_res.unwrap();
            shutdown_res.unwrap();

            tokio::time::timeout(Duration::from_secs(5), wire.close_seen.notified())
                .await
                .expect("concurrent drop + standalone shutdown must still deliver CLOSE");
            assert!(
                wire.closes.lock().unwrap().contains(&sent_id),
                "sent subscription {sent_id} must receive CLOSE"
            );

            client.shutdown().await;
            server.abort();
        }
    }

    /// Under `FiniteRequests::sharing`, bytes buffered in a slot past its
    /// private `MAX_FRAME_BYTES` frame draw from `SharedBudget::queue_used`,
    /// cutting with `ByteLimit` when the shared pool fills and releasing the
    /// borrowed bytes back to `0` when `Slot::take()` drains the frames.
    #[test]
    fn shared_queue_pool_cuts_on_overflow_and_releases_on_take() {
        let shared = Arc::new(SharedBudget::new(100));
        let registry = requests().0;
        let slot_a = registry.new_slot(
            RELAY.to_owned(),
            limits(100, MAX_FRAME_BYTES),
            Some(shared.clone()),
        );
        let slot_b = registry.new_slot(
            RELAY.to_owned(),
            limits(100, MAX_FRAME_BYTES),
            Some(shared.clone()),
        );
        slot_a.lock().binding = Binding::Sent(1);
        slot_b.lock().binding = Binding::Sent(2);

        // Fill `slot_a` to its exact private ceiling (`MAX_FRAME_BYTES`), then
        // push 80 bytes past it into the 100-byte shared overflow pool.
        let half_private = "a".repeat(MAX_FRAME_BYTES / 2);
        slot_a.receive(1, false, half_private.clone());
        slot_a.receive(1, false, half_private.clone());
        assert_eq!(shared.queue_used.load(Ordering::Relaxed), 0);
        slot_a.receive(1, false, "b".repeat(80));
        assert_eq!(shared.queue_used.load(Ordering::Relaxed), 80);
        assert_eq!(slot_a.lock().end, None);

        // Fill `slot_b` to its own private ceiling (unaffected by `slot_a`'s
        // shared usage), then overflow the remaining 20 bytes of shared pool.
        slot_b.receive(2, false, half_private.clone());
        slot_b.receive(2, false, half_private);
        assert_eq!(slot_b.lock().end, None);
        slot_b.receive(2, false, "c".repeat(40));
        assert_eq!(slot_b.lock().end, Some(FiniteEnd::ByteLimit));
        assert_eq!(shared.queue_used.load(Ordering::Relaxed), 80);

        // Draining `slot_a` via `take()` releases all 80 shared bytes cleanly.
        assert!(slot_a.take().is_ok());
        assert_eq!(shared.queue_used.load(Ordering::Relaxed), 0);
    }

    /// On a `single_connection` registry, disconnecting `connection` ends a
    /// sent sibling while preserving its buffered frames AND immediately
    /// retires an unsent sibling (preventing any late `sending()` from writing
    /// its REQ) — independent of the sent sibling's REQ having gone out.
    #[test]
    fn single_connection_disconnect_ends_unsent_sibling_while_preserving_sent_frames() {
        let builder = crate::network_proxy::nostr_builder(Ok(None));
        let (_, finite) = FiniteRequests::install_single_connection(builder);
        let registry = &finite.0;

        let sent_slot = register(registry, "~f1", limits(10, MAX_FRAME_BYTES));
        let unsent_slot = register(registry, "~f2", limits(10, MAX_FRAME_BYTES));

        // Only `~f1`'s REQ reaches the wire on connection 7; `~f2` stays Unsent.
        assert!(registry.sending(RELAY, 7, r#"["REQ","~f1",{}]"#));
        sent_slot.receive(7, true, r#"["EVENT","~f1",{}]"#.to_owned());

        // Connection 7 closes before `~f2`'s REQ is written.
        assert!(!finite.is_single_connection_disconnected());
        registry.disconnected(7);
        assert!(finite.is_single_connection_disconnected());

        // Sent sibling keeps its buffered frame, then sees `Disconnected`, and
        // stays bound as `Sent(7)` so `retire()` reports `req_sent == true`.
        assert_eq!(sent_slot.lock().binding, Binding::Sent(7));
        let buffered = sent_slot.take().expect("sent sibling keeps buffered frame");
        assert_eq!(buffered.len(), 1);
        assert_eq!(sent_slot.take(), Err(Some(FiniteEnd::Disconnected)));

        // Unsent sibling is retired with `Disconnected` immediately, and a late
        // `sending()` on connection 7 is suppressed.
        assert_eq!(unsent_slot.lock().binding, Binding::Retired);
        assert_eq!(unsent_slot.take(), Err(Some(FiniteEnd::Disconnected)));
        assert!(!registry.sending(RELAY, 7, r#"["REQ","~f2",{}]"#));
    }
}

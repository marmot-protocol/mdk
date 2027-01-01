//! Time-sliced, resumable, oldest-first history sweep (#2660 phase 3).
//!
//! One sweep walks one route on one relay through one inclusive `created_at`
//! range, forward in time. Each step asks for a slice `[cursor, cursor + Δ)`
//! with one filter per REQ, and the REQ closes after its EOSE:
//!
//! - A reply proven complete is a covered slice. Its events go to the caller's
//!   [`SweepSink`] oldest first, then the cursor advances through the caller's
//!   [`SweepCursorStore`]. Nothing is held across slices, and a later call
//!   resumes at the stored cursor, so no completed slice is fetched twice.
//! - A full reply halves Δ and asks again; a nearly empty one doubles Δ for
//!   the next slice, unless its events were slow to come
//!   ([`SweepPolicy::slow_answer`]).
//! - A reply that ran out of time while its events were still arriving covers
//!   nothing. What came goes to [`SweepSink::admit_partial`], Δ narrows to
//!   about half of what the connection carried ([`narrowed_width`]) and the call ends
//!   ([`SweepEnd::PartialReply`]), so the next one asks for less (mdk#5118).
//!   The same when the end of the call cut it after a whole wait, but the call
//!   ends as that says.
//! - A full one-second slice cannot be paged: both strfry and wok order events
//!   of one second by local insertion, not id. That second goes to
//!   [`SweepRelay::fetch_second`] (NIP-77 ids, then an ids fetch).
//!
//! Completeness ([`SliceProof`]) comes from counting: a reply below the
//! relay's NIP-11 `limitation.max_limit` (strfry 500, wok's marmot preset
//! 5,000), counting every EVENT the relay sent, valid or not; or, when the
//! relay publishes no cap, a reply below the largest full reply seen from it.
//! A NIP-67 `more` hint always splits, but no hint proves a slice: a relay's
//! wrong `finish` would skip history, where a wrong `more` only costs
//! requests.
//! Requested limits are lowered silently, so the cap is read, never assumed. Each slice REQ asks for
//! exactly the cap with one filter, so on wok a reply below it was never cut
//! (its 10,000 per-REQ total cannot bind first).
//!
//! Known limit: strfry counts events this connection may not read toward the
//! cap without sending them, so a short page proves completeness only while the
//! swept kind is readable by everyone. Kind 445 is; a restricted-read kind
//! would need another proof (NIP-77) before it could be swept this way.
//!
//! The sweep schedules nothing. Its caller (the recovery runner, phase 4)
//! decides which route, relay and range to sweep, and reads the call's
//! [`SweepReport`]: the covered slices for the coverage ledger and one
//! [`SweepOutcomeKind`] for backoff.

use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::transport_adapter::TransportEndpointRejectionCategory;
use nostr::message::MachineReadablePrefix;
use nostr::prelude::{Event, Filter};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::compare::CompareScope;

#[cfg(feature = "sdk")]
pub(crate) mod hint_tap;
#[cfg(feature = "sdk")]
mod sdk;
#[cfg(test)]
mod tests;

#[cfg(feature = "sdk")]
pub(crate) use sdk::NegFailure;
#[cfg(feature = "sdk")]
pub use sdk::SdkSweepRelay;

/// Marmot group message kind.
pub(crate) const GROUP_MESSAGE_KIND: u16 = 445;

/// NIP-59 gift wrap kind: an account inbox's events.
pub(crate) const GIFT_WRAP_KIND: u16 = 1059;

/// What one sweep or comparison walks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SweepRoute {
    /// A group's kind-445 events, by their 32-byte Nostr routing id (`#h`).
    Group { nostr_group_id: [u8; 32] },
    /// An account inbox's gift wraps, by the recipient's 32-byte public key
    /// (`#p`). Compared only, never swept: many inbox relays restrict who may
    /// read kind 1059, so a short page proves nothing there (see the module's
    /// known limit).
    Inbox { pubkey: [u8; 32] },
}

impl SweepRoute {
    /// The one filter a slice REQ carries.
    pub fn slice_filter(&self, since: u64, until: u64, limit: Option<u32>) -> Filter {
        let filter = self.second_filter(since, until);
        match limit {
            Some(limit) => filter.limit(limit as usize),
            None => filter,
        }
    }

    fn second_filter(&self, since: u64, until: u64) -> Filter {
        CompareScope::from(self).filter(since, until)
    }

    /// Whether an event a relay returned belongs to this route.
    pub(crate) fn matches(&self, event: &Event) -> bool {
        CompareScope::from(self).matches(event)
    }
}

/// An inclusive `created_at` range, as relays read `since` and `until`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SweepRange {
    pub since: u64,
    pub until: u64,
}

/// What a relay says about its own limits, from its NIP-11 document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayCaps {
    /// `limitation.max_limit`: the most events one filter returns.
    pub max_limit: Option<u32>,
    /// NIP-77 is in `supported_nips`.
    pub negentropy: bool,
}

impl RelayCaps {
    /// Read the caps from a NIP-11 relay information document. Missing or
    /// malformed fields read as unknown, never as a guess.
    pub fn from_nip11(document: &serde_json::Value) -> Self {
        let max_limit = document
            .get("limitation")
            .and_then(|limitation| limitation.get("max_limit"))
            .and_then(serde_json::Value::as_u64)
            .filter(|limit| *limit > 0)
            .map(|limit| u32::try_from(limit).unwrap_or(u32::MAX));
        let negentropy = document
            .get("supported_nips")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|nips| nips.iter().any(|nip| nip.as_u64() == Some(77)));
        Self {
            max_limit,
            negentropy,
        }
    }

    /// [`Self::from_nip11`] over the document's JSON text.
    pub fn from_nip11_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str::<serde_json::Value>(json).map(|document| Self::from_nip11(&document))
    }
}

/// One slice REQ: a route's events in `[since, until]`, at most `limit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SliceQuery {
    pub route: SweepRoute,
    pub since: u64,
    pub until: u64,
    pub limit: Option<u32>,
}

/// Remaining event and wire-byte allowance for one slice fetch, enforced on
/// every internal relay request (including a remembered-page probe and any
/// follow-up retry).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SliceBudget {
    pub max_events: u64,
    pub max_bytes: u64,
}

impl SliceQuery {
    pub fn filter(&self) -> Filter {
        self.route.slice_filter(self.since, self.until, self.limit)
    }
}

/// One batched quiet-sweep REQ across multiple group routes (`#h: [h1, h2, ...]`)
/// on the same relay for a shared `[since, until]` window, at most `limit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupBatchSliceQuery {
    pub nostr_group_ids: Vec<[u8; 32]>,
    pub since: u64,
    pub until: u64,
    pub limit: Option<u32>,
}

impl GroupBatchSliceQuery {
    /// The single Nostr filter for this multi-`#h` kind-445 slice REQ.
    pub fn filter(&self) -> Filter {
        let filter = CompareScope::Groups(&self.nostr_group_ids).filter(self.since, self.until);
        match self.limit {
            Some(limit) => filter.limit(limit as usize),
            None => filter,
        }
    }
}

/// Why a relay could not be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreachableKind {
    /// The relay did not answer before the request's own deadline.
    TimedOut,
    /// The connection dropped or never came up.
    Disconnected,
}

impl UnreachableKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::TimedOut => "timed_out",
            Self::Disconnected => "disconnected",
        }
    }
}

/// A relay's `CLOSED` reason, reduced to its machine-readable category. The
/// reason's text is never kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedReason(pub Option<TransportEndpointRejectionCategory>);

impl ClosedReason {
    pub fn from_message(message: &str) -> Self {
        use MachineReadablePrefix as Prefix;
        Self(MachineReadablePrefix::parse(message).and_then(|prefix| {
            Some(match prefix {
                Prefix::Duplicate => TransportEndpointRejectionCategory::Duplicate,
                Prefix::Pow => TransportEndpointRejectionCategory::Pow,
                Prefix::Blocked => TransportEndpointRejectionCategory::Blocked,
                Prefix::RateLimited => TransportEndpointRejectionCategory::RateLimited,
                Prefix::Invalid => TransportEndpointRejectionCategory::Invalid,
                Prefix::Error => TransportEndpointRejectionCategory::Error,
                Prefix::Unsupported => TransportEndpointRejectionCategory::Unsupported,
                Prefix::AuthRequired => TransportEndpointRejectionCategory::AuthRequired,
                Prefix::Restricted => TransportEndpointRejectionCategory::Restricted,
                Prefix::Custom(_) => return None,
            })
        }))
    }

    pub(crate) fn label(self) -> &'static str {
        self.0
            .map_or("unclassified", TransportEndpointRejectionCategory::as_str)
    }
}

/// A relay's answer to one slice REQ.
#[derive(Debug)]
pub enum SliceReply {
    /// The relay reached EOSE. `received` counts every EVENT it sent for the
    /// REQ, including ones that failed validation, since those still count
    /// toward the relay's cap. Events it withheld are invisible here (see the
    /// module's known limit).
    Answered {
        events: Vec<Event>,
        received: usize,
        /// The relay said a cut left matching events unsent: NIP-67 `more`,
        /// or a reply past the requested limit. It splits the slice.
        more: bool,
    },
    /// The request ran out of time while the relay was still sending, or its
    /// page filled slowly, so a wider one would: the valid events that came,
    /// at least one. It proves nothing.
    Partial(Vec<Event>),
    /// The relay sent `CLOSED` before EOSE.
    Closed(ClosedReason),
    /// The relay never answered.
    Unreachable(UnreachableKind),
    /// Not the relay's silence: local finite-request queue capacity stayed full
    /// before a REQ could go out, or the rest of a history reply cut earlier
    /// kept coming in, before the request or ahead of its answer.
    Busy,
}

/// A relay's answer for every event of one second.
#[derive(Debug)]
pub enum SecondReply {
    /// Every event the relay holds for the second: its NIP-77 id set, all
    /// fetched.
    Complete(Vec<Event>),
    /// The relay cannot prove the second: it has no NIP-77, or its id set
    /// for the second reaches the per-second limit. Only the relay's own
    /// capability or the size of the set it holds says so; asking again
    /// stops on the same second.
    Unproven,
    /// The relay answered without proving the second this time: it listed
    /// an id and did not return it (an event deleted or expired in between,
    /// or one it will not serve), its NIP-77 exchange broke off on a
    /// malformed message, or a one-id fetch was cut (duplicate frames count
    /// against the reply budget). A later attempt may prove it.
    Inconclusive,
    /// A fetch of its ids ran out of time while the relay was still sending, or
    /// the call cut it with others already complete: the second's events that
    /// came, at least one.
    Partial(Vec<Event>),
    Closed(ClosedReason),
    Unreachable(UnreachableKind),
    /// Not the relay's silence: local finite-request queue capacity stayed full
    /// before a REQ could go out, or the rest of a history reply cut earlier
    /// kept coming in, before the request or ahead of its answer.
    Busy,
}

/// One relay, as a sweep sees it. Implementations issue one filter per REQ,
/// close it after EOSE, and keep their connections behind the dial-safety
/// chokepoint (`RelaySafetyPolicy`).
#[async_trait]
pub trait SweepRelay: Send + Sync {
    fn caps(&self) -> RelayCaps;

    async fn fetch_slice(&self, query: SliceQuery) -> SliceReply;

    /// Like [`Self::fetch_slice`], applying `budget` to every internal relay
    /// request (including a remembered-page probe and any follow-up retry).
    /// Relays that issue at most one request per call may inherit the default,
    /// which clamps `query.limit` to `budget.max_events` and delegates to
    /// [`Self::fetch_slice`].
    async fn fetch_slice_with_budget(
        &self,
        mut query: SliceQuery,
        budget: SliceBudget,
    ) -> SliceReply {
        if budget.max_events == 0 || budget.max_bytes == 0 {
            return SliceReply::Answered {
                events: Vec::new(),
                received: 0,
                more: true,
            };
        }
        let cap = u32::try_from(budget.max_events).unwrap_or(u32::MAX);
        let effective = query.limit.map_or(cap, |limit| limit.min(cap));
        let clamped = Some(effective) != query.limit;
        query.limit = Some(effective);
        match self.fetch_slice(query).await {
            SliceReply::Answered {
                events,
                received,
                more: _,
            } if clamped && received.max(events.len()) >= effective as usize => {
                SliceReply::Answered {
                    events,
                    received,
                    more: true,
                }
            }
            reply => reply,
        }
    }

    /// Whether this relay supports multi-`#h` batched group slice queries
    /// ([`Self::fetch_group_batch_slice`]). Single-route implementations
    /// inherit `false` and fall back cleanly to per-route [`Self::fetch_slice`].
    fn supports_group_batch_slice(&self) -> bool {
        false
    }

    /// Fetch one shared `[since, until]` slice across multiple group routes
    /// (`#h: [h1, h2, ...]`) in a single REQ. Returns `None` when unsupported.
    async fn fetch_group_batch_slice(&self, _query: GroupBatchSliceQuery) -> Option<SliceReply> {
        None
    }

    /// Every event of `route` at `second`, for a second holding more events
    /// than one reply can.
    async fn fetch_second(&self, route: SweepRoute, second: u64, cap: Option<u32>) -> SecondReply;

    /// Event JSON bytes the relay sent since the last call, whether a reply
    /// kept them or not: duplicates, a reply a budget cut short, the chunks
    /// of a second that failed and an interrupted request included. Zero for
    /// a relay that does not meter what it reads; a caller budgeting bytes
    /// then counts the events it gets.
    fn take_fetched_bytes(&self) -> u64 {
        0
    }

    /// EVENT frames read for slice queries since the last call across every
    /// internal request (including a remembered-page probe discarded before a
    /// retry). Zero for a relay that does not meter slice events separately;
    /// callers then count the events returned in the reply.
    fn take_fetched_events(&self) -> u64 {
        0
    }

    /// End the request in flight early, and every later one at once, so it
    /// returns and meters what it read instead of being dropped. `true` when
    /// the relay can: a sweep cut by its deadline or cancellation then waits
    /// up to [`INTERRUPT_GRACE`] for the request before dropping it. The
    /// default, `false`, has the request dropped at once.
    fn interrupt(&self) -> bool {
        false
    }
}

/// How long a cut request whose relay can end it ([`SweepRelay::interrupt`])
/// has to return before it is dropped anyway.
pub const INTERRUPT_GRACE: Duration = Duration::from_secs(1);

/// How a covered slice was proven complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceProof {
    /// Fewer events than the relay's NIP-11 `max_limit`.
    BelowCap { received: u32, cap: u32 },
    /// The relay publishes no cap; fewer events than a full reply it sent.
    BelowObserved { received: u32, observed: u32 },
    /// One second, through its NIP-77 id set.
    Negentropy,
}

/// Decide whether an answered slice reply of `received` raw EVENT frames
/// proves completeness under `caps` and `observed_cap`.
pub fn slice_count_proof(
    caps: RelayCaps,
    observed_cap: Option<u32>,
    received: u32,
    more: bool,
) -> Option<SliceProof> {
    if more {
        return None;
    }
    if let Some(cap) = caps.max_limit {
        return (received < cap).then_some(SliceProof::BelowCap { received, cap });
    }
    if received == 0 {
        return Some(SliceProof::BelowObserved {
            received,
            observed: 0,
        });
    }
    match observed_cap {
        Some(observed) if received < observed => {
            Some(SliceProof::BelowObserved { received, observed })
        }
        _ => None,
    }
}

/// A slice this relay has proven complete for the sweep's route. With the
/// caller's (route, relay) it is one coverage-ledger row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoveredSlice {
    pub since: u64,
    pub until: u64,
    pub proof: SliceProof,
    /// Events handed to the sink for this slice.
    pub events: u32,
}

/// Where a sweep stands, kept by the caller between calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SweepCursor {
    /// The first second not yet covered.
    pub next_since: u64,
    /// The slice width to try next, in seconds.
    pub delta: u64,
    /// Largest full reply seen from a relay with no published cap.
    pub observed_cap: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepStoreError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepSinkError;

/// Durable cursor for one (route, relay, range). A sweep saves only after the
/// sink admitted the slice the cursor passes.
#[async_trait]
pub trait SweepCursorStore: Send + Sync {
    async fn load(&self) -> Result<Option<SweepCursor>, SweepStoreError>;
    async fn save(&self, cursor: SweepCursor) -> Result<(), SweepStoreError>;
}

/// Receives each covered slice's events, oldest first (`created_at`, then id),
/// before the cursor passes them. A process that dies between the two fetches
/// that one slice again, so admission must tolerate a repeat.
#[async_trait]
pub trait SweepSink: Send {
    async fn admit(
        &mut self,
        slice: CoveredSlice,
        events: Vec<Event>,
    ) -> Result<(), SweepSinkError>;

    /// The events, oldest first, of a reply that ran out of time in `range`, or
    /// that the end of the call cut after a whole wait.
    /// They prove nothing about it: the range stays owed and is asked for
    /// again. The default drops them.
    async fn admit_partial(
        &mut self,
        _range: SweepRange,
        _events: Vec<Event>,
    ) -> Result<(), SweepSinkError> {
        Ok(())
    }
}

/// The most one partial reply narrows a request, so a single early cut cannot
/// shrink it to one second.
const MAX_NARROWING: u64 = 32;

/// How many seconds to ask for after a request for `range` ran out of time
/// having delivered `events`: those the older half of them span, so about half
/// of what one wait carries where events come as densely as there. The next
/// request starts at that end, and a few scattered events after a burst do not
/// hide it. At most half of `range`, at least 1/32 and never under one second.
pub fn narrowed_width(range: SweepRange, events: &[Event]) -> u64 {
    let width = range.until.saturating_sub(range.since).saturating_add(1);
    let mut times: Vec<u64> = events
        .iter()
        .map(|event| event.created_at.as_secs())
        .collect();
    times.sort_unstable();
    let older_half = times
        .get(times.len() / 2)
        .map_or(width, |median| median - times[0]);
    narrowed(width, older_half)
}

/// `carried` seconds, as the next width after a request `width` wide.
pub(crate) fn narrowed(width: u64, carried: u64) -> u64 {
    carried.clamp(width / MAX_NARROWING, width / 2).max(1)
}

/// Tunables. The defaults suit strfry and wok as deployed.
#[derive(Clone, Copy, Debug)]
pub struct SweepPolicy {
    /// Δ for a sweep with no stored cursor.
    pub initial_delta: u64,
    pub max_delta: u64,
    /// A reply under `cap / grow_below` events doubles Δ.
    pub grow_below: u32,
    /// An answer with events that took this long doubles nothing: twice as
    /// many would take about one whole wait for the relay (mdk#5118). Half the
    /// request timeout.
    pub slow_answer: Duration,
    /// `limit` to request from a relay that publishes no cap.
    pub unknown_cap_limit: u32,
    /// Least time between two REQs. wok's marmot preset allows 50 REQ/s per
    /// connection, which the sweep shares with live subscriptions.
    pub min_request_interval: Duration,
    /// First wait after a `rate-limited:` CLOSED; doubles per repeat.
    pub rate_limit_backoff: Duration,
    pub max_rate_limit_backoff: Duration,
    /// Consecutive rate-limited answers before the call gives the relay up.
    pub max_rate_limit_waits: u32,
    /// Waited retries of a `blocked:` CLOSED before it counts as a refusal.
    /// wok blocks transient conditions too (too many concurrent REQs).
    pub blocked_retries: u32,
}

impl Default for SweepPolicy {
    fn default() -> Self {
        Self {
            initial_delta: 24 * 60 * 60,
            max_delta: 32 * 24 * 60 * 60,
            grow_below: 4,
            slow_answer: Duration::from_millis(2_500),
            unknown_cap_limit: 500,
            min_request_interval: Duration::from_millis(100),
            rate_limit_backoff: Duration::from_secs(1),
            max_rate_limit_backoff: Duration::from_secs(30),
            max_rate_limit_waits: 8,
            blocked_retries: 2,
        }
    }
}

/// One call's work.
#[derive(Clone, Copy, Debug)]
pub struct SweepRequest {
    pub route: SweepRoute,
    pub range: SweepRange,
    /// The call's time budget. Reaching it is a pause, not a failure.
    pub deadline: Option<Instant>,
    pub policy: SweepPolicy,
}

/// Why a call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepEnd {
    /// The cursor passed the range's end.
    Finished,
    /// The call's deadline came first.
    DeadlineReached,
    Cancelled,
    /// A saturated second this relay could not prove.
    SaturatedSecond {
        second: u64,
    },
    /// A saturated second the relay answered inconclusively
    /// ([`SecondReply::Inconclusive`]). Not proven, though a later attempt
    /// may prove it.
    InconclusiveSecond {
        second: u64,
    },
    /// The relay kept refusing with `rate-limited:`.
    RateLimited,
    Refused(ClosedReason),
    Unreachable(UnreachableKind),
    /// A reply ran out of its own time while its events were still arriving.
    /// The cursor's width is narrower for the next call, unless it is one
    /// second. One the call cut keeps its events and narrows alike, and ends
    /// as [`Self::DeadlineReached`] or [`Self::Cancelled`].
    PartialReply,
    /// Local finite-request queue capacity stayed full before a REQ could go
    /// out, or the rest of a history reply cut earlier kept coming in, before
    /// the request or ahead of its answer; neither the relay's nor the route's
    /// fault.
    LocalBusy,
    SinkFailed,
    StoreFailed,
}

impl SweepEnd {
    fn label(self) -> &'static str {
        match self {
            Self::Finished => "finished",
            Self::DeadlineReached => "deadline",
            Self::Cancelled => "cancelled",
            Self::SaturatedSecond { .. } => "saturated_second",
            Self::InconclusiveSecond { .. } => "inconclusive_second",
            Self::RateLimited => "rate_limited",
            Self::Refused(_) => "refused",
            Self::Unreachable(_) => "unreachable",
            Self::PartialReply => "partial_reply",
            Self::LocalBusy => "local_busy",
            Self::SinkFailed => "sink_failed",
            Self::StoreFailed => "store_failed",
        }
    }
}

/// The issue's outcome table, one meaning each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepOutcomeKind {
    /// The cursor advanced (a cut mid-sweep included): reset backoff.
    Advanced,
    /// Caller cancellation after the cursor advanced.
    CancelledWithProgress,
    /// The relay answered and nothing was covered: spends the route's
    /// no-progress budget.
    AnsweredNoProgress,
    /// Unreachable or timed out before answering: relay health, not the route.
    RelayUnreachable,
    /// Refused (rate limiting that never cleared included): try other relays.
    Refused,
    /// Cancelled before anything was covered.
    Cancelled,
    /// The call's deadline came before the relay answered anything: neither
    /// the route's nor the relay's fault, so charge nothing.
    Unanswered,
    /// The range was already covered.
    NothingOwed,
    /// Local admission or cursor storage failed.
    LocalFailure,
}

/// Aggregate counts for one call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepStats {
    pub requests: u32,
    pub halvings: u32,
    pub growths: u32,
    pub rate_limited_waits: u32,
    pub blocked_waits: u32,
    pub saturated_seconds: u32,
    /// Answers the relay gave (slice replies and saturated-second replies). A
    /// request the call itself cut is not one.
    pub answers: u32,
    /// Replies cut while their events were still arriving, by their own time or
    /// by the end of the call: at most one, the call's last.
    pub partial_replies: u32,
    pub events: u64,
}

#[derive(Clone, Debug)]
pub struct SweepReport {
    /// Slices covered by this call, oldest first and contiguous.
    pub covered: Vec<CoveredSlice>,
    pub end: SweepEnd,
    /// The cursor as the call left it; `None` once the range is covered.
    pub cursor: Option<SweepCursor>,
    pub stats: SweepStats,
}

impl SweepReport {
    pub fn outcome(&self) -> SweepOutcomeKind {
        let progressed = !self.covered.is_empty();
        match self.end {
            SweepEnd::SinkFailed | SweepEnd::StoreFailed => SweepOutcomeKind::LocalFailure,
            SweepEnd::Cancelled if progressed => SweepOutcomeKind::CancelledWithProgress,
            _ if progressed => SweepOutcomeKind::Advanced,
            SweepEnd::Finished => SweepOutcomeKind::NothingOwed,
            SweepEnd::Cancelled => SweepOutcomeKind::Cancelled,
            SweepEnd::Unreachable(_) => SweepOutcomeKind::RelayUnreachable,
            SweepEnd::Refused(_) | SweepEnd::RateLimited => SweepOutcomeKind::Refused,
            SweepEnd::LocalBusy => SweepOutcomeKind::Unanswered,
            SweepEnd::DeadlineReached if self.stats.answers == 0 => SweepOutcomeKind::Unanswered,
            SweepEnd::DeadlineReached
            | SweepEnd::PartialReply
            | SweepEnd::SaturatedSecond { .. }
            | SweepEnd::InconclusiveSecond { .. } => SweepOutcomeKind::AnsweredNoProgress,
        }
    }
}

/// Why a wait or a request stopped early.
pub(crate) enum Interrupt {
    Cancelled,
    Deadline,
    RateLimited,
    Refused(ClosedReason),
}

/// A request that never answered: the call cut it, or never sent it.
pub(crate) struct Cut {
    pub(crate) by: Interrupt,
    /// The events of its partial reply, to keep though they prove nothing and
    /// are no answer: whoever cut the request, not the relay, ended it.
    pub(crate) events: Vec<Event>,
}

impl From<Interrupt> for Cut {
    fn from(by: Interrupt) -> Self {
        Self {
            by,
            events: Vec::new(),
        }
    }
}

/// Run one relay request under a call's cancellation and deadline. A request
/// either cuts is interrupted rather than dropped when its relay can end it
/// (`interrupt` returns `true`): it then has [`INTERRUPT_GRACE`] to return,
/// so the relay meters the reply it was reading, and is dropped after that,
/// which closes its REQ. Of a cut request's reply only its `partial` events
/// are kept: the request had a whole wait and they were still arriving
/// (mdk#5118).
async fn ask_until_cut<T>(
    request: impl Future<Output = T>,
    cancel: &CancellationToken,
    deadline: Option<Instant>,
    interrupt: impl FnOnce() -> bool,
    partial: impl FnOnce(T) -> Vec<Event>,
) -> Result<T, Cut> {
    let mut request = std::pin::pin!(request);
    let by = tokio::select! {
        biased;
        () = cancel.cancelled() => Interrupt::Cancelled,
        () = sleep_until_deadline(deadline) => Interrupt::Deadline,
        reply = &mut request => return Ok(reply),
    };
    let mut cut = Cut::from(by);
    if interrupt()
        && let Ok(reply) = tokio::time::timeout(INTERRUPT_GRACE, request).await
    {
        cut.events = partial(reply);
    }
    Err(cut)
}

impl From<Interrupt> for SweepEnd {
    fn from(interrupt: Interrupt) -> Self {
        match interrupt {
            Interrupt::Cancelled => Self::Cancelled,
            Interrupt::Deadline => Self::DeadlineReached,
            Interrupt::Refused(reason) => Self::Refused(reason),
            Interrupt::RateLimited => Self::RateLimited,
        }
    }
}

pub(crate) struct RequestPacer<'a> {
    cancel: &'a CancellationToken,
    deadline: Option<Instant>,
    policy: &'a SweepPolicy,
    last_request: Option<Instant>,
    rate_limited_in_a_row: u32,
    blocked_in_a_row: u32,
    rate_limit_wait_until: Option<Instant>,
}

impl<'a> RequestPacer<'a> {
    pub(crate) fn new(
        cancel: &'a CancellationToken,
        deadline: Option<Instant>,
        policy: &'a SweepPolicy,
    ) -> Self {
        Self {
            cancel,
            deadline,
            policy,
            last_request: None,
            rate_limited_in_a_row: 0,
            blocked_in_a_row: 0,
            rate_limit_wait_until: None,
        }
    }

    pub(crate) fn check(&self) -> Result<(), Interrupt> {
        if self.cancel.is_cancelled() {
            return Err(Interrupt::Cancelled);
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(Interrupt::Deadline);
        }
        Ok(())
    }

    pub(crate) fn rate_limited(&self) -> bool {
        self.rate_limited_in_a_row > 0
    }

    pub(crate) fn rate_limit_wait_until(&self) -> Option<Instant> {
        self.rate_limit_wait_until
            .filter(|&until| until > Instant::now())
    }

    pub(crate) fn answered(&mut self, answers: &mut u32) {
        *answers += 1;
        self.sending();
    }

    /// The relay sends events: it refuses nothing now.
    fn sending(&mut self) {
        self.rate_limited_in_a_row = 0;
        self.blocked_in_a_row = 0;
        self.rate_limit_wait_until = None;
    }

    pub(crate) async fn refused(
        &mut self,
        reason: ClosedReason,
        rate_limited_waits: &mut u32,
        blocked_waits: &mut u32,
    ) -> Result<(), Interrupt> {
        let policy = self.policy;
        let wait = match reason.0 {
            Some(TransportEndpointRejectionCategory::RateLimited) => {
                let wait = policy
                    .rate_limit_backoff
                    .saturating_mul(1 << self.rate_limited_in_a_row.min(16))
                    .min(policy.max_rate_limit_backoff);
                let at = Instant::now() + wait;
                self.rate_limit_wait_until = Some(at);
                if self.rate_limited_in_a_row >= policy.max_rate_limit_waits {
                    return Err(Interrupt::RateLimited);
                }
                self.rate_limited_in_a_row += 1;
                *rate_limited_waits += 1;
                self.wait_until(at).await?;
                self.rate_limit_wait_until = None;
                return Ok(());
            }
            Some(TransportEndpointRejectionCategory::Blocked)
                if self.blocked_in_a_row < policy.blocked_retries =>
            {
                self.blocked_in_a_row += 1;
                *blocked_waits += 1;
                policy.rate_limit_backoff.min(policy.max_rate_limit_backoff)
            }
            _ => return Err(Interrupt::Refused(reason)),
        };
        self.wait_until(Instant::now() + wait).await
    }

    pub(crate) async fn ask<T>(
        &mut self,
        requests: &mut u32,
        request: impl Future<Output = T>,
        interrupt: impl FnOnce() -> bool,
        partial: impl FnOnce(T) -> Vec<Event>,
    ) -> Result<T, Cut> {
        if let Some(last) = self.last_request {
            self.wait_until(last + self.policy.min_request_interval)
                .await?;
        }
        self.last_request = Some(Instant::now());
        *requests += 1;
        let asked = ask_until_cut(request, self.cancel, self.deadline, interrupt, partial).await;
        if asked.as_ref().is_err_and(|cut| !cut.events.is_empty()) {
            self.sending();
        }
        asked
    }

    async fn wait_until(&self, at: Instant) -> Result<(), Interrupt> {
        if self.deadline.is_some_and(|deadline| at >= deadline) {
            // The wait would outlast the call: pause now rather than later.
            return Err(Interrupt::Deadline);
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(Interrupt::Cancelled),
            () = tokio::time::sleep_until(at) => Ok(()),
        }
    }
}

struct Sweep<'a, R: ?Sized, K: ?Sized, C: ?Sized> {
    request: SweepRequest,
    relay: &'a R,
    sink: &'a mut K,
    store: &'a C,
    pacer: RequestPacer<'a>,
    caps: RelayCaps,
    cursor: SweepCursor,
    covered: Vec<CoveredSlice>,
    stats: SweepStats,
    timestamp_split_attempted: Option<u64>,
}

/// Run one sweep call: cover what it can of `request.range` on `relay`,
/// starting at the stored cursor.
pub async fn run_sweep<R, K, C>(
    request: SweepRequest,
    relay: &R,
    sink: &mut K,
    store: &C,
    cancel: &CancellationToken,
) -> SweepReport
where
    R: SweepRelay + ?Sized,
    K: SweepSink + ?Sized,
    C: SweepCursorStore + ?Sized,
{
    let fresh = SweepCursor {
        next_since: request.range.since,
        delta: request.policy.initial_delta.max(1),
        observed_cap: None,
    };
    let (cursor, loaded) = match store.load().await {
        Ok(Some(mut cursor)) => {
            cursor.next_since = cursor.next_since.max(request.range.since);
            cursor.delta = cursor.delta.clamp(1, request.policy.max_delta.max(1));
            (cursor, true)
        }
        Ok(None) => (fresh, false),
        Err(SweepStoreError) => {
            return finish(
                request,
                Vec::new(),
                SweepEnd::StoreFailed,
                None,
                SweepStats::default(),
            );
        }
    };
    let mut sweep = Sweep {
        request,
        relay,
        sink,
        store,
        pacer: RequestPacer::new(cancel, request.deadline, &request.policy),
        caps: relay.caps(),
        cursor,
        covered: Vec::new(),
        stats: SweepStats::default(),
        timestamp_split_attempted: None,
    };
    let end = if loaded && sweep.cursor.next_since > request.range.until {
        SweepEnd::Finished
    } else {
        sweep.run().await
    };
    let cursor = (end != SweepEnd::Finished).then_some(sweep.cursor);
    finish(request, sweep.covered, end, cursor, sweep.stats)
}

fn finish(
    request: SweepRequest,
    covered: Vec<CoveredSlice>,
    end: SweepEnd,
    cursor: Option<SweepCursor>,
    stats: SweepStats,
) -> SweepReport {
    let report = SweepReport {
        covered,
        end,
        cursor,
        stats,
    };
    tracing::debug!(
        target: "transport_nostr_adapter::sweep",
        method = "run_sweep",
        end = end.label(),
        outcome = ?report.outcome(),
        refusal = match end {
            SweepEnd::Refused(reason) => reason.label(),
            SweepEnd::Unreachable(kind) => kind.as_str(),
            _ => "none",
        },
        slices = report.covered.len(),
        range_seconds = request.range.until.saturating_sub(request.range.since),
        requests = stats.requests,
        halvings = stats.halvings,
        growths = stats.growths,
        rate_limited_waits = stats.rate_limited_waits,
        blocked_waits = stats.blocked_waits,
        saturated_seconds = stats.saturated_seconds,
        answers = stats.answers,
        partial_replies = stats.partial_replies,
        events = stats.events,
    );
    report
}

impl<R, K, C> Sweep<'_, R, K, C>
where
    R: SweepRelay + ?Sized,
    K: SweepSink + ?Sized,
    C: SweepCursorStore + ?Sized,
{
    async fn run(&mut self) -> SweepEnd {
        let range = self.request.range;
        loop {
            let since = self.cursor.next_since;
            if since > range.until {
                return SweepEnd::Finished;
            }
            if let Err(interrupt) = self.pacer.check() {
                return interrupt.into();
            }
            let until = since.saturating_add(self.cursor.delta - 1).min(range.until);
            let query = SliceQuery {
                route: self.request.route,
                since,
                until,
                limit: Some(self.request_limit()),
            };
            let asked = Instant::now();
            let reply = match self
                .ask(self.relay.fetch_slice(query), |reply| match reply {
                    SliceReply::Partial(events) => events,
                    _ => Vec::new(),
                })
                .await
            {
                Ok(reply) => reply,
                Err(cut) => return self.cut(SweepRange { since, until }, cut).await,
            };
            let step = match reply {
                SliceReply::Closed(reason) => match self.refused(reason).await {
                    Ok(()) => continue,
                    Err(end) => return end,
                },
                SliceReply::Unreachable(kind) => return SweepEnd::Unreachable(kind),
                SliceReply::Partial(events) => {
                    self.pacer.answered(&mut self.stats.answers);
                    return self
                        .partial_reply(SweepRange { since, until }, events, SweepEnd::PartialReply)
                        .await;
                }
                SliceReply::Busy => return SweepEnd::LocalBusy,
                SliceReply::Answered {
                    events,
                    received,
                    more,
                } => {
                    self.pacer.answered(&mut self.stats.answers);
                    let slow = asked.elapsed() >= self.request.policy.slow_answer;
                    self.slice_answered(since, until, events, received, more, slow)
                        .await
                }
            };
            if let Some(end) = step {
                return end;
            }
        }
    }

    /// Handle one answered slice; `Some` ends the call.
    async fn slice_answered(
        &mut self,
        since: u64,
        until: u64,
        events: Vec<Event>,
        received: usize,
        more: bool,
        slow: bool,
    ) -> Option<SweepEnd> {
        let received = u32::try_from(received.max(events.len())).unwrap_or(u32::MAX);
        let proof = if more {
            None
        } else {
            self.count_proof(received)
        };
        let Some(proof) = proof else {
            if since == until {
                return self.saturated_second(since).await;
            }
            self.stats.halvings += 1;
            // On an unproven single-event slice without a `more` hint, probe
            // directly before the event's timestamp (or the event's own second
            // when it sits at `since`) once per `since` before falling back to
            // binary halving. Sparse 1-event slices skip O(log Δ) blind
            // halvings while an adversarial cap=1 relay still converges in
            // O(log Δ) without ever assuming an unobserved cap.
            let guided = if !more
                && received == 1
                && events.len() == 1
                && self.timestamp_split_attempted != Some(since)
            {
                let at = events[0].created_at.as_secs();
                (at >= since && at <= until).then(|| {
                    self.timestamp_split_attempted = Some(since);
                    at.saturating_sub(since).max(1)
                })
            } else {
                None
            };
            self.cursor.delta = guided.unwrap_or_else(|| (until - since).div_ceil(2).max(1));
            return self.save().await.err();
        };
        if self.grows(received) && (received == 0 || !slow) {
            let grown = self
                .cursor
                .delta
                .saturating_mul(2)
                .min(self.request.policy.max_delta.max(1));
            if grown > self.cursor.delta {
                self.stats.growths += 1;
                self.cursor.delta = grown;
            }
        }
        self.cover(since, until, proof, events).await
    }

    /// End the call as what cut its request says, with that request's partial
    /// reply kept.
    async fn cut(&mut self, range: SweepRange, cut: Cut) -> SweepEnd {
        let end = cut.by.into();
        if cut.events.is_empty() {
            return end;
        }
        self.partial_reply(range, cut.events, end).await
    }

    /// Keep what a reply that ran out of time delivered, ask for less next time
    /// and end the call with `end`. This call asks no more: its deadline would
    /// cut the next request too, behind the rest of this reply.
    async fn partial_reply(
        &mut self,
        range: SweepRange,
        events: Vec<Event>,
        end: SweepEnd,
    ) -> SweepEnd {
        self.stats.partial_replies += 1;
        let width = narrowed_width(range, &events);
        let events = self.wanted(range, events);
        let kept = events.len() as u64;
        if !events.is_empty() && self.sink.admit_partial(range, events).await.is_err() {
            return SweepEnd::SinkFailed;
        }
        self.stats.events += kept;
        if width < self.cursor.delta {
            self.stats.halvings += 1;
            self.cursor.delta = width;
            if let Err(end) = self.save().await {
                return end;
            }
        }
        end
    }

    /// `events` of the sweep's route in `range`, oldest first, each once.
    fn wanted(&self, range: SweepRange, mut events: Vec<Event>) -> Vec<Event> {
        let route = self.request.route;
        events.retain(|event| {
            let at = event.created_at.as_secs();
            at >= range.since && at <= range.until && route.matches(event)
        });
        events.sort_by_key(|event| (event.created_at, event.id));
        events.dedup_by_key(|event| event.id);
        events
    }

    async fn saturated_second(&mut self, second: u64) -> Option<SweepEnd> {
        self.stats.saturated_seconds += 1;
        let range = SweepRange {
            since: second,
            until: second,
        };
        loop {
            let cap = self.caps.max_limit;
            let reply = match self
                .ask(
                    self.relay.fetch_second(self.request.route, second, cap),
                    |reply| match reply {
                        // Whole only after the cut: kept, and not proven.
                        SecondReply::Partial(events) | SecondReply::Complete(events) => events,
                        _ => Vec::new(),
                    },
                )
                .await
            {
                Ok(reply) => reply,
                Err(cut) => return Some(self.cut(range, cut).await),
            };
            return match reply {
                SecondReply::Complete(events) => {
                    self.pacer.answered(&mut self.stats.answers);
                    self.cover(second, second, SliceProof::Negentropy, events)
                        .await
                }
                SecondReply::Unproven => {
                    self.pacer.answered(&mut self.stats.answers);
                    Some(SweepEnd::SaturatedSecond { second })
                }
                SecondReply::Inconclusive => {
                    self.pacer.answered(&mut self.stats.answers);
                    Some(SweepEnd::InconclusiveSecond { second })
                }
                SecondReply::Partial(events) => {
                    self.pacer.answered(&mut self.stats.answers);
                    Some(
                        self.partial_reply(range, events, SweepEnd::PartialReply)
                            .await,
                    )
                }
                SecondReply::Closed(reason) => match self.refused(reason).await {
                    Ok(()) => continue,
                    Err(end) => Some(end),
                },
                SecondReply::Unreachable(kind) => Some(SweepEnd::Unreachable(kind)),
                SecondReply::Busy => Some(SweepEnd::LocalBusy),
            };
        }
    }

    /// Admit a proven slice, then move the cursor past it.
    async fn cover(
        &mut self,
        since: u64,
        until: u64,
        proof: SliceProof,
        events: Vec<Event>,
    ) -> Option<SweepEnd> {
        let events = self.wanted(SweepRange { since, until }, events);
        let slice = CoveredSlice {
            since,
            until,
            proof,
            events: u32::try_from(events.len()).unwrap_or(u32::MAX),
        };
        let admitted = events.len() as u64;
        if self.sink.admit(slice, events).await.is_err() {
            return Some(SweepEnd::SinkFailed);
        }
        self.stats.events += admitted;
        self.cursor.next_since = until.saturating_add(1);
        self.covered.push(slice);
        if let Err(end) = self.save().await {
            return Some(end);
        }
        if until >= self.request.range.until {
            return Some(SweepEnd::Finished);
        }
        None
    }

    fn count_proof(&mut self, received: u32) -> Option<SliceProof> {
        if let Some(proof) = slice_count_proof(self.caps, self.cursor.observed_cap, received, false)
        {
            return Some(proof);
        }
        // A relay with no published cap may have clamped this reply. It
        // proves only that the cap is at least this large.
        if self.caps.max_limit.is_none() {
            self.cursor.observed_cap = Some(
                self.cursor
                    .observed_cap
                    .map_or(received, |observed| observed.max(received)),
            );
        }
        None
    }

    fn grows(&self, received: u32) -> bool {
        let cap = self
            .caps
            .max_limit
            .or(self.cursor.observed_cap)
            .unwrap_or(0);
        u64::from(received) * u64::from(self.request.policy.grow_below.max(1)) < u64::from(cap)
            || received == 0
    }

    fn request_limit(&self) -> u32 {
        self.caps
            .max_limit
            .unwrap_or(self.request.policy.unknown_cap_limit)
    }

    async fn refused(&mut self, reason: ClosedReason) -> Result<(), SweepEnd> {
        self.pacer
            .refused(
                reason,
                &mut self.stats.rate_limited_waits,
                &mut self.stats.blocked_waits,
            )
            .await
            .map_err(Into::into)
    }

    async fn ask<T>(
        &mut self,
        request: impl Future<Output = T>,
        partial: impl FnOnce(T) -> Vec<Event>,
    ) -> Result<T, Cut> {
        let relay = self.relay;
        self.pacer
            .ask(
                &mut self.stats.requests,
                request,
                || relay.interrupt(),
                partial,
            )
            .await
    }

    async fn save(&mut self) -> Result<(), SweepEnd> {
        self.store
            .save(self.cursor)
            .await
            .map_err(|SweepStoreError| SweepEnd::StoreFailed)
    }
}

async fn sleep_until_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
pub(crate) mod model_events {
    use super::{Event, GROUP_MESSAGE_KIND, SweepRange};
    use nostr::prelude::{EventId, Keys, Kind, PublicKey, Signature, Tag, Timestamp};

    pub(crate) struct EventFactory {
        pubkey: PublicKey,
        next: u64,
    }

    impl EventFactory {
        pub(crate) fn new() -> Self {
            Self {
                pubkey: Keys::generate().public_key(),
                next: 0,
            }
        }

        pub(crate) fn event(&mut self, group: [u8; 32], created_at: u64) -> Event {
            self.next += 1;
            // Ids deliberately not in insertion order, so id order cannot stand
            // in for the relay's same-second order.
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&self.next.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
            id[8..16].copy_from_slice(&self.next.to_be_bytes());
            Event::new(
                EventId::from_byte_array(id),
                self.pubkey,
                Timestamp::from_secs(created_at),
                Kind::from(GROUP_MESSAGE_KIND),
                [Tag::parse(["h", &hex::encode(group)]).expect("h tag")],
                "",
                Signature::from_byte_array([1; 64]),
            )
        }
        pub(crate) fn spread(
            &mut self,
            group: [u8; 32],
            range: SweepRange,
            count: u64,
        ) -> Vec<Event> {
            let span = range.until - range.since + 1;
            (0..count)
                .map(|n| self.event(group, range.since + n * span / count))
                .collect()
        }
    }
}

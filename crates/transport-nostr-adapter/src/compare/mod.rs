//! NIP-77 comparison of a range on one relay, oldest first (#2660 phase 4).
//!
//! One call compares an inclusive `created_at` range of one route, or of
//! several groups at once ([`CompareScope`]), on one relay with the caller's
//! local set, a window at a time from the oldest end, and fetches each window's
//! difference by id:
//!
//! - A window's comparison names the ids the relay holds there that the local
//!   set lacks. A relay set that reaches the truncation limit
//!   ([`COMPARE_SET_LIMIT`]) may hide more, so it proves nothing and the
//!   window halves. So does one of exactly the relay's `max_limit`: relays that
//!   apply that limit to a comparison too do not say that they cut it. A window
//!   starts with at most half [`COMPARE_SET_LIMIT`] local items.
//! - A difference larger than what the call may still fetch narrows once
//!   proportionally to fit the budget; if differences are clustered and still
//!   exceed the budget, a small bounded timestamp probe fetches a sample of
//!   the already-named ids to jump directly to a fitting prefix, bounded by a
//!   hard narrowing cap so clustered ranges never binary-search thrash. If the
//!   cap is reached before any events are certified, the call fetches a
//!   bounded prefix of the already-returned ids directly, uncertified.
//! - Once every id a window named is fetched, its events go to the caller's
//!   [`CompareSink`] with the window certified: every event the relay holds in
//!   it is now held locally or among those events.
//! - When the call stops inside a window (its budget, its deadline, a relay
//!   that withholds an id it named, a refusal), what that window fetched still
//!   goes to the sink, uncertified. Ids carry no `created_at` until fetched, so
//!   the certified prefix ends below that window. The caller holds those events
//!   from then on, so the next call's comparison no longer names them: a large
//!   difference finishes over several calls, and nothing is fetched twice.
//! - A fetch by id that ran out of time while its events were still arriving
//!   ends the call that way too ([`CompareEnd::PartialReply`]), and
//!   [`CompareReport::next_width`] narrows to half of the share of the window
//!   the connection carried (mdk#5118). The same when the end of the call cut
//!   it after a whole wait, but the call ends as that says.
//!
//! The call schedules nothing and keeps no cursor. Its caller (the recovery
//! runner) passes the range still owed and what it holds there, and reads the
//! [`CompareReport`].

use std::borrow::Cow;
use std::collections::HashSet;

use async_trait::async_trait;
use nostr::prelude::{Event, EventId, Filter, Kind, SingleLetterTag, Timestamp};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::sweep::{
    ClosedReason, Cut, GIFT_WRAP_KIND, GROUP_MESSAGE_KIND, Interrupt, RelayCaps, RequestPacer,
    SweepPolicy, SweepRange, SweepRoute, SweepSinkError, UnreachableKind, narrowed,
};

#[cfg(test)]
mod tests;

/// The most items a relay's set for one window may hold and still prove it:
/// the storage inventory's ceiling, which relays apply too. A comparison asks
/// for one more, so a set that reaches the limit shows.
pub const COMPARE_SET_LIMIT: usize = 16_384;

/// Ids one fetch names when the relay publishes no NIP-11 cap.
pub const COMPARE_IDS_PER_REQUEST: usize = 500;

/// Hard per-call ceiling on narrowings caused by `missing.len() > events_left`
/// so clustered or bursty histories cannot trigger a binary-search storm.
const MAX_OVER_BUDGET_NARROWINGS: u32 = 4;

/// Maximum ids fetched in one timestamp-guidance probe when an over-budget
/// window persists after the first proportional narrow. Fits in one `fetch_ids`
/// request while keeping >95% of a normal quantum budget available to certify
/// the guided prefix.
const PROBE_MAX_IDS: usize = 64;

/// Maximum timestamp-guidance probes per call.
const MAX_PROBES_PER_CALL: u32 = 2;

/// Whose events one comparison covers: a group's or several groups' kind-445
/// events, by their 32-byte Nostr routing ids (`#h`), or an inbox's gift wraps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareScope<'a> {
    Groups(&'a [[u8; 32]]),
    /// By the recipient's 32-byte public key (`#p`).
    Inbox {
        pubkey: [u8; 32],
    },
}

impl<'a> From<&'a SweepRoute> for CompareScope<'a> {
    fn from(route: &'a SweepRoute) -> Self {
        match route {
            SweepRoute::Group { nostr_group_id } => {
                Self::Groups(std::slice::from_ref(nostr_group_id))
            }
            SweepRoute::Inbox { pubkey } => Self::Inbox { pubkey: *pubkey },
        }
    }
}

impl CompareScope<'_> {
    fn parts(&self) -> (u16, char, &[[u8; 32]]) {
        match self {
            Self::Groups(ids) => (GROUP_MESSAGE_KIND, 'h', ids),
            Self::Inbox { pubkey } => (GIFT_WRAP_KIND, 'p', std::slice::from_ref(pubkey)),
        }
    }

    /// The filter for its events from `since` through `until`.
    pub fn filter(&self, since: u64, until: u64) -> Filter {
        let (kind, tag, values) = self.parts();
        Filter::new()
            .kind(Kind::from(kind))
            .custom_tags(
                SingleLetterTag::from_char(tag).expect("a valid single-letter tag"),
                values.iter().map(hex::encode),
            )
            .since(Timestamp::from_secs(since))
            .until(Timestamp::from_secs(until))
    }

    /// Whether an event a relay returned belongs to it.
    pub fn matches(&self, event: &Event) -> bool {
        let (kind, tag, values) = self.parts();
        event.kind == Kind::from(kind)
            && event.tags.iter().any(|candidate| {
                let parts = candidate.as_slice();
                let mut value = [0; 32];
                parts.len() >= 2
                    && parts[0].chars().eq([tag])
                    && hex::decode_to_slice(&parts[1], &mut value).is_ok()
                    && values.contains(&value)
            })
    }
}

/// One event the caller already holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalItem {
    pub created_at: u64,
    pub id: EventId,
}

/// A relay's answer to one comparison.
#[derive(Debug)]
pub enum CompareReply {
    /// The relay compared its set for the window with the local one.
    Compared {
        /// Ids the relay holds that the local set lacks.
        missing: Vec<EventId>,
        /// Items in the relay's set, as far as the comparison's limit.
        relay_set: usize,
    },
    /// The relay refused the comparison (NEG-ERR, or its NEG cap).
    Closed(ClosedReason),
    /// The relay does not speak NIP-77, or broke its protocol.
    Unsupported,
    Unreachable(UnreachableKind),
    /// A history reply cut earlier was still coming in on the connection: the
    /// relay was not asked, or its answer could not get past it.
    Busy,
}

/// A relay's answer to one fetch by id.
#[derive(Debug)]
pub enum IdsReply {
    /// The relay reached EOSE: every event it sent.
    Answered(Vec<Event>),
    /// The request ran out of time while the relay was still sending: the
    /// valid events that came, at least one.
    Partial(Vec<Event>),
    Closed(ClosedReason),
    Unreachable(UnreachableKind),
    /// Local finite-request queue capacity stayed full, or a history reply cut
    /// earlier was still coming in: the silence was not the relay's.
    Busy,
}

/// One relay, as a comparison sees it. Implementations keep their connections
/// behind the dial-safety chokepoint (`RelaySafetyPolicy`).
#[async_trait]
pub trait CompareRelay: Send + Sync {
    fn caps(&self) -> RelayCaps;

    /// Wait while the relay is opening its connection, no longer than its
    /// request timeout. A comparison asks only a connected relay, so a caller
    /// that may start one before the socket opens waits here first. The
    /// default has nothing to wait for.
    async fn while_connecting(&self) {}

    /// A dry-run NIP-77 comparison of `scope`'s events in `window` with
    /// `local`, its filter limited to `limit`.
    async fn compare(
        &self,
        scope: CompareScope<'_>,
        window: SweepRange,
        local: &[LocalItem],
        limit: usize,
    ) -> CompareReply;

    /// One fetch of `ids` among `scope`'s events in `window`, closed at its
    /// EOSE.
    async fn fetch_ids(
        &self,
        scope: CompareScope<'_>,
        window: SweepRange,
        ids: &[EventId],
    ) -> IdsReply;

    /// Event JSON bytes the relay sent since the last call, as
    /// [`SweepRelay::take_fetched_bytes`](crate::sweep::SweepRelay) counts
    /// them. Zero for a relay that does not meter what it reads; the call then
    /// counts the events it gets.
    fn take_fetched_bytes(&self) -> u64 {
        0
    }

    /// End the request in flight early, and every later one at once, as
    /// [`SweepRelay::interrupt`](crate::sweep::SweepRelay) does. The default,
    /// `false`, has a cut request dropped at once.
    fn interrupt(&self) -> bool {
        false
    }
}

/// Receives each window's fetched events, oldest first (`created_at`, then
/// id). A process that dies before a window reaches its sink fetches that
/// window again, so the sink must tolerate a repeat.
#[async_trait]
pub trait CompareSink: Send {
    /// `certified`: every event the relay holds in `window` is held locally or
    /// among `events`. Otherwise the window stays unproven and `events` are
    /// only what it fetched there before the call stopped. `fetched_bytes`
    /// are the event wire bytes attributed to the admitted `events` in this
    /// batch; wire bytes from discarded, dropped, unsolicited, invalid,
    /// oversized, or interrupted frames are excluded from `CompareSink::admit`
    /// totals and reported through [`CompareReport::unadmitted_bytes`], so
    /// consumers sum sink `fetched_bytes` plus
    /// [`CompareReport::unadmitted_bytes`] for total wire bytes.
    async fn admit(
        &mut self,
        window: SweepRange,
        certified: bool,
        events: Vec<Event>,
        fetched_bytes: u64,
    ) -> Result<(), SweepSinkError>;
}

/// Tunables.
#[derive(Clone, Copy, Debug)]
pub struct ComparePolicy {
    /// See [`COMPARE_SET_LIMIT`].
    pub set_limit: usize,
    /// Ids one fetch names when the relay publishes no cap; otherwise its cap.
    pub ids_per_request: usize,
    /// The most events one call fetches, and the event bytes after which it
    /// asks for no more.
    pub max_events: usize,
    pub max_bytes: u64,
    /// The seconds the first comparison may span; the range bounds it. A
    /// caller passes [`CompareReport::next_width`] back after a call that
    /// ended in a partial reply.
    pub first_width: u64,
    /// Request pacing, refusal waits and what counts as a slow answer, as a
    /// sweep applies them; its other slicing fields are not read.
    pub pacing: SweepPolicy,
}

impl ComparePolicy {
    pub fn new(max_events: usize, max_bytes: u64) -> Self {
        Self {
            set_limit: COMPARE_SET_LIMIT,
            ids_per_request: COMPARE_IDS_PER_REQUEST,
            max_events,
            max_bytes,
            first_width: u64::MAX,
            pacing: SweepPolicy::default(),
        }
    }
}

/// One call's work.
#[derive(Clone, Copy, Debug)]
pub struct CompareRequest<'a> {
    pub scope: CompareScope<'a>,
    pub range: SweepRange,
    /// What the caller holds of `scope`, sorted by `created_at`. Items outside
    /// `range` are ignored.
    pub local: &'a [LocalItem],
    /// The call's time budget. Reaching it is a pause, not a failure.
    pub deadline: Option<Instant>,
    pub policy: ComparePolicy,
}

/// Why a call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareEnd {
    /// Every window of the range is certified.
    Finished,
    DeadlineReached,
    Cancelled,
    /// The call fetched as much as its policy allows.
    BudgetSpent,
    /// The relay named an id in a comparison and did not return it.
    Withheld,
    /// One second's relay set reached the truncation limit.
    SaturatedWindow {
        second: u64,
    },
    /// The relay kept refusing with `rate-limited:`.
    RateLimited,
    Refused(ClosedReason),
    /// The relay does not speak NIP-77.
    Unsupported,
    Unreachable(UnreachableKind),
    /// A fetch by id ran out of its own time while its events were still
    /// arriving. What came reached the sink, uncertified. So it does when the
    /// call cut the fetch, which ends as [`Self::DeadlineReached`] or
    /// [`Self::Cancelled`].
    PartialReply,
    /// Local finite-request queue capacity stayed full, or a history reply cut
    /// earlier was still coming in, before a request could be answered;
    /// neither the relay's nor the route's fault.
    LocalBusy,
    SinkFailed,
}

impl CompareEnd {
    pub fn label(self) -> &'static str {
        match self {
            Self::Finished => "finished",
            Self::DeadlineReached => "deadline",
            Self::Cancelled => "cancelled",
            Self::BudgetSpent => "budget_spent",
            Self::Withheld => "withheld",
            Self::SaturatedWindow { .. } => "saturated_window",
            Self::RateLimited => "rate_limited",
            Self::Refused(_) => "refused",
            Self::Unsupported => "unsupported",
            Self::Unreachable(_) => "unreachable",
            Self::PartialReply => "partial_reply",
            Self::LocalBusy => "local_busy",
            Self::SinkFailed => "sink_failed",
        }
    }
}

/// A window the call certified on its relay. With the caller's (route, relay)
/// it is one coverage-ledger row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertifiedWindow {
    pub since: u64,
    pub until: u64,
    /// Events fetched for it.
    pub events: u32,
}

/// Aggregate counts for one call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompareStats {
    pub requests: u32,
    pub comparisons: u32,
    pub narrowings: u32,
    pub fetches: u32,
    /// Answers the relay gave (comparisons and fetches). A request the call
    /// itself cut is not one.
    pub answers: u32,
    /// Fetches cut while their events were still arriving, by their own time or
    /// by the end of the call: at most one, the call's last.
    pub partial_replies: u32,
    pub rate_limited_waits: u32,
    pub blocked_waits: u32,
    /// Ids the relay named that the local set lacked.
    pub missing: u64,
    /// Events fetched and handed to the sink.
    pub events: u64,
}

#[derive(Clone, Debug)]
pub struct CompareReport {
    /// Windows certified by this call, oldest first and contiguous from the
    /// range's start.
    pub certified: Vec<CertifiedWindow>,
    pub end: CompareEnd,
    /// The relay's last reply was a `rate-limited:` refusal.
    pub rate_limited: bool,
    /// When the call ended with an unfinished `rate-limited:` backoff wait,
    /// the instant that backoff expires.
    pub rate_limit_wait_until: Option<Instant>,
    /// Event wire bytes the relay sent that no batch handed to the sink
    /// carried (including discarded, dropped, unsolicited, invalid, oversized,
    /// or interrupted frames, plus any pending bytes never flushed to a sink
    /// batch). Consumers sum sink `fetched_bytes` passed to
    /// [`CompareSink::admit`] plus `unadmitted_bytes` for total wire bytes.
    pub unadmitted_bytes: u64,
    /// The seconds the next call's first comparison should span
    /// ([`ComparePolicy::first_width`]): after a fetch cut by time, half of what
    /// the connection carried; otherwise as wide as this call had got to.
    pub next_width: u64,
    /// The width in seconds of the last window fetched by id, if any.
    pub last_fetch_width: Option<u64>,
    pub stats: CompareStats,
}

impl From<Interrupt> for CompareEnd {
    fn from(interrupt: Interrupt) -> Self {
        match interrupt {
            Interrupt::Cancelled => Self::Cancelled,
            Interrupt::Deadline => Self::DeadlineReached,
            Interrupt::Refused(reason) => Self::Refused(reason),
            Interrupt::RateLimited => Self::RateLimited,
        }
    }
}

/// An event fetched by a timestamp-guidance probe together with its attributed
/// share of that probe's wire bytes.
struct PrefetchedEvent {
    event: Event,
    bytes: u64,
}

struct Comparison<'a, R: ?Sized, K: ?Sized> {
    request: CompareRequest<'a>,
    relay: &'a R,
    sink: &'a mut K,
    pacer: RequestPacer<'a>,
    caps: RelayCaps,
    certified: Vec<CertifiedWindow>,
    stats: CompareStats,
    events_left: usize,
    bytes_left: u64,
    /// The seconds the next comparison may span.
    width: u64,
    /// The width in seconds of the last window fetched by id, if any.
    last_fetch_width: Option<u64>,
    /// Event bytes of kept events read since the last batch reached the sink,
    /// excluding wire bytes already attributed to [`Self::prefetched`] or
    /// dropped/unattributed wire frames.
    pending_bytes: u64,
    /// Wire bytes from dropped, unsolicited, invalid, oversized, or interrupted
    /// frames that belong to no admitted event. Counted against `bytes_left`
    /// and returned in [`CompareReport::unadmitted_bytes`] so account-wide wire
    /// accounting stays exact without inflating surviving admitted chats.
    unattributed_bytes: u64,
    /// Valid, scope-matching events fetched by timestamp-guidance probes and
    /// not yet admitted to the sink, each carrying its share of the probe's
    /// wire bytes. Included in `local` for subsequent comparisons, merged into
    /// certified batches whose windows contain them, and flushed uncertified
    /// on exit if any remain.
    prefetched: Vec<PrefetchedEvent>,
    prefetched_ids: HashSet<EventId>,
    prefetched_window: Option<SweepRange>,
    /// Events admitted inside certified windows during this call.
    certified_events: usize,
}

/// Run one comparison call: certify what it can of `request.range` on
/// `relay`, from the range's start.
pub async fn run_comparison<R, K>(
    request: CompareRequest<'_>,
    relay: &R,
    sink: &mut K,
    cancel: &CancellationToken,
) -> CompareReport
where
    R: CompareRelay + ?Sized,
    K: CompareSink + ?Sized,
{
    let mut call = Comparison {
        request,
        relay,
        sink,
        pacer: RequestPacer::new(cancel, request.deadline, &request.policy.pacing),
        caps: relay.caps(),
        certified: Vec::new(),
        stats: CompareStats::default(),
        events_left: request.policy.max_events,
        bytes_left: request.policy.max_bytes,
        width: request.policy.first_width.clamp(
            1,
            request
                .range
                .until
                .saturating_sub(request.range.since)
                .saturating_add(1),
        ),
        last_fetch_width: None,
        pending_bytes: 0,
        unattributed_bytes: 0,
        prefetched: Vec::new(),
        prefetched_ids: HashSet::new(),
        prefetched_window: None,
        certified_events: 0,
    };
    let mut end = call.run().await;
    if end != CompareEnd::SinkFailed {
        end = call.flush_prefetched(end).await;
    }
    // A fetch the deadline or a cancellation cut left what it read on the
    // relay's meter.
    call.read_unattributed_bytes();
    let prefetched_bytes: u64 = call
        .prefetched
        .iter()
        .map(|item| item.bytes)
        .fold(0u64, u64::saturating_add);
    let report = CompareReport {
        certified: call.certified,
        end,
        rate_limited: call.pacer.rate_limited(),
        rate_limit_wait_until: call.pacer.rate_limit_wait_until(),
        unadmitted_bytes: call
            .pending_bytes
            .saturating_add(prefetched_bytes)
            .saturating_add(call.unattributed_bytes),
        next_width: call.width,
        last_fetch_width: call.last_fetch_width,
        stats: call.stats,
    };
    tracing::debug!(
        target: "transport_nostr_adapter::compare",
        method = "run_comparison",
        end = end.label(),
        refusal = match end {
            CompareEnd::Refused(reason) => reason.label(),
            CompareEnd::Unreachable(kind) => kind.as_str(),
            _ => "none",
        },
        windows = report.certified.len(),
        range_seconds = request.range.until.saturating_sub(request.range.since),
        requests = report.stats.requests,
        comparisons = report.stats.comparisons,
        narrowings = report.stats.narrowings,
        fetches = report.stats.fetches,
        answers = report.stats.answers,
        partial_replies = report.stats.partial_replies,
        rate_limited_waits = report.stats.rate_limited_waits,
        blocked_waits = report.stats.blocked_waits,
        missing = report.stats.missing,
        events = report.stats.events,
    );
    report
}

impl<'a, R, K> Comparison<'a, R, K>
where
    R: CompareRelay + ?Sized,
    K: CompareSink + ?Sized,
{
    async fn run(&mut self) -> CompareEnd {
        if matches!(self.request.scope, CompareScope::Groups([])) {
            return CompareEnd::Finished;
        }
        let range = self.request.range;
        let set_limit = self.request.policy.set_limit.max(1);
        let mut since = range.since;
        let mut over_budget_narrowings: u32 = 0;
        let mut probes: u32 = 0;
        // Upper bound and remaining unfetched count from the last untruncated
        // over-budget comparison, so we can stop cleanly after certifying >=50%
        // of the budget without issuing one more doomed comparison.
        let mut known_unfetched: Option<(u64, usize)> = None;
        loop {
            if since > range.until {
                return CompareEnd::Finished;
            }
            if let Err(interrupt) = self.pacer.check() {
                return interrupt.into();
            }
            if self.events_left == 0 || self.bytes_left == 0 {
                return CompareEnd::BudgetSpent;
            }
            let window = SweepRange {
                since,
                until: self.window_until(since, self.width),
            };
            let local = self.local_for_window(window);
            let reply = match self
                .ask(
                    self.relay
                        .compare(self.request.scope, window, &local, set_limit + 1),
                    |_| Vec::new(),
                )
                .await
            {
                Ok(reply) => reply,
                Err(cut) => return cut.by.into(),
            };
            self.stats.comparisons += 1;
            let (mut missing, relay_set) = match reply {
                CompareReply::Compared { missing, relay_set } => (missing, relay_set),
                CompareReply::Closed(reason) => match self.refused(reason).await {
                    Ok(()) => continue,
                    Err(end) => return end,
                },
                CompareReply::Unsupported => return CompareEnd::Unsupported,
                CompareReply::Unreachable(kind) => return CompareEnd::Unreachable(kind),
                CompareReply::Busy => return CompareEnd::LocalBusy,
            };
            self.pacer.answered(&mut self.stats.answers);
            let span = window.until - window.since + 1;
            // A relay that applies its REQ limit here names exactly that many.
            let capped = self
                .caps
                .max_limit
                .is_some_and(|cap| cap > 0 && relay_set == cap as usize);
            if relay_set > set_limit || capped {
                // The set may hide items: it proves nothing.
                if span == 1 {
                    return CompareEnd::SaturatedWindow {
                        second: window.since,
                    };
                }
                self.stats.narrowings += 1;
                self.width = span / 2;
                continue;
            }
            missing.sort_unstable();
            missing.dedup();
            if !self.prefetched_ids.is_empty() {
                missing.retain(|id| !self.prefetched_ids.contains(id));
            }
            if missing.len() > self.events_left {
                known_unfetched = Some((window.until, missing.len()));
                // Already certified events and spent at least half the event
                // budget: avoid Zeno-style tail narrowings chasing small
                // remaining slices.
                if self.certified_events > 0
                    && self.events_left <= self.request.policy.max_events / 2
                {
                    return CompareEnd::BudgetSpent;
                }
                // One second cannot shrink. Stop narrowing wider windows at
                // the cap to avoid a binary search through clustered events.
                // Only a call that has certified no events yet takes part of
                // the difference. The next call no longer names what it took.
                if span == 1 || over_budget_narrowings >= MAX_OVER_BUDGET_NARROWINGS {
                    if self.certified_events > 0 {
                        return CompareEnd::BudgetSpent;
                    }
                    missing.truncate(self.events_left);
                    self.stats.missing += missing.len() as u64;
                    return self
                        .fetch(window, missing, false)
                        .await
                        .unwrap_or(CompareEnd::BudgetSpent);
                }
                self.stats.narrowings += 1;
                over_budget_narrowings += 1;
                if over_budget_narrowings == 1 || span <= 4 {
                    // First try a proportional narrow (fast path for roughly
                    // uniform distributions and tiny spans, no extra fetch).
                    let fits = u128::from(span) * self.events_left as u128 / missing.len() as u128;
                    self.width = u64::try_from(fits).unwrap_or(u64::MAX).min(span / 2).max(1);
                    continue;
                }
                // Still over budget after proportional narrowing: missing
                // events are clustered. Use timestamps from a small bounded
                // probe (or already-prefetched events inside `window`) to jump
                // directly to a fitting prefix.
                let mut sample_times = self.prefetched_times_in(window);
                let mut remaining_missing = missing.len();
                if sample_times.is_empty() && probes < MAX_PROBES_PER_CALL && self.events_left >= 4
                {
                    let probe_len = (self.events_left / 4)
                        .clamp(1, PROBE_MAX_IDS)
                        .min(self.ids_per_request())
                        .min((set_limit / 4).max(1))
                        .min(missing.len());
                    if let Err(end) = self.probe(window, &missing, probe_len).await {
                        return end;
                    }
                    probes += 1;
                    if let Some((_, left)) = &mut known_unfetched {
                        *left = left.saturating_sub(probe_len);
                    }
                    if self.events_left == 0 || self.bytes_left == 0 {
                        return CompareEnd::BudgetSpent;
                    }
                    remaining_missing = missing.len().saturating_sub(probe_len);
                    sample_times = self.prefetched_times_in(window);
                }
                if !sample_times.is_empty() {
                    let until =
                        guided_until(window, &sample_times, remaining_missing, self.events_left);
                    self.width = until - window.since + 1;
                } else {
                    let fits = u128::from(span) * self.events_left as u128 / missing.len() as u128;
                    self.width = u64::try_from(fits).unwrap_or(u64::MAX).min(span / 2).max(1);
                }
                continue;
            }
            let fetched_unfetched = missing.len();
            self.stats.missing += fetched_unfetched as u64;
            let asked = Instant::now();
            if let Some(end) = self.fetch(window, missing, true).await {
                return end;
            }
            let slow = asked.elapsed() >= self.request.policy.pacing.slow_answer;
            if let Some((_, left)) = &mut known_unfetched {
                *left = left.saturating_sub(fetched_unfetched);
            }
            let found = self
                .certified
                .last()
                .map_or(0, |certified| certified.events as usize);
            let Some(next) = window.until.checked_add(1) else {
                return CompareEnd::Finished;
            };
            since = next;
            if since <= range.until
                && self.certified_events > 0
                && self.events_left <= self.request.policy.max_events / 2
                && known_unfetched
                    .is_some_and(|(until, left)| since <= until && left > self.events_left)
            {
                return CompareEnd::BudgetSpent;
            }
            // Widen while the relay's sets and differences stay small and come
            // quickly.
            self.width = if !slow
                && found.saturating_mul(4) <= self.events_left
                && relay_set.saturating_mul(4) < set_limit
            {
                span.saturating_mul(2)
            } else {
                span
            };
        }
    }

    /// The window's last second: `width` from `since`, within the range, and
    /// holding at most half the set limit of local items.
    fn window_until(&self, since: u64, width: u64) -> u64 {
        let until = since
            .saturating_add(width.max(1) - 1)
            .min(self.request.range.until);
        let half = (self.request.policy.set_limit / 2).max(1);
        let local = self.request.local;
        let first = local.partition_point(|item| item.created_at < since);
        match local.get(first + half) {
            Some(item) if item.created_at <= until => item.created_at.saturating_sub(1).max(since),
            _ => until,
        }
    }

    fn local_in(&self, window: SweepRange) -> &'a [LocalItem] {
        let local = self.request.local;
        let first = local.partition_point(|item| item.created_at < window.since);
        let end = local.partition_point(|item| item.created_at <= window.until);
        &local[first..end.max(first)]
    }

    fn local_for_window(&self, window: SweepRange) -> Cow<'a, [LocalItem]> {
        let base = self.local_in(window);
        if self.prefetched.is_empty() {
            return Cow::Borrowed(base);
        }
        let mut extra = self
            .prefetched
            .iter()
            .filter_map(|item| {
                let at = item.event.created_at.as_secs();
                (window.since <= at && at <= window.until).then_some(LocalItem {
                    created_at: at,
                    id: item.event.id,
                })
            })
            .peekable();
        if extra.peek().is_none() {
            return Cow::Borrowed(base);
        }
        let mut merged = Vec::with_capacity(base.len() + self.prefetched.len());
        merged.extend_from_slice(base);
        merged.extend(extra);
        merged.sort_unstable();
        merged.dedup();
        Cow::Owned(merged)
    }

    fn prefetched_times_in(&self, window: SweepRange) -> Vec<u64> {
        let mut times = self
            .prefetched
            .iter()
            .filter_map(|item| {
                let at = item.event.created_at.as_secs();
                (window.since <= at && at <= window.until).then_some(at)
            })
            .collect::<Vec<_>>();
        times.sort_unstable();
        times
    }

    fn extract_prefetched_in(&mut self, window: SweepRange) -> (Vec<Event>, u64) {
        if self.prefetched.is_empty() {
            return (Vec::new(), 0);
        }
        let mut in_window = Vec::new();
        let mut bytes = 0u64;
        let mut remaining = Vec::with_capacity(self.prefetched.len());
        for item in std::mem::take(&mut self.prefetched) {
            let at = item.event.created_at.as_secs();
            if window.since <= at && at <= window.until {
                self.prefetched_ids.remove(&item.event.id);
                bytes = bytes.saturating_add(item.bytes);
                in_window.push(item.event);
            } else {
                remaining.push(item);
            }
        }
        self.prefetched = remaining;
        if self.prefetched.is_empty() {
            self.prefetched_window = None;
        }
        (in_window, bytes)
    }

    fn take_all_prefetched(&mut self) -> (Vec<Event>, u64) {
        self.prefetched_ids.clear();
        let mut events = Vec::with_capacity(self.prefetched.len());
        let mut bytes = 0u64;
        for item in std::mem::take(&mut self.prefetched) {
            bytes = bytes.saturating_add(item.bytes);
            events.push(item.event);
        }
        (events, bytes)
    }

    fn ids_per_request(&self) -> usize {
        self.caps
            .max_limit
            .map_or(self.request.policy.ids_per_request, |cap| cap as usize)
            .max(1)
    }

    /// Fetch `ids` in relay-cap chunks, filtering by `scope` and `window`.
    /// Returns all fetched events on completion, or the partial events plus
    /// the terminal stop reason on any interruption, refusal, withheld id, or
    /// byte-budget exhaustion.
    async fn fetch_chunks(
        &mut self,
        window: SweepRange,
        ids: &[EventId],
    ) -> Result<Vec<Event>, (Vec<Event>, CompareEnd)> {
        let scope = self.request.scope;
        let per_request = self.ids_per_request();
        let mut events: Vec<Event> = Vec::with_capacity(ids.len());
        let mut start = 0;
        while start < ids.len() {
            self.last_fetch_width = Some(window.until - window.since + 1);
            let chunk = &ids[start..(start + per_request).min(ids.len())];
            // `partial` is how a partial reply ends the call.
            let (reply, partial) = match self
                .ask(
                    self.relay.fetch_ids(scope, window, chunk),
                    |reply| match reply {
                        IdsReply::Partial(events) => events,
                        _ => Vec::new(),
                    },
                )
                .await
            {
                Ok(reply) => (reply, CompareEnd::PartialReply),
                Err(cut) if cut.events.is_empty() => {
                    if !events.is_empty() {
                        self.narrow_to_share(window, events.len(), ids.len());
                    }
                    return Err((events, cut.by.into()));
                }
                Err(cut) => (IdsReply::Partial(cut.events), cut.by.into()),
            };
            self.stats.fetches += 1;
            let (got, stop) = match reply {
                IdsReply::Answered(got) => (got, None),
                IdsReply::Partial(got) => (got, Some(partial)),
                IdsReply::Closed(reason) => {
                    self.read_unattributed_bytes();
                    match self.refused(reason).await {
                        Ok(()) => continue,
                        Err(end) => return Err((events, end)),
                    }
                }
                IdsReply::Unreachable(kind) => {
                    self.read_unattributed_bytes();
                    return Err((events, CompareEnd::Unreachable(kind)));
                }
                IdsReply::Busy => {
                    self.read_unattributed_bytes();
                    return Err((events, CompareEnd::LocalBusy));
                }
            };
            if stop.is_none_or(|end| end == CompareEnd::PartialReply) {
                self.pacer.answered(&mut self.stats.answers);
            }
            let raw_bytes = self.relay.take_fetched_bytes().max(event_bytes(&got));
            let asked = chunk.iter().copied().collect::<HashSet<_>>();
            let mut kept = got
                .into_iter()
                .filter(|event| {
                    let at = event.created_at.as_secs();
                    asked.contains(&event.id)
                        && at >= window.since
                        && at <= window.until
                        && scope.matches(event)
                })
                .collect::<Vec<_>>();
            kept.sort_by_key(|event| event.id);
            kept.dedup_by_key(|event| event.id);
            let kept_bytes = event_bytes(&kept).min(raw_bytes);
            let dropped_bytes = raw_bytes.saturating_sub(kept_bytes);
            self.pending_bytes = self.pending_bytes.saturating_add(kept_bytes);
            self.unattributed_bytes = self.unattributed_bytes.saturating_add(dropped_bytes);
            self.bytes_left = self.bytes_left.saturating_sub(raw_bytes);
            let short = kept.len() < chunk.len();
            self.events_left = self.events_left.saturating_sub(kept.len());
            events.extend(kept);
            if let Some(end) = stop {
                self.stats.partial_replies += 1;
                self.narrow_to_share(window, events.len(), ids.len());
                return Err((events, end));
            }
            start += chunk.len();
            if short {
                return Err((events, CompareEnd::Withheld));
            }
            if self.bytes_left == 0 && start < ids.len() {
                return Err((events, CompareEnd::BudgetSpent));
            }
        }
        Ok(events)
    }

    /// `kept` of the `asked` ids of `window` came before the time ran out. Ids
    /// come back in no time order, so that share of them is the share of the
    /// window the connection carries: span half of it next.
    fn narrow_to_share(&mut self, window: SweepRange, kept: usize, asked: usize) {
        let span = window.until - window.since + 1;
        let share = u128::from(span) * kept as u128 / asked.max(1) as u128;
        self.width = narrowed(span, u64::try_from(share / 2).unwrap_or(span));
    }

    /// Fetch a small strided sample of `missing` from `window` so their real
    /// `created_at` timestamps can guide the next narrowing jump without
    /// discarding or re-fetching any events.
    async fn probe(
        &mut self,
        window: SweepRange,
        missing: &[EventId],
        probe_len: usize,
    ) -> Result<(), CompareEnd> {
        let probe_ids: Vec<EventId> = (0..probe_len)
            .map(|index| missing[index * missing.len() / probe_len])
            .collect();
        self.stats.missing += probe_ids.len() as u64;
        let pending_before = self.pending_bytes;
        let fetched = match self.fetch_chunks(window, &probe_ids).await {
            Ok(events) => events,
            Err((events, end)) => {
                return Err(self.stop_with_prefetched(window, events, end).await);
            }
        };
        let probe_bytes = self.pending_bytes.saturating_sub(pending_before);
        self.pending_bytes = pending_before;
        let new_events: Vec<Event> = fetched
            .into_iter()
            .filter(|event| self.prefetched_ids.insert(event.id))
            .collect();
        if !new_events.is_empty() {
            // Keep the probe's wire bytes attached to its own events instead of
            // leaving them in `pending_bytes` where an earlier narrowed window
            // (possibly for a different group) would inherit them.
            self.prefetched_window = Some(match self.prefetched_window {
                Some(existing) => SweepRange {
                    since: existing.since.min(window.since),
                    until: existing.until.max(window.until),
                },
                None => window,
            });
            let weights: Vec<u64> = new_events
                .iter()
                .map(|event| event.as_json().len() as u64)
                .collect();
            let attributed =
                probe_bytes.min(weights.iter().copied().fold(0u64, u64::saturating_add));
            self.unattributed_bytes = self
                .unattributed_bytes
                .saturating_add(probe_bytes.saturating_sub(attributed));
            for (event, bytes) in new_events
                .into_iter()
                .zip(distribute_bytes(attributed, &weights))
            {
                self.prefetched.push(PrefetchedEvent { event, bytes });
            }
        } else {
            self.unattributed_bytes = self.unattributed_bytes.saturating_add(probe_bytes);
        }
        Ok(())
    }

    /// Fetch `ids` from `window` and hand what came back to the sink: with the
    /// window certified when `certify` and every id came back. `None` when the
    /// window was certified; otherwise how the call ends.
    async fn fetch(
        &mut self,
        window: SweepRange,
        ids: Vec<EventId>,
        certify: bool,
    ) -> Option<CompareEnd> {
        let mut events = match self.fetch_chunks(window, &ids).await {
            Ok(events) => events,
            Err((events, end)) => {
                return Some(self.stop_with_prefetched(window, events, end).await);
            }
        };
        if !certify {
            return Some(
                self.stop_with_prefetched(window, events, CompareEnd::BudgetSpent)
                    .await,
            );
        }
        let (prefetched, prefetched_bytes) = self.extract_prefetched_in(window);
        if !prefetched.is_empty() {
            events.extend(prefetched);
            events.sort_by_key(|event| event.id);
            events.dedup_by_key(|event| event.id);
        }
        let count = u32::try_from(events.len()).unwrap_or(u32::MAX);
        if !self.admit(window, true, events, prefetched_bytes).await {
            return Some(CompareEnd::SinkFailed);
        }
        self.certified_events = self.certified_events.saturating_add(count as usize);
        self.certified.push(CertifiedWindow {
            since: window.since,
            until: window.until,
            events: count,
        });
        None
    }

    /// End the call inside `window`, merging any unadmitted probe events into
    /// one uncertified batch under the bounding window.
    async fn stop_with_prefetched(
        &mut self,
        window: SweepRange,
        mut events: Vec<Event>,
        end: CompareEnd,
    ) -> CompareEnd {
        let admit_window = if let Some(prefetched_window) = self.prefetched_window.take() {
            SweepRange {
                since: window.since.min(prefetched_window.since),
                until: window.until.max(prefetched_window.until),
            }
        } else {
            window
        };
        let (prefetched, prefetched_bytes) = self.take_all_prefetched();
        if !prefetched.is_empty() {
            events.extend(prefetched);
            events.sort_by_key(|event| event.id);
            events.dedup_by_key(|event| event.id);
        }
        self.stop(admit_window, events, end, prefetched_bytes).await
    }

    /// Flush any remaining unadmitted probe events before returning from
    /// [`run_comparison`], always uncertified.
    async fn flush_prefetched(&mut self, end: CompareEnd) -> CompareEnd {
        if self.prefetched.is_empty() {
            return end;
        }
        let window = self.prefetched_window.take().unwrap_or(self.request.range);
        let (events, prefetched_bytes) = self.take_all_prefetched();
        self.stop(window, events, end, prefetched_bytes).await
    }

    /// End the call inside `window`: what it fetched there still reaches the
    /// sink, uncertified.
    async fn stop(
        &mut self,
        window: SweepRange,
        events: Vec<Event>,
        end: CompareEnd,
        extra_bytes: u64,
    ) -> CompareEnd {
        if events.is_empty() {
            self.pending_bytes = self.pending_bytes.saturating_add(extra_bytes);
            return end;
        }
        if self.admit(window, false, events, extra_bytes).await {
            end
        } else {
            CompareEnd::SinkFailed
        }
    }

    async fn admit(
        &mut self,
        window: SweepRange,
        certified: bool,
        mut events: Vec<Event>,
        extra_bytes: u64,
    ) -> bool {
        events.sort_by_key(|event| (event.created_at, event.id));
        let fetched = events.len() as u64;
        let bytes = std::mem::take(&mut self.pending_bytes).saturating_add(extra_bytes);
        if self
            .sink
            .admit(window, certified, events, bytes)
            .await
            .is_err()
        {
            return false;
        }
        self.stats.events += fetched;
        true
    }

    /// Drain wire bytes metered on a failed or interrupted read that returned
    /// no kept events.
    fn read_unattributed_bytes(&mut self) {
        let bytes = self.relay.take_fetched_bytes();
        self.unattributed_bytes = self.unattributed_bytes.saturating_add(bytes);
        self.bytes_left = self.bytes_left.saturating_sub(bytes);
    }

    async fn refused(&mut self, reason: ClosedReason) -> Result<(), CompareEnd> {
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
}

/// Choose an inclusive upper bound strictly below `window.until`
/// (`window.since <= until < window.until`) from sorted `sample_times` drawn
/// from `window`'s missing events. Targets ~75% of `events_left` to absorb
/// sampling variance so the narrowed window certifies on the next comparison.
fn guided_until(
    window: SweepRange,
    sample_times: &[u64],
    remaining_missing: usize,
    events_left: usize,
) -> u64 {
    debug_assert!(window.until > window.since);
    debug_assert!(!sample_times.is_empty());
    let sample_len = sample_times.len();
    let target = if remaining_missing == 0 {
        sample_len
    } else {
        let num = (sample_len as u128)
            .saturating_mul(events_left as u128)
            .saturating_mul(3);
        let den = (remaining_missing as u128).saturating_mul(4);
        usize::try_from(num / den.max(1))
            .unwrap_or(sample_len)
            .min(sample_len)
    };
    let until = if target == 0 {
        sample_times[0].saturating_sub(1).max(window.since)
    } else {
        let candidate = sample_times[target - 1];
        let count_le = sample_times.partition_point(|&t| t <= candidate);
        if count_le > target {
            candidate.saturating_sub(1).max(window.since)
        } else {
            candidate
        }
    };
    until.min(window.until - 1).max(window.since)
}

fn event_bytes(events: &[Event]) -> u64 {
    events
        .iter()
        .map(|event| event.as_json().len() as u64)
        .fold(0u64, u64::saturating_add)
}

fn distribute_bytes(total_bytes: u64, weights: &[u64]) -> Vec<u64> {
    if weights.is_empty() {
        return Vec::new();
    }
    if total_bytes == 0 {
        return vec![0; weights.len()];
    }
    let total_weight: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if total_weight == 0 {
        let count = weights.len() as u64;
        let base = total_bytes / count;
        let rem = (total_bytes % count) as usize;
        return (0..weights.len())
            .map(|idx| base + u64::from(idx < rem))
            .collect();
    }
    let mut shares: Vec<u64> = weights
        .iter()
        .map(|&w| ((u128::from(total_bytes) * u128::from(w)) / total_weight) as u64)
        .collect();
    let assigned: u64 = shares.iter().copied().sum();
    let remainder = total_bytes.saturating_sub(assigned);
    if remainder > 0
        && let Some((max_idx, _)) = weights
            .iter()
            .enumerate()
            .max_by(|(li, lw), (ri, rw)| lw.cmp(rw).then_with(|| ri.cmp(li)))
    {
        shares[max_idx] = shares[max_idx].saturating_add(remainder);
    }
    shares
}

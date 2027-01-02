//! [`SweepRelay`] over one relay of a [`NostrSdkRelayClient`]'s pool, and the
//! same relay as a [`CompareRelay`] for the recovery runner's NIP-77
//! comparisons.
//!
//! It dials nothing: the endpoint must already be in the client's pool, which
//! admits relays only through the dial-safety chokepoint. An endpoint missing
//! from the pool reads as unreachable.
//!
//! An account context has two such pools, and each request goes to the one
//! that carries its route's plane: no group read reaches a connection that
//! signs AUTH with the account key. A client with no session for a route reads
//! as unreachable too.
//!
//! Every REQ is a finite request ([`crate::finite_req`]): its replies never
//! reach the SDK's reader, so a large page delays no live message, and its
//! EOSE keeps its NIP-67 hints: `more` splits the slice, and `auth` reads as
//! the relay asking for authentication. History slice REQs retry after
//! authentication on the full budget as one clean authenticated page (discarding
//! any pre-AUTH events while keeping their wire-byte metering), so one
//! authenticated reply proves or cuts the slice in 2 REQs (mdk#5203). A relay
//! that sends no hint is proven by counting against the NIP-11 cap. A client
//! built without finite requests ([`NostrSdkRelayClient::new`]) reads as
//! unreachable.
//!
//! Each event kept restarts a request's wait, up to
//! [`SdkSweepRelay::comparison_timeout`] in all, so a slow connection is not
//! cut like a silent relay. A request that still runs out of time answers with
//! what it kept, as a partial reply; one that kept nothing timed out. The rest
//! of a reply cut that way may keep coming ahead of the next one, so the next
//! request or comparison waits for it first, one that hears nothing meanwhile
//! reads as busy, not timed out, and later slices ask for no more events than
//! the partial reply delivered. A page that fills such a limit is a cut, never
//! a proof (mdk#5118).
//!
//! An interrupted relay cancels its request in flight rather than dropping
//! it: a cancelled request still reports every event byte it received, so a
//! cut reply is metered like any other. A fetch by id over several REQs hands
//! over what the completed ones brought, as a partial reply. Its NIP-77
//! exchanges carry ids, not events, and are dropped.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::{TransportDeliveryPlane, TransportEndpointRejectionCategory};
use nostr_sdk::prelude::{
    Client, Event, EventId, Filter, Relay, RelayStatus, RelayUrl, SyncDirection, SyncOptions,
    Timestamp,
};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    ClosedReason, GroupBatchSliceQuery, RelayCaps, SecondReply, SliceQuery, SliceReply, SweepRange,
    SweepRelay, SweepRoute, UnreachableKind,
};
use crate::NostrSdkRelayClient;
use crate::compare::{CompareRelay, CompareReply, IdsReply, LocalItem};
use crate::finite_req::{
    AuthRetryMode, DEFAULT_GLOBAL_QUEUE_BYTES, FiniteEnd, FiniteFetchOutcome, FiniteLimits,
    FiniteRequests, MAX_FRAME_BYTES,
};
use crate::sdk_client::{
    NegBounds, NegCompared, neg_sync_dry_run, sweep_finite_requests, sweep_neg_credit,
    while_connecting,
};

/// History replies the client's queue budget holds at once: one for each relay
/// the recovery runner asks at a time, so they do not wait for each other.
const REPLIES_AT_ONCE: usize = 3;
/// Default bytes one reply may carry, 59 MiB. A full wok page is 5,000 events.
const REPLY_MAX_BYTES: usize = DEFAULT_GLOBAL_QUEUE_BYTES / REPLIES_AT_ONCE - MAX_FRAME_BYTES;
/// Ids per exact-id REQ when the relay publishes no cap.
const DEFAULT_IDS_PER_REQUEST: usize = 500;
/// `limit` on a one-second NIP-77 comparison, well under strfry's NEG ceiling
/// (5,000,000). A set that fills it may hide more ids, so it proves nothing.
const SECOND_NEG_LIMIT: usize = 100_000;

pub struct SdkSweepRelay {
    inbox: PoolSession,
    /// `None` when no session of the client may carry group traffic.
    group: Option<PoolSession>,
    endpoint: RelayUrl,
    caps: Option<RelayCaps>,
    request_timeout: Duration,
    reply_max_bytes: usize,
    /// Event bytes read since [`SweepRelay::take_fetched_bytes`] last ran.
    fetched_bytes: AtomicU64,
    /// Set by [`SweepRelay::interrupt`]: the acquisition in flight is
    /// cancelled, and nothing more is asked.
    interrupted: CancellationToken,
}

/// The pool that carries one plane's requests to the relay.
#[derive(Clone)]
struct PoolSession {
    client: Client,
    neg_credit: Arc<Semaphore>,
    finite: Option<FiniteRequests>,
}

impl PoolSession {
    fn new(session: &NostrSdkRelayClient, endpoint: &RelayUrl) -> Self {
        Self {
            client: session.client().clone(),
            neg_credit: sweep_neg_credit(session, endpoint),
            finite: sweep_finite_requests(session),
        }
    }
}

impl SdkSweepRelay {
    /// `caps` comes from the relay's NIP-11 document ([`RelayCaps::from_nip11`]).
    pub fn new(
        relay_client: &NostrSdkRelayClient,
        endpoint: RelayUrl,
        caps: RelayCaps,
        request_timeout: Duration,
    ) -> Self {
        Self::from_optional_caps(relay_client, endpoint, Some(caps), request_timeout)
    }

    /// Without a current or previously read NIP-11 document, a sweep may try
    /// NIP-77 to prove a single second after ordinary slice counts failed.
    pub fn from_optional_caps(
        relay_client: &NostrSdkRelayClient,
        endpoint: RelayUrl,
        caps: Option<RelayCaps>,
        request_timeout: Duration,
    ) -> Self {
        Self {
            inbox: PoolSession::new(relay_client, &endpoint),
            group: relay_client
                .plane_session(TransportDeliveryPlane::Group)
                .map(|session| PoolSession::new(session, &endpoint)),
            endpoint,
            caps,
            request_timeout,
            reply_max_bytes: REPLY_MAX_BYTES,
            fetched_bytes: AtomicU64::new(0),
            interrupted: CancellationToken::new(),
        }
    }

    /// The session that carries `plane`, and its relay. `None` when the client
    /// has none, or the relay is not in its pool.
    async fn session(&self, plane: TransportDeliveryPlane) -> Option<(&PoolSession, Relay)> {
        let session = match plane {
            TransportDeliveryPlane::Group => self.group.as_ref()?,
            _ => &self.inbox,
        };
        let relay = session.client.relay(&self.endpoint).await.ok()??;
        Some((session, relay))
    }

    /// Event JSON bytes one reply may carry. A slice over it is split, as a
    /// full reply is.
    pub fn with_reply_max_bytes(mut self, bytes: usize) -> Self {
        self.reply_max_bytes = bytes.max(1);
        self
    }

    /// The most one [`CompareRelay`] comparison, or one REQ, may take under
    /// `request_timeout`, which bounds each wait for the relay's next reply:
    /// half as long again, so a comparison of several rounds that keep coming
    /// can finish (mdk#4966), and so can a reply whose events do (mdk#5118). A
    /// REQ's time starts once it has its place in the client's queue budget. A
    /// relay whose replies never converge is cut here and read as timed out, so
    /// a caller's own deadline must be longer, or it is never held to account.
    /// Other traffic on the connection can restart the SDK's wait for one
    /// reply, but never move this deadline.
    ///
    /// A sweep's own exchange, for a saturated second, takes no more than
    /// `request_timeout` in all: it shares its caller's deadline with the
    /// slices before it.
    pub fn comparison_timeout(request_timeout: Duration) -> Duration {
        request_timeout.saturating_add(request_timeout / 2)
    }

    /// A NIP-77 comparison of `filter` with `items` that downloads nothing,
    /// under the request timeout for each reply and `total` in all. An
    /// interruption drops it: it carries ids, not events, so there is nothing
    /// to meter.
    async fn neg_compare(
        &self,
        session: &PoolSession,
        relay: &Relay,
        filter: Filter,
        items: Vec<(EventId, Timestamp)>,
        total: Duration,
    ) -> Result<NegCompared, NegFailure> {
        let options = SyncOptions::new()
            .initial_timeout(self.request_timeout)
            .idle_timeout(self.request_timeout)
            .direction(SyncDirection::Down)
            .dry_run();
        let started = tokio::time::Instant::now();
        let bounds = NegBounds {
            credit: started + self.request_timeout,
            exchange: started + total,
        };
        tokio::select! {
            compared = neg_sync_dry_run(
                relay,
                filter,
                items,
                options,
                session.neg_credit.clone(),
                bounds,
            ) => compared,
            () = self.interrupted.cancelled() => {
                Err(NegFailure::Unreachable(UnreachableKind::Disconnected))
            }
        }
    }

    /// A relay that refused the NEG-OPEN itself. With no document, that
    /// refusal means it cannot prove the second, as a document that omits
    /// NIP-77 says (mdk#3264); its REQ still answered. A rate limit is waited
    /// out, and an `auth-required:` or `error:` refusal may pass on a later
    /// attempt.
    fn second_declined(&self, reason: ClosedReason) -> SecondReply {
        use TransportEndpointRejectionCategory as Category;
        match reason.0 {
            _ if self.caps.is_some() => SecondReply::Closed(reason),
            Some(Category::RateLimited) => SecondReply::Closed(reason),
            Some(Category::AuthRequired | Category::Error) => SecondReply::Inconclusive,
            _ => SecondReply::Unproven,
        }
    }

    /// Refusal of an optional probe does not refuse the ordinary history
    /// request that just succeeded. An explicit rate limit still applies.
    fn second_refused(&self, reason: ClosedReason) -> SecondReply {
        if self.caps.is_none() && reason.0 != Some(TransportEndpointRejectionCategory::RateLimited)
        {
            SecondReply::Inconclusive
        } else {
            SecondReply::Closed(reason)
        }
    }

    /// One finite REQ to this relay, closed at EOSE. An interruption cancels
    /// it, and its partial reply still reports the bytes it read; `None` once
    /// interrupted before it began, or when the relay is not in the pool.
    async fn acquire_ids(
        &self,
        route: SweepRoute,
        since: u64,
        until: u64,
        ids: &[EventId],
    ) -> Option<FiniteFetchOutcome> {
        // An explicit limit, so a relay's default page cannot short the chunk.
        let filter = route
            .second_filter(since, until)
            .ids(ids.iter().copied())
            .limit(ids.len());
        self.acquire_outcome(
            route.plane(),
            filter,
            ids.len().saturating_add(1),
            AuthRetryMode::MergeRemainingBudget,
        )
        .await
    }

    /// Whether the call was cut before the fetch that ended as `outcome` was
    /// done, after the ones before it brought `events`: those are kept.
    fn cut_after(&self, events: &[Event], outcome: Option<&FiniteFetchOutcome>) -> bool {
        !events.is_empty()
            && self.interrupted.is_cancelled()
            && !outcome
                .is_some_and(|outcome| outcome.partial || outcome.reply.end == FiniteEnd::Eose)
    }

    async fn acquire_outcome(
        &self,
        plane: TransportDeliveryPlane,
        filter: Filter,
        max_items: usize,
        auth_retry: AuthRetryMode,
    ) -> Option<FiniteFetchOutcome> {
        if self.interrupted.is_cancelled() {
            return None;
        }
        let (session, relay) = self.session(plane).await?;
        let finite = session.finite.as_ref()?;
        let limits = FiniteLimits {
            max_items,
            max_event_bytes: self.reply_max_bytes,
            timeout: self.request_timeout,
        };
        let outcome = finite
            .fetch_history(
                &relay,
                vec![filter],
                limits,
                Self::comparison_timeout(self.request_timeout),
                &self.interrupted,
                auth_retry,
            )
            .await;
        self.fetched_bytes
            .fetch_add(outcome.reply.fetched_bytes, Ordering::Relaxed);
        Some(outcome)
    }

    /// One slice REQ over `filter` with `limit`, or with the page the connection
    /// lately earned ([`Self::carried`]) when that is less. A one-second slice (`whole`) cannot
    /// be split, so it always asks for the relay's whole page.
    async fn fetch_filter_slice(
        &self,
        plane: TransportDeliveryPlane,
        filter: Filter,
        limit: Option<u32>,
        whole: bool,
    ) -> SliceReply {
        let session = self.session(plane).await;
        let Some((finite, relay)) =
            session.and_then(|(session, relay)| Some((session.finite.as_ref()?, relay)))
        else {
            return self.fetch_page(plane, filter, limit).await.0;
        };
        // Waited out here, so the time a page takes is this page's alone.
        if !finite
            .drained(&relay, self.request_timeout, &self.interrupted)
            .await
        {
            return SliceReply::Busy;
        }
        let full = limit.map_or(usize::MAX, |limit| limit as usize);
        let page = finite.page(&relay).filter(|page| !whole && *page < full);
        if let Some(page) = page {
            let limit = u32::try_from(page).unwrap_or(u32::MAX);
            let (reply, took) = self
                .fetch_page(plane, filter.clone().limit(page), Some(limit))
                .await;
            let filled =
                matches!(&reply, SliceReply::Answered { received, .. } if *received >= page);
            if !filled {
                return self.carried(&relay, finite, reply, took, usize::MAX);
            }
            let reply = self.carried(&relay, finite, reply, took, page);
            if matches!(reply, SliceReply::Partial(_)) {
                return reply;
            }
            // Full only by this limit, which says nothing of the relay's own,
            // and quick: the connection carries more again.
            finite.forget_page(&relay);
        }
        let (reply, took) = self.fetch_page(plane, filter, limit).await;
        self.carried(
            &relay,
            finite,
            reply,
            took,
            if whole { usize::MAX } else { full },
        )
    }

    /// `reply` to a slice REQ for `page` events that `took` so long. A page
    /// filled slowly is all the connection carries, as if more had been asked
    /// for and cut: partial, so its events are kept and their times say how
    /// much to ask for next. The next page is no larger than a cut reply, and
    /// twice as large as one filled slowly.
    fn carried(
        &self,
        relay: &Relay,
        finite: &FiniteRequests,
        reply: SliceReply,
        took: Duration,
        page: usize,
    ) -> SliceReply {
        match reply {
            SliceReply::Answered {
                events, received, ..
            } if received >= page && !events.is_empty() && took >= self.request_timeout / 2 => {
                // It did finish, and a relay slow to start is not one that
                // sends little: a small page must not stay one.
                finite.set_page(relay, page.saturating_mul(2));
                SliceReply::Partial(events)
            }
            SliceReply::Partial(events) => {
                finite.set_page(relay, events.len());
                SliceReply::Partial(events)
            }
            reply => reply,
        }
    }

    /// One slice REQ over `filter` with `limit`, handling the single post-AUTH
    /// retry and NIP-67 `auth` / `more` hints identically for single-route and
    /// multi-`#h` group-batch slice queries. With the time it took, its wait
    /// for the queue budget left out.
    async fn fetch_page(
        &self,
        plane: TransportDeliveryPlane,
        filter: Filter,
        limit: Option<u32>,
    ) -> (SliceReply, Duration) {
        let asked = Instant::now();
        let mut queued = Duration::ZERO;
        let reply = self.ask_page(plane, filter, limit, &mut queued).await;
        (reply, asked.elapsed().saturating_sub(queued))
    }

    async fn ask_page(
        &self,
        plane: TransportDeliveryPlane,
        filter: Filter,
        limit: Option<u32>,
        queued: &mut Duration,
    ) -> SliceReply {
        let max_items = limit.map_or(usize::MAX, |limit| limit as usize);
        // One over the limit, so a relay that ignores `limit` reads as a cut.
        // Slices require single-page coverage proof, so a post-AUTH retry runs
        // on the full budget as one clean authenticated page instead of merging
        // pre-AUTH events and forcing a third REQ (mdk#5203).
        let Some(outcome) = self
            .acquire_outcome(
                plane,
                filter,
                max_items.saturating_add(1),
                AuthRetryMode::CleanFullBudget,
            )
            .await
        else {
            return SliceReply::Unreachable(UnreachableKind::Disconnected);
        };
        *queued += outcome.queued;
        let reply = outcome.reply;
        if outcome.partial {
            return SliceReply::Partial(reply.events);
        }
        match failed_end(reply.end) {
            // NIP-67 `auth` after the finite request's retry: the relay may
            // still hold events back, so it stands as an `auth-required:`
            // refusal would; splitting the slice cannot help.
            Ok(()) if reply.auth => SliceReply::Closed(ClosedReason(Some(
                TransportEndpointRejectionCategory::AuthRequired,
            ))),
            Ok(()) => SliceReply::Answered {
                received: reply.raw_items,
                events: reply.events,
                more: reply.more,
            },
            Err(FailedEnd::Cut) => SliceReply::Answered {
                events: Vec::new(),
                received: usize::MAX,
                more: true,
            },
            Err(FailedEnd::Closed(reason)) => SliceReply::Closed(reason),
            Err(FailedEnd::Unreachable(kind)) => SliceReply::Unreachable(kind),
            Err(FailedEnd::Busy) => SliceReply::Busy,
        }
    }

    /// Run a NIP-77 exchange once no history reply cut earlier is still coming
    /// in ahead of its answer. `None` when one is, or came in while the relay
    /// seemed silent: the connection was busy, not the relay unreachable.
    async fn neg_compare_drained(
        &self,
        session: &PoolSession,
        relay: &Relay,
        filter: Filter,
        items: Vec<(EventId, Timestamp)>,
        timeout: Duration,
    ) -> Option<Result<NegCompared, NegFailure>> {
        if let Some(finite) = &session.finite
            && !finite
                .drained(relay, self.request_timeout, &self.interrupted)
                .await
        {
            return None;
        }
        let asked = Instant::now();
        let compared = self
            .neg_compare(session, relay, filter, items, timeout)
            .await;
        let silent = matches!(
            compared,
            Err(NegFailure::Unreachable(UnreachableKind::TimedOut))
        );
        (!silent
            || !session
                .finite
                .as_ref()
                .is_some_and(|finite| finite.heard_leftovers_since(relay, asked)))
        .then_some(compared)
    }
}

/// A terminal request end other than a complete reply.
fn failed_end(end: FiniteEnd) -> Result<(), FailedEnd> {
    match end {
        FiniteEnd::Eose => Ok(()),
        FiniteEnd::Closed(message) => Err(FailedEnd::Closed(ClosedReason::from_message(&message))),
        // More than one reply may hold: a cut, never a proof.
        FiniteEnd::ItemLimit | FiniteEnd::ByteLimit => Err(FailedEnd::Cut),
        FiniteEnd::TimedOut => Err(FailedEnd::Unreachable(UnreachableKind::TimedOut)),
        // Local finite-request queue capacity stayed full before any REQ went
        // out: never classify a healthy relay as unreachable or timed out.
        FiniteEnd::Busy => Err(FailedEnd::Busy),
        // The reply was lost on its way in, or never started: nothing of it is
        // trusted, and the relay is retried like a dropped connection.
        FiniteEnd::Disconnected
        | FiniteEnd::Cancelled
        | FiniteEnd::InvalidMessage
        | FiniteEnd::SetupFailed => Err(FailedEnd::Unreachable(UnreachableKind::Disconnected)),
    }
}

enum FailedEnd {
    Closed(ClosedReason),
    Cut,
    Unreachable(UnreachableKind),
    Busy,
}

#[async_trait]
impl SweepRelay for SdkSweepRelay {
    fn caps(&self) -> RelayCaps {
        self.caps.unwrap_or_default()
    }

    async fn fetch_slice(&self, query: SliceQuery) -> SliceReply {
        let whole = query.since >= query.until;
        self.fetch_filter_slice(query.route.plane(), query.filter(), query.limit, whole)
            .await
    }

    fn supports_group_batch_slice(&self) -> bool {
        true
    }

    async fn fetch_group_batch_slice(&self, query: GroupBatchSliceQuery) -> Option<SliceReply> {
        if query.nostr_group_ids.is_empty() {
            return None;
        }
        let whole = query.since >= query.until;
        Some(
            self.fetch_filter_slice(
                TransportDeliveryPlane::Group,
                query.filter(),
                query.limit,
                whole,
            )
            .await,
        )
    }

    async fn fetch_second(&self, route: SweepRoute, second: u64, cap: Option<u32>) -> SecondReply {
        if self.caps.is_some_and(|caps| !caps.negentropy) {
            return SecondReply::Unproven;
        }
        let Some((session, relay)) = self.session(route.plane()).await else {
            return SecondReply::Unreachable(UnreachableKind::Disconnected);
        };
        let Some(compared) = self
            .neg_compare_drained(
                session,
                &relay,
                route.second_filter(second, second).limit(SECOND_NEG_LIMIT),
                Vec::new(),
                self.request_timeout,
            )
            .await
        else {
            return SecondReply::Busy;
        };
        let ids = match compared {
            Ok(compared) => compared.remote,
            Err(NegFailure::Declined(reason)) => return self.second_declined(reason),
            Err(NegFailure::Closed(reason)) => return self.second_refused(reason),
            // A relay that ignores an unadvertised NEG-OPEN, or hangs up on it,
            // still answered its REQ. Were it read as unreachable, a relay that
            // hangs up on every NEG-OPEN would be cooled down for all its
            // routes. One this client shut down said nothing.
            Err(NegFailure::HungUp | NegFailure::Unreachable(UnreachableKind::TimedOut))
                if self.caps.is_none() && relay.status() != RelayStatus::Shutdown =>
            {
                return SecondReply::Inconclusive;
            }
            Err(NegFailure::Unreachable(kind)) => return SecondReply::Unreachable(kind),
            Err(NegFailure::Unproven) => return SecondReply::Unproven,
            Err(NegFailure::Inconclusive) => return SecondReply::Inconclusive,
            // A local fault is not the relay's answer: retried like a dropped
            // connection, never a second the relay cannot prove.
            Err(NegFailure::HungUp | NegFailure::Local) => {
                return SecondReply::Unreachable(UnreachableKind::Disconnected);
            }
        };
        if ids.len() >= SECOND_NEG_LIMIT {
            return SecondReply::Unproven;
        }
        let mut wanted = ids.into_iter().collect::<Vec<EventId>>();
        wanted.sort();
        let per_request = cap
            .map_or(DEFAULT_IDS_PER_REQUEST, |cap| cap as usize)
            .max(1);
        let mut events = Vec::with_capacity(wanted.len());
        let mut pending = wanted.chunks(per_request).rev().collect::<Vec<_>>();
        while let Some(chunk) = pending.pop() {
            let outcome = self.acquire_ids(route, second, second, chunk).await;
            if self.cut_after(&events, outcome.as_ref()) {
                return SecondReply::Partial(events);
            }
            let Some(outcome) = outcome else {
                return SecondReply::Unreachable(UnreachableKind::Disconnected);
            };
            let reply = outcome.reply;
            if outcome.partial {
                events.extend(reply.events);
                return SecondReply::Partial(events);
            }
            match failed_end(reply.end) {
                Ok(()) => {}
                Err(FailedEnd::Closed(reason)) => return self.second_refused(reason),
                Err(FailedEnd::Unreachable(kind)) => return SecondReply::Unreachable(kind),
                Err(FailedEnd::Busy) => return SecondReply::Busy,
                // Large events can outgrow the byte budget: split the chunk
                // and ask again.
                Err(FailedEnd::Cut) if chunk.len() > 1 => {
                    let (older, newer) = chunk.split_at(chunk.len() / 2);
                    pending.push(newer);
                    pending.push(older);
                    continue;
                }
                // The budget counts every frame before duplicates are
                // dropped, so a cut one-id reply is not an event that fits
                // no reply (`REPLY_MAX_BYTES` is far above any relay's event
                // limit): a later attempt may prove the second.
                Err(FailedEnd::Cut) => return SecondReply::Inconclusive,
            }
            let asked = chunk.iter().copied().collect::<HashSet<_>>();
            let before = events.len();
            events.extend(
                reply
                    .events
                    .into_iter()
                    .filter(|event| asked.contains(&event.id)),
            );
            // A relay that claimed an id and then withheld it proves nothing
            // now; it may have dropped the event since listing it, so a
            // later attempt may prove the second.
            if events.len() - before != asked.len() {
                return SecondReply::Inconclusive;
            }
        }
        SecondReply::Complete(events)
    }

    fn take_fetched_bytes(&self) -> u64 {
        self.fetched_bytes.swap(0, Ordering::Relaxed)
    }

    /// Cancel the acquisition in flight, which then reports what it read, and
    /// stop a second's id fetch issuing more chunks.
    fn interrupt(&self) -> bool {
        self.interrupted.cancel();
        true
    }
}

#[async_trait]
impl CompareRelay for SdkSweepRelay {
    fn caps(&self) -> RelayCaps {
        self.caps.unwrap_or_default()
    }

    async fn while_connecting(&self, route: SweepRoute) {
        if let Some((_, relay)) = self.session(route.plane()).await {
            while_connecting(&relay, self.request_timeout).await;
        }
    }

    async fn compare(
        &self,
        route: SweepRoute,
        window: SweepRange,
        local: &[LocalItem],
        limit: usize,
    ) -> CompareReply {
        let Some((session, relay)) = self.session(route.plane()).await else {
            return CompareReply::Unreachable(UnreachableKind::Disconnected);
        };
        let items = local
            .iter()
            .map(|item| (item.id, Timestamp::from_secs(item.created_at)))
            .collect();
        let Some(compared) = self
            .neg_compare_drained(
                session,
                &relay,
                route.second_filter(window.since, window.until).limit(limit),
                items,
                Self::comparison_timeout(self.request_timeout),
            )
            .await
        else {
            return CompareReply::Busy;
        };
        match compared {
            Ok(compared) => CompareReply::Compared {
                missing: compared.remote.into_iter().collect(),
                relay_set: compared.relay_set,
            },
            Err(NegFailure::Closed(reason) | NegFailure::Declined(reason)) => {
                CompareReply::Closed(reason)
            }
            Err(NegFailure::Unreachable(kind)) => CompareReply::Unreachable(kind),
            // A comparison falls back to a sweep either way.
            Err(NegFailure::Unproven | NegFailure::Inconclusive) => CompareReply::Unsupported,
            // A local fault is not the relay's: retried like a dropped connection.
            Err(NegFailure::HungUp | NegFailure::Local) => {
                CompareReply::Unreachable(UnreachableKind::Disconnected)
            }
        }
    }

    async fn fetch_ids(&self, route: SweepRoute, window: SweepRange, ids: &[EventId]) -> IdsReply {
        let mut events = Vec::with_capacity(ids.len());
        let mut pending = vec![ids];
        while let Some(chunk) = pending.pop() {
            if chunk.is_empty() {
                continue;
            }
            let outcome = self
                .acquire_ids(route, window.since, window.until, chunk)
                .await;
            if self.cut_after(&events, outcome.as_ref()) {
                return IdsReply::Partial(events);
            }
            let Some(outcome) = outcome else {
                return IdsReply::Unreachable(UnreachableKind::Disconnected);
            };
            let reply = outcome.reply;
            if outcome.partial {
                events.extend(reply.events);
                return IdsReply::Partial(events);
            }
            match failed_end(reply.end) {
                Ok(()) => events.extend(reply.events),
                Err(FailedEnd::Closed(reason)) => return IdsReply::Closed(reason),
                Err(FailedEnd::Unreachable(kind)) => return IdsReply::Unreachable(kind),
                Err(FailedEnd::Busy) => return IdsReply::Busy,
                // Large events can outgrow the byte budget: split the chunk
                // and ask again. One id that still does not fit is left out,
                // and the caller reads it as withheld.
                Err(FailedEnd::Cut) if chunk.len() > 1 => {
                    let (older, newer) = chunk.split_at(chunk.len() / 2);
                    pending.push(newer);
                    pending.push(older);
                }
                Err(FailedEnd::Cut) => {}
            }
        }
        IdsReply::Answered(events)
    }

    fn take_fetched_bytes(&self) -> u64 {
        SweepRelay::take_fetched_bytes(self)
    }

    fn interrupt(&self) -> bool {
        SweepRelay::interrupt(self)
    }
}

/// Why a NIP-77 comparison failed.
pub(crate) enum NegFailure {
    Closed(ClosedReason),
    /// The relay answered the NEG-OPEN with NEG-ERR before any NEG-MSG: it
    /// never began reconciling.
    Declined(ClosedReason),
    Unreachable(UnreachableKind),
    /// The connection ended after the comparison began and before the relay
    /// answered: perhaps how it refuses a NEG-OPEN. One lost after an answer, or
    /// gone before the comparison could begin, is [`Self::Unreachable`].
    HungUp,
    /// The relay said it lacks NIP-77: the second stays unproven.
    Unproven,
    /// An exchange that proved nothing this time (a malformed message, an
    /// SDK protocol error): a later attempt may complete it.
    Inconclusive,
    /// A local fault, not the relay's.
    Local,
}

#[cfg(test)]
mod tests {
    use cgka_traits::TransportEndpointRejectionCategory as Category;
    use futures::FutureExt;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};
    use nostr_sdk::local_relay::LocalRelay;

    use super::*;

    fn test_relay(sdk: &NostrSdkRelayClient, endpoint: RelayUrl) -> SdkSweepRelay {
        SdkSweepRelay::new(
            sdk,
            endpoint,
            RelayCaps {
                max_limit: Some(500),
                negentropy: true,
            },
            Duration::from_secs(1),
        )
    }

    async fn assert_disconnected(relay: &SdkSweepRelay) {
        let route = SweepRoute::Group {
            nostr_group_id: [7; 32],
        };
        let range = SweepRange { since: 1, until: 2 };
        assert!(matches!(
            CompareRelay::compare(relay, route, range, &[], 5).await,
            CompareReply::Unreachable(UnreachableKind::Disconnected)
        ));
        assert!(matches!(
            relay.fetch_second(route, 1, Some(500)).await,
            SecondReply::Unreachable(UnreachableKind::Disconnected)
        ));
    }

    #[test]
    fn request_ends_never_manufacture_completeness() {
        #[derive(Debug, PartialEq, Eq)]
        enum End {
            Complete,
            Closed(Option<Category>),
            Cut,
            Unreachable(UnreachableKind),
            Busy,
        }
        for (input, expected) in [
            (FiniteEnd::Eose, End::Complete),
            (
                FiniteEnd::Closed("restricted: private diagnostic".into()),
                End::Closed(Some(Category::Restricted)),
            ),
            (
                FiniteEnd::Closed("private diagnostic".into()),
                End::Closed(None),
            ),
            (
                FiniteEnd::Closed("auth-required: sign in".into()),
                End::Closed(Some(Category::AuthRequired)),
            ),
            (FiniteEnd::ItemLimit, End::Cut),
            (FiniteEnd::ByteLimit, End::Cut),
            (
                FiniteEnd::TimedOut,
                End::Unreachable(UnreachableKind::TimedOut),
            ),
            (FiniteEnd::Busy, End::Busy),
            (
                FiniteEnd::Disconnected,
                End::Unreachable(UnreachableKind::Disconnected),
            ),
            (
                FiniteEnd::Cancelled,
                End::Unreachable(UnreachableKind::Disconnected),
            ),
            (
                FiniteEnd::InvalidMessage,
                End::Unreachable(UnreachableKind::Disconnected),
            ),
            (
                FiniteEnd::SetupFailed,
                End::Unreachable(UnreachableKind::Disconnected),
            ),
        ] {
            let actual = match failed_end(input) {
                Ok(()) => End::Complete,
                Err(FailedEnd::Closed(reason)) => End::Closed(reason.0),
                Err(FailedEnd::Cut) => End::Cut,
                Err(FailedEnd::Unreachable(kind)) => End::Unreachable(kind),
                Err(FailedEnd::Busy) => End::Busy,
            };
            assert_eq!(actual, expected);
        }
        // `SweepEnd::LocalBusy` preserves partial progress as `Advanced` and
        // otherwise settles as `Unanswered` (never `RelayUnreachable`).
        let no_progress = super::super::SweepReport {
            covered: Vec::new(),
            end: super::super::SweepEnd::LocalBusy,
            cursor: None,
            stats: super::super::SweepStats::default(),
        };
        assert_eq!(
            no_progress.outcome(),
            super::super::SweepOutcomeKind::Unanswered
        );
    }

    /// Half as long again: more than one reply's wait, so slow rounds can
    /// finish, and less than twice it, the shortest caller deadline in use.
    #[test]
    fn a_comparison_may_outlast_one_reply_by_half() {
        assert_eq!(
            SdkSweepRelay::comparison_timeout(Duration::from_secs(5)),
            Duration::from_millis(7_500)
        );
        assert_eq!(
            SdkSweepRelay::comparison_timeout(Duration::MAX),
            Duration::MAX
        );
    }

    /// A page that waited for this client's own requests and then came at once
    /// was not filled slowly (mdk#5118).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_page_is_not_slow_for_the_time_it_was_queued() {
        let upstream = LocalRelay::builder().build();
        upstream.run().await.unwrap();
        let endpoint = upstream.url().await;
        let keys = Keys::generate();
        let event = EventBuilder::new(Kind::MlsGroupMessage, "page")
            .tags([Tag::custom("h", [hex::encode([7; 32])])])
            .custom_created_at(Timestamp::from_secs(5))
            .finalize(&keys)
            .unwrap();
        upstream.add_event(event.clone()).await.unwrap();

        let builder = crate::network_proxy::nostr_builder(Ok(None));
        let finite = FiniteRequests::one_at_a_time(&builder);
        let transport = finite.transport(builder.websocket_transport.clone());
        let client = builder.websocket_transport(transport).build();
        client.add_relay(&endpoint).await.unwrap();
        client
            .try_connect_relay(&endpoint)
            .timeout(Duration::from_secs(5))
            .await
            .unwrap();
        let session = PoolSession {
            client: client.clone(),
            neg_credit: Arc::new(Semaphore::new(1)),
            finite: Some(finite.clone()),
        };
        let relay = |request_timeout| SdkSweepRelay {
            inbox: session.clone(),
            group: Some(session.clone()),
            endpoint: endpoint.clone(),
            caps: None,
            request_timeout,
            reply_max_bytes: 1_500,
            fetched_bytes: AtomicU64::new(0),
            interrupted: CancellationToken::new(),
        };
        let whole_page = SliceQuery {
            route: SweepRoute::Group {
                nostr_group_id: [7; 32],
            },
            since: 1,
            until: 9,
            limit: Some(1),
        };

        let wait = Duration::from_millis(1_500);
        let queue = finite.fill_queue().await;
        let (asked, waiting) = (relay(wait), relay(wait * 2 / 3));
        let (reply, ()) = tokio::join!(asked.fetch_slice(whole_page), async {
            // Gets no place in two thirds of the other's wait.
            assert!(matches!(
                waiting.fetch_slice(whole_page).await,
                SliceReply::Busy
            ));
            drop(queue);
        });
        assert!(
            matches!(&reply, SliceReply::Answered { events, .. } if *events == [event]),
            "{reply:?}"
        );
        client.shutdown().await;
    }

    #[tokio::test]
    async fn an_endpoint_missing_from_the_pool_stays_unreachable() {
        let sdk = NostrSdkRelayClient::from_builder(crate::network_proxy::nostr_builder(Ok(None)));
        let relay = test_relay(&sdk, RelayUrl::parse("wss://missing.example.com").unwrap());
        assert!(sdk.client().relays().all().await.is_empty());
        assert_disconnected(&relay).await;
        assert!(sdk.client().relays().all().await.is_empty());
        sdk.shutdown().await;
    }

    /// A client built without finite requests cannot sweep: its relay reads
    /// as unreachable, never as a page the relay answered.
    #[tokio::test]
    async fn a_client_without_finite_requests_reads_as_unreachable() {
        let sdk = NostrSdkRelayClient::new(Client::default());
        let endpoint = RelayUrl::parse("wss://opaque.invalid").unwrap();
        // In the pool but never connected: nothing is dialed.
        sdk.client().add_relay(endpoint.clone()).await.unwrap();
        let relay = test_relay(&sdk, endpoint);
        let query = SliceQuery {
            route: SweepRoute::Group {
                nostr_group_id: [7; 32],
            },
            since: 1,
            until: 2,
            limit: Some(500),
        };
        assert!(matches!(
            relay.fetch_slice(query).await,
            SliceReply::Unreachable(UnreachableKind::Disconnected)
        ));
        sdk.shutdown().await;
    }

    /// A local fault in a NIP-77 read is not the relay's answer: a second's
    /// id read retries it like a dropped connection, as a comparison does,
    /// and never reads it as a second the relay cannot prove.
    #[tokio::test]
    async fn a_local_negentropy_fault_is_retried_not_unproven() {
        let served = LocalRelay::builder().build();
        served.run().await.unwrap();
        let endpoint = served.url().await;
        let sdk = NostrSdkRelayClient::from_builder(crate::network_proxy::nostr_builder(Ok(None)));
        sdk.client().add_relay(endpoint.clone()).await.unwrap();
        sdk.client()
            .connect()
            .and_wait(Duration::from_secs(20))
            .await;
        let relay = test_relay(&sdk, endpoint);
        // Connected, so only the credit can fail it.
        let route = SweepRoute::Group {
            nostr_group_id: [7; 32],
        };
        assert!(matches!(
            relay.fetch_second(route, 1, Some(500)).await,
            SecondReply::Complete(events) if events.is_empty()
        ));
        // A closed NEG credit fails before anything is sent.
        relay.inbox.neg_credit.close();
        assert_disconnected(&relay).await;
        sdk.shutdown().await;
    }

    /// A second whose turn never came in time was not asked, so a relay that
    /// left meanwhile is gone, and gave no answer to hold against it. One
    /// that is still there reads as it does for any other wait it runs out.
    #[tokio::test]
    async fn a_second_that_waited_too_long_for_its_turn_reads_a_relay_that_left_as_gone() {
        let route = SweepRoute::Group {
            nostr_group_id: [7; 32],
        };
        for (leaves, turn_comes_late) in
            [(true, false), (true, true), (false, false), (false, true)]
        {
            let served = LocalRelay::builder().build();
            served.run().await.unwrap();
            let endpoint = served.url().await;
            let sdk =
                NostrSdkRelayClient::from_builder(crate::network_proxy::nostr_builder(Ok(None)));
            sdk.client().add_relay(endpoint.clone()).await.unwrap();
            sdk.client()
                .connect()
                .and_wait(Duration::from_secs(20))
                .await;
            let sdk_relay = sdk.client().relay(&endpoint).await.unwrap().unwrap();
            assert_eq!(sdk_relay.status(), RelayStatus::Connected);
            let wait = Duration::from_secs(5);
            let relay = SdkSweepRelay::from_optional_caps(&sdk, endpoint, None, wait);
            let every_turn = u32::try_from(relay.inbox.neg_credit.available_permits()).unwrap();
            let turns = relay.inbox.neg_credit.clone();
            let taken = turns.acquire_many_owned(every_turn).await.unwrap();

            let mut second = relay.fetch_second(route, 1, None);
            assert!(second.as_mut().now_or_never().is_none());
            if leaves {
                sdk_relay.disconnect();
                assert_ne!(sdk_relay.status(), RelayStatus::Connected);
            }
            tokio::time::pause();
            tokio::time::advance(wait).await;
            tokio::time::resume();
            // Freed only now, a turn is granted and is too late.
            let _taken = (!turn_comes_late).then_some(taken);

            let reply = second.await;
            let expected = if leaves {
                matches!(
                    reply,
                    SecondReply::Unreachable(UnreachableKind::Disconnected)
                )
            } else {
                matches!(reply, SecondReply::Inconclusive)
            };
            assert!(expected, "{leaves} {turn_comes_late}: {reply:?}");
            sdk.shutdown().await;
        }
    }
}

#![cfg(feature = "sdk")]
#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures dial local relays directly"
)]

//! The time-sliced sweep over the wire: `SdkSweepRelay` against a local relay
//! behind the strfry-limits proxy (`support/limit_relay.rs`, 500 clamp, no
//! NIP-67 hints unless a test turns on wok's). Synthetic group events only; no
//! MLS. Requests cut mid-reply (the proxy's stall) are covered for the
//! comparison's fetches too.

use crate::limit_relay;
use crate::relay_limit_subscriptions::{
    fast_retry_options, flush_client_frames, start_upstream, wait_connected,
};

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::TransportEndpointRejectionCategory;
use futures::StreamExt;
use futures::future::join_all;
use limit_relay::{LimitConfig, LimitRelay, NegFault};
use nostr_memory::MemoryDatabase;
use nostr_sdk::authenticator::SignerAuthenticator;
use nostr_sdk::local_relay::LocalRelay;
use nostr_sdk::prelude::NostrDatabase;
use nostr_sdk::prelude::{
    Client, Event, EventBuilder, EventId, FinalizeEvent, Keys, Kind, RelayMessage,
    RelayNotification, RelayOptions, RelayStatus, RelayUrl, Tag, Timestamp,
};
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::NostrSdkRelayClient;
use transport_nostr_adapter::compare::{
    CompareEnd, ComparePolicy, CompareReply, CompareRequest, CompareScope, CompareSink, LocalItem,
    run_comparison,
};
use transport_nostr_adapter::sweep::{
    ClosedReason, CoveredSlice, GroupBatchSliceQuery, INTERRUPT_GRACE, RelayCaps, SdkSweepRelay,
    SecondReply, SliceBudget, SliceProof, SliceQuery, SliceReply, SweepCursor, SweepCursorStore,
    SweepEnd, SweepOutcomeKind, SweepPolicy, SweepRange, SweepRelay, SweepReport, SweepRequest,
    SweepRoute, SweepSink, SweepSinkError, SweepStoreError, UnreachableKind, run_sweep,
    slice_count_proof,
};

const GROUP: [u8; 32] = [3; 32];
const GROUP_ROUTE: SweepRoute = SweepRoute::Group {
    nostr_group_id: GROUP,
};
const OTHER_GROUP: [u8; 32] = [4; 32];
const T0: u64 = 1_700_000_000;
const DAY: u64 = 24 * 60 * 60;
/// strfry's NIP-11 document, as deployed.
const STRFRY_NIP11: &str = r#"{"name":"strfry","software":"git+https://github.com/hoytech/strfry.git",
    "supported_nips":[1,2,4,9,11,22,28,40,70,77],
    "limitation":{"max_message_length":131072,"max_subscriptions":200,"max_limit":500}}"#;

struct Fixture {
    _upstream: LocalRelay,
    database: Arc<MemoryDatabase>,
    limit: LimitRelay,
    sdk: NostrSdkRelayClient,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_limits(LimitConfig::default()).await
    }

    async fn with_limits(config: LimitConfig) -> Self {
        Self::with_relay_options(config, fast_retry_options()).await
    }

    async fn with_relay_options(config: LimitConfig, options: RelayOptions) -> Self {
        let sdk = NostrSdkRelayClient::from_builder(Client::builder());
        let (upstream, database) = start_upstream(16_384).await;
        let limit = LimitRelay::start(upstream.url().await.to_string(), config).await;
        sdk.client()
            .add_relay(limit.url())
            .opts(options)
            .await
            .unwrap();
        sdk.client().connect().await;
        wait_connected(&sdk, &limit.url()).await;
        Self {
            _upstream: upstream,
            database,
            limit,
            sdk,
        }
    }

    async fn store(&self, events: &[Event]) {
        for event in events {
            self.database.save_event(event).await.unwrap();
        }
    }

    fn relay(&self) -> SdkSweepRelay {
        self.relay_with_caps(STRFRY_NIP11)
    }

    fn relay_with_caps(&self, nip11: &str) -> SdkSweepRelay {
        SdkSweepRelay::new(
            &self.sdk,
            RelayUrl::parse(&self.limit.url()).unwrap(),
            RelayCaps::from_nip11_json(nip11).unwrap(),
            Duration::from_secs(10),
        )
    }
}

/// A relay with these stays away once its connection ends.
fn slow_retry_options() -> RelayOptions {
    RelayOptions::new()
        .retry_interval(Duration::from_secs(60))
        .adjust_retry_interval(false)
}

fn group_event(keys: &Keys, group: [u8; 32], created_at: u64, n: usize) -> Event {
    EventBuilder::new(Kind::MlsGroupMessage, format!("payload-{n}"))
        .tags([Tag::custom("h", [hex::encode(group)])])
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize(keys)
        .unwrap()
}

#[derive(Default)]
struct MemoryStore(std::sync::Mutex<Option<SweepCursor>>);

#[async_trait]
impl SweepCursorStore for MemoryStore {
    async fn load(&self) -> Result<Option<SweepCursor>, SweepStoreError> {
        Ok(*self.0.lock().unwrap())
    }

    async fn save(&self, cursor: SweepCursor) -> Result<(), SweepStoreError> {
        *self.0.lock().unwrap() = Some(cursor);
        Ok(())
    }
}

#[derive(Default)]
struct Sink {
    slices: Vec<CoveredSlice>,
    events: Vec<Event>,
    /// Cancel once this many slices were admitted.
    cancel_after: Option<(usize, CancellationToken)>,
    covered_through: Option<Arc<Mutex<Option<u64>>>>,
    /// Events of replies that ran out of time, by the range asked for.
    partial: Vec<(SweepRange, Vec<Event>)>,
}

impl Sink {
    async fn sweep(
        &mut self,
        relay: &SdkSweepRelay,
        range: SweepRange,
        store: &MemoryStore,
    ) -> SweepReport {
        run_sweep(
            request(range),
            relay,
            self,
            store,
            &CancellationToken::new(),
        )
        .await
    }
}

#[async_trait]
impl SweepSink for Sink {
    async fn admit(
        &mut self,
        slice: CoveredSlice,
        events: Vec<Event>,
    ) -> Result<(), SweepSinkError> {
        self.slices.push(slice);
        self.events.extend(events);
        if let Some(through) = &self.covered_through {
            *through.lock().unwrap() = Some(slice.until);
        }
        if let Some((after, token)) = &self.cancel_after
            && self.slices.len() >= *after
        {
            token.cancel();
        }
        Ok(())
    }

    async fn admit_partial(
        &mut self,
        range: SweepRange,
        events: Vec<Event>,
    ) -> Result<(), SweepSinkError> {
        self.partial.push((range, events));
        Ok(())
    }
}

/// Observes the actual SDK request boundary without replacing its fetches.
struct UncoveredSdkRelay {
    relay: SdkSweepRelay,
    covered_through: Arc<Mutex<Option<u64>>>,
}

impl UncoveredSdkRelay {
    fn assert_uncovered(&self, since: u64) {
        if let Some(through) = *self.covered_through.lock().unwrap() {
            assert!(since > through, "SDK request refetched an admitted prefix");
        }
    }
}

#[async_trait]
impl SweepRelay for UncoveredSdkRelay {
    fn caps(&self) -> RelayCaps {
        SweepRelay::caps(&self.relay)
    }
    async fn fetch_slice(&self, query: SliceQuery) -> SliceReply {
        self.assert_uncovered(query.since);
        self.relay.fetch_slice(query).await
    }
    async fn fetch_second(&self, route: SweepRoute, second: u64, cap: Option<u32>) -> SecondReply {
        self.assert_uncovered(second);
        self.relay.fetch_second(route, second, cap).await
    }
    fn take_fetched_bytes(&self) -> u64 {
        SweepRelay::take_fetched_bytes(&self.relay)
    }
    fn interrupt(&self) -> bool {
        SweepRelay::interrupt(&self.relay)
    }
}

fn request(range: SweepRange) -> SweepRequest {
    SweepRequest {
        route: GROUP_ROUTE,
        range,
        deadline: None,
        policy: SweepPolicy {
            initial_delta: DAY,
            min_request_interval: Duration::from_millis(5),
            rate_limit_backoff: Duration::from_millis(50),
            ..SweepPolicy::default()
        },
    }
}

/// 1,500 events over a day, a 700-event second, and another group's noise.
fn backlog() -> (Vec<Event>, HashSet<EventId>, u64) {
    let keys = Keys::generate();
    let burst = T0 + 12 * 3_600 + 7;
    let mut events = (0..1_500)
        .map(|n| group_event(&keys, GROUP, T0 + (n as u64) * DAY / 1_500, n))
        .collect::<Vec<_>>();
    events.extend((0..700).map(|n| group_event(&keys, GROUP, burst, 2_000 + n)));
    let wanted = event_ids(&events);
    events.extend((0..200).map(|n| group_event(&keys, OTHER_GROUP, T0 + (n as u64) * 400, n)));
    (events, wanted, burst)
}

fn range() -> SweepRange {
    SweepRange {
        since: T0,
        until: T0 + DAY - 1,
    }
}

fn event_ids(events: &[Event]) -> HashSet<EventId> {
    events.iter().map(|event| event.id).collect()
}

fn assert_once_in_order(sink: &Sink, wanted: &HashSet<EventId>) {
    assert_eq!(sink.events.len(), wanted.len(), "every event exactly once");
    assert_eq!(&event_ids(&sink.events), wanted);
    assert!(
        sink.events
            .windows(2)
            .all(|pair| pair[0].created_at <= pair[1].created_at)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sweep_pages_a_strfry_relay_and_resolves_a_saturated_second() {
    let fixture = Fixture::new().await;
    let (events, wanted, burst) = backlog();
    fixture.store(&events).await;
    let relay = fixture.relay();
    let store = MemoryStore::default();
    let mut sink = Sink::default();
    let report = sink.sweep(&relay, range(), &store).await;
    assert_eq!(report.end, SweepEnd::Finished, "{report:?}");
    assert_eq!(report.stats.saturated_seconds, 1);
    assert!(report.stats.halvings > 0);
    assert!(report.covered.iter().any(|slice| slice.since == burst
        && slice.until == burst
        && slice.proof == SliceProof::Negentropy
        && slice.events == 700));
    assert_once_in_order(&sink, &wanted);
    // The proxy clamped every slice REQ to strfry's 500.
    assert_eq!(fixture.limit.stats().max_req_limit_seen, 500);
}

/// Missing metadata leaves the relay's NIP-77 support unknown. A relay that
/// refuses the NEG-OPEN, or says it does not know the command, then cannot
/// prove the second, as one whose document omits NIP-77 cannot (mdk#3264);
/// that refuses neither the underlying history REQ nor advances its cursor.
/// Silence, a refusal after a reply, or withheld ids it listed leave the
/// second inconclusive: a later attempt may prove it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_without_relay_metadata_advances_only_after_reconciliation() {
    let fixture = Fixture::new().await;
    let event = group_event(&Keys::generate(), GROUP, T0, 0);
    fixture.store(std::slice::from_ref(&event)).await;
    let relay = SdkSweepRelay::from_optional_caps(
        &fixture.sdk,
        RelayUrl::parse(&fixture.limit.url()).unwrap(),
        None,
        Duration::from_secs(10),
    );
    let range = SweepRange {
        since: T0,
        until: T0,
    };
    let store = MemoryStore::default();
    let mut sink = Sink::default();
    let cancel = CancellationToken::new();

    // The same relay behind a document that omits NIP-77 stays sweep-only.
    let known = fixture.relay_with_caps("{}");
    let published = run_sweep(request(range), &known, &mut sink, &store, &cancel).await;
    assert_eq!(published.end, SweepEnd::SaturatedSecond { second: T0 });
    assert_eq!(fixture.limit.stats().neg_opens, 0);

    // A refused NEG-OPEN, or a NOTICE the SDK reads as "negentropy not
    // supported" (here strfry's `unknown cmd`), answers that the relay cannot
    // prove the second.
    for fault in [NegFault::ErrOnOpen, NegFault::UnknownCmdOnOpen] {
        fixture.limit.set_neg_fault(fault);
        let refused = run_sweep(request(range), &relay, &mut sink, &store, &cancel).await;
        assert_eq!(
            refused.end,
            SweepEnd::SaturatedSecond { second: T0 },
            "{fault:?}"
        );
        assert!(sink.slices.is_empty());
    }
    // A relay that may serve it after AUTH, that failed generically, that
    // never answered, or that refused only after reconciling began may still
    // prove it.
    for fault in [
        NegFault::ErrOnOpenWith("auth-required: injected"),
        NegFault::ErrOnOpenWith("error: injected"),
        NegFault::SilentOpen,
        NegFault::ErrAfterReply,
    ] {
        fixture.limit.set_neg_fault(fault);
        let retried = run_sweep(request(range), &relay, &mut sink, &store, &cancel).await;
        assert_eq!(
            retried.end,
            SweepEnd::InconclusiveSecond { second: T0 },
            "{fault:?}"
        );
        assert!(sink.slices.is_empty());
    }
    // Nor does one that hangs up on the NEG-OPEN: it had answered the REQ.
    fixture.limit.set_neg_fault(NegFault::SilentOpen);
    let opened = fixture.limit.stats().neg_opens;
    let (hung_up, ()) = tokio::join!(
        run_sweep(request(range), &relay, &mut sink, &store, &cancel),
        async {
            assert!(
                fixture
                    .limit
                    .wait_for(Duration::from_secs(20), |stats| stats.neg_opens > opened)
                    .await
            );
            fixture.limit.drop_all_connections();
        }
    );
    assert_eq!(hung_up.end, SweepEnd::InconclusiveSecond { second: T0 });
    assert!(sink.slices.is_empty());
    wait_connected(&fixture.sdk, &fixture.limit.url()).await;

    fixture.limit.set_neg_fault(NegFault::None);
    fixture.limit.withhold_id_fetch_events(1);
    let withheld = run_sweep(request(range), &relay, &mut sink, &store, &cancel).await;
    assert_eq!(withheld.end, SweepEnd::InconclusiveSecond { second: T0 });
    assert!(sink.slices.is_empty());

    fixture.limit.withhold_id_fetch_events(0);
    let proved = run_sweep(request(range), &relay, &mut sink, &store, &cancel).await;
    assert_eq!(proved.end, SweepEnd::Finished);
    assert_eq!(sink.slices.len(), 1);
    assert_eq!(sink.slices[0].proof, SliceProof::Negentropy);
    assert_eq!(sink.events, [event]);
}

/// A connection lost after the relay began to answer a second's comparison is
/// lost like any other: the relay takes NIP-77 messages, so its drop refuses
/// nothing. Its caller must not count it as an answer without progress.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_lost_after_the_relay_answered_a_second_reads_as_unreachable() {
    let fixture = Fixture::new().await;
    fixture
        .store(&[group_event(&Keys::generate(), GROUP, T0, 0)])
        .await;
    fixture.limit.set_neg_fault(NegFault::StallAfterReply);
    let relay = SdkSweepRelay::from_optional_caps(
        &fixture.sdk,
        RelayUrl::parse(&fixture.limit.url()).unwrap(),
        None,
        Duration::from_secs(10),
    );
    let range = SweepRange {
        since: T0,
        until: T0,
    };
    let (mut sink, store, cancel) = (
        Sink::default(),
        MemoryStore::default(),
        CancellationToken::new(),
    );
    let (report, ()) = tokio::join!(
        run_sweep(request(range), &relay, &mut sink, &store, &cancel),
        async {
            // The client's next message shows that it read the relay's first.
            assert!(
                fixture
                    .limit
                    .wait_for(Duration::from_secs(20), |stats| {
                        stats.neg_fingerprint_rounds > 0
                    })
                    .await
            );
            fixture.limit.drop_all_connections();
        }
    );
    assert_eq!(
        report.end,
        SweepEnd::Unreachable(UnreachableKind::Disconnected)
    );
    assert_eq!(report.outcome(), SweepOutcomeKind::RelayUnreachable);
    assert!(sink.slices.is_empty());
}

/// A relay past its NIP-77 session cap may say so and drop the connection. The
/// sweep waits, then asks again, perhaps before the relay is back. Nothing went
/// out then, so nothing was refused: the relay is unreachable, and its second
/// is no answer without progress.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_is_not_held_against_a_relay_that_has_not_reconnected() {
    let fixture = Fixture::with_relay_options(
        LimitConfig {
            max_neg_sessions: 0,
            ..LimitConfig::default()
        },
        slow_retry_options(),
    )
    .await;
    fixture
        .store(&[group_event(&Keys::generate(), GROUP, T0, 0)])
        .await;
    let url = RelayUrl::parse(&fixture.limit.url()).unwrap();
    let sdk_relay = fixture.sdk.client().relay(&url).await.unwrap().unwrap();
    let mut seen = sdk_relay.notifications();
    let relay = SdkSweepRelay::from_optional_caps(&fixture.sdk, url, None, Duration::from_secs(20));

    let (capped, ()) = tokio::join!(relay.fetch_second(GROUP_ROUTE, T0, None), async {
        // The client must read the NOTICE before the connection ends.
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let update = seen.next().await.expect("the relay stays in the pool");
                if matches!(&update, RelayNotification::Message { message }
                    if matches!(message.as_ref(), RelayMessage::Notice(_)))
                {
                    break;
                }
            }
        })
        .await
        .expect("the client reads the NOTICE");
        fixture.limit.drop_all_connections();
    });
    assert!(
        matches!(
            capped,
            SecondReply::Closed(ClosedReason(Some(
                TransportEndpointRejectionCategory::RateLimited
            )))
        ),
        "{capped:?}"
    );

    tokio::time::timeout(Duration::from_secs(20), async {
        while sdk_relay.status() == RelayStatus::Connected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the client notices the drop");
    let again = relay.fetch_second(GROUP_ROUTE, T0, None).await;
    assert!(
        matches!(
            again,
            SecondReply::Unreachable(UnreachableKind::Disconnected)
        ),
        "{again:?}"
    );
}

/// A relay that drops while nine calls ask about a second had been sent only
/// the eight comparisons a relay is allowed at once. Those it left unanswered,
/// perhaps as its refusal. The ninth still waited for its turn, so it was
/// never asked and refused nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_still_waiting_its_turn_when_the_relay_drops_was_not_refused() {
    const AT_ONCE: usize = 8;
    let fixture = Fixture::with_relay_options(LimitConfig::default(), slow_retry_options()).await;
    fixture.limit.set_neg_fault(NegFault::SilentOpen);
    let relay = SdkSweepRelay::from_optional_caps(
        &fixture.sdk,
        RelayUrl::parse(&fixture.limit.url()).unwrap(),
        None,
        Duration::from_secs(20),
    );

    let calls = (0..=AT_ONCE).map(|_| relay.fetch_second(GROUP_ROUTE, T0, None));
    let (replies, ()) = tokio::join!(join_all(calls), async {
        assert!(
            fixture
                .limit
                .wait_for(Duration::from_secs(20), |stats| stats.neg_opens == AT_ONCE)
                .await
        );
        fixture.limit.drop_all_connections();
    });

    let asked = replies
        .iter()
        .filter(|reply| matches!(reply, SecondReply::Inconclusive))
        .count();
    let never_asked = replies
        .iter()
        .filter(|reply| {
            matches!(
                reply,
                SecondReply::Unreachable(UnreachableKind::Disconnected)
            )
        })
        .count();
    assert_eq!((asked, never_asked), (AT_ONCE, 1), "{replies:?}");
    assert_eq!(fixture.limit.stats().neg_opens, AT_ONCE);
}

/// This client's own shutdown cuts the exchange of a second as it cuts any
/// other request: the relay said nothing about the second, document or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_that_cuts_a_second_reads_as_a_lost_connection() {
    for caps in [None, RelayCaps::from_nip11_json(STRFRY_NIP11).ok()] {
        let fixture = Fixture::new().await;
        fixture
            .store(&[group_event(&Keys::generate(), GROUP, T0, 0)])
            .await;
        fixture.limit.set_neg_fault(NegFault::SilentOpen);
        let relay = SdkSweepRelay::from_optional_caps(
            &fixture.sdk,
            RelayUrl::parse(&fixture.limit.url()).unwrap(),
            caps,
            Duration::from_secs(10),
        );
        let (reply, ()) = tokio::join!(relay.fetch_second(GROUP_ROUTE, T0, None), async {
            assert!(
                fixture
                    .limit
                    .wait_for(Duration::from_secs(20), |stats| stats.neg_opens > 0)
                    .await
            );
            fixture.sdk.shutdown().await;
        });
        assert!(
            matches!(
                reply,
                SecondReply::Unreachable(UnreachableKind::Disconnected)
            ),
            "{caps:?}: {reply:?}"
        );
    }
}

/// A saturated second's exchange fits in one request timeout, not the longer
/// limit of a comparison: a sweep's deadline allows for no more, and would cut
/// a relay that never converges before it could be held to account. The time
/// left here is a quarter more than that timeout, as after some four seconds of
/// slices in production.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_that_never_converges_times_out_within_the_sweep_deadline() {
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
    let fixture = Fixture::new().await;
    fixture
        .store(&[group_event(&Keys::generate(), GROUP, T0, 0)])
        .await;
    fixture.limit.set_neg_fault(NegFault::FingerprintLoop);
    let relay = SdkSweepRelay::new(
        &fixture.sdk,
        RelayUrl::parse(&fixture.limit.url()).unwrap(),
        RelayCaps {
            max_limit: Some(1),
            negentropy: true,
        },
        REQUEST_TIMEOUT,
    );
    let report = run_sweep(
        SweepRequest {
            deadline: Some(tokio::time::Instant::now() + REQUEST_TIMEOUT * 5 / 4),
            ..request(SweepRange {
                since: T0,
                until: T0,
            })
        },
        &relay,
        &mut Sink::default(),
        &MemoryStore::default(),
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(report.end, SweepEnd::Unreachable(UnreachableKind::TimedOut));
    assert!(fixture.limit.stats().neg_fingerprint_rounds > 1);
}

/// A NIP-77 relay that answers a busy second inconclusively, by listing its
/// ids and then withholding one, by sending a NEG-MSG the client cannot
/// parse, or by repeating each event of an id fetch until a one-id reply
/// overruns its budget, has not shown the second unprovable: the sweep ends
/// on an inconclusive second, not a saturated one, and asking again under
/// the same caps proves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inconclusive_second_is_retried_not_saturated() {
    for fault in ["withheld id", "malformed NEG-MSG", "repeated id events"] {
        let fixture = Fixture::new().await;
        let (events, wanted, burst) = backlog();
        fixture.store(&events).await;
        match fault {
            "withheld id" => fixture.limit.withhold_id_fetch_events(1),
            "malformed NEG-MSG" => fixture.limit.set_neg_fault(NegFault::MalformedReply),
            _ => fixture.limit.repeat_id_fetch_events(3),
        }
        let relay = fixture.relay();
        let store = MemoryStore::default();
        let mut sink = Sink::default();
        let report = sink.sweep(&relay, range(), &store).await;
        let stats = fixture.limit.stats();
        assert_eq!(
            (
                stats.withheld_id_events,
                stats.malformed_neg_replies > 0,
                stats.repeated_id_events > 0,
            ),
            match fault {
                "withheld id" => (1, false, false),
                "malformed NEG-MSG" => (0, true, false),
                _ => (0, false, true),
            },
            "{fault}"
        );
        assert_eq!(
            report.end,
            SweepEnd::InconclusiveSecond { second: burst },
            "{fault}: {report:?}"
        );
        assert_eq!(
            report.cursor.map(|cursor| cursor.next_since),
            Some(burst),
            "{fault}"
        );
        fixture.limit.set_neg_fault(NegFault::None);
        fixture.limit.repeat_id_fetch_events(1);
        let report = sink.sweep(&relay, range(), &store).await;
        assert_eq!(report.end, SweepEnd::Finished, "{fault}: {report:?}");
        assert_once_in_order(&sink, &wanted);
    }
}

/// A relay's full raw page can lose an event at SDK validation. Its 499
/// accepted events are not a below-cap certificate: every one of the 1,200
/// valid historical events must still be swept and admitted exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filtered_full_page_still_owes_all_valid_history() {
    let fixture = Fixture::new().await;
    let keys = Keys::generate();
    let events = (0..1_200)
        .map(|n| group_event(&keys, GROUP, T0 + n as u64 * DAY / 1_200, n))
        .collect::<Vec<_>>();
    let wanted = event_ids(&events);
    fixture.store(&events).await;
    let mut invalid = group_event(&keys, GROUP, T0 + DAY - 1, 1_200);
    invalid.sig = group_event(&keys, GROUP, T0 + DAY - 2, 1_201).sig;
    assert!(
        invalid.verify().is_err(),
        "the fixture must be filtered by SDK validation"
    );
    // The database fixture bypasses publish-time validation, as a relay may
    // return malformed historical data to an otherwise valid query.
    fixture.store(&[invalid]).await;
    let relay = fixture.relay();
    let reply = relay
        .fetch_slice(SliceQuery {
            route: GROUP_ROUTE,
            since: T0,
            until: T0 + DAY - 1,
            limit: Some(500),
        })
        .await;
    match reply {
        SliceReply::Answered {
            events,
            received,
            more,
        } => {
            assert_eq!(received, 500, "raw page fullness survives validation");
            assert_eq!(events.len(), 499, "exactly one raw event was filtered");
            assert!(!more, "strfry supplies no more hint to rescue the proof");
        }
        other => panic!("expected a filtered full reply, got {other:?}"),
    }
    let store = MemoryStore::default();
    let mut sink = Sink::default();
    let report = sink.sweep(&relay, range(), &store).await;
    assert_eq!(report.end, SweepEnd::Finished, "{report:?}");
    assert!(
        report.stats.halvings > 0,
        "a full page cannot certify the entire window"
    );
    assert_once_in_order(&sink, &wanted);
    assert_eq!(report.covered.first().unwrap().since, T0);
    assert_eq!(report.covered.last().unwrap().until, T0 + DAY - 1);
    for pair in report.covered.windows(2) {
        assert_eq!(
            pair[0].until + 1,
            pair[1].since,
            "coverage has no missing strip"
        );
    }
    let again = Sink::default().sweep(&relay, range(), &store).await;
    assert_eq!(again.end, SweepEnd::Finished);
    assert_eq!(
        again.stats.requests, 0,
        "completed cursor never refetches the range"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sweep_resumes_over_the_wire_without_refetching() {
    let fixture = Fixture::new().await;
    let (events, wanted, _) = backlog();
    fixture.store(&events).await;
    let through = Arc::new(Mutex::new(None));
    let relay = UncoveredSdkRelay {
        relay: fixture.relay(),
        covered_through: through.clone(),
    };
    let store = MemoryStore::default();
    let mut sink = Sink {
        covered_through: Some(through),
        ..Sink::default()
    };
    let mut attempts = 0;
    loop {
        attempts += 1;
        assert!(attempts < 50);
        let cancel = CancellationToken::new();
        sink.cancel_after = Some((sink.slices.len() + 2, cancel.clone()));
        let report = run_sweep(request(range()), &relay, &mut sink, &store, &cancel).await;
        if report.end == SweepEnd::Finished {
            break;
        }
        assert_eq!(report.end, SweepEnd::Cancelled);
    }
    assert!(attempts > 2);
    let mut next = T0;
    for slice in &sink.slices {
        assert_eq!(slice.since, next, "slices must not overlap or skip");
        next = slice.until + 1;
    }
    assert_once_in_order(&sink, &wanted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_limited_closed_is_waited_out() {
    let fixture = Fixture::new().await;
    let (events, wanted, _) = backlog();
    fixture.store(&events).await;
    fixture.limit.rate_limit_next_reqs(3);
    let relay = fixture.relay();
    let mut sink = Sink::default();
    let report = sink.sweep(&relay, range(), &MemoryStore::default()).await;
    assert_eq!(report.end, SweepEnd::Finished, "{report:?}");
    assert_eq!(report.stats.rate_limited_waits, 3);
    assert_once_in_order(&sink, &wanted);
}

/// A relay that ends a slice with NIP-67 `auth` may hold events back until
/// the client authenticates (mdk#3689). A client that cannot authenticate
/// gets no retry, so the reply stands as an `auth-required:` refusal would,
/// never a covered slice: nothing is admitted and the cursor stays, so the
/// slice stays owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_auth_hint_leaves_the_slice_owed() {
    let fixture = Fixture::new().await;
    let keys = Keys::generate();
    // Far below the cap: without the hint, one reply would prove the day.
    let events = (0..10)
        .map(|n| group_event(&keys, GROUP, T0 + (n as u64) * 3_600, n))
        .collect::<Vec<_>>();
    fixture.store(&events).await;
    fixture.limit.auth_hint_next_eoses(1);
    let store = MemoryStore::default();
    let mut sink = Sink::default();
    let report = sink.sweep(&fixture.relay(), range(), &store).await;
    assert_eq!(
        report.end,
        SweepEnd::Refused(ClosedReason(Some(
            TransportEndpointRejectionCategory::AuthRequired
        ))),
        "{report:?}"
    );
    assert_eq!(fixture.limit.stats().auth_hints, 1);
    assert!(report.covered.is_empty(), "{:?}", report.covered);
    assert!(sink.slices.is_empty() && sink.events.is_empty());
    assert!(
        store
            .0
            .lock()
            .unwrap()
            .is_none_or(|cursor| cursor.next_since == T0),
        "the cursor stays at the slice"
    );
}

async fn auth_relay(
    mut on_req: impl FnMut(&str, &serde_json::Value, &mut bool) -> Vec<serde_json::Value>
    + Send
    + 'static,
) -> (RelayUrl, tokio::task::JoinHandle<()>) {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as Ws;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = RelayUrl::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let mut authenticated = false;
        while let Some(Ok(message)) = socket.next().await {
            let Ws::Text(text) = message else {
                continue;
            };
            let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
            let replies = match (frame[0].as_str(), frame[1].as_str()) {
                (Some("REQ"), Some(id)) => on_req(id, &frame[2], &mut authenticated),
                (Some("AUTH"), _) => {
                    authenticated = true;
                    vec![serde_json::json!(["OK", frame[1]["id"], true, ""])]
                }
                _ => Vec::new(),
            };
            for reply in replies {
                if socket
                    .send(Ws::Text(reply.to_string().into()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });
    (url, server)
}

/// A relay that answers each REQ whose number `challenged` lists with the
/// oldest `before_auth` of the events its `since`/`until` match, a new AUTH
/// challenge and NIP-67 `auth`, holding the rest back until the client
/// authenticates again. Once authenticated it answers each other REQ with the
/// newest `cap` of them: a cap it publishes nowhere. A REQ sent while it
/// awaits AUTH is refused.
async fn auth_gated_clamping_relay(
    events: Vec<Event>,
    challenged: &'static [usize],
    before_auth: usize,
    cap: usize,
) -> (RelayUrl, tokio::task::JoinHandle<()>) {
    let mut reqs = 0;
    auth_relay(move |id, filter, authenticated| {
        reqs += 1;
        let since = filter["since"].as_u64().unwrap_or(0);
        let until = filter["until"].as_u64().unwrap_or(u64::MAX);
        let mut matched = events
            .iter()
            .filter(|event| (since..=until).contains(&event.created_at.as_secs()))
            .collect::<Vec<_>>();
        matched.sort_by_key(|event| std::cmp::Reverse(event.created_at));
        if challenged.contains(&reqs) {
            *authenticated = false;
            let mut frames = matched
                .iter()
                .rev()
                .take(before_auth)
                .map(|event| serde_json::json!(["EVENT", id, event]))
                .collect::<Vec<_>>();
            frames.push(serde_json::json!(["AUTH", format!("challenge {reqs}")]));
            frames.push(serde_json::json!(["EOSE", id, ["auth"]]));
            frames
        } else if !*authenticated {
            vec![serde_json::json!([
                "CLOSED",
                id,
                "auth-required: too early"
            ])]
        } else {
            let mut frames = matched
                .into_iter()
                .take(cap)
                .map(|event| serde_json::json!(["EVENT", id, event]))
                .collect::<Vec<_>>();
            frames.push(serde_json::json!(["EOSE", id]));
            frames
        }
    })
    .await
}

/// An SDK client that authenticates, connected to `url`, and its sweep
/// relay with `max_limit`.
async fn authenticating_sweep(
    url: RelayUrl,
    max_limit: Option<u32>,
) -> (NostrSdkRelayClient, SdkSweepRelay) {
    let sdk = NostrSdkRelayClient::from_builder(
        Client::builder().authenticator(SignerAuthenticator::new(Keys::generate())),
    );
    sdk.client().add_relay(&url).await.unwrap();
    sdk.client().connect().await;
    let caps = RelayCaps {
        max_limit,
        negentropy: false,
    };
    let relay = SdkSweepRelay::new(&sdk, url, caps, Duration::from_secs(5));
    (sdk, relay)
}

/// Counting pre-AUTH events together with the authenticated retry would teach
/// a relay with no published cap one larger than it is, and the next clamped
/// page would then pass as complete (mdk#3689). Because history slices discard
/// pre-AUTH events and retry on the full budget as one clean authenticated
/// page (mdk#5203), only that authenticated page counts, no slice is covered
/// without every event in it, and the cap learned is the relay's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slice_retried_after_authentication_proves_nothing() {
    let keys = Keys::generate();
    let older = group_event(&keys, GROUP, T0 + 10, 0);
    let newer = group_event(&keys, GROUP, T0 + 20, 1);
    let (url, server) =
        auth_gated_clamping_relay(vec![older.clone(), newer.clone()], &[1], 1, 1).await;
    let (sdk, relay) = authenticating_sweep(url, None).await;
    let mut sink = Sink::default();
    let report = sink
        .sweep(
            &relay,
            SweepRange {
                since: T0,
                until: T0 + 99,
            },
            &MemoryStore::default(),
        )
        .await;
    assert!(
        report
            .covered
            .first()
            .is_some_and(|slice| slice.since == T0),
        "the empty seconds before the first event are covered: {report:?}"
    );
    assert_eq!(
        report.cursor.and_then(|cursor| cursor.observed_cap),
        Some(1),
        "{report:?}"
    );
    let admitted = event_ids(&sink.events);
    for event in [&older, &newer] {
        let second = event.created_at.as_secs();
        if report
            .covered
            .iter()
            .any(|slice| (slice.since..=slice.until).contains(&second))
        {
            assert!(
                admitted.contains(&event.id),
                "second {second} covered without its event: {report:?}"
            );
        }
    }
    sdk.shutdown().await;
    server.abort();
}

/// A one-second slice cannot split, so a reply retried after authentication
/// there must not fall through to NIP-77 (mdk#3689): on a relay without it,
/// that records a second the relay cannot prove while the authenticated
/// relay would answer it. Running the post-AUTH retry on the full budget as
/// one clean authenticated page (mdk#5203) proves it by count even when the
/// relay sent the whole second before asking to authenticate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_one_second_slice_retried_after_authentication_is_proven() {
    let keys = Keys::generate();
    for (events, before_auth) in [(1, 1), (6, 6)] {
        let case = format!("{events} events, {before_auth} before auth");
        let stored = (0..events)
            .map(|n| group_event(&keys, GROUP, T0 + 10, n))
            .collect::<Vec<_>>();
        let (url, server) = auth_gated_clamping_relay(stored.clone(), &[1], before_auth, 500).await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let mut sink = Sink::default();
        let report = sink
            .sweep(
                &relay,
                SweepRange {
                    since: T0 + 10,
                    until: T0 + 10,
                },
                &MemoryStore::default(),
            )
            .await;
        assert_eq!(report.end, SweepEnd::Finished, "{case}: {report:?}");
        assert!(
            matches!(
                report.covered.as_slice(),
                [slice] if matches!(slice.proof, SliceProof::BelowCap { cap: 10, .. })
            ),
            "{case}: {report:?}"
        );
        assert_eq!(event_ids(&sink.events), event_ids(&stored), "{case}");
        sdk.shutdown().await;
        server.abort();
    }
}

/// A relay that challenges the clean authenticated retry again stands as an
/// `auth-required` refusal and leaves the slice owed, rather than retrying a
/// second time or recording a second the relay cannot prove (mdk#3689, mdk#5203).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_ask_challenged_again_stands_as_a_refusal() {
    let keys = Keys::generate();
    let stored = (0..6)
        .map(|n| group_event(&keys, GROUP, T0 + 10, n))
        .collect::<Vec<_>>();
    // REQ 1 and the clean authenticated retry (REQ 2) are both challenged.
    let (url, server) = auth_gated_clamping_relay(stored, &[1, 2], 6, 500).await;
    let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
    let store = MemoryStore::default();
    let mut sink = Sink::default();
    let report = sink
        .sweep(
            &relay,
            SweepRange {
                since: T0 + 10,
                until: T0 + 10,
            },
            &store,
        )
        .await;
    assert_eq!(
        report.end,
        SweepEnd::Refused(ClosedReason(Some(
            TransportEndpointRejectionCategory::AuthRequired
        ))),
        "{report:?}"
    );
    assert!(
        report.covered.is_empty() && sink.events.is_empty(),
        "{report:?}"
    );
    assert!(
        store
            .0
            .lock()
            .unwrap()
            .is_none_or(|cursor| cursor.next_since == T0 + 10),
        "the cursor stays at the slice"
    );
    sdk.shutdown().await;
    server.abort();
}

/// A relay that requires NIP-42 AUTH before serving any events (either via
/// `CLOSED "auth-required:..."` or a zero-event NIP-67 `EOSE ["auth"]`) leaves
/// the first attempt with zero EVENT frames: the post-AUTH retry ran on the
/// full budget as one clean authenticated page, so `SdkSweepRelay::fetch_slice`
/// must accept it directly instead of discarding the page and issuing a third
/// identical REQ on the wire (mdk#3941).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_item_auth_retry_does_not_discard_page_or_issue_third_req() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for (case, use_closed_refusal) in [
        ("closed_auth_required", true),
        ("empty_eose_auth_hint", false),
    ] {
        let keys = Keys::generate();
        let stored = (0..6)
            .map(|n| group_event(&keys, GROUP, T0 + 10 + n as u64, n))
            .collect::<Vec<_>>();
        let expected_bytes: u64 = stored.iter().map(|e| e.as_json().len() as u64).sum();
        let reqs = Arc::new(AtomicUsize::new(0));
        let reqs_server = reqs.clone();
        let events_server = stored.clone();

        let (url, server) = auth_relay(move |id, _, authenticated| {
            reqs_server.fetch_add(1, Ordering::SeqCst);
            if !*authenticated {
                let terminal = if use_closed_refusal {
                    serde_json::json!(["CLOSED", id, "auth-required: sign in"])
                } else {
                    serde_json::json!(["EOSE", id, ["auth"]])
                };
                vec![serde_json::json!(["AUTH", "challenge-1"]), terminal]
            } else {
                let mut frames = events_server
                    .iter()
                    .rev()
                    .map(|event| serde_json::json!(["EVENT", id, event]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["EOSE", id]));
                frames
            }
        })
        .await;

        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let mut sink = Sink::default();
        let report = sink
            .sweep(
                &relay,
                SweepRange {
                    since: T0,
                    until: T0 + 100,
                },
                &MemoryStore::default(),
            )
            .await;

        assert_eq!(report.end, SweepEnd::Finished, "{case}: {report:?}");
        assert!(
            matches!(
                report.covered.as_slice(),
                [slice] if matches!(slice.proof, SliceProof::BelowCap { received: 6, cap: 10 })
            ),
            "{case}: {report:?}"
        );
        assert_eq!(event_ids(&sink.events), event_ids(&stored), "{case}");
        assert_eq!(
            reqs.load(Ordering::SeqCst),
            2,
            "{case}: expected 1 challenged REQ + 1 authenticated retry, no 3rd REQ"
        );
        assert_eq!(
            relay.take_fetched_bytes(),
            expected_bytes,
            "{case}: page bytes must be fetched and metered once"
        );
        sdk.shutdown().await;
        server.abort();
    }
}

/// A slice receiving nonzero pre-AUTH events followed by `CLOSED auth-required:`
/// or a NIP-67 `EOSE ["auth"]` hint must retry once with the full budget as a
/// clean authenticated page (2 REQs total, not 3), metering all wire EVENT
/// bytes read across both attempts for both single-route and batched slices
/// (mdk#5203).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nonzero_pre_auth_slice_retry_completes_in_two_reqs_with_clean_budget() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let group_a = GROUP;
    let group_b = [0x22; 32];

    for (case, use_closed_refusal, batched) in [
        ("single_closed_auth_required", true, false),
        ("single_eose_auth_hint", false, false),
        ("batched_closed_auth_required", true, true),
        ("batched_eose_auth_hint", false, true),
    ] {
        let keys = Keys::generate();
        let stored = (0..6)
            .map(|n| {
                let group = if batched && n % 2 == 1 {
                    group_b
                } else {
                    group_a
                };
                group_event(&keys, group, T0 + 10 + n as u64, n)
            })
            .collect::<Vec<_>>();
        let pre_auth_events: Vec<Event> = stored.iter().take(2).cloned().collect();
        let expected_bytes: u64 = pre_auth_events
            .iter()
            .chain(stored.iter())
            .map(|e| e.as_json().len() as u64)
            .sum();

        let reqs = Arc::new(AtomicUsize::new(0));
        let sent_events = Arc::new(AtomicUsize::new(0));
        let reqs_server = reqs.clone();
        let sent_events_server = sent_events.clone();
        let pre_auth_server = pre_auth_events.clone();
        let all_events_server = stored.clone();

        let (url, server) = auth_relay(move |id, _, authenticated| {
            reqs_server.fetch_add(1, Ordering::SeqCst);
            if !*authenticated {
                let mut frames = pre_auth_server
                    .iter()
                    .map(|event| serde_json::json!(["EVENT", id, event]))
                    .collect::<Vec<_>>();
                sent_events_server.fetch_add(frames.len(), Ordering::SeqCst);
                frames.push(serde_json::json!(["AUTH", "challenge-1"]));
                frames.push(if use_closed_refusal {
                    serde_json::json!(["CLOSED", id, "auth-required: sign in"])
                } else {
                    serde_json::json!(["EOSE", id, ["auth"]])
                });
                frames
            } else {
                let mut frames = all_events_server
                    .iter()
                    .rev()
                    .map(|event| serde_json::json!(["EVENT", id, event]))
                    .collect::<Vec<_>>();
                sent_events_server.fetch_add(frames.len(), Ordering::SeqCst);
                frames.push(serde_json::json!(["EOSE", id]));
                frames
            }
        })
        .await;

        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        if batched {
            let reply = relay
                .fetch_group_batch_slice(GroupBatchSliceQuery {
                    nostr_group_ids: vec![group_a, group_b],
                    since: T0,
                    until: T0 + 100,
                    limit: Some(10),
                })
                .await
                .expect("SdkSweepRelay supports group batching");
            let SliceReply::Answered {
                events,
                received,
                more,
            } = reply
            else {
                panic!("{case}: expected Answered, got {reply:?}");
            };
            assert_eq!(received, 6, "{case}");
            assert!(!more, "{case}");
            assert_eq!(event_ids(&events), event_ids(&stored), "{case}");
        } else {
            let mut sink = Sink::default();
            let report = sink
                .sweep(
                    &relay,
                    SweepRange {
                        since: T0,
                        until: T0 + 100,
                    },
                    &MemoryStore::default(),
                )
                .await;
            assert_eq!(report.end, SweepEnd::Finished, "{case}: {report:?}");
            assert!(
                matches!(
                    report.covered.as_slice(),
                    [slice] if matches!(slice.proof, SliceProof::BelowCap { received: 6, cap: 10 })
                ),
                "{case}: {report:?}"
            );
            assert_eq!(event_ids(&sink.events), event_ids(&stored), "{case}");
        }

        assert_eq!(
            reqs.load(Ordering::SeqCst),
            2,
            "{case}: expected 1 challenged REQ + 1 clean authenticated retry, no 3rd REQ"
        );
        assert_eq!(
            sent_events.load(Ordering::SeqCst),
            8,
            "{case}: expected 2 pre-AUTH + 6 post-AUTH EVENT frames, not a third-REQ refetch"
        );
        assert_eq!(
            relay.take_fetched_events(),
            8,
            "{case}: fetched_events must count both pre-AUTH and clean post-AUTH raw EVENT frames"
        );
        assert_eq!(
            relay.take_fetched_bytes(),
            expected_bytes,
            "{case}: fetched_bytes must meter pre-AUTH and clean post-AUTH wire bytes once"
        );
        sdk.shutdown().await;
        server.abort();
    }
}

/// On a nonzero pre-AUTH slice retry, the clean authenticated retry runs on the
/// full item and byte budgets and preserves cut limits and NIP-67 `more` hints
/// without issuing a third REQ (mdk#5203).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nonzero_pre_auth_slice_retry_enforces_full_budget_cut_and_more_hint() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let keys = Keys::generate();
    let stored = (0..6)
        .map(|n| group_event(&keys, GROUP, T0 + 10 + n as u64, n))
        .collect::<Vec<_>>();
    let pre_auth: Vec<Event> = stored.iter().take(2).cloned().collect();
    let post_auth_bytes: usize = stored.iter().map(|e| e.as_json().len()).sum();

    // 1. ItemLimit cut on the clean full-budget retry (cap=4 => max_items=5,
    //    relay sends 6 events after AUTH): cuts in 2 REQs and returns more=true.
    {
        let reqs = Arc::new(AtomicUsize::new(0));
        let reqs_server = reqs.clone();
        let pre = pre_auth.clone();
        let all = stored.clone();
        let (url, server) = auth_relay(move |id, _, authenticated| {
            reqs_server.fetch_add(1, Ordering::SeqCst);
            if !*authenticated {
                let mut frames = pre
                    .iter()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["AUTH", "challenge-cut"]));
                frames.push(serde_json::json!(["EOSE", id, ["auth"]]));
                frames
            } else {
                let mut frames = all
                    .iter()
                    .rev()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["EOSE", id]));
                frames
            }
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(4)).await;
        let reply = relay
            .fetch_slice(SliceQuery {
                route: SweepRoute::Group {
                    nostr_group_id: GROUP,
                },
                since: T0,
                until: T0 + 100,
                limit: Some(4),
            })
            .await;
        assert!(
            matches!(
                reply,
                SliceReply::Answered {
                    ref events,
                    received: usize::MAX,
                    more: true
                } if events.is_empty()
            ),
            "expected ItemLimit cut to map to Answered(received=MAX, more=true), got {reply:?}"
        );
        assert_eq!(reqs.load(Ordering::SeqCst), 2);
        sdk.shutdown().await;
        server.abort();
    }

    // 2. Byte budget fits the 6 post-AUTH events alone, not pre-AUTH + post-AUTH:
    //    clean full-budget retry succeeds in 2 REQs instead of cutting.
    //    When the post-AUTH page itself exceeds the byte budget (post_auth_bytes - 1),
    //    it cuts cleanly in 2 REQs with `received: usize::MAX, more: true`.
    for (byte_budget, expect_cut) in [(post_auth_bytes, false), (post_auth_bytes - 1, true)] {
        let reqs = Arc::new(AtomicUsize::new(0));
        let reqs_server = reqs.clone();
        let pre = pre_auth.clone();
        let all = stored.clone();
        let (url, server) = auth_relay(move |id, _, authenticated| {
            reqs_server.fetch_add(1, Ordering::SeqCst);
            if !*authenticated {
                let mut frames = pre
                    .iter()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["AUTH", "challenge-bytes"]));
                frames.push(serde_json::json!(["EOSE", id, ["auth"]]));
                frames
            } else {
                let mut frames = all
                    .iter()
                    .rev()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["EOSE", id]));
                frames
            }
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let relay = relay.with_reply_max_bytes(byte_budget);
        let reply = relay
            .fetch_slice(SliceQuery {
                route: SweepRoute::Group {
                    nostr_group_id: GROUP,
                },
                since: T0,
                until: T0 + 100,
                limit: Some(10),
            })
            .await;
        if expect_cut {
            assert!(
                matches!(
                    reply,
                    SliceReply::Answered {
                        ref events,
                        received: usize::MAX,
                        more: true
                    } if events.is_empty()
                ),
                "expected ByteLimit cut to map to Answered(received=MAX, more=true), got {reply:?}"
            );
        } else {
            assert!(
                matches!(
                    reply,
                    SliceReply::Answered {
                        ref events,
                        received: 6,
                        more: false
                    } if event_ids(events) == event_ids(&stored)
                ),
                "clean retry should have full byte budget, got {reply:?}"
            );
        }
        assert_eq!(reqs.load(Ordering::SeqCst), 2);
        sdk.shutdown().await;
        server.abort();
    }

    // 3. NIP-67 `more` hint on the clean post-AUTH retry surfaces `more: true`
    //    in 2 REQs without a third REQ.
    {
        let reqs = Arc::new(AtomicUsize::new(0));
        let reqs_server = reqs.clone();
        let pre = pre_auth;
        let all = stored.clone();
        let (url, server) = auth_relay(move |id, _, authenticated| {
            reqs_server.fetch_add(1, Ordering::SeqCst);
            if !*authenticated {
                let mut frames = pre
                    .iter()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["AUTH", "challenge-more"]));
                frames.push(serde_json::json!(["EOSE", id, ["auth"]]));
                frames
            } else {
                let mut frames = all
                    .iter()
                    .rev()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["EOSE", id, ["more"]]));
                frames
            }
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice(SliceQuery {
                route: SweepRoute::Group {
                    nostr_group_id: GROUP,
                },
                since: T0,
                until: T0 + 100,
                limit: Some(10),
            })
            .await;
        assert!(
            matches!(
                reply,
                SliceReply::Answered {
                    ref events,
                    received: 6,
                    more: true
                } if event_ids(events) == event_ids(&stored)
            ),
            "expected more=true from clean retry, got {reply:?}"
        );
        assert_eq!(reqs.load(Ordering::SeqCst), 2);
        sdk.shutdown().await;
        server.abort();
    }
}

/// A budgeted slice receiving nonzero pre-AUTH events before `CLOSED auth-required:`
/// or NIP-67 `EOSE ["auth"]` must cap the clean post-AUTH retry to the remaining
/// event and byte allowance, count both pre-AUTH and post-AUTH raw frames in
/// `take_fetched_events()`, preserve clean single-page certification when the
/// authenticated page fits strictly inside the remaining allowance, and cut
/// (or skip the second REQ) when it would exceed the remaining allowance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nonzero_pre_auth_budgeted_slice_retry_enforces_remaining_allowance_and_accounting() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let keys = Keys::generate();
    let stored = (0..6)
        .map(|n| group_event(&keys, GROUP, T0 + 10 + n as u64, n))
        .collect::<Vec<_>>();
    let pre_auth: Vec<Event> = stored.iter().take(2).cloned().collect();
    let pre_auth_bytes: u64 = pre_auth.iter().map(|e| e.as_json().len() as u64).sum();
    let query = SliceQuery {
        route: SweepRoute::Group {
            nostr_group_id: GROUP,
        },
        since: T0,
        until: T0 + 100,
        limit: Some(10),
    };

    // 1. Clamped remaining event allowance (6 remaining, 2 pre-AUTH => retry
    //    asks for limit=4): relay honors limit=4, total raw items stay at 6
    //    (2 + 4), `more` is set to true so the clamped page cannot certify the
    //    slice, and `take_fetched_events()` counts all 6 raw frames.
    for (case, use_closed_refusal) in [("closed_auth_required", true), ("eose_auth_hint", false)] {
        let req_limits = Arc::new(Mutex::new(Vec::<Option<u64>>::new()));
        let req_limits_server = req_limits.clone();
        let pre = pre_auth.clone();
        let all = stored.clone();
        let post_expected: Vec<Event> = all.iter().rev().take(4).cloned().collect();
        let expected_bytes = pre_auth_bytes
            + post_expected
                .iter()
                .map(|e| e.as_json().len() as u64)
                .sum::<u64>();
        let (url, server) = auth_relay(move |id, filter, authenticated| {
            let limit = filter.get("limit").and_then(serde_json::Value::as_u64);
            req_limits_server.lock().unwrap().push(limit);
            if !*authenticated {
                let mut frames = pre
                    .iter()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["AUTH", "challenge-budget-clamp"]));
                frames.push(if use_closed_refusal {
                    serde_json::json!(["CLOSED", id, "auth-required: sign in"])
                } else {
                    serde_json::json!(["EOSE", id, ["auth"]])
                });
                frames
            } else {
                let take = limit.map_or(all.len(), |n| usize::try_from(n).unwrap_or(all.len()));
                let mut frames = all
                    .iter()
                    .rev()
                    .take(take)
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["EOSE", id]));
                frames
            }
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice_with_budget(
                query,
                SliceBudget {
                    max_events: 6,
                    max_bytes: u64::MAX,
                },
            )
            .await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: 4,
                    more: true
                } if event_ids(events) == event_ids(&post_expected)
            ),
            "{case}: clamped post-AUTH retry must return 4 events with more=true, got {reply:?}"
        );
        assert_eq!(
            *req_limits.lock().unwrap(),
            vec![Some(6), Some(4)],
            "{case}: post-AUTH retry must clamp Filter::limit to remaining 4 events"
        );
        assert_eq!(
            relay.take_fetched_events(),
            6,
            "{case}: fetched_events must count 2 pre-AUTH + 4 post-AUTH frames"
        );
        assert_eq!(
            relay.take_fetched_bytes(),
            expected_bytes,
            "{case}: fetched_bytes must count both attempts' wire bytes"
        );
        sdk.shutdown().await;
        server.abort();
    }

    // 2. Clean single-page certification holds when the authenticated page (3
    //    events) fits strictly inside the remaining event allowance (4 left of
    //    6 after 2 pre-AUTH frames).
    {
        let req_limits = Arc::new(Mutex::new(Vec::<Option<u64>>::new()));
        let req_limits_server = req_limits.clone();
        let pre = pre_auth.clone();
        let post_all: Vec<Event> = stored.iter().take(3).cloned().collect();
        let post_server = post_all.clone();
        let (url, server) = auth_relay(move |id, filter, authenticated| {
            let limit = filter.get("limit").and_then(serde_json::Value::as_u64);
            req_limits_server.lock().unwrap().push(limit);
            if !*authenticated {
                let mut frames = pre
                    .iter()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["AUTH", "challenge-budget-cert"]));
                frames.push(serde_json::json!(["EOSE", id, ["auth"]]));
                frames
            } else {
                let mut frames = post_server
                    .iter()
                    .rev()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["EOSE", id]));
                frames
            }
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice_with_budget(
                query,
                SliceBudget {
                    max_events: 6,
                    max_bytes: u64::MAX,
                },
            )
            .await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: 3,
                    more: false
                } if event_ids(events) == event_ids(&post_all)
            ),
            "post-AUTH page fitting strictly within remaining allowance must keep clean proof: {reply:?}"
        );
        assert_eq!(
            slice_count_proof(relay.caps(), None, 3, false),
            Some(SliceProof::BelowCap {
                received: 3,
                cap: 10
            })
        );
        assert_eq!(*req_limits.lock().unwrap(), vec![Some(6), Some(4)]);
        assert_eq!(
            relay.take_fetched_events(),
            5,
            "fetched_events must count 2 pre-AUTH + 3 post-AUTH frames"
        );
        sdk.shutdown().await;
        server.abort();
    }

    // 3. Relay ignoring the clamped retry limit (sending 6 events when only 4
    //    remain) is cut via ItemLimit after reading the 5th post-AUTH frame.
    {
        let reqs = Arc::new(AtomicUsize::new(0));
        let reqs_server = reqs.clone();
        let pre = pre_auth.clone();
        let all = stored.clone();
        let (url, server) = auth_relay(move |id, _, authenticated| {
            reqs_server.fetch_add(1, Ordering::SeqCst);
            if !*authenticated {
                let mut frames = pre
                    .iter()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["AUTH", "challenge-budget-ignore"]));
                frames.push(serde_json::json!(["EOSE", id, ["auth"]]));
                frames
            } else {
                let mut frames = all
                    .iter()
                    .rev()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["EOSE", id]));
                frames
            }
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice_with_budget(
                query,
                SliceBudget {
                    max_events: 6,
                    max_bytes: u64::MAX,
                },
            )
            .await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: usize::MAX,
                    more: true
                } if events.is_empty()
            ),
            "retry exceeding remaining item allowance must cut cleanly: {reply:?}"
        );
        assert_eq!(reqs.load(Ordering::SeqCst), 2);
        assert_eq!(
            relay.take_fetched_events(),
            7,
            "fetched_events must count 2 pre-AUTH + 5 post-AUTH frames read up to the ItemLimit cut"
        );
        sdk.shutdown().await;
        server.abort();
    }

    // 4. Pre-AUTH spending the entire event or byte allowance skips the second
    //    REQ cleanly, reports a cut, and meters the pre-AUTH frames and bytes;
    //    remaining bytes smaller than the post-AUTH page cut the retry via
    //    ByteLimit.
    let two_post_bytes: u64 = stored
        .iter()
        .rev()
        .take(2)
        .map(|e| e.as_json().len() as u64)
        .sum();
    for (case, budget, expected_reqs, expected_events) in [
        (
            "pre_auth_spends_event_budget",
            SliceBudget {
                max_events: 2,
                max_bytes: u64::MAX,
            },
            1usize,
            2u64,
        ),
        (
            "pre_auth_spends_byte_budget",
            SliceBudget {
                max_events: 10,
                max_bytes: pre_auth_bytes,
            },
            1usize,
            2u64,
        ),
        (
            "post_auth_hits_remaining_byte_budget",
            SliceBudget {
                max_events: 10,
                max_bytes: pre_auth_bytes + two_post_bytes,
            },
            2usize,
            5u64,
        ),
    ] {
        let reqs = Arc::new(AtomicUsize::new(0));
        let reqs_server = reqs.clone();
        let pre = pre_auth.clone();
        let all = stored.clone();
        let (url, server) = auth_relay(move |id, _, authenticated| {
            reqs_server.fetch_add(1, Ordering::SeqCst);
            if !*authenticated {
                let mut frames = pre
                    .iter()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["AUTH", "challenge-budget-bytes"]));
                frames.push(serde_json::json!(["EOSE", id, ["auth"]]));
                frames
            } else {
                let mut frames = all
                    .iter()
                    .rev()
                    .map(|e| serde_json::json!(["EVENT", id, e]))
                    .collect::<Vec<_>>();
                frames.push(serde_json::json!(["EOSE", id]));
                frames
            }
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay.fetch_slice_with_budget(query, budget).await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: usize::MAX,
                    more: true
                } if events.is_empty()
            ),
            "{case}: expected cut reply, got {reply:?}"
        );
        assert_eq!(reqs.load(Ordering::SeqCst), expected_reqs, "{case}");
        assert_eq!(relay.take_fetched_events(), expected_events, "{case}");
        if expected_reqs == 1 {
            assert_eq!(relay.take_fetched_bytes(), pre_auth_bytes, "{case}");
        }
        sdk.shutdown().await;
        server.abort();
    }
}

/// A budgeted SDK slice enforces `budget.max_bytes` against cumulative
/// `fetched_bytes` including discarded `EVENT` frames (such as expired events),
/// cutting immediately at the first crossing without reading further frames,
/// enforcing the reduced remaining byte allowance across post-AUTH retries,
/// and allowing exact-fit replies (`fetched_bytes == budget.max_bytes`) to
/// complete cleanly at EOSE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn budgeted_slice_enforces_max_bytes_on_discarded_frames_and_allows_exact_fit() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let keys = Keys::generate();
    let expired = EventBuilder::new(Kind::MlsGroupMessage, "expired-payload")
        .tags([
            Tag::custom("h", [hex::encode(GROUP)]),
            Tag::expiration(Timestamp::from_secs(1)),
        ])
        .custom_created_at(Timestamp::from_secs(T0 + 10))
        .finalize(&keys)
        .unwrap();
    let valid = group_event(&keys, GROUP, T0 + 20, 0);
    let second_valid = group_event(&keys, GROUP, T0 + 30, 1);
    let expired_frame_bytes = serde_json::json!(["EVENT", "~f0", &expired])
        .to_string()
        .len() as u64;
    let valid_bytes = valid.as_json().len() as u64;
    let query = SliceQuery {
        route: SweepRoute::Group {
            nostr_group_id: GROUP,
        },
        since: T0,
        until: T0 + 100,
        limit: Some(10),
    };

    // 1. Discarded (expired) frames crossing `budget.max_bytes` cut at the
    //    first crossing (2nd frame) without reading the remaining frames.
    {
        let expired_s = expired.clone();
        let valid_s = valid.clone();
        let (url, server) = auth_relay(move |id, _, _| {
            assert_eq!(id.len(), 3);
            vec![
                serde_json::json!(["EVENT", id, &expired_s]),
                serde_json::json!(["EVENT", id, &expired_s]),
                serde_json::json!(["EVENT", id, &expired_s]),
                serde_json::json!(["EVENT", id, &expired_s]),
                serde_json::json!(["EVENT", id, &valid_s]),
                serde_json::json!(["EOSE", id]),
            ]
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice_with_budget(
                query,
                SliceBudget {
                    max_events: 10,
                    max_bytes: 2 * expired_frame_bytes - 1,
                },
            )
            .await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: usize::MAX,
                    more: true
                } if events.is_empty()
            ),
            "crossing max_bytes via discarded frames must cut as unproven: {reply:?}"
        );
        assert_eq!(
            relay.take_fetched_events(),
            2,
            "collector must stop at the first crossing frame without reading further frames"
        );
        assert_eq!(relay.take_fetched_bytes(), 2 * expired_frame_bytes);
        sdk.shutdown().await;
        server.abort();
    }

    // 2. Discarded frame + valid event crossing `budget.max_bytes` (while
    //    admitted `event_bytes` alone stays below `budget.max_bytes`) cuts at
    //    the crossing frame without reading subsequent frames.
    {
        let expired_s = expired.clone();
        let valid_s = valid.clone();
        let (url, server) = auth_relay(move |id, _, _| {
            assert_eq!(id.len(), 3);
            vec![
                serde_json::json!(["EVENT", id, &expired_s]),
                serde_json::json!(["EVENT", id, &valid_s]),
                serde_json::json!(["EVENT", id, &second_valid]),
                serde_json::json!(["EOSE", id]),
            ]
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice_with_budget(
                query,
                SliceBudget {
                    max_events: 10,
                    max_bytes: expired_frame_bytes + valid_bytes - 1,
                },
            )
            .await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: usize::MAX,
                    more: true
                } if events.is_empty()
            ),
            "cumulative discarded+admitted bytes exceeding max_bytes must cut: {reply:?}"
        );
        assert_eq!(relay.take_fetched_events(), 2);
        assert_eq!(
            relay.take_fetched_bytes(),
            expired_frame_bytes + valid_bytes
        );
        sdk.shutdown().await;
        server.abort();
    }

    // 3. Exact-fit replies (`fetched_bytes == budget.max_bytes`) complete
    //    cleanly at EOSE for both mixed (discarded + admitted) and
    //    all-discarded pages.
    {
        let expired_s = expired.clone();
        let valid_s = valid.clone();
        let (url, server) = auth_relay(move |id, _, _| {
            assert_eq!(id.len(), 3);
            vec![
                serde_json::json!(["EVENT", id, &expired_s]),
                serde_json::json!(["EVENT", id, &valid_s]),
                serde_json::json!(["EOSE", id]),
            ]
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice_with_budget(
                query,
                SliceBudget {
                    max_events: 10,
                    max_bytes: expired_frame_bytes + valid_bytes,
                },
            )
            .await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: 2,
                    more: false
                } if event_ids(events) == HashSet::from([valid.id])
            ),
            "exact-fit mixed reply must complete cleanly at EOSE: {reply:?}"
        );
        assert_eq!(relay.take_fetched_events(), 2);
        assert_eq!(
            relay.take_fetched_bytes(),
            expired_frame_bytes + valid_bytes
        );
        sdk.shutdown().await;
        server.abort();
    }
    {
        let expired_s = expired.clone();
        let (url, server) = auth_relay(move |id, _, _| {
            assert_eq!(id.len(), 3);
            vec![
                serde_json::json!(["EVENT", id, &expired_s]),
                serde_json::json!(["EVENT", id, &expired_s]),
                serde_json::json!(["EOSE", id]),
            ]
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice_with_budget(
                query,
                SliceBudget {
                    max_events: 10,
                    max_bytes: 2 * expired_frame_bytes,
                },
            )
            .await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: 2,
                    more: false
                } if events.is_empty()
            ),
            "exact-fit all-discarded reply must complete cleanly at EOSE: {reply:?}"
        );
        assert_eq!(relay.take_fetched_events(), 2);
        assert_eq!(relay.take_fetched_bytes(), 2 * expired_frame_bytes);
        sdk.shutdown().await;
        server.abort();
    }

    // 4. Post-AUTH retry (`CleanRemainingBudget`) enforces the reduced
    //    `remaining_bytes` allowance against discarded frames too, cutting on
    //    the first crossing frame of the retry.
    {
        let reqs = Arc::new(AtomicUsize::new(0));
        let reqs_server = reqs.clone();
        let (url, server) = auth_relay(move |id, _, authenticated| {
            assert_eq!(id.len(), 3);
            reqs_server.fetch_add(1, Ordering::SeqCst);
            if !*authenticated {
                vec![
                    serde_json::json!(["EVENT", id, &expired]),
                    serde_json::json!(["AUTH", "challenge-discarded-retry"]),
                    serde_json::json!(["EOSE", id, ["auth"]]),
                ]
            } else {
                vec![
                    serde_json::json!(["EVENT", id, &expired]),
                    serde_json::json!(["EVENT", id, &expired]),
                    serde_json::json!(["EVENT", id, &valid]),
                    serde_json::json!(["EOSE", id]),
                ]
            }
        })
        .await;
        let (sdk, relay) = authenticating_sweep(url, Some(10)).await;
        let reply = relay
            .fetch_slice_with_budget(
                query,
                SliceBudget {
                    max_events: 10,
                    max_bytes: 2 * expired_frame_bytes - 1,
                },
            )
            .await;
        assert!(
            matches!(
                &reply,
                SliceReply::Answered {
                    events,
                    received: usize::MAX,
                    more: true
                } if events.is_empty()
            ),
            "post-AUTH retry crossing remaining bytes via discarded frame must cut: {reply:?}"
        );
        assert_eq!(reqs.load(Ordering::SeqCst), 2);
        assert_eq!(
            relay.take_fetched_events(),
            2,
            "1 pre-AUTH frame + 1 crossing post-AUTH frame only"
        );
        assert_eq!(relay.take_fetched_bytes(), 2 * expired_frame_bytes);
        sdk.shutdown().await;
        server.abort();
    }
}

/// wok's marmot preset: cap 5,000, default page 500. A saturated second over
/// the cap goes through NIP-77 and exact-id REQs, which must name their limit
/// or the default page shorts them; and a small byte budget splits id chunks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saturated_second_over_a_default_page_and_byte_budget() {
    let fixture = Fixture::with_limits(LimitConfig {
        req_limit_clamp: Some(5_000),
        req_default_limit: Some(500),
        ..LimitConfig::default()
    })
    .await;
    let keys = Keys::generate();
    let burst = T0 + 3_600;
    let mut events = (0..300)
        .map(|n| group_event(&keys, GROUP, T0 + 1 + (n as u64) * 200, n))
        .collect::<Vec<_>>();
    events.extend((0..5_200).map(|n| group_event(&keys, GROUP, burst, 1_000 + n)));
    let wanted = event_ids(&events);
    fixture.store(&events).await;
    let relay = SdkSweepRelay::new(
        &fixture.sdk,
        RelayUrl::parse(&fixture.limit.url()).unwrap(),
        RelayCaps::from_nip11_json(
            r#"{"supported_nips":[1,11,42,67,77],"limitation":{"max_limit":5000,"default_limit":500}}"#,
        )
        .unwrap(),
        Duration::from_secs(20),
    )
    // About 1,000 of these events: a 5,000-id chunk has to split.
    .with_reply_max_bytes(400 * 1_000);
    let mut sink = Sink::default();
    let report = sink.sweep(&relay, range(), &MemoryStore::default()).await;
    assert_eq!(report.end, SweepEnd::Finished, "{report:?}");
    assert_eq!(report.stats.saturated_seconds, 1);
    assert!(report.covered.iter().any(|slice| slice.since == burst
        && slice.proof == SliceProof::Negentropy
        && slice.events == 5_200));
    assert_once_in_order(&sink, &wanted);
}

/// A reply the byte budget cuts short keeps no events, but the relay sent
/// them: the relay reports every byte it read, so a caller's byte budget sees
/// what the cut discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_reply_still_reports_the_bytes_it_read() {
    let fixture = Fixture::new().await;
    let keys = Keys::generate();
    let events = (0..50)
        .map(|n| group_event(&keys, GROUP, T0 + n as u64, n))
        .collect::<Vec<_>>();
    fixture.store(&events).await;
    let one = events[0].as_json().len();
    let relay = fixture.relay().with_reply_max_bytes(4 * one);
    let query = SliceQuery {
        route: GROUP_ROUTE,
        since: T0,
        until: T0 + DAY - 1,
        limit: Some(500),
    };

    let reply = relay.fetch_slice(query).await;
    assert!(
        matches!(&reply, SliceReply::Answered { events, more: true, .. } if events.is_empty()),
        "{reply:?}"
    );
    let read = relay.take_fetched_bytes();
    assert!(
        read > 4 * one as u64,
        "the over-budget event counts too: {read}"
    );
    assert_eq!(relay.take_fetched_bytes(), 0, "taking the count resets it");

    // A reply that fits reports what it kept.
    let relay = fixture.relay();
    let reply = relay.fetch_slice(query).await;
    let SliceReply::Answered { events: kept, .. } = reply else {
        panic!("{reply:?}");
    };
    assert_eq!(kept.len(), events.len());
    let kept_bytes: u64 = kept.iter().map(|event| event.as_json().len() as u64).sum();
    assert_eq!(relay.take_fetched_bytes(), kept_bytes);
}

/// A wok-like NIP-11 document with a 50-event cap.
const HINTED_NIP11: &str =
    r#"{"supported_nips":[1,11,42,67,77],"limitation":{"max_limit":50,"default_limit":50}}"#;

fn hinted_limits(eose_hints: bool) -> LimitConfig {
    LimitConfig {
        req_limit_clamp: Some(50),
        eose_hints,
        ..LimitConfig::default()
    }
}

/// Exactly the cap, spread over the day.
fn one_full_page() -> (Vec<Event>, HashSet<EventId>) {
    let keys = Keys::generate();
    let events = (0..50)
        .map(|n| group_event(&keys, GROUP, T0 + (n as u64) * 1_000, n))
        .collect::<Vec<_>>();
    let wanted = event_ids(&events);
    (events, wanted)
}

/// A reply holding exactly the cap may hide more, so it is split and proven by
/// counts. wok's `finish` changes nothing: the sweep runs the same with it and
/// without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finish_hint_changes_nothing() {
    let mut runs = Vec::new();
    for relay_hints in [true, false] {
        let fixture = Fixture::with_limits(hinted_limits(relay_hints)).await;
        let (events, wanted) = one_full_page();
        fixture.store(&events).await;
        let mut sink = Sink::default();
        let report = sink
            .sweep(
                &fixture.relay_with_caps(HINTED_NIP11),
                range(),
                &MemoryStore::default(),
            )
            .await;
        let case = format!("relay hints {relay_hints}");
        assert_eq!(report.end, SweepEnd::Finished, "{case}: {report:?}");
        assert_once_in_order(&sink, &wanted);
        assert!(report.stats.halvings > 0, "{case}");
        assert!(
            report
                .covered
                .iter()
                .all(|slice| matches!(slice.proof, SliceProof::BelowCap { cap: 50, .. })),
            "{case}: {:?}",
            report.covered
        );
        assert_eq!(
            fixture.limit.stats().finish_hints > 0,
            relay_hints,
            "{case}"
        );
        runs.push((case, report.stats.requests, report.covered));
    }
    let (_, requests, covered) = &runs[0];
    for (case, other_requests, other_covered) in &runs[1..] {
        assert_eq!(other_requests, requests, "{case}");
        assert_eq!(other_covered, covered, "{case}");
    }
}

/// A relay that clamps below the cap its NIP-11 document publishes: a count
/// would take its short reply as complete, but wok's `more` splits it until
/// every slice's reply is whole, and counts prove those.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_hint_splits_a_reply_below_the_published_cap() {
    let fixture = Fixture::with_limits(hinted_limits(true)).await;
    let keys = Keys::generate();
    let events = (0..120)
        .map(|n| group_event(&keys, GROUP, T0 + (n as u64) * 700, n))
        .collect::<Vec<_>>();
    let wanted = event_ids(&events);
    fixture.store(&events).await;
    let mut sink = Sink::default();
    // Publishes 500; the relay clamps to 50.
    let report = sink
        .sweep(
            &fixture.relay_with_caps(STRFRY_NIP11),
            range(),
            &MemoryStore::default(),
        )
        .await;
    assert_eq!(report.end, SweepEnd::Finished, "{report:?}");
    assert!(report.stats.halvings > 0);
    assert!(fixture.limit.stats().more_hints > 0);
    assert!(
        report
            .covered
            .iter()
            .all(|slice| matches!(slice.proof, SliceProof::BelowCap { cap: 500, .. })),
        "{:?}",
        report.covered
    );
    assert_once_in_order(&sink, &wanted);
}

/// Events whose JSON is all one length, so bytes read are a count of events.
fn uniform_events(count: usize, created_at: impl Fn(usize) -> u64) -> (Vec<Event>, u64) {
    let keys = Keys::generate();
    let events = (0..count)
        .map(|n| {
            EventBuilder::new(Kind::MlsGroupMessage, format!("payload-{n:06}"))
                .tags([Tag::custom("h", [hex::encode(GROUP)])])
                .custom_created_at(Timestamp::from_secs(created_at(n)))
                .finalize(&keys)
                .unwrap()
        })
        .collect::<Vec<_>>();
    let one = events[0].as_json().len();
    assert!(events.iter().all(|event| event.as_json().len() == one));
    (events, one as u64)
}

/// A slice reply the deadline cuts mid-stream: the sweep interrupts the
/// request rather than dropping it, and the relay reports every event byte it
/// read before the cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slice_cut_mid_reply_reports_every_byte_it_read() {
    let fixture = Fixture::new().await;
    let (events, one) = uniform_events(200, |n| T0 + n as u64);
    fixture.store(&events).await;
    fixture.limit.stall_after_events(30);
    let relay = fixture.relay();
    let mut sweep = request(range());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    sweep.deadline = Some(deadline);
    let report = run_sweep(
        sweep,
        &relay,
        &mut Sink::default(),
        &MemoryStore::default(),
        &CancellationToken::new(),
    )
    .await;
    let returned = tokio::time::Instant::now();
    assert_eq!(report.end, SweepEnd::DeadlineReached, "{report:?}");
    assert_eq!((report.stats.requests, report.stats.answers), (1, 0));
    assert!(report.covered.is_empty());
    let stats = fixture.limit.stats();
    assert_eq!(stats.events_before_stall, 30);
    assert!(stats.stalled_frames > 0, "the reply was cut mid-stream");
    assert_eq!(relay.take_fetched_bytes(), 30 * one);
    assert!(returned < deadline + INTERRUPT_GRACE);
}

/// A saturated second cut by cancellation (shutdown, or a pass preempting
/// it) after two of its id-fetch chunks completed and mid-way through the
/// third: every byte the slice and the chunks read is reported, no further
/// chunk goes out, and the completed chunks are kept, though they prove
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_cut_after_completed_chunks_reports_every_byte_it_read() {
    let fixture = Fixture::with_limits(LimitConfig {
        req_limit_clamp: Some(50),
        ..LimitConfig::default()
    })
    .await;
    let burst = T0 + 3_600;
    let (events, one) = uniform_events(300, |_| burst);
    fixture.store(&events).await;
    let relay =
        fixture.relay_with_caps(r#"{"supported_nips":[1,11,77],"limitation":{"max_limit":50}}"#);
    // The slice's 50, two whole chunks of 50, and 20 of the third.
    let read = 50 + 2 * 50 + 20;
    fixture.limit.stall_after_events(read);
    let cancel = CancellationToken::new();
    let cancelled_at = {
        let cancel = cancel.clone();
        let limit = &fixture.limit;
        async move {
            assert!(
                limit
                    .wait_for(Duration::from_secs(10), |stats| {
                        stats.events_before_stall == read && stats.stalled_frames > 0
                    })
                    .await,
                "the third chunk stalls"
            );
            // Let the client take in what the proxy sent.
            tokio::time::sleep(Duration::from_millis(300)).await;
            cancel.cancel();
            tokio::time::Instant::now()
        }
    };
    let second = SweepRange {
        since: burst,
        until: burst,
    };
    let (mut sink, store) = (Sink::default(), MemoryStore::default());
    let (report, cancelled_at) = tokio::join!(
        run_sweep(request(second), &relay, &mut sink, &store, &cancel),
        cancelled_at
    );
    let returned = tokio::time::Instant::now();
    assert_eq!(report.end, SweepEnd::Cancelled, "{report:?}");
    assert_eq!(report.stats.saturated_seconds, 1);
    assert!(report.covered.is_empty() && sink.slices.is_empty());
    assert_eq!(report.cursor.unwrap().next_since, burst, "it stays owed");
    // Chunks go out in id order.
    let mut ids = events.iter().map(|event| event.id).collect::<Vec<_>>();
    ids.sort();
    let [(range, kept)] = &sink.partial[..] else {
        panic!("the completed chunks were dropped");
    };
    assert_eq!((*range, kept.len()), (second, 100));
    assert_eq!(event_ids(kept), ids[..100].iter().copied().collect());
    assert_eq!(relay.take_fetched_bytes(), read as u64 * one);
    assert!(returned < cancelled_at + INTERRUPT_GRACE);
    // The slice and three chunks; the interrupted fetch asked for no fourth.
    let stats = fixture
        .limit
        .wait_quiet(Duration::from_millis(300), Duration::from_secs(5))
        .await;
    assert_eq!(stats.total_reqs, 4, "{}", stats.summary());
}

#[derive(Default)]
struct CompareBatches {
    events: usize,
    bytes: u64,
    batches: Vec<(SweepRange, bool, Vec<Event>)>,
}

#[async_trait]
impl CompareSink for CompareBatches {
    async fn admit(
        &mut self,
        window: SweepRange,
        certified: bool,
        events: Vec<Event>,
        fetched_bytes: u64,
    ) -> Result<(), SweepSinkError> {
        self.events += events.len();
        self.bytes += fetched_bytes;
        self.batches.push((window, certified, events));
        Ok(())
    }
}

/// One comparison and one fetch by id bring what sixteen groups miss, and
/// nothing of a group the scope leaves out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_comparison_covers_sixteen_groups() {
    let fixture = Fixture::new().await;
    let keys = Keys::generate();
    let groups: Vec<[u8; 32]> = (1..=17).map(|byte| [byte; 32]).collect();
    let events: Vec<Event> = groups
        .iter()
        .flat_map(|&group| (0..4).map(move |n| (group, n)))
        .map(|(group, n)| group_event(&keys, group, T0 + n as u64 * 600, n))
        .collect();
    fixture.store(&events).await;
    let (asked, _) = groups.split_at(16);
    let (held, missing): (Vec<Event>, Vec<Event>) = events[..64]
        .iter()
        .cloned()
        .partition(|event| event.created_at.as_secs() < T0 + 1_200);
    let mut local: Vec<LocalItem> = held
        .iter()
        .map(|event| LocalItem {
            created_at: event.created_at.as_secs(),
            id: event.id,
        })
        .collect();
    local.sort_unstable();
    let mut sink = CompareBatches::default();
    let report = run_comparison(
        CompareRequest {
            scope: CompareScope::Groups(asked),
            range: range(),
            local: &local,
            deadline: None,
            policy: ComparePolicy::new(2_048, 8 * 1024 * 1024),
        },
        &fixture.relay(),
        &mut sink,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(report.end, CompareEnd::Finished, "{report:?}");
    assert_eq!((report.stats.comparisons, report.stats.fetches), (1, 1));
    let came: Vec<Event> = sink
        .batches
        .into_iter()
        .flat_map(|(_, certified, events)| {
            assert!(certified);
            events
        })
        .collect();
    assert_eq!(came.len(), missing.len());
    assert_eq!(event_ids(&came), event_ids(&missing));
}

/// A comparison's fetch by id cut mid-reply reports what it read, as a
/// sweep's request does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_comparison_fetch_cut_mid_reply_reports_every_byte_it_read() {
    let fixture = Fixture::new().await;
    let (events, one) = uniform_events(200, |n| T0 + n as u64 * 60);
    fixture.store(&events).await;
    fixture.limit.stall_after_events(30);
    let relay = fixture.relay();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut sink = CompareBatches::default();
    let report = run_comparison(
        CompareRequest {
            scope: (&GROUP_ROUTE).into(),
            range: range(),
            local: &[],
            deadline: Some(deadline),
            policy: ComparePolicy::new(2_048, 8 * 1024 * 1024),
        },
        &relay,
        &mut sink,
        &CancellationToken::new(),
    )
    .await;
    let returned = tokio::time::Instant::now();
    assert_eq!(report.end, CompareEnd::DeadlineReached, "{report:?}");
    assert!(report.certified.is_empty());
    assert_eq!(report.stats.missing, 200);
    assert_eq!(sink.events, 0);
    assert_eq!(fixture.limit.stats().events_before_stall, 30);
    assert_eq!(sink.bytes + report.unadmitted_bytes, 30 * one);
    assert!(returned < deadline + INTERRUPT_GRACE);
}

/// A comparison's fetch that outgrew the byte budget is asked again in halves.
/// Cut mid-way through the second one, it keeps the first, uncertified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_comparison_fetch_cut_after_its_first_half_keeps_that_half() {
    let fixture = Fixture::new().await;
    let (events, one) = uniform_events(4, |_| T0);
    fixture.store(&events).await;
    // All four, over the budget of three, then two, then one of the last two.
    let read = 4 + 2 + 1;
    fixture.limit.stall_after_events(read);
    let relay = fixture.relay().with_reply_max_bytes(3 * one as usize);
    let window = SweepRange {
        since: T0,
        until: T0,
    };
    let cancel = CancellationToken::new();
    let mut sink = CompareBatches::default();
    let (report, ()) = tokio::join!(
        run_comparison(
            CompareRequest {
                scope: (&GROUP_ROUTE).into(),
                range: window,
                local: &[],
                deadline: None,
                policy: ComparePolicy::new(50, 8 * 1024 * 1024),
            },
            &relay,
            &mut sink,
            &cancel,
        ),
        async {
            assert!(
                fixture
                    .limit
                    .wait_for(Duration::from_secs(10), |stats| {
                        stats.events_before_stall == read && stats.stalled_frames > 0
                    })
                    .await,
                "the second half stalls"
            );
            cancel.cancel();
        }
    );
    assert_eq!(report.end, CompareEnd::Cancelled, "{report:?}");
    assert!(report.certified.is_empty());
    let mut ids = events.iter().map(|event| event.id).collect::<Vec<_>>();
    ids.sort();
    let [(kept_in, certified, kept)] = &sink.batches[..] else {
        panic!("the first half was dropped");
    };
    assert_eq!((*kept_in, *certified, kept.len()), (window, false, 2));
    assert!(
        kept.iter().all(|event| ids[..2].contains(&event.id)),
        "ids are asked for in order"
    );
}

/// Comparison exact-id fetches have their own splitting implementation; the
/// saturated-second sweep case does not execute it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_comparison_splits_byte_cut_chunks_and_withholds_an_oversize_id() {
    for oversize in [false, true] {
        let fixture = Fixture::with_limits(LimitConfig {
            req_limit_clamp: Some(50),
            req_default_limit: Some(2),
            ..LimitConfig::default()
        })
        .await;
        let (mut events, one) = uniform_events(24, |_| T0);
        let mut expected = events.clone();
        expected.sort_by_key(|event| event.id);
        let extra_bytes = if oversize {
            let large = EventBuilder::new(Kind::MlsGroupMessage, "x".repeat(6 * one as usize))
                .tags([Tag::custom("h", [hex::encode(GROUP)])])
                .custom_created_at(Timestamp::from_secs(T0))
                .finalize(&Keys::generate())
                .unwrap();
            let bytes = large.as_json().len() as u64;
            events.push(large);
            bytes
        } else {
            0
        };
        fixture.store(&events).await;
        let relay = fixture
            .relay_with_caps(HINTED_NIP11)
            .with_reply_max_bytes(3 * one as usize);
        let window = SweepRange {
            since: T0,
            until: T0,
        };
        let mut sink = CompareBatches::default();
        let report = run_comparison(
            CompareRequest {
                scope: (&GROUP_ROUTE).into(),
                range: window,
                local: &[],
                deadline: None,
                policy: ComparePolicy {
                    pacing: SweepPolicy {
                        min_request_interval: Duration::ZERO,
                        ..SweepPolicy::default()
                    },
                    ..ComparePolicy::new(50, 8 * 1024 * 1024)
                },
            },
            &relay,
            &mut sink,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            report.end,
            if oversize {
                CompareEnd::Withheld
            } else {
                CompareEnd::Finished
            },
            "{report:?}"
        );
        assert_eq!(sink.batches.len(), 1);
        assert_eq!(sink.batches[0], (window, !oversize, expected));
        assert_eq!(report.certified.len(), usize::from(!oversize));
        assert_eq!(sink.events, 24);
        let total_metered_bytes = sink.bytes + report.unadmitted_bytes;
        if oversize {
            assert_eq!(sink.bytes, 24 * one);
            assert!(
                report.unadmitted_bytes >= extra_bytes,
                "cut and over-budget singleton wire bytes stay in unadmitted_bytes"
            );
            assert!(
                total_metered_bytes >= 24 * one + extra_bytes,
                "even the over-budget singleton is metered"
            );
        } else {
            // A 24-id chunk splits 24 -> 12 -> 6 -> 3. Seven cut
            // attempts each read their fourth event (28 discarded frames in
            // unadmitted_bytes); eight fitting leaves read the 24 retained
            // events (admitted in sink.bytes). The relay default is only two.
            assert_eq!(sink.bytes, 24 * one);
            assert_eq!(report.unadmitted_bytes, 28 * one);
            assert_eq!(total_metered_bytes, 52 * one);
        }
        assert_eq!(
            fixture.limit.stats().max_req_limit_seen,
            events.len() as u64
        );
        fixture.sdk.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_comparison_ends_neg_and_starts_no_acquisition() {
    let fixture = Fixture::new().await;
    fixture.limit.set_neg_fault(NegFault::SilentOpen);
    let relay = fixture.relay();
    let route = GROUP_ROUTE;
    let compare = transport_nostr_adapter::compare::CompareRelay::compare(
        &relay,
        (&route).into(),
        range(),
        &[],
        50,
    );
    let interrupt = async {
        assert!(
            fixture
                .limit
                .wait_for(Duration::from_secs(5), |stats| stats.neg_opens == 1)
                .await
        );
        assert!(SweepRelay::interrupt(&relay));
    };
    let (reply, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(compare, interrupt)
    })
    .await
    .expect("interrupted NEG must end before its original ten-second timeout");
    assert!(
        matches!(
            reply,
            CompareReply::Unreachable(UnreachableKind::Disconnected)
        ),
        "{reply:?}"
    );

    let reply = relay
        .fetch_slice(SliceQuery {
            route,
            since: T0,
            until: T0 + DAY - 1,
            limit: Some(50),
        })
        .await;
    assert!(
        matches!(
            reply,
            SliceReply::Unreachable(UnreachableKind::Disconnected)
        ),
        "{reply:?}"
    );
    // A FIFO marker is an outbound boundary only: no claim is made that it
    // proves the SDK processed inbound event bytes.
    flush_client_frames(&fixture.sdk, &fixture.limit, Duration::from_secs(5)).await;
    assert_eq!(fixture.limit.stats().total_reqs, 0);
    assert_eq!(relay.take_fetched_bytes(), 0);
    fixture.sdk.shutdown().await;
}

/// `SdkSweepRelay::fetch_group_batch_slice` sends a single multi-`#h` REQ over
/// the wire, proves completeness when `received < cap`, excludes unrequested
/// groups, and fails count proof when the batched reply hits `limit`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdk_sweep_group_batch_slice_fetches_multiple_groups_in_one_req() {
    let fixture = Fixture::new().await;
    let keys = Keys::generate();
    let group_a = [0x11; 32];
    let group_b = [0x22; 32];
    let group_c = [0x33; 32];
    let events_a = [
        group_event(&keys, group_a, T0 + 10, 1),
        group_event(&keys, group_a, T0 + 20, 2),
    ];
    let events_b = [
        group_event(&keys, group_b, T0 + 15, 3),
        group_event(&keys, group_b, T0 + 25, 4),
    ];
    let events_c = [
        group_event(&keys, group_c, T0 + 12, 5),
        group_event(&keys, group_c, T0 + 22, 6),
    ];
    fixture.store(&events_a).await;
    fixture.store(&events_b).await;
    fixture.store(&events_c).await;

    let relay = fixture.relay();
    assert!(relay.supports_group_batch_slice());

    // 1. Quiet batch for [group_a, group_b] under cap=500 completes in 1 REQ
    //    and returns strictly group_a + group_b events (excluding group_c).
    let reply = relay
        .fetch_group_batch_slice(GroupBatchSliceQuery {
            nostr_group_ids: vec![group_a, group_b],
            since: T0,
            until: T0 + 60,
            limit: Some(500),
        })
        .await
        .expect("SdkSweepRelay supports group batching");
    let SliceReply::Answered {
        events,
        received,
        more,
    } = reply
    else {
        panic!("expected Answered, got {reply:?}");
    };
    assert_eq!(received, 4);
    assert!(!more);
    assert!(
        slice_count_proof(relay.caps(), None, received as u32, more).is_some(),
        "4 < 500 proves completeness for both batched routes"
    );
    let returned_ids: HashSet<_> = events.iter().map(|e| e.id).collect();
    let expected_ids: HashSet<_> = events_a.iter().chain(&events_b).map(|e| e.id).collect();
    assert_eq!(returned_ids, expected_ids);
    let stats = fixture.limit.stats();
    assert_eq!(stats.total_reqs, 1, "must issue strictly one wire REQ");
    assert_eq!(stats.max_tag_values_seen, 2);

    // 2. Clamped/capped batch reply (cap=4 with 4 matching events) must NOT
    //    pass `slice_count_proof`.
    let small_cap_relay =
        fixture.relay_with_caps(r#"{"supported_nips":[1,11],"limitation":{"max_limit":4}}"#);
    let capped = small_cap_relay
        .fetch_group_batch_slice(GroupBatchSliceQuery {
            nostr_group_ids: vec![group_a, group_b],
            since: T0,
            until: T0 + 60,
            limit: Some(4),
        })
        .await
        .expect("SdkSweepRelay supports group batching");
    let SliceReply::Answered { received, more, .. } = capped else {
        panic!("expected Answered, got {capped:?}");
    };
    assert!(
        slice_count_proof(small_cap_relay.caps(), None, received as u32, more).is_none(),
        "reply reaching cap=4 must NOT prove completeness"
    );
    fixture.sdk.shutdown().await;
}

/// One wait for a relay in the slow-link tests, and the most a request may
/// take in all: half as long again.
const SLOW_WAIT: Duration = Duration::from_millis(1_000);
const SLOW_TOTAL: Duration = Duration::from_millis(1_500);

/// `count` one-size group events over [`range`], and a link that carries one
/// every `each`.
async fn slow_link(count: usize, each: Duration) -> (Fixture, HashSet<EventId>) {
    slow_link_over(DAY, count, each).await
}

/// [`slow_link`] with its events in the first `span` seconds alone.
async fn slow_link_over(span: u64, count: usize, each: Duration) -> (Fixture, HashSet<EventId>) {
    let fixture = Fixture::new().await;
    let (events, one) = uniform_events(count, |n| T0 + n as u64 * span / count as u64);
    fixture.store(&events).await;
    fixture
        .limit
        .throttle((one as f64 / each.as_secs_f64()) as u64);
    let ids = event_ids(&events);
    (fixture, ids)
}

fn slow_relay(fixture: &Fixture) -> SdkSweepRelay {
    SdkSweepRelay::new(
        &fixture.sdk,
        RelayUrl::parse(&fixture.limit.url()).unwrap(),
        RelayCaps::from_nip11_json(STRFRY_NIP11).unwrap(),
        SLOW_WAIT,
    )
    // Tests that share a process do not wait for each other's queues.
    .with_reply_max_bytes(1024 * 1024)
}

fn day_query() -> SliceQuery {
    SliceQuery {
        route: GROUP_ROUTE,
        since: range().since,
        until: range().until,
        limit: Some(500),
    }
}

/// A steady reply that needs more than one wait finishes (mdk#5118): each of
/// its events restarts the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_steady_slice_finishes_past_one_wait() {
    let (fixture, ids) = slow_link(12, Duration::from_millis(100)).await;
    let mut sink = Sink::default();
    let started = tokio::time::Instant::now();
    let report = sink
        .sweep(&slow_relay(&fixture), range(), &MemoryStore::default())
        .await;
    assert!(started.elapsed() > SLOW_WAIT, "the link was not slow");
    assert_eq!(report.end, SweepEnd::Finished, "{report:?}");
    assert_eq!(report.stats.requests, 1);
    assert_eq!(event_ids(&sink.events), ids);
}

/// A page far larger than the link carries narrows, call by call, until its
/// slices finish. Nothing on the way reads as an unreachable relay, though the
/// rest of each cut page is still coming in when the next request is due, and
/// no partial reply covers anything. The stored width survives a new relay,
/// store and sink, as after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_past_the_hard_limit_narrows_until_its_slices_finish() {
    narrows_until_its_slices_finish(DAY).await;
}

/// The same when every event lies in the first hour, which a page sent newest
/// first says nothing about by how far back it reaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_past_the_hard_limit_narrows_as_far() {
    narrows_until_its_slices_finish(3_600).await;
}

async fn narrows_until_its_slices_finish(span: u64) {
    let (fixture, ids) = slow_link_over(span, 100, Duration::from_millis(30)).await;
    let mut seen = HashSet::new();
    let mut cursor = None;
    let mut widths = Vec::new();
    let mut busy = 0;
    for call in 0.. {
        assert!(call < 40, "no progress: {widths:?}");
        let store = MemoryStore(Mutex::new(cursor));
        let mut sink = Sink::default();
        let report = run_sweep(
            SweepRequest {
                deadline: Some(tokio::time::Instant::now() + 2 * SLOW_WAIT),
                policy: SweepPolicy {
                    slow_answer: SLOW_WAIT / 2,
                    ..request(range()).policy
                },
                ..request(range())
            },
            &slow_relay(&fixture),
            &mut sink,
            &store,
            &CancellationToken::new(),
        )
        .await;
        cursor = *store.0.lock().unwrap();
        for (asked, events) in &sink.partial {
            assert!(!events.is_empty());
            assert!(events.len() < ids.len());
            assert_eq!(
                asked.since,
                sink.slices.last().map_or(asked.since, |s| s.until + 1)
            );
        }
        seen.extend(event_ids(&sink.events));
        match report.end {
            SweepEnd::Finished => break,
            SweepEnd::PartialReply => widths.push(cursor.unwrap().delta),
            SweepEnd::LocalBusy => busy += 1,
            SweepEnd::DeadlineReached => {}
            end => panic!("a slow relay read as {end:?}"),
        }
    }
    assert_eq!(seen, ids, "every event came in a proven slice");
    assert!(
        widths[0] <= DAY / 2,
        "the next request is smaller: {widths:?}"
    );
    assert!(busy > 0, "the cut page's rest never held a request back");
    let log = fixture.limit.stats().req_log;
    assert_eq!(log[0].limit, Some(500));
    assert!(
        log[1..].iter().all(|req| req.limit < Some(100)),
        "a later page asks for what the link carried"
    );
}

/// The same for one REQ over several groups.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_group_batch_finishes_or_answers_with_what_came() {
    for (count, partial) in [(12, false), (40, true)] {
        let (fixture, ids) = slow_link(count, Duration::from_millis(100)).await;
        let reply = slow_relay(&fixture)
            .fetch_group_batch_slice(GroupBatchSliceQuery {
                nostr_group_ids: vec![GROUP, OTHER_GROUP],
                since: range().since,
                until: range().until,
                limit: Some(500),
            })
            .await
            .unwrap();
        match reply {
            SliceReply::Answered { events, .. } if !partial => assert_eq!(event_ids(&events), ids),
            SliceReply::Partial(events) if partial => {
                assert!(!events.is_empty() && events.len() < count);
                assert!(event_ids(&events).is_subset(&ids));
            }
            reply => panic!("{count} events: {reply:?}"),
        }
    }
}

/// A fetch by id cut by the hard limit hands over what came, uncertified. The
/// next call holds those events, starts at the narrower window it was given,
/// and gets there without fetching anything twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_fetch_by_id_keeps_what_came_and_asks_for_fewer() {
    let (fixture, ids) = slow_link(60, Duration::from_millis(50)).await;
    let mut held = Vec::<LocalItem>::new();
    let mut since = range().since;
    let mut first_width = u64::MAX;
    let mut asked = Vec::new();
    let mut partials = 0;
    for call in 0.. {
        assert!(call < 40, "no progress: {asked:?}");
        let mut sink = CompareBatches::default();
        held.sort_unstable();
        let report = run_comparison(
            CompareRequest {
                scope: (&GROUP_ROUTE).into(),
                range: SweepRange { since, ..range() },
                local: &held,
                deadline: Some(tokio::time::Instant::now() + 3 * SLOW_WAIT),
                policy: ComparePolicy {
                    first_width,
                    ..ComparePolicy::new(2_048, 8 * 1024 * 1024)
                },
            },
            &slow_relay(&fixture),
            &mut sink,
            &CancellationToken::new(),
        )
        .await;
        for (window, certified, events) in sink.batches {
            if certified {
                since = window.until + 1;
            }
            for event in events {
                let item = LocalItem {
                    created_at: event.created_at.as_secs(),
                    id: event.id,
                };
                assert!(!held.contains(&item), "an event was fetched twice");
                held.push(item);
            }
        }
        match report.end {
            CompareEnd::Finished => break,
            CompareEnd::PartialReply => {
                partials += 1;
                asked.push(report.stats.missing);
                assert!(report.next_width < DAY);
                first_width = report.next_width;
            }
            CompareEnd::LocalBusy | CompareEnd::DeadlineReached => {}
            end => panic!("a slow relay read as {end:?}"),
        }
    }
    assert!(partials > 0, "the first fetch was not cut");
    assert_eq!(asked[0], 60);
    assert!(asked[1..].iter().all(|missing| *missing < 60), "{asked:?}");
    let held = held.iter().map(|item| item.id).collect::<HashSet<_>>();
    assert_eq!(held, ids);
}

/// A relay that sends nothing times out after one wait, not the longer limit,
/// and as unreachable; so does one that went silent after a partial reply
/// once that reply's rest has stopped coming.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_relay_still_times_out_after_one_wait() {
    let (fixture, _) = slow_link(20, Duration::from_millis(1)).await;
    let relay = slow_relay(&fixture);
    for before_stall in [0, 5] {
        fixture.limit.stall_after_events(before_stall);
        if before_stall > 0 {
            let reply = relay.fetch_slice(day_query()).await;
            assert!(
                matches!(&reply, SliceReply::Partial(events) if events.len() == before_stall),
                "{reply:?}"
            );
        }
        let started = tokio::time::Instant::now();
        let reply = relay.fetch_slice(day_query()).await;
        let took = started.elapsed();
        assert!(
            matches!(reply, SliceReply::Unreachable(UnreachableKind::TimedOut)),
            "{reply:?}"
        );
        // The second waits out the cut reply's rest first, two fifths of a wait.
        let limit = if before_stall > 0 {
            SLOW_TOTAL + SLOW_WAIT.mul_f64(0.4)
        } else {
            SLOW_TOTAL
        };
        assert!(
            took >= SLOW_WAIT && took < limit,
            "took {took:?} after {before_stall} events"
        );
    }
}

/// A relay that trickles events forever is stopped by the hard limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trickling_relay_is_stopped_by_the_hard_limit() {
    let (fixture, _) = slow_link(400, Duration::from_millis(100)).await;
    let started = tokio::time::Instant::now();
    let reply = slow_relay(&fixture).fetch_slice(day_query()).await;
    let took = started.elapsed();
    assert!(matches!(reply, SliceReply::Partial(_)), "{reply:?}");
    assert!(
        took >= SLOW_TOTAL && took < SLOW_TOTAL + SLOW_WAIT / 2,
        "took {took:?}"
    );
}

/// After a partial reply a page asks for fewer events. One that fills that
/// limit slowly is partial too, whatever the relay's own cap would prove; one
/// that fills it quickly shows the connection carries more, so the whole page
/// is asked for at once. A one-second slice, which cannot split, always asks
/// for the relay's whole page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_filled_to_a_reduced_limit_proves_nothing() {
    let (fixture, ids) = slow_link(30, Duration::from_millis(100)).await;
    let relay = slow_relay(&fixture);
    let fetch = async |query: SliceQuery| loop {
        match relay.fetch_slice(query).await {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };
    let SliceReply::Partial(first) = fetch(day_query()).await else {
        panic!("the page fit the link");
    };
    let reply = fetch(day_query()).await;
    let SliceReply::Partial(second) = &reply else {
        panic!("a slow page cut by its own limit read as whole: {reply:?}");
    };
    assert!(!second.is_empty() && second.len() <= first.len());

    let limits = || {
        fixture
            .limit
            .stats()
            .req_log
            .iter()
            .map(|req| req.limit.unwrap())
            .collect::<Vec<_>>()
    };
    let asked = limits();
    assert_eq!(asked[0], 500);
    assert!(
        asked[1..].iter().all(|limit| *limit <= first.len() as u64),
        "{asked:?}"
    );

    let one_second = SliceQuery {
        until: range().since,
        ..day_query()
    };
    assert!(matches!(
        fetch(one_second).await,
        SliceReply::Answered {
            received: 1,
            more: false,
            ..
        }
    ));
    assert_eq!(limits().last(), Some(&500));

    fixture.limit.throttle(u64::MAX);
    let whole = fetch(day_query()).await;
    assert!(
        matches!(&whole, SliceReply::Answered { received, more: false, .. } if *received == ids.len()),
        "{whole:?}"
    );
    let asked = limits();
    assert!(asked[asked.len() - 2] < 500 && asked[asked.len() - 1] == 500);
}

/// A relay that is slow to start fills a small page slowly however much its
/// connection carries, so each one asks for twice as many.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_slow_to_start_gets_its_pages_back() {
    let (fixture, ids) = slow_link(30, Duration::from_millis(100)).await;
    let relay = slow_relay(&fixture);
    let SliceReply::Partial(first) = relay.fetch_slice(day_query()).await else {
        panic!("the page fit the link");
    };
    fixture.limit.throttle(u64::MAX);
    fixture.limit.set_client_delay(SLOW_WAIT * 7 / 10);

    let mut limit = first.len();
    let mut expected = vec![500];
    loop {
        // The CLOSE of the page before is held up too: not part of this page.
        assert!(
            fixture
                .limit
                .wait_for(Duration::from_secs(5), |stats| stats.closes
                    >= expected.len())
                .await
        );
        match relay.fetch_slice(day_query()).await {
            SliceReply::Busy => {}
            SliceReply::Partial(events) => {
                assert_eq!(events.len(), limit);
                expected.push(limit as u64);
                limit *= 2;
            }
            SliceReply::Answered { received, .. } => {
                assert_eq!(received, ids.len());
                expected.push(limit as u64);
                break;
            }
            reply => panic!("{reply:?}"),
        }
    }
    assert!(expected.len() > 2, "no page filled slowly: {expected:?}");
    let asked = fixture.limit.stats().req_log;
    assert_eq!(
        asked
            .iter()
            .map(|req| req.limit.unwrap())
            .collect::<Vec<_>>(),
        expected
    );
}

/// A connection that recovers gets whole pages again at once: waiting out the
/// rest of the cut reply says nothing about how fast the next page came.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovered_connection_is_asked_for_whole_pages_again() {
    let (fixture, ids) = slow_link(30, Duration::from_millis(100)).await;
    let relay = slow_relay(&fixture);
    let reply = relay.fetch_slice(day_query()).await;
    assert!(matches!(reply, SliceReply::Partial(_)), "{reply:?}");
    // What the relay queued before still crosses at the old rate.
    fixture.limit.throttle(u64::MAX);
    let reply = loop {
        match relay.fetch_slice(day_query()).await {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };
    assert!(
        matches!(&reply, SliceReply::Answered { received, more: false, .. } if *received == ids.len()),
        "{reply:?}"
    );
}

/// A budgeted slice applies its remaining event and byte allowance to every SDK
/// request, including a remembered-page probe and its follow-up retry: both
/// replies are counted in the event/byte meters, the retry asks only for what
/// remains (marking the clamped answer `more: true` so it cannot prove the
/// slice), and the SDK stops without issuing a second request once the first
/// page spends the remaining byte allowance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_budgeted_slice_applies_remaining_allowance_across_remembered_page_and_retry() {
    let fixture = Fixture::new().await;
    let (events, one) = uniform_events(40, |n| T0 + n as u64 * DAY / 40);
    fixture.store(&events).await;
    let throttle_bps = (one as f64 / Duration::from_millis(100).as_secs_f64()) as u64;
    let relay = slow_relay(&fixture);

    let establish_remembered_page = async || {
        fixture.limit.throttle(throttle_bps);
        let page = loop {
            match relay.fetch_slice(day_query()).await {
                SliceReply::Busy => {}
                SliceReply::Partial(got) => break got.len(),
                other => {
                    panic!("expected partial reply to establish remembered page, got {other:?}")
                }
            }
        };
        assert!(
            (3..30).contains(&page),
            "expected remembered page between 3 and 29, got {page}"
        );
        fixture.limit.throttle(u64::MAX);
        // Drain metering from the setup partial reply before checking budgeted calls.
        let _ = relay.take_fetched_bytes();
        let _ = relay.take_fetched_events();
        page
    };
    let fetch_budgeted = async |budget: SliceBudget| loop {
        match relay.fetch_slice_with_budget(day_query(), budget).await {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };

    // 1. Event allowance across remembered-page probe + retry: both replies are
    //    metered and the retry asks only for the remaining 4 events.
    let page = establish_remembered_page().await;
    let reqs_before = fixture.limit.stats().req_log.len();
    let reply = fetch_budgeted(SliceBudget {
        max_events: (page + 4) as u64,
        max_bytes: u64::MAX,
    })
    .await;
    assert!(
        matches!(&reply, SliceReply::Answered { events, received: 4, more: true } if events.len() == 4),
        "clamped retry must return 4 events with more=true: {reply:?}"
    );
    let new_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_before..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(
        new_limits,
        vec![page as u64, 4],
        "SDK must cap the remembered-page retry to the remaining 4 events"
    );
    assert_eq!(
        relay.take_fetched_events(),
        (page + 4) as u64,
        "event meter must count both the remembered-page probe and the retry"
    );
    assert_eq!(
        relay.take_fetched_bytes(),
        (page + 4) as u64 * one,
        "byte meter must count both the remembered-page probe and the retry"
    );

    // Once remaining allowance is zero, the SDK issues no further requests.
    let reqs_at_zero = fixture.limit.stats().req_log.len();
    let zero_reply = fetch_budgeted(SliceBudget {
        max_events: 0,
        max_bytes: u64::MAX,
    })
    .await;
    assert!(
        matches!(&zero_reply, SliceReply::Answered { events, received: 0, more: true } if events.is_empty()),
        "{zero_reply:?}"
    );
    assert_eq!(
        fixture.limit.stats().req_log.len(),
        reqs_at_zero,
        "zero remaining event allowance must not send any REQ"
    );

    // 2. Remaining bytes spent exactly by the remembered-page probe: the SDK
    //    must stop after the first request instead of issuing the retry.
    let page = establish_remembered_page().await;
    let reqs_before = fixture.limit.stats().req_log.len();
    let reply = fetch_budgeted(SliceBudget {
        max_events: (page + 20) as u64,
        max_bytes: page as u64 * one,
    })
    .await;
    assert!(
        matches!(
            &reply,
            SliceReply::Answered { events, received, more: true }
                if events.len() == page && *received == page
        ),
        "remembered-page probe spending remaining bytes must stop with more=true: {reply:?}"
    );
    let new_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_before..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(
        new_limits,
        vec![page as u64],
        "SDK must not issue a second REQ once the first page spent the remaining bytes"
    );
    assert_eq!(relay.take_fetched_events(), page as u64);
    assert_eq!(relay.take_fetched_bytes(), page as u64 * one);

    // 3. Remaining bytes smaller than the remembered page: ByteLimit cuts the
    //    first request and the SDK stops without issuing a second request.
    let page = establish_remembered_page().await;
    let reqs_before = fixture.limit.stats().req_log.len();
    let reply = fetch_budgeted(SliceBudget {
        max_events: (page + 20) as u64,
        max_bytes: 2 * one,
    })
    .await;
    assert!(
        matches!(
            &reply,
            SliceReply::Answered { events, received: usize::MAX, more: true } if events.is_empty()
        ),
        "byte-cut remembered-page probe must report a cut without retrying: {reply:?}"
    );
    let new_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_before..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(
        new_limits,
        vec![page as u64],
        "ByteLimit cut on the first page must not issue a second REQ"
    );
    assert_eq!(relay.take_fetched_events(), 3);
    assert_eq!(relay.take_fetched_bytes(), 3 * one);

    fixture.sdk.shutdown().await;
}

/// An unbudgeted remembered-page probe cut by a local byte or item limit must
/// still clear the stale remembered page hint and retry with the full slice
/// limit, so the sweep does not split windows on a stale hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unbudgeted_cut_remembered_page_probe_clears_the_hint_and_retries_full_limit() {
    let fixture = Fixture::new().await;
    let (events, one) = uniform_events(40, |n| T0 + n as u64 * DAY / 40);
    fixture.store(&events).await;
    let throttle_bps = (one as f64 / Duration::from_millis(100).as_secs_f64()) as u64;
    let relay = slow_relay(&fixture);

    fixture.limit.throttle(throttle_bps);
    let page = loop {
        match relay.fetch_slice(day_query()).await {
            SliceReply::Busy => {}
            SliceReply::Partial(got) => break got.len(),
            other => panic!("expected partial reply to establish remembered page, got {other:?}"),
        }
    };
    assert!(
        (3..30).contains(&page),
        "expected remembered page between 3 and 29, got {page}"
    );
    fixture.limit.throttle(u64::MAX);

    // An unbudgeted call whose remembered-page probe hits `ByteLimit` must
    // clear the stale hint and immediately retry with the full limit (500).
    let tight_relay = slow_relay(&fixture).with_reply_max_bytes((2 * one) as usize);
    let reqs_before = fixture.limit.stats().req_log.len();
    let reply = loop {
        match tight_relay.fetch_slice(day_query()).await {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };
    assert!(
        matches!(
            &reply,
            SliceReply::Answered { events, received: usize::MAX, more: true } if events.is_empty()
        ),
        "tight byte-capped unbudgeted slice must still report cut: {reply:?}"
    );
    let cut_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_before..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(
        cut_limits,
        vec![page as u64, 500],
        "unbudgeted cut remembered-page probe must clear the hint and retry with the full limit"
    );

    // The next unbudgeted request goes straight to the full limit (500) with no
    // stale remembered-page probe ahead of it.
    let reqs_after_cut = fixture.limit.stats().req_log.len();
    let whole = loop {
        match relay.fetch_slice(day_query()).await {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };
    assert!(
        matches!(
            &whole,
            SliceReply::Answered {
                received: 40,
                more: false,
                ..
            }
        ),
        "expected full slice answer after clearing hint, got {whole:?}"
    );
    let next_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_after_cut..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(
        next_limits,
        vec![500],
        "next request after an unbudgeted cut probe must use the full limit directly"
    );

    fixture.sdk.shutdown().await;
}

/// After a quick remembered-page probe spends part of an explicit slice
/// allowance, a slow reply that fills the locally reduced retry limit must
/// return an unproven `Answered { more: true }` (not `Partial`) and skip
/// recording a relay page hint; a genuine unclamped slow retry still returns
/// `Partial` and records the relay page hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_budget_clamped_slow_retry_after_remembered_probe_skips_page_hint_and_partial() {
    let fixture = Fixture::new().await;
    let (events, one) = uniform_events(200, |n| T0 + n as u64 * DAY / 200);
    fixture.store(&events).await;
    let throttle_bps = (one as f64 / Duration::from_millis(100).as_secs_f64()) as u64;
    let frame_bytes = (one + 45) as f64;
    let relay = slow_relay(&fixture);
    let empty_query = SliceQuery {
        since: T0 - 2,
        until: T0 - 1,
        ..day_query()
    };

    let establish_remembered_page = async || {
        fixture.limit.throttle(throttle_bps);
        let page = loop {
            match relay.fetch_slice(day_query()).await {
                SliceReply::Busy => {}
                SliceReply::Partial(got) => break got.len(),
                other => {
                    panic!("expected partial reply to establish remembered page, got {other:?}")
                }
            }
        };
        assert!(
            (3..30).contains(&page),
            "expected remembered page between 3 and 29, got {page}"
        );
        // Drain leftover frames from the cut partial reply on an empty range
        // (`received == 0 < page`), keeping the remembered page hint intact.
        fixture.limit.throttle(u64::MAX);
        loop {
            match relay.fetch_slice(empty_query).await {
                SliceReply::Busy => {}
                SliceReply::Answered {
                    received: 0,
                    more: false,
                    ..
                } => break,
                other => panic!("expected empty drain answer, got {other:?}"),
            }
        }
        let _ = relay.take_fetched_bytes();
        let _ = relay.take_fetched_events();
        page
    };

    // 1. Clamped retry after quick remembered-page probe: initial allowance
    //    exceeds `query.limit` (`page + retry_events > retry_events + 2`), and
    //    the quick probe shrinks remaining events below `query.limit`. The slow
    //    retry fills this locally reduced limit (`retry_events`) and must
    //    return `Answered { more: true }` without recording a relay page hint.
    let page = establish_remembered_page().await;
    let retry_events = page * 5;
    let clamped_query = SliceQuery {
        limit: Some((retry_events + 2) as u32),
        ..day_query()
    };
    let paced_bps = ((page as f64 * frame_bytes) / 0.16) as u64;
    fixture.limit.throttle(paced_bps);
    let reqs_before = fixture.limit.stats().req_log.len();
    let reply = loop {
        match relay
            .fetch_slice_with_budget(
                clamped_query,
                SliceBudget {
                    max_events: (page + retry_events) as u64,
                    max_bytes: u64::MAX,
                },
            )
            .await
        {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };
    assert!(
        matches!(
            &reply,
            SliceReply::Answered { events, received, more: true }
                if events.len() == retry_events && *received == retry_events
        ),
        "slow budget-clamped retry must stay Answered(more=true), not Partial: {reply:?}"
    );
    let retry_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_before..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(
        retry_limits,
        vec![page as u64, retry_events as u64],
        "expected quick remembered-page probe followed by budget-clamped retry"
    );
    assert_eq!(relay.take_fetched_events(), (page + retry_events) as u64);
    assert_eq!(
        relay.take_fetched_bytes(),
        (page + retry_events) as u64 * one
    );

    // No relay page hint was recorded, so the next unbudgeted request uses the
    // full limit (500) directly.
    fixture.limit.throttle(u64::MAX);
    let reqs_after = fixture.limit.stats().req_log.len();
    let whole = loop {
        match relay.fetch_slice(day_query()).await {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };
    assert!(
        matches!(
            &whole,
            SliceReply::Answered {
                received: 200,
                more: false,
                ..
            }
        ),
        "expected full slice answer after budget-clamped retry, got {whole:?}"
    );
    let next_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_after..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(
        next_limits,
        vec![500],
        "budget-clamped slow retry must not store a relay page hint"
    );

    // 2. Genuine unclamped slow retry (`rem.max_events == query.limit`): must
    //    still return `Partial` and record the relay page hint (`2 * retry_events`).
    let page = establish_remembered_page().await;
    let retry_events = page * 5;
    let unclamped_query = SliceQuery {
        limit: Some(retry_events as u32),
        ..day_query()
    };
    let paced_bps = ((page as f64 * frame_bytes) / 0.16) as u64;
    fixture.limit.throttle(paced_bps);
    let reqs_before = fixture.limit.stats().req_log.len();
    let reply = loop {
        match relay
            .fetch_slice_with_budget(
                unclamped_query,
                SliceBudget {
                    max_events: (page + retry_events) as u64,
                    max_bytes: u64::MAX,
                },
            )
            .await
        {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };
    assert!(
        matches!(&reply, SliceReply::Partial(events) if events.len() == retry_events),
        "genuine unclamped slow retry must still return Partial: {reply:?}"
    );
    let retry_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_before..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(retry_limits, vec![page as u64, retry_events as u64]);

    fixture.limit.throttle(u64::MAX);
    let reqs_after = fixture.limit.stats().req_log.len();
    let whole = loop {
        match relay.fetch_slice(day_query()).await {
            SliceReply::Busy => {}
            reply => break reply,
        }
    };
    assert!(
        matches!(
            &whole,
            SliceReply::Answered {
                received: 200,
                more: false,
                ..
            }
        ),
        "expected full slice answer after unclamped slow retry, got {whole:?}"
    );
    let next_limits: Vec<u64> = fixture.limit.stats().req_log[reqs_after..]
        .iter()
        .map(|req| req.limit.unwrap())
        .collect();
    assert_eq!(
        next_limits.first(),
        Some(&((retry_events * 2) as u64)),
        "genuine unclamped slow retry must still record the doubled relay page hint: {next_limits:?}"
    );

    fixture.sdk.shutdown().await;
}

/// The relay's own cap reached slowly is no different: the events are kept and
/// their times narrow the next slice, where halving alone would take a request
/// for each step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whole_page_filled_slowly_is_partial() {
    let (fixture, _) = slow_link(12, Duration::from_millis(100)).await;
    let query = SliceQuery {
        limit: Some(8),
        ..day_query()
    };
    let reply = slow_relay(&fixture).fetch_slice(query).await;
    assert!(
        matches!(&reply, SliceReply::Partial(events) if events.len() == 8),
        "{reply:?}"
    );
}

/// A relay advertising `max_limit` that returns exactly `cap` ids on a
/// single-second NIP-77 fallback may have truncated its set there, so the
/// second stays unproven; returning more than `cap` proves it did not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_returning_exactly_the_published_limit_is_unproven() {
    let fixture = Fixture::new().await;
    let (events, _) = uniform_events(6, |_| T0);
    fixture.store(&events[..5]).await;
    let relay =
        fixture.relay_with_caps(r#"{"supported_nips":[1,11,77],"limitation":{"max_limit":5}}"#);
    assert!(matches!(
        relay.fetch_second(GROUP_ROUTE, T0, Some(5)).await,
        SecondReply::Unproven
    ));
    let second = SweepRange {
        since: T0,
        until: T0,
    };
    let mut sink = Sink::default();
    let report = sink.sweep(&relay, second, &MemoryStore::default()).await;
    assert_eq!(report.end, SweepEnd::SaturatedSecond { second: T0 });
    assert!(report.covered.is_empty());

    fixture.store(&events[5..]).await;
    assert!(matches!(
        relay.fetch_second(GROUP_ROUTE, T0, Some(5)).await,
        SecondReply::Complete(fetched) if event_ids(&fetched) == event_ids(&events)
    ));
    let mut sink = Sink::default();
    let report = sink.sweep(&relay, second, &MemoryStore::default()).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert_eq!(report.covered.len(), 1);
    assert_eq!(report.covered[0].proof, SliceProof::Negentropy);
    assert_once_in_order(&sink, &event_ids(&events));
}

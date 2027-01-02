#![cfg(feature = "sdk")]

//! Subscription behaviour against a relay that enforces the production
//! per-connection limits (see `support/limit_relay.rs`): at most 200 live
//! REQs, 3 filters per REQ, 16 kinds per filter, and an explicit-kind
//! allow-list. Synthetic group routes only; no MLS.
//!
//! Output is aggregate counts only: no ids, keys, URLs or payloads.

use crate::group_receive::{next_batch, open_ingress, receive_group};
use crate::limit_relay;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use cgka_traits::{
    GroupId, MemberId, TransportAccountActivation, TransportAdapter, TransportEndpoint,
    TransportGroupSubscription, TransportGroupSync,
};
use futures::StreamExt;
use limit_relay::{LimitConfig, LimitRelay, LimitStats, NegFault, RejectStyle, ReqOutcome, reason};
use nostr_memory::MemoryDatabase;
use nostr_sdk::local_relay::{LocalRelay, RateLimit};
use nostr_sdk::prelude::NostrDatabase;
use nostr_sdk::prelude::{
    Client, ClientMessage, ClientNotification, ErrorKind as SdkErrorKind, Event, EventBuilder,
    Filter, FinalizeEvent, Keys, Kind, RelayMessage, RelayNotification, RelayOptions, RelayStatus,
    RelayUrl, SubscriptionId, SyncOptions, Tag,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::NotificationUpdate;
use transport_nostr_adapter::compare::{
    COMPARE_SET_LIMIT, CompareEnd, ComparePolicy, CompareRelay, CompareReply, CompareRequest,
    CompareSink, run_comparison,
};
use transport_nostr_adapter::sweep::{
    ClosedReason, RelayCaps, SdkSweepRelay, SweepPolicy, SweepRange, SweepRoute, SweepSinkError,
    UnreachableKind,
};
use transport_nostr_adapter::{
    GROUP_BATCH_ROUTES, NostrRelayClient, NostrSdkNotification, NostrSdkRelayClient,
    NostrSubscription, NostrTransportAdapter, RELAY_REPLAY_PAGE_LIMIT, ReplayBatchTake,
    SubscriptionRouteKind, dispatch_sdk_replay,
};

const QUIET: Duration = Duration::from_millis(600);
const SETTLE_TIMEOUT: Duration = Duration::from_secs(20);
/// Observation window for retry storms after the subscription set settles.
const STORM_WINDOW: Duration = Duration::from_secs(3);
const SINCE: u64 = 1_700_000_000 - 30 * 24 * 60 * 60;
/// A relay REQ limit the tests below can fill with a few batches: an inbox
/// and four full batches (200 groups) fill it exactly.
const SMALL_REQ_LIMIT: usize = 5;
const UNTIL: u64 = 1_700_200_000;
const RETAINED_EVENT_CAPACITY: usize = 8_192;

pub(super) async fn start_upstream(capacity: usize) -> (LocalRelay, Arc<MemoryDatabase>) {
    let database = Arc::new(MemoryDatabase::bounded(
        std::num::NonZeroUsize::new(capacity).unwrap(),
    ));
    // The limit proxy owns the 500 clamp; lift the upstream's own default
    // per-filter limit (also 500) so the clamp can be switched off.
    let upstream = LocalRelay::builder()
        .database(database.clone())
        // Backlog publication must not hit the upstream's 60/min default.
        .rate_limit(RateLimit {
            notes_per_minute: capacity as u32,
            ..RateLimit::default()
        })
        .max_filter_limit(100_000)
        .build();
    upstream.run().await.unwrap();
    (upstream, database)
}

enum FixtureNotifications {
    Forwarded,
    Manual,
}

struct Fixture {
    _upstream: LocalRelay,
    upstream_url: String,
    database: Arc<MemoryDatabase>,
    limit: LimitRelay,
    sdk: NostrSdkRelayClient,
    adapter: NostrTransportAdapter,
    forwarder: Option<JoinHandle<()>>,
    account: MemberId,
}

impl Fixture {
    async fn new(config: LimitConfig) -> Self {
        Self::with_forwarder(config, FixtureNotifications::Forwarded).await
    }

    async fn with_fast_reconnect(config: LimitConfig) -> Self {
        let fixture = Self::new(config).await;
        // Preserve the test's fast SDK retry before subscription I/O.
        fixture
            .sdk
            .client()
            .add_relay(fixture.limit.url())
            .opts(fast_retry_options())
            .await
            .unwrap();
        fixture
    }

    async fn with_forwarder(config: LimitConfig, notifications: FixtureNotifications) -> Self {
        let (upstream, database) = start_upstream(RETAINED_EVENT_CAPACITY).await;
        let upstream_url = upstream.url().await.to_string();
        let limit = LimitRelay::start(upstream_url.clone(), config).await;
        // Mirrors the production per-account context, which is built with
        // `from_builder` (an owned relay pool) over `NativeRelayTransport`
        // (TCP_NODELAY + TCP_QUICKACK, avoiding Linux 40ms delayed-ACK stalls).
        let sdk = NostrSdkRelayClient::from_builder(
            transport_nostr_adapter::network_proxy::nostr_builder(Ok(None)),
        );
        let adapter = NostrTransportAdapter::new(Arc::new(sdk.clone()));
        let forwarder = match notifications {
            FixtureNotifications::Forwarded => {
                let mut stream = sdk.notifications();
                let fwd_sdk = sdk.clone();
                let fwd_adapter = adapter.clone();
                Some(tokio::spawn(async move {
                    while let Some(update) = stream.next().await {
                        let transport_nostr_adapter::NotificationUpdate::Notification(notification) =
                            update
                        else {
                            break;
                        };
                        if matches!(
                            notification,
                            transport_nostr_adapter::NostrSdkNotification::Shutdown
                        ) {
                            break;
                        }
                        if transport_nostr_adapter::dispatch_sdk_replay(
                            notification,
                            &fwd_adapter,
                            None,
                            &|reason: &str| fwd_sdk.subscription_refusal(reason),
                        )
                        .await
                        {
                            break;
                        }
                    }
                }))
            }
            FixtureNotifications::Manual => None,
        };
        let account = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
        Self {
            _upstream: upstream,
            upstream_url,
            database,
            limit,
            sdk,
            adapter,
            forwarder,
            account,
        }
    }

    fn activation(
        &self,
        inbox: &str,
        groups: Vec<TransportGroupSubscription>,
    ) -> TransportAccountActivation {
        TransportAccountActivation {
            account_id: self.account.clone(),
            inbox_endpoints: vec![TransportEndpoint(inbox.to_owned())],
            group_subscriptions: groups,
            since: None,
        }
    }

    async fn activate_groups(&self, url: &str, groups: Vec<TransportGroupSubscription>) {
        self.adapter
            .activate_account(self.activation(url, groups))
            .await
            .unwrap();
    }

    async fn sync_groups(&self, group_subscriptions: Vec<TransportGroupSubscription>) {
        self.adapter
            .sync_account_groups(TransportGroupSync {
                account_id: self.account.clone(),
                group_subscriptions,
                since: None,
            })
            .await
            .unwrap();
    }

    async fn wait_quiet(&self) -> LimitStats {
        self.limit.wait_quiet(QUIET, SETTLE_TIMEOUT).await
    }

    async fn publisher(&self) -> Client {
        let publisher = Client::default();
        publisher
            .add_relay(self.upstream_url.as_str())
            .await
            .unwrap();
        publisher.connect().await;
        publisher
    }

    async fn dispatch(&self, notification: NostrSdkNotification) {
        assert!(
            !dispatch_sdk_replay(notification, &self.adapter, None, &|reason| self
                .sdk
                .subscription_refusal(reason))
            .await
        );
    }

    async fn store_group_events(&self, count: usize) {
        let keys = Keys::generate();
        for index in 0..count {
            let event = EventBuilder::new(Kind::MlsGroupMessage, format!("payload-{index}"))
                .tags([Tag::custom("h", [hex::encode(route(index))])])
                .finalize(&keys)
                .unwrap();
            self.database.save_event(&event).await.unwrap();
        }
    }

    async fn shutdown(self) {
        if let Some(forwarder) = self.forwarder {
            forwarder.abort();
            let _ = forwarder.await;
        }
        self.sdk.shutdown().await;
    }
}

pub(super) fn fast_retry_options() -> RelayOptions {
    RelayOptions::new()
        .retry_interval(Duration::from_millis(200))
        .adjust_retry_interval(false)
}

/// Live REQs an activation of `groups` routes sharing one relay and floor
/// sends: its inbox plus one per batch.
fn live_reqs(groups: usize) -> usize {
    1 + groups.div_ceil(GROUP_BATCH_ROUTES)
}

fn small_limit() -> LimitConfig {
    LimitConfig {
        max_subscriptions: SMALL_REQ_LIMIT,
        ..LimitConfig::default()
    }
}

fn route(index: usize) -> Vec<u8> {
    let mut route = [0x5a_u8; 32];
    route[..4].copy_from_slice(&(index as u32).to_be_bytes());
    route.to_vec()
}

fn group_id(index: usize) -> GroupId {
    GroupId::new((index as u32).to_be_bytes().repeat(4))
}

fn groups(count: usize, endpoint: &str) -> Vec<TransportGroupSubscription> {
    (0..count)
        .map(|index| TransportGroupSubscription {
            group_id: group_id(index),
            transport_group_id: route(index),
            endpoints: vec![TransportEndpoint(endpoint.to_owned())],
            retained_since: None,
        })
        .collect()
}

/// Groups for which at least one delivery arrives within `wait`, stopping
/// early once deliveries go quiet.
async fn delivered_groups(fx: &Fixture, expected: usize, wait: Duration) -> HashSet<Vec<u8>> {
    const IDLE: Duration = Duration::from_millis(1_500);
    let mut delivered = HashSet::new();
    let deadline = tokio::time::Instant::now() + wait;
    while delivered.len() < expected {
        let next = deadline.min(tokio::time::Instant::now() + IDLE);
        let next_delivery = receive_group(&fx.adapter, &fx.account);
        let Ok(delivery) = tokio::time::timeout_at(next, next_delivery).await else {
            break;
        };
        if let Some(group) = delivery.group_id_hint {
            delivered.insert(group.as_slice().to_vec());
        }
    }
    delivered
}

fn refusal_counts(
    adapter: &NostrTransportAdapter,
    account: &MemberId,
) -> BTreeMap<&'static str, u64> {
    let mut counts = BTreeMap::new();
    for report in adapter.take_subscription_refusals(account).reports {
        *counts.entry(report.route_kind.as_str()).or_default() += report.count;
    }
    counts
}

fn assert_filter_shapes(stats: &LimitStats) {
    assert!(
        stats.max_filters_seen <= 3,
        "a REQ carried {} filters",
        stats.max_filters_seen
    );
    assert!(
        stats.max_kinds_seen <= 16,
        "a filter carried {} kinds",
        stats.max_kinds_seen
    );
    assert!(
        stats.disallowed_kinds_seen.is_empty(),
        "disallowed kinds requested: {:?}",
        stats.disallowed_kinds_seen
    );
    assert!(
        stats.max_tag_values_seen <= GROUP_BATCH_ROUTES,
        "a filter carried {} values for one tag",
        stats.max_tag_values_seen
    );
    for shape_reason in [
        reason::TOO_MANY_FILTERS,
        reason::TOO_MANY_KINDS,
        reason::KIND_NOT_ALLOWED,
        reason::MALFORMED,
    ] {
        assert!(
            !stats.rejections.contains_key(shape_reason),
            "{shape_reason}"
        );
    }
}

// ---------------------------------------------------------------------------
// (a) Filter shape
// ---------------------------------------------------------------------------

/// The account #2266 found at the limit: one REQ per group filled a 200-REQ
/// connection at about 200 groups and the rest were refused. Batched, 1,000
/// groups take 21 REQs, and every group's stored history arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thousand_groups_fit_in_a_few_reqs_and_every_group_delivers() {
    const G: usize = 1_000;
    let fx = Fixture::with_forwarder(LimitConfig::default(), FixtureNotifications::Manual).await;
    fx.store_group_events(G).await;
    // The 1,000-event history arrives faster than a debug build dispatches it.
    // The public forwarder's 256-entry queue declares loss on that burst
    // (#2939), and no supervisor here replays it. Dispatch in order from the
    // SDK's own bounded receiver instead, as the relay plane's consumer does:
    // the burst then waits there, and any real gap still ends the consumer.
    let mut source = fx.sdk.notifications();
    let consumer = tokio::spawn({
        let adapter = fx.adapter.clone();
        let sdk = fx.sdk.clone();
        async move {
            while let Some(update) = source.next().await {
                let NotificationUpdate::Notification(notification) = update else {
                    return;
                };
                if dispatch_sdk_replay(notification, &adapter, None, &|reason| {
                    sdk.subscription_refusal(reason)
                })
                .await
                {
                    return;
                }
            }
        }
    });
    let url = fx.limit.url();
    fx.activate_groups(&url, groups(G, &url)).await;
    let delivered = delivered_groups(&fx, G, Duration::from_secs(20)).await;
    let stats = fx.wait_quiet().await;
    let eose = fx.adapter.account_subscription_eose(&fx.account).await;
    eprintln!(
        "[a] G={G} delivered={} complete={} {}",
        delivered.len(),
        eose.complete(),
        stats.summary()
    );
    assert_filter_shapes(&stats);
    assert!(
        stats.req_log.iter().all(|request| request.filters == 1),
        "one filter per live REQ"
    );
    assert_eq!(stats.total_reqs, live_reqs(G));
    assert_eq!(stats.rejections_total(), 0);
    assert_eq!(stats.max_tag_values_seen, GROUP_BATCH_ROUTES);
    assert_eq!(stats.open_connections(), 1, "one socket carries every REQ");
    // The consumer ends at the first gap.
    assert!(
        !consumer.is_finished(),
        "the burst must not lose notifications"
    );
    assert_eq!(delivered.len(), G);
    assert!(eose.complete());
    consumer.abort();
    let _ = consumer.await;
    fx.shutdown().await;
}

#[derive(Default)]
struct CollectedEvents(Vec<Event>);

#[async_trait]
impl CompareSink for CollectedEvents {
    async fn admit(
        &mut self,
        _window: SweepRange,
        _certified: bool,
        events: Vec<Event>,
        _fetched_bytes: u64,
    ) -> Result<(), SweepSinkError> {
        self.0.extend(events);
        Ok(())
    }
}

fn compare_route(index: usize) -> SweepRoute {
    SweepRoute::Group {
        nostr_group_id: route(index).try_into().expect("32-byte group route"),
    }
}

fn compare_range() -> SweepRange {
    SweepRange {
        since: SINCE,
        until: UNTIL,
    }
}

fn compare_caps() -> RelayCaps {
    RelayCaps {
        max_limit: Some(500),
        negentropy: true,
    }
}

fn compare_policy() -> ComparePolicy {
    let mut policy = ComparePolicy::new(usize::MAX, u64::MAX);
    policy.pacing = SweepPolicy {
        min_request_interval: Duration::ZERO,
        rate_limit_backoff: Duration::ZERO,
        max_rate_limit_backoff: Duration::ZERO,
        max_rate_limit_waits: 0,
        blocked_retries: 0,
        ..SweepPolicy::default()
    };
    policy
}

fn sweep_relay(fx: &Fixture, url: &str, request_timeout: Duration) -> SdkSweepRelay {
    SdkSweepRelay::new(
        &fx.sdk,
        RelayUrl::parse(url).expect("valid relay url"),
        compare_caps(),
        request_timeout,
    )
}

fn compare_group(relay: &SdkSweepRelay, index: usize) -> impl Future<Output = CompareReply> {
    relay.compare(
        compare_route(index),
        compare_range(),
        &[],
        COMPARE_SET_LIMIT,
    )
}

async fn run_compare_pass(
    fx: &Fixture,
    url: &str,
    request_timeout: Duration,
    allowance: Duration,
) -> (CompareEnd, Vec<Event>) {
    let relay = sweep_relay(fx, url, request_timeout);
    let mut sink = CollectedEvents::default();
    let cancel = CancellationToken::new();
    let report = run_comparison(
        CompareRequest {
            route: compare_route(0),
            range: compare_range(),
            local: &[],
            deadline: Some(tokio::time::Instant::now() + allowance),
            policy: compare_policy(),
        },
        &relay,
        &mut sink,
        &cancel,
    )
    .await;
    (report.end, sink.0)
}

fn timed_event(keys: &Keys, content: impl Into<String>, timestamp: u64) -> Event {
    EventBuilder::new(Kind::MlsGroupMessage, content.into())
        .tags([Tag::custom("h", [hex::encode(route(0))])])
        .custom_created_at(nostr_sdk::prelude::Timestamp::from_secs(timestamp))
        .finalize(keys)
        .unwrap()
}

async fn store_timed_events(database: &MemoryDatabase, count: usize) {
    store_events_at(
        database,
        (0..count).map(|index| 1_700_000_000 + index as u64),
    )
    .await;
}

/// A NIP-77 comparison (NEG-OPEN plus exact-ID fetches) sends production-shaped
/// filters on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciliation_neg_open_and_id_fetches_are_production_shaped() {
    let fx = Fixture::new(LimitConfig::default()).await;
    store_timed_events(&fx.database, 40).await;
    let url = fx.limit.url();
    fx.sdk.client().add_relay(url.as_str()).await.unwrap();
    fx.sdk.client().connect().await;
    wait_connected(&fx.sdk, &url).await;
    let (end, events) = run_compare_pass(&fx, &url, SETTLE_TIMEOUT, SETTLE_TIMEOUT).await;
    let stats = fx.wait_quiet().await;
    eprintln!(
        "[a] compare end={end:?} returned={} {}",
        events.len(),
        stats.summary()
    );
    assert_eq!(end, CompareEnd::Finished);
    assert!(stats.neg_opens > 0, "comparison used NEG-OPEN");
    assert!(stats.neg_max_kinds_seen <= 16);
    assert!(stats.neg_disallowed_kinds_seen.is_empty());
    assert!(stats.neg_rejections.is_empty());
    assert_filter_shapes(&stats);
    assert_eq!(events.len(), 40);
    fx.shutdown().await;
}

/// With the socket's every REQ slot live (an inbox and four batches under a
/// five-REQ limit), run a NIP-77 comparison on the same client. `neg_counts = false`
/// is the deployed strfry 1.1.3 model (separate NEG counter); `true` is the
/// alternative where NEG sessions share the REQ cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciliation_on_a_full_socket_under_both_neg_policies() {
    for neg_counts in [false, true] {
        let fx = Fixture::new(LimitConfig {
            neg_counts_toward_limit: neg_counts,
            ..small_limit()
        })
        .await;
        store_timed_events(&fx.database, 20).await;
        let url = fx.limit.url();
        fx.activate_groups(&url, groups(199, &url)).await;
        fx.wait_quiet().await;
        let (end, events) =
            run_compare_pass(&fx, &url, Duration::from_secs(2), SETTLE_TIMEOUT).await;
        let stats = fx.wait_quiet().await;
        eprintln!(
            "[a] full-socket compare neg_counts={neg_counts} end={end:?} returned={} {}",
            events.len(),
            stats.summary()
        );
        assert_eq!(
            stats.open_connections(),
            1,
            "comparison shares the live socket"
        );
        assert_filter_shapes(&stats);
        // Finding: the comparison may pass, but the follow-up id-fetch REQ is
        // one REQ past the socket's limit and is refused, so nothing is
        // returned and the relay reports refusal. With NEG counted, the
        // comparison itself is refused first.
        assert!(
            matches!(end, CompareEnd::Refused(_) | CompareEnd::RateLimited),
            "full-socket comparison reports refusal: {end:?}"
        );
        assert!(events.is_empty());
        if neg_counts {
            assert_eq!(stats.neg_rejections.get(reason::TOO_MANY_NEG), Some(&1));
        } else {
            assert!(stats.neg_rejections.is_empty());
            assert_eq!(
                stats.rejections.get(reason::TOO_MANY_SUBSCRIPTIONS),
                Some(&1),
                "the id fetch REQ is refused"
            );
        }
        fx.shutdown().await;
    }
}

/// #2266's recovery failure: an inbox and 199 groups filled the production
/// 200-REQ limit, so recovery's id fetch was refused and nothing was
/// recovered. Batched, the same account holds five REQs and the pass
/// recovers everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_finds_room_beside_199_batched_groups() {
    let fx = Fixture::new(LimitConfig::default()).await;
    store_timed_events(&fx.database, 20).await;
    let url = fx.limit.url();
    fx.activate_groups(&url, groups(199, &url)).await;
    let live = fx.wait_quiet().await;
    assert_eq!(live.active_now(), live_reqs(199));
    let (end, events) = run_compare_pass(&fx, &url, SETTLE_TIMEOUT, SETTLE_TIMEOUT).await;
    let stats = fx.wait_quiet().await;
    assert_eq!(end, CompareEnd::Finished);
    assert_eq!(events.len(), 20);
    assert_eq!(stats.rejections_total(), 0);
    fx.shutdown().await;
}

// ---------------------------------------------------------------------------
// (b) REQ-limit boundary, under a five-REQ limit
// ---------------------------------------------------------------------------

struct BoundaryReport {
    stats: LimitStats,
    refusals: BTreeMap<&'static str, u64>,
    delivered: usize,
    complete: bool,
    settled: bool,
    subscriptions_refused: usize,
    reqs_in_window: usize,
}

async fn activate_at_boundary(fx: &Fixture, group_count: usize) -> BoundaryReport {
    fx.store_group_events(group_count).await;
    let url = fx.limit.url();
    fx.activate_groups(&url, groups(group_count, &url)).await;
    let delivered = delivered_groups(fx, group_count, Duration::from_secs(10)).await;
    let settled_stats = fx.wait_quiet().await;
    let window_start = Instant::now();
    tokio::time::sleep(STORM_WINDOW).await;
    let stats = fx.limit.stats();
    let eose = fx.adapter.account_subscription_eose(&fx.account).await;
    BoundaryReport {
        reqs_in_window: stats.reqs_since(window_start),
        refusals: refusal_counts(&fx.adapter, &fx.account),
        delivered: delivered.len(),
        complete: eose.complete(),
        settled: eose.settled(),
        subscriptions_refused: eose.subscriptions_refused,
        stats: {
            assert_eq!(settled_stats.total_reqs, stats.total_reqs);
            stats
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbox_plus_four_batches_fill_the_socket_without_refusal() {
    let fx = Fixture::new(small_limit()).await;
    let report = activate_at_boundary(&fx, 200).await;
    eprintln!(
        "[b] G=200 delivered={} complete={} settled={} refusals={:?} reqs_in_window={} {}",
        report.delivered,
        report.complete,
        report.settled,
        report.refusals,
        report.reqs_in_window,
        report.stats.summary()
    );
    assert_eq!(report.stats.total_reqs, SMALL_REQ_LIMIT);
    assert_eq!(report.stats.rejections_total(), 0);
    assert_eq!(report.stats.active_now(), SMALL_REQ_LIMIT);
    assert_eq!(report.delivered, 200);
    assert!(report.complete);
    assert_eq!(report.reqs_in_window, 0);
    fx.shutdown().await;
}

/// Beyond the REQ limit the relay refuses the overflow. Report which REQ is
/// refused, what the adapter records, whether the rest still deliver, and
/// whether anything retries. Then re-activate (the app re-activates rather
/// than reusing while coverage is incomplete) and measure the cost. Group
/// counts are whole batches, so a refused batch withholds exactly one batch
/// of groups.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overflow_beyond_the_req_limit_is_refused_once_and_not_retried() {
    for group_count in [250_usize, 300] {
        let fx = Fixture::new(small_limit()).await;
        let report = activate_at_boundary(&fx, group_count).await;
        let overflow = live_reqs(group_count) - SMALL_REQ_LIMIT;
        eprintln!(
            "[b] G={group_count} delivered={} complete={} settled={} subscriptions_refused={} \
             refusals={:?} reqs_in_window={} {}",
            report.delivered,
            report.complete,
            report.settled,
            report.subscriptions_refused,
            report.refusals,
            report.reqs_in_window,
            report.stats.summary()
        );
        assert_eq!(report.stats.total_reqs, live_reqs(group_count));
        assert_eq!(
            report.stats.rejections.get(reason::TOO_MANY_SUBSCRIPTIONS),
            Some(&overflow)
        );
        assert_eq!(report.stats.active_now(), SMALL_REQ_LIMIT);
        assert_eq!(report.stats.peak_active(), SMALL_REQ_LIMIT);
        assert_eq!(report.reqs_in_window, 0, "no retry storm after the refusal");
        assert!(
            !report.complete,
            "a refused route never completes replay coverage"
        );
        assert!(report.settled, "the refusal settles the wait");
        assert_eq!(report.subscriptions_refused, overflow);
        let refused_batches = report.refusals.get("group").copied().unwrap_or(0) as usize;
        assert_eq!(
            report.delivered,
            group_count - refused_batches * GROUP_BATCH_ROUTES,
            "every group in an accepted batch delivers"
        );

        // Re-activation, as `MarmotRelayPlaneAccountAdapter::activate_account`
        // does on every prepare_transport while coverage is incomplete.
        let url = fx.limit.url();
        let mut per_activation = Vec::new();
        for _ in 0..3 {
            let before = fx.limit.stats();
            fx.activate_groups(&url, groups(group_count, &url)).await;
            let after = fx.wait_quiet().await;
            let refusals = refusal_counts(&fx.adapter, &fx.account);
            per_activation.push((
                after.total_reqs - before.total_reqs,
                after.closes - before.closes,
                after.closes_unknown - before.closes_unknown,
                after.rejections_total() - before.rejections_total(),
                refusals,
                after.active_now(),
            ));
        }
        eprintln!(
            "[b] G={group_count} reactivations (reqs, closes, closes_unknown, rejections, refusals, active): {per_activation:?}"
        );
        for (reqs, closes, _, rejections, _, active) in &per_activation {
            assert_eq!(*reqs, live_reqs(group_count));
            // Only the live REQs are CLOSEd: the SDK already dropped the refused ones.
            assert_eq!(*closes, SMALL_REQ_LIMIT);
            assert_eq!(*rejections, overflow);
            assert_eq!(*active, SMALL_REQ_LIMIT);
        }
        fx.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// (c) Reconnect storm
// ---------------------------------------------------------------------------

fn accepted_ids(stats: &LimitStats, connection: usize) -> HashSet<&str> {
    stats
        .req_log
        .iter()
        .filter(|req| req.connection == connection && req.outcome == ReqOutcome::Accepted)
        .map(|req| req.subscription_id.as_str())
        .collect()
}

async fn reconnect_storm(
    config: LimitConfig,
    group_count: usize,
    drops: usize,
) -> Vec<(usize, usize, usize)> {
    let limit = config.max_subscriptions;
    let fx = Fixture::with_fast_reconnect(config).await;
    let url = fx.limit.url();
    fx.activate_groups(&url, groups(group_count, &url)).await;
    let expected = live_reqs(group_count).min(limit);
    let first = fx.wait_quiet().await;
    assert_eq!(first.active_now(), expected);
    let live_ids = accepted_ids(&first, first.connections.len() - 1);
    assert_eq!(live_ids.len(), expected);
    assert_eq!(first.distinct_req_ids(), live_reqs(group_count));
    assert_eq!(
        first
            .rejections
            .get(reason::TOO_MANY_SUBSCRIPTIONS)
            .copied()
            .unwrap_or(0),
        live_reqs(group_count) - expected
    );
    let mut rounds = Vec::new();
    for round in 0..drops {
        let before = fx.limit.stats();
        let connections_before = before.connections.len();
        fx.limit.drop_all_connections();
        assert!(
            fx.limit
                .wait_for(SETTLE_TIMEOUT, |s| {
                    s.connections.len() > connections_before && s.active_now() >= expected
                })
                .await,
            "round {round}: reconnect restored the subscriptions"
        );
        let after = fx.wait_quiet().await;
        let connection = after.connections.len() - 1;
        let reqs = after.reqs_on_connection(connection);
        assert!(
            accepted_ids(&after, connection) == live_ids,
            "round {round}: accepted ids changed"
        );
        assert_eq!(after.open_connections(), 1, "round {round}");
        assert_eq!(after.active_now(), expected, "round {round}: no growth");
        assert_eq!(
            after.connections[connection].peak_active, expected,
            "round {round}"
        );
        assert_eq!(
            reqs, expected,
            "round {round}: one REQ per live subscription"
        );
        rounds.push((
            reqs,
            after.reqs_with_active_id - before.reqs_with_active_id,
            after.rejections_total() - before.rejections_total(),
        ));
    }
    let stats = fx.limit.stats();
    eprintln!(
        "[c] G={group_count} drops={drops} per-reconnect (reqs, reqs_with_active_id, rejections)={rounds:?} {}",
        stats.summary()
    );
    fx.shutdown().await;
    rounds
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_storm_resends_exactly_the_live_set() {
    let rounds = reconnect_storm(LimitConfig::default(), 150, 10).await;
    assert!(
        rounds
            .iter()
            .all(|&(reqs, dup, rej)| reqs == live_reqs(150) && dup == 0 && rej == 0)
    );
}

/// At the limit, the refused REQ was dropped from the SDK registry, so a
/// reconnect re-sends only the REQs the relay accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_storm_at_the_limit_does_not_resend_the_refused_req() {
    let rounds = reconnect_storm(small_limit(), 250, 5).await;
    assert!(
        rounds
            .iter()
            .all(|&(reqs, dup, rej)| reqs == SMALL_REQ_LIMIT && dup == 0 && rej == 0)
    );
}

// ---------------------------------------------------------------------------
// (d) Aborted / failed activation leak (#2262)
// ---------------------------------------------------------------------------

async fn await_account_eose(fx: &Fixture) {
    tokio::time::timeout(SETTLE_TIMEOUT, async {
        while !fx
            .adapter
            .account_subscription_eose(&fx.account)
            .await
            .complete()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the account's actual relay replay completes");
}

/// Hold actual native SDK EOSE payloads at the consumer while the socket
/// reconnects. A newer ordered connection marker must fence those queued
/// payloads, even though the SDK restored precisely the same physical REQs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_eose_after_reconnect() {
    const STORED: usize = 12;
    const START: u64 = 1_700_000_000;
    let fx = Fixture::with_forwarder(LimitConfig::default(), FixtureNotifications::Manual).await;
    // This is the first receiver, installed before subscription I/O, not a
    // replacement reader and not a copy of a forwarder's dispatched payloads.
    let mut source = fx.sdk.notifications();
    let url = fx.limit.url();
    let group = groups(1, &url).remove(0);
    let mut activation = fx.activation(&url, vec![group.clone()]);
    activation.since = Some(cgka_traits::Timestamp(SINCE));
    fx.adapter.activate_account(activation).await.unwrap();
    let mut held_eose = Vec::new();
    let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
    while held_eose.len() < live_reqs(1) {
        let update = tokio::time::timeout_at(deadline, source.next())
            .await
            .expect("initial real SDK EOSE reaches the held consumer")
            .expect("the native receiver remains alive");
        let NotificationUpdate::Notification(notification) = update else {
            panic!("the small initial replay must not lose notifications");
        };
        if matches!(
            &notification,
            NostrSdkNotification::Payload {
                notification: ClientNotification::Message { message, .. }, ..
            } if matches!(message.as_ref(), RelayMessage::EndOfStoredEvents { .. })
        ) {
            held_eose.push(notification);
        } else {
            fx.dispatch(notification).await;
        }
    }
    let old_epoch = held_eose
        .iter()
        .map(|notification| {
            let NostrSdkNotification::Payload { epoch, .. } = notification else {
                unreachable!("only genuine EOSE payloads are held");
            };
            *epoch
        })
        .max()
        .unwrap();
    let initial = fx.wait_quiet().await;
    let relay = fx.sdk.client().relay(url.as_str()).await.unwrap().unwrap();
    let original_ids = relay
        .subscriptions()
        .await
        .into_keys()
        .collect::<HashSet<_>>();
    assert_eq!(original_ids.len(), live_reqs(1));
    assert_eq!(
        fx.adapter
            .account_subscription_eose(&fx.account)
            .await
            .with_eose,
        0
    );
    relay.disconnect();
    assert!(
        fx.limit
            .wait_for(SETTLE_TIMEOUT, |stats| stats.open_connections() == 0)
            .await
    );
    let publisher = fx.publisher().await;
    let keys = Keys::generate();
    let mut expected = Vec::with_capacity(STORED);
    let publication_relay = nostr_sdk::prelude::RelayUrl::parse(&fx.upstream_url).unwrap();
    for index in 0..STORED {
        let timestamp = START + index as u64 / 2;
        let event = timed_event(&keys, format!("held-eose-{index}"), timestamp);
        let published = publisher.send_event(&event).await.unwrap();
        assert!(
            published.success.contains_key(&publication_relay),
            "held-consumer history must be retained: {:?}",
            published.failed
        );
        expected.push((timestamp, event.id.to_bytes()));
    }
    expected.sort_unstable();
    assert_eq!(fx.limit.stats().open_connections(), 0);
    relay.connect();
    assert!(
        fx.limit
            .wait_for(SETTLE_TIMEOUT, |stats| {
                stats.connections.len() > initial.connections.len()
                    && stats.active_now() == original_ids.len()
            })
            .await
    );

    let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
    loop {
        let update = tokio::time::timeout_at(deadline, source.next())
            .await
            .expect("the new connection marker reaches the backlogged consumer")
            .expect("the native receiver remains alive across reconnect");
        let NotificationUpdate::Notification(notification) = update else {
            panic!("holding two EOSE payloads must not overflow the native receiver");
        };
        let new_connection = matches!(
            &notification,
            NostrSdkNotification::Replay { endpoint, epoch, .. }
                if endpoint.0 == url && *epoch > old_epoch
        );
        fx.dispatch(notification).await;
        if new_connection {
            break;
        }
    }
    for notification in held_eose {
        // Deliver the original payload exactly once, after the real new
        // connection marker but before its stored events/EOSE are consumed.
        fx.dispatch(notification).await;
        let coverage = fx.adapter.account_subscription_eose(&fx.account).await;
        assert_eq!(
            coverage.with_eose, 0,
            "old source EOSE cannot open the new frontier"
        );
        assert_eq!(coverage.relay_subscription_attempts_with_eose, 0);
        assert!(!coverage.complete());
    }
    assert!(
        tokio::time::timeout(
            Duration::from_millis(100),
            receive_group(&fx.adapter, &fx.account)
        )
        .await
        .is_err()
    );

    tokio::time::timeout_at(deadline, async {
        let mut received = 0;
        while received < expected.len() || !fx.adapter.account_subscription_eose(&fx.account).await.complete() {
            tokio::select! {
                update = source.next() => {
                    let NotificationUpdate::Notification(notification) = update.expect("the native receiver remains alive through replay") else {
                        panic!("the small reconnect replay must not lose notifications");
                    };
                    fx.dispatch(notification).await;
                }
                delivery = receive_group(&fx.adapter, &fx.account), if received < expected.len() => {
                    let (timestamp, id) = &expected[received];
                    assert_eq!(delivery.message.timestamp.0, *timestamp);
                    assert_eq!(delivery.message.id.as_slice(), id.as_slice());
                    assert_eq!(delivery.account_id, fx.account);
                    assert_eq!(delivery.group_id_hint.as_ref(), Some(&group.group_id));
                    received += 1;
                }
            }
        }
    }).await.expect("new-generation history is admitted and placed in full before certification");
    assert!(
        tokio::time::timeout(QUIET, receive_group(&fx.adapter, &fx.account))
            .await
            .is_err()
    );
    {
        let status = fx.adapter.take_replay_status(&fx.account).await;
        assert!(!status.pending);
        assert!(
            status.loss.is_none(),
            "stale EOSE rejection is not admission loss"
        );
    }
    let restored = fx.wait_quiet().await;
    assert_eq!(restored.active_now(), original_ids.len());
    assert!(
        relay
            .subscriptions()
            .await
            .into_keys()
            .collect::<HashSet<_>>()
            == original_ids
    );
    assert_eq!(restored.total_reqs - initial.total_reqs, original_ids.len());
    assert_eq!(restored.reqs_with_active_id, 0);
    assert_eq!(restored.neg_opens, 0);
    publisher.shutdown().await;
    fx.shutdown().await;
}

/// Collect B's real native frames before advancing virtual time: socket timing
/// cannot decide whether its first consumer-visible Connected boundary is late.
/// A late full reply admits exactly the range the relay served and proves
/// nothing more: the recovery runner owes what the clamp withheld.
async fn sdk_late_replay_proof(stored: usize) {
    const START: u64 = 1_700_000_000;
    let fx = Fixture::with_forwarder(LimitConfig::default(), FixtureNotifications::Manual).await;
    let empty = LocalRelay::builder().build();
    empty.run().await.unwrap();
    let a = empty.url().await.to_string();
    let b = fx.limit.url();
    // Attach the transport to already-connected SDK relays. Its first visible
    // generation has no earlier zero/Connected pair to reopen the waiting lease.
    for endpoint in [&a, &b] {
        fx.sdk.client().add_relay(endpoint.as_str()).await.unwrap();
    }
    fx.sdk.client().connect().await;
    tokio::time::timeout(SETTLE_TIMEOUT, async {
        while !fx
            .sdk
            .client()
            .relays()
            .await
            .values()
            .all(|relay| relay.status() == nostr_sdk::prelude::RelayStatus::Connected)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both SDK connections exist before the transport source");
    let mut source = fx.sdk.notifications();
    let mut group = groups(1, &a).remove(0);
    group.endpoints.push(TransportEndpoint(b.clone()));
    let keys = Keys::generate();
    let mut expected = Vec::with_capacity(stored);
    for index in 0..stored {
        let event = timed_event(
            &keys,
            format!("late-initial-B-{index}"),
            START + index as u64,
        );
        fx.database.save_event(&event).await.unwrap();
        expected.push(
            transport_nostr_peeler::NostrTransportEvent::from_nostr_event(&event)
                .unwrap()
                .to_transport_message()
                .unwrap(),
        );
    }
    expected.sort_unstable_by(|left, right| {
        (left.timestamp, left.id.as_slice()).cmp(&(right.timestamp, right.id.as_slice()))
    });
    let mut activation = fx.activation(&a, vec![group.clone()]);
    activation.since = Some(cgka_traits::Timestamp(SINCE));
    fx.adapter.activate_account(activation).await.unwrap();
    let id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &group.transport_group_id)
        .await
        .unwrap();
    let mut held = Vec::new();
    let mut ended = HashSet::new();
    let mut raw_b = 0;
    let mut served_b = HashSet::new();
    let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
    while ended.len() < 2 {
        let update = tokio::time::timeout_at(deadline, source.next())
            .await
            .expect("both real relays send their initial stored boundary")
            .expect("native SDK receiver remains alive");
        let NotificationUpdate::Notification(notification) = update else {
            panic!("the bounded native replay must not lose frames");
        };
        let endpoint = match &notification {
            NostrSdkNotification::Replay { endpoint, .. } => endpoint.0.as_str(),
            NostrSdkNotification::Payload {
                notification:
                    ClientNotification::Event { relay_url, .. }
                    | ClientNotification::Message { relay_url, .. },
                ..
            } => relay_url.as_str(),
            _ => panic!("neither live relay shuts the native receiver down"),
        };
        if let NostrSdkNotification::Payload {
            notification: ClientNotification::Message { message, .. },
            ..
        } = &notification
        {
            match message.as_ref() {
                RelayMessage::EndOfStoredEvents {
                    subscription_id: subscription,
                    ..
                } if subscription.as_str() == id => {
                    ended.insert(endpoint.to_owned());
                }
                RelayMessage::Event { event, .. } if endpoint == b => {
                    raw_b += 1;
                    served_b.insert(event.id.to_bytes().to_vec());
                }
                _ => {}
            }
        }
        if endpoint == b {
            held.push(notification);
        } else {
            assert_eq!(endpoint, a);
            fx.dispatch(notification).await;
        }
    }
    assert_eq!(
        raw_b,
        stored.min(RELAY_REPLAY_PAGE_LIMIT),
        "the withheld frames are the actual clamped wire range"
    );
    assert_eq!(
        fx.adapter
            .subscription_endpoint_eose(&id, &group.endpoints[0])
            .await,
        Some(true)
    );
    assert_eq!(
        fx.adapter
            .subscription_endpoint_eose(&id, &group.endpoints[1])
            .await,
        Some(false)
    );

    tokio::time::pause();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(31)).await;
    let mut loss = fx.adapter.take_replay_status(&fx.account).await.loss;
    for notification in held {
        fx.dispatch(notification).await;
    }
    tokio::time::resume();

    let (pending, current_loss) = {
        let status = fx.adapter.take_replay_status(&fx.account).await;
        (status.pending, status.loss)
    };
    loss = current_loss.or(loss);
    let mut delivered = Vec::new();
    if pending || loss.is_none() {
        let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
        while delivered.len() < expected.len() {
            let next_delivery = receive_group(&fx.adapter, &fx.account);
            let Ok(delivery) = tokio::time::timeout_at(deadline, next_delivery).await else {
                break;
            };
            assert_eq!(delivery.account_id, fx.account);
            assert_eq!(delivery.group_id_hint.as_ref(), Some(&group.group_id));
            delivered.push(delivery.message);
        }
    }
    {
        let status = fx.adapter.take_replay_status(&fx.account).await;
        loss = status.loss.or(loss);
    }
    // A full reply may have been clamped: only the range the relay actually
    // served is admitted, and the recovery runner owes the older remainder.
    let clamped = stored >= RELAY_REPLAY_PAGE_LIMIT;
    let served = expected
        .iter()
        .filter(|message| served_b.contains(message.id.as_slice()))
        .cloned()
        .collect::<Vec<_>>();
    if !delivered.is_empty() && delivered == served {
        if clamped {
            assert!(served.len() < expected.len(), "the relay clamped the reply");
            assert_eq!(loss, None, "the late full reply discarded nothing");
            assert_eq!(
                fx.adapter
                    .subscription_endpoint_eose(&id, &group.endpoints[1])
                    .await,
                Some(false),
                "a full reply never proves its whole window"
            );
            assert_eq!(fx.adapter.subscription_synced(&id).await, Some(false));
            assert!(
                !fx.adapter
                    .account_subscription_eose(&fx.account)
                    .await
                    .complete(),
                "the recovery runner owes the history the clamp withheld"
            );
        } else {
            await_account_eose(&fx).await;
        }
    } else {
        assert!(
            delivered.is_empty(),
            "late native stored copies cannot release a partial or reordered range"
        );
        assert_eq!(
            loss,
            Some(transport_nostr_adapter::NostrNotificationLossFloor::Since(
                SINCE
            ))
        );
        assert_eq!(
            fx.adapter
                .subscription_endpoint_eose(&id, &group.endpoints[1])
                .await,
            Some(false)
        );
        assert_eq!(fx.adapter.subscription_synced(&id).await, Some(false));
        assert!(
            !fx.adapter
                .account_subscription_eose(&fx.account)
                .await
                .complete()
        );
    }
    assert!(
        tokio::time::timeout(QUIET, receive_group(&fx.adapter, &fx.account))
            .await
            .is_err(),
        "no SDK cache copy bypasses late-source admission"
    );
    drop(source);
    fx.shutdown().await;
}

#[tokio::test]
async fn sdk_late_short_keeps_proof() {
    sdk_late_replay_proof(3).await;
}

#[tokio::test]
async fn sdk_late_clamp_keeps_proof() {
    sdk_late_replay_proof(600).await;
}

/// A relay endpoint nostr-sdk refuses to operate: a closed port that has
/// failed enough connection attempts for `ensure_operational` to reject
/// sends with "not connected".
async fn dead_relay(sdk: &NostrSdkRelayClient) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    drop(listener);
    sdk.client()
        .add_relay(url.as_str())
        .opts(fast_retry_options().connect_timeout(Duration::from_millis(100)))
        .await
        .unwrap();
    sdk.client().connect().await;
    let relay = sdk.client().relay(url.as_str()).await.unwrap().unwrap();
    // Status and attempt counters alone are insufficient: the SDK also checks
    // a private whole-second wake stamp. Observe the actual sync preflight
    // guard rather than assuming that a readiness sleep has elapsed it.
    tokio::time::timeout(SETTLE_TIMEOUT, async {
        loop {
            let probe = relay.sync(Filter::new().kind(Kind::MlsGroupMessage))
                .items(std::iter::empty())
                .opts(SyncOptions::new().initial_timeout(Duration::from_millis(1)).dry_run())
                .with_outcomes().await;
            if matches!(probe, Err(ref error)
                if error.kind() == SdkErrorKind::State && error.to_string() == "relay not connected") {
                break;
            }
            tokio::task::yield_now().await;
        }
    }).await.expect("the SDK must observe the endpoint as non-operational");
    url
}

/// A relay the account's pool has banned. nostr-sdk refuses every REQ for it,
/// and no reconnect cures that, so its route's subscribe fails. An
/// unreachable relay would not: the client keeps its REQ owed (#1951).
async fn banned_relay(sdk: &NostrSdkRelayClient) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    drop(listener);
    sdk.client().add_relay(url.as_str()).await.unwrap();
    sdk.client()
        .relay(url.as_str())
        .await
        .unwrap()
        .expect("the relay was just added")
        .ban();
    url
}

#[expect(
    dead_code,
    reason = "fields are read only through `Debug` in the failure messages"
)]
#[derive(Debug)]
struct LeakCheck {
    /// Live REQs once a clean activation of G groups settles.
    active_after_activation: usize,
    reqs_on_reconnect: usize,
    active_after_reconnect: usize,
    /// REQs re-sent on reconnect under ids the clean activation never sent.
    stale_on_reconnect: usize,
    /// Of those, ids no REQ ever carried before: registered in the SDK but
    /// never sent until the reconnect.
    stale_never_sent_before: usize,
}

/// Activate cleanly, then force a reconnect, and report REQs that are live
/// beyond the clean activation's inbox and batches.
async fn leak_check(fx: &Fixture, group_count: usize, label: &str) -> LeakCheck {
    let url = fx.limit.url();
    let mark = Instant::now();
    fx.activate_groups(&url, groups(group_count, &url)).await;
    let settled = fx.wait_quiet().await;
    let ids = |stats: &LimitStats, keep: &dyn Fn(&limit_relay::ReqRecord) -> bool| {
        stats
            .req_log
            .iter()
            .filter(|r| keep(r))
            .map(|r| r.subscription_id.clone())
            .collect::<HashSet<_>>()
    };
    let activation_ids = ids(&settled, &|r| r.at >= mark);
    let earlier_ids = ids(&settled, &|r| r.at < mark);
    let connections_before = settled.connections.len();
    fx.limit.drop_all_connections();
    fx.limit
        .wait_for(SETTLE_TIMEOUT, |s| {
            s.connections.len() > connections_before && s.open_connections() == 1
        })
        .await;
    let reconnected = fx.wait_quiet().await;
    let connection = reconnected.connections.len() - 1;
    let reconnect_ids = ids(&reconnected, &|r| r.connection == connection);
    let stale = reconnect_ids
        .difference(&activation_ids)
        .cloned()
        .collect::<HashSet<_>>();
    let check = LeakCheck {
        active_after_activation: settled.active_now(),
        reqs_on_reconnect: reconnected.reqs_on_connection(connection),
        active_after_reconnect: reconnected.active_now(),
        stale_never_sent_before: stale.difference(&earlier_ids).count(),
        stale_on_reconnect: stale.len(),
    };
    eprintln!("[d] {label}: {check:?} {}", reconnected.summary());
    check
}

/// One group route that nostr-sdk refuses for good fails `subscribe_all`: its
/// own batch, since its endpoints differ. Every REQ its sibling tasks handed to
/// the SDK must be closed by the rollback, and
/// none may come back on reconnect (#2262). Before the fix `subscribe_all`
/// aborted the siblings mid-flight and tracked ids only after the SDK call, so
/// REQs leaked on most runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_activation_rollback_leaves_no_untracked_reqs() {
    const G: usize = 150;
    const ATTEMPTS: usize = 12;
    let fx = Fixture::with_fast_reconnect(LimitConfig::default()).await;
    let banned = banned_relay(&fx.sdk).await;
    let url = fx.limit.url();
    let mut failures = 0;
    let mut active_after_rollback = Vec::new();
    for attempt in 0..ATTEMPTS {
        let mut routes = groups(G, &url);
        // Move the failing route through the batch so the abort lands at
        // different points in the siblings' progress.
        let failing = (attempt * 37 + 11) % G;
        routes[failing].endpoints = vec![TransportEndpoint(banned.clone())];
        let result = fx
            .adapter
            .activate_account(fx.activation(&url, routes))
            .await;
        failures += usize::from(result.is_err());
        let stats = fx.wait_quiet().await;
        active_after_rollback.push(stats.active_now());
    }
    eprintln!(
        "[d] failed activations={failures}/{ATTEMPTS} live REQs after each rollback={active_after_rollback:?} {}",
        fx.limit.stats().summary()
    );
    assert_eq!(failures, ATTEMPTS, "the banned route fails each activation");
    let check = leak_check(&fx, G, "after failed activations").await;
    assert!(
        active_after_rollback.iter().all(|&active| active == 0),
        "rollback left live REQs: {active_after_rollback:?}"
    );
    assert_eq!(check.active_after_activation, live_reqs(G));
    assert_eq!(check.active_after_reconnect, live_reqs(G), "{check:?}");
    assert_eq!(check.stale_on_reconnect, 0, "{check:?}");
    fx.shutdown().await;
}

/// Drop `activate_account` futures mid-flight, then activate normally and check
/// that only the final activation's REQs stay live, also after a reconnect
/// (#2262). Before the fix a drop could abort subscribe tasks after the SDK
/// registered their REQ, or cut `unsubscribe_account`'s sweep short after it
/// had already untracked every id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_activation_futures_leave_no_untracked_reqs() {
    const G: usize = 150;
    const DROPS: usize = 60;
    let fx = Fixture::with_fast_reconnect(LimitConfig::default()).await;
    let url = fx.limit.url();
    let started = Instant::now();
    fx.activate_groups(&url, groups(G, &url)).await;
    let full = started.elapsed();
    fx.wait_quiet().await;
    // Preserve the earlier timing sweep's opportunities to cut the old REQ
    // teardown as well as registration. Its fractions alone are not proof
    // that any cancellation reached registration, so add that observed stage.
    let mut completed = 0;
    for step in 0..DROPS {
        let fraction = (step % 15 + 1) as f64 / 16.0;
        let budget = full.mul_f64(fraction).max(Duration::from_micros(100));
        let outcome = tokio::time::timeout(
            budget,
            fx.adapter
                .activate_account(fx.activation(&url, groups(G, &url))),
        )
        .await;
        if let Ok(result) = outcome {
            result.unwrap();
            completed += 1;
        }
    }
    fx.activate_groups(&url, groups(G, &url)).await;
    let mut cancelled_after_req = 0;
    for _ in 0..DROPS {
        let previous_attempt = fx
            .adapter
            .account_subscription_attempt(&fx.account)
            .await
            .unwrap();
        let relay = fx.sdk.client().relay(url.as_str()).await.unwrap().unwrap();
        let mut activation = Box::pin(
            fx.adapter
                .activate_account(fx.activation(&url, groups(G, &url))),
        );
        let mut polled_pending = false;
        tokio::time::timeout(SETTLE_TIMEOUT, async {
            loop {
                if polled_pending
                    // A pending observer must not stop activation behind its
                    // own queued write. Drop that read and keep driving it.
                    && let std::task::Poll::Ready(Some(attempt)) = {
                        let mut observation = std::pin::pin!(
                            fx.adapter.account_subscription_attempt(&fx.account)
                        );
                        futures::poll!(observation.as_mut())
                    }
                    && attempt != previous_attempt
                {
                    let inbox_id = NostrSubscription::AccountInbox {
                        account_id: fx.account.clone(),
                        endpoints: vec![TransportEndpoint(url.clone())],
                        since: None,
                        attempt,
                    }
                    .subscription_id();
                    if let std::task::Poll::Ready(Some(_)) = {
                        let subscription_id = SubscriptionId::new(&inbox_id);
                        let mut observation = std::pin::pin!(relay.subscription(&subscription_id));
                        futures::poll!(observation.as_mut())
                    } {
                        assert!(
                            fx.limit
                                .wait_for(SETTLE_TIMEOUT, |stats| stats
                                    .req_log
                                    .iter()
                                    .any(|req| req.subscription_id == inbox_id))
                                .await,
                            "the cancelled attempt's own registered inbox reaches the wire"
                        );
                        cancelled_after_req += 1;
                        break;
                    }
                }
                match futures::poll!(activation.as_mut()) {
                    std::task::Poll::Ready(result) => {
                        result.unwrap();
                        break;
                    }
                    std::task::Poll::Pending => polled_pending = true,
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("activation reaches a real registered REQ or completes");
        drop(activation);
        // Settle the detached siblings through the real lifecycle boundary,
        // then obtain the next attempt from this completed activation.
        fx.activate_groups(&url, groups(G, &url)).await;
        if cancelled_after_req != 0 {
            break;
        }
    }
    eprintln!(
        "[d] full_activation_ms={} timed_drops={}/{DROPS} cancelled_after_wire_req={cancelled_after_req}",
        full.as_millis(),
        DROPS - completed
    );
    assert!(
        cancelled_after_req > 0,
        "the test must actually cancel registered activations"
    );
    let check = leak_check(&fx, G, "after dropped activations").await;
    assert_eq!(check.active_after_activation, live_reqs(G), "{check:?}");
    assert_eq!(check.active_after_reconnect, live_reqs(G), "{check:?}");
    assert_eq!(check.stale_on_reconnect, 0, "{check:?}");
    fx.shutdown().await;
}

/// A late or repeated subscribe can name an id another live REQ already
/// holds. nostr-sdk refuses it without registering anything; the failed call
/// must not close the live REQ (#2262).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_subscribe_leaves_the_live_req_open() {
    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    fx.activate_groups(&url, groups(1, &url)).await;
    let settled = fx.wait_quiet().await;
    let group = groups(1, &url).remove(0);
    // The activation's only batch, under its own id.
    let duplicate = NostrSubscription::GroupBatch {
        account_id: fx.account.clone(),
        routes: vec![transport_nostr_adapter::GroupBatchRoute {
            group_id: group.group_id,
            transport_group_id: group.transport_group_id,
        }],
        endpoints: group.endpoints,
        since: None,
        attempt: fx
            .adapter
            .account_subscription_attempt(&fx.account)
            .await
            .expect("the account is active"),
        batch: 0,
    };
    assert!(fx.sdk.subscribe(duplicate).await.is_err());
    let after = fx.wait_quiet().await;
    assert_eq!(after.closes, settled.closes, "no CLOSE for the live id");
    assert_eq!(after.active_now(), 2, "inbox and batch REQs stay live");
    fx.shutdown().await;
}

// ---------------------------------------------------------------------------
// (e) Permanent rejection
// ---------------------------------------------------------------------------

fn inbox_reqs(stats: &LimitStats, since: Option<Instant>) -> usize {
    // The inbox is the only REQ refused for its kind in this fixture.
    stats
        .req_log
        .iter()
        .filter(|r| since.is_none_or(|since| r.at >= since))
        .filter(|r| r.outcome == ReqOutcome::Rejected(reason::KIND_NOT_ALLOWED))
        .count()
}

/// A relay that never allows the inbox's kind refuses it every time. Measure
/// whether MDK re-sends it on its own (time, reconnects) and per activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permanently_refused_inbox_is_not_resent_in_a_loop() {
    for style in [RejectStyle::Closed, RejectStyle::Notice] {
        let mut allowed = limit_relay::PRODUCTION_ALLOWED_KINDS.to_vec();
        allowed.retain(|kind| *kind != 1059);
        let config = LimitConfig {
            allowed_kinds: Some(allowed.into_iter().collect()),
            reject_style: style,
            ..LimitConfig::default()
        };
        let fx = Fixture::with_fast_reconnect(config).await;
        let url = fx.limit.url();
        fx.activate_groups(&url, groups(20, &url)).await;
        let first = fx.wait_quiet().await;
        assert_eq!(inbox_reqs(&first, None), 1);
        let batches = accepted_ids(&first, first.connections.len() - 1);
        assert_eq!(batches.len(), live_reqs(20) - 1);
        let window = Instant::now();
        tokio::time::sleep(STORM_WINDOW).await;
        let idle = inbox_reqs(&fx.limit.stats(), Some(window));

        let mut per_reconnect = Vec::new();
        for _ in 0..3 {
            let before = fx.limit.stats();
            let connections_before = before.connections.len();
            fx.limit.drop_all_connections();
            assert!(
                fx.limit
                    .wait_for(SETTLE_TIMEOUT, |s| {
                        s.connections.len() > connections_before && s.active_now() >= batches.len()
                    })
                    .await,
                "reconnect must restore the group batch"
            );
            let after = fx.wait_quiet().await;
            assert_eq!(after.active_now(), batches.len());
            assert!(accepted_ids(&after, after.connections.len() - 1) == batches);
            per_reconnect.push(inbox_reqs(&after, None) - inbox_reqs(&before, None));
        }

        let mut per_activation = Vec::new();
        for _ in 0..3 {
            let before = fx.limit.stats();
            fx.activate_groups(&url, groups(20, &url)).await;
            let after = fx.wait_quiet().await;
            per_activation.push(inbox_reqs(&after, None) - inbox_reqs(&before, None));
        }
        let eose = fx.adapter.account_subscription_eose(&fx.account).await;
        let refusals = refusal_counts(&fx.adapter, &fx.account);
        let stats = fx.limit.stats();
        eprintln!(
            "[e] style={style:?} inbox_reqs: idle_window={idle} per_reconnect={per_reconnect:?} \
             per_activation={per_activation:?} complete={} settled={} refusals={refusals:?} {}",
            eose.complete(),
            eose.settled(),
            stats.summary()
        );
        assert_eq!(idle, 0, "no time-driven retry");
        assert!(
            per_activation.iter().all(|&n| n == 1),
            "one inbox REQ per activation"
        );
        assert_eq!(
            stats.active_now(),
            live_reqs(20) - 1,
            "the group batch stays live"
        );
        match style {
            RejectStyle::Closed => {
                assert!(
                    per_reconnect.iter().all(|&n| n == 0),
                    "a dropped REQ is not resent"
                );
                assert!(refusals.contains_key(SubscriptionRouteKind::Inbox.as_str()));
            }
            // With no CLOSED, the SDK still believes the REQ is live and
            // re-sends it once per reconnect: bounded by reconnects.
            RejectStyle::Notice => {
                assert!(per_reconnect.iter().all(|&n| n <= 1));
            }
        }
        fx.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// (f) NEG session cleanup on a long-lived connection
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum PassOutcome {
    Finished { returned: usize },
    Failed(CompareEnd),
    Dropped,
}

#[derive(Debug)]
struct Pass {
    elapsed: Duration,
    outcome: PassOutcome,
}

impl Pass {
    fn healthy(&self) -> bool {
        matches!(self.outcome, PassOutcome::Finished { returned } if returned > 0)
    }
}

/// One completed NIP-77 comparison pass against one relay.
async fn compare_pass(
    fx: &Fixture,
    url: &str,
    request_timeout: Duration,
    allowance: Duration,
) -> Pass {
    let started = Instant::now();
    let (end, events) = run_compare_pass(fx, url, request_timeout, allowance).await;
    let outcome = match end {
        CompareEnd::Finished => PassOutcome::Finished {
            returned: events.len(),
        },
        other => PassOutcome::Failed(other),
    };
    Pass {
        elapsed: started.elapsed(),
        outcome,
    }
}

/// A fixture whose account connection to the limit relay is already open.
async fn connected_fixture(config: LimitConfig, events: usize) -> (Fixture, String) {
    let fx = Fixture::with_fast_reconnect(config).await;
    store_timed_events(&fx.database, events).await;
    fx.sdk.client().connect().await;
    assert!(
        fx.limit
            .wait_for(SETTLE_TIMEOUT, |s| s.open_connections() == 1)
            .await
    );
    let url = fx.limit.url();
    // The relay sees the socket before the SDK does.
    wait_connected(&fx.sdk, &url).await;
    (fx, url)
}

/// Wait until the SDK reads `url` as connected: a comparison asks no other.
pub(super) async fn wait_connected(sdk: &NostrSdkRelayClient, url: &str) {
    let relay = sdk.client().relay(url).await.unwrap().unwrap();
    tokio::time::timeout(SETTLE_TIMEOUT, async {
        while relay.status() != RelayStatus::Connected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the SDK connects to the relay");
}

/// Wait until the relay has handled every frame the client queued so far. One
/// connection is FIFO, so a marker queued now arrives after all of them.
pub(super) async fn flush_client_frames(
    sdk: &NostrSdkRelayClient,
    limit: &LimitRelay,
    timeout: Duration,
) {
    let mark = format!(
        "{}{}",
        limit_relay::FLUSH_PREFIX,
        SubscriptionId::generate()
    );
    sdk.client()
        .relay(limit.url())
        .await
        .unwrap()
        .expect("the limit relay is in the pool")
        .send_msg(ClientMessage::Close(Cow::Owned(SubscriptionId::new(&mark))))
        .await
        .unwrap();
    assert!(
        limit.wait_for(timeout, |s| s.flushes.contains(&mark)).await,
        "the relay never handled the flush marker"
    );
}

/// Live NEG sessions left on the relay once a pass's cleanup frames land. A
/// dropped pass closes its session from a task nostr-sdk spawns, so its
/// NEG-OPEN can still be in flight here. Read too early, the relay shows no
/// session, and that open lands later and can take the slot the next pass
/// needs. Flush first: every open the client queued then sits on the relay,
/// each followed by its close, so a zero count is final.
async fn neg_sessions_after_pass(fx: &Fixture) -> usize {
    flush_client_frames(&fx.sdk, &fx.limit, SETTLE_TIMEOUT).await;
    fx.limit
        .wait_for(Duration::from_secs(1), |s| s.neg_active_now() == 0)
        .await;
    fx.limit.stats().neg_active_now()
}

/// A healthy relay may need longer than the former 500 ms first reply and
/// two-second route ceilings to compare and serve its exact-ID history.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_relay_returns_history() {
    const STORED: usize = 10;
    let (fx, url) = connected_fixture(LimitConfig::default(), 0).await;
    let keys = Keys::generate();
    let mut expected = HashSet::new();
    for index in 0..STORED {
        let event = timed_event(
            &keys,
            format!("history-{index}"),
            1_700_000_000 + index as u64,
        );
        expected.insert((event.id.to_hex(), event.content.clone()));
        fx.database.save_event(&event).await.unwrap();
    }
    fx.limit.set_client_delay(Duration::from_millis(1_200));
    let (end, events) = run_compare_pass(&fx, &url, SETTLE_TIMEOUT, SETTLE_TIMEOUT).await;
    // Do not delay cleanup frames or fixture teardown, even on a failed pass.
    fx.limit.set_client_delay(Duration::ZERO);
    let lingering = neg_sessions_after_pass(&fx).await;
    let stats = fx.limit.stats();
    fx.shutdown().await;

    assert_eq!(end, CompareEnd::Finished);
    assert_eq!(events.len(), STORED);
    let returned = events
        .into_iter()
        .map(|event| (event.id.to_hex(), event.content))
        .collect::<HashSet<_>>();
    assert!(
        returned == expected,
        "every expected ID and payload is returned"
    );
    assert!(stats.neg_opens > 0);
    assert!(stats.total_reqs > 0, "history uses an exact-ID fetch");
    assert_eq!(stats.rejections_total(), 0);
    assert_eq!(lingering, 0);
}

/// A saturated silent relay must not spend another endpoint's credits. Waiting
/// calls expire or cancel without opening NEG, and cancelling owners releases
/// their credits so real history can be recovered on the same connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neg_waits_cancel_and_isolate() {
    let (fx, url) = connected_fixture(
        LimitConfig {
            max_neg_sessions: 8,
            ..Default::default()
        },
        0,
    )
    .await;
    let event = timed_event(&Keys::generate(), "recover-after-cancel", 1_700_000_000);
    let expected = (event.id.to_hex(), event.content.clone());
    fx.database.save_event(&event).await.unwrap();
    fx.limit.set_neg_fault(NegFault::SilentOpen);
    let mut owners = Vec::new();
    for index in 0..8 {
        let relay = sweep_relay(&fx, &url, SETTLE_TIMEOUT);
        owners.push(tokio::spawn(
            async move { compare_group(&relay, index).await },
        ));
    }
    assert!(
        fx.limit
            .wait_for(Duration::from_secs(2), |s| s.neg_active_now() == 8)
            .await
    );

    let healthy = LimitRelay::start(fx.upstream_url.clone(), LimitConfig::default()).await;
    fx.sdk.client().add_relay(healthy.url()).await.unwrap();
    fx.sdk.client().connect().await;
    wait_connected(&fx.sdk, &healthy.url()).await;
    let (end, recovered) = run_compare_pass(
        &fx,
        &healthy.url(),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(end, CompareEnd::Finished);
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        (recovered[0].id.to_hex(), recovered[0].content.clone()),
        expected
    );

    let waiting_relay = sweep_relay(&fx, &url, Duration::from_millis(80));
    let expired = compare_group(&waiting_relay, 0).await;
    assert!(
        owners.iter().all(|owner| !owner.is_finished()),
        "owners must still hold their permits"
    );
    assert!(
        matches!(
            expired,
            CompareReply::Unreachable(UnreachableKind::TimedOut)
        ),
        "{expired:?}"
    );
    assert_eq!(
        fx.limit.stats().neg_opens,
        8,
        "expired wait cannot open NEG"
    );
    {
        let queued_relay = sweep_relay(&fx, &url, SETTLE_TIMEOUT);
        let mut queued = Box::pin(compare_group(&queued_relay, 0));
        assert!(
            futures::poll!(queued.as_mut()).is_pending(),
            "the queued comparison is actually polled to Pending"
        );
        assert!(owners.iter().all(|owner| !owner.is_finished()));
        assert_eq!(fx.limit.stats().neg_active_now(), 8);
        // Drop this polled future before releasing the eight active NEG owners.
    }
    assert_eq!(fx.limit.stats().neg_opens, 8);
    for owner in &owners {
        owner.abort();
    }
    for owner in owners {
        assert!(owner.await.unwrap_err().is_cancelled());
    }
    // Cancellation queues wire cleanup; observe it before reusing the relay cap.
    assert!(
        fx.limit
            .wait_for(Duration::from_secs(2), |s| s.neg_active_now() == 0)
            .await
    );
    fx.limit.set_neg_fault(NegFault::None);
    let (end, recovered) =
        run_compare_pass(&fx, &url, Duration::from_secs(2), Duration::from_secs(2)).await;
    assert_eq!(end, CompareEnd::Finished);
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        (recovered[0].id.to_hex(), recovered[0].content.clone()),
        expected
    );
    assert_eq!(neg_sessions_after_pass(&fx).await, 0);
    assert_eq!(fx.limit.stats().neg_cap_notices, 0);
    assert_eq!(
        fx.limit.stats().connections.len(),
        1,
        "credits survive without reconnect"
    );
    fx.shutdown().await;
}

/// Hundreds of completed passes on one connection: the NEG session count
/// returns to zero after every pass and never approaches the 200 cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neg_sessions_return_to_zero_after_each_completed_pass() {
    const PASSES: usize = 250;
    let (fx, url) = connected_fixture(LimitConfig::default(), 10).await;
    let mut lingering = Vec::new();
    let mut unhealthy = 0;
    let started = Instant::now();
    for _ in 0..PASSES {
        let pass = compare_pass(&fx, &url, SETTLE_TIMEOUT, SETTLE_TIMEOUT).await;
        unhealthy += usize::from(!pass.healthy());
        lingering.push(neg_sessions_after_pass(&fx).await);
    }
    let stats = fx.limit.stats();
    eprintln!(
        "[f] passes={PASSES} elapsed_ms={} unhealthy={unhealthy} max_lingering={} peak_neg={} {}",
        started.elapsed().as_millis(),
        lingering.iter().max().unwrap(),
        stats
            .connections
            .iter()
            .map(|c| c.neg_peak)
            .max()
            .unwrap_or(0),
        stats.summary()
    );
    assert_eq!(stats.connections.len(), 1, "one long-lived connection");
    assert_eq!(unhealthy, 0);
    assert!(lingering.iter().all(|&n| n == 0), "{lingering:?}");
    assert_eq!(stats.neg_cap_notices, 0);
    assert_eq!(
        stats.neg_opens, stats.neg_closes,
        "every NEG-OPEN is NEG-CLOSEd"
    );
    fx.shutdown().await;
}

/// With 199 of 200 NEG slots pre-filled, any leaked session makes the next
/// healthy pass hit the cap. Exercise every failure path, then a healthy pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neg_sessions_are_freed_on_every_failure_path() {
    let config = LimitConfig {
        neg_prefilled_sessions: 199,
        ..LimitConfig::default()
    };
    let (fx, url) = connected_fixture(config, 10).await;
    let cases: [(&str, NegFault, bool, usize); 6] = [
        ("completion", NegFault::None, false, 3),
        ("neg_err", NegFault::ErrOnOpen, false, 3),
        ("first_reply_timeout", NegFault::SilentOpen, false, 3),
        ("route_deadline", NegFault::FingerprintLoop, false, 2),
        ("dropped_awaiting_reply", NegFault::SilentOpen, true, 3),
        ("dropped_mid_pass", NegFault::StallAfterReply, true, 6),
    ];
    let mut report = Vec::new();
    for (label, fault, dropped, passes) in cases {
        fx.limit.set_neg_fault(fault);
        let rounds_before = fx.limit.stats().neg_fingerprint_rounds;
        // Keep timeout short on timeout/loop cases so each pass completes
        // quickly while exercising the real timeout/cancellation cleanup path.
        let request_timeout = match fault {
            NegFault::SilentOpen if !dropped => Duration::from_secs(1),
            NegFault::FingerprintLoop => STORM_WINDOW,
            _ => SETTLE_TIMEOUT,
        };
        let mut latencies = Vec::new();
        let mut outcomes = Vec::new();
        for _ in 0..passes {
            let pass = if dropped {
                let before = fx.limit.stats();
                let started = Instant::now();
                let relay = sweep_relay(&fx, &url, SETTLE_TIMEOUT);
                let mut pass = Box::pin(compare_group(&relay, 0));
                tokio::select! {
                    reply = pass.as_mut() => {
                        panic!("{label}: completed before its observed drop stage: {reply:?}");
                    }
                    observed = fx.limit.wait_for(SETTLE_TIMEOUT, |stats| match fault {
                        NegFault::SilentOpen => stats.neg_opens > before.neg_opens,
                        NegFault::StallAfterReply => stats.neg_fingerprint_rounds > before.neg_fingerprint_rounds,
                        _ => unreachable!(),
                    }) => assert!(observed, "{label}: its actual NEG activity never occurred"),
                }
                assert!(
                    futures::poll!(pass.as_mut()).is_pending(),
                    "{label}: the request must still be active"
                );
                drop(pass);
                Pass {
                    elapsed: started.elapsed(),
                    outcome: PassOutcome::Dropped,
                }
            } else {
                compare_pass(&fx, &url, request_timeout, SETTLE_TIMEOUT).await
            };
            if dropped {
                assert!(matches!(pass.outcome, PassOutcome::Dropped), "{label}");
            } else if fault == NegFault::None {
                assert!(pass.healthy(), "{label}: {pass:?}");
            } else {
                assert!(
                    matches!(pass.outcome, PassOutcome::Failed(_)),
                    "{label}: {pass:?}"
                );
            }
            latencies.push(pass.elapsed.as_millis());
            outcomes.push(format!("{:?}", pass.outcome));
            if dropped {
                assert_eq!(
                    neg_sessions_after_pass(&fx).await,
                    0,
                    "{label}: observed cancellation must free its scarce NEG slot before the next pass"
                );
            }
        }
        let lingering = neg_sessions_after_pass(&fx).await;
        if fault == NegFault::FingerprintLoop {
            assert!(
                fx.limit.stats().neg_fingerprint_rounds - rounds_before > passes,
                "route deadline cleanup must follow multiple active NEG rounds"
            );
        }
        fx.limit.set_neg_fault(NegFault::None);
        let notices_before = fx.limit.stats().neg_cap_notices;
        let probe = compare_pass(&fx, &url, SETTLE_TIMEOUT, SETTLE_TIMEOUT).await;
        let probe_lingering = neg_sessions_after_pass(&fx).await;
        let notices = fx.limit.stats().neg_cap_notices - notices_before;
        eprintln!(
            "[f] {label}: latencies_ms={latencies:?} outcomes={outcomes:?} lingering={lingering} \
             probe_healthy={} probe_cap_notices={notices}",
            probe.healthy()
        );
        report.push((label, lingering, probe.healthy(), notices, probe_lingering));
    }
    eprintln!("[f] prefilled-199 {}", fx.limit.stats().summary());
    for (label, lingering, healthy, notices, probe_lingering) in report {
        assert_eq!(lingering, 0, "{label}: NEG session leaked");
        assert!(
            healthy && notices == 0,
            "{label}: next pass hit the NEG cap"
        );
        assert_eq!(probe_lingering, 0, "{label}");
    }
    assert_eq!(fx.limit.stats().connections.len(), 1);
    fx.shutdown().await;
}

// ---------------------------------------------------------------------------
// (g) Fast and slow comparison failures
// ---------------------------------------------------------------------------

async fn timed_compares(
    fx: &Fixture,
    url: &str,
    request_timeout: Duration,
    passes: usize,
) -> Vec<(Duration, CompareReply)> {
    let mut out = Vec::new();
    for _ in 0..passes {
        let relay = sweep_relay(fx, url, request_timeout);
        let started = Instant::now();
        let reply = compare_group(&relay, 0).await;
        out.push((started.elapsed(), reply));
    }
    out
}

/// The relay answers NEG-OPEN with strfry's NEG-cap NOTICE (no session id).
/// nostr-sdk's first-reply check ignores that NOTICE, so the comparison waits
/// out the request timeout and reports `Closed(RateLimited)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neg_cap_notice_fails_after_the_first_reply_timeout() {
    let config = LimitConfig {
        max_neg_sessions: 0,
        ..LimitConfig::default()
    };
    let (fx, url) = connected_fixture(config, 10).await;
    let timeout = Duration::from_secs(2);
    let results = timed_compares(&fx, &url, timeout, 3).await;
    let stats = fx.limit.stats();
    eprintln!(
        "[g] NEG cap NOTICE: results={results:?} {}",
        stats.summary()
    );
    assert!(
        results.iter().all(|(_, reply)| matches!(
            reply,
            CompareReply::Closed(ClosedReason(Some(
                cgka_traits::TransportEndpointRejectionCategory::RateLimited
            )))
        )),
        "{results:?}"
    );
    assert!(
        results
            .iter()
            .all(|(elapsed, _)| (1_900..3_500).contains(&elapsed.as_millis())),
        "{results:?}"
    );
    assert!(stats.neg_cap_notices >= 3);
    assert_eq!(
        stats.connections.len(),
        1,
        "a NOTICE does not drop the connection"
    );
    fx.shutdown().await;
}

/// A relay may refuse a comparison for its session cap and then hang up. The
/// NOTICE still says why the NEG-OPEN got no reply, so the caller waits out a
/// rate limit instead of retrying a lost connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_neg_cap_notice_outlives_the_connection_it_came_on() {
    let config = LimitConfig {
        max_neg_sessions: 0,
        ..LimitConfig::default()
    };
    let (fx, url) = connected_fixture(config, 10).await;
    let sdk_relay = fx.sdk.client().relay(&url).await.unwrap().unwrap();
    let mut seen = sdk_relay.notifications();
    let relay = sweep_relay(&fx, &url, SETTLE_TIMEOUT);
    let started = Instant::now();
    let (reply, ()) = tokio::join!(compare_group(&relay, 0), async {
        // The client must read the NOTICE before the connection ends.
        tokio::time::timeout(SETTLE_TIMEOUT, async {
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
        fx.limit.drop_all_connections();
    });
    assert!(
        matches!(
            reply,
            CompareReply::Closed(ClosedReason(Some(
                cgka_traits::TransportEndpointRejectionCategory::RateLimited
            )))
        ),
        "{reply:?}"
    );
    assert!(started.elapsed() < SETTLE_TIMEOUT / 4, "waited it out");
    fx.shutdown().await;
}

/// Failure paths with no relay round trip: an endpoint the account's SDK pool
/// does not hold (`client.relay()` is `None`), and a disconnected relay whose
/// connection success rate is below nostr-sdk's 90 % (`ensure_operational`).
/// So does a relay with a good history that just dropped, or one still opening
/// its socket: the SDK would queue the NEG-OPEN for it and read the silence as
/// a timeout (mdk#4966).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_never_waits_on_a_relay_that_is_not_connected() {
    let (fx, _url) = connected_fixture(LimitConfig::default(), 10).await;

    // Not in the pool: never added to this SDK client.
    let not_in_pool_results = timed_compares(&fx, "ws://127.0.0.1:9", SETTLE_TIMEOUT, 3).await;

    // In the pool, disconnected, low success rate.
    let dead = dead_relay(&fx.sdk).await;
    let refused_results = timed_compares(&fx, &dead, SETTLE_TIMEOUT, 3).await;

    // In the pool with a good history, dropped a moment ago, slow to return.
    let flaky = LimitRelay::start(fx.upstream_url.clone(), LimitConfig::default()).await;
    fx.sdk
        .client()
        .add_relay(flaky.url())
        .opts(
            RelayOptions::new()
                .retry_interval(Duration::from_secs(30))
                .adjust_retry_interval(false),
        )
        .await
        .unwrap();
    fx.sdk.client().connect().await;
    flaky
        .wait_for(SETTLE_TIMEOUT, |s| s.open_connections() == 1)
        .await;
    flaky.drop_all_connections();
    flaky
        .wait_for(SETTLE_TIMEOUT, |s| s.open_connections() == 0)
        .await;
    let disconnected = fx.sdk.client().relay(flaky.url()).await.unwrap().unwrap();
    tokio::time::timeout(SETTLE_TIMEOUT, async {
        while disconnected.status() != RelayStatus::Disconnected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the SDK processes the actual socket disconnect");
    let dropped_results = timed_compares(&fx, &flaky.url(), SETTLE_TIMEOUT, 2).await;

    // In the pool, its socket accepted but its WebSocket handshake unanswered.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let opening = format!("ws://{}", listener.local_addr().unwrap());
    fx.sdk
        .client()
        .add_relay(opening.as_str())
        .opts(RelayOptions::new().connect_timeout(SETTLE_TIMEOUT * 2))
        .await
        .unwrap();
    fx.sdk.client().connect().await;
    let (_unanswered, _) = tokio::time::timeout(SETTLE_TIMEOUT, listener.accept())
        .await
        .expect("the SDK dials the relay")
        .unwrap();
    let connecting = fx
        .sdk
        .client()
        .relay(opening.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(connecting.status(), RelayStatus::Connecting);
    let connecting_results = timed_compares(&fx, &opening, SETTLE_TIMEOUT, 2).await;

    for (label, results) in [
        ("not in the pool", not_in_pool_results),
        ("low success rate", refused_results),
        ("dropped, good history", dropped_results),
        ("connecting", connecting_results),
    ] {
        eprintln!("[g] {label}: {results:?}");
        assert!(
            results.iter().all(|(elapsed, reply)| {
                *elapsed < Duration::from_millis(100)
                    && matches!(
                        reply,
                        CompareReply::Unreachable(UnreachableKind::Disconnected)
                    )
            }),
            "{label}: {results:?}"
        );
    }
    fx.shutdown().await;
}

/// A caller that starts before the socket opens waits out the handshake, and
/// the comparison then runs on the open connection (mdk#4966). A relay with no
/// handshake to wait for costs no wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_can_wait_out_an_open_handshake_before_comparing() {
    let fx = Fixture::new(LimitConfig::default()).await;
    store_timed_events(&fx.database, 10).await;
    // A socket that is accepted, and answers only once released.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    fx.sdk.client().add_relay(url.as_str()).await.unwrap();
    let relay = sweep_relay(&fx, &url, SETTLE_TIMEOUT);
    // Never dialed yet: nothing is opening.
    assert!(futures::FutureExt::now_or_never(relay.while_connecting(compare_route(0))).is_some());

    fx.sdk.client().connect().await;
    let (mut socket, _) = tokio::time::timeout(SETTLE_TIMEOUT, listener.accept())
        .await
        .expect("the SDK dials the relay")
        .unwrap();
    let mut opening = Box::pin(relay.while_connecting(compare_route(0)));
    assert!(
        futures::poll!(opening.as_mut()).is_pending(),
        "the handshake is still open"
    );
    let served = fx.limit.url();
    let proxy = tokio::spawn(async move {
        let mut upstream = tokio::net::TcpStream::connect(
            served.trim_start_matches("ws://").trim_end_matches('/'),
        )
        .await
        .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
    });
    tokio::time::timeout(SETTLE_TIMEOUT / 2, opening)
        .await
        .expect("the open connection ends the wait, not its own limit");
    let reply = compare_group(&relay, 0).await;
    assert!(
        matches!(&reply, CompareReply::Compared { missing, .. } if missing.len() == 10),
        "{reply:?}"
    );
    fx.shutdown().await;
    proxy.abort();
}

/// A connection that ends during a comparison ends it at once, whether the
/// relay had answered the NEG-OPEN or not: the SDK only watches for it after
/// the first reply, and would wait out the request timeout (mdk#4966).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_connection_ends_a_comparison_at_once() {
    let (fx, url) = connected_fixture(LimitConfig::default(), 10).await;
    for fault in [NegFault::SilentOpen, NegFault::StallAfterReply] {
        wait_connected(&fx.sdk, &url).await;
        fx.limit.set_neg_fault(fault);
        let before = fx.limit.stats();
        let relay = sweep_relay(&fx, &url, SETTLE_TIMEOUT);
        let mut pass = Box::pin(compare_group(&relay, 0));
        tokio::select! {
            reply = pass.as_mut() => panic!("{fault:?}: ended before the drop: {reply:?}"),
            observed = fx.limit.wait_for(SETTLE_TIMEOUT, |stats| match fault {
                NegFault::SilentOpen => stats.neg_opens > before.neg_opens,
                _ => stats.neg_fingerprint_rounds > before.neg_fingerprint_rounds,
            }) => assert!(observed, "{fault:?}: the relay never saw the comparison"),
        }
        let started = Instant::now();
        fx.limit.drop_all_connections();
        let reply = pass.await;
        assert!(
            matches!(
                reply,
                CompareReply::Unreachable(UnreachableKind::Disconnected)
            ),
            "{fault:?}: {reply:?}"
        );
        assert!(
            started.elapsed() < SETTLE_TIMEOUT / 4,
            "{fault:?}: waited {:?}",
            started.elapsed()
        );
    }
    fx.shutdown().await;
}

/// The request timeout bounds each wait for the relay's next reply, not the
/// whole exchange: a comparison whose rounds keep coming may run past it
/// (mdk#4966). One that never converges is still cut, by the exchange's own
/// ceiling (`reconciliation_names_why_each_relay_failed`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_making_progress_outlives_the_request_timeout() {
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
    let (fx, url) = connected_fixture(LimitConfig::default(), 10).await;
    // Paced at 250 ms a reply.
    fx.limit.set_neg_fault(NegFault::FingerprintRounds(17));
    let results = timed_compares(&fx, &url, REQUEST_TIMEOUT, 1).await;
    let (elapsed, reply) = &results[0];
    assert!(
        matches!(reply, CompareReply::Compared { .. }),
        "{elapsed:?}: {reply:?}"
    );
    assert!(*elapsed > REQUEST_TIMEOUT, "{elapsed:?}");
    fx.shutdown().await;
}

/// Each way a relay can fail a NIP-77 comparison maps to its `CompareReply`
/// class (#2265): NEG-ERR with its reason's prefix, the negentropy-cap NOTICE,
/// no first reply, a mid-comparison stall or nonconverging loop, an endpoint
/// outside the pool, and a relay the SDK will not use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciliation_names_why_each_relay_failed() {
    use cgka_traits::TransportEndpointRejectionCategory as Category;
    let (fx, url) = connected_fixture(LimitConfig::default(), 10).await;

    for (fault, timeout, expect_closed) in [
        (NegFault::ErrOnOpen, SETTLE_TIMEOUT, Some(Category::Blocked)),
        (NegFault::SilentOpen, Duration::from_secs(1), None),
        (NegFault::StallAfterReply, STORM_WINDOW, None),
        (NegFault::FingerprintLoop, STORM_WINDOW, None),
    ] {
        fx.limit.set_neg_fault(fault);
        let rounds_before = fx.limit.stats().neg_fingerprint_rounds;
        let relay = sweep_relay(&fx, &url, timeout);
        let reply = compare_group(&relay, 0).await;
        match expect_closed {
            Some(category) => assert!(
                matches!(reply, CompareReply::Closed(ClosedReason(Some(c))) if c == category),
                "{fault:?}: {reply:?}"
            ),
            None => assert!(
                matches!(reply, CompareReply::Unreachable(UnreachableKind::TimedOut)),
                "{fault:?}: {reply:?}"
            ),
        }
        if fault == NegFault::StallAfterReply {
            assert!(
                fx.limit.stats().neg_fingerprint_rounds > rounds_before,
                "the client processed the initial reply before the relay stalled"
            );
        } else if fault == NegFault::FingerprintLoop {
            assert!(
                fx.limit.stats().neg_fingerprint_rounds > rounds_before + 1,
                "the route deadline must end an active, nonconverging comparison"
            );
        }
    }
    fx.limit.set_neg_fault(NegFault::None);

    let capped = LimitRelay::start(
        fx.upstream_url.clone(),
        LimitConfig {
            max_neg_sessions: 0,
            ..LimitConfig::default()
        },
    )
    .await;
    fx.sdk
        .client()
        .add_relay(capped.url())
        .opts(fast_retry_options())
        .await
        .unwrap();
    fx.sdk.client().connect().await;
    wait_connected(&fx.sdk, &capped.url()).await;
    let capped_reply =
        compare_group(&sweep_relay(&fx, &capped.url(), Duration::from_secs(2)), 0).await;
    assert!(
        matches!(
            capped_reply,
            CompareReply::Closed(ClosedReason(Some(Category::RateLimited)))
        ),
        "neg_cap: {capped_reply:?}"
    );
    let not_in_pool_reply =
        compare_group(&sweep_relay(&fx, "ws://127.0.0.1:9", SETTLE_TIMEOUT), 0).await;
    assert!(
        matches!(
            not_in_pool_reply,
            CompareReply::Unreachable(UnreachableKind::Disconnected)
        ),
        "not_in_pool: {not_in_pool_reply:?}"
    );
    let dead = dead_relay(&fx.sdk).await;
    let dead_reply = compare_group(&sweep_relay(&fx, &dead, SETTLE_TIMEOUT), 0).await;
    assert!(
        matches!(
            dead_reply,
            CompareReply::Unreachable(UnreachableKind::Disconnected)
        ),
        "not_operational: {dead_reply:?}"
    );
    assert!(capped.stats().neg_cap_notices >= 1);
    fx.shutdown().await;
}

// ---------------------------------------------------------------------------
// (h) The 500-event REQ clamp (#2263)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum OrderedReplay {
    Activation,
    Sync,
}

/// A long newest-first relay reply must become one ascending replay that live
/// input cannot overtake. Ties exercise the event-id secondary key. The relay
/// does not clamp, so the reply is whole, but at this size it may have been
/// clamped: it ends delegated, and the adapter fetches no older pages of its
/// own.
async fn assert_replay_before_live(mode: OrderedReplay) {
    const STORED: usize = 2_200;
    const START: u64 = 1_700_000_000;
    let fx = Fixture::new(LimitConfig {
        req_limit_clamp: None,
        ..LimitConfig::default()
    })
    .await;
    let keys = Keys::generate();
    let mut expected = Vec::with_capacity(STORED + 1);
    for index in 0..STORED {
        let timestamp = START + index as u64 / 3;
        let event = timed_event(&keys, format!("ordered-{index}"), timestamp);
        expected.push((timestamp, event.id.to_bytes()));
        fx.database.save_event(&event).await.unwrap();
    }
    expected.sort_unstable();
    let url = fx.limit.url();
    let group = groups(1, &url).remove(0);
    let publisher = fx.publisher().await;
    fx.adapter
        .activate_account(fx.activation(
            &url,
            if matches!(mode, OrderedReplay::Activation) {
                vec![group.clone()]
            } else {
                Vec::new()
            },
        ))
        .await
        .unwrap();
    if matches!(mode, OrderedReplay::Sync) {
        fx.sync_groups(vec![group.clone()]).await;
    }

    let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
    let mut ingress = open_ingress(&fx.adapter, &fx.account).await;
    let history =
        tokio::time::timeout_at(deadline, next_batch(&fx.adapter, &fx.account, &mut ingress))
            .await
            .expect("replay starts within the deadline");
    // While the consumer holds the history without placing any of it, the
    // post-EOSE live notification cannot overtake it.
    let live_timestamp = START + STORED as u64;
    let live = timed_event(&keys, "live during replay release", live_timestamp);
    let mut observed = fx.sdk.client().notifications();
    publisher.send_event(&live).await.unwrap();
    tokio::time::timeout_at(deadline, async {
        loop {
            if matches!(observed.next().await.expect("the SDK notification stream remains open"), ClientNotification::Event { event, .. } if event.id == live.id) {
                break;
            }
        }
    }).await.expect("the SDK receives the actual live marker while the consumer stands still");
    assert!(
        fx.adapter.take_replay_status(&fx.account).await.pending,
        "history must remain pending until the consumer places and ACKs it"
    );
    expected.push((live_timestamp, live.id.to_bytes()));
    drop(history);
    let mut position = 0;
    while position < expected.len() {
        let next = next_batch(&fx.adapter, &fx.account, &mut ingress);
        let mut batch = tokio::time::timeout_at(deadline, next)
            .await
            .expect("all history and the live tail arrive within the deadline");
        while let Some(delivery) = batch.delivery() {
            let (timestamp, id) = &expected[position];
            assert_eq!(
                delivery.message.timestamp.0, *timestamp,
                "position {position}"
            );
            assert!(
                delivery.message.id.as_slice() == id,
                "unexpected event or event-id tie order at position {position}"
            );
            assert!(delivery.account_id == fx.account);
            assert!(delivery.group_id_hint.as_ref() == Some(&group.group_id));
            batch.acknowledge().await;
            position += 1;
        }
    }
    drop(ingress);
    tokio::time::timeout_at(deadline, async {
        while fx.adapter.take_replay_status(&fx.account).await.pending {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("admission settles after the ordered replay is placed");
    assert!(
        !fx.adapter
            .account_subscription_eose(&fx.account)
            .await
            .complete(),
        "a full reply never certifies coverage"
    );
    let stats = fx.limit.stats();
    assert_eq!(stats.clamped_filters, 0);
    assert_eq!(
        stats.total_reqs, 2,
        "the adapter fetches no older pages of its own"
    );
    assert_eq!(stats.neg_opens, 0, "replay does not require NIP-77");
    assert!(
        tokio::time::timeout(QUIET, receive_group(&fx.adapter, &fx.account))
            .await
            .is_err()
    );
    publisher.shutdown().await;
    fx.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activation_replay_is_ordered() {
    assert_replay_before_live(OrderedReplay::Activation).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synced_replay_is_ordered() {
    assert_replay_before_live(OrderedReplay::Sync).await;
}

/// Drain and place replay until admission has no outstanding work. Silence
/// between pages is not completion, and a saturated range may finish incomplete.
async fn distinct_deliveries(fx: &Fixture, wait: Duration) -> usize {
    const IDLE: Duration = Duration::from_millis(1_500);
    let mut ingress = open_ingress(&fx.adapter, &fx.account).await;
    let mut changes = fx.adapter.replay_changes(&fx.account).await.unwrap();
    let mut seen = HashSet::new();
    tokio::time::timeout(wait, async {
        loop {
            changes.borrow_and_update();
            while let ReplayBatchTake::Ready(mut batch) = ingress.take_batch(None).await {
                while let Some(delivery) = batch.delivery() {
                    seen.insert(delivery.message.id.clone());
                    batch.acknowledge().await;
                }
            }
            let pending = fx.adapter.take_replay_status(&fx.account).await.pending;
            tokio::select! {
                changed = changes.changed() => {
                    changed.expect("the account remains active while replaying");
                }
                // Preserve the observation of late withheld tails, but never
                // let silence end a replay that still has outstanding work.
                _ = tokio::time::sleep(IDLE), if !pending => return seen.len(),
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "replay did not finish after {} distinct deliveries",
            seen.len()
        )
    })
}

/// Store kind-445 events for group route 0 at the given `created_at` seconds.
async fn store_events_at(database: &MemoryDatabase, timestamps: impl IntoIterator<Item = u64>) {
    let keys = Keys::generate();
    for (index, created_at) in timestamps.into_iter().enumerate() {
        let event = timed_event(&keys, format!("history-{index}"), created_at);
        database.save_event(&event).await.unwrap();
    }
}

/// A change of routes preserves untouched full and settled batches on joins
/// when spare REQ capacity allows (#5271), compacts excess partial batches
/// when needed, removes left routes from live filters at once, and keeps the
/// batch count packed across joins and leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_sync_repacks_its_family_in_full() {
    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let all = groups(GROUP_BATCH_ROUTES + 10, &url);
    fx.activate_groups(&url, all.clone()).await;
    let stats = fx.wait_quiet().await;
    assert_eq!(stats.active_now(), live_reqs(all.len()));

    // Joining one group preserves both the full 50-route batch and the settled
    // 10-route partial batch, opening only one standalone batch REQ.
    let joined = groups(GROUP_BATCH_ROUTES + 11, &url);
    fx.sync_groups(joined.clone()).await;
    let after_join = fx.wait_quiet().await;
    assert_eq!(
        after_join.total_reqs - stats.total_reqs,
        1,
        "join: only the new route's batch goes out"
    );
    assert_eq!(
        after_join.closes - stats.closes,
        0,
        "join: established batches stay live"
    );
    assert_eq!(after_join.active_now(), live_reqs(all.len()) + 1);
    assert_eq!(after_join.rejections_total(), 0);

    // Leaving route 0 replaces the 50-route batch (49 surviving routes) and
    // compacts the 1-route tail into a full 50-route batch while leaving the
    // 10-route batch untouched.
    let mut left = joined;
    left.remove(0);
    fx.sync_groups(left.clone()).await;
    let after_leave = fx.wait_quiet().await;
    assert_eq!(
        after_leave.total_reqs - after_join.total_reqs,
        1,
        "leave: replaces only the dirty batch compacted with the 1-route tail"
    );
    assert_eq!(
        after_leave.closes - after_join.closes,
        2,
        "leave: closes the dirty 50-route batch and the compacted 1-route tail"
    );
    assert_eq!(after_leave.active_now(), live_reqs(left.len()));
    assert_eq!(after_leave.rejections_total(), 0);

    // Leaving a batch's worth drops the left routes at once and repacks cleanly.
    let remaining = left.split_off(GROUP_BATCH_ROUTES);
    fx.sync_groups(remaining.clone()).await;
    let after_batch_leave = fx.wait_quiet().await;
    assert_eq!(after_batch_leave.active_now(), live_reqs(remaining.len()));
    assert_eq!(after_batch_leave.rejections_total(), 0);

    // Unchanged routes repack nothing.
    let unchanged = fx.limit.stats();
    fx.sync_groups(remaining).await;
    let after = fx.wait_quiet().await;
    assert_eq!(after.total_reqs, unchanged.total_reqs);
    assert_eq!(after.closes, unchanged.closes);
    fx.shutdown().await;
}

/// A group sync leaves unrelated families untouched AND preserves established
/// batches within the changed family on joins when spare REQ capacity allows
/// (#5271): joining a current group opens only 1 new REQ for the joined route,
/// keeping both retained batches and both established current batches live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_sync_resends_only_the_changed_family() {
    const ROUTES: usize = GROUP_BATCH_ROUTES + 10;
    const FAMILY_BATCHES: usize = ROUTES.div_ceil(GROUP_BATCH_ROUTES);
    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let since = Some(cgka_traits::Timestamp(1_700_000_000));
    let mut all = groups(2 * ROUTES + 1, &url);
    let mut retained = all.split_off(ROUTES + 1);
    for route in &mut retained {
        route.retained_since = Some(cgka_traits::Timestamp(1_600_000_000));
    }
    let joined = all.split_off(ROUTES);
    let current = all;
    let activation = TransportAccountActivation {
        since,
        ..fx.activation(&url, current.iter().chain(&retained).cloned().collect())
    };
    fx.adapter.activate_account(activation).await.unwrap();
    let before = fx.wait_quiet().await;
    let live = 1 + 2 * FAMILY_BATCHES;
    assert_eq!(before.active_now(), live);

    let retained_ids = fx
        .adapter
        .take_replay_status(&fx.account)
        .await
        .sources()
        .filter(|source| source.since() == 1_600_000_000)
        .map(|source| SubscriptionId::new(source.id()))
        .collect::<HashSet<_>>();
    assert_eq!(retained_ids.len(), FAMILY_BATCHES);
    let initial = accepted_ids(&before, 0);
    assert!(retained_ids.iter().all(|id| initial.contains(id.as_str())));
    let event = EventBuilder::new(Kind::MlsGroupMessage, "joined")
        .tags([Tag::custom(
            "h",
            [hex::encode(&joined[0].transport_group_id)],
        )])
        .finalize(&Keys::generate())
        .unwrap();
    fx.database.save_event(&event).await.unwrap();

    fx.adapter
        .sync_account_groups(TransportGroupSync {
            since,
            account_id: fx.account.clone(),
            group_subscriptions: current.into_iter().chain(joined).chain(retained).collect(),
        })
        .await
        .unwrap();
    let after = fx.wait_quiet().await;
    eprintln!("[h] one family join preserved {}", after.summary());
    assert_eq!(
        after.total_reqs - before.total_reqs,
        1,
        "only the newly joined route's batch goes out"
    );
    assert_eq!(
        after.closes - before.closes,
        0,
        "no established retained or current batch closes"
    );
    assert_eq!(after.active_now(), live + 1);
    let relay = fx.sdk.client().relay(url.as_str()).await.unwrap().unwrap();
    let subscriptions = relay.subscriptions().await;
    assert!(retained_ids.iter().all(|id| subscriptions.contains_key(id)));
    assert!(
        after.req_log[before.req_log.len()..]
            .iter()
            .all(|req| !initial.contains(req.subscription_id.as_str()))
    );
    let delivery = tokio::time::timeout(SETTLE_TIMEOUT, receive_group(&fx.adapter, &fx.account))
        .await
        .unwrap();
    assert!(delivery.group_id_hint == Some(group_id(ROUTES)));
    assert!(delivery.message.id.as_slice() == event.id.as_bytes());
    assert!(
        after.peak_active() <= live + 1,
        "preserving established batches adds at most one REQ"
    );
    assert_eq!(after.rejections_total(), 0);
    fx.shutdown().await;
}

/// Groups joined one sync at a time stay packed: 199 joins on top of an
/// inbox hold the packed batch count (at most one spare partial batch), far
/// from the relay's limit. Each compaction briefly holds the replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn groups_joined_one_at_a_time_stay_packed() {
    const G: usize = 199;
    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    fx.activate_groups(&url, Vec::new()).await;
    for joined in 1..=G {
        fx.sync_groups(groups(joined, &url)).await;
    }
    let stats = fx.wait_quiet().await;
    eprintln!("[b] joined one at a time G={G} {}", stats.summary());
    assert!(
        (live_reqs(G)..=live_reqs(G) + 1).contains(&stats.active_now()),
        "active_now={} expected in {}..={}",
        stats.active_now(),
        live_reqs(G),
        live_reqs(G) + 1
    );
    assert!(stats.peak_active() <= 1 + 2 * G.div_ceil(GROUP_BATCH_ROUTES));
    assert_eq!(stats.rejections_total(), 0);
    fx.shutdown().await;
}

/// A group left and joined again gets what was published to it meanwhile.
/// Its route leaves every live filter when it is left, so the relay client
/// never takes in an event no route then wanted, which would keep the
/// re-added route's replay of it from ever being delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_left_and_joined_again_gets_what_was_published_meanwhile() {
    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let both = groups(2, &url);
    fx.activate_groups(&url, both.clone()).await;
    fx.wait_quiet().await;
    fx.sync_groups(both[1..].to_vec()).await;
    fx.wait_quiet().await;

    // Published live to the relay while group 0 is left.
    let publisher = fx.publisher().await;
    let event = EventBuilder::new(Kind::MlsGroupMessage, "published while left")
        .tags([Tag::custom("h", [hex::encode(route(0))])])
        .finalize(&Keys::generate())
        .unwrap();
    publisher.send_event(&event).await.unwrap();
    // Anything a live filter would take in arrives in this window.
    let meanwhile = delivered_groups(&fx, 1, Duration::from_secs(2)).await;
    assert!(meanwhile.is_empty(), "no live route wants group 0");

    fx.sync_groups(both).await;
    let delivered = delivered_groups(&fx, 1, Duration::from_secs(10)).await;
    assert!(
        delivered.contains(group_id(0).as_slice()),
        "the re-added group's replay delivers the event"
    );
    publisher.shutdown().await;
    fx.shutdown().await;
}

/// Replay one group route over `stored` events and report what arrived.
async fn replay_one_group(stored: usize, clamp: Option<u64>) -> (usize, bool, LimitStats) {
    let fx = Fixture::new(LimitConfig {
        req_limit_clamp: clamp,
        ..LimitConfig::default()
    })
    .await;
    store_timed_events(&fx.database, stored).await;
    let url = fx.limit.url();
    fx.activate_groups(&url, groups(1, &url)).await;
    let delivered = distinct_deliveries(&fx, Duration::from_secs(15)).await;
    let complete = fx
        .adapter
        .account_subscription_eose(&fx.account)
        .await
        .complete();
    let stats = fx.limit.stats();
    eprintln!(
        "[h] clamp={clamp:?} stored={stored} delivered={delivered} complete={complete} {}",
        stats.summary()
    );
    fx.shutdown().await;
    (delivered, complete, stats)
}

/// A replay that stays under a full page is complete as delivered and issues
/// no REQ beyond the live ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_replay_under_a_page_is_complete() {
    const STORED: usize = 499;
    let (delivered, complete, stats) =
        replay_one_group(STORED, Some(limit_relay::REQ_LIMIT_CLAMP)).await;
    assert_eq!(delivered, STORED);
    assert!(complete);
    assert_eq!(
        stats.total_reqs,
        2,
        "only the live inbox and group REQs: {}",
        stats.summary()
    );
}

/// With a simulated ~20 ms round trip, a relay that refuses promptly fails a
/// pass in one or two round trips, not a timeout: NEG-ERR on NEG-OPEN costs
/// one, and a full socket (the comparison succeeds, the id-fetch REQ is one
/// past the limit and is CLOSED) costs about two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prompt_relay_refusals_fail_in_round_trips() {
    const RTT: Duration = Duration::from_millis(20);
    let (fx, url) = connected_fixture(small_limit(), 10).await;
    fx.limit.set_client_delay(RTT);
    let mut healthy = Vec::new();
    for _ in 0..2 {
        healthy.push(compare_pass(&fx, &url, SETTLE_TIMEOUT, SETTLE_TIMEOUT).await);
    }
    assert!(healthy.iter().all(Pass::healthy), "{healthy:?}");
    fx.limit.set_neg_fault(NegFault::ErrOnOpen);
    let mut neg_err = Vec::new();
    for _ in 0..3 {
        neg_err.push(compare_pass(&fx, &url, SETTLE_TIMEOUT, SETTLE_TIMEOUT).await);
    }
    fx.limit.set_neg_fault(NegFault::None);
    fx.limit.set_client_delay(Duration::ZERO);
    fx.activate_groups(&url, groups(199, &url)).await;
    fx.wait_quiet().await;
    fx.limit.set_client_delay(RTT);
    let mut full_socket = Vec::new();
    for _ in 0..3 {
        full_socket.push(compare_pass(&fx, &url, SETTLE_TIMEOUT, SETTLE_TIMEOUT).await);
    }
    eprintln!(
        "[g] rtt_ms={} healthy={healthy:?}\n[g] neg_err={neg_err:?}\n[g] full_socket={full_socket:?}\n[g] {}",
        RTT.as_millis(),
        fx.limit.stats().summary()
    );
    assert!(
        neg_err.iter().all(|pass| matches!(
            pass.outcome,
            PassOutcome::Failed(CompareEnd::Refused(_) | CompareEnd::RateLimited)
        )),
        "{neg_err:?}"
    );
    assert!(
        neg_err
            .iter()
            .all(|pass| (15..150).contains(&pass.elapsed.as_millis())),
        "{neg_err:?}"
    );
    assert!(
        full_socket.iter().all(|pass| matches!(
            pass.outcome,
            PassOutcome::Failed(CompareEnd::Refused(_) | CompareEnd::RateLimited)
        )),
        "{full_socket:?}"
    );
    assert!(
        full_socket
            .iter()
            .all(|pass| (30..250).contains(&pass.elapsed.as_millis())),
        "{full_socket:?}"
    );
    fx.shutdown().await;
}

fn group_event_at(keys: &Keys, group_idx: usize, body: String, timestamp: u64) -> Event {
    EventBuilder::new(Kind::MlsGroupMessage, body)
        .tags([Tag::custom("h", [hex::encode(route(group_idx))])])
        .custom_created_at(nostr_sdk::prelude::Timestamp::from_secs(timestamp))
        .finalize(keys)
        .unwrap()
}

fn established_group_routes(
    count: usize,
    url: &str,
    floor: u64,
) -> Vec<TransportGroupSubscription> {
    (0..count)
        .map(|index| TransportGroupSubscription {
            group_id: group_id(index),
            transport_group_id: route(index),
            endpoints: vec![TransportEndpoint(url.to_owned())],
            retained_since: Some(cgka_traits::Timestamp(floor)),
        })
        .collect()
}

fn fresh_group_route(index: usize, url: &str) -> TransportGroupSubscription {
    TransportGroupSubscription {
        group_id: group_id(index),
        transport_group_id: route(index),
        endpoints: vec![TransportEndpoint(url.to_owned())],
        retained_since: None,
    }
}

async fn drain_and_ack_ids(fx: &Fixture, expected_ids: &HashSet<String>) -> HashSet<String> {
    let mut ingress = open_ingress(&fx.adapter, &fx.account).await;
    let mut changes = fx.adapter.replay_changes(&fx.account).await.unwrap();
    let mut seen = HashSet::new();
    let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
    while !expected_ids.is_subset(&seen) {
        changes.borrow_and_update();
        while let ReplayBatchTake::Ready(mut batch) = ingress.take_batch(None).await {
            while let Some(delivery) = batch.delivery() {
                seen.insert(hex::encode(delivery.message.id.as_slice()));
                batch.acknowledge().await;
            }
        }
        if expected_ids.is_subset(&seen) {
            break;
        }
        tokio::time::timeout_at(deadline, changes.changed())
            .await
            .expect("timed out waiting for expected ingress deliveries")
            .expect("account remained active");
    }
    seen
}

/// Count `(total_bytes, dup_count, dup_bytes, matched_control_count)` for
/// forwarded downstream `EVENT` frames starting at `start_idx`.
fn window_event_accounting(
    stats: &LimitStats,
    start_idx: usize,
    old_ids: &HashSet<String>,
    control_id: Option<&str>,
) -> (usize, usize, usize, usize) {
    let mut total_bytes = 0usize;
    let mut dup_count = 0usize;
    let mut dup_bytes = 0usize;
    let mut control_count = 0usize;
    for record in &stats.event_log[start_idx..] {
        total_bytes += record.bytes;
        if old_ids.contains(&record.event_id) {
            dup_count += 1;
            dup_bytes += record.bytes;
        }
        if control_id.is_some_and(|id| record.event_id == id) {
            control_count += 1;
        }
    }
    (total_bytes, dup_count, dup_bytes, control_count)
}

/// Regression for mdk#5271: 48 established settled groups (8 historical events
/// each = 384 acknowledged events) plus 1 joining group with spare REQ
/// capacity must download 0 duplicate old EVENT bytes by ID, deliver the
/// new-group marker, keep live delivery working for established groups, pass
/// unchanged-sync and below-floor controls, and preserve original lower floors.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joining_a_group_preserves_established_batch_with_zero_duplicate_bytes() {
    const FLOOR: u64 = 1_700_000_000;
    const ESTABLISHED: usize = 48;
    const EVENTS_PER_GROUP: usize = 8;

    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let keys = Keys::generate();
    let payload = "m".repeat(1_024);
    let mut old_ids = HashSet::new();
    for g in 0..ESTABLISHED {
        for i in 1..=EVENTS_PER_GROUP {
            let ev = group_event_at(&keys, g, format!("{payload}-{g}-{i}"), FLOOR + i as u64);
            old_ids.insert(ev.id.to_hex());
            fx.database.save_event(&ev).await.unwrap();
        }
    }
    let below_floor = group_event_at(&keys, 0, "below-floor-control".into(), FLOOR - 10);
    let below_floor_id = below_floor.id.to_hex();
    fx.database.save_event(&below_floor).await.unwrap();
    let marker = group_event_at(&keys, ESTABLISHED, "marker-group-49".into(), FLOOR + 9);
    let marker_id = marker.id.to_hex();
    fx.database.save_event(&marker).await.unwrap();

    let initial = established_group_routes(ESTABLISHED, &url, FLOOR);
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, initial.clone())
        })
        .await
        .unwrap();
    let acked = drain_and_ack_ids(&fx, &old_ids).await;
    assert_eq!(acked.len(), ESTABLISHED * EVENTS_PER_GROUP);
    assert!(!acked.contains(&below_floor_id));
    let settled = fx.wait_quiet().await;
    assert!(settled.forwarded_event_bytes > 0);
    let established_sub_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(0))
        .await
        .expect("established batch id exists");

    // Unchanged-sync control: 0 REQs, 0 CLOSEs, 0 event bytes, 0 below-floor.
    let ev_mark_0 = settled.event_log.len();
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: initial.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let after_unchanged = fx.wait_quiet().await;
    assert_eq!(after_unchanged.total_reqs - settled.total_reqs, 0);
    assert_eq!(after_unchanged.closes - settled.closes, 0);
    let (unch_bytes, unch_dup, _, unch_below) =
        window_event_accounting(&after_unchanged, ev_mark_0, &old_ids, Some(&below_floor_id));
    assert_eq!((unch_bytes, unch_dup, unch_below), (0, 0, 0));

    // Join group 49 at the SAME floor (`FLOOR`), matching #5271's exact
    // baseline: the settled 48-group batch stays untouched at its original
    // lower floor, downloads 0 duplicate old bytes, delivers the marker, and
    // excludes the below-floor control.
    let ev_mark_1 = after_unchanged.event_log.len();
    let mut joined = initial;
    joined.push(fresh_group_route(ESTABLISHED, &url));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: joined.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let got_marker = drain_and_ack_ids(&fx, &HashSet::from([marker_id.clone()])).await;
    assert!(got_marker.contains(&marker_id));
    let after_join = fx.wait_quiet().await;
    let (join_bytes, dup_cnt, dup_bytes, below_cnt) =
        window_event_accounting(&after_join, ev_mark_1, &old_ids, Some(&below_floor_id));
    assert_eq!(dup_cnt, 0, "must not re-download established group history");
    assert_eq!(dup_bytes, 0, "zero duplicate old EVENT bytes");
    assert_eq!(below_cnt, 0, "below-floor control stays excluded");
    assert!(join_bytes > 0, "new group marker was downloaded");
    assert_eq!(after_join.total_reqs - after_unchanged.total_reqs, 1);
    assert_eq!(after_join.closes - after_unchanged.closes, 0);
    assert_eq!(after_join.rejections_total(), 0);

    // Original lower floor is preserved on the wire for the established batch,
    // even if a subsequent sync carries a later account floor (FLOOR + 5).
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: joined,
            since: Some(cgka_traits::Timestamp(FLOOR + 5)),
        })
        .await
        .unwrap();
    let after_later_floor = fx.wait_quiet().await;
    assert_eq!(after_later_floor.total_reqs - after_join.total_reqs, 0);
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(0))
            .await
            .as_deref(),
        Some(established_sub_id.as_str())
    );
    let relay = fx.sdk.client().relay(url.as_str()).await.unwrap().unwrap();
    let subs = relay.subscriptions().await;
    assert!(
        subs.contains_key(&SubscriptionId::new(&established_sub_id)),
        "established batch remains subscribed on the relay"
    );
    let established_since = fx
        .adapter
        .take_replay_status(&fx.account)
        .await
        .sources()
        .find(|source| source.id() == established_sub_id)
        .expect("established batch remains in replay status")
        .since();
    assert_eq!(
        established_since, FLOOR,
        "established batch retains its original lower floor"
    );

    // Continued live delivery to an established group after the join.
    let publisher = fx.publisher().await;
    let live_ev = group_event_at(&keys, 17, "live-established".into(), FLOOR + 20);
    let live_id = live_ev.id.to_hex();
    publisher.send_event(&live_ev).await.unwrap();
    let got_live = drain_and_ack_ids(&fx, &HashSet::from([live_id.clone()])).await;
    assert!(got_live.contains(&live_id));
    publisher.shutdown().await;
    fx.shutdown().await;
}

/// Regression for mdk#5271: 148 established groups (two complete 50-route
/// batches plus a 48-route tail) with a tail join re-download 0 old bytes from
/// either complete batch or the settled tail, and a second join compacts only
/// the 1-route tail while keeping both complete batches and the 48-route batch
/// untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joining_a_group_preserves_complete_batches_in_148_plus_1_and_compacts_tail() {
    const FLOOR: u64 = 1_700_000_000;
    const ESTABLISHED: usize = 2 * GROUP_BATCH_ROUTES + 48;
    const EVENTS_PER_GROUP: usize = 4;

    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let keys = Keys::generate();
    let mut all_old_ids = HashSet::new();
    let mut complete_batch_ids = HashSet::new();
    for g in 0..ESTABLISHED {
        for i in 1..=EVENTS_PER_GROUP {
            let ev = group_event_at(&keys, g, format!("hist-{g}-{i}"), FLOOR + i as u64);
            let id_hex = ev.id.to_hex();
            if g < 2 * GROUP_BATCH_ROUTES {
                complete_batch_ids.insert(id_hex.clone());
            }
            all_old_ids.insert(id_hex);
            fx.database.save_event(&ev).await.unwrap();
        }
    }
    let marker_149 = group_event_at(&keys, ESTABLISHED, "marker-149".into(), FLOOR + 9);
    let marker_149_id = marker_149.id.to_hex();
    fx.database.save_event(&marker_149).await.unwrap();
    let marker_150 = group_event_at(&keys, ESTABLISHED + 1, "marker-150".into(), FLOOR + 10);
    let marker_150_id = marker_150.id.to_hex();
    fx.database.save_event(&marker_150).await.unwrap();

    let mut current = established_group_routes(ESTABLISHED, &url, FLOOR);
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, current.clone())
        })
        .await
        .unwrap();
    let acked = drain_and_ack_ids(&fx, &all_old_ids).await;
    assert_eq!(acked.len(), ESTABLISHED * EVENTS_PER_GROUP);
    let settled = fx.wait_quiet().await;
    let full_batch_0 = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(0))
        .await
        .unwrap();
    let full_batch_1 = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(GROUP_BATCH_ROUTES))
        .await
        .unwrap();
    let tail_48_batch = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(2 * GROUP_BATCH_ROUTES))
        .await
        .unwrap();

    // First join (148 -> 149): 0 duplicate old bytes across all 3 established batches.
    let mark_1 = settled.event_log.len();
    current.push(fresh_group_route(ESTABLISHED, &url));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let _ = drain_and_ack_ids(&fx, &HashSet::from([marker_149_id])).await;
    let after_149 = fx.wait_quiet().await;
    let (_, dup_all, dup_all_bytes, _) =
        window_event_accounting(&after_149, mark_1, &all_old_ids, None);
    let (_, dup_full, dup_full_bytes, _) =
        window_event_accounting(&after_149, mark_1, &complete_batch_ids, None);
    assert_eq!((dup_all, dup_all_bytes), (0, 0));
    assert_eq!((dup_full, dup_full_bytes), (0, 0));
    assert_eq!(after_149.total_reqs - settled.total_reqs, 1);
    assert_eq!(after_149.closes - settled.closes, 0);

    // Second join (149 -> 150): exceeds the per-family spare cap and compacts
    // ONLY the 1-route tail [149] with 150, keeping both 50-route batches and
    // the 48-route batch untouched with 0 repeated old bytes.
    let mark_2 = after_149.event_log.len();
    current.push(fresh_group_route(ESTABLISHED + 1, &url));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current,
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let _ = drain_and_ack_ids(&fx, &HashSet::from([marker_150_id])).await;
    let after_150 = fx.wait_quiet().await;
    let (_, dup_all_2, dup_all_bytes_2, _) =
        window_event_accounting(&after_150, mark_2, &all_old_ids, None);
    assert_eq!(
        (dup_all_2, dup_all_bytes_2),
        (0, 0),
        "compacting the small tail must not touch either 50-route batch or the 48-route batch"
    );
    assert_eq!(after_150.total_reqs - after_149.total_reqs, 1);
    assert_eq!(after_150.closes - after_149.closes, 1);
    assert_eq!(after_150.active_now(), 1 + 4);
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(0))
            .await
            .as_deref(),
        Some(full_batch_0.as_str())
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(GROUP_BATCH_ROUTES))
            .await
            .as_deref(),
        Some(full_batch_1.as_str())
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(2 * GROUP_BATCH_ROUTES))
            .await
            .as_deref(),
        Some(tail_48_batch.as_str())
    );
    fx.shutdown().await;
}

/// Regression for mdk#5271: repeated joins and departures keep the established
/// 48-group batch untouched (0 duplicate old bytes), drop left routes from
/// live filters promptly, and stay within live/peak REQ bounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_joins_and_departures_preserve_established_batch_and_prompt_leaves() {
    const FLOOR: u64 = 1_700_000_000;
    const ESTABLISHED: usize = 48;

    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let keys = Keys::generate();
    let mut old_ids = HashSet::new();
    for g in 0..ESTABLISHED {
        for i in 1..=2 {
            let ev = group_event_at(&keys, g, format!("hist-{g}-{i}"), FLOOR + i as u64);
            old_ids.insert(ev.id.to_hex());
            fx.database.save_event(&ev).await.unwrap();
        }
    }
    let mut markers = Vec::new();
    for g in ESTABLISHED..ESTABLISHED + 4 {
        let ev = group_event_at(&keys, g, format!("marker-{g}"), FLOOR + 9);
        markers.push(ev.id.to_hex());
        fx.database.save_event(&ev).await.unwrap();
    }

    let mut current = established_group_routes(ESTABLISHED, &url, FLOOR);
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, current.clone())
        })
        .await
        .unwrap();
    let _ = drain_and_ack_ids(&fx, &old_ids).await;
    let settled = fx.wait_quiet().await;
    let mark = settled.event_log.len();

    // 4 sequential joins, then 2 departures of newly joined groups.
    for (idx, g) in (ESTABLISHED..ESTABLISHED + 4).enumerate() {
        current.push(fresh_group_route(g, &url));
        fx.adapter
            .sync_account_groups(TransportGroupSync {
                account_id: fx.account.clone(),
                group_subscriptions: current.clone(),
                since: Some(cgka_traits::Timestamp(FLOOR)),
            })
            .await
            .unwrap();
        let _ = drain_and_ack_ids(&fx, &HashSet::from([markers[idx].clone()])).await;
    }
    // Leave groups 51 and 50 (from the tail batch).
    let left_51 = current.pop().unwrap();
    let _left_50 = current.pop().unwrap();
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let after = fx.wait_quiet().await;
    let (_, dup_cnt, dup_bytes, _) = window_event_accounting(&after, mark, &old_ids, None);
    assert_eq!((dup_cnt, dup_bytes), (0, 0));
    assert_eq!(after.active_now(), 1 + 2);
    assert!(after.peak_active() <= 1 + 3);
    assert_eq!(after.rejections_total(), 0);

    // Drain any buffered tail-compaction deliveries for remaining groups 48..49
    // before checking that left group 51 receives nothing.
    let _ = delivered_groups(&fx, 2, Duration::from_millis(300)).await;

    // Prompt leave: an event published to group 51 while left is NOT delivered,
    // and rejoining group 51 recovers it.
    let publisher = fx.publisher().await;
    let while_left = group_event_at(&keys, ESTABLISHED + 3, "while-left".into(), FLOOR + 30);
    let while_left_id = while_left.id.to_hex();
    publisher.send_event(&while_left).await.unwrap();
    let unexpected = delivered_groups(&fx, 1, Duration::from_millis(500)).await;
    assert!(
        !unexpected.contains(group_id(ESTABLISHED + 3).as_slice()),
        "left group 51 must not route events"
    );

    current.push(left_51);
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current,
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let recovered = drain_and_ack_ids(&fx, &HashSet::from([while_left_id.clone()])).await;
    assert!(recovered.contains(&while_left_id));
    let final_stats = fx.wait_quiet().await;
    let (_, dup_final, dup_final_bytes, _) =
        window_event_accounting(&final_stats, mark, &old_ids, None);
    assert_eq!((dup_final, dup_final_bytes), (0, 0));
    assert_eq!(final_stats.rejections_total(), 0);
    publisher.shutdown().await;
    fx.shutdown().await;
}

/// Regression for mdk#5271: limited relay subscription capacity (`SMALL_REQ_LIMIT = 5`
/// for 148+1, and `max_subscriptions = 6` across repeated joins) stays strictly
/// within the relay budget with 0 rejections and 0 duplicate established bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limited_subscription_budget_stays_within_cap_across_joins() {
    const FLOOR: u64 = 1_700_000_000;
    const ESTABLISHED: usize = 2 * GROUP_BATCH_ROUTES + 48;

    // 1. SMALL_REQ_LIMIT = 5: inbox + [50, 50, 48] = 4 live REQs; joining 149
    //    uses the 5th slot cleanly (0 rejections, 0 duplicate old bytes).
    {
        let fx = Fixture::new(small_limit()).await;
        let url = fx.limit.url();
        let keys = Keys::generate();
        let mut old_ids = HashSet::new();
        for g in 0..ESTABLISHED {
            let ev = group_event_at(&keys, g, format!("hist-{g}"), FLOOR + 1);
            old_ids.insert(ev.id.to_hex());
            fx.database.save_event(&ev).await.unwrap();
        }
        let marker = group_event_at(&keys, ESTABLISHED, "marker-149".into(), FLOOR + 9);
        let marker_id = marker.id.to_hex();
        fx.database.save_event(&marker).await.unwrap();

        let mut current = established_group_routes(ESTABLISHED, &url, FLOOR);
        fx.adapter
            .activate_account(TransportAccountActivation {
                since: Some(cgka_traits::Timestamp(FLOOR)),
                ..fx.activation(&url, current.clone())
            })
            .await
            .unwrap();
        let _ = drain_and_ack_ids(&fx, &old_ids).await;
        let settled = fx.wait_quiet().await;
        let mark = settled.event_log.len();

        current.push(fresh_group_route(ESTABLISHED, &url));
        fx.adapter
            .sync_account_groups(TransportGroupSync {
                account_id: fx.account.clone(),
                group_subscriptions: current,
                since: Some(cgka_traits::Timestamp(FLOOR)),
            })
            .await
            .unwrap();
        let _ = drain_and_ack_ids(&fx, &HashSet::from([marker_id])).await;
        let after = fx.wait_quiet().await;
        let (_, dup_cnt, dup_bytes, _) = window_event_accounting(&after, mark, &old_ids, None);
        assert_eq!((dup_cnt, dup_bytes), (0, 0));
        assert_eq!(after.active_now(), SMALL_REQ_LIMIT);
        assert_eq!(after.peak_active(), SMALL_REQ_LIMIT);
        assert_eq!(after.rejections_total(), 0);
        fx.shutdown().await;
    }

    // 2. max_subscriptions = 6: repeated joins (149, 150, 151) compact the
    //    small tail under add-before-close without ever exceeding 6 peak REQs.
    {
        let fx = Fixture::new(LimitConfig {
            max_subscriptions: SMALL_REQ_LIMIT + 1,
            ..LimitConfig::default()
        })
        .await;
        let url = fx.limit.url();
        let keys = Keys::generate();
        let mut old_ids = HashSet::new();
        for g in 0..ESTABLISHED {
            let ev = group_event_at(&keys, g, format!("hist-{g}"), FLOOR + 1);
            old_ids.insert(ev.id.to_hex());
            fx.database.save_event(&ev).await.unwrap();
        }
        let mut marker_ids = Vec::new();
        for g in ESTABLISHED..ESTABLISHED + 3 {
            let ev = group_event_at(&keys, g, format!("marker-{g}"), FLOOR + 9);
            marker_ids.push(ev.id.to_hex());
            fx.database.save_event(&ev).await.unwrap();
        }

        let mut current = established_group_routes(ESTABLISHED, &url, FLOOR);
        fx.adapter
            .activate_account(TransportAccountActivation {
                since: Some(cgka_traits::Timestamp(FLOOR)),
                ..fx.activation(&url, current.clone())
            })
            .await
            .unwrap();
        let _ = drain_and_ack_ids(&fx, &old_ids).await;
        let settled = fx.wait_quiet().await;
        let mark = settled.event_log.len();

        for (idx, g) in (ESTABLISHED..ESTABLISHED + 3).enumerate() {
            current.push(fresh_group_route(g, &url));
            fx.adapter
                .sync_account_groups(TransportGroupSync {
                    account_id: fx.account.clone(),
                    group_subscriptions: current.clone(),
                    since: Some(cgka_traits::Timestamp(FLOOR)),
                })
                .await
                .unwrap();
            let _ = drain_and_ack_ids(&fx, &HashSet::from([marker_ids[idx].clone()])).await;
            let _ = fx.wait_quiet().await;
        }
        let after = fx.wait_quiet().await;
        let (_, dup_cnt, dup_bytes, _) = window_event_accounting(&after, mark, &old_ids, None);
        assert_eq!((dup_cnt, dup_bytes), (0, 0));
        assert_eq!(after.active_now(), SMALL_REQ_LIMIT);
        assert!(after.peak_active() <= SMALL_REQ_LIMIT + 1);
        assert_eq!(after.rejections_total(), 0);
        fx.shutdown().await;
    }
}

/// Regression for mdk#5271: live messages published to established groups
/// concurrently with joining a new group all deliver gap-free with 0 duplicate
/// historical event bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_live_messages_during_group_join_deliver_with_zero_duplicate_history() {
    const FLOOR: u64 = 1_700_000_000;
    const ESTABLISHED: usize = 48;

    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let keys = Keys::generate();
    let mut old_ids = HashSet::new();
    for g in 0..ESTABLISHED {
        for i in 1..=2 {
            let ev = group_event_at(&keys, g, format!("hist-{g}-{i}"), FLOOR + i as u64);
            old_ids.insert(ev.id.to_hex());
            fx.database.save_event(&ev).await.unwrap();
        }
    }
    let marker = group_event_at(&keys, ESTABLISHED, "marker-49".into(), FLOOR + 9);
    let marker_id = marker.id.to_hex();
    fx.database.save_event(&marker).await.unwrap();

    let mut current = established_group_routes(ESTABLISHED, &url, FLOOR);
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, current.clone())
        })
        .await
        .unwrap();
    let _ = drain_and_ack_ids(&fx, &old_ids).await;
    let settled = fx.wait_quiet().await;
    let mark = settled.event_log.len();

    let publisher = fx.publisher().await;
    let live_events: Vec<Event> = (0..10)
        .map(|i| group_event_at(&keys, i * 4, format!("live-{i}"), FLOOR + 20 + i as u64))
        .collect();
    let expected_ids: HashSet<String> = live_events
        .iter()
        .map(|ev| ev.id.to_hex())
        .chain(std::iter::once(marker_id))
        .collect();

    current.push(fresh_group_route(ESTABLISHED, &url));
    let pub_task = tokio::spawn({
        let publisher = publisher.clone();
        let live_events = live_events.clone();
        async move {
            for ev in live_events {
                publisher.send_event(&ev).await.unwrap();
            }
        }
    });
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current,
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    pub_task.await.unwrap();

    let got = drain_and_ack_ids(&fx, &expected_ids).await;
    assert!(expected_ids.is_subset(&got));
    let after = fx.wait_quiet().await;
    let (_, dup_cnt, dup_bytes, _) = window_event_accounting(&after, mark, &old_ids, None);
    assert_eq!((dup_cnt, dup_bytes), (0, 0));
    assert_eq!(after.rejections_total(), 0);
    publisher.shutdown().await;
    fx.shutdown().await;
}

/// Regression for mdk#5271: genuine replay debt (a capped 500-event reply
/// delegated to recovery) is preserved untouched across an unrelated group
/// join, while explicit floor widening and `reissue_routes` still trigger
/// genuine historical replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_replay_debt_and_genuine_replay_triggers_are_preserved_across_joins() {
    const FLOOR: u64 = 1_700_000_000;
    const STORED: usize = RELAY_REPLAY_PAGE_LIMIT + 10;

    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let keys = Keys::generate();
    let mut capped_ids = HashSet::new();
    for i in 0..STORED {
        let ev = group_event_at(&keys, 0, format!("capped-{i}"), FLOOR + 1 + i as u64);
        capped_ids.insert(ev.id.to_hex());
        fx.database.save_event(&ev).await.unwrap();
    }
    let deeper_ev = group_event_at(&keys, 2, "deeper-history".into(), FLOOR - 100);
    let deeper_id = deeper_ev.id.to_hex();
    fx.database.save_event(&deeper_ev).await.unwrap();
    let marker = group_event_at(&keys, 1, "marker-group-2".into(), FLOOR + 1_000);
    let marker_id = marker.id.to_hex();
    fx.database.save_event(&marker).await.unwrap();

    let group0 = TransportGroupSubscription {
        group_id: group_id(0),
        transport_group_id: route(0),
        endpoints: vec![TransportEndpoint(url.clone())],
        retained_since: Some(cgka_traits::Timestamp(FLOOR)),
    };
    let mut group2 = TransportGroupSubscription {
        group_id: group_id(2),
        transport_group_id: route(2),
        endpoints: vec![TransportEndpoint(url.clone())],
        retained_since: Some(cgka_traits::Timestamp(FLOOR - 10)),
    };
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, vec![group0.clone(), group2.clone()])
        })
        .await
        .unwrap();
    let delivered_initial = distinct_deliveries(&fx, SETTLE_TIMEOUT).await;
    assert_eq!(delivered_initial, RELAY_REPLAY_PAGE_LIMIT);
    // Capped reply delegates to recovery (complete() == false).
    assert!(
        !fx.adapter
            .account_subscription_eose(&fx.account)
            .await
            .complete(),
        "capped reply must remain delegated/incomplete"
    );
    let capped_sub_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(0))
        .await
        .unwrap();
    let group2_sub_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(2))
        .await
        .unwrap();
    let settled = fx.wait_quiet().await;
    let mark_join = settled.event_log.len();

    // Joining group 1 preserves the capped batch untouched: 0 duplicate capped
    // bytes, replay debt remains incomplete, and group 1 receives its marker.
    let group1 = fresh_group_route(1, &url);
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: vec![group0.clone(), group2.clone(), group1.clone()],
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let got_marker = drain_and_ack_ids(&fx, &HashSet::from([marker_id.clone()])).await;
    assert!(got_marker.contains(&marker_id));
    let after_join = fx.wait_quiet().await;
    let (_, dup_capped, dup_capped_bytes, _) =
        window_event_accounting(&after_join, mark_join, &capped_ids, Some(&deeper_id));
    assert_eq!((dup_capped, dup_capped_bytes), (0, 0));
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(0))
            .await
            .as_deref(),
        Some(capped_sub_id.as_str()),
        "capped batch stays live with its replay debt intact"
    );
    assert!(
        !fx.adapter
            .account_subscription_eose(&fx.account)
            .await
            .complete(),
        "joining another group must not clear existing replay debt"
    );

    // Genuine replay trigger: widening group 2's retained floor below FLOOR - 100
    // forces replacement of ONLY group 2's batch and fetches the deeper event,
    // while leaving group 0's capped batch and group 1's batch untouched.
    let group1_sub_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(1))
        .await
        .unwrap();
    group2.retained_since = Some(cgka_traits::Timestamp(FLOOR - 200));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: vec![group0.clone(), group2.clone(), group1.clone()],
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let got_deeper = drain_and_ack_ids(&fx, &HashSet::from([deeper_id.clone()])).await;
    assert!(
        got_deeper.contains(&deeper_id),
        "widening floor must replay newly needed deeper history"
    );
    let group2_widened_sub_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(2))
        .await
        .unwrap();
    assert_ne!(
        group2_widened_sub_id, group2_sub_id,
        "widened batch was replaced"
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(0))
            .await
            .as_deref(),
        Some(capped_sub_id.as_str()),
        "capped group 0 batch stayed untouched during group 2 floor widening"
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(1))
            .await
            .as_deref(),
        Some(group1_sub_id.as_str()),
        "unrelated group 1 batch stayed untouched during group 2 floor widening"
    );

    // Genuine replay trigger: explicit `mark_group_routes_for_reissue` replaces
    // ONLY group 1's live batch while leaving group 0 and group 2 untouched.
    let route1_id: [u8; 32] = route(1).as_slice().try_into().unwrap();
    fx.adapter
        .mark_group_routes_for_reissue(&fx.account, &[route1_id])
        .await;
    let before_reissue = fx.wait_quiet().await;
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: vec![group0, group2, group1],
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let after_reissue = fx.wait_quiet().await;
    assert_eq!(after_reissue.total_reqs - before_reissue.total_reqs, 1);
    assert_eq!(after_reissue.closes - before_reissue.closes, 1);
    assert_ne!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(1))
            .await
            .as_deref(),
        Some(group1_sub_id.as_str()),
        "marked route's batch was re-issued"
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(0))
            .await
            .as_deref(),
        Some(capped_sub_id.as_str()),
        "group 0 capped batch stayed untouched during group 1 reissue"
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(2))
            .await
            .as_deref(),
        Some(group2_widened_sub_id.as_str()),
        "group 2 widened batch stayed untouched during group 1 reissue"
    );
    fx.shutdown().await;
}

/// Regression for mdk#5271 review findings: sequential joins across advancing
/// `sync.since` floors and equivalent relay URL spellings (`ws://host:port` vs
/// `ws://host:port/`) share one canonical relay spare budget and stay strictly
/// within a tight relay subscription limit without rejections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advancing_floors_and_equivalent_relay_urls_stay_within_subscription_cap() {
    const FLOOR: u64 = 1_700_000_000;
    // Budget: 1 inbox + 5 distinct retained-floor base batches + 4 spare
    // partials + 1 add-before-close transient slot = 11 max live REQs.
    const CAP: usize = 11;

    let fx = Fixture::new(LimitConfig {
        max_subscriptions: CAP,
        ..LimitConfig::default()
    })
    .await;
    let url_plain = fx.limit.url();
    let url_slash = format!("{url_plain}/");
    let keys = Keys::generate();

    // Activate 5 distinct families sharing the same physical relay:
    // 4 families on `url_plain` (retained floors FLOOR..FLOOR+30) and 1 family
    // on equivalent spelling `url_slash` (current routes, no retained_since).
    let mut current = Vec::new();
    for i in 0..4usize {
        current.push(TransportGroupSubscription {
            group_id: group_id(i),
            transport_group_id: route(i),
            endpoints: vec![TransportEndpoint(url_plain.clone())],
            retained_since: Some(cgka_traits::Timestamp(FLOOR + i as u64 * 10)),
        });
    }
    current.push(TransportGroupSubscription {
        group_id: group_id(10),
        transport_group_id: route(10),
        endpoints: vec![TransportEndpoint(url_slash.clone())],
        retained_since: None,
    });
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR + 100)),
            ..fx.activation(&url_plain, current.clone())
        })
        .await
        .unwrap();
    let after_init = fx.wait_quiet().await;
    assert_eq!(after_init.active_now(), 1 + 5);

    // Sync 1 (since = FLOOR + 101): join 1 route into each of the 4 `url_plain`
    // families -> fills all 4 spare partial slots on the shared relay (10 live REQs).
    for i in 0..4usize {
        let g = 20 + i;
        let ev = group_event_at(&keys, g, format!("m-{g}"), FLOOR + 105);
        fx.database.save_event(&ev).await.unwrap();
        current.push(TransportGroupSubscription {
            group_id: group_id(g),
            transport_group_id: route(g),
            endpoints: vec![TransportEndpoint(url_plain.clone())],
            retained_since: Some(cgka_traits::Timestamp(FLOOR + i as u64 * 10)),
        });
    }
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR + 101)),
        })
        .await
        .unwrap();
    let after_s1 = fx.wait_quiet().await;
    assert_eq!(after_s1.active_now(), 1 + 5 + 4);
    assert_eq!(after_s1.rejections_total(), 0);

    // Syncs 2..5 with advancing `sync.since` (FLOOR + 102..105): join routes on
    // `url_slash` (equivalent spelling to `url_plain`). Each join must compact
    // the `url_slash` batch instead of opening a 5th spare, staying at 10 active
    // REQs and <= CAP peak with 0 rejections.
    for step in 0..4usize {
        let g = 30 + step;
        let since = FLOOR + 102 + step as u64;
        let ev = group_event_at(&keys, g, format!("adv-{g}"), since + 1);
        let ev_id = ev.id.to_hex();
        fx.database.save_event(&ev).await.unwrap();
        current.push(TransportGroupSubscription {
            group_id: group_id(g),
            transport_group_id: route(g),
            endpoints: vec![TransportEndpoint(url_slash.clone())],
            retained_since: None,
        });
        fx.adapter
            .sync_account_groups(TransportGroupSync {
                account_id: fx.account.clone(),
                group_subscriptions: current.clone(),
                since: Some(cgka_traits::Timestamp(since)),
            })
            .await
            .unwrap();
        let got = drain_and_ack_ids(&fx, &HashSet::from([ev_id.clone()])).await;
        assert!(got.contains(&ev_id));
        let stats = fx.wait_quiet().await;
        assert_eq!(
            stats.active_now(),
            1 + 5 + 4,
            "step {step}: equivalent URL spelling and advancing since must not open a 5th spare"
        );
        assert!(
            stats.peak_active() <= CAP,
            "step {step}: peak {} exceeded cap {CAP}",
            stats.peak_active()
        );
        assert_eq!(stats.rejections_total(), 0);
    }
    fx.shutdown().await;
}

/// Regression for mdk#5271 review blocker 1: when existing partial batches
/// remain permanently unsettled due to `RelayReplay::Delegated` (500-event
/// capped relay replies), repeated joins at advancing `sync.since` values
/// must compact at the existing older recovery floor rather than bypassing
/// per-family / per-relay subscription limits or clearing replay debt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delegated_capped_partial_batches_stay_within_subscription_cap_on_repeated_joins() {
    const FLOOR: u64 = 1_700_000_000;
    const CAPPED_EVENTS: usize = RELAY_REPLAY_PAGE_LIMIT + 5;
    // Budget: 1 inbox + 1 base batch + 1 spare partial + 1 add-before-close
    // transient slot = 4 max concurrent live REQs on this relay.
    const CAP: usize = 4;

    let fx = Fixture::new(LimitConfig {
        max_subscriptions: CAP,
        ..LimitConfig::default()
    })
    .await;
    let url = fx.limit.url();
    let keys = Keys::generate();

    // Seed 505 stored events for group 0 and 505 for group 1 so BOTH initial
    // partial batches hit the 500-event cap (`RelayReplay::Delegated`, never
    // settled).
    for g in [0usize, 1usize] {
        for j in 0..CAPPED_EVENTS {
            let ev = group_event_at(
                &keys,
                g,
                format!("cap-{g}-{j}"),
                FLOOR + 1 + (j as u64 % 50),
            );
            fx.database.save_event(&ev).await.unwrap();
        }
    }

    // Activate with group 0 at FLOOR -> 1 inbox + 1 delegated partial batch.
    let mut current = vec![fresh_group_route(0, &url)];
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, current.clone())
        })
        .await
        .unwrap();
    let delivered_g0 = distinct_deliveries(&fx, SETTLE_TIMEOUT).await;
    assert_eq!(delivered_g0, RELAY_REPLAY_PAGE_LIMIT);
    let after_init = fx.wait_quiet().await;
    assert_eq!(
        after_init.active_now(),
        2,
        "after_init stats: {after_init:?}"
    );
    assert!(
        !fx.adapter
            .account_subscription_eose(&fx.account)
            .await
            .complete(),
        "capped group 0 must remain unsettled (RelayReplay::Delegated)"
    );

    // Join group 1 at FLOOR -> allowed as the 1 spare partial (3 live REQs:
    // inbox + group 0 + group 1), and group 1 also hits the 500-event cap.
    current.push(fresh_group_route(1, &url));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let delivered_g1 = distinct_deliveries(&fx, SETTLE_TIMEOUT).await;
    assert_eq!(delivered_g1, RELAY_REPLAY_PAGE_LIMIT);
    let after_g1 = fx.wait_quiet().await;
    assert_eq!(after_g1.active_now(), 3);
    assert_eq!(after_g1.rejections_total(), 0);

    // Repeated joins (groups 2..6) at advancing `sync.since` while BOTH live
    // partials stay unsettled (`Delegated`): must compact at floor `FLOOR`,
    // keeping active REQs at 3, peak <= CAP (4), 0 rejections, replay debt
    // preserved, and every new group's marker delivered.
    for step in 0..4usize {
        let g = 2 + step;
        let since = FLOOR + 100 + step as u64;
        let marker = group_event_at(&keys, g, format!("marker-{g}"), since + 1);
        let marker_id = marker.id.to_hex();
        fx.database.save_event(&marker).await.unwrap();
        current.push(fresh_group_route(g, &url));
        fx.adapter
            .sync_account_groups(TransportGroupSync {
                account_id: fx.account.clone(),
                group_subscriptions: current.clone(),
                since: Some(cgka_traits::Timestamp(since)),
            })
            .await
            .unwrap();
        let got = drain_and_ack_ids(&fx, &HashSet::from([marker_id.clone()])).await;
        assert!(
            got.contains(&marker_id),
            "step {step}: newly joined group {g} must receive its marker event"
        );
        let stats = fx.wait_quiet().await;
        assert_eq!(
            stats.active_now(),
            3,
            "step {step}: unsettled delegated partials must compact rather than exceed 1 spare"
        );
        assert!(
            stats.peak_active() <= CAP,
            "step {step}: peak {} exceeded cap {CAP}",
            stats.peak_active()
        );
        assert_eq!(stats.rejections_total(), 0);
        let compacted_sub_id = fx
            .adapter
            .group_route_subscription_id(&fx.account, &route(g))
            .await
            .expect("newly joined route has a live batch");
        let compacted_since = fx
            .adapter
            .take_replay_status(&fx.account)
            .await
            .sources()
            .find(|source| source.id() == compacted_sub_id)
            .expect("compacted batch present in replay status")
            .since();
        assert_eq!(
            compacted_since, FLOOR,
            "step {step}: compacted replacement REQ must retain FLOOR"
        );
        assert!(
            !fx.adapter
                .account_subscription_eose(&fx.account)
                .await
                .complete(),
            "step {step}: compacting delegated batches must preserve incomplete replay debt"
        );
    }
    fx.shutdown().await;
}

/// Regression for mdk#5271 review findings (Datawav #6582617239 & Danny
/// r5116811240): with an inbox and two unsettled 49-route batches on a relay
/// capped at `max_subscriptions = 4`, joining two new routes at a newer
/// `sync.since` must skip folding either 49-route batch (`2 + 49 = 51 > 50`)
/// and issue a single 2-route REQ, fitting under the cap of 4 with 0 relay
/// rejections and 0 replayed events from the 98 established routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsettled_49_49_batches_with_two_joins_fit_under_cap_of_four() {
    const FLOOR: u64 = 1_700_000_000;
    const CAPPED_EVENTS: usize = RELAY_REPLAY_PAGE_LIMIT + 5;
    const CAP: usize = 4;

    let fx = Fixture::new(LimitConfig {
        max_subscriptions: CAP,
        ..LimitConfig::default()
    })
    .await;
    let url = fx.limit.url();
    let keys = Keys::generate();

    // Seed capped 505-event history for one route in each 49-route batch
    // (group 0 in batch 0, group 49 in batch 1) so BOTH 49-route batches stay
    // unsettled (`RelayReplay::Delegated`), plus 2 historical events on another
    // route in each batch to assert 0 duplicate bytes on join.
    let mut old_ids = HashSet::new();
    for g in [0usize, 49usize] {
        for j in 0..CAPPED_EVENTS {
            let ev = group_event_at(
                &keys,
                g,
                format!("cap-{g}-{j}"),
                FLOOR + 1 + (j as u64 % 50),
            );
            old_ids.insert(ev.id.to_hex());
            fx.database.save_event(&ev).await.unwrap();
        }
    }
    let marker_a = group_event_at(&keys, 98, "join-marker-98".into(), FLOOR + 120);
    let marker_b = group_event_at(&keys, 99, "join-marker-99".into(), FLOOR + 121);
    let marker_a_id = marker_a.id.to_hex();
    let marker_b_id = marker_b.id.to_hex();
    fx.database.save_event(&marker_a).await.unwrap();
    fx.database.save_event(&marker_b).await.unwrap();

    // Activate batch 0 (49 routes: 0..49) at FLOOR -> 1 inbox + 1 delegated 49-route batch.
    let mut current: Vec<_> = (0..49).map(|i| fresh_group_route(i, &url)).collect();
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, current.clone())
        })
        .await
        .unwrap();
    let d0 = distinct_deliveries(&fx, SETTLE_TIMEOUT).await;
    assert_eq!(d0, RELAY_REPLAY_PAGE_LIMIT);
    let batch0_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(0))
        .await
        .unwrap();

    // Join batch 1 (49 routes: 49..98) at FLOOR -> allowed as 1 spare partial
    // (3 live REQs: inbox + 49 + 49), also delegated.
    current.extend((49..98).map(|i| fresh_group_route(i, &url)));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let d1 = distinct_deliveries(&fx, SETTLE_TIMEOUT).await;
    assert_eq!(d1, RELAY_REPLAY_PAGE_LIMIT);
    let batch1_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(49))
        .await
        .unwrap();
    assert_ne!(batch0_id, batch1_id);
    let before_join = fx.wait_quiet().await;
    assert_eq!(before_join.active_now(), 3);
    assert_eq!(before_join.rejections_total(), 0);
    let ev_mark = before_join.event_log.len();

    // Join 2 new routes (98, 99) at advancing floor FLOOR + 100 under CAP = 4.
    current.push(fresh_group_route(98, &url));
    current.push(fresh_group_route(99, &url));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current,
            since: Some(cgka_traits::Timestamp(FLOOR + 100)),
        })
        .await
        .expect("49/49 + 2 joins must succeed under max_subscriptions = 4 without rejection");
    let got = drain_and_ack_ids(
        &fx,
        &HashSet::from([marker_a_id.clone(), marker_b_id.clone()]),
    )
    .await;
    assert!(got.contains(&marker_a_id));
    assert!(got.contains(&marker_b_id));

    let after_join = fx.wait_quiet().await;
    let (_, dup_cnt, dup_bytes, _) = window_event_accounting(&after_join, ev_mark, &old_ids, None);
    assert_eq!((dup_cnt, dup_bytes), (0, 0));
    assert_eq!(after_join.rejections_total(), 0);
    assert_eq!(after_join.total_reqs - before_join.total_reqs, 1);
    assert_eq!(after_join.closes - before_join.closes, 0);
    assert_eq!(after_join.active_now(), 4);
    assert!(
        after_join.peak_active() <= CAP,
        "peak {} exceeded cap {CAP}",
        after_join.peak_active()
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(0))
            .await
            .as_deref(),
        Some(batch0_id.as_str())
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(49))
            .await
            .as_deref(),
        Some(batch1_id.as_str())
    );

    // Live delivery continues on both untouched 49-route batches and the new 2-route batch.
    let publisher = fx.publisher().await;
    let live_old = group_event_at(&keys, 12, "live-old-12".into(), FLOOR + 130);
    let live_new = group_event_at(&keys, 98, "live-new-98".into(), FLOOR + 131);
    let live_old_id = live_old.id.to_hex();
    let live_new_id = live_new.id.to_hex();
    publisher.send_event(&live_old).await.unwrap();
    publisher.send_event(&live_new).await.unwrap();
    let live_got = drain_and_ack_ids(
        &fx,
        &HashSet::from([live_old_id.clone(), live_new_id.clone()]),
    )
    .await;
    assert!(live_got.contains(&live_old_id));
    assert!(live_got.contains(&live_new_id));
    publisher.shutdown().await;
    fx.shutdown().await;
}

/// Regression for mdk#5271 review finding (Danny r5116811240): with three
/// settled batches of 50, 40, and 30 routes, leaving one group in the full
/// batch must reissue only the 49 survivors without folding the 30-route
/// batch (`49 + 30 = 79 > 50`), preserving the 40- and 30-route subscription
/// IDs and re-downloading 0 historical bytes for those unaffected groups.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_full_batch_in_50_40_30_preserves_unaffected_partials_and_avoids_replay() {
    const FLOOR: u64 = 1_700_000_000;
    const EVENTS_PER_GROUP: usize = 4;

    let fx = Fixture::new(LimitConfig::default()).await;
    let url = fx.limit.url();
    let keys = Keys::generate();
    let mut initial_90_ids = HashSet::new();
    let mut joined_30_ids = HashSet::new();
    let mut unaffected_ids = HashSet::new();
    for g in 0..120usize {
        for i in 1..=EVENTS_PER_GROUP {
            let ev = group_event_at(&keys, g, format!("hist-{g}-{i}"), FLOOR + i as u64);
            let id_hex = ev.id.to_hex();
            if g < 90 {
                initial_90_ids.insert(id_hex.clone());
            } else {
                joined_30_ids.insert(id_hex.clone());
            }
            if g >= 50 {
                unaffected_ids.insert(id_hex);
            }
            fx.database.save_event(&ev).await.unwrap();
        }
    }

    // Activate 50 + 40 routes (batch 0 = 50, batch 1 = 40), then join 30 routes
    // (batch 2 = 30, allowed as the 1 spare partial).
    let mut current: Vec<_> = (0..90).map(|i| fresh_group_route(i, &url)).collect();
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, current.clone())
        })
        .await
        .unwrap();
    let acked_90 = drain_and_ack_ids(&fx, &initial_90_ids).await;
    assert_eq!(acked_90.len(), 90 * EVENTS_PER_GROUP);
    let _ = fx.wait_quiet().await;

    current.extend((90..120).map(|i| fresh_group_route(i, &url)));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let acked_30 = drain_and_ack_ids(&fx, &joined_30_ids).await;
    assert_eq!(acked_30.len(), 30 * EVENTS_PER_GROUP);
    let settled = fx.wait_quiet().await;
    assert_eq!(settled.active_now(), 1 + 3);
    let batch_40_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(50))
        .await
        .unwrap();
    let batch_30_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(90))
        .await
        .unwrap();
    let ev_mark = settled.event_log.len();

    // Leave group 0 (from the full 50-route batch).
    current.remove(0);
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current,
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let after_leave = fx.wait_quiet().await;
    let (_, dup_unaffected, dup_unaffected_bytes, _) =
        window_event_accounting(&after_leave, ev_mark, &unaffected_ids, None);
    assert_eq!(
        (dup_unaffected, dup_unaffected_bytes),
        (0, 0),
        "40- and 30-route batches must not replay stored events on leave from the 50-route batch"
    );
    assert_eq!(after_leave.total_reqs - settled.total_reqs, 1);
    assert_eq!(after_leave.closes - settled.closes, 1);
    assert_eq!(after_leave.active_now(), 1 + 3);
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(50))
            .await
            .as_deref(),
        Some(batch_40_id.as_str()),
        "40-route batch keeps its exact subscription ID"
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(90))
            .await
            .as_deref(),
        Some(batch_30_id.as_str()),
        "30-route batch keeps its exact subscription ID"
    );
    fx.shutdown().await;
}

/// Regression for mdk#5271 Datawav review 6588050087: with an inbox, an
/// unsettled 45-route batch, and an unsettled 10-route batch at floor `FLOOR`
/// on a relay capped at `max_subscriptions = 4`, removing 1 route from the
/// 45-route batch and simultaneously joining 1 new route at advancing
/// `FLOOR + 100` must fit the new route into the 44 survivors (`[45]@FLOOR`),
/// leaving the untouched 10-route batch live with peak `<= 4`, 0 rejections,
/// 0 duplicate bytes for the 10-route batch, preserved replay debt, and
/// continued live delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_unsettled_45_10_leave_and_join_fits_under_cap_of_four() {
    const FLOOR: u64 = 1_700_000_000;
    const CAPPED_EVENTS: usize = RELAY_REPLAY_PAGE_LIMIT + 5;
    const CAP: usize = 4;

    let fx = Fixture::new(LimitConfig {
        max_subscriptions: CAP,
        ..LimitConfig::default()
    })
    .await;
    let url = fx.limit.url();
    let keys = Keys::generate();

    // Seed capped 505-event history in batch 0 (group 1, retained survivor) and
    // batch 1 (group 45, untouched 10-route batch) so both batches stay
    // unsettled (`RelayReplay::Delegated`).
    let mut batch10_ids = HashSet::new();
    for g in [1usize, 45usize] {
        for j in 0..CAPPED_EVENTS {
            let ev = group_event_at(
                &keys,
                g,
                format!("cap-{g}-{j}"),
                FLOOR + 1 + (j as u64 % 50),
            );
            if g == 45 {
                batch10_ids.insert(ev.id.to_hex());
            }
            fx.database.save_event(&ev).await.unwrap();
        }
    }
    let marker = group_event_at(&keys, 55, "join-marker-55".into(), FLOOR + 120);
    let marker_id = marker.id.to_hex();
    fx.database.save_event(&marker).await.unwrap();

    // Activate 45-route unsettled batch (groups 0..45) at FLOOR.
    let mut current: Vec<_> = (0..45).map(|i| fresh_group_route(i, &url)).collect();
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(FLOOR)),
            ..fx.activation(&url, current.clone())
        })
        .await
        .unwrap();
    let d0 = distinct_deliveries(&fx, SETTLE_TIMEOUT).await;
    assert_eq!(d0, RELAY_REPLAY_PAGE_LIMIT);

    // Join 10-route unsettled batch (groups 45..55) at FLOOR -> 3 live REQs.
    current.extend((45..55).map(|i| fresh_group_route(i, &url)));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current.clone(),
            since: Some(cgka_traits::Timestamp(FLOOR)),
        })
        .await
        .unwrap();
    let d1 = distinct_deliveries(&fx, SETTLE_TIMEOUT).await;
    assert_eq!(d1, RELAY_REPLAY_PAGE_LIMIT);
    let batch10_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(45))
        .await
        .unwrap();
    let before = fx.wait_quiet().await;
    assert_eq!(before.active_now(), 3);
    assert_eq!(before.rejections_total(), 0);
    let ev_mark = before.event_log.len();

    // Mixed leave-and-join at advancing floor FLOOR + 100: remove group 0 from
    // the 45-route batch and add group 55 simultaneously under max_subscriptions = 4.
    current.remove(0);
    current.push(fresh_group_route(55, &url));
    fx.adapter
        .sync_account_groups(TransportGroupSync {
            account_id: fx.account.clone(),
            group_subscriptions: current,
            since: Some(cgka_traits::Timestamp(FLOOR + 100)),
        })
        .await
        .expect("mixed 45/10 leave+join must succeed under max_subscriptions = 4");
    let got = drain_and_ack_ids(&fx, &HashSet::from([marker_id.clone()])).await;
    assert!(got.contains(&marker_id));

    let after = fx.wait_quiet().await;
    let (_, dup10_cnt, dup10_bytes, _) =
        window_event_accounting(&after, ev_mark, &batch10_ids, None);
    assert_eq!(
        (dup10_cnt, dup10_bytes),
        (0, 0),
        "untouched 10-route batch must not be replayed"
    );
    assert_eq!(after.rejections_total(), 0);
    assert_eq!(after.total_reqs - before.total_reqs, 1);
    assert_eq!(after.closes - before.closes, 1);
    assert_eq!(after.active_now(), 3);
    assert!(
        after.peak_active() <= CAP,
        "peak {} exceeded cap {CAP}",
        after.peak_active()
    );
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(45))
            .await
            .as_deref(),
        Some(batch10_id.as_str()),
        "untouched 10-route batch retains its exact subscription ID"
    );
    let merged_id = fx
        .adapter
        .group_route_subscription_id(&fx.account, &route(55))
        .await
        .unwrap();
    assert_eq!(
        fx.adapter
            .group_route_subscription_id(&fx.account, &route(1))
            .await
            .as_deref(),
        Some(merged_id.as_str()),
        "new route 55 joined the 44 survivors in one replacement batch"
    );
    let merged_since = fx
        .adapter
        .take_replay_status(&fx.account)
        .await
        .sources()
        .find(|source| source.id() == merged_id)
        .expect("merged replacement batch present in replay status")
        .since();
    assert_eq!(
        merged_since, FLOOR,
        "merged replacement batch preserves the unsettled survivors' older floor"
    );
    assert!(
        !fx.adapter
            .account_subscription_eose(&fx.account)
            .await
            .complete(),
        "replay debt remains intact"
    );

    // Verify live delivery on both the untouched 10-route batch and the merged batch.
    let publisher = fx.publisher().await;
    let live_10 = group_event_at(&keys, 46, "live-10".into(), FLOOR + 130);
    let live_new = group_event_at(&keys, 55, "live-55".into(), FLOOR + 131);
    let live_10_id = live_10.id.to_hex();
    let live_new_id = live_new.id.to_hex();
    publisher.send_event(&live_10).await.unwrap();
    publisher.send_event(&live_new).await.unwrap();
    let live_got = drain_and_ack_ids(
        &fx,
        &HashSet::from([live_10_id.clone(), live_new_id.clone()]),
    )
    .await;
    assert!(live_got.contains(&live_10_id));
    assert!(live_got.contains(&live_new_id));
    publisher.shutdown().await;
    fx.shutdown().await;
}

/// Regression for mdk#5271 CodeRabbit r5120621325: five retained-floor
/// families on one relay with `max_subscriptions = 20`, each adding 26 routes
/// across 4 rounds (520 routes total), stay strictly within the 20-REQ limit
/// with 0 rejections and 16 committed REQs (1 inbox + 15 group batches) via
/// bounded multi-victim compaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_families_repeated_26_route_joins_stay_within_20_req_limit() {
    const BASE_FLOOR: u64 = 1_700_000_000;
    const CAP: usize = 20;

    let fx = Fixture::new(LimitConfig {
        max_subscriptions: CAP,
        ..LimitConfig::default()
    })
    .await;
    let url = fx.limit.url();
    let keys = Keys::generate();

    let mut current = Vec::new();
    let mut next_group = 0usize;
    for f in 0..5usize {
        let floor = BASE_FLOOR + f as u64 * 10;
        for _ in 0..26 {
            current.push(TransportGroupSubscription {
                group_id: group_id(next_group),
                transport_group_id: route(next_group),
                endpoints: vec![TransportEndpoint(url.clone())],
                retained_since: Some(cgka_traits::Timestamp(floor)),
            });
            next_group += 1;
        }
    }
    fx.adapter
        .activate_account(TransportAccountActivation {
            since: Some(cgka_traits::Timestamp(BASE_FLOOR + 100)),
            ..fx.activation(&url, current.clone())
        })
        .await
        .unwrap();
    let after_r1 = fx.wait_quiet().await;
    assert_eq!(after_r1.active_now(), 1 + 5);
    assert_eq!(after_r1.rejections_total(), 0);

    let mut final_markers = HashSet::new();
    for round in 2..=4usize {
        for f in 0..5usize {
            let floor = BASE_FLOOR + f as u64 * 10;
            let first_in_batch = next_group;
            for _ in 0..26 {
                current.push(TransportGroupSubscription {
                    group_id: group_id(next_group),
                    transport_group_id: route(next_group),
                    endpoints: vec![TransportEndpoint(url.clone())],
                    retained_since: Some(cgka_traits::Timestamp(floor)),
                });
                next_group += 1;
            }
            if round == 4 {
                let ev = group_event_at(
                    &keys,
                    first_in_batch,
                    format!("r4-f{f}"),
                    BASE_FLOOR + 200 + f as u64,
                );
                final_markers.insert(ev.id.to_hex());
                fx.database.save_event(&ev).await.unwrap();
            }
            fx.adapter
                .sync_account_groups(TransportGroupSync {
                    account_id: fx.account.clone(),
                    group_subscriptions: current.clone(),
                    since: Some(cgka_traits::Timestamp(BASE_FLOOR + 100 + round as u64)),
                })
                .await
                .expect("26-route join round must stay within 20-REQ limit");
            let _ = fx.wait_quiet().await;
        }
    }

    let got = drain_and_ack_ids(&fx, &final_markers).await;
    assert_eq!(got.len(), final_markers.len());
    let final_stats = fx.wait_quiet().await;
    assert_eq!(final_stats.rejections_total(), 0);
    assert_eq!(final_stats.active_now(), 1 + 15);
    assert!(
        final_stats.peak_active() <= CAP,
        "peak {} exceeded cap {CAP}",
        final_stats.peak_active()
    );
    fx.shutdown().await;
}

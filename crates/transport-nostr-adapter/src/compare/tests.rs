//! The comparison against a model relay that answers NIP-77 as strfry does:
//! its set for a window is every matching event, newest first, as far as the
//! comparison's limit, and a fetch by id returns the named events it holds.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use cgka_traits::transport_adapter::TransportEndpointRejectionCategory;
use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};

use super::*;
use crate::sweep::model_events::EventFactory;

const GROUP: [u8; 32] = [7; 32];
const T0: u64 = 1_700_000_000;
const DAY: u64 = 24 * 60 * 60;

const SCOPE: CompareScope<'static> = CompareScope::Groups(&[GROUP]);

fn day() -> SweepRange {
    SweepRange {
        since: T0,
        until: T0 + DAY - 1,
    }
}

#[derive(Default)]
struct ModelRelay {
    events: Vec<Event>,
    /// Ids it names in comparisons but never returns.
    withheld: HashSet<EventId>,
    /// Requests, by index, refused with `rate-limited:`.
    limited: BTreeSet<usize>,
    unsupported: bool,
    max_limit: Option<u32>,
    requests: AtomicUsize,
    /// Every id asked for, in order.
    fetched: Mutex<Vec<EventId>>,
    fetch_chunks: Mutex<Vec<Vec<EventId>>>,
    fetch_replies: Mutex<VecDeque<IdsReply>>,
    compare_replies: Mutex<VecDeque<CompareReply>>,
    comparisons: Mutex<Vec<(SweepRange, usize)>>,
    /// Every fetch by id reads `read_until_cut` bytes and waits to be
    /// interrupted before it answers.
    hold_fetches: bool,
    /// Its fetches by id run out of time after this many events.
    partial_after: Option<usize>,
    /// What each request takes.
    latency: Duration,
    fetch_waiting: tokio::sync::Notify,
    read_until_cut: u64,
    /// What [`CompareRelay::interrupt`] answers.
    interruptible: bool,
    interrupted: CancellationToken,
    metered: AtomicU64,
}

impl ModelRelay {
    fn holding(events: Vec<Event>) -> Self {
        Self {
            events,
            ..Self::default()
        }
    }

    fn queue_fetch(&self, reply: IdsReply) {
        self.fetch_replies.lock().unwrap().push_back(reply);
    }

    fn arrive(&self) -> Option<ClosedReason> {
        let index = self.requests.fetch_add(1, Ordering::SeqCst);
        self.limited
            .contains(&index)
            .then(|| ClosedReason::from_message("rate-limited: slow down"))
    }

    fn fetched(&self) -> Vec<EventId> {
        self.fetched.lock().unwrap().clone()
    }

    fn in_window(&self, window: SweepRange) -> Vec<&Event> {
        let mut matching = self
            .events
            .iter()
            .filter(|event| {
                let at = event.created_at.as_secs();
                at >= window.since && at <= window.until
            })
            .collect::<Vec<_>>();
        matching.sort_by_key(|event| std::cmp::Reverse((event.created_at, event.id)));
        matching
    }

    /// Needs paused time.
    async fn take_its_time(&self) {
        if !self.latency.is_zero() {
            tokio::time::advance(self.latency).await;
        }
    }
}

#[async_trait]
impl CompareRelay for ModelRelay {
    fn caps(&self) -> RelayCaps {
        RelayCaps {
            max_limit: self.max_limit,
            negentropy: !self.unsupported,
        }
    }

    async fn compare(
        &self,
        _scope: CompareScope<'_>,
        window: SweepRange,
        local: &[LocalItem],
        limit: usize,
    ) -> CompareReply {
        self.take_its_time().await;
        self.comparisons.lock().unwrap().push((window, limit));
        if let Some(reason) = self.arrive() {
            return CompareReply::Closed(reason);
        }
        if self.unsupported {
            return CompareReply::Unsupported;
        }
        if let Some(reply) = self.compare_replies.lock().unwrap().pop_front() {
            return reply;
        }
        let held = local.iter().map(|item| item.id).collect::<HashSet<_>>();
        let mut set = self.in_window(window);
        set.truncate(limit);
        CompareReply::Compared {
            missing: set
                .iter()
                .map(|event| event.id)
                .filter(|id| !held.contains(id))
                .collect(),
            relay_set: set.len(),
        }
    }

    async fn fetch_ids(
        &self,
        _scope: CompareScope<'_>,
        window: SweepRange,
        ids: &[EventId],
    ) -> IdsReply {
        self.take_its_time().await;
        self.fetch_chunks.lock().unwrap().push(ids.to_vec());
        if let Some(reason) = self.arrive() {
            return IdsReply::Closed(reason);
        }
        self.fetched.lock().unwrap().extend_from_slice(ids);
        if let Some(reply) = self.fetch_replies.lock().unwrap().pop_front() {
            return reply;
        }
        if self.hold_fetches {
            self.fetch_waiting.notify_one();
            self.interrupted.cancelled().await;
            self.metered
                .fetch_add(self.read_until_cut, Ordering::SeqCst);
        }
        let asked = ids.iter().collect::<HashSet<_>>();
        let mut found = self
            .in_window(window)
            .into_iter()
            .filter(|event| asked.contains(&event.id) && !self.withheld.contains(&event.id))
            .cloned()
            .collect::<Vec<_>>();
        match self.partial_after {
            Some(after) if found.len() > after => {
                found.truncate(after);
                IdsReply::Partial(found)
            }
            _ => IdsReply::Answered(found),
        }
    }

    fn take_fetched_bytes(&self) -> u64 {
        self.metered.swap(0, Ordering::SeqCst)
    }

    fn interrupt(&self) -> bool {
        self.interrupted.cancel();
        self.interruptible
    }
}

/// One admitted batch.
#[derive(Clone, Debug)]
struct Batch {
    window: SweepRange,
    certified: bool,
    events: Vec<Event>,
    bytes: u64,
}

#[derive(Default)]
struct RecordingSink {
    batches: Vec<Batch>,
    bytes: u64,
    reject: bool,
}

impl RecordingSink {
    fn rejecting() -> Self {
        Self {
            reject: true,
            ..Self::default()
        }
    }

    fn event_count(&self) -> usize {
        self.batches.iter().map(|batch| batch.events.len()).sum()
    }
}

#[async_trait]
impl CompareSink for RecordingSink {
    async fn admit(
        &mut self,
        window: SweepRange,
        certified: bool,
        events: Vec<Event>,
        fetched_bytes: u64,
    ) -> Result<(), SweepSinkError> {
        self.bytes += fetched_bytes;
        self.batches.push(Batch {
            window,
            certified,
            events,
            bytes: fetched_bytes,
        });
        if self.reject {
            Err(SweepSinkError)
        } else {
            Ok(())
        }
    }
}

fn policy(max_events: usize) -> ComparePolicy {
    ComparePolicy {
        pacing: SweepPolicy {
            min_request_interval: Duration::ZERO,
            ..SweepPolicy::default()
        },
        ..ComparePolicy::new(max_events, 8 * 1024 * 1024)
    }
}

fn local(events: &[Event]) -> Vec<LocalItem> {
    let mut items = events
        .iter()
        .map(|event| LocalItem {
            created_at: event.created_at.as_secs(),
            id: event.id,
        })
        .collect::<Vec<_>>();
    items.sort();
    items
}

fn signed_spread(range: SweepRange, count: u64) -> Vec<Event> {
    let keys = Keys::generate();
    let span = range.until - range.since + 1;
    (0..count)
        .map(|n| {
            EventBuilder::new(Kind::MlsGroupMessage, format!("history-{n}"))
                .tags([Tag::custom("h", [hex::encode(GROUP)])])
                .custom_created_at(Timestamp::from_secs(range.since + n * span / count))
                .finalize(&keys)
                .unwrap()
        })
        .collect()
}

fn request(range: SweepRange, policy: ComparePolicy) -> CompareRequest<'static> {
    CompareRequest {
        scope: SCOPE,
        range,
        local: &[],
        deadline: None,
        policy,
    }
}

fn wire_bytes(events: &[Event]) -> u64 {
    events
        .iter()
        .map(|event| event.as_json().len() as u64)
        .sum()
}

fn assert_difference(
    relay: &ModelRelay,
    staged: &HashSet<EventId>,
    missing: &[Event],
    label: &str,
) {
    let fetched = relay.fetched();
    let unique = fetched.iter().collect::<HashSet<_>>();
    assert_eq!(fetched.len(), unique.len(), "{label}: duplicate id fetch");
    let wanted = missing.iter().map(|event| event.id).collect::<HashSet<_>>();
    assert_eq!(staged, &wanted, "{label}: missing or extra events");
}

async fn compare(
    relay: &ModelRelay,
    range: SweepRange,
    held: &[LocalItem],
    policy: ComparePolicy,
) -> (CompareReport, RecordingSink) {
    let mut sink = RecordingSink::default();
    let report = run_comparison(
        CompareRequest {
            local: held,
            ..request(range, policy)
        },
        relay,
        &mut sink,
        &CancellationToken::new(),
    )
    .await;
    (report, sink)
}

fn assert_contiguous(windows: &[CertifiedWindow], since: u64) {
    let mut next = since;
    for window in windows {
        assert_eq!(window.since, next, "certified windows leave a gap");
        assert!(window.until >= window.since);
        next = window.until + 1;
    }
}

#[tokio::test(start_paused = true)]
async fn a_large_difference_is_certified_oldest_first_over_several_calls() {
    let mut factory = EventFactory::new();
    let held = factory.spread(GROUP, day(), 1_000);
    let missing = factory.spread(GROUP, day(), 5_000);
    let relay = ModelRelay::holding(held.iter().chain(&missing).cloned().collect());
    let mut local_set = local(&held);
    let mut since = day().since;
    let mut calls = 0;
    let mut staged = HashSet::new();
    loop {
        calls += 1;
        assert!(calls < 20, "the difference never finished");
        let range = SweepRange {
            since,
            until: day().until,
        };
        let (report, sink) = compare(&relay, range, &local_set, policy(2_048)).await;
        assert_contiguous(&report.certified, since);
        let fetched = sink.event_count();
        assert!(fetched <= 2_048, "one call fetched past its budget");
        for batch in &sink.batches {
            assert!(
                batch.events.windows(2).all(
                    |pair| (pair[0].created_at, pair[0].id) <= (pair[1].created_at, pair[1].id)
                ),
                "a batch is not oldest first"
            );
            staged.extend(batch.events.iter().map(|event| event.id));
            local_set.extend(local(&batch.events));
        }
        local_set.sort();
        if let Some(last) = report.certified.last() {
            since = last.until + 1;
        }
        if report.end == CompareEnd::Finished {
            break;
        }
        assert_eq!(report.end, CompareEnd::BudgetSpent);
        assert!(
            !report.certified.is_empty(),
            "a call within its budget certified nothing"
        );
    }
    assert!(calls >= 3, "the difference fit in {calls} calls");
    assert_difference(
        &relay,
        &staged,
        &missing,
        "the difference, all of it and nothing held",
    );
}

#[tokio::test(start_paused = true)]
async fn a_window_whose_relay_set_fills_the_limit_halves() {
    let mut factory = EventFactory::new();
    let events = factory.spread(GROUP, day(), 300);
    let relay = ModelRelay::holding(events);
    let mut policy = policy(2_048);
    policy.set_limit = 100;

    let (report, sink) = compare(&relay, day(), &[], policy).await;

    assert_eq!(report.end, CompareEnd::Finished);
    assert!(report.stats.narrowings > 0);
    assert_contiguous(&report.certified, day().since);
    assert_eq!(report.certified.last().unwrap().until, day().until);
    assert!(sink.batches.iter().all(|batch| batch.certified));
    assert_eq!(sink.event_count(), 300);
}

/// A relay that cuts its set at the limit it publishes says nothing (mdk#5119).
/// One event more or less than that limit is a whole set.
#[tokio::test(start_paused = true)]
async fn a_set_of_exactly_the_published_limit_is_halved() {
    let mut factory = EventFactory::new();
    for (count, comparisons) in [(99, 1), (100, 3), (101, 1)] {
        let mut relay = ModelRelay::holding(factory.spread(GROUP, day(), count));
        relay.max_limit = Some(100);
        let (report, sink) = compare(&relay, day(), &[], policy(2_048)).await;
        assert_eq!(report.end, CompareEnd::Finished);
        assert_eq!(report.stats.comparisons, comparisons, "{count} events");
        assert_eq!(sink.event_count(), count as usize);
        assert_contiguous(&report.certified, day().since);
    }
}

/// Every named group's events satisfy the difference; another group's do not.
#[tokio::test(start_paused = true)]
async fn a_comparison_of_several_groups_keeps_the_events_of_each() {
    let mut factory = EventFactory::new();
    let groups = [GROUP, [8; 32]];
    let mut events = factory.spread(groups[0], day(), 5);
    events.extend(factory.spread(groups[1], day(), 7));
    let scope = CompareScope::Groups(&groups);
    let foreign = factory.spread([9; 32], day(), 1);
    assert!(events.iter().all(|event| scope.matches(event)));
    assert!(!scope.matches(&foreign[0]));

    let relay = ModelRelay::holding(events.clone());
    let mut sink = RecordingSink::default();
    let report = run_comparison(
        CompareRequest {
            scope,
            ..request(day(), policy(100))
        },
        &relay,
        &mut sink,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(report.end, CompareEnd::Finished);
    assert_eq!(report.stats.comparisons, 1);
    let staged: HashSet<_> = sink.batches[0]
        .events
        .iter()
        .map(|event| event.id)
        .collect();
    assert_eq!(staged, events.iter().map(|event| event.id).collect());
}

#[tokio::test(start_paused = true)]
async fn a_held_range_certifies_without_fetching() {
    let mut factory = EventFactory::new();
    let events = factory.spread(GROUP, day(), 400);
    let relay = ModelRelay::holding(events.clone());

    let mut policy = policy(2_048);
    policy.set_limit = 8;
    let (report, sink) = compare(&relay, day(), &local(&events), policy).await;
    assert_eq!(
        relay.comparisons.lock().unwrap()[0].0,
        SweepRange {
            since: T0,
            until: T0 + 863
        },
        "four held events fit before the fifth event at second864",
    );

    assert_eq!(report.end, CompareEnd::Finished);
    assert_eq!(report.stats.fetches, 0);
    assert_eq!(report.stats.missing, 0);
    assert!(!report.certified.is_empty());
    assert_contiguous(&report.certified, day().since);
    assert_eq!(report.certified.last().unwrap().until, day().until);
    assert_eq!(sink.batches.len(), report.certified.len());
    for (batch, window) in sink.batches.iter().zip(&report.certified) {
        assert_eq!(
            (batch.window.since, batch.window.until),
            (window.since, window.until)
        );
        assert_eq!(window.events, 0);
    }
    assert!(
        sink.batches
            .iter()
            .all(|batch| batch.certified && batch.events.is_empty())
    );
}

#[tokio::test(start_paused = true)]
async fn a_withheld_id_leaves_its_window_unproven() {
    let mut factory = EventFactory::new();
    let events = factory.spread(GROUP, day(), 40);
    let mut relay = ModelRelay::holding(events.clone());
    relay.withheld.insert(events[25].id);
    // Small windows: a set over ten halves.
    let mut policy = policy(2_048);
    policy.set_limit = 10;

    let (report, sink) = compare(&relay, day(), &[], policy).await;

    assert_eq!(report.end, CompareEnd::Withheld);
    assert_contiguous(&report.certified, day().since);
    let proven_until = report.certified.last().unwrap().until;
    assert!(proven_until < events[25].created_at.as_secs());
    let last = sink.batches.last().unwrap();
    assert!(
        !last.certified,
        "the window holding the withheld id is certified"
    );
    assert!(last.window.since <= events[25].created_at.as_secs());
    assert!(
        last.events.iter().all(|event| event.id != events[25].id),
        "a withheld event was admitted"
    );
}

#[tokio::test(start_paused = true)]
async fn a_second_over_the_budget_is_taken_in_parts() {
    let mut factory = EventFactory::new();
    let second = T0 + 100;
    let events = (0..10)
        .map(|_| factory.event(GROUP, second))
        .collect::<Vec<_>>();
    let relay = ModelRelay::holding(events);
    let range = SweepRange {
        since: second,
        until: second,
    };
    let mut held = Vec::new();
    let mut ends = Vec::new();
    for _ in 0..5 {
        let (report, sink) = compare(&relay, range, &held, policy(4)).await;
        ends.push(report.end);
        for batch in &sink.batches {
            held.extend(local(&batch.events));
        }
        held.sort();
        if report.end == CompareEnd::Finished {
            break;
        }
        assert!(report.certified.is_empty());
    }
    assert_eq!(
        ends,
        [
            CompareEnd::BudgetSpent,
            CompareEnd::BudgetSpent,
            CompareEnd::Finished
        ]
    );
    assert_eq!(held.len(), 10);
    let fetched = relay.fetched();
    assert_eq!(fetched.len(), 10, "an id was fetched twice");
}

#[tokio::test(start_paused = true)]
async fn a_rate_limited_comparison_waits_then_answers() {
    let mut factory = EventFactory::new();
    let mut relay = ModelRelay::holding(factory.spread(GROUP, day(), 20));
    relay.limited = [0, 1].into_iter().collect();

    let started = Instant::now();
    let (report, _sink) = compare(&relay, day(), &[], policy(2_048)).await;

    assert_eq!(report.end, CompareEnd::Finished);
    assert_eq!(report.stats.rate_limited_waits, 2);
    assert!(!report.rate_limited);
    assert_eq!(started.elapsed(), Duration::from_secs(3));
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_keeps_rate_limiting_ends_rate_limited() {
    let mut factory = EventFactory::new();
    let mut relay = ModelRelay::holding(factory.spread(GROUP, day(), 20));
    relay.limited = (0..100).collect();

    let (report, _sink) = compare(&relay, day(), &[], policy(2_048)).await;

    assert_eq!(report.end, CompareEnd::RateLimited);
    assert!(report.rate_limited);
    assert!(report.certified.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_relay_without_nip77_ends_unsupported() {
    let mut factory = EventFactory::new();
    let mut relay = ModelRelay::holding(factory.spread(GROUP, day(), 20));
    relay.unsupported = true;

    let (report, sink) = compare(&relay, day(), &[], policy(2_048)).await;

    assert_eq!(report.end, CompareEnd::Unsupported);
    assert!(sink.batches.is_empty());
}

#[tokio::test(start_paused = true)]
async fn fetches_name_at_most_the_relay_cap() {
    let mut factory = EventFactory::new();
    let mut relay = ModelRelay::holding(factory.spread(GROUP, day(), 120));
    relay.max_limit = Some(50);
    let mut wanted = relay
        .events
        .iter()
        .map(|event| event.id)
        .collect::<Vec<_>>();
    wanted.sort();

    let (report, _sink) = compare(&relay, day(), &[], policy(2_048)).await;

    assert_eq!(report.end, CompareEnd::Finished);
    assert_eq!(report.stats.fetches, 3);
    assert_eq!(relay.fetched().len(), 120);
    let chunks = relay.fetch_chunks.lock().unwrap();
    assert_eq!(
        chunks.iter().map(Vec::len).collect::<Vec<_>>(),
        [50, 50, 20]
    );
    assert_eq!(chunks.concat(), wanted);
}

#[tokio::test(start_paused = true)]
async fn the_deadline_pauses_the_call() {
    for cancelled in [false, true] {
        let mut factory = EventFactory::new();
        let relay = ModelRelay::holding(factory.spread(GROUP, day(), 20));
        let mut sink = RecordingSink::default();
        let cancel = CancellationToken::new();
        if cancelled {
            cancel.cancel();
        }
        let report = run_comparison(
            CompareRequest {
                deadline: Some(
                    Instant::now()
                        + if cancelled {
                            Duration::from_secs(10)
                        } else {
                            Duration::ZERO
                        },
                ),
                ..request(day(), policy(2_048))
            },
            &relay,
            &mut sink,
            &cancel,
        )
        .await;
        assert_eq!(
            report.end,
            if cancelled {
                CompareEnd::Cancelled
            } else {
                CompareEnd::DeadlineReached
            }
        );
        assert_eq!(report.stats.requests, 0);
        assert_eq!(report.stats.answers, 0);
        assert_eq!(relay.requests.load(Ordering::SeqCst), 0);
        assert!(report.certified.is_empty() && sink.batches.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn refusal_waits_stop_on_cancellation_and_deadline_without_retrying() {
    use TransportEndpointRejectionCategory::{Blocked, RateLimited};
    for category in [RateLimited, Blocked] {
        for cancelled in [true, false] {
            let relay = ModelRelay::default();
            relay
                .compare_replies
                .lock()
                .unwrap()
                .push_back(CompareReply::Closed(ClosedReason(Some(category))));
            let cancel = CancellationToken::new();
            let mut sink = RecordingSink::default();
            let mut policy = policy(2_048);
            policy.pacing.rate_limit_backoff = Duration::from_secs(10);
            let started = Instant::now();
            let report = {
                let call = run_comparison(
                    CompareRequest {
                        deadline: (!cancelled).then_some(started + Duration::from_secs(5)),
                        ..request(day(), policy)
                    },
                    &relay,
                    &mut sink,
                    &cancel,
                );
                tokio::pin!(call);
                if cancelled {
                    tokio::select! {
                        biased;
                        _ = &mut call => panic!("a refused request must wait before its retry"),
                        _ = tokio::task::yield_now() => {}
                    }
                    assert_eq!(relay.requests.load(Ordering::SeqCst), 1);
                    cancel.cancel();
                }
                call.await
            };
            assert_eq!(
                report.end,
                if cancelled {
                    CompareEnd::Cancelled
                } else {
                    CompareEnd::DeadlineReached
                }
            );
            assert_eq!(report.stats.requests, 1);
            assert_eq!(report.stats.comparisons, 1);
            assert_eq!(report.stats.answers, 0);
            assert_eq!(
                (report.stats.rate_limited_waits, report.stats.blocked_waits),
                if category == RateLimited {
                    (1, 0)
                } else {
                    (0, 1)
                }
            );
            assert_eq!(started.elapsed(), Duration::ZERO);
            assert!(report.certified.is_empty() && sink.batches.is_empty());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn blocked_refusals_retry_only_within_their_policy() {
    use TransportEndpointRejectionCategory::{Blocked, Restricted};
    for (category, repeats, end, waits, requests) in [
        (Blocked, 2, CompareEnd::Finished, 2, 3),
        (
            Blocked,
            3,
            CompareEnd::Refused(ClosedReason(Some(Blocked))),
            2,
            3,
        ),
        (
            Restricted,
            1,
            CompareEnd::Refused(ClosedReason(Some(Restricted))),
            0,
            1,
        ),
    ] {
        let relay = ModelRelay::default();
        relay
            .compare_replies
            .lock()
            .unwrap()
            .extend((0..repeats).map(|_| CompareReply::Closed(ClosedReason(Some(category)))));
        let started = Instant::now();
        let (report, sink) = compare(&relay, day(), &[], policy(2_048)).await;
        assert_eq!(report.end, end);
        assert_eq!(report.stats.requests, requests);
        assert_eq!(report.stats.blocked_waits, waits);
        assert_eq!(report.stats.rate_limited_waits, 0);
        assert_eq!(started.elapsed(), Duration::from_secs(waits.into()));
        assert!(!report.rate_limited);
        if end == CompareEnd::Finished {
            assert_eq!(report.certified.len(), 1);
            assert_eq!(sink.batches.len(), 1);
            assert!(sink.batches[0].certified && sink.batches[0].events.is_empty());
        } else {
            assert!(report.certified.is_empty() && sink.batches.is_empty());
        }
    }
}

/// A fetch the deadline cuts is interrupted and awaited, so the bytes it read
/// reach the report; a relay that cannot interrupt has it dropped, unmetered.
#[tokio::test(start_paused = true)]
async fn a_cut_fetch_reports_what_it_read() {
    for interruptible in [true, false] {
        let mut factory = EventFactory::new();
        let relay = ModelRelay {
            hold_fetches: true,
            read_until_cut: 4_096,
            interruptible,
            ..ModelRelay::holding(factory.spread(GROUP, day(), 20))
        };
        let mut sink = RecordingSink::default();
        let started = Instant::now();
        let report = run_comparison(
            CompareRequest {
                deadline: Some(started + Duration::from_secs(2)),
                ..request(day(), policy(2_048))
            },
            &relay,
            &mut sink,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(report.end, CompareEnd::DeadlineReached);
        assert!(report.certified.is_empty() && sink.batches.is_empty());
        assert_eq!(relay.fetched().len(), 20, "the cut fetch went out");
        let read = if interruptible { 4_096 } else { 0 };
        assert_eq!(
            report.unadmitted_bytes, read,
            "interruptible: {interruptible}"
        );
        assert_eq!(started.elapsed(), Duration::from_secs(2));
    }
}

/// A fetch that ran out of time hands over what came, uncertified, and the
/// next comparison spans less, by the share of the ids that arrived
/// (mdk#5118). One the call cut does the same, and the call still ends as what
/// cut it says.
#[tokio::test(start_paused = true)]
async fn a_partial_fetch_is_kept_uncertified_and_narrows() {
    for (end, answers) in [
        (CompareEnd::PartialReply, 2),
        (CompareEnd::DeadlineReached, 1),
        (CompareEnd::Cancelled, 1),
    ] {
        let cut = end != CompareEnd::PartialReply;
        let events = EventFactory::new().spread(GROUP, day(), 20);
        let relay = ModelRelay {
            hold_fetches: cut,
            interruptible: true,
            partial_after: Some(5),
            ..ModelRelay::holding(events)
        };
        let mut sink = RecordingSink::default();
        let at = Instant::now() + Duration::from_secs(10);
        let cancel = CancellationToken::new();
        let (report, ()) = tokio::join!(
            run_comparison(
                CompareRequest {
                    deadline: (end != CompareEnd::Cancelled).then_some(at),
                    ..request(day(), policy(2_048))
                },
                &relay,
                &mut sink,
                &cancel,
            ),
            async {
                if end == CompareEnd::Cancelled {
                    tokio::time::sleep_until(at).await;
                    cancel.cancel();
                }
            }
        );
        assert_eq!(report.end, end);
        assert_eq!(
            (report.stats.answers, report.stats.partial_replies),
            (answers, 1),
            "{end:?}"
        );
        assert!(report.certified.is_empty());
        assert_eq!((sink.batches.len(), sink.event_count()), (1, 5));
        assert!(!sink.batches[0].certified);
        assert_eq!(report.next_width, DAY / 8, "half of the quarter that came");

        // The next comparison starts at that width.
        let next = ModelRelay::holding(relay.events.clone());
        run_comparison(
            CompareRequest {
                policy: ComparePolicy {
                    first_width: report.next_width,
                    ..policy(2_048)
                },
                ..request(day(), policy(2_048))
            },
            &next,
            &mut sink,
            &CancellationToken::new(),
        )
        .await;
        let first = next.comparisons.lock().unwrap()[0].0;
        assert_eq!(first.until - first.since + 1, DAY / 8);
    }
}

/// Whole chunks that came before the deadline cut the next one narrow the next
/// comparison as a partial one does, or it would end the same way.
#[tokio::test(start_paused = true)]
async fn a_deadline_between_chunks_narrows_the_next_comparison() {
    let relay = ModelRelay {
        latency: Duration::from_secs(4),
        ..ModelRelay::holding(EventFactory::new().spread(GROUP, day(), 1_500))
    };
    let mut sink = RecordingSink::default();
    let report = run_comparison(
        CompareRequest {
            deadline: Some(Instant::now() + Duration::from_millis(12_500)),
            policy: ComparePolicy {
                ids_per_request: 100,
                ..policy(2_048)
            },
            ..request(day(), policy(2_048))
        },
        &relay,
        &mut sink,
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(report.end, CompareEnd::DeadlineReached);
    assert!(report.certified.is_empty());
    assert_eq!(sink.event_count(), 200);
    assert_eq!(report.next_width, DAY * 200 / 1_500 / 2);
}

#[tokio::test(start_paused = true)]
async fn a_stopped_fetch_preserves_its_uncertified_prefix() {
    for stop in [
        "bytes",
        "restricted",
        "disconnected",
        "rate_limited",
        "cancelled",
    ] {
        let events = signed_spread(day(), 6);
        let mut by_id = events.clone();
        by_id.sort_by_key(|event| event.id);
        let first = by_id[..2].to_vec();
        let first_bytes = wire_bytes(&first);
        let relay = ModelRelay {
            hold_fetches: stop == "cancelled",
            interruptible: true,
            read_until_cut: 4_096,
            ..ModelRelay::holding(events)
        };
        relay.queue_fetch(IdsReply::Answered(first.clone()));
        let mut limits = policy(10);
        limits.ids_per_request = 2;
        let expected = match stop {
            "bytes" => {
                limits.max_bytes = first_bytes;
                CompareEnd::BudgetSpent
            }
            "restricted" => {
                let reason = ClosedReason(Some(TransportEndpointRejectionCategory::Restricted));
                relay.queue_fetch(IdsReply::Closed(reason));
                CompareEnd::Refused(reason)
            }
            "disconnected" => {
                relay.queue_fetch(IdsReply::Unreachable(UnreachableKind::Disconnected));
                CompareEnd::Unreachable(UnreachableKind::Disconnected)
            }
            "rate_limited" => {
                limits.pacing.max_rate_limit_waits = 1;
                for _ in 0..2 {
                    relay.queue_fetch(IdsReply::Closed(ClosedReason(Some(
                        TransportEndpointRejectionCategory::RateLimited,
                    ))));
                }
                CompareEnd::RateLimited
            }
            "cancelled" => CompareEnd::Cancelled,
            _ => unreachable!(),
        };

        let started = Instant::now();
        let (report, sink) = if stop == "cancelled" {
            let cancel = CancellationToken::new();
            let mut sink = RecordingSink::default();
            let report = {
                let comparison = run_comparison(
                    CompareRequest {
                        deadline: Some(started + Duration::from_secs(2)),
                        ..request(day(), limits)
                    },
                    &relay,
                    &mut sink,
                    &cancel,
                );
                tokio::pin!(comparison);
                tokio::select! {
                    biased;
                    () = relay.fetch_waiting.notified() => cancel.cancel(),
                    _ = &mut comparison => panic!("comparison ended before the second fetch waited"),
                }
                comparison.await
            };
            (report, sink)
        } else {
            compare(&relay, day(), &[], limits).await
        };

        assert_eq!(report.end, expected, "{stop}");
        assert_eq!(report.rate_limited, stop == "rate_limited");
        assert!(report.certified.is_empty(), "{stop}");
        assert_eq!(sink.batches.len(), 1, "{stop}");
        let batch = &sink.batches[0];
        assert_eq!(batch.window, day());
        assert!(!batch.certified, "{stop}");
        let mut expected = first;
        expected.sort_by_key(|event| (event.created_at, event.id));
        assert_eq!(batch.events, expected, "{stop}");
        assert_eq!(report.stats.events, 2, "{stop}");
        let interrupted_bytes = if stop == "cancelled" { 4_096 } else { 0 };
        assert_eq!(sink.bytes, first_bytes, "{stop}");
        assert_eq!(report.unadmitted_bytes, interrupted_bytes, "{stop}");
        let chunks = relay.fetch_chunks.lock().unwrap();
        assert_eq!(
            chunks.len(),
            match stop {
                "bytes" => 1,
                "rate_limited" => 3,
                _ => 2,
            },
            "{stop}"
        );
        if stop == "rate_limited" {
            assert_eq!(chunks[1], chunks[2], "retry the same unfinished ids");
            assert_eq!(report.stats.rate_limited_waits, 1);
            assert_eq!(started.elapsed(), Duration::from_secs(1));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn sink_failure_never_certifies_a_complete_or_partial_window() {
    for partial in [false, true] {
        let events = signed_spread(day(), 4);
        let mut by_id = events.clone();
        by_id.sort_by_key(|event| event.id);
        let relay = ModelRelay::holding(events);
        let mut limits = policy(10);
        limits.ids_per_request = 2;
        if partial {
            relay.fetch_replies.lock().unwrap().extend([
                IdsReply::Answered(by_id[..2].to_vec()),
                IdsReply::Unreachable(UnreachableKind::Disconnected),
            ]);
        }
        let mut sink = RecordingSink::rejecting();
        let report = run_comparison(
            request(day(), limits),
            &relay,
            &mut sink,
            &CancellationToken::new(),
        )
        .await;

        assert_eq!(report.end, CompareEnd::SinkFailed, "partial: {partial}");
        assert!(report.certified.is_empty());
        assert_eq!(report.stats.events, 0);
        assert_eq!(sink.batches.len(), 1);
        assert_eq!(sink.batches[0].window, day());
        assert_eq!(sink.batches[0].certified, !partial);
        let mut expected = if partial { by_id[..2].to_vec() } else { by_id };
        expected.sort_by_key(|event| (event.created_at, event.id));
        let expected_bytes = wire_bytes(&expected);
        assert_eq!(sink.batches[0].events, expected);
        assert_eq!(sink.bytes + report.unadmitted_bytes, expected_bytes);
    }
}

#[tokio::test(start_paused = true)]
async fn set_limits_and_spent_budgets_leave_saturated_seconds_unproven() {
    let second = SweepRange {
        since: T0,
        until: T0,
    };
    for count in [4, 5] {
        let events = signed_spread(second, count);
        let relay = ModelRelay::holding(events);
        let mut limits = policy(10);
        limits.set_limit = 4;
        let (report, sink) = compare(&relay, second, &[], limits).await;
        assert_eq!(*relay.comparisons.lock().unwrap(), [(second, 5)]);
        if count == 4 {
            assert_eq!(report.end, CompareEnd::Finished);
            assert_eq!(
                report.certified,
                [CertifiedWindow {
                    since: T0,
                    until: T0,
                    events: 4
                }]
            );
            assert_eq!(sink.batches[0].events.len(), 4);
            assert!(sink.batches[0].certified);
        } else {
            assert_eq!(report.end, CompareEnd::SaturatedWindow { second: T0 });
            assert!(report.certified.is_empty() && sink.batches.is_empty());
            assert!(relay.fetched().is_empty());
        }
    }

    let first = signed_spread(second, 2);
    let later = signed_spread(
        SweepRange {
            since: T0 + 1,
            until: T0 + 1,
        },
        10,
    );
    let relay = ModelRelay::holding(first.iter().chain(&later).cloned().collect());
    let (report, sink) = compare(
        &relay,
        SweepRange {
            since: T0,
            until: T0 + 1,
        },
        &[],
        policy(4),
    )
    .await;
    assert_eq!(report.end, CompareEnd::BudgetSpent);
    assert_eq!(
        report.certified,
        [CertifiedWindow {
            since: T0,
            until: T0,
            events: 2
        }]
    );
    assert_eq!(sink.batches.len(), 1);
    assert!(sink.batches[0].certified);
    assert_eq!(relay.fetch_chunks.lock().unwrap().len(), 1);
    assert_eq!(
        relay.fetched().into_iter().collect::<HashSet<_>>(),
        first.iter().map(|event| event.id).collect()
    );
}

#[tokio::test(start_paused = true)]
async fn only_requested_route_events_can_satisfy_a_difference() {
    let keys = Keys::generate();
    let event = |kind: u16, group: [u8; 32], at: u64, content: &str| {
        EventBuilder::new(Kind::from(kind), content)
            .tags([Tag::custom("h", [hex::encode(group)])])
            .custom_created_at(Timestamp::from_secs(at))
            .finalize(&keys)
            .unwrap()
    };
    let mut ties = [
        event(445, GROUP, T0 + 1, "tie a"),
        event(445, GROUP, T0 + 1, "tie b"),
    ];
    ties.sort_by_key(|event| event.id);
    let good = [
        event(445, GROUP, T0, "first"),
        ties[0].clone(),
        ties[1].clone(),
        event(445, GROUP, T0 + DAY - 1, "last"),
    ];
    let foreign = [
        event(445, [8; 32], T0, "wrong group"),
        event(1, GROUP, T0, "wrong kind"),
        event(445, GROUP, T0 - 1, "before range"),
        event(445, GROUP, T0 + DAY, "after range"),
    ];
    let unsolicited = event(445, GROUP, T0 + 1, "not requested");
    // All distinct signed events can reach the SDK collector when optional
    // subscription-filter verification is disabled (its default). Its set
    // deduplicates identical events before this boundary.
    let inventory = good.iter().chain(&foreign).cloned().collect();
    let relay = ModelRelay::holding(inventory);
    relay
        .compare_replies
        .lock()
        .unwrap()
        .push_back(CompareReply::Compared {
            missing: good.iter().chain(&foreign).map(|event| event.id).collect(),
            relay_set: good.len() + foreign.len(),
        });
    let incoming = foreign
        .iter()
        .cloned()
        .chain([unsolicited])
        .chain(good.iter().rev().cloned())
        .collect::<Vec<_>>();
    let incoming_bytes = wire_bytes(&incoming);
    relay.queue_fetch(IdsReply::Answered(incoming));
    let (report, sink) = compare(&relay, day(), &[], policy(20)).await;
    assert_eq!(report.end, CompareEnd::Withheld);
    assert!(report.certified.is_empty());
    assert_eq!(sink.batches.len(), 1);
    assert!(!sink.batches[0].certified);
    assert_eq!(sink.batches[0].events, good);
    assert_eq!(sink.bytes + report.unadmitted_bytes, incoming_bytes);
}

#[tokio::test(start_paused = true)]
async fn clustered_difference_in_wide_range_avoids_narrowing_storm_and_certifies_safely() {
    let month = SweepRange {
        since: T0,
        until: T0 + 30 * DAY - 1,
    };
    let cases: [(&str, SweepRange, u64, usize, u32); 4] = [
        (
            "537 events in 5m burst at day 12, budget 200",
            SweepRange {
                since: T0 + 12 * DAY,
                until: T0 + 12 * DAY + 300,
            },
            537,
            200,
            25,
        ),
        (
            "3000 events in 10m burst at start of 30d, budget 2048",
            SweepRange {
                since: T0,
                until: T0 + 600,
            },
            3_000,
            2_048,
            20,
        ),
        (
            "1500 events in 5m burst at start of 30d, budget 200 (7.5x > break threshold)",
            SweepRange {
                since: T0,
                until: T0 + 300,
            },
            1_500,
            200,
            60,
        ),
        (
            "600 events in single second at day 25 of 30d, budget 200",
            SweepRange {
                since: T0 + 25 * DAY,
                until: T0 + 25 * DAY,
            },
            600,
            200,
            20,
        ),
    ];

    for (label, burst, count, max_events, max_total_requests) in cases {
        let mut factory = EventFactory::new();
        let missing = factory.spread(GROUP, burst, count);
        let relay = ModelRelay::holding(missing.clone());
        let mut held: Vec<LocalItem> = Vec::new();
        let mut staged = HashSet::new();
        let mut since = month.since;
        let mut calls = 0u32;
        let mut total_requests = 0u32;
        let single_second_burst = burst.since == burst.until;

        loop {
            calls += 1;
            assert!(calls <= 15, "{label}: did not finish in 15 calls");
            let range = SweepRange {
                since,
                until: month.until,
            };
            let held_before: HashSet<EventId> = held.iter().map(|item| item.id).collect();
            let (report, sink) = compare(&relay, range, &held, policy(max_events)).await;
            total_requests += report.stats.requests;

            assert!(
                report.stats.narrowings <= 4,
                "{label} call {calls}: narrowing storm ({} narrowings)",
                report.stats.narrowings
            );
            assert_contiguous(&report.certified, since);

            let fetched_this_call = sink.event_count();
            assert!(
                fetched_this_call <= max_events,
                "{label} call {calls}: fetched {fetched_this_call} > {max_events}"
            );

            // NoFalseCertification: every event on the relay inside a certified
            // window must already be held or admitted in that certified batch.
            let mut held_now = held_before;
            for batch in &sink.batches {
                assert!(
                    batch.events.windows(2).all(|pair| {
                        (pair[0].created_at, pair[0].id) <= (pair[1].created_at, pair[1].id)
                    }),
                    "{label}: batch not oldest-first"
                );
                for event in &batch.events {
                    held_now.insert(event.id);
                }
                if batch.certified {
                    for event in relay.in_window(batch.window) {
                        assert!(
                            held_now.contains(&event.id),
                            "{label}: NoFalseCertification violated for event at {} in {:?}",
                            event.created_at.as_secs(),
                            batch.window
                        );
                    }
                }
                staged.extend(batch.events.iter().map(|event| event.id));
                held.extend(local(&batch.events));
            }
            held.sort();
            held.dedup();

            if let Some(last) = report.certified.last() {
                since = last.until + 1;
            }
            if report.end == CompareEnd::Finished {
                break;
            }
            assert_eq!(report.end, CompareEnd::BudgetSpent, "{label}");
            if !single_second_burst {
                assert!(
                    !report.certified.is_empty(),
                    "{label} call {calls}: multi-second burst certified no prefix"
                );
            }
        }

        assert!(
            total_requests <= max_total_requests,
            "{label}: too many requests ({total_requests} > {max_total_requests})"
        );
        assert_difference(&relay, &staged, &missing, label);
    }
}

#[tokio::test(start_paused = true)]
async fn probe_and_fallback_preserve_no_false_certification_on_stop_paths() {
    let month = SweepRange {
        since: T0,
        until: T0 + 30 * DAY - 1,
    };
    let burst = SweepRange {
        since: T0,
        until: T0 + 300,
    };

    // 1. Withheld ids during the timestamp-guidance probe: stops Withheld,
    // certifies nothing, admits only the returned valid events uncertified,
    // and keeps byte accounting exact.
    {
        let events = signed_spread(burst, 600);
        let mut by_id = events.clone();
        by_id.sort_by_key(|e| e.id);
        let mut relay = ModelRelay::holding(events);
        // Withhold every seventh event in sorted id order so any multi-event
        // probe hits both returned and withheld ids without coupling to exact
        // probe indices.
        for event in by_id.iter().step_by(7) {
            relay.withheld.insert(event.id);
        }
        let (report, sink) = compare(&relay, month, &[], policy(200)).await;
        assert_eq!(report.end, CompareEnd::Withheld);
        assert!(report.certified.is_empty());
        assert_eq!(sink.batches.len(), 1);
        assert!(!sink.batches[0].certified);
        let asked: HashSet<EventId> = relay.fetched().into_iter().collect();
        assert!(!asked.is_empty());
        assert!(!sink.batches[0].events.is_empty());
        assert!(sink.batches[0].events.len() < asked.len());
        for event in &sink.batches[0].events {
            assert!(asked.contains(&event.id));
            assert!(!relay.withheld.contains(&event.id));
        }
        let expected_bytes = wire_bytes(&sink.batches[0].events);
        assert_eq!(sink.bytes + report.unadmitted_bytes, expected_bytes);
    }

    // 2. Post-probe comparison fails with Unreachable: all already-probed
    // events are flushed uncertified (never dropped), nothing is certified,
    // and byte accounting stays exact.
    {
        let events = signed_spread(burst, 600);
        let relay = ModelRelay::holding(events.clone());
        let all_ids: Vec<EventId> = events.iter().map(|e| e.id).collect();
        relay.compare_replies.lock().unwrap().extend([
            CompareReply::Compared {
                missing: all_ids.clone(),
                relay_set: all_ids.len(),
            },
            CompareReply::Compared {
                missing: all_ids.clone(),
                relay_set: all_ids.len(),
            },
            CompareReply::Unreachable(UnreachableKind::Disconnected),
        ]);
        let (report, sink) = compare(&relay, month, &[], policy(200)).await;
        assert_eq!(
            report.end,
            CompareEnd::Unreachable(UnreachableKind::Disconnected)
        );
        assert!(report.certified.is_empty());
        assert_eq!(sink.batches.len(), 1);
        assert!(!sink.batches[0].certified);
        assert_eq!(sink.batches[0].events.len(), 50);
        assert_eq!(report.stats.events, 50);
        let expected_bytes = wire_bytes(&sink.batches[0].events);
        assert_eq!(sink.bytes + report.unadmitted_bytes, expected_bytes);
    }

    // 3. Narrowing-cap direct fallback (tiny budget below probe threshold):
    // hits the narrowing ceiling, fetches directly uncertified without
    // certifying any second, and finishes cleanly on subsequent calls with no
    // duplicate id fetches.
    {
        let mut factory = EventFactory::new();
        let missing = factory.spread(
            GROUP,
            SweepRange {
                since: T0,
                until: T0 + 100,
            },
            10,
        );
        let relay = ModelRelay::holding(missing.clone());
        let mut held: Vec<LocalItem> = Vec::new();
        let mut staged = HashSet::new();
        let mut since = month.since;
        let mut saw_uncertified_fallback = false;
        let mut call = 0;
        loop {
            call += 1;
            assert!(call <= 10, "fallback never finished");
            let range = SweepRange {
                since,
                until: month.until,
            };
            let (report, sink) = compare(&relay, range, &held, policy(3)).await;
            assert!(
                report.stats.narrowings <= 4,
                "call {call}: narrowing storm ({})",
                report.stats.narrowings
            );
            assert_contiguous(&report.certified, since);
            if report.certified.is_empty() && report.end == CompareEnd::BudgetSpent {
                saw_uncertified_fallback = true;
                assert_eq!(sink.batches.len(), 1);
                assert!(!sink.batches[0].certified);
                assert_eq!(sink.batches[0].events.len(), 3);
            }
            for batch in &sink.batches {
                staged.extend(batch.events.iter().map(|event| event.id));
                held.extend(local(&batch.events));
            }
            held.sort();
            held.dedup();
            if let Some(last) = report.certified.last() {
                since = last.until + 1;
            }
            if report.end == CompareEnd::Finished {
                assert_eq!(since, month.until + 1);
                break;
            }
            assert_eq!(report.end, CompareEnd::BudgetSpent);
        }
        assert!(
            saw_uncertified_fallback,
            "expected narrowing-cap uncertified fallback"
        );
        assert_difference(&relay, &staged, &missing, "direct fallback");
    }

    // 4. SinkFailed on the certified batch after a probe: returns SinkFailed,
    // certifies nothing, and never calls `sink.admit` a second time to flush
    // remaining prefetched events.
    {
        let events = signed_spread(burst, 600);
        let relay = ModelRelay::holding(events);
        let mut sink = RecordingSink::rejecting();
        let report = run_comparison(
            request(month, policy(200)),
            &relay,
            &mut sink,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(report.end, CompareEnd::SinkFailed);
        assert!(report.certified.is_empty());
        assert_eq!(sink.batches.len(), 1, "second admission after rejection");
        assert!(sink.batches[0].certified);
        let rejected = sink.batches[0].window;
        let fetched = relay.fetched();
        assert!(
            relay.events.iter().any(|event| {
                event.created_at.as_secs() > rejected.until && fetched.contains(&event.id)
            }),
            "the probe must have fetched events beyond the rejected window"
        );
        // The rejected certified batch carries only its own events' wire bytes,
        // while unadmitted probe events beyond `rejected` stay in
        // `report.unadmitted_bytes` so total accounting remains exact.
        assert_eq!(sink.batches[0].bytes, wire_bytes(&sink.batches[0].events));
        let all_fetched: Vec<Event> = relay
            .events
            .iter()
            .filter(|event| fetched.contains(&event.id))
            .cloned()
            .collect();
        assert_eq!(
            sink.bytes + report.unadmitted_bytes,
            wire_bytes(&all_fetched)
        );
        assert!(
            report.unadmitted_bytes > 0,
            "unadmitted probe bytes beyond the rejected window must not be lost"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn last_fetch_width_distinguishes_narrowed_one_second_partial_from_wide_partial() {
    // 1. Wide 4-second range narrows via exact-cap replies down to 1 second
    // before returning a partial reply: `last_fetch_width` is `Some(1)`.
    {
        let mut events = signed_spread(
            SweepRange {
                since: T0,
                until: T0,
            },
            6,
        );
        events.extend(signed_spread(
            SweepRange {
                since: T0 + 1,
                until: T0 + 3,
            },
            6,
        ));
        let mut relay = ModelRelay::holding(events.clone());
        relay.max_limit = Some(8);
        // Exact-cap replies at width 4 and width 2 force internal narrowing to 1s.
        relay
            .compare_replies
            .lock()
            .unwrap()
            .push_back(CompareReply::Compared {
                missing: events.iter().take(8).map(|event| event.id).collect(),
                relay_set: 8,
            });
        relay
            .compare_replies
            .lock()
            .unwrap()
            .push_back(CompareReply::Compared {
                missing: events.iter().take(8).map(|event| event.id).collect(),
                relay_set: 8,
            });
        relay.queue_fetch(IdsReply::Partial(events[..2].to_vec()));
        let (report, sink) = compare(
            &relay,
            SweepRange {
                since: T0,
                until: T0 + 3,
            },
            &[],
            policy(20),
        )
        .await;
        assert_eq!(report.end, CompareEnd::PartialReply);
        assert_eq!(report.stats.partial_replies, 1);
        assert_eq!(report.stats.narrowings, 2);
        assert_eq!(report.last_fetch_width, Some(1));
        assert_eq!(report.next_width, 1);
        assert_eq!(sink.event_count(), 2);
    }

    // 2. Wide 16-second range returns a tiny partial reply whose `next_width`
    // drops to 1, while the actual fetched window was 16 seconds wide.
    {
        let range = SweepRange {
            since: T0,
            until: T0 + 15,
        };
        let events = signed_spread(range, 20);
        let relay = ModelRelay::holding(events.clone());
        relay.queue_fetch(IdsReply::Partial(events[..1].to_vec()));
        let (report, sink) = compare(&relay, range, &[], policy(50)).await;
        assert_eq!(report.end, CompareEnd::PartialReply);
        assert_eq!(report.stats.partial_replies, 1);
        assert_eq!(report.last_fetch_width, Some(16));
        assert_eq!(report.next_width, 1);
        assert_eq!(sink.event_count(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn empty_group_scope_and_zero_max_limit_guard() {
    // 1. An empty group scope finishes immediately with zero relay requests.
    {
        let relay = ModelRelay::holding(Vec::new());
        let mut sink = RecordingSink::default();
        let report = run_comparison(
            CompareRequest {
                scope: CompareScope::Groups(&[]),
                range: day(),
                local: &[],
                deadline: None,
                policy: policy(20),
            },
            &relay,
            &mut sink,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(report.end, CompareEnd::Finished);
        assert!(report.certified.is_empty());
        assert_eq!(report.stats.requests, 0);
        assert!(relay.comparisons.lock().unwrap().is_empty());
    }

    // 2. A caller-supplied `max_limit: Some(0)` does not misclassify an empty
    //    `relay_set == 0` window as capped/saturated.
    {
        let mut relay = ModelRelay::holding(Vec::new());
        relay.max_limit = Some(0);
        let range = SweepRange {
            since: T0,
            until: T0,
        };
        let (report, _sink) = compare(&relay, range, &[], policy(20)).await;
        assert_eq!(report.end, CompareEnd::Finished);
        assert_eq!(
            report.certified,
            vec![CertifiedWindow {
                since: T0,
                until: T0,
                events: 0,
            }]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn dropped_and_oversized_wire_bytes_stay_out_of_admitted_sink_bytes() {
    let good = signed_spread(day(), 2);
    let foreign = EventFactory::new().event([9; 32], T0 + 10);
    let unsolicited = EventFactory::new().event(GROUP, T0 + 20);
    let good_bytes = wire_bytes(&good);
    let dropped_events_bytes = wire_bytes(&[foreign.clone(), unsolicited.clone()]);
    let oversized_wire_bytes = 64 * 1024u64;
    let total_wire_bytes = good_bytes + dropped_events_bytes + oversized_wire_bytes;

    let relay = ModelRelay::holding(good.clone());
    relay
        .compare_replies
        .lock()
        .unwrap()
        .push_back(CompareReply::Compared {
            missing: good.iter().map(|event| event.id).collect(),
            relay_set: good.len(),
        });
    let incoming = vec![foreign, unsolicited, good[0].clone(), good[1].clone()];
    relay.queue_fetch(IdsReply::Answered(incoming));
    relay.metered.store(total_wire_bytes, Ordering::SeqCst);

    let (report, sink) = compare(&relay, day(), &[], policy(20)).await;
    assert_eq!(report.end, CompareEnd::Finished);
    assert_eq!(sink.batches.len(), 1);
    assert_eq!(sink.batches[0].events, good);
    assert_eq!(
        sink.bytes, good_bytes,
        "admitted sink bytes must reflect only surviving kept events"
    );
    assert_eq!(
        report.unadmitted_bytes,
        dropped_events_bytes + oversized_wire_bytes,
        "dropped, unsolicited, and oversized wire bytes must stay in unadmitted_bytes"
    );
    assert_eq!(
        sink.bytes + report.unadmitted_bytes,
        total_wire_bytes,
        "account-wide wire accounting must remain exact"
    );
}

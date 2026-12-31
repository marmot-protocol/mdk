//! The sweep against a model relay that answers as strfry or wok do: inclusive
//! `since`/`until`, newest first with same-second ties in local insertion
//! order, a per-filter cap, and (wok) NIP-67 `more` and a REQ token bucket.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nostr::prelude::{
    EventBuilder, EventId, FinalizeEvent, Keys, Kind as NostrKind, Signature, Tag, Timestamp,
};

use super::model_events::EventFactory;
use super::*;

const GROUP: [u8; 32] = [7; 32];
const OTHER_GROUP: [u8; 32] = [8; 32];
const T0: u64 = 1_700_000_000;
const DAY: u64 = 24 * 60 * 60;

fn route() -> SweepRoute {
    SweepRoute::Group {
        nostr_group_id: GROUP,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    /// Cap 500, no hints; hidden events count toward the cap but are not sent.
    Strfry,
    /// Cap 5,000 (marmot preset), NIP-67 hints. Only `more` reaches the
    /// sweep: it never reads `finish`.
    Wok,
}

struct Stored {
    event: Event,
    /// Matches the filter but is not readable by this connection.
    hidden: bool,
}

struct Bucket {
    rate_per_sec: f64,
    burst: f64,
    tokens: f64,
    at: Instant,
}

#[derive(Default)]
struct Log {
    /// Every slice REQ, in order.
    queries: Vec<SliceQuery>,
    seconds: Vec<u64>,
}

struct ModelRelay {
    profile: Profile,
    caps: RelayCaps,
    /// The cap actually enforced; differs from `caps` for an unpublished cap.
    enforced_cap: usize,
    store: Vec<Stored>,
    latency: Duration,
    bucket: Option<Mutex<Bucket>>,
    /// Scripted answers that pre-empt the next requests.
    script: Mutex<VecDeque<SliceReply>>,
    log: Mutex<Log>,
    /// Cancel this token once this many slice REQs went out.
    cancel_after: Mutex<Option<(usize, CancellationToken)>>,
    /// The last second a linked sink admitted. Every request must start past
    /// it: a sweep never asks again for what it already covered.
    covered_through: Arc<Mutex<Option<u64>>>,
}

impl ModelRelay {
    fn new(profile: Profile, events: Vec<Event>) -> Self {
        let cap = match profile {
            Profile::Strfry => 500,
            Profile::Wok => 5_000,
        };
        Self {
            profile,
            caps: RelayCaps {
                max_limit: Some(cap),
                negentropy: true,
            },
            enforced_cap: cap as usize,
            store: events
                .into_iter()
                .map(|event| Stored {
                    event,
                    hidden: false,
                })
                .collect(),
            latency: Duration::from_millis(50),
            bucket: None,
            script: Mutex::new(VecDeque::new()),
            log: Mutex::new(Log::default()),
            cancel_after: Mutex::new(None),
            covered_through: Arc::new(Mutex::new(None)),
        }
    }

    fn refuse_next(&self, reason: &str) {
        self.script
            .lock()
            .unwrap()
            .push_back(SliceReply::Closed(ClosedReason::from_message(reason)));
    }

    /// A sink whose admissions this relay checks every later request against.
    fn sink(&self) -> RecordingSink {
        RecordingSink {
            covered_through: self.covered_through.clone(),
            ..RecordingSink::default()
        }
    }

    fn assert_uncovered(&self, since: u64) {
        if let Some(through) = *self.covered_through.lock().unwrap() {
            assert!(
                since > through,
                "request at {since} refetched seconds covered through {through}"
            );
        }
    }

    fn with_bucket(mut self, rate_per_sec: f64, burst: f64) -> Self {
        self.bucket = Some(Mutex::new(Bucket {
            rate_per_sec,
            burst,
            tokens: burst,
            at: Instant::now(),
        }));
        self
    }

    fn take_token(&self) -> bool {
        let Some(bucket) = &self.bucket else {
            return true;
        };
        let mut bucket = bucket.lock().unwrap();
        let now = Instant::now();
        let refill = now.duration_since(bucket.at).as_secs_f64() * bucket.rate_per_sec;
        bucket.tokens = (bucket.tokens + refill).min(bucket.burst);
        bucket.at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn matching(&self, route: SweepRoute, since: u64, until: u64) -> Vec<&Stored> {
        let mut matching = self
            .store
            .iter()
            .filter(|stored| {
                let at = stored.event.created_at.as_secs();
                at >= since && at <= until && route.matches(&stored.event)
            })
            .collect::<Vec<_>>();
        // Newest first; within a second, newest insertion first.
        matching.reverse();
        matching.sort_by_key(|stored| std::cmp::Reverse(stored.event.created_at));
        matching
    }

    fn queries(&self) -> Vec<SliceQuery> {
        self.log.lock().unwrap().queries.clone()
    }
}

#[async_trait]
impl SweepRelay for ModelRelay {
    fn caps(&self) -> RelayCaps {
        self.caps
    }

    async fn fetch_slice(&self, query: SliceQuery) -> SliceReply {
        self.assert_uncovered(query.since);
        {
            let mut log = self.log.lock().unwrap();
            log.queries.push(query);
            if let Some((after, token)) = &*self.cancel_after.lock().unwrap()
                && log.queries.len() >= *after
            {
                token.cancel();
            }
        }
        tokio::time::sleep(self.latency).await;
        if let Some(reply) = self.script.lock().unwrap().pop_front() {
            return reply;
        }
        if !self.take_token() {
            return SliceReply::Closed(ClosedReason::from_message(
                "rate-limited: slow down there chief",
            ));
        }
        let matching = self.matching(query.route, query.since, query.until);
        let limit = query
            .limit
            .map_or(self.enforced_cap, |limit| limit as usize)
            .min(self.enforced_cap);
        let sent = matching.iter().take(limit).collect::<Vec<_>>();
        let cut = matching.len() > sent.len();
        let more = self.profile == Profile::Wok && cut;
        let events = sent
            .iter()
            .filter(|stored| !stored.hidden)
            .map(|stored| stored.event.clone())
            .collect::<Vec<_>>();
        SliceReply::Answered {
            received: events.len(),
            events,
            more,
        }
    }

    async fn fetch_second(&self, route: SweepRoute, second: u64, _cap: Option<u32>) -> SecondReply {
        self.assert_uncovered(second);
        self.log.lock().unwrap().seconds.push(second);
        tokio::time::sleep(self.latency).await;
        if !self.caps.negentropy {
            return SecondReply::Unproven;
        }
        SecondReply::Complete(
            self.matching(route, second, second)
                .into_iter()
                .filter(|stored| !stored.hidden)
                .map(|stored| stored.event.clone())
                .collect(),
        )
    }
}

#[derive(Default)]
struct MemoryStore {
    cursor: Mutex<Option<SweepCursor>>,
    saves: Mutex<u32>,
}

#[async_trait]
impl SweepCursorStore for MemoryStore {
    async fn load(&self) -> Result<Option<SweepCursor>, SweepStoreError> {
        Ok(*self.cursor.lock().unwrap())
    }

    async fn save(&self, cursor: SweepCursor) -> Result<(), SweepStoreError> {
        *self.saves.lock().unwrap() += 1;
        *self.cursor.lock().unwrap() = Some(cursor);
        Ok(())
    }
}

#[derive(Default)]
struct RecordingSink {
    slices: Vec<CoveredSlice>,
    events: Vec<Event>,
    covered_through: Arc<Mutex<Option<u64>>>,
    partial: Vec<(SweepRange, Vec<Event>)>,
}

#[async_trait]
impl SweepSink for RecordingSink {
    async fn admit(
        &mut self,
        slice: CoveredSlice,
        events: Vec<Event>,
    ) -> Result<(), SweepSinkError> {
        self.slices.push(slice);
        self.events.extend(events);
        *self.covered_through.lock().unwrap() = Some(slice.until);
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

async fn fresh_sweep(
    request: SweepRequest,
    relay: &impl SweepRelay,
    sink: &mut RecordingSink,
) -> SweepReport {
    sweep_from(request, relay, sink, &MemoryStore::default()).await
}

async fn sweep_from(
    request: SweepRequest,
    relay: &impl SweepRelay,
    sink: &mut RecordingSink,
    store: &MemoryStore,
) -> SweepReport {
    run_sweep(request, relay, sink, store, &CancellationToken::new()).await
}

fn request(range: SweepRange) -> SweepRequest {
    SweepRequest {
        route: route(),
        range,
        deadline: None,
        policy: SweepPolicy::default(),
    }
}

fn month() -> SweepRange {
    SweepRange {
        since: T0,
        until: T0 + 30 * DAY - 1,
    }
}

/// `count` events spread evenly over `range`, plus noise from another group.
fn spread(factory: &mut EventFactory, range: SweepRange, count: u64) -> Vec<Event> {
    let mut events = factory.spread(GROUP, range, count);
    events.extend((0..50).map(|n| factory.event(OTHER_GROUP, range.since + n * DAY / 2)));
    events
}

/// Every event of `GROUP` in `range`, oldest first, exactly once.
fn assert_admitted_once_in_order(sink: &RecordingSink, store: &[Event], range: SweepRange) {
    let mut expected = store
        .iter()
        .filter(|event| {
            let at = event.created_at.as_secs();
            at >= range.since && at <= range.until && route().matches(event)
        })
        .map(|event| event.id)
        .collect::<Vec<_>>();
    let admitted = sink.events.iter().map(|event| event.id).collect::<Vec<_>>();
    assert_eq!(
        admitted.iter().collect::<HashSet<_>>().len(),
        admitted.len(),
        "an event was admitted twice"
    );
    assert!(
        sink.events
            .windows(2)
            .all(|pair| pair[0].created_at <= pair[1].created_at),
        "admission must be oldest first"
    );
    let mut sorted = admitted;
    sorted.sort();
    expected.sort();
    assert_eq!(sorted, expected);
}

/// Covered slices are contiguous, start at the range, and never overlap.
fn assert_contiguous(slices: &[CoveredSlice], range: SweepRange) {
    let mut next = range.since;
    for slice in slices {
        assert_eq!(slice.since, next, "covered slices must be contiguous");
        assert!(slice.until >= slice.since);
        next = slice.until + 1;
    }
    assert_eq!(next, range.until + 1, "covered slices must reach the end");
}

#[test]
fn caps_come_from_nip11() {
    let strfry = r#"{"name":"strfry","supported_nips":[1,2,4,9,11,22,28,40,70,77],
        "limitation":{"max_message_length":131072,"max_subscriptions":200,"max_limit":500}}"#;
    assert_eq!(
        RelayCaps::from_nip11_json(strfry).unwrap(),
        RelayCaps {
            max_limit: Some(500),
            negentropy: true
        }
    );
    let wok =
        r#"{"supported_nips":[1,11,42,67,77],"limitation":{"max_limit":5000,"default_limit":500}}"#;
    assert_eq!(
        RelayCaps::from_nip11_json(wok).unwrap().max_limit,
        Some(5_000)
    );
    // Missing, zero or mistyped caps are unknown, never a default.
    for document in [
        r#"{}"#,
        r#"{"limitation":{"max_limit":0}}"#,
        r#"{"limitation":{"max_limit":"500"}}"#,
        r#"{"supported_nips":"77"}"#,
    ] {
        assert_eq!(
            RelayCaps::from_nip11_json(document).unwrap(),
            RelayCaps::default()
        );
    }
}

#[test]
fn closed_reasons_keep_only_their_category() {
    use TransportEndpointRejectionCategory as Category;
    for (message, category) in [
        ("duplicate: private diagnostic", Some(Category::Duplicate)),
        ("pow: private diagnostic", Some(Category::Pow)),
        ("blocked: private diagnostic", Some(Category::Blocked)),
        (
            "rate-limited: private diagnostic",
            Some(Category::RateLimited),
        ),
        ("invalid: private diagnostic", Some(Category::Invalid)),
        ("error: private diagnostic", Some(Category::Error)),
        (
            "unsupported: private diagnostic",
            Some(Category::Unsupported),
        ),
        (
            "auth-required: private diagnostic",
            Some(Category::AuthRequired),
        ),
        ("restricted: private diagnostic", Some(Category::Restricted)),
        ("custom: private diagnostic", None),
        ("private diagnostic", None),
    ] {
        let reason = ClosedReason::from_message(message);
        assert_eq!(reason.0, category, "{message}");
        assert!(!format!("{reason:?}").contains("private diagnostic"));
    }
}

#[tokio::test(start_paused = true)]
async fn full_replies_halve_and_sparse_replies_grow() {
    let mut factory = EventFactory::new();
    let range = month();
    // A sparse first fortnight, then 4,000 events in two days, then sparse.
    let mut events = spread(
        &mut factory,
        SweepRange {
            since: T0,
            until: T0 + 14 * DAY - 1,
        },
        40,
    );
    events.extend((0..4_000u64).map(|n| factory.event(GROUP, T0 + 14 * DAY + n * 2 * DAY / 4_000)));
    events.extend((0..40u64).map(|n| factory.event(GROUP, T0 + 16 * DAY + n * 3 * 3_600)));
    let relay = ModelRelay::new(Profile::Strfry, events.clone());
    let store = MemoryStore::default();
    let mut sink = relay.sink();
    let report = sweep_from(request(range), &relay, &mut sink, &store).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert_eq!(report.outcome(), SweepOutcomeKind::Advanced);
    assert!(report.stats.halvings > 0, "the dense stretch must halve Δ");
    assert!(report.stats.growths > 0, "the sparse tail must grow Δ back");
    assert!(sink.slices.iter().all(|slice| matches!(
        slice.proof,
        SliceProof::BelowCap { received, cap: 500 } if received < 500
    )));
    assert_contiguous(&report.covered, range);
    assert_eq!(sink.slices, report.covered);
    assert_admitted_once_in_order(&sink, &events, range);
    assert_eq!(report.cursor, None);
    // The stored cursor is past the range: the next call has nothing owed.
    let again = sweep_from(request(range), &relay, &mut relay.sink(), &store).await;
    assert_eq!(again.outcome(), SweepOutcomeKind::NothingOwed);
    assert_eq!(again.stats.requests, 0);
}

/// The module's known limit, pinned so a change to it is deliberate: strfry
/// spends its cap on events it then withholds, so a short page over a
/// restricted-read kind is not proof. Kind 445 is readable by everyone.
#[tokio::test(start_paused = true)]
async fn withheld_events_defeat_the_count_proof() {
    let mut factory = EventFactory::new();
    let range = SweepRange {
        since: T0,
        until: T0 + DAY - 1,
    };
    let events = spread(&mut factory, range, 480);
    let mut relay = ModelRelay::new(Profile::Strfry, events.clone());
    // 40 newest-second unreadable events take cap room; 460 arrive.
    for _ in 0..40 {
        relay.store.push(Stored {
            event: factory.event(GROUP, range.until),
            hidden: true,
        });
    }
    let mut sink = relay.sink();
    let mut sweep = request(range);
    sweep.policy.initial_delta = DAY;
    let report = fresh_sweep(sweep, &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert_eq!(report.stats.requests, 1);
    assert_eq!(
        sink.events.len(),
        460,
        "the 20 oldest readable events are missed"
    );
}

#[tokio::test(start_paused = true)]
async fn cancelled_sweep_resumes_at_its_cursor() {
    let mut factory = EventFactory::new();
    let range = month();
    let events = spread(&mut factory, range, 3_000);
    let relay = ModelRelay::new(Profile::Strfry, events.clone());
    let store = MemoryStore::default();
    let mut sink = relay.sink();
    let mut covered = Vec::new();
    let mut outcomes = Vec::new();
    for attempt in 0..100 {
        let cancel = CancellationToken::new();
        *relay.cancel_after.lock().unwrap() = Some((relay.queries().len() + 3, cancel.clone()));
        let report = run_sweep(request(range), &relay, &mut sink, &store, &cancel).await;
        outcomes.push(report.outcome());
        covered.extend(report.covered.iter().copied());
        if report.end == SweepEnd::Finished {
            assert!(attempt > 2, "the sweep must need several attempts");
            break;
        }
        assert_eq!(report.end, SweepEnd::Cancelled);
    }
    assert!(outcomes.contains(&SweepOutcomeKind::CancelledWithProgress));
    assert_contiguous(&covered, range);
    assert_admitted_once_in_order(&sink, &events, range);
}

#[tokio::test(start_paused = true)]
async fn cancellation_before_any_slice_is_not_progress() {
    let relay = ModelRelay::new(Profile::Strfry, Vec::new());
    let cancel = CancellationToken::new();
    *relay.cancel_after.lock().unwrap() = Some((1, cancel.clone()));
    let store = MemoryStore::default();
    let report = run_sweep(request(month()), &relay, &mut relay.sink(), &store, &cancel).await;
    assert_eq!(report.outcome(), SweepOutcomeKind::Cancelled);
    assert!(report.covered.is_empty());
    assert_eq!(*store.cursor.lock().unwrap(), None);
}

#[tokio::test(start_paused = true)]
async fn saturated_second_falls_back_to_negentropy() {
    let mut factory = EventFactory::new();
    let range = SweepRange {
        since: T0,
        until: T0 + DAY - 1,
    };
    let mut events = spread(&mut factory, range, 200);
    let burst = T0 + 3_600;
    events.extend((0..1_200).map(|_| factory.event(GROUP, burst)));
    let relay = ModelRelay::new(Profile::Strfry, events.clone());
    let mut sink = relay.sink();
    let report = fresh_sweep(request(range), &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert_eq!(report.stats.saturated_seconds, 1);
    assert_eq!(relay.log.lock().unwrap().seconds, vec![burst]);
    let second = report
        .covered
        .iter()
        .find(|slice| slice.since == burst)
        .expect("the burst second is its own slice");
    assert_eq!(
        (second.until, second.proof, second.events),
        (burst, SliceProof::Negentropy, 1_200)
    );
    assert_contiguous(&report.covered, range);
    assert_admitted_once_in_order(&sink, &events, range);
}

#[tokio::test(start_paused = true)]
async fn saturated_second_without_negentropy_makes_no_progress_there() {
    let mut factory = EventFactory::new();
    let burst = T0 + 3_600;
    let events = (0..700)
        .map(|_| factory.event(GROUP, burst))
        .collect::<Vec<_>>();
    let mut relay = ModelRelay::new(Profile::Strfry, events);
    relay.caps.negentropy = false;
    let store = MemoryStore::default();
    let range = SweepRange {
        since: burst,
        until: burst + DAY,
    };
    let report = sweep_from(request(range), &relay, &mut relay.sink(), &store).await;
    assert_eq!(report.end, SweepEnd::SaturatedSecond { second: burst });
    assert_eq!(report.outcome(), SweepOutcomeKind::AnsweredNoProgress);
    assert_eq!(report.cursor.map(|cursor| cursor.next_since), Some(burst));
}

#[tokio::test(start_paused = true)]
async fn a_reply_at_the_cap_is_split_even_where_the_relay_hints() {
    let mut factory = EventFactory::new();
    let range = SweepRange {
        since: T0,
        until: T0 + DAY - 1,
    };
    // Exactly the cap. Wok would say `finish`, but only counting proves a
    // slice, so the sweep splits it.
    let events = spread(&mut factory, range, 5_000);
    let relay = ModelRelay::new(Profile::Wok, events.clone());
    let mut sink = relay.sink();
    let report = fresh_sweep(request(range), &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert!(report.stats.halvings > 0);
    assert!(
        report
            .covered
            .iter()
            .all(|slice| matches!(slice.proof, SliceProof::BelowCap { .. }))
    );
    assert_admitted_once_in_order(&sink, &events, range);
}

#[tokio::test(start_paused = true)]
async fn a_wrong_more_costs_requests_never_history() {
    let mut factory = EventFactory::new();
    let range = SweepRange {
        since: T0,
        until: T0 + DAY - 1,
    };
    let events = spread(&mut factory, range, 100);
    let sweep = || {
        let mut sweep = request(range);
        sweep.policy.initial_delta = DAY;
        sweep
    };
    for (events, raw_only) in [(events, false), (Vec::new(), true)] {
        let honest = ModelRelay::new(Profile::Wok, events.clone());
        let baseline = fresh_sweep(sweep(), &honest, &mut honest.sink()).await;
        assert_eq!(baseline.stats.requests, 1);

        // The relay sends the whole slice but says `more`: the sweep drops the
        // reply, asks for both halves, and admits the same events once.
        let wrong = ModelRelay::new(Profile::Wok, events.clone());
        let all = wrong.matching(route(), range.since, range.until);
        let reply = if raw_only {
            // The raw count can include events the SDK rejected. `more`
            // still overrides a count below the published cap.
            SliceReply::Answered {
                events: Vec::new(),
                received: 10,
                more: true,
            }
        } else {
            SliceReply::Answered {
                received: all.len(),
                events: all.iter().map(|stored| stored.event.clone()).collect(),
                more: true,
            }
        };
        wrong.script.lock().unwrap().push_back(reply);
        let mut sink = wrong.sink();
        let report = fresh_sweep(sweep(), &wrong, &mut sink).await;
        assert_eq!(report.end, SweepEnd::Finished);
        assert_eq!(report.stats.halvings, 1);
        assert_eq!(report.stats.requests, baseline.stats.requests + 2);
        assert_eq!(report.stats.events, baseline.stats.events);
        assert_eq!(
            report.covered[0].until - report.covered[0].since + 1,
            DAY / 2
        );
        assert_contiguous(&report.covered, range);
        assert_admitted_once_in_order(&sink, &events, range);
    }
}

#[tokio::test(start_paused = true)]
async fn unpublished_cap_is_learned_not_assumed() {
    let mut factory = EventFactory::new();
    let range = month();
    let events = spread(&mut factory, range, 2_000);
    let mut relay = ModelRelay::new(Profile::Strfry, events.clone());
    // No NIP-11 cap, and a silent clamp below the requested limit.
    relay.caps.max_limit = None;
    relay.enforced_cap = 300;
    let mut sink = relay.sink();
    let report = fresh_sweep(request(range), &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert!(sink.slices.iter().all(|slice| match slice.proof {
        SliceProof::BelowObserved { received, observed } => received < observed,
        _ => false,
    }));
    assert_admitted_once_in_order(&sink, &events, range);
}

#[tokio::test(start_paused = true)]
async fn unknown_cap_single_event_uses_timestamp_split_instead_of_blind_halving() {
    let range = SweepRange {
        since: T0,
        until: T0 + DAY - 1,
    };

    // (a) Single event deep in a 1-day slice on a relay with no NIP-11
    // max_limit and no prior observed_cap: timestamp-guided split jumps
    // directly to the event second instead of ~17 blind halvings, and NIP-77
    // proves that second cleanly.
    let mut factory = EventFactory::new();
    let single = vec![factory.event(GROUP, T0 + 50_000)];
    let mut relay = ModelRelay::new(Profile::Strfry, single.clone());
    relay.caps.max_limit = None;
    relay.caps.negentropy = true;
    let mut sink = relay.sink();
    let report = fresh_sweep(request(range), &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert_eq!(report.outcome(), SweepOutcomeKind::Advanced);
    assert!(
        report.stats.halvings <= 2,
        "timestamp-guided split should avoid ~17 blind halvings, got {}",
        report.stats.halvings
    );
    assert_eq!(report.stats.saturated_seconds, 1);
    assert_contiguous(&report.covered, range);
    assert_admitted_once_in_order(&sink, &single, range);

    // (b) When relay-wide observed_cap evidence (> 1) is supplied from another
    // route on the same relay, a 1-event slice proves on the first REQ with
    // zero halvings and without NIP-77.
    let mut relay = ModelRelay::new(Profile::Strfry, single.clone());
    relay.caps.max_limit = None;
    relay.caps.negentropy = false;
    let seeded_store = MemoryStore {
        cursor: Mutex::new(Some(SweepCursor {
            next_since: range.since,
            delta: DAY,
            observed_cap: Some(20),
        })),
        saves: Mutex::new(0),
    };
    let mut sink = relay.sink();
    let report = sweep_from(request(range), &relay, &mut sink, &seeded_store).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert_eq!(report.stats.halvings, 0);
    assert_eq!(report.stats.saturated_seconds, 0);
    assert_contiguous(&report.covered, range);
    assert_admitted_once_in_order(&sink, &single, range);
}

#[tokio::test(start_paused = true)]
async fn silent_caps_never_skip_history() {
    // Relays silently enforcing small caps (including cap = 1 and cap = 10)
    // must never certify a truncated slice as complete; every event is fetched.
    for (enforced_cap, negentropy, total) in
        [(1usize, true, 6u64), (10, false, 30), (50, false, 150)]
    {
        let mut factory = EventFactory::new();
        let range = SweepRange {
            since: T0,
            until: T0 + DAY - 1,
        };
        let events = spread(&mut factory, range, total);
        let mut relay = ModelRelay::new(Profile::Strfry, events.clone());
        relay.caps.max_limit = None;
        relay.caps.negentropy = negentropy;
        relay.enforced_cap = enforced_cap;
        let mut sink = relay.sink();
        let report = fresh_sweep(request(range), &relay, &mut sink).await;
        assert_eq!(
            report.end,
            SweepEnd::Finished,
            "silent cap {enforced_cap} must finish"
        );
        assert!(
            report.stats.halvings > 0,
            "silent cap {enforced_cap} must be detected and split"
        );
        assert_contiguous(&report.covered, range);
        assert_admitted_once_in_order(&sink, &events, range);
    }
}

#[tokio::test(start_paused = true)]
async fn rate_limits_are_waited_out_never_empty_pages() {
    let mut factory = EventFactory::new();
    let range = month();
    let events = spread(&mut factory, range, 5_000);
    // A tight bucket and no pacing: the relay refuses often.
    let relay = ModelRelay::new(Profile::Wok, events.clone()).with_bucket(2.0, 3.0);
    let mut sweep = request(range);
    sweep.policy.min_request_interval = Duration::ZERO;
    sweep.policy.initial_delta = DAY;
    let mut sink = relay.sink();
    let report = fresh_sweep(sweep, &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert!(report.stats.rate_limited_waits > 0);
    assert_contiguous(&report.covered, range);
    assert_admitted_once_in_order(&sink, &events, range);
}

#[tokio::test(start_paused = true)]
async fn persistent_rate_limit_is_a_refusal_without_progress() {
    let relay = ModelRelay::new(Profile::Wok, Vec::new());
    for _ in 0..20 {
        relay.refuse_next("rate-limited: slow down");
    }
    let store = MemoryStore::default();
    let report = sweep_from(request(month()), &relay, &mut relay.sink(), &store).await;
    assert_eq!(report.end, SweepEnd::RateLimited);
    assert_eq!(report.outcome(), SweepOutcomeKind::Refused);
    assert_eq!(report.stats.rate_limited_waits, 8);
    assert_eq!(*store.cursor.lock().unwrap(), None);
}

#[tokio::test(start_paused = true)]
async fn blocked_is_retried_then_refused() {
    let mut factory = EventFactory::new();
    let events = spread(&mut factory, month(), 100);
    // One transient `blocked:` (wok: too many concurrent REQs) is waited out.
    let relay = ModelRelay::new(Profile::Wok, events.clone());
    relay.refuse_next("blocked: too many concurrent REQs");
    let mut sink = relay.sink();
    let report = fresh_sweep(request(month()), &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert_eq!(report.stats.blocked_waits, 1);
    assert_admitted_once_in_order(&sink, &events, month());

    // A lasting one (query too broad) ends the call as refused.
    let relay = ModelRelay::new(Profile::Wok, Vec::new());
    for _ in 0..3 {
        relay.refuse_next("blocked: query too broad");
    }
    let report = fresh_sweep(request(month()), &relay, &mut relay.sink()).await;
    assert_eq!(
        report.end,
        SweepEnd::Refused(ClosedReason(Some(
            TransportEndpointRejectionCategory::Blocked
        )))
    );
    assert_eq!(report.outcome(), SweepOutcomeKind::Refused);
}

#[tokio::test(start_paused = true)]
async fn unreachable_relay_is_relay_health_not_an_empty_page() {
    let mut factory = EventFactory::new();
    let events = spread(&mut factory, month(), 3_000);
    let relay = ModelRelay::new(Profile::Strfry, events);
    relay
        .script
        .lock()
        .unwrap()
        .push_back(SliceReply::Unreachable(UnreachableKind::TimedOut));
    let store = MemoryStore::default();
    let report = sweep_from(request(month()), &relay, &mut relay.sink(), &store).await;
    assert_eq!(report.outcome(), SweepOutcomeKind::RelayUnreachable);
    assert!(report.covered.is_empty());
    assert_eq!(*store.cursor.lock().unwrap(), None);

    // After progress, a drop still reports the progress first.
    let mut factory = EventFactory::new();
    let events = spread(&mut factory, month(), 100);
    let relay = ModelRelay::new(Profile::Strfry, events);
    let mut sweep = request(month());
    sweep.policy.initial_delta = DAY;
    relay.script.lock().unwrap().extend([
        SliceReply::Answered {
            events: Vec::new(),
            received: 0,
            more: false,
        },
        SliceReply::Unreachable(UnreachableKind::Disconnected),
    ]);
    let report = fresh_sweep(sweep, &relay, &mut relay.sink()).await;
    assert_eq!(
        report.end,
        SweepEnd::Unreachable(UnreachableKind::Disconnected)
    );
    assert_eq!(report.outcome(), SweepOutcomeKind::Advanced);
    assert_eq!(report.covered.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn deadline_is_a_pause() {
    let mut factory = EventFactory::new();
    let events = spread(&mut factory, month(), 5_000);
    let relay = ModelRelay::new(Profile::Strfry, events);
    let mut sweep = request(month());
    sweep.deadline = Some(Instant::now() + Duration::from_millis(600));
    let report = fresh_sweep(sweep, &relay, &mut relay.sink()).await;
    assert_eq!(report.end, SweepEnd::DeadlineReached);
    assert_eq!(report.outcome(), SweepOutcomeKind::Advanced);

    // Cut before the first slice completes: answered, nothing new.
    let mut factory = EventFactory::new();
    let relay = ModelRelay::new(Profile::Strfry, spread(&mut factory, month(), 50_000));
    let mut sweep = request(month());
    sweep.deadline = Some(Instant::now() + Duration::from_millis(120));
    let report = fresh_sweep(sweep, &relay, &mut relay.sink()).await;
    assert_eq!(report.end, SweepEnd::DeadlineReached);
    assert_eq!(report.outcome(), SweepOutcomeKind::AnsweredNoProgress);

    // Cut before the relay answered at all: nobody's fault, charge nothing.
    let relay = ModelRelay::new(Profile::Strfry, Vec::new());
    let mut sweep = request(month());
    sweep.deadline = Some(Instant::now() + Duration::from_millis(30));
    let report = fresh_sweep(sweep, &relay, &mut relay.sink()).await;
    assert_eq!(report.end, SweepEnd::DeadlineReached);
    assert_eq!(report.outcome(), SweepOutcomeKind::Unanswered);

    // Likewise a deadline spent waiting out a rate limit.
    let relay = ModelRelay::new(Profile::Wok, Vec::new());
    relay.refuse_next("rate-limited: slow down");
    let mut sweep = request(month());
    sweep.deadline = Some(Instant::now() + Duration::from_millis(500));
    let report = fresh_sweep(sweep, &relay, &mut relay.sink()).await;
    assert_eq!(report.end, SweepEnd::DeadlineReached);
    assert_eq!(report.stats.rate_limited_waits, 1);
    assert_eq!(report.outcome(), SweepOutcomeKind::Unanswered);
}

/// The issue's completion bar: a large group finishes over successive cut
/// attempts, and no attempt refetches what an earlier one covered.
#[tokio::test(start_paused = true)]
async fn large_groups_finish_over_cut_attempts_without_refetching() {
    let mut measurements = HashMap::new();
    for profile in [Profile::Strfry, Profile::Wok] {
        for count in [5_000u64, 50_000] {
            let mut factory = EventFactory::new();
            let range = month();
            let mut events = spread(&mut factory, range, count);
            // A saturated second for each relay's cap.
            let burst = T0 + 20 * DAY + 17;
            let burst_size = match profile {
                Profile::Strfry => 800,
                Profile::Wok => 6_000,
            };
            events.extend((0..burst_size).map(|_| factory.event(GROUP, burst)));
            let mut relay = ModelRelay::new(profile, events.clone());
            relay.latency = Duration::from_millis(200);
            let store = MemoryStore::default();
            let mut sink = relay.sink();
            let mut covered = Vec::new();
            let mut attempts = 0;
            loop {
                attempts += 1;
                assert!(attempts < 1_000, "the sweep must finish");
                let mut sweep = request(range);
                // The old capture's 10 s pass budget.
                sweep.deadline = Some(Instant::now() + Duration::from_secs(10));
                let report =
                    run_sweep(sweep, &relay, &mut sink, &store, &CancellationToken::new()).await;
                covered.extend(report.covered.iter().copied());
                match report.end {
                    SweepEnd::Finished => break,
                    SweepEnd::DeadlineReached => {
                        assert_eq!(report.outcome(), SweepOutcomeKind::Advanced);
                    }
                    other => panic!("unexpected end {other:?}"),
                }
            }
            assert_contiguous(&covered, range);
            assert_admitted_once_in_order(&sink, &events, range);
            let queries = relay.queries();
            measurements.insert(
                (format!("{profile:?}"), count),
                (attempts, queries.len(), covered.len()),
            );
        }
    }
    let mut rows = measurements.into_iter().collect::<Vec<_>>();
    rows.sort();
    for ((profile, count), (attempts, requests, slices)) in rows {
        eprintln!(
            "sweep measurement: {profile} {count} events (+ saturated second): \
             {attempts} attempts of 10 s, {requests} slice REQs, {slices} covered slices"
        );
    }
}

/// A relay whose every request reads until it is interrupted. It then ends
/// after `ends_after`, metering `read` bytes, or never does.
struct HangingRelay {
    /// What [`SweepRelay::interrupt`] answers.
    can_interrupt: bool,
    ends_after: Option<Duration>,
    read: u64,
    /// Events its interrupted slice reply had delivered over a whole wait: a
    /// partial reply when any.
    partial: Vec<Event>,
    interrupted: CancellationToken,
    metered: std::sync::atomic::AtomicU64,
    ended: std::sync::atomic::AtomicU32,
}

impl HangingRelay {
    fn new(can_interrupt: bool, ends_after: Option<Duration>) -> Self {
        Self {
            can_interrupt,
            ends_after,
            read: 4_096,
            partial: Vec::new(),
            interrupted: CancellationToken::new(),
            metered: Default::default(),
            ended: Default::default(),
        }
    }

    async fn read_until_interrupted(&self) {
        self.interrupted.cancelled().await;
        match self.ends_after {
            Some(after) => tokio::time::sleep(after).await,
            None => std::future::pending().await,
        }
        self.metered
            .fetch_add(self.read, std::sync::atomic::Ordering::SeqCst);
        self.ended.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn ended(&self) -> u32 {
        self.ended.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl SweepRelay for HangingRelay {
    fn caps(&self) -> RelayCaps {
        RelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }
    }

    async fn fetch_slice(&self, _query: SliceQuery) -> SliceReply {
        self.read_until_interrupted().await;
        if !self.partial.is_empty() {
            return SliceReply::Partial(self.partial.clone());
        }
        // An empty answer would prove the slice: it must never be used.
        SliceReply::Answered {
            events: Vec::new(),
            received: 0,
            more: false,
        }
    }

    async fn fetch_second(
        &self,
        _route: SweepRoute,
        _second: u64,
        _cap: Option<u32>,
    ) -> SecondReply {
        self.read_until_interrupted().await;
        SecondReply::Complete(Vec::new())
    }

    fn take_fetched_bytes(&self) -> u64 {
        self.metered.swap(0, std::sync::atomic::Ordering::SeqCst)
    }

    fn interrupt(&self) -> bool {
        self.interrupted.cancel();
        self.can_interrupt
    }
}

/// A request the deadline cuts is interrupted and awaited, so its relay
/// meters what it read; its reply is never used.
#[tokio::test(start_paused = true)]
async fn a_cut_request_is_interrupted_and_reports_what_it_read() {
    let relay = HangingRelay::new(true, Some(Duration::from_millis(100)));
    let started = Instant::now();
    let mut sweep = request(month());
    sweep.deadline = Some(started + Duration::from_secs(2));
    let mut sink = RecordingSink::default();
    let report = fresh_sweep(sweep, &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::DeadlineReached);
    assert_eq!(report.outcome(), SweepOutcomeKind::Unanswered);
    assert!(report.covered.is_empty() && sink.slices.is_empty());
    assert_eq!((report.stats.requests, report.stats.answers), (1, 0));
    assert_eq!(relay.ended(), 1, "the request ran to its end");
    assert_eq!(relay.take_fetched_bytes(), relay.read);
    assert_eq!(started.elapsed(), Duration::from_millis(2_100));

    // Cancellation (shutdown, a pass preemption) interrupts it the same way.
    let relay = HangingRelay::new(true, Some(Duration::from_millis(100)));
    let cancel = CancellationToken::new();
    let started = Instant::now();
    let cancelling = {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            cancel.cancel();
        })
    };
    let report = run_sweep(
        request(month()),
        &relay,
        &mut RecordingSink::default(),
        &MemoryStore::default(),
        &cancel,
    )
    .await;
    cancelling.await.unwrap();
    assert_eq!(report.end, SweepEnd::Cancelled);
    assert!(report.covered.is_empty());
    assert_eq!(relay.take_fetched_bytes(), relay.read);
    assert_eq!(started.elapsed(), Duration::from_millis(2_100));
}

/// Runs `sweep` on `relay`, cut ten seconds in by its deadline, or by a
/// cancellation when `cancelled`.
async fn cut_after_ten_seconds(
    mut sweep: SweepRequest,
    relay: &impl SweepRelay,
    sink: &mut RecordingSink,
    store: &MemoryStore,
    cancelled: bool,
) -> SweepReport {
    let at = Instant::now() + Duration::from_secs(10);
    let cancel = CancellationToken::new();
    let run = async {
        if !cancelled {
            sweep.deadline = Some(at);
        }
        run_sweep(sweep, relay, sink, store, &cancel).await
    };
    let cutting = async {
        if cancelled {
            tokio::time::sleep_until(at).await;
            cancel.cancel();
        }
    };
    tokio::join!(run, cutting).0
}

/// A request cut while its events were still arriving after a whole wait: they
/// are kept and the next request is narrower, and the call still ends as what
/// cut it says, which is no answer of the relay's (mdk#5118).
#[tokio::test(start_paused = true)]
async fn a_cut_request_keeps_a_partial_reply_and_narrows() {
    for (cancelled, end, outcome) in [
        (
            false,
            SweepEnd::DeadlineReached,
            SweepOutcomeKind::Unanswered,
        ),
        (true, SweepEnd::Cancelled, SweepOutcomeKind::Cancelled),
    ] {
        let mut relay = HangingRelay::new(true, Some(Duration::from_millis(100)));
        let first_slice = SweepRange {
            since: month().since,
            until: month().since + SweepPolicy::default().initial_delta - 1,
        };
        relay.partial = EventFactory::new().spread(GROUP, first_slice, 3);
        let store = MemoryStore::default();
        let mut sink = RecordingSink::default();
        let report =
            cut_after_ten_seconds(request(month()), &relay, &mut sink, &store, cancelled).await;
        assert_eq!((report.end, report.outcome()), (end, outcome));
        assert_eq!((report.stats.answers, report.stats.partial_replies), (0, 1));
        assert!(report.covered.is_empty() && sink.slices.is_empty());
        assert_eq!(sink.partial.len(), 1);
        assert_eq!(sink.partial[0].1, relay.partial);
        let asked = sink.partial[0].0.until - sink.partial[0].0.since + 1;
        let cursor = store.cursor.lock().unwrap().unwrap();
        assert_eq!(cursor.next_since, month().since);
        assert!(cursor.delta <= asked / 2);
    }
}

/// A relay with a full page for its one second, whose fetch of that second by
/// id brings `events` and runs out of time, on its own or once interrupted. An
/// interruption that comes too late finds it `whole`.
struct PartialSecond {
    events: Vec<Event>,
    until_interrupted: bool,
    whole: bool,
    interrupted: CancellationToken,
}

#[async_trait]
impl SweepRelay for PartialSecond {
    fn caps(&self) -> RelayCaps {
        RelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }
    }

    async fn fetch_slice(&self, _query: SliceQuery) -> SliceReply {
        SliceReply::Answered {
            events: self.events.clone(),
            received: 500,
            more: false,
        }
    }

    async fn fetch_second(
        &self,
        _route: SweepRoute,
        _second: u64,
        _cap: Option<u32>,
    ) -> SecondReply {
        if self.until_interrupted {
            self.interrupted.cancelled().await;
        }
        if self.whole {
            return SecondReply::Complete(self.events.clone());
        }
        SecondReply::Partial(self.events.clone())
    }

    fn interrupt(&self) -> bool {
        self.interrupted.cancel();
        true
    }
}

/// What came of a second that ran out of time is kept and proves nothing. Only
/// one that ran out of its own time is an answer that spends the budget; of a
/// cut one, the full page before it is.
#[tokio::test(start_paused = true)]
async fn a_partial_second_is_kept_and_proves_nothing() {
    let second = SweepRange {
        since: T0,
        until: T0,
    };
    for (cut, whole, end, answers) in [
        (None, false, SweepEnd::PartialReply, 2),
        (Some(false), false, SweepEnd::DeadlineReached, 1),
        (Some(true), false, SweepEnd::Cancelled, 1),
        (Some(true), true, SweepEnd::Cancelled, 1),
    ] {
        let relay = PartialSecond {
            events: EventFactory::new().spread(GROUP, second, 3),
            until_interrupted: cut.is_some(),
            whole,
            interrupted: CancellationToken::new(),
        };
        let store = MemoryStore::default();
        let mut sink = RecordingSink::default();
        let report = cut_after_ten_seconds(
            request(second),
            &relay,
            &mut sink,
            &store,
            cut.unwrap_or_default(),
        )
        .await;
        assert_eq!(report.end, end);
        assert_eq!(
            (report.stats.answers, report.stats.partial_replies),
            (answers, 1),
            "{end:?}"
        );
        assert!(report.covered.is_empty() && sink.slices.is_empty());
        let (range, kept) = &sink.partial[0];
        assert_eq!((sink.partial.len(), *range), (1, second));
        assert_eq!(
            kept.iter().map(|event| event.id).collect::<HashSet<_>>(),
            relay.events.iter().map(|event| event.id).collect()
        );
        assert_eq!(report.cursor.unwrap().next_since, T0, "it stays owed");
    }
}

/// A partial reply narrows by what the older half of it spans, never to
/// nothing.
#[test]
fn a_partial_reply_narrows_by_what_it_carried() {
    let window = |width: u64| SweepRange {
        since: 1_000,
        until: 1_000 + width - 1,
    };
    let at = |seconds: &[u64]| {
        seconds
            .iter()
            .map(|second| EventFactory::new().event([1; 32], *second))
            .collect::<Vec<_>>()
    };
    // Evenly spread over two hundred seconds: half of that is asked for next,
    // whether they lie at the window's end or its start.
    assert_eq!(
        narrowed_width(window(800), &at(&[1_799, 1_699, 1_599])),
        100
    );
    assert_eq!(
        narrowed_width(window(800), &at(&[1_000, 1_100, 1_200])),
        100
    );
    // A burst shows through the scattered events that came after it.
    assert_eq!(
        narrowed_width(window(800), &at(&[1_799, 1_400, 1_040, 1_020, 1_000])),
        40
    );
    // Never less than 1/32 of what was asked, nor more than half.
    assert_eq!(narrowed_width(window(800), &at(&[1_799])), 25);
    assert_eq!(narrowed_width(window(800), &at(&[1_799, 1_000])), 400);
    assert_eq!(narrowed_width(window(1), &at(&[1_000])), 1);
}

/// A reply that took half a wait is not followed by a wider request, which
/// would be cut; an empty one says nothing about the connection.
#[tokio::test(start_paused = true)]
async fn slow_answers_with_events_do_not_widen_the_slice() {
    for (count, widens) in [(30, false), (0, true)] {
        let events = spread(&mut EventFactory::new(), month(), count);
        let mut relay = ModelRelay::new(Profile::Strfry, events);
        relay.latency = SweepPolicy::default().slow_answer;
        let mut sink = relay.sink();
        let report = fresh_sweep(request(month()), &relay, &mut sink).await;
        assert_eq!(report.end, SweepEnd::Finished);
        let queries = relay.queries();
        let width = |query: &SliceQuery| query.until - query.since + 1;
        let widest = queries.iter().map(width).max().unwrap();
        assert_eq!(widest > width(&queries[0]), widens, "{count} events");
    }
}

/// The grace bounds the wait for a relay that does not end its request, and
/// a relay that cannot interrupt has its request dropped at once.
#[tokio::test(start_paused = true)]
async fn a_cut_request_is_dropped_after_the_grace_or_at_once() {
    for (can_interrupt, wait) in [(true, INTERRUPT_GRACE), (false, Duration::ZERO)] {
        let relay = HangingRelay::new(can_interrupt, None);
        let started = Instant::now();
        let mut sweep = request(month());
        sweep.deadline = Some(started + Duration::from_secs(2));
        let report = fresh_sweep(sweep, &relay, &mut RecordingSink::default()).await;
        assert_eq!(report.end, SweepEnd::DeadlineReached);
        assert_eq!(relay.ended(), 0, "the request was dropped");
        assert_eq!(relay.take_fetched_bytes(), 0);
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(2) + wait,
            "can interrupt: {can_interrupt}"
        );
    }
}

#[test]
fn an_inbox_route_asks_for_and_keeps_only_its_recipients_gift_wraps() {
    let recipient = [9; 32];
    let inbox = SweepRoute::Inbox { pubkey: recipient };
    let filter = inbox.slice_filter(T0, T0 + DAY, Some(500));
    let json = serde_json::to_value(&filter).expect("filter json");
    assert_eq!(json["kinds"], serde_json::json!([1059]));
    assert_eq!(json["#p"], serde_json::json!([hex::encode(recipient)]));
    assert_eq!(json["since"], serde_json::json!(T0));
    assert_eq!(json["until"], serde_json::json!(T0 + DAY));
    assert_eq!(json["limit"], serde_json::json!(500));
    let unlimited = serde_json::to_value(inbox.slice_filter(T0, T0 + DAY, None)).unwrap();
    assert!(unlimited.get("limit").is_none());

    let wrap = |kind: u16, recipient: [u8; 32]| {
        Event::new(
            EventId::from_byte_array([kind as u8; 32]),
            Keys::generate().public_key(),
            Timestamp::from_secs(T0),
            NostrKind::from(kind),
            [Tag::parse(["p", &hex::encode(recipient)]).expect("p tag")],
            "",
            Signature::from_byte_array([1; 64]),
        )
    };
    assert!(inbox.matches(&wrap(1059, recipient)));
    assert!(!inbox.matches(&wrap(1059, [8; 32])), "another recipient");
    assert!(!inbox.matches(&wrap(445, recipient)), "another kind");
    assert!(
        !route().matches(&wrap(1059, GROUP)),
        "a group route keeps no gift wrap"
    );
}

#[tokio::test(start_paused = true)]
async fn local_failures_preserve_admitted_and_saved_prefixes() {
    struct FaultStore {
        cursor: Mutex<Option<SweepCursor>>,
        fail_load: Mutex<bool>,
        fail_save: Option<usize>,
        saves: Mutex<usize>,
        operations: Arc<Mutex<Vec<(&'static str, u64)>>>,
    }
    #[async_trait]
    impl SweepCursorStore for FaultStore {
        async fn load(&self) -> Result<Option<SweepCursor>, SweepStoreError> {
            if std::mem::take(&mut *self.fail_load.lock().unwrap()) {
                return Err(SweepStoreError);
            }
            Ok(*self.cursor.lock().unwrap())
        }
        async fn save(&self, cursor: SweepCursor) -> Result<(), SweepStoreError> {
            self.operations
                .lock()
                .unwrap()
                .push(("save", cursor.next_since));
            let mut saves = self.saves.lock().unwrap();
            *saves += 1;
            if self.fail_save == Some(*saves) {
                return Err(SweepStoreError);
            }
            *self.cursor.lock().unwrap() = Some(cursor);
            Ok(())
        }
    }
    struct FaultSink {
        fail_admit: Option<usize>,
        attempts: usize,
        // Caller-owned admission is idempotent across a failed cursor save.
        events: HashSet<EventId>,
        operations: Arc<Mutex<Vec<(&'static str, u64)>>>,
    }
    #[async_trait]
    impl SweepSink for FaultSink {
        async fn admit(
            &mut self,
            slice: CoveredSlice,
            events: Vec<Event>,
        ) -> Result<(), SweepSinkError> {
            self.operations.lock().unwrap().push(("admit", slice.since));
            self.attempts += 1;
            if self.fail_admit == Some(self.attempts) {
                return Err(SweepSinkError);
            }
            self.events.extend(events.into_iter().map(|event| event.id));
            Ok(())
        }
    }

    for fault in [
        "load",
        "first_admit",
        "second_admit",
        "first_save",
        "second_save",
    ] {
        let keys = Keys::generate();
        let events = (0..3)
            .map(|n| {
                EventBuilder::new(NostrKind::MlsGroupMessage, format!("history-{n}"))
                    .tags([Tag::custom("h", [hex::encode(GROUP)])])
                    .custom_created_at(Timestamp::from_secs(T0 + n))
                    .finalize(&keys)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let wanted = events.iter().map(|event| event.id).collect::<HashSet<_>>();
        let relay = ModelRelay::new(Profile::Strfry, events);
        let operations = Arc::new(Mutex::new(Vec::new()));
        let initial = SweepCursor {
            next_since: T0,
            delta: 1,
            observed_cap: None,
        };
        let store = FaultStore {
            cursor: Mutex::new(Some(initial)),
            fail_load: Mutex::new(fault == "load"),
            fail_save: match fault {
                "first_save" => Some(1),
                "second_save" => Some(2),
                _ => None,
            },
            saves: Mutex::new(0),
            operations: operations.clone(),
        };
        let mut sink = FaultSink {
            fail_admit: match fault {
                "first_admit" => Some(1),
                "second_admit" => Some(2),
                _ => None,
            },
            attempts: 0,
            events: HashSet::new(),
            operations: operations.clone(),
        };
        let mut sweep = request(SweepRange {
            since: T0,
            until: T0 + 2,
        });
        sweep.policy.initial_delta = 1;
        sweep.policy.max_delta = 1;
        let report = run_sweep(sweep, &relay, &mut sink, &store, &CancellationToken::new()).await;
        let (end, admitted, saved, expected_operations) = match fault {
            "load" => (SweepEnd::StoreFailed, 0, T0, vec![]),
            "first_admit" => (SweepEnd::SinkFailed, 0, T0, vec![("admit", T0)]),
            "second_admit" => (
                SweepEnd::SinkFailed,
                1,
                T0 + 1,
                vec![("admit", T0), ("save", T0 + 1), ("admit", T0 + 1)],
            ),
            "first_save" => (
                SweepEnd::StoreFailed,
                1,
                T0,
                vec![("admit", T0), ("save", T0 + 1)],
            ),
            "second_save" => (
                SweepEnd::StoreFailed,
                2,
                T0 + 1,
                vec![
                    ("admit", T0),
                    ("save", T0 + 1),
                    ("admit", T0 + 1),
                    ("save", T0 + 2),
                ],
            ),
            _ => unreachable!(),
        };
        assert_eq!(report.end, end, "{fault}");
        assert_eq!(report.outcome(), SweepOutcomeKind::LocalFailure, "{fault}");
        assert_eq!(report.covered.len(), admitted, "{fault}");
        assert_eq!(report.stats.events, admitted as u64);
        assert_eq!(*operations.lock().unwrap(), expected_operations, "{fault}");
        assert_eq!(
            store.cursor.lock().unwrap().unwrap().next_since,
            saved,
            "{fault}"
        );
        if fault == "load" {
            assert_eq!(report.cursor, None);
            assert_eq!(report.stats.requests, 0);
            assert!(relay.queries().is_empty());
        } else {
            // This is the admitted in-memory position, not a claim that a
            // failed save committed it to the caller's durable cursor.
            assert_eq!(report.cursor.unwrap().next_since, T0 + admitted as u64);
        }

        let queries_before = relay.queries().len();
        let again = run_sweep(sweep, &relay, &mut sink, &store, &CancellationToken::new()).await;
        assert_eq!(again.end, SweepEnd::Finished, "{fault}");
        assert_eq!(relay.queries()[queries_before].since, saved, "{fault}");
        assert_eq!(sink.events, wanted, "{fault}");
        assert_eq!(store.cursor.lock().unwrap().unwrap().next_since, T0 + 3);
    }
}

#[tokio::test(start_paused = true)]
async fn only_eligible_returned_events_reach_the_sweep_sink() {
    let keys = Keys::generate();
    let event = |kind: u16, group: [u8; 32], at: u64, content: &str| {
        EventBuilder::new(NostrKind::from(kind), content)
            .tags([Tag::custom("h", [hex::encode(group)])])
            .custom_created_at(Timestamp::from_secs(at))
            .finalize(&keys)
            .unwrap()
    };
    let range = SweepRange {
        since: T0,
        until: T0 + 2,
    };
    let first = event(445, GROUP, T0, "first");
    let last = event(445, GROUP, T0 + 2, "last");
    let mut ties = [
        event(445, GROUP, T0 + 1, "tie a"),
        event(445, GROUP, T0 + 1, "tie b"),
    ];
    ties.sort_by_key(|event| event.id);
    let expected = [
        first.clone(),
        ties[0].clone(),
        ties[1].clone(),
        last.clone(),
    ];
    let incoming = vec![
        last,
        ties[1].clone(),
        event(445, OTHER_GROUP, T0, "wrong group"),
        event(1, GROUP, T0, "wrong kind"),
        event(445, GROUP, T0 - 1, "too early"),
        event(445, GROUP, T0 + 3, "too late"),
        ties[0].clone(),
        first,
    ];
    let relay = ModelRelay::new(Profile::Strfry, Vec::new());
    relay
        .script
        .lock()
        .unwrap()
        .push_back(SliceReply::Answered {
            events: incoming,
            received: 11,
            more: false,
        });
    let mut sink = RecordingSink::default();
    let report = fresh_sweep(request(range), &relay, &mut sink).await;
    assert_eq!(report.end, SweepEnd::Finished);
    assert_eq!(sink.events, expected);
    assert_eq!(
        report.covered,
        [CoveredSlice {
            since: T0,
            until: T0 + 2,
            proof: SliceProof::BelowCap {
                received: 11,
                cap: 500
            },
            events: 4
        }]
    );
    assert_eq!(sink.slices, report.covered);
}

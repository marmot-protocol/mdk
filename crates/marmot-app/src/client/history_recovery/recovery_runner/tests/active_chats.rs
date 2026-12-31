//! Many chats that catch up at the same time (mdk#5119).

use super::comparison::spread;
use super::*;

/// The group routes 1 to `count` on one relay without NIP-77. Each owes an old
/// day, `[floor, floor + DAY - 1]`, and the last 12 hours before the tail.
struct TwoGaps {
    account: Account,
    clock: Clock,
    routes: Vec<Route>,
    t0: u64,
    floor: u64,
}

impl TwoGaps {
    fn new(count: u8) -> Self {
        let (account, clock, t0) = timed_account();
        let gaps = Self {
            account,
            clock,
            routes: (1..=count).map(group).collect(),
            t0,
            floor: t0 - 20 * DAY,
        };
        for route in &gaps.routes {
            gaps.account
                .live_boundary(route, RELAY, gaps.floor + DAY, gaps.recent() - 1);
        }
        gaps
    }

    fn recent(&self) -> u64 {
        self.t0 - DAY / 2
    }

    fn host(&self, relay: &Arc<ModelRelay>) -> Arc<TestHost> {
        let routes: Vec<&Route> = self.routes.iter().collect();
        self.account
            .live_route_host(&self.clock, &routes, relay, self.floor, self.t0)
    }

    fn debt(&self, route: &Route) -> Vec<RecoveryCoverageRange> {
        self.account.debt(route, RELAY, self.t0 - 1)
    }
}

fn windows(relay: &ModelRelay) -> Vec<(u64, u64, usize)> {
    relay
        .batch_queries()
        .iter()
        .map(|query| (query.since, query.until, query.nostr_group_ids.len()))
        .collect()
}

fn assert_route_bytes(account: &Account, route: &Route, now: u64, expected: u64) {
    let paused_at = |max_bytes: u64| {
        let mut unit = test_policy().unit;
        unit.max_route_attempts_per_hour = u64::MAX;
        unit.max_route_event_bytes_per_hour = max_bytes;
        account
            .schedule(route, &unit, now)
            .paused_until_seconds
            .is_some()
    };
    if expected > 0 {
        assert!(
            paused_at(expected),
            "route charged fewer than {expected} bytes"
        );
    }
    assert!(
        !paused_at(expected + 1),
        "route charged more than {expected} bytes"
    );
}

#[test]
fn a_batch_window_starts_at_the_oldest_gap_and_ends_with_its_routes() {
    let next = |heads: &[(u64, u64, u64)]| {
        let heads: Vec<_> = heads
            .iter()
            .map(|&(since, until, delta)| (range(since, until), delta))
            .collect();
        quantum::next_batch_window(&heads).map(|window| (window.since, window.until))
    };
    assert_eq!(next(&[]), None);
    assert_eq!(next(&[(10, 500, 100)]), Some((10, 109)));
    // As far as the routes that start in it owe, and as wide as the narrowest
    // in the window takes.
    assert_eq!(next(&[(10, 40, 100), (30, 60, 100)]), Some((10, 60)));
    assert_eq!(next(&[(10, 40, 100), (30, 60, 25)]), Some((10, 34)));
    // A route that starts later waits for its own window without shrinking
    // an earlier one.
    assert_eq!(next(&[(10, 40, 100), (900, 999, 100)]), Some((10, 40)));
    assert_eq!(next(&[(10, 500, 100), (900, 999, 2)]), Some((10, 109)));
    assert_eq!(next(&[(10, 500, 100), (30, 60, 5)]), Some((10, 29)));
    assert_eq!(
        next(&[(10, 15, 100), (30, 500, 50), (30, 500, 5)]),
        Some((10, 15))
    );
    assert_eq!(next(&[(10, 40, 0)]), Some((10, 10)));
    assert_eq!(
        next(&[(u64::MAX - 1, u64::MAX, 100)]),
        Some((u64::MAX - 1, u64::MAX))
    );
}

/// The recent messages of chats that also owe an old gap come in the same
/// quantum: they do not wait until every other chat had its turn.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn a_batch_goes_on_from_an_old_empty_gap_to_the_recent_one() {
    let gaps = TwoGaps::new(3);
    let events: Vec<_> = (1..=3)
        .map(|byte| event([byte; 32], gaps.t0 - HOUR))
        .collect();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(events)
        .with_group_batching()
        .checking(&gaps.account)
        .build();
    let host = gaps.host(&relay);
    let policy = RecoveryRunnerPolicy {
        sweep: SweepPolicy {
            min_request_interval: Duration::from_millis(100),
            ..test_policy().sweep
        },
        ..test_policy()
    };
    let (mut runner, _handle) = runner(&host, policy);

    let started = tokio::time::Instant::now();
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(
        windows(&relay),
        [
            (gaps.floor, gaps.floor + DAY - 1, 3),
            (gaps.recent(), gaps.t0 - 1, 3)
        ]
    );
    assert!(started.elapsed() >= policy.sweep.min_request_interval);
    assert!(gaps.routes.iter().all(|route| gaps.debt(route).is_empty()));
    assert_eq!(
        gaps.account.usage(gaps.clock.now()).attempts,
        3,
        "one attempt per chat, however many requests"
    );
    idle(runner.step().await);
    assert_eq!(gaps.account.admitted_events(), 3);
}

/// An empty gap widens as it goes, so weeks of it take a few requests of one
/// quantum.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn weeks_without_messages_take_one_batch() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - 28 * DAY;
    let routes = [1, 2].map(group);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_group_batching()
        .build();
    let host = account.live_route_host(&clock, &routes.each_ref(), &relay, floor, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    let days: Vec<_> = windows(&relay)
        .iter()
        .map(|(since, until, _)| (until - since + 1) / DAY)
        .collect();
    assert_eq!(days, [1, 2, 4, 8, 13]);
    for route in &routes {
        assert!(account.debt(route, RELAY, t0 - 1).is_empty());
    }
}

/// A later request names only the chats that owe its window: the others are
/// asked for nothing and take nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_asks_only_the_routes_that_owe_its_next_window() {
    let gaps = TwoGaps::new(3);
    let done = &gaps.routes[0];
    gaps.account
        .live_boundary(done, RELAY, gaps.recent(), gaps.t0 - 1);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(
            (1..=3)
                .map(|byte| event([byte; 32], gaps.t0 - HOUR))
                .collect(),
        )
        .with_group_batching()
        .build();
    let host = gaps.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    ran(runner.step().await);
    let asked = relay.batch_queries();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].nostr_group_ids.len(), 3);
    let mut named = asked[1].nostr_group_ids.clone();
    named.sort_unstable();
    assert_eq!(named, [[2; 32], [3; 32]]);
    assert!(gaps.routes.iter().all(|route| gaps.debt(route).is_empty()));
    idle(runner.step().await);
    assert_eq!(gaps.account.admitted_events(), 2);
}

/// What a quantum holds until it settles stays about one page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_settles_once_it_holds_a_page() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - 20 * 60;
    let routes = [1, 2].map(group);
    let relay = ModelRelay::new(RELAY, caps(8, false))
        .with_events(
            (0..20)
                .map(|minute| event([1; 32], floor + minute * 60))
                .collect(),
        )
        .with_group_batching()
        .build();
    let host = account.live_route_host(&clock, &routes.each_ref(), &relay, floor, t0);
    let mut policy = test_policy();
    policy.sweep.initial_delta = 60;
    policy.sweep.max_delta = 60;
    let (mut runner, _handle) = runner(&host, policy);

    ran(runner.step().await);
    assert_eq!(relay.batch_queries().len(), 8);
    assert_eq!(
        account.debt(&routes[1], RELAY, t0 - 1),
        [range(floor + 8 * 60, t0 - 1)]
    );
}

/// A chat with a narrow stored width and only a later gap left does not hold
/// another chat's older gap to its narrow width.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_narrow_peer_with_a_later_gap_does_not_slow_an_earlier_gap() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - 20 * DAY;
    let (narrow, wide) = (group(1), group(2));
    // Both start at `floor` so the batch begins with a 2 s shared request;
    // after that `narrow` owes only the last 4 s while `wide` still owes 6 h.
    account
        .app
        .record_recovery_unit_slicing(&narrow, RELAY, 2, None)
        .unwrap();
    account.live_boundary(&narrow, RELAY, floor + 2, t0 - 5);
    account.live_boundary(&wide, RELAY, floor + 6 * HOUR, t0 - 1);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_group_batching()
        .build();
    let host = account.live_route_host(&clock, &[&narrow, &wide], &relay, floor, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(
        windows(&relay),
        [
            (floor, floor + 1, 2),
            (floor + 2, floor + 6 * HOUR - 1, 1),
            (t0 - 4, t0 - 1, 1),
        ]
    );
    assert!(account.debt(&narrow, RELAY, t0 - 1).is_empty());
    assert!(account.debt(&wide, RELAY, t0 - 1).is_empty());
}

/// A chat that finished in an earlier window is never charged wire bytes from
/// later requests that do not name it, whether a later reply carries only
/// already-covered events or events matching none of the requested chats.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_completed_route_is_not_charged_for_later_requests() {
    // Window 2 returns only an already-covered event on `covered_dup`
    // (filtered out before staging). Its bytes belong to `covered_dup`, not
    // `done` which finished in Window 1.
    {
        let gaps = TwoGaps::new(3);
        let (done, covered_dup, quiet_peer) = (&gaps.routes[0], &gaps.routes[1], &gaps.routes[2]);
        gaps.account
            .live_boundary(done, RELAY, gaps.recent(), gaps.t0 - 1);
        gaps.account
            .live_boundary(covered_dup, RELAY, gaps.recent() + HOUR, gaps.t0 - HOUR - 1);
        let done_event = event([1; 32], gaps.floor + HOUR);
        let dup_event = event([2; 32], gaps.recent() + 2 * HOUR);
        let done_bytes = done_event.as_json().len() as u64;
        let dup_bytes = dup_event.as_json().len() as u64;
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events(vec![done_event, dup_event])
            .with_group_batching()
            .build();
        let host = gaps.host(&relay);
        let (mut runner, _handle) = runner(&host, test_policy());

        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert_eq!(relay.batch_queries().len(), 2);
        assert!(!relay.batch_queries()[1].nostr_group_ids.contains(&[1; 32]));
        let now = gaps.clock.now();
        assert_eq!(gaps.account.usage(now).event_bytes, done_bytes + dup_bytes);
        assert_route_bytes(&gaps.account, done, now, done_bytes);
        assert_route_bytes(&gaps.account, covered_dup, now, dup_bytes);
        assert_route_bytes(&gaps.account, quiet_peer, now, 0);
    }

    // Window 2 returns only an unrelated event matching neither requested chat.
    // Its bytes split across the two requested chats, leaving `done`'s Window 1
    // charge untouched.
    {
        let gaps = TwoGaps::new(3);
        let (done, peer_a, peer_b) = (&gaps.routes[0], &gaps.routes[1], &gaps.routes[2]);
        gaps.account
            .live_boundary(done, RELAY, gaps.recent(), gaps.t0 - 1);
        let done_event = event([1; 32], gaps.floor + HOUR);
        let unrelated = event([99; 32], gaps.t0 - HOUR);
        let done_bytes = done_event.as_json().len() as u64;
        let extra_bytes = unrelated.as_json().len() as u64;
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events(vec![done_event])
            .with_extra_batch_events(vec![unrelated])
            .with_group_batching()
            .build();
        let host = gaps.host(&relay);
        let (mut runner, _handle) = runner(&host, test_policy());

        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert_eq!(relay.batch_queries().len(), 2);
        assert!(!relay.batch_queries()[1].nostr_group_ids.contains(&[1; 32]));
        let now = gaps.clock.now();
        assert_eq!(
            gaps.account.usage(now).event_bytes,
            done_bytes + 2 * extra_bytes
        );
        assert_route_bytes(&gaps.account, done, now, done_bytes + extra_bytes);
        assert_route_bytes(&gaps.account, peer_a, now, extra_bytes - extra_bytes / 2);
        assert_route_bytes(&gaps.account, peer_b, now, extra_bytes / 2);
    }
}

/// A later request that proves nothing ends the batch. What was proven before
/// it stays, and it strikes no chat.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn a_later_request_that_fails_takes_nothing_back() {
    enum Fault {
        /// Chat 1 has more in the recent window than the relay returns.
        Saturated,
        Partial,
        Closed,
        RateLimited,
        Silent,
    }
    for fault in [
        Fault::Saturated,
        Fault::Partial,
        Fault::Closed,
        Fault::RateLimited,
        Fault::Silent,
    ] {
        let gaps = TwoGaps::new(3);
        let old = event([2; 32], gaps.floor + HOUR);
        let old_bytes = old.as_json().len() as u64;
        let recent = spread([1; 32], gaps.recent(), gaps.t0, 30);
        let relay = ModelRelay::new(RELAY, caps(20, false))
            .with_events(std::iter::once(old).chain(recent).collect())
            .with_group_batching();
        let relay = match fault {
            Fault::Saturated => relay.build(),
            Fault::Partial => relay.carrying(12).build(),
            Fault::Closed => relay
                .closing_batch_requests(1..2, "unsupported: multi-#h filter")
                .build(),
            Fault::RateLimited => relay.rate_limiting_requests(1..2).build(),
            // It read more than a slow chat's worth before the cut, for
            // nobody knows which chat.
            Fault::Silent => {
                let relay = relay.interruptible(3_000).build();
                relay.gate.hold_from(1);
                relay
            }
        };
        let host = gaps.host(&relay);
        // What chat 1 gets of the recent window would make it a slow chat.
        let mut policy = test_policy();
        policy.slow_route_low_yield_bytes = 2_000;
        policy.slow_route_low_yield_max_new_seconds = u64::MAX;
        let (mut runner, _handle) = runner(&host, policy);

        let started = tokio::time::Instant::now();
        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        let took = started.elapsed();
        assert_eq!(relay.batch_queries().len(), 2);
        for route in &gaps.routes {
            assert_eq!(gaps.debt(route), [range(gaps.recent(), gaps.t0 - 1)]);
            assert_eq!(gaps.account.unit(route, RELAY).no_progress, 0);
            let schedule = gaps.account.schedule(route, &policy.unit, gaps.clock.now());
            assert_eq!(schedule.pacing.slow_streak, 0);
        }
        let kept = gaps.account.staged_events(&gaps.routes[0]);
        let width = gaps
            .account
            .unit(&gaps.routes[2], RELAY)
            .slice_width_seconds
            .unwrap();
        match fault {
            Fault::Saturated => {
                assert_eq!(kept, 0);
                ran(runner.step().await);
                let next = relay.batch_queries();
                assert!(
                    next[2..]
                        .iter()
                        .all(|query| !query.nostr_group_ids.contains(&[1; 32])),
                    "the chat that filled the page is asked alone"
                );
            }
            Fault::Partial => {
                assert_eq!(kept, 12);
                assert!(width <= DAY / 4, "the next window is narrower: {width}");
            }
            Fault::Closed => {
                assert_eq!(kept, 0);
                ran(runner.step().await);
                assert_eq!(
                    relay.batch_queries().len(),
                    2,
                    "multi-chat non-blocked CLOSED suppresses relay batching"
                );
                assert!(!relay.queries().is_empty());
            }
            Fault::RateLimited => assert!(took >= policy.sweep.rate_limit_backoff),
            Fault::Silent => {
                assert_eq!(took, policy.quantum);
                assert_eq!(
                    gaps.account.usage(gaps.clock.now()).event_bytes,
                    old_bytes + 3_000
                );
            }
        }
    }
}

/// A later `CLOSED` on a single-chat window or with `blocked:` ends the
/// batch without suppressing multi-`#h` batching on the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_closed_for_one_chat_or_blocked_keeps_relay_batching() {
    for (single_chat, reason) in [
        (false, "blocked: too many concurrent subscriptions"),
        (true, "unsupported: filter"),
    ] {
        let gaps = TwoGaps::new(3);
        if single_chat {
            for route in &gaps.routes[..2] {
                gaps.account
                    .live_boundary(route, RELAY, gaps.recent(), gaps.t0 - 1);
            }
        }
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .closing_batch_requests(1..2, reason)
            .with_group_batching()
            .build();
        let host = gaps.host(&relay);
        let (mut runner, _handle) = runner(&host, test_policy());

        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert_eq!(relay.batch_queries().len(), 2);
        assert_eq!(
            relay.batch_queries()[1].nostr_group_ids.len(),
            if single_chat { 1 } else { 3 }
        );
        if single_chat {
            gaps.clock.advance(60);
            let t1 = gaps.clock.now();
            for route in &gaps.routes {
                host.tails.stand(route, RELAY, t1);
            }
        }
        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert_eq!(relay.batch_queries().len(), 3);
        assert!(relay.queries().is_empty());
    }
}

/// An event no subscription routes yet keeps its own window owed. The gap the
/// batch proved before it stays covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrouted_event_of_a_later_window_takes_nothing_back() {
    let gaps = TwoGaps::new(2);
    let events: Vec<_> = (1..=2)
        .map(|byte| event([byte; 32], gaps.t0 - HOUR))
        .collect();
    let lagging = events[1].id.to_bytes().to_vec();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(events)
        .with_group_batching()
        .build();
    let host = gaps.host(&relay);
    host.unrouted.lock().unwrap().insert(lagging);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(relay.batch_queries().len(), 2);
    assert!(gaps.debt(&gaps.routes[0]).is_empty());
    assert_eq!(
        gaps.debt(&gaps.routes[1]),
        [range(gaps.recent(), gaps.t0 - 1)]
    );
}

/// A relay that publishes no limit shows it in a later reply. The chats keep
/// it, so their next request can be proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_reply_teaches_the_relays_limit() {
    let gaps = TwoGaps::new(2);
    let mut relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(spread([1; 32], gaps.recent(), gaps.t0, 30))
        .with_group_batching();
    relay.published = None;
    relay.cap = 20;
    let relay = relay.build();
    let host = gaps.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(relay.batch_queries().len(), 2);
    for route in &gaps.routes {
        assert_eq!(gaps.account.unit(route, RELAY).observed_cap, Some(20));
    }
}

/// A chat whose event of the first window routes nowhere yet stages nothing,
/// so the batch goes on without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrouted_event_of_the_first_window_ends_its_own_chat() {
    let gaps = TwoGaps::new(2);
    let lagging = event([2; 32], gaps.floor + HOUR);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![lagging.clone(), event([1; 32], gaps.t0 - HOUR)])
        .with_group_batching()
        .build();
    let host = gaps.host(&relay);
    host.unrouted
        .lock()
        .unwrap()
        .insert(lagging.id.to_bytes().to_vec());
    let (mut runner, _handle) = runner(&host, test_policy());

    ran(runner.step().await);
    let queries = relay.batch_queries();
    assert_eq!(queries.len(), 2);
    assert_eq!(queries[1].nostr_group_ids, [[1; 32]]);
    assert!(gaps.debt(&gaps.routes[0]).is_empty());
    assert_eq!(gaps.debt(&gaps.routes[1]).len(), 2);
}

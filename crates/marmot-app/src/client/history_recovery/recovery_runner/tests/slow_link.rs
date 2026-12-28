//! Relays whose connection carries less than a reply before the request runs
//! out of time (mdk#5118): what arrived is kept and proves nothing, the next
//! request is smaller, and the relay is not held as unreachable.

use super::comparison::{ids, spread};
use super::*;

/// Step to the end of the debt, restarting the runner after every step. Asking
/// for less is never counted against a unit, its route or the relay.
async fn recover_restarting(
    account: &Account,
    clock: &Clock,
    host: &Arc<TestHost>,
    routes: &[Route],
    until: u64,
) {
    let policy = test_policy();
    for _ in 0..200 {
        let (mut runner, _handle) = runner(host, policy);
        match runner.step().await {
            Step::Ran(summary) => assert_ne!(summary.outcome, Outcome::NoProgress),
            Step::Raced => {}
            Step::Idle { next_due } => {
                if routes
                    .iter()
                    .all(|route| account.debt(route, RELAY, until).is_empty())
                {
                    return;
                }
                clock.advance_to(next_due.expect("the debt waits for a retry"));
            }
            Step::Stopped => panic!("the runner stopped"),
        }
        assert_eq!(account.health(RELAY).unreachable_streak, 0);
        for route in routes {
            if let Some(unit) = account.app.recovery_unit(route, RELAY).unwrap() {
                assert_eq!(
                    (unit.state, unit.no_progress),
                    (RecoveryUnitState::Active, 0)
                );
            }
            // Slow routes wait out a backoff; none of these may.
            let schedule = account.schedule(route, &policy.unit, clock.now());
            assert_eq!(schedule.pacing.next_attempt_at_seconds, 0);
        }
    }
    panic!("the debt was never repaid");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_slice_is_kept_proves_nothing_and_narrows_the_next_after_a_restart() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    let events = spread([1; 32], floor, t0, 64);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(events.clone())
        .carrying(8)
        .checking(&account)
        .build();
    let host = account.live_host(&clock, &route, &relay, floor, t0);

    let first = {
        let (mut runner, _handle) = runner(&host, test_policy());
        ran(runner.step().await)
    };
    assert_eq!(first.outcome, Outcome::Narrowed);
    let schedule = account.schedule(&route, &test_policy().unit, clock.now());
    assert_eq!(schedule.pacing.slow_streak, 0, "the connection was slow");
    assert_eq!(
        account.debt(&route, RELAY, t0 - 1),
        [range(floor, t0 - 1)],
        "a partial reply proved something"
    );
    assert_eq!(
        account.staged_events(&route) + account.admitted_events(),
        8,
        "what arrived was dropped"
    );
    let asked = relay.queries()[0];
    let width = account.unit(&route, RELAY).slice_width_seconds.unwrap();
    assert!(width <= (asked.until - asked.since).div_ceil(2));

    recover_restarting(
        &account,
        &clock,
        &host,
        std::slice::from_ref(&route),
        t0 - 1,
    )
    .await;
    let next = relay.queries()[1];
    assert!(
        next.until - next.since < width,
        "the next request is smaller"
    );
    assert_eq!(account.admitted_events(), 64);
    assert!(relay.refetches().is_empty());
}

/// A split at the only event's time may leave the next request almost as wide.
/// Once the quantum cuts it there, only one at most half as wide is no strike:
/// a relay that always returns one event could go on second by second.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn only_a_request_half_as_wide_counts_as_narrowed() {
    for (at, outcome, no_progress) in [
        (DAY / 2, Outcome::Narrowed, 0),
        (DAY / 2 + 1, Outcome::NoProgress, 1),
    ] {
        let (account, clock, t0, route) = group_account();
        let floor = t0 - 2 * DAY;
        let unknown = RelayCaps {
            max_limit: None,
            negentropy: false,
        };
        let relay = ModelRelay::new(RELAY, unknown)
            .with_events(vec![event([1; 32], floor + at)])
            .with_latency(Duration::from_secs(6))
            .build();
        let host = account.live_host(&clock, &route, &relay, floor, t0);
        let (mut runner, _handle) = runner(&host, test_policy());

        let summary = ran(runner.step().await);
        let asked = relay.queries()[0];
        assert_eq!(asked.until - asked.since + 1, DAY);
        assert_eq!(summary.outcome, outcome, "event at {at}");
        let unit = account.unit(&route, RELAY);
        assert_eq!(unit.slice_width_seconds, Some(at));
        assert_eq!(unit.no_progress, no_progress);
    }
}

/// A request for one second cannot get narrower, however wide the unit's next
/// slice may be: a sweep's answer that is cut there counts at once, and so does
/// a comparison's that brought nothing the account had not seen, also before
/// the unit has a stored width.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_request_for_one_second_never_counts_as_narrowed() {
    for negentropy in [false, true] {
        let (account, clock, t0, route) = group_account();
        let floor = t0 - 1;
        let held = event([1; 32], floor);
        account.hold(&route, std::slice::from_ref(&held));
        let missing = (0..20).map(|_| event([1; 32], floor)).collect::<Vec<_>>();
        if negentropy {
            // Seen, yet not in the inventory a comparison starts from.
            let seen = missing.iter().map(|event| event.id.to_hex()).collect();
            record_seen(&account.app, "runner", seen);
        }
        let relay = ModelRelay::new(RELAY, caps(500, negentropy))
            .with_events(std::iter::once(held).chain(missing).collect())
            .carrying(8)
            .build();
        let host = account.live_host(&clock, &route, &relay, floor, t0);
        if negentropy {
            account.rechecked(&route, RELAY, t0);
        }
        let (mut runner, _handle) = runner(&host, test_policy());

        let summary = ran(runner.step().await);
        assert_eq!(relay.comparisons().is_empty(), !negentropy);
        assert_eq!(summary.outcome, Outcome::NoProgress, "{negentropy}");
        let unit = account.unit(&route, RELAY);
        assert_eq!(unit.no_progress, 1);
    }
}

/// A comparison of one second names fewer events each time some came, so a
/// connection that carries one at a time still brings them all: more partial
/// replies than a unit's strikes and timed probes together allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_second_of_missing_events_comes_a_few_at_a_time() {
    let unit = test_policy().unit;
    let allowed = unit.break_after_no_progress + unit.max_broken_probes;
    let (account, clock, t0, route) = group_account();
    let floor = t0 - 1;
    let held = event([1; 32], floor);
    account.hold(&route, std::slice::from_ref(&held));
    let missing = (0..allowed + 4)
        .map(|_| event([1; 32], floor))
        .collect::<Vec<_>>();
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(std::iter::once(held).chain(missing.clone()).collect())
        .carrying(1)
        .build();
    let host = account.live_host(&clock, &route, &relay, floor, t0);
    account.rechecked(&route, RELAY, t0);

    recover_restarting(&account, &clock, &host, std::slice::from_ref(&route), floor).await;
    let delivered = relay.delivered.lock().unwrap().clone();
    assert_eq!(delivered.len(), missing.len(), "an event was fetched twice");
    assert_eq!(
        delivered.into_iter().collect::<BTreeSet<_>>(),
        ids(&missing)
    );
    assert!(relay.queries().is_empty(), "the unit stopped comparing");
}

/// The quantum's own end may cut that fetch too. The comparison before it is an
/// answer, but the events it brought are the step.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn a_fetch_the_quantum_cuts_at_one_second_is_no_strike() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - 1;
    let held = event([1; 32], floor);
    account.hold(&route, std::slice::from_ref(&held));
    let missing = (0..20).map(|_| event([1; 32], floor));
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(std::iter::once(held).chain(missing).collect())
        .comparing_slower_by(Duration::from_secs(6))
        .carrying(8)
        .sending_when_cut()
        .build();
    relay.gate.hold_from(1);
    let host = account.live_host(&clock, &route, &relay, floor, t0);
    account.rechecked(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Narrowed);
    assert_eq!(account.staged_events(&route) + account.admitted_events(), 8);
    assert_eq!(account.unit(&route, RELAY).no_progress, 0);
    let schedule = account.schedule(&route, &test_policy().unit, clock.now());
    assert_eq!(schedule.pacing.slow_streak, 0, "the connection was slow");
}

/// A partial reply the quantum's own end cuts, after the relay limited the
/// rate twice: the relay was sending, so it is not held for a rate limit. The
/// unit gets a strike only at one second, which cannot get narrower: asked for
/// again at once, it would be cut in the same way for ever.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn a_partial_reply_the_quantum_cuts_is_the_relays_answer() {
    for (span, outcome, strikes) in [(DAY, Outcome::Narrowed, 0), (1, Outcome::NoProgress, 1)] {
        let (account, clock, t0, route) = group_account();
        let floor = t0 - span;
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events((0..20).map(|_| event([1; 32], floor)).collect())
            .rate_limiting_requests(0..2)
            .carrying(8)
            .sending_when_cut()
            .build();
        relay.gate.hold_from(2);
        let host = account.live_host(&clock, &route, &relay, floor, t0);
        let (mut runner, _handle) = runner(&host, test_policy());

        assert_eq!(ran(runner.step().await).outcome, outcome);
        assert_eq!(relay.requests(), 3);
        assert_eq!(account.staged_events(&route) + account.admitted_events(), 8);
        assert_eq!(account.unit(&route, RELAY).no_progress, strikes);
        assert!(account.health(RELAY).cooldown.is_none());
    }
}

/// The same for one request over several groups: each route keeps its own
/// events, none is proven, and each asks for less next time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_batch_is_kept_per_route_and_proves_none() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - DAY;
    let routes = [1, 2, 3].map(group);
    let events = [1, 2]
        .into_iter()
        .flat_map(|byte| spread([byte; 32], floor, t0, 32))
        .collect::<Vec<_>>();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(events)
        .with_group_batching()
        .carrying(8)
        .checking(&account)
        .build();
    let host = account.live_route_host(&clock, &routes.each_ref(), &relay, floor, t0);

    let first = {
        let (mut runner, _handle) = runner(&host, test_policy());
        ran(runner.step().await)
    };
    assert_eq!(first.outcome, Outcome::Narrowed);
    assert_eq!((relay.requests(), relay.batch_queries().len()), (1, 1));
    for route in &routes {
        assert_eq!(account.debt(route, RELAY, t0 - 1), [range(floor, t0 - 1)]);
        let width = account.unit(route, RELAY).slice_width_seconds.unwrap();
        assert!(width <= DAY / 2, "{route:?} stayed {width} s wide");
    }
    let kept = routes[..2]
        .iter()
        .map(|route| account.staged_events(route))
        .sum::<u64>();
    assert_eq!(kept + account.admitted_events(), 8);

    recover_restarting(&account, &clock, &host, &routes, t0 - 1).await;
    assert_eq!(account.admitted_events(), 64);
    assert!(relay.refetches().is_empty());
}

/// The same for a fetch by id: the comparison that follows asks only for what
/// is still missing, over a narrower window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_fetch_by_id_is_kept_and_never_fetched_again() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    let held = spread([1; 32], floor, t0, 40);
    let missing = spread([1; 32], floor, t0, 64);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().chain(&missing).cloned().collect())
        .carrying(8)
        .build();
    let host = account.live_host(&clock, &route, &relay, floor, t0);
    account.rechecked(&route, RELAY, t0);

    let first = {
        let (mut runner, _handle) = runner(&host, test_policy());
        ran(runner.step().await)
    };
    assert_eq!(first.outcome, Outcome::Narrowed);
    assert_eq!(account.debt(&route, RELAY, t0 - 1), [range(floor, t0 - 1)]);
    assert_eq!(relay.fetched_ids().len(), 64);
    assert_eq!(account.staged_events(&route) + account.admitted_events(), 8);

    recover_restarting(
        &account,
        &clock,
        &host,
        std::slice::from_ref(&route),
        t0 - 1,
    )
    .await;
    let windows = relay.comparisons();
    assert!(windows[1].until - windows[1].since < DAY / 2, "{windows:?}");
    assert!(relay.queries().is_empty(), "the unit stopped comparing");
    let delivered = relay.delivered.lock().unwrap().clone();
    assert_eq!(delivered.len(), 64, "an event was fetched twice");
    assert_eq!(
        delivered.into_iter().collect::<BTreeSet<_>>(),
        ids(&missing)
    );
}

/// A width a slow connection narrowed widens again once replies are whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_narrowed_unit_widens_once_the_connection_recovers() {
    for negentropy in [false, true] {
        let (account, clock, t0, route) = group_account();
        let floor = t0 - DAY;
        let held = spread([1; 32], floor, t0, 4);
        account.hold(&route, &held);
        let relay = ModelRelay::new(RELAY, caps(500, negentropy))
            .with_events(
                held.into_iter()
                    .chain(spread([1; 32], floor, t0, 64))
                    .collect(),
            )
            .carrying(8)
            .build();
        let host = account.live_host(&clock, &route, &relay, floor, t0);
        account.rechecked(&route, RELAY, t0);
        let (mut runner, _handle) = runner(&host, test_policy());
        assert_eq!(ran(runner.step().await).outcome, Outcome::Narrowed);
        let narrowed = account.unit(&route, RELAY).slice_width_seconds.unwrap();

        relay.carries.store(usize::MAX, Ordering::SeqCst);
        clock.advance_to(account.unit(&route, RELAY).next_attempt_at_seconds);
        run_until_idle(&mut runner, 10).await;
        assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
        let widened = account.unit(&route, RELAY).slice_width_seconds.unwrap();
        assert!(widened > narrowed, "{negentropy}: {narrowed} to {widened}");
    }
}

/// A long range narrows as a short one does: asking for all of it again after
/// each partial reply would take ten answers without progress in a row, and six
/// break the unit. Four weeks, so backoffs never age an event out of the
/// thirty days the account knows it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_weeks_of_missing_events_never_breaks_the_unit() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - 28 * DAY;
    let held = spread([1; 32], floor, t0, 10);
    let missing = spread([1; 32], floor, t0, 600);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().chain(&missing).cloned().collect())
        .carrying(60)
        .build();
    let host = account.live_host(&clock, &route, &relay, floor, t0);
    account.rechecked(&route, RELAY, t0);

    recover_restarting(
        &account,
        &clock,
        &host,
        std::slice::from_ref(&route),
        t0 - 1,
    )
    .await;
    let delivered = relay.delivered.lock().unwrap().clone();
    assert_eq!(delivered.len(), 600, "an event was fetched twice");
    assert_eq!(
        delivered.into_iter().collect::<BTreeSet<_>>(),
        ids(&missing)
    );
}

/// Relays send newest first, so a burst at the start of a quiet day is hidden
/// behind what little came after it. One chat's burst costs the others of its
/// batch nothing either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_behind_a_quiet_day_never_breaks_a_unit() {
    for batched in [false, true] {
        let (account, clock, t0) = timed_account();
        let floor = t0 - DAY;
        let routes = (1..=if batched { 16 } else { 1 })
            .map(group)
            .collect::<Vec<_>>();
        let events = spread([1; 32], floor, floor + 100, 60)
            .into_iter()
            .chain((0..24).flat_map(|hour| {
                let byte = if batched { 2 + hour % 15 } else { 1 };
                spread(
                    [byte as u8; 32],
                    floor + hour * HOUR,
                    floor + (hour + 1) * HOUR,
                    1,
                )
            }))
            .collect::<Vec<_>>();
        let total = events.len() as u64;
        let mut relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events(events)
            .carrying(20)
            .checking(&account);
        if batched {
            relay = relay.with_group_batching();
        }
        let relay = relay.build();
        let host = account.live_route_host(
            &clock,
            &routes.iter().collect::<Vec<_>>(),
            &relay,
            floor,
            t0,
        );

        recover_restarting(&account, &clock, &host, &routes, t0 - 1).await;
        assert_eq!(account.admitted_events(), total, "batched: {batched}");
        assert!(relay.refetches().is_empty());
        assert_eq!(relay.batch_queries().is_empty(), !batched);
    }
}

/// One second that holds more than the connection carries cannot narrow. Its
/// chat leaves the batch, so the others do not wait or break with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_too_large_for_the_connection_holds_only_its_own_chat_back() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - HOUR;
    let routes = [1, 2, 3].map(group);
    let busy = (0..20).map(|_| event([1; 32], floor));
    let quiet = [2, 3]
        .into_iter()
        .flat_map(|byte| spread([byte; 32], floor, t0, 4));
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(busy.chain(quiet).collect())
        .with_group_batching()
        .carrying(8)
        .build();
    let host = account.live_route_host(&clock, &routes.each_ref(), &relay, floor, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    let owes = |route: &Route| !account.debt(route, RELAY, t0 - 1).is_empty();
    for _ in 0..60 {
        if !routes[1..].iter().any(owes) {
            break;
        }
        if let Step::Idle { next_due } = runner.step().await {
            clock.advance_to(next_due.expect("the debt waits for a retry"));
        }
    }
    for route in &routes[1..] {
        assert!(!owes(route), "{route:?} waited for the busy chat");
        let unit = account.unit(route, RELAY);
        assert_eq!(
            (unit.state, unit.no_progress),
            (RecoveryUnitState::Active, 0)
        );
    }
    assert!(owes(&routes[0]), "a partial second was proven");

    // Asked alone it still cannot narrow, so it breaks as any unit does.
    let broken = || {
        matches!(
            account.unit(&routes[0], RELAY).state,
            RecoveryUnitState::Broken(_)
        )
    };
    for _ in 0..60 {
        if broken() {
            return;
        }
        if let Step::Idle { next_due } = runner.step().await {
            clock.advance_to(next_due.expect("the debt waits for a retry"));
        }
    }
    panic!("a second that cannot narrow was asked for without end");
}

/// The cut batch leaves its first chat too little time for a request of its
/// own, which is no answer of that chat's.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn a_cut_second_of_a_batch_counts_against_no_chat() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - 1;
    let routes = [1, 2, 3].map(group);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(
            [1, 2, 3]
                .into_iter()
                .flat_map(|byte| (0..5).map(move |_| event([byte; 32], floor)))
                .collect(),
        )
        .with_group_batching()
        .with_latency(Duration::from_secs(7))
        .carrying(12)
        .build();
    let host = account.live_route_host(&clock, &routes.each_ref(), &relay, floor, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Unanswered);
    assert_eq!(relay.batch_queries().len(), 1);
    for route in &routes {
        assert_eq!(account.unit(route, RELAY).no_progress, 0);
        let schedule = account.schedule(route, &test_policy().unit, clock.now());
        assert_eq!(schedule.pacing.slow_streak, 0);
    }
}

/// A batch the end of its pass cuts, after a whole wait and even at one second,
/// keeps what came for each chat, counts against none and stays a batch.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn a_batch_cut_by_the_end_of_its_pass_keeps_what_came() {
    for span in [1, DAY] {
        let (account, clock, t0) = timed_account();
        let floor = t0 - span;
        let routes = [1, 2, 3].map(group);
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events(
                [1, 2, 3]
                    .into_iter()
                    .flat_map(|byte| (0..4).map(move |_| event([byte; 32], floor)))
                    .collect(),
            )
            .with_group_batching()
            .sending_when_cut()
            .build();
        relay.gate.hold_from(0);
        let host = account.live_route_host(&clock, &routes.each_ref(), &relay, floor, t0);
        if span == 1 {
            // Already asking for single seconds, so no width is left to narrow.
            for route in &routes {
                account
                    .app
                    .record_recovery_unit_slicing(route, RELAY, 1, None)
                    .unwrap();
            }
        }
        let (mut runner, _handle) = runner(&host, test_policy());

        runner.run_pass(Duration::from_secs(6)).await;
        assert_eq!((relay.requests(), relay.batch_queries().len()), (1, 1));
        let kept = routes
            .iter()
            .map(|route| account.staged_events(route))
            .sum::<u64>();
        assert_eq!(kept + account.admitted_events(), 12, "{span} s");
        for route in &routes {
            assert_eq!(account.debt(route, RELAY, t0 - 1), [range(floor, t0 - 1)]);
            assert_eq!(account.unit(route, RELAY).no_progress, 0);
            let schedule = account.schedule(route, &test_policy().unit, clock.now());
            assert_eq!(schedule.pacing.slow_streak, 0);
        }

        relay.gate.open();
        run_until_idle(&mut runner, 40).await;
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
        assert!(relay.batch_queries().len() > 1, "the chats left the batch");
        assert!(relay.queries().is_empty());
    }
}

/// A comparison whose quantum ends between two fetches asks about less next
/// time too: each on its own was quick enough, all of them together never are.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn fetches_cut_by_the_quantum_narrow_the_next_comparison() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - 28 * DAY;
    let held = spread([1; 32], floor, t0, 1);
    let missing = spread([1; 32], floor, t0, 1_500);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(100, true))
        .with_events(held.iter().chain(&missing).cloned().collect())
        .with_latency(Duration::from_secs(4))
        .build();
    let host = account.live_host(&clock, &route, &relay, floor, t0);
    account.rechecked(&route, RELAY, t0);

    recover_restarting(
        &account,
        &clock,
        &host,
        std::slice::from_ref(&route),
        t0 - 1,
    )
    .await;
    let windows = relay.comparisons();
    assert!(windows[1].until - windows[1].since < DAY, "{windows:?}");
}

/// A re-check cut by a slow connection says nothing about its group either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_recheck_leaves_the_route_pacing_alone() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(spread([1; 32], floor, t0, 40))
        .carrying(8)
        .build();
    let host = account.single_host(&clock, &route, &relay);
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    account.live_boundary(&route, RELAY, floor, t0 - 1);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    let policy = test_policy();
    let (mut runner, _handle) = runner(&host, policy);
    idle(runner.step().await);
    account.recheck_due(&route);

    let summary = ran(runner.step().await);
    assert!(summary.recheck);
    assert_eq!(summary.outcome, Outcome::NoProgress);
    let schedule = account.schedule(&route, &policy.unit, clock.now());
    assert_eq!(schedule.pacing.slow_streak, 0);
}

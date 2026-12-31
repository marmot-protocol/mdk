//! Comparison and re-check units (PR 4c) over real account storage, against
//! the model relay answering NIP-77.

use super::*;
use storage_sqlite::TransportReconciliationItem;

fn retire_holes(app: &SqliteAppStorage, route: &Route, until: u64) -> u64 {
    record_attempt(
        app,
        route,
        RELAY,
        Outcome::Unanswered,
        &test_policy().unit,
        until,
    );
    app.retire_gone_recovery_units(route, None, until).unwrap()
}

fn inventory_item(event: &Event) -> TransportReconciliationItem {
    TransportReconciliationItem {
        event_id: event.id.to_bytes(),
        created_at: event.created_at.as_secs(),
    }
}

fn is_write_sql(sql: &str) -> bool {
    let trimmed = sql.trim_start();
    trimmed.starts_with("INSERT")
        || trimmed.starts_with("UPDATE")
        || trimmed.starts_with("DELETE")
        || trimmed.starts_with("REPLACE")
        || trimmed.starts_with("BEGIN IMMEDIATE")
        || trimmed.starts_with("BEGIN EXCLUSIVE")
}

impl Account {
    /// The account holds `events` on `route`: its reconciliation inventory.
    pub(super) fn hold(&self, route: &Route, events: &[Event]) {
        let items = events.iter().map(inventory_item).collect::<Vec<_>>();
        self.app
            .record_reconciliation_items(items.iter().map(|item| (route, item)))
            .unwrap();
    }

    pub(super) fn staged_events(&self, route: &Route) -> u64 {
        self.app
            .staged_recovery_usage(std::slice::from_ref(route), None)
            .unwrap()
            .events
    }
}

/// `count` events spread evenly over `[since, until)`.
pub(super) fn spread(group: [u8; 32], since: u64, until: u64, count: u64) -> Vec<Event> {
    (0..count)
        .map(|index| event(group, since + index * (until - since) / count))
        .collect()
}

pub(super) fn ids(events: &[Event]) -> BTreeSet<EventId> {
    events.iter().map(|event| event.id).collect()
}

/// A difference six times what one quantum may fetch, in a range whose relay
/// set is past the truncation limit: each quantum certifies a prefix under
/// the production item and byte limits, the next resumes after it, and no id
/// is fetched twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_compares_a_large_difference_in_prefixes_over_several_quanta() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    let held = spread([1; 32], floor, t0, 5_000);
    let missing = spread([1; 32], floor, t0, 12_000);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().chain(&missing).cloned().collect())
        .build();
    let host = account.single_host(&clock, &route, &relay);
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    host.tails.stand(&route, RELAY, t0);
    let policy = test_policy();
    let per_quantum = usize::try_from(policy.staging.group_events).unwrap();
    let (mut runner, _handle) = runner(&host, policy);

    let mut quanta = 0;
    let mut owed_from = floor;
    while let Some(first) = account.debt(&route, RELAY, t0 - 1).first() {
        assert_eq!(
            first.since_seconds, owed_from,
            "the debt's prefix moved alone"
        );
        quanta += 1;
        assert!(quanta <= 12, "the difference never finished");
        let fetched_before = relay.fetched_ids().len();
        let summary = ran(runner.step().await);
        assert_eq!(
            (summary.outcome, summary.recheck),
            (Outcome::Advanced, false)
        );
        assert!(relay.fetched_ids().len() - fetched_before <= per_quantum);
        owed_from = account
            .debt(&route, RELAY, t0 - 1)
            .first()
            .map_or(t0, |owed| owed.since_seconds);
        assert!(
            owed_from > first.since_seconds,
            "a quantum certified no prefix"
        );
    }

    assert!(quanta >= 6, "the difference fit in {quanta} quanta");
    assert!(relay.queries().is_empty(), "a comparison unit swept");
    let comparisons = relay.comparisons();
    assert_eq!(
        (comparisons[0].since, comparisons[0].until),
        (floor, t0 - 1),
        "the first window is the whole debt"
    );
    let fetched = relay.fetched_ids();
    assert_eq!(fetched.len(), missing.len(), "an id was fetched twice");
    assert_eq!(fetched.into_iter().collect::<BTreeSet<_>>(), ids(&missing));
    // Admission releases what lies below the relay's position as it goes.
    assert_eq!(
        account.staged_events(&route) + account.admitted_events(),
        missing.len() as u64
    );
}

/// On a cold start the runner may reach a relay before its socket opens. The
/// comparison waits for it, so its units are not failed, and the relay not
/// cooled down, for a handshake about to finish (mdk#4966).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_comparison_waits_for_a_relay_still_opening_its_connection() {
    let (account, clock, t0, route) = group_account();
    let held = every([1; 32], t0 - HOUR, t0, 60);
    let missing = every([1; 32], t0 - HOUR + 30, t0, 60);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().chain(&missing).cloned().collect())
        .connecting()
        .build();
    let host = account.single_host(&clock, &route, &relay);
    account.goal(&route, t0 - HOUR);
    account.rechecked(&route, RELAY, t0);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert!(!relay.comparisons().is_empty(), "the unit compared");
    assert_eq!(
        relay.fetched_ids().into_iter().collect::<BTreeSet<_>>(),
        ids(&missing)
    );
    assert_eq!(account.health(RELAY).unreachable_streak, 0);
}

/// A slow comparison leaves the fetch of what it found missing its whole
/// request timeout, in a debt quantum and in a re-check. Cut at a sweep's
/// deadline, the answered comparison would count as no progress, and six of
/// those break the unit (mdk#4966).
// A paused clock (Tokio allows one only on the current-thread runtime) makes
// each request take exactly its latency.
#[tokio::test(start_paused = true)]
async fn a_slow_comparison_leaves_its_fetch_time_to_finish() {
    for recheck in [false, true] {
        let (account, clock, t0, route) = group_account();
        let floor = t0 - HOUR;
        let held = every([1; 32], floor, t0, 60);
        let missing = every([1; 32], floor + 30, t0, 60);
        account.hold(&route, &held);
        // 6.5 s for the comparison, then 4 s for the fetch: each within its own
        // timeout, together past a sweep's deadline.
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(held.iter().chain(&missing).cloned().collect())
            .with_latency(Duration::from_secs(4))
            .comparing_slower_by(Duration::from_millis(2_500))
            .build();
        let host = account.single_host(&clock, &route, &relay);
        account.goal(&route, floor);
        host.tails.stand(&route, RELAY, t0);
        if recheck {
            account.live_boundary(&route, RELAY, floor, t0 - 1);
            record_caps(&account.app, RELAY, caps(500, true), t0);
        } else {
            account.rechecked(&route, RELAY, t0);
        }
        let (mut runner, _handle) = runner(&host, test_policy());
        if recheck {
            idle(runner.step().await);
            account.recheck_due(&route);
        }

        let started = Instant::now();
        let summary = ran(runner.step().await);
        assert!(started.elapsed() > RUNNER_QUANTUM);
        assert_eq!(summary.recheck, recheck);
        assert_eq!(relay.comparisons().len(), 1);
        assert_eq!(
            account.staged_events(&route) + account.admitted_events(),
            missing.len() as u64,
            "recheck {recheck}: the fetch was cut"
        );
        if recheck {
            let pass = account.unit(&route, RELAY).recheck;
            assert!(pass.completed_at_seconds.is_some());
        } else {
            assert_eq!(summary.outcome, Outcome::Advanced);
        }
    }
}

/// A unit compares only where the account already holds events in the owed
/// range; with nothing held, a sweep fetches the same events for fewer
/// requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_compares_where_the_account_holds_events_and_sweeps_elsewhere() {
    let (account, clock, t0) = timed_account();
    let (holding, empty) = (group(1), group(2));
    let floor = t0 - HOUR;
    let held = every([1; 32], floor, t0, 60);
    let missing = every([1; 32], floor + 30, t0, 60);
    account.hold(&holding, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(
            held.iter()
                .chain(&missing)
                .cloned()
                .chain(every([2; 32], floor, t0, 60))
                .collect(),
        )
        .build();
    let host = account.route_host(&clock, &[&holding, &empty], &relay);
    for route in [&holding, &empty] {
        account.goal(route, floor);
        account.rechecked(route, RELAY, t0);
        host.tails.stand(route, RELAY, t0);
    }
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(run_until_idle(&mut runner, 4).await, [Outcome::Advanced; 2]);

    assert!(!relay.comparisons().is_empty());
    assert_eq!(
        relay.fetched_ids().into_iter().collect::<BTreeSet<_>>(),
        ids(&missing)
    );
    let swept = relay.queries();
    assert!(!swept.is_empty());
    assert!(swept.iter().all(|query| query.route
        == SweepRoute::Group {
            nostr_group_id: [2; 32]
        }));
    for route in [&holding, &empty] {
        assert!(account.debt(route, RELAY, t0 - 1).is_empty());
    }
}

/// Re-checks run only on required relays whose caps show NIP-77: a cap-only
/// relay's count proofs re-check nothing, and a best-effort relay is never
/// re-checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_never_rechecks_a_cap_only_relay() {
    const BEST_EFFORT: &str = "wss://c.example";
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    let events = every([1; 32], floor, t0, HOUR);
    account.hold(&route, &events);
    let cap_only = ModelRelay::new(RELAY, caps(500, false))
        .with_events(events.clone())
        .build();
    let compares = ModelRelay::new(OTHER_RELAY, caps(500, true))
        .with_events(events.clone())
        .build();
    let best_effort = ModelRelay::new(BEST_EFFORT, caps(500, true))
        .with_events(events)
        .build();
    let routes = vec![RunnerRoute {
        best_effort: vec![BEST_EFFORT.to_owned()],
        ..required(&route, &[RELAY, OTHER_RELAY])
    }];
    let host = TestHost::new(
        &account,
        &clock,
        routes,
        &[&cap_only, &compares, &best_effort],
    );
    account.goal(&route, floor);
    for relay in [RELAY, OTHER_RELAY, BEST_EFFORT] {
        account.live_boundary(&route, relay, floor, t0 - 1);
        host.tails.stand(&route, relay, t0);
    }
    record_caps(&account.app, RELAY, caps(500, false), t0);
    record_caps(&account.app, OTHER_RELAY, caps(500, true), t0);
    record_caps(&account.app, BEST_EFFORT, caps(500, true), t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    // Fresh LiveBoundary-only units defer their first periodic re-check by one
    // full interval; cap-only and best-effort relays are untouched.
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );
    assert!(compares.comparisons().is_empty());
    clock.advance_to(t0 + RUNNER_RECHECK_INTERVAL_SECS);

    let rechecked = ran(runner.step().await);
    assert_eq!(
        (rechecked.key.relay.as_str(), rechecked.recheck),
        (OTHER_RELAY, true)
    );
    assert_eq!(rechecked.outcome, Outcome::NoProgress);
    let done = clock.now();
    assert_eq!(
        idle(runner.step().await),
        Some(done + RUNNER_RECHECK_INTERVAL_SECS)
    );

    assert!(!compares.comparisons().is_empty());
    for untouched in [&cap_only, &best_effort] {
        assert_eq!(untouched.requests(), 0);
    }
    assert!(account.app.recovery_unit(&route, RELAY).unwrap().is_none());
    assert!(
        account
            .app
            .recovery_unit(&route, BEST_EFFORT)
            .unwrap()
            .is_none()
    );
}

/// An explicit repair asks a relay to compare again: one that would not
/// earlier in this process, on a connection still up, is re-checked once the
/// repair re-arms it, so the repair can end with its window covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_repair_rechecks_a_relay_that_would_not_compare_before() {
    use super::super::{PassBound, RepairEnd};
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    let events = every([1; 32], floor, t0, HOUR);
    account.hold(&route, &events);
    let compares = ModelRelay::new(OTHER_RELAY, caps(500, true))
        .with_events(events)
        .build();
    let host = account.single_host(&clock, &route, &compares);
    account.goal(&route, floor);
    account.live_boundary(&route, OTHER_RELAY, floor, t0 - 1);
    host.tails.stand(&route, OTHER_RELAY, t0);
    record_caps(&account.app, OTHER_RELAY, caps(500, true), t0);
    let (mut runner, _handle) = runner(&host, test_policy());
    // As an earlier group comparison it refused leaves it.
    runner.memory.would_not_compare(OTHER_RELAY);

    let end = runner
        .repair(&PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(
        matches!(end, RepairEnd::Covered),
        "the repair re-checked the relay"
    );
    assert!(!compares.comparisons().is_empty());
}

/// A full pass is due again 24 hours after initial baseline seeding or a
/// completed pass, and at once after an epoch gap, from the gap's bound. What
/// it finds inside covered ranges arrived late: it is staged and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_rechecks_twenty_four_hours_after_a_full_pass_and_at_once_after_an_epoch_gap()
 {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    let held = every([1; 32], floor, t0, HOUR);
    let late = event([1; 32], floor + 90 * 60);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().cloned().chain([late.clone()]).collect())
        .build();
    let host = account.single_host(&clock, &route, &relay);
    account.goal(&route, floor);
    account.live_boundary(&route, RELAY, floor, t0 - 1);
    host.tails.stand(&route, RELAY, t0);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    let (mut runner, handle) = runner(&host, test_policy());

    // Fresh LiveBoundary-only coverage defers the first periodic re-check by
    // one full 24h interval instead of running immediately.
    let first_due = t0 + RUNNER_RECHECK_INTERVAL_SECS;
    assert_eq!(idle(runner.step().await), Some(first_due));
    assert!(relay.comparisons().is_empty());

    // Once 24 hours pass, the first full re-check runs, finds the late event,
    // and finishes.
    clock.advance_to(first_due);
    let first = ran(runner.step().await);
    assert!(first.recheck);
    assert_eq!(relay.fetched_ids(), [late.id]);
    assert_eq!(handle.late_findings(), 1);
    assert_eq!(account.staged_events(&route), 1);
    let finished = account.unit(&route, RELAY).recheck.completed_at_seconds;
    let finished = finished.expect("the pass finished");
    let due = finished + RUNNER_RECHECK_INTERVAL_SECS;
    assert_eq!(idle(runner.step().await), Some(due));

    // Due 24 hours on, and not before.
    clock.advance_to(due - 1);
    assert_eq!(idle(runner.step().await), Some(due));
    clock.advance_to(due);
    let again = ran(runner.step().await);
    assert_eq!((again.recheck, again.outcome), (true, Outcome::NoProgress));
    assert_eq!(handle.late_findings(), 1, "nothing new arrived late");
    assert!(idle(runner.step().await) > Some(clock.now()));

    // Bounded `make_recovery_recheck_due` runs a scoped pass from its bound
    // immediately while preserving `completed_at_seconds` so the full-pass
    // schedule is not pushed out.
    let prior_completed = account
        .unit(&route, RELAY)
        .recheck
        .completed_at_seconds
        .expect("periodic full pass recorded completion");
    let bound = floor + 12 * HOUR;
    account
        .app
        .make_recovery_recheck_due(&route, None, Some(bound))
        .unwrap();
    handle.bump();
    assert_eq!(
        account.unit(&route, RELAY).recheck.position_seconds,
        Some(bound)
    );
    assert_eq!(
        account.unit(&route, RELAY).recheck.completed_at_seconds,
        Some(prior_completed)
    );
    let compared_before = relay.comparisons().len();
    let gap = ran(runner.step().await);
    assert!(gap.recheck);
    let windows = &relay.comparisons()[compared_before..];
    assert!(!windows.is_empty());
    assert!(windows.iter().all(|window| window.since >= bound));
    assert_eq!(account.unit(&route, RELAY).recheck.position_seconds, None);
    assert_eq!(
        account.unit(&route, RELAY).recheck.completed_at_seconds,
        Some(prior_completed)
    );
}

fn two_comparisons(
    account: &Account,
    clock: &Clock,
    route: &Route,
    older: (u64, u64),
    newer: (u64, u64),
    t0: u64,
) -> (Arc<ModelRelay>, Arc<TestHost>) {
    let held = every([1; 32], older.0, t0, HOUR);
    account.hold(route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held)
        .build();
    let host = account.single_host(clock, route, &relay);
    account.goal(route, newer.0);
    account.live_boundary(route, RELAY, older.0, older.1);
    account.live_boundary(route, RELAY, newer.0, newer.1);
    host.tails.stand(route, RELAY, t0);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    (relay, host)
}

/// A pass the relay fails mid-way keeps every range covered and resumes
/// where it got to, not from the window's floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_resumes_a_failed_recheck_pass_and_uncovers_nothing() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    // Two covered ranges with a gap the goal does not reach: two comparison
    // calls in one pass.
    let older = (floor, floor + HOUR - 1);
    let newer = (floor + 2 * HOUR, t0 - 1);
    let (relay, host) = two_comparisons(&account, &clock, &route, older, newer, t0);
    let still_covered = |account: &Account| {
        [older, newer].iter().all(|&(since, until)| {
            account
                .app
                .recovery_unit_cursor(&route, RELAY, since, until)
                .unwrap()
                .is_none()
        })
    };
    assert!(still_covered(&account));
    let (mut runner, _handle) = runner(&host, test_policy());

    // Fresh LiveBoundary coverage defers its first periodic re-check by one
    // full interval; explicitly arm the pass to exercise mid-pass resumption.
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );
    account.recheck_due(&route);

    // The older range compares; the relay drops before the newer one does.
    relay.gate.hold_from(1);
    let stepping = tokio::spawn(async move {
        let summary = ran(runner.step().await);
        (runner, summary)
    });
    wait_until("the second comparison", WAIT, || relay.gate.waiting() == 1).await;
    relay.set_reachable(false);
    relay.gate.open();
    let (mut runner, failed) = stepping.await.unwrap();
    assert_eq!(
        (failed.recheck, failed.outcome),
        (true, Outcome::Unreachable)
    );

    assert!(still_covered(&account), "a failed pass un-covered");
    assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
    let pass = account.unit(&route, RELAY).recheck;
    assert_eq!(pass.position_seconds, Some(older.1 + 1));
    assert_eq!(pass.completed_at_seconds, None);

    // Held back while it moves nowhere, then it resumes past the older range.
    relay.set_reachable(true);
    let held_until = idle(runner.step().await).expect("the pass is held, not done");
    clock.advance_to(held_until);
    let compared_before = relay.comparisons().len();
    let resumed = ran(runner.step().await);
    assert_eq!(
        (resumed.recheck, resumed.outcome),
        (true, Outcome::NoProgress)
    );
    let windows = &relay.comparisons()[compared_before..];
    assert_eq!(windows.first().map(|window| window.since), Some(newer.0));
    assert!(
        account
            .unit(&route, RELAY)
            .recheck
            .completed_at_seconds
            .is_some()
    );
    assert!(still_covered(&account));
}

/// A re-check whose progress write fails rolls back its settle atomically:
/// relay health stays unchanged, the attempt stays open, and the refund that
/// follows returns the unsettled attempt charge without touching relay health.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_rolls_back_a_recheck_settle_whose_progress_write_failed() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    let held = every([1; 32], floor, t0, HOUR);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held)
        .build();
    let host = account.single_host(&clock, &route, &relay);
    account.goal(&route, floor);
    account.live_boundary(&route, RELAY, floor, t0 - 1);
    host.tails.stand(&route, RELAY, t0);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    // The relay failed once before, so an uncommitted settle leaves its streak intact.
    account
        .app
        .settle_recovery_recheck(&route, RELAY, Outcome::Unreachable, &test_policy().unit, t0)
        .unwrap();
    let streak = || account.health(RELAY).unreachable_streak;
    assert_eq!(streak(), 1);
    let faults = account.fault_connection();
    faults
        .execute_batch(
            "CREATE TRIGGER fail_recheck_progress BEFORE UPDATE OF recheck_position_seconds
             ON account_recovery_units BEGIN SELECT RAISE(ABORT, 'recheck progress fault'); END;",
        )
        .unwrap();
    let attempts = || account.usage(clock.now()).attempts;
    let (mut runner, _handle) = runner(&host, test_policy());
    let open = runner.open_attempts();

    let failed = ran(runner.step().await);
    assert_eq!(
        (failed.recheck, failed.outcome),
        (true, Outcome::LocalFailure)
    );
    let pass = account.unit(&route, RELAY).recheck;
    assert_eq!(pass.completed_at_seconds, None, "its progress was not kept");
    assert_eq!(
        streak(),
        1,
        "its settle rolled back atomically with the failed progress write"
    );
    assert_eq!(attempts(), 1);
    assert!(!open.is_empty(), "its attempt stays open");

    faults
        .execute_batch("DROP TRIGGER fail_recheck_progress;")
        .unwrap();
    open.refund(&account.app, &test_policy().unit, clock.now());
    assert!(open.is_empty());
    assert_eq!(attempts(), 0, "the refund returned the unsettled charge");
    assert_eq!(streak(), 1, "and left relay health untouched");
}

/// A repair that makes a pass due while one of its quanta runs is not
/// swallowed, though it leaves the pass looking as it did: the quantum
/// records nothing, and the pass runs again from the floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_reruns_a_recheck_pass_made_due_mid_quantum() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - DAY;
    let older = (floor, floor + HOUR - 1);
    let newer = (floor + 2 * HOUR, t0 - 1);
    let (relay, host) = two_comparisons(&account, &clock, &route, older, newer, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    // Fresh LiveBoundary coverage defers the first periodic re-check; arm the
    // pass explicitly so `rearm_all_recovery_units` races an active pass.
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );
    account.recheck_due(&route);

    // The older range compares; the repair lands before the newer one does.
    relay.gate.hold_from(1);
    let stepping = tokio::spawn(async move {
        let summary = ran(runner.step().await);
        (runner, summary)
    });
    wait_until("the second comparison", WAIT, || relay.gate.waiting() == 1).await;
    let began = account.unit(&route, RELAY).recheck;
    account.app.rearm_all_recovery_units().unwrap();
    let requested = account.unit(&route, RELAY).recheck;
    assert_eq!(
        (requested.position_seconds, requested.completed_at_seconds),
        (began.position_seconds, began.completed_at_seconds),
        "the repair leaves the pass looking as it did"
    );
    relay.gate.open();
    let (mut runner, interrupted) = stepping.await.unwrap();
    assert!(interrupted.recheck);
    assert_eq!(account.unit(&route, RELAY).recheck, requested);

    // The pass runs again from the floor, and this time it is recorded.
    let compared_before = relay.comparisons().len();
    let again = ran(runner.step().await);
    assert!(again.recheck);
    let windows = &relay.comparisons()[compared_before..];
    assert_eq!(windows.first().map(|window| window.since), Some(older.0));
    assert!(
        account
            .unit(&route, RELAY)
            .recheck
            .completed_at_seconds
            .is_some()
    );
}

/// A comparison's fetch by id still reading when the quantum runs out is
/// interrupted, and what it read is charged as a sweep's reply is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_charges_the_fetch_a_cut_comparison_was_reading() {
    const READ: u64 = 4096;
    let (account, clock, t0, route) = group_account();
    let floor = t0 - HOUR;
    let held = every([1; 32], floor, t0, 60);
    let missing = every([1; 32], floor + 30, t0, 60);
    account.hold(&route, &held);
    // Request 0 is the comparison; the fetch after it is held until the
    // quantum is cut.
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().chain(&missing).cloned().collect())
        .interruptible(READ)
        .build();
    relay.gate.hold_from(1);
    let host = account.single_host(&clock, &route, &relay);
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    host.tails.stand(&route, RELAY, t0);
    let policy = RecoveryRunnerPolicy {
        compare_quantum: Duration::from_millis(500),
        ..test_policy()
    };
    let (mut runner, _handle) = runner(&host, policy);

    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
    assert_eq!(relay.comparisons().len(), 1);
    assert_eq!(
        relay.fetched_ids().len(),
        missing.len(),
        "the fetch went out"
    );
    assert_eq!(account.staged_events(&route), 0);
    assert_eq!(account.usage(clock.now()).event_bytes, READ);
}

/// What a re-check finds is staged like any fetched history, so a full
/// relay's re-check waits even where its own debt holds the group's frontier:
/// the debt moves the frontier, the re-check never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_holds_a_full_relays_recheck_back_but_not_its_frontier_debt() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - HOUR;
    let mid = t0 - HOUR / 2;
    let events = every([1; 32], floor, mid, 60);
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let other = ModelRelay::new(OTHER_RELAY, caps(500, false)).build();
    // A swept and staged the older half hour and owes the newer one, so it
    // holds the frontier; B owes nothing.
    account.goal(&route, floor);
    account.swept(&route, RELAY, &events, floor, mid);
    account.live_boundary(&route, OTHER_RELAY, floor, t0 - 1);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY, OTHER_RELAY])],
        &[&relay, &other],
    );
    host.tails.stand(&route, RELAY, t0);
    host.tails.stand(&route, OTHER_RELAY, t0);
    let mut policy = test_policy();
    // Whether A's debt and A's re-check are held back.
    let held_back = |survey: Survey| {
        let of = |candidates: Vec<Candidate>| {
            candidates
                .into_iter()
                .find(|candidate| candidate.key.relay == RELAY)
                .map(|candidate| candidate.blocked)
        };
        (of(survey.candidates), of(survey.rechecks))
    };
    assert_eq!(
        held_back(host.survey(policy).await),
        (Some(false), Some(false))
    );

    // A's share of the group is full.
    policy.staging.group_events = events.len() as u64;
    assert_eq!(
        held_back(host.survey(policy).await),
        (Some(false), Some(true))
    );
}

/// A re-check of a retained prior route passes over nothing past its goal's
/// end, though the ledger covers later seconds there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_rechecks_a_retained_route_only_through_its_goal() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - HOUR;
    let ceiling = t0 - HOUR / 2;
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    record_caps(&account.app, RELAY, caps(500, true), t0);
    account.live_boundary(&route, RELAY, floor, t0);
    account.goal(&route, floor);
    let host = account.retained_host(&clock, &route, &relay, ceiling);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );
    clock.advance_to(t0 + RUNNER_RECHECK_INTERVAL_SECS);
    let summary = ran(runner.step().await);
    assert!(summary.recheck);
    let comparisons = relay.comparisons();
    assert!(!comparisons.is_empty());
    assert!(comparisons.iter().all(|window| window.until <= ceiling));
}

/// Surveying due re-checks reads ledger state in a bounded number of storage
/// lock acquisitions, independent of route count, while preserving every
/// unit's owed re-check seconds. Initial seeding of fresh LiveBoundary units
/// is batched into one transaction and steady-state surveys take zero writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_recheck_survey_batches_storage_reads_across_routes() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - HOUR;
    let relay_a = ModelRelay::new(RELAY, caps(500, true)).build();
    let relay_b = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
    record_caps(&account.app, RELAY, caps(500, true), t0);
    record_caps(&account.app, OTHER_RELAY, caps(500, true), t0);
    let routes: Vec<RunnerRoute> = (1u8..=20)
        .map(|byte| {
            let route = group(byte);
            account.goal(&route, floor);
            account.live_boundary(&route, RELAY, floor, t0);
            account.live_boundary(&route, OTHER_RELAY, floor, t0);
            required(&route, &[RELAY, OTHER_RELAY])
        })
        .collect();
    let host = TestHost::new(&account, &clock, routes, &[&relay_a, &relay_b]);
    for byte in 1u8..=20 {
        let route = group(byte);
        host.tails.stand(&route, RELAY, t0);
        host.tails.stand(&route, OTHER_RELAY, t0);
    }

    // First survey seeds all 40 LiveBoundary-only units in one batched write.
    let seeded = host.survey(test_policy()).await;
    assert_eq!(seeded.rechecks.len(), 40);
    assert!(
        seeded
            .rechecks
            .iter()
            .all(|candidate| candidate.due_at == t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );

    // Steady-state survey at `t0` performs zero DB writes.
    static STEADY_SURVEY_WRITES: AtomicUsize = AtomicUsize::new(0);
    fn count_steady_survey_writes(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
            && is_write_sql(sql)
        {
            STEADY_SURVEY_WRITES.fetch_add(1, Ordering::Relaxed);
        }
    }
    STEADY_SURVEY_WRITES.store(0, Ordering::Relaxed);
    account
        ._storage
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(count_steady_survey_writes),
        )
        .unwrap();
    let steady = host.survey(test_policy()).await;
    account
        ._storage
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
        .unwrap();
    assert_eq!(steady.rechecks.len(), 40);
    assert_eq!(
        STEADY_SURVEY_WRITES.load(Ordering::Relaxed),
        0,
        "steady-state re-check survey must take zero SQLite write locks"
    );

    // Once the 24h interval elapses, surveying all 40 due re-checks stays O(1).
    clock.advance_to(t0 + RUNNER_RECHECK_INTERVAL_SECS);
    let lock_acquires = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&lock_acquires);
    account
        ._storage
        .set_timing_observer(Some(Arc::new(move |operation, _, _| {
            if operation == storage_sqlite::SqliteTimingOperation::ConnectionWait {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        })));
    let survey = host.survey(test_policy()).await;
    account._storage.set_timing_observer(None);

    let acquires = lock_acquires.load(Ordering::Relaxed);
    assert_eq!(survey.rechecks.len(), 40);
    assert!(
        survey
            .rechecks
            .iter()
            .all(|candidate| candidate.owed_seconds == HOUR + 1)
    );
    assert!(
        acquires <= 16,
        "expected O(1) app-DB lock acquisitions across 40 due re-check units, got {acquires}"
    );
}

/// Contiguous covered and non-`BeforeThisCopy` retired spans coalesce into a
/// single NIP-77 comparison range instead of firing one comparison per
/// alternating segment, while keeping late-finding attribution exact for
/// covered vs retired seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_recheck_coalesces_adjacent_covered_and_retired_spans_into_one_comparison()
{
    let (account, clock, t0, route) = group_account();
    let floor = t0 - HOUR;
    // Create 50 alternating 1-second RouteGone retired holes interleaved
    // inside a contiguous 1-hour covered span (101 alternating segments if not
    // coalesced).
    account.goal(&route, floor);
    let mut prev = floor;
    let mut retired_seconds = Vec::new();
    for i in 1u64..=50 {
        let hole = floor + i * 60;
        account.live_boundary(&route, RELAY, prev, hole - 1);
        retired_seconds.push(hole);
        prev = hole + 1;
    }
    account.live_boundary(&route, RELAY, prev, t0 - 1);
    // Ensure a unit row exists so `retire_gone_recovery_units` retires all 50
    // uncovered 1-second holes as RouteGone, making `covered ∪ retired` one
    // contiguous `[floor, t0 - 1]` range.
    assert_eq!(retire_holes(&account.app, &route, t0 - 1), 1);
    let late_in_covered = event([1; 32], floor + 30);
    let duplicate_in_covered = event([1; 32], floor + 31);
    let in_retired_hole = event([1; 32], retired_seconds[0]);
    // Mark `duplicate_in_covered` as already seen (e.g. delivered/ingested on
    // another path, absent from reconciliation inventory) so the merged batch
    // carries a seen covered-second event alongside an unseen covered-second
    // event and an unseen retired-second event: only the newly staged
    // covered-second event may count as a late finding.
    record_seen(
        &account.app,
        "runner",
        vec![duplicate_in_covered.id.to_hex()],
    );
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![
            late_in_covered.clone(),
            duplicate_in_covered,
            in_retired_hole.clone(),
        ])
        .build();
    let host = account.single_host(&clock, &route, &relay);
    host.tails.stand(&route, RELAY, t0);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    let (mut runner1, handle) = runner(&host, test_policy());

    assert_eq!(
        idle(runner1.step().await),
        Some((t0 - 1) + RUNNER_RECHECK_INTERVAL_SECS)
    );
    account.recheck_due(&route);
    let summary = ran(runner1.step().await);
    assert!(summary.recheck);
    assert_eq!(
        relay.comparisons().len(),
        1,
        "101 alternating covered/retired segments must coalesce into 1 NIP-77 comparison"
    );
    assert_eq!(
        relay.comparisons()[0],
        SweepRange {
            since: floor,
            until: t0 - 1,
        }
    );
    assert_eq!(account.staged_events(&route), 2);
    assert_eq!(
        handle.late_findings(),
        1,
        "only newly staged events inside originally covered seconds count as late findings"
    );
    assert!(
        account
            .unit(&route, RELAY)
            .recheck
            .completed_at_seconds
            .is_some()
    );

    // Mixed covered + retired batch where the ONLY covered-second event is
    // already seen and only the retired-second event is newly staged must
    // record 0 late findings.
    let route2 = group(2);
    let hole2 = floor + 60;
    account.goal(&route2, floor);
    account.live_boundary(&route2, RELAY, floor, hole2 - 1);
    account.live_boundary(&route2, RELAY, hole2 + 1, t0 - 1);
    assert_eq!(retire_holes(&account.app, &route2, t0 - 1), 1);
    let seen_covered = event([2; 32], floor + 10);
    let new_retired = event([2; 32], hole2);
    record_seen(&account.app, "runner", vec![seen_covered.id.to_hex()]);
    let relay2 = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![seen_covered, new_retired])
        .build();
    let host2 = account.single_host(&clock, &route2, &relay2);
    host2.tails.stand(&route2, RELAY, t0);
    let (mut runner2, handle2) = runner(&host2, test_policy());
    assert_eq!(
        idle(runner2.step().await),
        Some((t0 - 1) + RUNNER_RECHECK_INTERVAL_SECS)
    );
    account.recheck_due(&route2);
    let summary2 = ran(runner2.step().await);
    assert!(summary2.recheck);
    assert_eq!(account.staged_events(&route2), 1);
    assert_eq!(
        handle2.late_findings(),
        0,
        "a seen covered-second duplicate alongside a newly staged retired-second event must not count as a late finding"
    );
}

/// Re-checks skip `BeforeThisCopy` retired spans and clamp to a rejoined
/// group's copy floor, preventing pre-rejoin fragmented holes from triggering
/// hundreds of useless NIP-77 comparisons and refetches.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_recheck_skips_before_this_copy_and_clamps_to_rejoin_copy_floor() {
    let (account, clock, t0, route) = group_account();
    let old_floor = t0 - 2 * DAY;
    let copy_floor = t0 - HOUR;

    // Fragmented pre-rejoin history below `copy_floor` plus clean post-rejoin
    // coverage at or above `copy_floor`.
    account.goal(&route, old_floor);
    let mut prev = old_floor;
    for i in 1u64..=30 {
        let hole = old_floor + i * 600;
        account.live_boundary(&route, RELAY, prev, hole - 1);
        prev = hole + 1;
    }
    account.live_boundary(&route, RELAY, copy_floor, t0 - 1);
    let rejoin_routes = [(route.clone(), vec![RELAY.to_owned()])];
    assert!(
        account
            .app
            .settle_recovery_rejoin(&storage_sqlite::RecoveryRejoin {
                group_id: &[1u8; 16],
                install_epoch: 5,
                routes: &rejoin_routes,
                floor_seconds: copy_floor,
                now_seconds: t0,
            })
            .unwrap()
    );

    let pre_rejoin_event = event([1; 32], old_floor + 600);
    let post_rejoin_late = event([1; 32], copy_floor + 120);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![pre_rejoin_event, post_rejoin_late.clone()])
        .build();
    let mut runner_route = required(&route, &[RELAY]);
    runner_route.group_id = Some(vec![1u8; 16]);
    let host = TestHost::new(&account, &clock, vec![runner_route], &[&relay]);
    host.tails.stand(&route, RELAY, t0);
    record_caps(&account.app, RELAY, caps(500, true), t0);

    let survey = host.survey(test_policy()).await;
    assert_eq!(survey.rechecks.len(), 1);
    assert_eq!(
        survey.rechecks[0].owed_seconds,
        t0 - copy_floor,
        "recheck survey must count only seconds at or above the rejoin copy floor"
    );

    let (mut runner, handle) = runner(&host, test_policy());
    let summary = ran(runner.step().await);
    assert!(summary.recheck);
    assert_eq!(relay.comparisons().len(), 1);
    assert_eq!(
        relay.comparisons()[0],
        SweepRange {
            since: copy_floor,
            until: t0 - 1,
        }
    );
    assert_eq!(
        relay.fetched_ids(),
        vec![post_rejoin_late.id],
        "pre-rejoin BeforeThisCopy events must never be refetched by recheck"
    );
    assert_eq!(handle.late_findings(), 1);
}

/// A debt window that starts earlier than `inventory.since` (for example, a
/// 30-day catch-up window whose `first.since` is older than the retention
/// floor) must still use NIP-77 comparison whenever the account holds items
/// inside the owed ranges, rather than falling back to a raw full-window
/// `REQ` sweep that re-downloads thousands of already-seen events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_debt_compares_with_nip77_when_owed_since_predates_inventory_floor() {
    let (account, clock, t0, route) = group_account();
    // `inventory.since` is `t0 - 30 * DAY`, so setting the goal at `t0 - 31 * DAY`
    // puts `first.since < inventory.since` while held items sit above the floor.
    let floor = t0 - 31 * DAY;
    let inventory_floor = t0 - 30 * DAY;
    let held = spread([1; 32], inventory_floor + DAY, t0 - HOUR, 20);
    let pre_floor_missing = event([1; 32], floor + 60);
    let post_floor_missing = event([1; 32], t0 - 2 * DAY);
    account.hold(&route, &held);

    let mut relay_events = held.clone();
    relay_events.push(pre_floor_missing.clone());
    relay_events.push(post_floor_missing.clone());
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(relay_events)
        .build();
    let host = account.single_host(&clock, &route, &relay);
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    host.tails.stand(&route, RELAY, t0);

    let (mut runner, _handle) = runner(&host, test_policy());
    let outcomes = run_until_idle(&mut runner, 4).await;
    assert_eq!(outcomes, vec![Outcome::Advanced]);
    assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
    assert!(
        !relay.comparisons().is_empty(),
        "debt overlapping held inventory above inventory.since must compare via NIP-77"
    );
    assert!(
        relay.queries().is_empty(),
        "must not fall back to raw sweep REQs when NIP-77 can skip held inventory"
    );
    assert_eq!(
        relay.fetched_ids().into_iter().collect::<BTreeSet<_>>(),
        ids(&[pre_floor_missing, post_floor_missing]),
        "only the missing pre-floor and post-floor events should be fetched"
    );
}

/// Deterministic PRNG for fast interval-model property tests (no external crate
/// dependency, reproducible across runs).
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    fn coin(&mut self, num: u64, den: u64) -> bool {
        self.range(den) < num
    }
}

/// Reference oracle: maximal contiguous inclusive intervals of a sorted set of
/// discrete seconds.
fn maximal_ranges(seconds: &BTreeSet<u64>) -> Vec<SweepRange> {
    let mut out: Vec<SweepRange> = Vec::new();
    for &sec in seconds {
        match out.last_mut() {
            Some(last) if sec == last.until + 1 => last.until = sec,
            _ => out.push(SweepRange {
                since: sec,
                until: sec,
            }),
        }
    }
    out
}

/// Randomized interval-model property test over real SQLite storage and
/// `RecoveryRunner` covering coalesced recheck spans (`recheck.rs`
/// `ranges_to_check` + `recheck::begin`) and exact `late_findings` attribution
/// (`compare.rs` `covered_ranges` vs `stage_recovery_slice_counting_covered`):
///
/// - Contiguous `covered ∪ (retired \ BeforeThisCopy)` spans must coalesce into
///   minimal non-adjacent `SweepRange`s clipped to
///   `[max(retention_floor, copy_floor, position), min(goal_until, now)]`.
/// - `BeforeThisCopy` spans and parked/uncovered debt holes must never be
///   included in recheck comparisons.
/// - Only newly staged (neither locally held nor already seen) events whose
///   timestamp lies inside `covered_ranges` count as `late_findings`; events on
///   retired-only seconds or already-seen duplicates must never increment
///   `late_findings`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_recheck_coalesced_spans_and_late_findings_interval_model() {
    let mut rng = Rng(0x5EED_CAFE_1234_5678);
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let clock = Clock::new();
    // Stay strictly ahead of wall clock so `record_reconciliation_items`'s
    // wall-clock floor never overtakes `t0 - TRANSPORT_RECONCILIATION_RETENTION_SECS`.
    clock.advance(HOUR);
    let t0 = clock.now();
    let retention_floor = t0 - storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS;
    record_caps(&app, RELAY, caps(500, true), t0);

    let mut saw_coalesced_covered_and_retired = 0usize;
    let mut saw_split_across_parked_gap = 0usize;
    let mut saw_retired_finding_excluded_from_late = 0usize;

    for trial in 0u8..24 {
        let route_byte = trial + 1;
        let route = group(route_byte);
        let group_id = vec![route_byte; 16];
        let base = t0 - 2 * HOUR;
        let end = base + 63;

        // Partition `[base, split]` into random alternating Covered and
        // RouteGone runs. On odd trials (`split < end`), partition `(split, end]`
        // into random Covered runs and non-retired Parked holes so recheck sees
        // disjoint coalesced islands separated by real parked debt gaps.
        let split = if trial % 2 == 0 {
            end
        } else {
            base + 20 + rng.range(18)
        };
        let mut covered_secs = BTreeSet::new();
        let mut retired_gone_secs = BTreeSet::new();
        let mut cursor = base;
        while cursor <= split {
            let run_len = (1 + rng.range(7)).min(split - cursor + 1);
            let is_covered = rng.coin(3, 5);
            for sec in cursor..cursor + run_len {
                if is_covered {
                    covered_secs.insert(sec);
                } else {
                    retired_gone_secs.insert(sec);
                }
            }
            cursor += run_len;
        }

        set_goal(&app, &route, base);
        // On every 4th trial, also record an old covered span 60+ seconds below
        // `retention_floor` (immune to wall-clock ticks) to prove recheck clips
        // pre-retention coverage out completely.
        let pre_retention_sec = (trial % 4 == 0).then_some(retention_floor - 90);
        if let Some(old_sec) = pre_retention_sec {
            record_boundary(&app, &route, RELAY, old_sec - 10, old_sec + 10, split);
        }
        for r in maximal_ranges(&covered_secs) {
            record_boundary(&app, &route, RELAY, r.since, r.until, split);
        }
        // Materialize unit row and retire uncovered seconds in `[base, split]`
        // as RouteGone (leaving seconds above `split` untouched).
        retire_holes(&app, &route, split);

        let mut has_parked_hole = false;
        if split < end {
            // Guarantee at least one parked hole immediately after `split`
            // followed by random Covered/Parked runs so islands split cleanly.
            let hole_len = (2 + rng.range(5)).min(end - split);
            let mut post_covered = BTreeSet::new();
            let mut pos = split + 1 + hole_len;
            has_parked_hole = true;
            while pos <= end {
                let run_len = (1 + rng.range(6)).min(end - pos + 1);
                let is_covered = pos == split + 1 + hole_len || rng.coin(2, 3);
                if is_covered {
                    for sec in pos..pos + run_len {
                        post_covered.insert(sec);
                        covered_secs.insert(sec);
                    }
                }
                pos += run_len;
            }
            for r in maximal_ranges(&post_covered) {
                record_boundary(&app, &route, RELAY, r.since, r.until, t0 - 1);
            }
        }
        // Cover `[end + 1, t0 - 1]` so nothing above `end` is owed debt.
        record_boundary(&app, &route, RELAY, end + 1, t0 - 1, t0 - 1);
        for sec in (end + 1)..t0 {
            covered_secs.insert(sec);
        }

        // Optionally apply a rejoin copy floor (`BeforeThisCopy`). Must happen
        // BEFORE parking interior gaps because `settle_recovery_rejoin` rearms
        // any previously parked debt at or above `copy_floor`.
        let copy_floor = if rng.coin(1, 2) {
            let cf = base + rng.range(24);
            let rejoin_routes = [(route.clone(), vec![RELAY.to_owned()])];
            app.settle_recovery_rejoin(&storage_sqlite::RecoveryRejoin {
                group_id: &group_id,
                install_epoch: 3,
                routes: &rejoin_routes,
                floor_seconds: cf,
                now_seconds: t0,
            })
            .unwrap();
            cf
        } else {
            0
        };

        if has_parked_hole {
            // Park any remaining uncovered active debt in `(split, end]` so
            // debt is blocked while recheck still runs over covered ∪ retired.
            app.settle_recovery_unit(&route, RELAY, Outcome::Refused, &test_policy().unit, t0)
                .unwrap();
        }

        // Make the unit's re-check explicitly due so every trial exercises
        // coalesced re-check comparison rather than initial 24h deferral.
        app.make_recovery_recheck_due(&route, Some(RELAY), None)
            .unwrap();

        // Optionally advance pass resume position.
        let pass_pos = if rng.coin(1, 2) {
            let pos = base + rng.range(40);
            let rev = app
                .recovery_unit(&route, RELAY)
                .unwrap()
                .map_or(0, |u| u.recheck.revision);
            app.record_recovery_recheck(&route, RELAY, rev, pos, false, t0)
                .unwrap();
            pos
        } else {
            0
        };

        // Optionally cap the route with a retained `goal_until`.
        let goal_until = if rng.coin(1, 3) {
            Some(base + 20 + rng.range(44))
        } else {
            None
        };

        // Populate relay events across [base, end] in 3 states:
        // Held (inventory), SeenOnly (in seen_events, not inventory), NewMissing.
        let mut relay_events = Vec::new();
        let mut held_items = Vec::new();
        let mut seen_hex = Vec::new();
        let mut held_ids = BTreeSet::new();
        let mut seen_ids = BTreeSet::new();
        if let Some(old_sec) = pre_retention_sec {
            relay_events.push(event([route_byte; 32], old_sec));
        }
        for sec in base..=end {
            let count = rng.range(3); // 0, 1, or 2 events at this second
            for _ in 0..count {
                let ev = event([route_byte; 32], sec);
                match rng.range(3) {
                    0 => {
                        held_items.push(inventory_item(&ev));
                        held_ids.insert(ev.id);
                    }
                    1 => {
                        seen_hex.push(ev.id.to_hex());
                        seen_ids.insert(ev.id);
                    }
                    _ => {}
                }
                relay_events.push(ev);
            }
        }
        app.record_reconciliation_items(held_items.iter().map(|item| (&route, item)))
            .unwrap();
        record_seen(&app, "recheck-prop", seen_hex);

        // Compute independent oracle strictly from the model sets.
        let eff_start = retention_floor.max(copy_floor).max(pass_pos);
        let eff_until = goal_until.unwrap_or(t0).min(t0);
        let expected_covered: BTreeSet<u64> = covered_secs
            .iter()
            .copied()
            .filter(|&s| s >= eff_start && s <= eff_until)
            .collect();
        let expected_retired: BTreeSet<u64> = retired_gone_secs
            .iter()
            .copied()
            .filter(|&s| s >= eff_start && s <= eff_until)
            .collect();
        let expected_union: BTreeSet<u64> =
            expected_covered.union(&expected_retired).copied().collect();
        let expected_ranges = maximal_ranges(&expected_union);
        let expected_fetched_ids: BTreeSet<EventId> = relay_events
            .iter()
            .filter(|ev| {
                let sec = ev.created_at.as_secs();
                expected_union.contains(&sec) && !held_ids.contains(&ev.id)
            })
            .map(|ev| ev.id)
            .collect();
        let expected_staged: u64 = relay_events
            .iter()
            .filter(|ev| {
                let sec = ev.created_at.as_secs();
                expected_union.contains(&sec)
                    && !held_ids.contains(&ev.id)
                    && !seen_ids.contains(&ev.id)
            })
            .count() as u64;
        let expected_late: u64 = relay_events
            .iter()
            .filter(|ev| {
                let sec = ev.created_at.as_secs();
                expected_covered.contains(&sec)
                    && !held_ids.contains(&ev.id)
                    && !seen_ids.contains(&ev.id)
            })
            .count() as u64;

        if expected_ranges.iter().any(|r| {
            let has_cov = (r.since..=r.until).any(|s| expected_covered.contains(&s));
            let has_ret = (r.since..=r.until).any(|s| expected_retired.contains(&s));
            has_cov && has_ret
        }) {
            saw_coalesced_covered_and_retired += 1;
        }
        if has_parked_hole && expected_ranges.len() >= 2 {
            saw_split_across_parked_gap += 1;
        }
        if expected_staged > expected_late {
            saw_retired_finding_excluded_from_late += 1;
        }

        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .build();
        let mut runner_route = required(&route, &[RELAY]);
        runner_route.group_id = Some(group_id);
        runner_route.goal_until = goal_until;
        let host = TestHost::reading(
            app.clone(),
            None,
            &Arc::default(),
            &clock,
            vec![runner_route],
            &[&relay],
        );
        host.tails.stand(&route, RELAY, t0);

        let (mut runner, handle) = runner(&host, test_policy());
        let step = runner.step().await;

        if expected_ranges.is_empty() {
            assert!(
                matches!(step, Step::Idle { .. } | Step::Raced),
                "trial {trial}: empty recheck span must run zero comparisons"
            );
            assert!(relay.comparisons().is_empty());
            assert_eq!(handle.late_findings(), 0);
        } else {
            let summary = ran(step);
            assert!(summary.recheck, "trial {trial}: expected recheck step");
            let got_ranges = relay.comparisons();
            assert_eq!(
                got_ranges, expected_ranges,
                "trial {trial}: recheck comparisons must exactly match minimal coalesced covered ∪ retired spans"
            );
            for pair in got_ranges.windows(2) {
                assert!(
                    pair[0].until + 1 < pair[1].since,
                    "trial {trial}: coalesced recheck ranges must be strictly disjoint and non-adjacent"
                );
            }
            assert_eq!(
                relay.fetched_ids().into_iter().collect::<BTreeSet<_>>(),
                expected_fetched_ids,
                "trial {trial}: fetched ids must match unheld events inside union"
            );
            assert_eq!(
                app.staged_recovery_usage(std::slice::from_ref(&route), None)
                    .unwrap()
                    .events,
                expected_staged,
                "trial {trial}: newly staged count must exclude held and already-seen events"
            );
            assert_eq!(
                handle.late_findings(),
                expected_late,
                "trial {trial}: late_findings must count ONLY newly staged events inside covered_ranges"
            );
        }
    }

    assert!(
        saw_coalesced_covered_and_retired >= 4,
        "property test must coalesce contiguous covered and retired segments"
    );
    assert!(
        saw_split_across_parked_gap >= 4,
        "property test must split comparisons across interior parked holes"
    );
    assert!(
        saw_retired_finding_excluded_from_late >= 4,
        "property test must verify retired-only findings are excluded from late_findings"
    );
}

/// Randomized interval-model property test covering pre-inventory-floor NIP-77
/// `compare::plan_debt` (and end-to-end runner execution):
///
/// - `plan_debt` selects NIP-77 comparison iff recorded caps show NIP-77 AND at
///   least one local item (from post-floor reconciliation inventory OR from
///   staged recovery items at any timestamp) falls inside an owed `SweepRange`—
///   even when `first.since < inventory.since`.
/// - Local items that fall strictly inside covered gaps between owed ranges, or
///   outside `[first.since, last.until]`, or pre-floor inventory items invisible
///   below `inventory.since`, must NOT trigger NIP-77 comparison on their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_pre_inventory_floor_nip77_plan_debt_interval_model() {
    let mut rng = Rng(0xD00D_F00D_CAFE_BABE);
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    // Freeze the test clock strictly ahead of wall clock so
    // `record_reconciliation_items` keeps pre-floor rows intact and both the
    // oracle and the runner's `begin_turn` read the exact same `now` without
    // wall-clock drift.
    let now = Clock::new().now() + HOUR;
    let clock = Clock::frozen(now);
    let inv_floor = now - storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS;
    let domain_min = inv_floor - 40;
    let domain_max = inv_floor + 100;

    let mut saw_pre_floor_inv_compare = 0usize;
    let mut saw_pre_floor_staged_compare = 0usize;
    let mut saw_pre_floor_only_inv_no_compare = 0usize;
    let mut saw_gap_only_sweep = 0usize;
    let mut saw_e2e_pre_floor_compare = 0usize;

    for trial in 0u8..36 {
        let route_byte = trial + 1;
        let route = group(route_byte);
        let key = unit_key(&route, RELAY);

        // Force diverse placement across `inv_floor`:
        // 0: straddling pre-floor + post-floor with multiple ranges
        // 1: strictly pre-floor
        // 2: starting exactly at inv_floor
        // 3: strictly post-floor
        let mut owed_secs = BTreeSet::new();
        let mode = trial % 4;
        let num_ranges = 2 + rng.range(3);
        let mut cursor = match mode {
            0 => domain_min + rng.range(15),
            1 => domain_min + rng.range(10),
            2 => inv_floor,
            _ => inv_floor + 1 + rng.range(10),
        };
        for _ in 0..num_ranges {
            let max_end = if mode == 1 { inv_floor - 1 } else { domain_max };
            if cursor > max_end {
                break;
            }
            let len = (2 + rng.range(8)).min(max_end - cursor + 1);
            for sec in cursor..cursor + len {
                owed_secs.insert(sec);
            }
            let gap = 2 + rng.range(8);
            cursor = cursor + len + gap;
        }
        // Ensure mode 0 always straddles `inv_floor` with at least one
        // post-floor owed range.
        if mode == 0 && owed_secs.iter().copied().max().unwrap() < inv_floor {
            let post_start = inv_floor + rng.range(20);
            for sec in post_start..=post_start + 5 {
                owed_secs.insert(sec);
            }
        }
        let ranges = maximal_ranges(&owed_secs);
        assert!(!ranges.is_empty());
        let first_since = ranges.first().unwrap().since;
        let last_until = ranges.last().unwrap().until;

        let negentropy = trial % 7 != 6;
        record_caps(&app, RELAY, caps(500, negentropy), now);

        let owed_vec: Vec<u64> = owed_secs.iter().copied().collect();
        let post_floor_owed: Vec<u64> = owed_vec
            .iter()
            .copied()
            .filter(|&s| s >= inv_floor)
            .collect();
        let mut inv_items = Vec::new();
        let mut staged_events = Vec::new();
        let mut expected_local = Vec::new();

        // Exercise four distinct item-placement regimes:
        // - gap-only inventory strictly between owed ranges
        // - pre-floor-only inventory inside owed ranges (invisible below inv_floor)
        // - pre-floor staged items inside owed ranges (visible below inv_floor)
        // - general randomized mix across [domain_min - 5, domain_max + 5]
        let gap_only = trial % 9 == 2 && mode != 1 && ranges.len() >= 2;
        let pre_floor_inv_only = trial % 9 == 5 && first_since < inv_floor;
        let pre_floor_staged = trial % 9 == 1 && first_since < inv_floor;

        if gap_only {
            for pair in ranges.windows(2) {
                let sec = (pair[0].until + 1).max(inv_floor);
                if sec < pair[1].since {
                    let ev = event([route_byte; 32], sec);
                    inv_items.push(inventory_item(&ev));
                    expected_local.push(LocalItem {
                        created_at: sec,
                        id: ev.id,
                    });
                }
            }
        } else if pre_floor_inv_only {
            for &sec in owed_vec.iter().filter(|&&s| s < inv_floor).take(3) {
                let ev = event([route_byte; 32], sec);
                inv_items.push(inventory_item(&ev));
            }
        } else if pre_floor_staged {
            let sec = *owed_vec.iter().find(|&&s| s < inv_floor).unwrap();
            let ev = event([route_byte; 32], sec);
            staged_events.push(ev.clone());
            expected_local.push(LocalItem {
                created_at: sec,
                id: ev.id,
            });
        } else {
            let item_count = 2 + rng.range(10);
            for i in 0..item_count {
                let sec = if i == 0 && mode == 0 && !post_floor_owed.is_empty() && rng.coin(4, 5) {
                    post_floor_owed[rng.range(post_floor_owed.len() as u64) as usize]
                } else if rng.coin(1, 2) {
                    owed_vec[rng.range(owed_vec.len() as u64) as usize]
                } else {
                    (domain_min - 5) + rng.range((domain_max - domain_min) + 11)
                };
                let ev = event([route_byte; 32], sec);
                let use_inventory = mode == 0 || rng.coin(3, 4);
                if use_inventory {
                    inv_items.push(inventory_item(&ev));
                    if sec >= inv_floor.max(first_since) && sec <= last_until {
                        expected_local.push(LocalItem {
                            created_at: sec,
                            id: ev.id,
                        });
                    }
                } else {
                    staged_events.push(ev.clone());
                    if sec >= first_since && sec <= last_until {
                        expected_local.push(LocalItem {
                            created_at: sec,
                            id: ev.id,
                        });
                    }
                }
            }
        }
        app.record_reconciliation_items(inv_items.iter().map(|item| (&route, item)))
            .unwrap();
        if !staged_events.is_empty() {
            let deliveries: Vec<_> = staged_events.iter().map(delivery).collect();
            app.stage_recovery_slice(
                &RecoveryStagedSlice {
                    route: &route,
                    relay: RELAY,
                    events: &deliveries,
                    fetched_bytes: 0,
                    covered: &[],
                    proof: RecoveryCoverageProof::SweepSlice,
                    mark: app.recovery_coverage_mark().unwrap(),
                },
                now,
            )
            .unwrap();
        }
        expected_local.sort_unstable();
        expected_local.dedup();
        let any_in_owed = expected_local
            .iter()
            .any(|item| owed_secs.contains(&item.created_at));
        let expected_compares = negentropy && any_in_owed;

        if pre_floor_inv_only && !inv_items.is_empty() {
            assert!(
                inv_items.iter().any(|item| {
                    app.retained_recovery_event(&route, &item.event_id, None, now)
                        .unwrap()
                }),
                "trial {trial}: pre-floor inventory items must be stored in the raw table to exercise read-time filtering"
            );
        }

        let planned = super::super::compare::plan_debt(&app, &key, &ranges, now).unwrap();
        if expected_compares {
            let (got_caps, got_local) = planned
                .unwrap_or_else(|| panic!("trial {trial} (mode {mode}): expected NIP-77 compare"));
            assert!(got_caps.negentropy);
            assert_eq!(
                got_local, expected_local,
                "trial {trial}: local item set mismatch"
            );
            if first_since < inv_floor {
                if staged_events.is_empty() {
                    saw_pre_floor_inv_compare += 1;
                } else {
                    saw_pre_floor_staged_compare += 1;
                }
            }
        } else {
            assert!(
                planned.is_none(),
                "trial {trial} (mode {mode}, gap_only={gap_only}): must not choose NIP-77 without held item in owed ranges"
            );
            if gap_only && negentropy && !expected_local.is_empty() {
                saw_gap_only_sweep += 1;
            }
            if pre_floor_inv_only && negentropy && !inv_items.is_empty() {
                saw_pre_floor_only_inv_no_compare += 1;
            }
        }

        // For straddling trials with `first_since < inv_floor` and `negentropy`,
        // also drive one real `RecoveryRunner::step()` end-to-end to prove the
        // runner chooses NIP-77 vs raw sweep identically and skips every held
        // item while fetching every missing pre-floor & post-floor event.
        if mode == 0 && negentropy && staged_events.is_empty() {
            set_goal(&app, &route, first_since);
            let mut covered = BTreeSet::new();
            for sec in first_since..=last_until {
                if !owed_secs.contains(&sec) {
                    covered.insert(sec);
                }
            }
            for r in maximal_ranges(&covered) {
                record_boundary(&app, &route, RELAY, r.since, r.until, now - 1);
            }
            record_boundary(&app, &route, RELAY, last_until + 1, now - 1, now - 1);
            let rev = app
                .recovery_unit(&route, RELAY)
                .unwrap()
                .map_or(0, |u| u.recheck.revision);
            app.record_recovery_recheck(&route, RELAY, rev, 0, true, now)
                .unwrap();

            let mut relay_events: Vec<Event> = inv_items
                .iter()
                .map(|item| {
                    Event::new(
                        EventId::from_byte_array(item.event_id),
                        *PUBKEY,
                        Timestamp::from_secs(item.created_at),
                        Kind::from(GROUP_MESSAGE_KIND),
                        [Tag::parse(["h", hex::encode([route_byte; 32]).as_str()]).unwrap()],
                        "",
                        Signature::from_byte_array([1; 64]),
                    )
                })
                .collect();
            let pre_missing = event([route_byte; 32], first_since);
            let post_missing = event([route_byte; 32], last_until);
            relay_events.push(pre_missing.clone());
            relay_events.push(post_missing.clone());

            let relay = ModelRelay::new(RELAY, caps(500, true))
                .with_events(relay_events)
                .build();
            let host = TestHost::reading(
                app.clone(),
                None,
                &Arc::default(),
                &clock,
                vec![required(&route, &[RELAY])],
                &[&relay],
            );
            host.tails.stand(&route, RELAY, now);
            let (mut runner, _handle) = runner(&host, test_policy());
            let outcomes = run_until_idle(&mut runner, 8).await;
            assert_eq!(outcomes, vec![Outcome::Advanced], "trial {trial}");
            assert!(
                app.recovery_unit_debt(&route, RELAY, now - 1)
                    .unwrap()
                    .is_empty()
            );
            if expected_compares {
                saw_e2e_pre_floor_compare += 1;
                assert!(
                    !relay.comparisons().is_empty() && relay.queries().is_empty(),
                    "trial {trial}: pre-floor debt with held post-floor items must use NIP-77, not raw sweep"
                );
                let held_in_local: BTreeSet<EventId> =
                    expected_local.iter().map(|i| i.id).collect();
                let fetched: BTreeSet<EventId> = relay.fetched_ids().into_iter().collect();
                assert!(fetched.contains(&pre_missing.id));
                assert!(fetched.contains(&post_missing.id));
                assert!(
                    fetched.is_disjoint(&held_in_local),
                    "trial {trial}: NIP-77 must skip every item in local inventory"
                );
            } else {
                assert!(
                    relay.comparisons().is_empty() && !relay.queries().is_empty(),
                    "trial {trial}: debt without held owed items must sweep instead of comparing"
                );
            }
        }
    }

    assert!(
        saw_pre_floor_inv_compare >= 4,
        "property test must exercise pre-inventory-floor NIP-77 via post-floor inventory"
    );
    assert!(
        saw_pre_floor_staged_compare >= 2,
        "property test must exercise pre-inventory-floor NIP-77 via pre-floor staged items"
    );
    assert!(
        saw_pre_floor_only_inv_no_compare >= 2,
        "property test must exercise pre-floor-only inventory falling back to raw sweep"
    );
    assert!(
        saw_gap_only_sweep >= 2,
        "property test must exercise gap-only inventory falling back to raw sweep"
    );
    assert!(
        saw_e2e_pre_floor_compare >= 3,
        "property test must exercise end-to-end runner NIP-77 execution on pre-floor debt"
    );
}

/// Periodic NIP-77 re-check clamps its start bound to `RunnerRoute::welcome_floor`
/// (in `survey`, `owed`, and `begin`) without retiring anything below it:
/// pre-Welcome covered history is skipped for a Welcome-joined route, post-Welcome
/// covered history is re-checked, founder routes (`welcome_floor == None`) still
/// re-check below it, and explicit repair (`DebtTurn::repair_until.is_some()`)
/// bypasses `welcome_floor` down to the retention floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_recheck_honors_welcome_floor_except_founder_and_explicit_repair() {
    use super::super::{PassBound, RepairEnd, recheck};

    let (account, clock, t0) = timed_account();
    let retention_floor = t0 - storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS;
    let welcome_floor = t0 - 2 * HOUR;
    let pre_since = t0 - 6 * HOUR;
    let post_since = welcome_floor + 30 * 60;

    let joined = group(1);
    let founder = group(2);
    let pre_joined = event([1; 32], t0 - 4 * HOUR);
    let post_joined = event([1; 32], welcome_floor + 45 * 60);
    let pre_founder = event([2; 32], t0 - 4 * HOUR);

    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![
            pre_joined.clone(),
            post_joined.clone(),
            pre_founder.clone(),
        ])
        .build();
    let joined_route = RunnerRoute {
        welcome_floor: Some(welcome_floor),
        ..required(&joined, &[RELAY])
    };
    let founder_route = required(&founder, &[RELAY]);
    let routes = vec![joined_route.clone(), founder_route.clone()];
    let host = TestHost::new(&account, &clock, routes.clone(), &[&relay]);

    // Step A: both routes have zero debt (goal at `post_since`, standing tail
    // before `post_since`) and hold only pre-Welcome coverage below
    // `welcome_floor`.
    for route in [&joined, &founder] {
        account.goal(route, post_since);
        account.live_boundary(route, RELAY, pre_since, welcome_floor - 1);
        host.tails.stand(route, RELAY, post_since);
    }
    record_caps(&account.app, RELAY, caps(500, true), t0);

    // `recheck::survey` must skip `joined` (nothing covered >= welcome_floor)
    // and schedule `founder` (`welcome_floor == None`).
    let surveyed = host.survey(test_policy()).await;
    assert!(
        surveyed
            .rechecks
            .iter()
            .all(|candidate| candidate.key.route != joined),
        "periodic recheck survey must skip pre-Welcome coverage below welcome_floor"
    );
    assert!(
        surveyed
            .rechecks
            .iter()
            .any(|candidate| candidate.key.route == founder),
        "founder route (welcome_floor == None) must still be surveyed below welcome_floor"
    );

    // `recheck::owed` must agree with `recheck::survey` on normal turns and
    // bypass `welcome_floor` when `DebtTurn::repair_until.is_some()`.
    let tails = host.tails.read();
    let empty_held = BTreeMap::new();
    let noop_audit = |_: Option<&[u8]>, _: AuditEventKind| {};
    let periodic_turn = DebtTurn {
        app: &account.app,
        routes: &routes,
        inbox: INBOX_KEY,
        now: t0,
        tails: &tails,
        live_counts: &[],
        live_held_frames: &empty_held,
        audit: &noop_audit,
        audits: false,
        repair_until: None,
    };
    let repair_turn = DebtTurn {
        repair_until: Some(t0),
        ..periodic_turn
    };
    let joined_key = unit_key(&joined, RELAY);
    let founder_key = unit_key(&founder, RELAY);
    let empty_pass = storage_sqlite::RecoveryRecheckPass::default();
    assert_eq!(
        recheck::owed(&periodic_turn, &joined_route, &joined_key, empty_pass).unwrap(),
        None,
        "periodic recheck::owed must ignore pre-Welcome coverage below welcome_floor"
    );
    assert!(
        recheck::owed(&periodic_turn, &founder_route, &founder_key, empty_pass)
            .unwrap()
            .is_some(),
        "founder route must owe pre-Welcome coverage in periodic recheck::owed"
    );
    assert!(
        recheck::owed(&repair_turn, &joined_route, &joined_key, empty_pass)
            .unwrap()
            .is_some(),
        "explicit repair (repair_until.is_some()) must owe pre-Welcome coverage"
    );

    // Running periodic steps must defer freshly seeded `founder` by 24h, then
    // once due recheck only `founder` and never fetch `pre_joined`.
    let (mut runner, _handle) = runner(&host, test_policy());
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );
    clock.advance_to(t0 + RUNNER_RECHECK_INTERVAL_SECS);
    let summary = ran(runner.step().await);
    assert!(summary.recheck);
    assert_eq!(summary.key.route, founder);
    assert_eq!(relay.fetched_ids(), vec![pre_founder.id]);
    assert!(
        idle(runner.step().await).is_some(),
        "joined route must not run periodic recheck when only pre-Welcome history is covered"
    );
    assert!(
        !relay.fetched_ids().contains(&pre_joined.id),
        "pre-Welcome event must not be fetched by periodic recheck"
    );

    // Step B: cover post-Welcome history >= welcome_floor on `joined` (and
    // leave the pre-Welcome coverage in place). Fresh coverage is seeded once
    // and deferred by 24h; once due, periodic recheck must compare strictly at
    // or above `welcome_floor` and fetch only `post_joined`.
    let t_step_b = clock.now();
    account.live_boundary(&joined, RELAY, post_since, t0 - 1);
    host.tails.stand(&joined, RELAY, t0);
    assert_eq!(
        idle(runner.step().await),
        Some(t_step_b + RUNNER_RECHECK_INTERVAL_SECS)
    );
    clock.advance_to(t_step_b + RUNNER_RECHECK_INTERVAL_SECS);
    let surveyed = host.survey(test_policy()).await;
    let joined_candidate = surveyed
        .rechecks
        .iter()
        .find(|candidate| candidate.key.route == joined)
        .expect("joined route must be surveyed once post-Welcome history is covered");
    assert_eq!(joined_candidate.position, welcome_floor);
    assert_eq!(joined_candidate.owed_seconds, (t0 - 1) - post_since + 1);

    let compared_before = relay.comparisons().len();
    let summary = ran(runner.step().await);
    assert!(summary.recheck);
    assert_eq!(summary.key.route, joined);
    let joined_windows = &relay.comparisons()[compared_before..];
    assert!(!joined_windows.is_empty());
    assert!(
        joined_windows
            .iter()
            .all(|window| window.since >= welcome_floor),
        "periodic recheck::begin must clamp comparisons to welcome_floor"
    );
    let fetched: BTreeSet<EventId> = relay.fetched_ids().into_iter().collect();
    assert!(fetched.contains(&post_joined.id));
    assert!(
        !fetched.contains(&pre_joined.id),
        "periodic recheck must still skip pre-Welcome event below welcome_floor"
    );

    // Step C: explicit repair (`repair_until.is_some()`) bypasses `welcome_floor`
    // and compares down to the retention floor, fetching `pre_joined`.
    host.routes
        .lock()
        .unwrap()
        .retain(|route| route.route == joined);
    account.live_boundary(&joined, RELAY, retention_floor, t0 - 1);
    let compared_before = relay.comparisons().len();
    let end = runner
        .repair(&PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(
        matches!(end, RepairEnd::Covered),
        "explicit repair must cover and recheck down to retention floor"
    );
    let repair_windows = &relay.comparisons()[compared_before..];
    assert!(
        repair_windows
            .iter()
            .any(|window| window.since < welcome_floor),
        "explicit repair must compare below welcome_floor for the Welcome-joined route"
    );
    assert!(
        relay.fetched_ids().contains(&pre_joined.id),
        "explicit repair must recover events below welcome_floor"
    );
}

/// An initial Welcome join (`install_epoch == 0`) must NEVER retire history as
/// `BeforeThisCopy` or set a rejoin copy floor in `account_recovery_copies`.
/// A valid post-Welcome commit whose sender clock ran 20 minutes slow
/// (`created_at == welcome - 20m`, below the 15-minute `welcome_floor`) is
/// skipped by periodic recheck, yet remains cleanly reachable and recoverable
/// whenever `Loss` or `EpochGap` widens the route's goal below `welcome_floor`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clock_skewed_post_welcome_commit_remains_recoverable_on_epoch_gap_and_loss() {
    use cgka_traits::storage::GroupStorage;

    let mut fixture =
        crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on(
            vec![RELAY.into()],
            None,
            Some(Duration::from_secs(120)),
        )
        .await;
    let app = fixture.storage.app_storage();
    let clock = Clock::new();
    let now = clock.now();
    let welcome_at = now - 2 * HOUR;
    let welcome_floor = crate::history_floor(welcome_at).0;
    let commit_at = welcome_at - 20 * 60;
    assert!(
        commit_at < welcome_floor,
        "20m slow clock commit must lie strictly below the 15m welcome_floor"
    );

    // Initial Welcome join (`join_epoch == 0`, `install_epoch == 0`).
    let mut record = fixture.storage.get_group(&fixture.group).unwrap();
    record.join_epoch = cgka_traits::EpochId(0);
    record.local_copy_install_epoch = cgka_traits::EpochId(0);
    record.local_copy_welcome_created_at = Some(TransportTime(welcome_at));
    fixture.storage.put_group(&record).unwrap();

    // Settle initial join: must NOT write any `BeforeThisCopy` span, copy floor,
    // or rejoin notice.
    fixture.client.settle_recovery_rejoins(&app, now).unwrap();
    let runner_route = fixture
        .client
        .recovery_runner_routes_at(now)
        .unwrap()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(fixture.group.as_slice()))
        .expect("joined group route");
    assert_eq!(runner_route.welcome_floor, Some(welcome_floor));
    let route = runner_route.route.clone();
    let Route::Group(nostr_group_id) = route else {
        unreachable!("group route");
    };
    assert_eq!(
        app.recovery_copy(fixture.group.as_slice()).unwrap(),
        Some(storage_sqlite::RecoveryCopy::Settled(0))
    );
    assert_eq!(
        app.recovery_copy_floor(fixture.group.as_slice()).unwrap(),
        None,
        "initial Welcome join must not write a rejoin copy floor"
    );
    assert_eq!(
        app.recovery_route_copy_floor(&route).unwrap(),
        0,
        "initial Welcome join must not clamp route copy floor"
    );
    assert!(
        app.recovery_unit_spans(&route, RELAY).unwrap().iter().all(
            |span| span.retired != Some(storage_sqlite::RecoverySpanRetirement::BeforeThisCopy)
        ),
        "initial Welcome join must write zero BeforeThisCopy spans"
    );
    assert!(
        fixture.client.history_notices().unwrap().is_empty(),
        "initial Welcome join must raise no BeforeRejoin notice"
    );

    let skewed_for_loss = event(nostr_group_id, commit_at);
    let skewed_for_gap = event(nostr_group_id, commit_at + 1);
    let admitted: AdmittedLog = Arc::default();

    // Seed coverage across `[commit_at - 60, now - 1]` and NIP-77 caps on RELAY.
    let window_start = commit_at - 60;
    set_goal(&app, &route, welcome_floor);
    record_boundary(&app, &route, RELAY, window_start, now - 1, now);
    record_caps(&app, RELAY, caps(500, true), now);

    // Phase A: periodic recheck skips `[window_start, welcome_floor - 1]` and
    // does not fetch the 20m clock-skewed commit. Explicitly arm the recheck so
    // Phase A actually executes the comparison instead of deferring 24h.
    app.make_recovery_recheck_due(&route, Some(RELAY), None)
        .unwrap();
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![skewed_for_loss.clone()])
        .build();
    let host = TestHost::reading(
        app.clone(),
        None,
        &admitted,
        &clock,
        vec![runner_route.clone()],
        &[&relay],
    );
    host.tails.stand(&route, RELAY, now);
    let (mut loss_runner, _handle) = runner(&host, test_policy());
    let _ = run_until_idle(&mut loss_runner, 4).await;
    assert!(
        !relay.comparisons().is_empty(),
        "Phase A must actually execute the periodic recheck"
    );
    assert!(
        relay
            .comparisons()
            .iter()
            .all(|window| window.since >= welcome_floor),
        "periodic recheck must stay at or above welcome_floor"
    );
    assert!(
        admitted.lock().unwrap().is_empty(),
        "periodic recheck must not fetch below welcome_floor"
    );

    // Phase B: `Loss` widens the goal below `welcome_floor`, and the runner
    // reaches and recovers `skewed_for_loss`.
    app.record_account_recovery_loss_bounded(
        "alice",
        storage_sqlite::RecoveryLossCause::NotificationConsumer,
        11,
        1,
        now,
        Some(window_start),
    )
    .unwrap();
    fixture.client.synchronize_recovery_loss(&app).unwrap();
    let _ = run_until_idle(&mut loss_runner, 6).await;
    assert!(
        admitted
            .lock()
            .unwrap()
            .iter()
            .any(|(_, id)| id == skewed_for_loss.id.as_bytes()),
        "Loss below welcome_floor must reach and recover the clock-skewed commit"
    );

    // Phase C: Re-cover `[window_start, now - 1]`, hold `skewed_for_loss`, and
    // arm an `EpochGap`. Because no `BeforeThisCopy` copy floor was written for
    // the initial join, the `EpochGap` visit reaches down to the widened goal
    // below `welcome_floor` and recovers `skewed_for_gap` cleanly.
    record_boundary(&app, &route, RELAY, window_start, now - 1, now);
    let held_item = inventory_item(&skewed_for_loss);
    app.record_reconciliation_items(std::iter::once((&route, &held_item)))
        .unwrap();
    let relay_gap = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![skewed_for_loss, skewed_for_gap.clone()])
        .build();
    let host_gap = TestHost::reading(
        app.clone(),
        None,
        &admitted,
        &clock,
        vec![runner_route],
        &[&relay_gap],
    );
    host_gap.tails.stand(&route, RELAY, now);
    fixture
        .client
        .arm_epoch_gap_recovery(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(fixture.group.as_slice()),
            stalled_epoch: 1,
        }])
        .unwrap();
    let (mut runner_gap, _handle_gap) = runner(&host_gap, test_policy());
    let _ = run_until_idle(&mut runner_gap, 6).await;
    assert!(
        admitted
            .lock()
            .unwrap()
            .iter()
            .any(|(_, id)| id == skewed_for_gap.id.as_bytes()),
        "EpochGap visit must reach below welcome_floor and recover the clock-skewed post-Welcome commit"
    );
}

/// Brand-new units — both initial debt catch-up units and `LiveBoundary`-only
/// units with no prior `account_recovery_units` row — defer their first
/// periodic NIP-77 re-check by one full 24h interval instead of triggering an
/// immediate full-window comparison right after catch-up. Steady-state idle
/// turns after baseline seeding perform zero SQLite writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_debt_catchup_and_live_boundary_defer_first_recheck_by_interval() {
    assert_eq!(RUNNER_RECHECK_INTERVAL_SECS, 24 * HOUR);
    let (account, clock, t0) = timed_account();
    let floor = t0 - DAY;
    let debt_route = group(1);
    let live_route = group(2);
    let debt_events = every([1; 32], floor, t0, 4 * HOUR);
    let live_events = every([2; 32], floor, t0, 4 * HOUR);
    let late_live = event([2; 32], floor + 90 * 60);
    account.hold(&live_route, &live_events);

    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(
            debt_events
                .iter()
                .chain(&live_events)
                .chain(std::iter::once(&late_live))
                .cloned()
                .collect(),
        )
        .build();
    let host = account.route_host(&clock, &[&debt_route, &live_route], &relay);
    account.goal(&debt_route, floor);
    account.goal(&live_route, floor);
    account.live_boundary(&live_route, RELAY, floor, t0 - 1);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    host.tails.stand(&debt_route, RELAY, t0);
    host.tails.stand(&live_route, RELAY, t0);

    let (mut runner, _handle) = runner(&host, test_policy());

    // Initial catch-up sweeps `debt_route` and seeds its unit row with `t0`.
    let caught_up = ran(runner.step().await);
    assert_eq!(
        (caught_up.key.route, caught_up.recheck, caught_up.outcome,),
        (debt_route.clone(), false, Outcome::Advanced)
    );
    assert!(account.debt(&debt_route, RELAY, t0 - 1).is_empty());

    // Immediately after catch-up, NEITHER `debt_route` nor `live_route` runs a
    // NIP-77 re-check: the runner idles until `t0 + 24h`, seeding `live_route`
    // once.
    let first_due = t0 + RUNNER_RECHECK_INTERVAL_SECS;
    assert_eq!(idle(runner.step().await), Some(first_due));
    assert!(
        relay.comparisons().is_empty(),
        "zero NIP-77 re-checks may run immediately after initial catch-up or LiveBoundary coverage"
    );
    assert_eq!(
        account
            .unit(&debt_route, RELAY)
            .recheck
            .completed_at_seconds,
        Some(t0)
    );
    assert_eq!(
        account
            .unit(&live_route, RELAY)
            .recheck
            .completed_at_seconds,
        Some(t0)
    );

    // Steady-state idle step before `first_due` takes zero SQLite writes.
    clock.advance_to(first_due - 1);
    static STEADY_IDLE_WRITES: AtomicUsize = AtomicUsize::new(0);
    fn count_steady_idle_writes(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
            && is_write_sql(sql)
        {
            STEADY_IDLE_WRITES.fetch_add(1, Ordering::Relaxed);
        }
    }
    STEADY_IDLE_WRITES.store(0, Ordering::Relaxed);
    account
        ._storage
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(count_steady_idle_writes),
        )
        .unwrap();
    assert_eq!(idle(runner.step().await), Some(first_due));
    account
        ._storage
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
        .unwrap();
    assert_eq!(
        STEADY_IDLE_WRITES.load(Ordering::Relaxed),
        0,
        "steady-state idle step must perform zero SQLite writes"
    );
    assert!(relay.comparisons().is_empty());

    // At `t0 + 24h`, both routes run their first periodic NIP-77 re-check.
    clock.advance_to(first_due);
    let first = ran(runner.step().await);
    let second = ran(runner.step().await);
    assert!(first.recheck && second.recheck);
    let rechecked_routes: BTreeSet<_> = [first.key.route, second.key.route].into_iter().collect();
    assert_eq!(
        rechecked_routes,
        BTreeSet::from([debt_route.clone(), live_route.clone()])
    );
    assert!(relay.fetched_ids().contains(&late_live.id));
    assert_eq!(
        idle(runner.step().await),
        Some(first_due + RUNNER_RECHECK_INTERVAL_SECS)
    );
}

/// After a relay cooldown lasting longer than 1h, the post-cooldown NIP-77
/// re-check compares ONLY `[cooldown_since - 15m, now]` instead of re-scanning
/// 30 days of already-covered history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_cooldown_recheck_compares_only_outage_window_plus_skew() {
    use super::super::policy::RUNNER_RECHECK_COOLDOWN_SKEW_SECS;

    let (account, clock, t0, route) = group_account();
    let probe_route = group(2);
    let floor = t0 - 25 * DAY;
    let outage_since = t0 + 100;
    let recovered = outage_since + 2 * HOUR;
    let expected_from = outage_since - RUNNER_RECHECK_COOLDOWN_SKEW_SECS;

    let old_late = event([1; 32], t0 - 10 * DAY);
    let skew_late = event([1; 32], outage_since - 10 * 60);
    let outage_late = event([1; 32], outage_since + HOUR);
    let held = vec![event([1; 32], t0 - 20 * DAY), event([1; 32], t0 - HOUR)];
    account.hold(&route, &held);

    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(
            held.into_iter()
                .chain([old_late.clone(), skew_late.clone(), outage_late.clone()])
                .collect(),
        )
        .build();
    let host = account.route_host(&clock, &[&route, &probe_route], &relay);
    account.goal(&route, floor);
    account.live_boundary(&route, RELAY, floor, t0 - 1);
    account.rechecked(&route, RELAY, t0);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    host.tails.stand(&route, RELAY, t0);

    // Put RELAY into a >1h cooldown starting at `outage_since` via 3
    // unreachable attempts on `probe_route`.
    let policy = test_policy();
    let probe = |at, outcome| {
        record_attempt(&account.app, &probe_route, RELAY, outcome, &policy.unit, at);
    };
    clock.advance_to(outage_since);
    for _ in 0..policy.unit.cooldown_after_unreachable {
        probe(outage_since, Outcome::Unreachable);
    }

    // 2 hours later, RELAY recovers: live coverage advances over `[t0, recovered - 1]`
    // and an answered quantum ends the cooldown spell, scoping `route`'s
    // re-check to `[outage_since - 15m, recovered]`.
    clock.advance_to(recovered);
    account.live_boundary(&route, RELAY, t0, recovered - 1);
    host.tails.stand(&route, RELAY, recovered);
    account.goal(&probe_route, recovered - 60);
    account.live_boundary(&probe_route, RELAY, recovered - 60, recovered - 1);
    host.tails.stand(&probe_route, RELAY, recovered);
    probe(recovered, Outcome::Advanced);
    account.rechecked(&probe_route, RELAY, recovered);

    let pass_before = account.unit(&route, RELAY).recheck;
    assert_eq!(pass_before.position_seconds, Some(expected_from));
    assert_eq!(pass_before.completed_at_seconds, Some(t0));

    let (mut runner, _handle) = runner(&host, policy);
    let summary = ran(runner.step().await);
    assert!(summary.recheck);
    assert_eq!(summary.key.route, route);

    let windows = relay.comparisons();
    assert!(!windows.is_empty());
    assert!(
        windows.iter().all(|window| window.since >= expected_from),
        "post-cooldown recheck must never compare before cooldown_since - skew ({expected_from}); got {windows:?}"
    );
    let fetched: BTreeSet<_> = relay.fetched_ids().into_iter().collect();
    assert!(
        fetched.contains(&skew_late.id),
        "late event inside the 15m pre-cooldown skew window must be fetched"
    );
    assert!(
        fetched.contains(&outage_late.id),
        "late event during the outage must be fetched"
    );
    assert!(
        !fetched.contains(&old_late.id),
        "10-day-old history outside [cooldown_since - skew, now] must NOT be re-compared"
    );
    assert_eq!(account.unit(&route, RELAY).recheck.position_seconds, None);
    assert_eq!(
        account.unit(&route, RELAY).recheck.completed_at_seconds,
        Some(t0),
        "completing a scoped outage recheck must preserve the prior full-pass timestamp"
    );
    // Next due full pass stays at `t0 + 24h`, NOT `recovered + 24h`.
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );

    // Repeated long cooldowns before `t0 + 24h` keep running scoped outage
    // passes without postponing the 24h full pass; once `t0 + 24h` arrives, the
    // full pass runs from the window floor and discovers `old_late`.
    let outage2_since = t0 + 18 * HOUR;
    let outage2_end = outage2_since + 2 * HOUR;
    let expected_from2 = outage2_since - RUNNER_RECHECK_COOLDOWN_SKEW_SECS;
    clock.advance_to(outage2_since);
    for _ in 0..policy.unit.cooldown_after_unreachable {
        probe(outage2_since, Outcome::Unreachable);
    }
    clock.advance_to(outage2_end);
    account.live_boundary(&route, RELAY, recovered, outage2_end - 1);
    host.tails.stand(&route, RELAY, outage2_end);
    account.live_boundary(&probe_route, RELAY, recovered, outage2_end - 1);
    host.tails.stand(&probe_route, RELAY, outage2_end);
    probe(outage2_end, Outcome::Advanced);
    account.rechecked(&probe_route, RELAY, outage2_end);

    assert_eq!(
        account.unit(&route, RELAY).recheck.position_seconds,
        Some(expected_from2)
    );
    assert_eq!(
        account.unit(&route, RELAY).recheck.completed_at_seconds,
        Some(t0)
    );
    let compared_before_2 = relay.comparisons().len();
    let scoped2 = ran(runner.step().await);
    assert!(scoped2.recheck);
    assert_eq!(scoped2.key.route, route);
    assert!(
        relay.comparisons()[compared_before_2..]
            .iter()
            .all(|window| window.since >= expected_from2)
    );
    assert!(
        !relay.fetched_ids().contains(&old_late.id),
        "second scoped outage pass still skips 10-day-old history"
    );
    assert_eq!(
        account.unit(&route, RELAY).recheck.completed_at_seconds,
        Some(t0)
    );
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS),
        "repeated scoped outage passes must never push out the 24h full-pass deadline"
    );

    // At `t0 + 24h`, the full periodic pass runs on schedule, scans from the
    // window floor, discovers `old_late`, and advances `completed_at_seconds`.
    let full_due = t0 + RUNNER_RECHECK_INTERVAL_SECS;
    clock.advance_to(full_due);
    account.live_boundary(&route, RELAY, outage2_end, full_due - 1);
    host.tails.stand(&route, RELAY, full_due);
    let full = ran(runner.step().await);
    assert!(full.recheck);
    assert_eq!(full.key.route, route);
    assert!(
        relay.fetched_ids().contains(&old_late.id),
        "scheduled 24h full pass must discover older backdated events outside outage windows"
    );
    assert_eq!(
        account.unit(&route, RELAY).recheck.completed_at_seconds,
        Some(full_due)
    );
}

/// mdk#5208: on an unpaused account with no outstanding debt and N due
/// daily NIP-77 recheck routes on one relay (including when a conversation is
/// open with `window: true`), background replanning reuses the survey's
/// remaining recheck candidates instead of running a full account survey after
/// every lane completion (2 surveys instead of N + 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daily_rechecks_reuse_planning_survey_across_8_and_24_due_routes() {
    for (route_count, open_window) in [(8usize, false), (24usize, true)] {
        let (account, clock, t0) = timed_account();
        let relay = ModelRelay::new(RELAY, caps(500, true)).build();
        record_caps(&account.app, RELAY, caps(500, true), t0);
        let mut routes = Vec::with_capacity(route_count);
        let mut runner_routes = Vec::with_capacity(route_count);
        for index in 0..route_count {
            let route = group(0x40 + index as u8);
            account.goal(&route, t0 - DAY);
            account.live_boundary(&route, RELAY, t0 - DAY, t0 - 1);
            account.rechecked(&route, RELAY, t0 - RUNNER_RECHECK_INTERVAL_SECS);
            account.recheck_due(&route);
            let mut rr = required(&route, &[RELAY]);
            if open_window && index == 0 {
                rr.window = true;
            }
            runner_routes.push(rr);
            routes.push(route);
        }
        let host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            host.tails.stand(route, RELAY, t0);
        }
        let (runner, handle) = runner(&host, test_policy());
        let task = runner.spawn();

        wait_until("all due rechecks complete", WAIT, || {
            relay.comparisons().len() >= route_count
        })
        .await;
        wait_until("final no-work survey settles", WAIT, || {
            routes.iter().all(|route| {
                account
                    .unit(route, RELAY)
                    .recheck
                    .completed_at_seconds
                    .is_some_and(|at| at >= t0)
            })
        })
        .await;

        handle.shutdown();
        let _ = task.await;

        assert_eq!(
            relay.comparisons().len(),
            route_count,
            "every due route ({route_count}) must complete its comparison once"
        );
        assert!(
            host.surveys() <= 2,
            "expected <= 2 full account surveys for {route_count} due rechecks (open_window={open_window}), got {}",
            host.surveys()
        );
    }
}

/// mdk#5208: cached recheck planning must invalidate immediately WHILE
/// candidates remain in the cache when (1) a recheck stages late events (so
/// admission runs promptly before the rest of the burst), (2) new debt arrives
/// during an active lane, (3) maintenance pauses mid-burst, or (4) relay
/// connectivity changes mid-burst.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recheck_plan_cache_invalidates_on_staged_events_debt_pause_and_relay_change() {
    // Case 1: first due route discovers a late event; the cache must drop so
    // the fresh survey admits it BEFORE the remaining due routes finish.
    {
        let (account, clock, t0) = timed_account();
        let first_route = group(0x70);
        let late_event = every([0x70; 32], t0 - HOUR / 2, t0 - HOUR / 2 + 1, 1)
            .into_iter()
            .next()
            .unwrap();
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(vec![late_event.clone()])
            .build();
        // Hold request 2 (comparison for route 1, after route 0's comparison
        // [req 0] and fetch-by-id [req 1]) so we can verify admission happens
        // immediately after route 0 finishes.
        relay.gate.hold_from(2);
        record_caps(&account.app, RELAY, caps(500, true), t0);
        let mut routes = Vec::new();
        let mut runner_routes = Vec::new();
        for index in 0..4usize {
            let route = if index == 0 {
                first_route.clone()
            } else {
                group(0x70 + index as u8)
            };
            account.goal(&route, t0 - DAY);
            account.live_boundary(&route, RELAY, t0 - DAY, t0 - 1);
            account.rechecked(&route, RELAY, t0 - RUNNER_RECHECK_INTERVAL_SECS);
            account.recheck_due(&route);
            runner_routes.push(required(&route, &[RELAY]));
            routes.push(route);
        }
        let host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            host.tails.stand(route, RELAY, t0);
        }
        let (runner, handle) = runner(&host, test_policy());
        let task = runner.spawn();

        wait_until("second route comparison reaches gate", WAIT, || {
            relay.gate.waiting() == 1
        })
        .await;
        assert!(
            host.surveys() >= 2,
            "staging a late event on route 0 must invalidate the recheck cache and trigger a fresh survey before route 1 (surveys={})",
            host.surveys()
        );
        assert_eq!(
            account.admitted_events(),
            1,
            "late event discovered on route 0 must be admitted before remaining burst routes run"
        );
        relay.gate.open();
        wait_until("all 4 routes complete", WAIT, || {
            relay.comparisons().len() >= 4
        })
        .await;
        handle.shutdown();
        let _ = task.await;
    }

    // Helper for mid-burst invalidation cases: hold comparison #1 (second
    // route) so 6 remaining routes sit in `CachedRecheckPlan`.
    let setup_mid_burst = |base: u8| {
        let (account, clock, t0) = timed_account();
        let relay = ModelRelay::new(RELAY, caps(500, true)).build();
        // Request 0 is route 0's comparison; request 1 is route 1's comparison
        // (picked from cache). Hold request 1 while routes 2..8 stay cached.
        relay.gate.hold_from(1);
        record_caps(&account.app, RELAY, caps(500, true), t0);
        let mut routes = Vec::new();
        let mut runner_routes = Vec::new();
        for index in 0..8usize {
            let route = group(base + index as u8);
            account.goal(&route, t0 - DAY);
            account.live_boundary(&route, RELAY, t0 - DAY, t0 - 1);
            account.rechecked(&route, RELAY, t0 - RUNNER_RECHECK_INTERVAL_SECS);
            account.recheck_due(&route);
            runner_routes.push(required(&route, &[RELAY]));
            routes.push(route);
        }
        let host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            host.tails.stand(route, RELAY, t0);
        }
        (account, clock, t0, relay, routes, host)
    };

    // Case 2: new debt + wake mid-burst invalidates cached plan immediately.
    {
        let (account, _clock, t0, relay, routes, host) = setup_mid_burst(0x80);
        let (runner, handle) = runner(&host, test_policy());
        let task = runner.spawn();
        wait_until("route 1 comparison held at gate", WAIT, || {
            relay.gate.waiting() == 1
        })
        .await;
        assert_eq!(host.surveys(), 1, "route 1 must have come from cache");

        let debt_route = &routes[7];
        account.goal(debt_route, t0 - 2 * DAY);
        handle.wake_only();
        // Fresh survey must run BEFORE the gated cached comparison finishes.
        wait_until(
            "fresh survey runs while route 1 is still held",
            WAIT,
            || host.surveys() >= 2,
        )
        .await;
        assert!(
            relay.comparisons().len() <= 2,
            "fresh survey must precede remaining cached comparisons (got {})",
            relay.comparisons().len()
        );
        relay.gate.open();
        wait_until("fresh survey clears mid-burst debt", WAIT, || {
            account.debt(debt_route, RELAY, t0 - 1).is_empty()
        })
        .await;
        handle.shutdown();
        let _ = task.await;
    }

    // Case 3: pause mid-burst invalidates cached plan and stops further
    // quiet rechecks until resumed.
    {
        let (_account, _clock, _t0, relay, _routes, host) = setup_mid_burst(0x90);
        let (runner, handle) = runner(&host, test_policy());
        let task = runner.spawn();
        wait_until("route 1 comparison held at gate", WAIT, || {
            relay.gate.waiting() == 1
        })
        .await;
        assert_eq!(host.surveys(), 1);

        handle.set_paused(true);
        relay.gate.open();
        wait_until("pause triggers fresh survey", WAIT, || host.surveys() >= 2).await;
        assert!(
            relay.comparisons().len() <= 2,
            "pausing mid-burst must stop remaining cached rechecks (got {} comparisons)",
            relay.comparisons().len()
        );
        handle.shutdown();
        let _ = task.await;
    }

    // Case 4: relay connection change mid-burst invalidates cached plan and
    // triggers a fresh survey before remaining routes run.
    {
        let (_account, _clock, t0, relay, _routes, host) = setup_mid_burst(0xA0);
        let (runner, handle) = runner(&host, test_policy());
        let task = runner.spawn();
        wait_until("route 1 comparison held at gate", WAIT, || {
            relay.gate.waiting() == 1
        })
        .await;
        assert_eq!(host.surveys(), 1);

        host.connections
            .send_replace(BTreeMap::from([(RELAY.to_owned(), t0 + 1)]));
        // Fresh survey must run BEFORE the gated cached comparison finishes.
        wait_until(
            "relay connection change triggers fresh survey mid-burst",
            WAIT,
            || host.surveys() >= 2,
        )
        .await;
        assert!(
            relay.comparisons().len() <= 2,
            "fresh survey must precede remaining cached comparisons (got {})",
            relay.comparisons().len()
        );
        relay.gate.open();
        wait_until(
            "all 8 comparisons complete after reconnect survey",
            WAIT,
            || relay.comparisons().len() >= 8,
        )
        .await;
        handle.shutdown();
        let _ = task.await;
    }

    // Case 5: an incomplete recheck (cut short by compare_quantum, leaving
    // `RecheckSettled::complete == false`) must invalidate the cached plan so
    // any route pacing / demotion update is observed by a fresh survey before
    // the next cached route starts.
    {
        let (account, clock, t0) = timed_account();
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .comparing_slower_by(Duration::from_millis(200))
            .build();
        relay.gate.hold_from(1);
        record_caps(&account.app, RELAY, caps(500, true), t0);
        let mut routes = Vec::new();
        let mut runner_routes = Vec::new();
        for index in 0..4usize {
            let route = group(0xB0 + index as u8);
            account.goal(&route, t0 - DAY);
            account.live_boundary(&route, RELAY, t0 - DAY, t0 - 1);
            account.rechecked(&route, RELAY, t0 - RUNNER_RECHECK_INTERVAL_SECS);
            account.recheck_due(&route);
            runner_routes.push(required(&route, &[RELAY]));
            routes.push(route);
        }
        let host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            host.tails.stand(route, RELAY, t0);
        }
        let policy = RecoveryRunnerPolicy {
            compare_quantum: Duration::from_millis(50),
            ..test_policy()
        };
        let (runner, handle) = runner(&host, policy);
        let task = runner.spawn();

        wait_until(
            "second comparison reaches gate after incomplete first recheck",
            WAIT,
            || relay.gate.waiting() == 1,
        )
        .await;
        assert!(
            host.surveys() >= 2,
            "incomplete recheck (complete=false) must invalidate cached plan before next route (surveys={})",
            host.surveys()
        );
        relay.gate.open();
        handle.shutdown();
        let _ = task.await;
    }
}

/// mdk#5208: verify the three scheduling invalidation invariants directly:
/// 1. `recheck_caps_rearmed` on a settled clean recheck drops `cached_rechecks`
///    so newly re-armed sibling debt runs before the next cached recheck.
/// 2. `plan.probe_due` expires `cached_rechecks` as soon as `now >= probe_due`.
/// 3. A wake arriving after `plan.wake_gen` was snapshotted before the survey
///    invalidates `cached_rechecks` even if a clean completion wins biased select.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_recheck_plan_invalidates_on_caps_rearm_probe_due_and_pending_wake() {
    let (account, clock, t0) = timed_account();
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    record_caps(&account.app, RELAY, caps(500, true), t0);
    let route_a = group(0xC1);
    let route_b = group(0xC2);
    for route in [&route_a, &route_b] {
        account.goal(route, t0 - DAY);
        account.live_boundary(route, RELAY, t0 - DAY, t0 - 1);
        account.rechecked(route, RELAY, t0 - RUNNER_RECHECK_INTERVAL_SECS);
        account.recheck_due(route);
    }
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route_a, &[RELAY]), required(&route_b, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&route_a, RELAY, t0);
    host.tails.stand(&route_b, RELAY, t0);

    let survey = host.survey(test_policy()).await;
    assert_eq!(survey.rechecks.len(), 2);
    let cand_a = survey.rechecks[0].clone();
    let cand_b = survey.rechecks[1].clone();

    // 1. `recheck_caps_rearmed == true` invalidates `cached_rechecks`.
    {
        let (mut runner, _handle) = runner(&host, test_policy());
        runner.cached_rechecks = Some(CachedRecheckPlan {
            rechecks: vec![cand_b.clone()],
            probe_due: None,
            raw_hints: PriorityHints::default(),
            surveyed_at: t0,
            admission_due: None,
            wake_gen: *runner.wake.borrow(),
            connectivity_gen: runner.seen_connectivity_restored,
            renew_windows_gen: runner.seen_renew_windows,
            staged_events_gen: runner
                .signals
                .staged_events
                .load(std::sync::atomic::Ordering::Acquire),
            fence_due: None,
        });
        let meta = LaneMeta {
            relay: RELAY.to_owned(),
            groups: Vec::new(),
            unit_keys: vec![cand_a.key.clone()],
            probe_since: None,
            heard_retry: false,
            connectivity_gen: runner.seen_connectivity_restored,
        };
        let mut in_flight = InFlightLanes::default();
        in_flight.insert(&meta);
        let outcome = LaneOutcome::ran_units(
            meta,
            vec![SettledUnit {
                candidate: cand_a,
                report: None,
                outcome: RecoveryUnitOutcome::NoProgress,
                recheck_moved: true,
                recheck_complete: true,
                recheck_caps_rearmed: true,
                recheck_invalidated_cache: false,
                served: Served::Keep,
            }],
            true,
            false,
            quantum::BatchSuppression::None,
        );
        runner.finish_background_lane(outcome, &mut in_flight);
        assert!(
            runner.cached_rechecks.is_none(),
            "caps re-arming during a clean recheck must invalidate cached_rechecks"
        );
    }

    // 2. `probe_due` expires `cached_rechecks` when `now >= probe_due`.
    {
        let (mut runner, _handle) = runner(&host, test_policy());
        runner.cached_rechecks = Some(CachedRecheckPlan {
            rechecks: vec![cand_b.clone()],
            probe_due: Some(t0 + 10),
            raw_hints: PriorityHints::default(),
            surveyed_at: t0,
            admission_due: None,
            wake_gen: *runner.wake.borrow(),
            connectivity_gen: runner.seen_connectivity_restored,
            renew_windows_gen: runner.seen_renew_windows,
            staged_events_gen: runner
                .signals
                .staged_events
                .load(std::sync::atomic::Ordering::Acquire),
            fence_due: None,
        });
        clock.advance_to(t0 + 10);
        let mut lanes = tokio::task::JoinSet::new();
        let mut in_flight = InFlightLanes::default();
        let cancel = CancellationToken::new();
        let exit = runner.try_take_cached_rechecks(&mut lanes, &mut in_flight, &cancel, &cancel);
        assert!(
            exit.is_none() && runner.cached_rechecks.is_none(),
            "cached_rechecks must expire once now >= probe_due"
        );
    }

    // 3. Interleaved wake arriving after `plan.wake_gen` snapshot invalidates
    //    `cached_rechecks` even before the select! wake arm runs.
    {
        let (mut runner, handle) = runner(&host, test_policy());
        let snapshotted_wake_gen = *runner.wake.borrow_and_update();
        runner.cached_rechecks = Some(CachedRecheckPlan {
            rechecks: vec![cand_b],
            probe_due: None,
            raw_hints: PriorityHints::default(),
            surveyed_at: clock.now(),
            admission_due: None,
            wake_gen: snapshotted_wake_gen,
            connectivity_gen: runner.seen_connectivity_restored,
            renew_windows_gen: runner.seen_renew_windows,
            staged_events_gen: runner
                .signals
                .staged_events
                .load(std::sync::atomic::Ordering::Acquire),
            fence_due: None,
        });
        // Simulate a wake arriving while a survey/lane was in flight.
        handle.wake_only();
        let mut lanes = tokio::task::JoinSet::new();
        let mut in_flight = InFlightLanes::default();
        let cancel = CancellationToken::new();
        let exit = runner.try_take_cached_rechecks(&mut lanes, &mut in_flight, &cancel, &cancel);
        assert!(
            exit.is_none() && runner.cached_rechecks.is_none(),
            "wake arriving after snapshotted wake_gen must invalidate cached_rechecks"
        );
    }
}

/// mdk#5208: clean rechecks settling a cooling, degraded, demoted, probed, or
/// heard-retry route must invalidate `cached_rechecks` so the runner re-surveys
/// with the cleared cooldown/demotion state, and a silent cooling relay
/// speaking on `self.heard` must invalidate `cached_rechecks` before a biased
/// `lanes.join_next()` burst can starve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_recheck_plan_invalidates_on_recovered_relay_and_heard_spoke() {
    let (account, clock, t0) = timed_account();
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    record_caps(&account.app, RELAY, caps(500, true), t0);
    let route_a = group(0xC3);
    let route_b = group(0xC4);
    for route in [&route_a, &route_b] {
        account.goal(route, t0 - DAY);
        account.live_boundary(route, RELAY, t0 - DAY, t0 - 1);
        account.rechecked(route, RELAY, t0 - RUNNER_RECHECK_INTERVAL_SECS);
        account.recheck_due(route);
    }
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route_a, &[RELAY]), required(&route_b, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&route_a, RELAY, t0);
    host.tails.stand(&route_b, RELAY, t0);

    let survey = host.survey(test_policy()).await;
    assert_eq!(survey.rechecks.len(), 2);
    let base_a = survey.rechecks[0].clone();
    let cand_b = survey.rechecks[1].clone();

    let make_plan = |runner: &RecoveryRunner<_>| CachedRecheckPlan {
        rechecks: vec![cand_b.clone()],
        probe_due: None,
        raw_hints: PriorityHints::default(),
        surveyed_at: t0,
        admission_due: None,
        wake_gen: *runner.wake.borrow(),
        connectivity_gen: runner.seen_connectivity_restored,
        renew_windows_gen: runner.seen_renew_windows,
        staged_events_gen: runner
            .signals
            .staged_events
            .load(std::sync::atomic::Ordering::Acquire),
        fence_due: None,
    };

    // 1. Clean completion on a cooling, degraded, demoted, probed, or
    //    heard-retry route invalidates `cached_rechecks`.
    type CaseMutator = fn(&mut Candidate, &mut LaneMeta, u64);
    let cases: [(&str, CaseMutator); 5] = [
        ("relay_cooldown", |cand, _meta, now| {
            cand.relay_cooldown = Some((now - 30, now + 30));
        }),
        ("relay_unreachable_streak", |cand, _meta, _now| {
            cand.relay_unreachable_streak = 2;
        }),
        ("route_demoted", |cand, _meta, _now| {
            cand.route_demoted = true;
        }),
        ("probe_since", |_cand, meta, now| {
            meta.probe_since = Some(now - 5);
        }),
        ("heard_retry", |_cand, meta, _now| {
            meta.heard_retry = true;
        }),
    ];
    for (label, configure) in cases {
        let (mut runner, _handle) = runner(&host, test_policy());
        runner.cached_rechecks = Some(make_plan(&runner));
        let mut cand = base_a.clone();
        let mut meta = LaneMeta {
            relay: RELAY.to_owned(),
            groups: Vec::new(),
            unit_keys: vec![cand.key.clone()],
            probe_since: None,
            heard_retry: false,
            connectivity_gen: runner.seen_connectivity_restored,
        };
        configure(&mut cand, &mut meta, t0);
        let mut in_flight = InFlightLanes::default();
        in_flight.insert(&meta);
        let outcome = LaneOutcome::ran_units(
            meta,
            vec![SettledUnit {
                candidate: cand,
                report: None,
                outcome: RecoveryUnitOutcome::NoProgress,
                recheck_moved: true,
                recheck_complete: true,
                recheck_caps_rearmed: false,
                recheck_invalidated_cache: false,
                served: Served::Keep,
            }],
            true,
            false,
            quantum::BatchSuppression::None,
        );
        runner.finish_background_lane(outcome, &mut in_flight);
        assert!(
            runner.cached_rechecks.is_none(),
            "{label}: clean recheck settling recovered/probed route must invalidate cached_rechecks"
        );
    }

    // 2. A silent cooling relay speaking on `self.heard` invalidates
    //    `cached_rechecks` during `try_take_cached_rechecks`.
    {
        let (mut runner, _handle) = runner(&host, test_policy());
        let (heard_tx, heard_rx) = tokio::sync::watch::channel(std::collections::BTreeMap::new());
        let mut silent = std::collections::BTreeMap::new();
        silent.insert(transport_nostr::canonical_relay(RELAY), t0 - 10);
        runner.heard = Some(Heard {
            feed: heard_rx,
            silent,
        });
        runner.cached_rechecks = Some(make_plan(&runner));

        let mut spoken = std::collections::BTreeMap::new();
        spoken.insert(RELAY.to_owned(), t0);
        heard_tx.send(spoken).unwrap();

        let mut lanes = tokio::task::JoinSet::new();
        let mut in_flight = InFlightLanes::default();
        let cancel = CancellationToken::new();
        let exit = runner.try_take_cached_rechecks(&mut lanes, &mut in_flight, &cancel, &cancel);
        assert!(
            exit.is_none() && runner.cached_rechecks.is_none(),
            "silent cooling relay speaking on self.heard must invalidate cached_rechecks"
        );
        assert!(
            runner.heard.as_ref().unwrap().silent.is_empty(),
            "has_spoken must clear silent entries once consumed"
        );
    }

    // 3. A fence expiration appearing or maturing invalidates `cached_rechecks`.
    {
        let (mut runner, _handle) = runner(&host, test_policy());
        let mut plan = make_plan(&runner);
        plan.fence_due = Some(t0 + 15);
        runner.cached_rechecks = Some(plan);
        let mut lanes = tokio::task::JoinSet::new();
        let mut in_flight = InFlightLanes::default();
        let cancel = CancellationToken::new();
        // Host reports `next_fence_expiration() == None`, which differs from
        // `plan.fence_due == Some(t0 + 15)` -> fence transition invalidates cache.
        let exit = runner.try_take_cached_rechecks(&mut lanes, &mut in_flight, &cancel, &cancel);
        assert!(
            exit.is_none() && runner.cached_rechecks.is_none(),
            "fence transition must invalidate cached_rechecks"
        );
    }
}

/// mdk#5208: if relay A commits newly staged events mid-quantum and remains in
/// flight on window 2, a clean completion on relay B must invalidate
/// `cached_rechecks` immediately and run admission rather than starting
/// another cached comparison while relay A is still held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_recheck_plan_invalidates_when_concurrent_lane_stages_events_mid_quantum() {
    const RELAY_B: &str = "wss://b.example";
    let (account, clock, t0) = timed_account();
    let route_a = group(0xD1);
    let route_b1 = group(0xD2);
    let route_b2 = group(0xD3);
    // Two disjoint covered windows on route_a: window 1 holds `ev1` and
    // commits its staged batch before window 2's comparison starts.
    let ev1 = every([0xD1; 32], t0 - DAY + 60, t0 - DAY + 61, 1)
        .into_iter()
        .next()
        .unwrap();
    let ev2 = every([0xD1; 32], t0 - 300, t0 - 299, 1)
        .into_iter()
        .next()
        .unwrap();

    // Req 0: compare window 1; Req 1: fetch ev1 (commits staging batch inside
    // `scoped_turn` and increments `staged_events`); Req 2: compare window 2,
    // held at `relay_a.gate` while relay A stays in flight.
    let relay_a = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![ev1, ev2])
        .build();
    relay_a.gate.hold_from(2);
    let relay_b = ModelRelay::new(RELAY_B, caps(500, true)).build();
    // Hold relay B's first comparison (req 0) until relay A has committed
    // window 1 and parked on window 2, then release ONLY req 0 so req 1
    // (`route_b2`) remains held — proving cache exhaustion cannot satisfy
    // admission on its own.
    relay_b.gate.hold_from(0);
    record_caps(&account.app, RELAY, caps(500, true), t0);
    record_caps(&account.app, RELAY_B, caps(500, true), t0);

    // Give route_a two disjoint covered windows with zero uncovered debt.
    account.goal(&route_a, t0 - HOUR + 60);
    account.live_boundary(&route_a, RELAY, t0 - DAY, t0 - HOUR);
    account.live_boundary(&route_a, RELAY, t0 - HOUR + 60, t0 - 1);
    account.rechecked(&route_a, RELAY, t0 - RUNNER_RECHECK_INTERVAL_SECS);
    account.recheck_due(&route_a);

    for route in [&route_b1, &route_b2] {
        account.goal(route, t0 - DAY);
        account.live_boundary(route, RELAY_B, t0 - DAY, t0 - 1);
        account.rechecked(route, RELAY_B, t0 - RUNNER_RECHECK_INTERVAL_SECS);
        account.recheck_due(route);
    }
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&route_a, &[RELAY]),
            required(&route_b1, &[RELAY_B]),
            required(&route_b2, &[RELAY_B]),
        ],
        &[&relay_a, &relay_b],
    );
    host.tails.stand(&route_a, RELAY, t0);
    host.tails.stand(&route_b1, RELAY_B, t0);
    host.tails.stand(&route_b2, RELAY_B, t0);

    let (runner, handle) = runner(&host, test_policy());
    let task = runner.spawn();

    wait_until(
        "relay A stages window 1 and parks at gate on window 2",
        WAIT,
        || relay_a.gate.waiting() == 1 && relay_b.gate.waiting() == 1,
    )
    .await;
    assert_eq!(host.surveys(), 1);
    assert_eq!(account.admitted_events(), 0);

    // Release ONLY relay B's req 0 (`route_b1`) while keeping req 1 (`route_b2`)
    // gated and relay A parked on window 2: `route_b1`'s clean completion must
    // see `staged_events` advanced, invalidate `cached_rechecks`, and admit
    // `ev1` + run survey 2 immediately before `route_b2` can complete.
    relay_b.gate.release_to(1);
    wait_until(
        "relay A's staged event admitted before relay A finishes quantum or relay B drains",
        WAIT,
        || account.admitted_events() >= 1 && host.surveys() >= 2,
    )
    .await;
    assert_eq!(
        relay_a.gate.waiting(),
        1,
        "admission must run while relay A is still held mid-quantum"
    );

    relay_b.gate.open();
    relay_a.gate.open();
    wait_until(
        "all late events admitted after relay A unblocks",
        WAIT,
        || account.admitted_events() == 2,
    )
    .await;
    handle.shutdown();
    let _ = task.await;
}

/// mdk#5208: an expired `RateLimited`-only cooldown leaves
/// `candidate.relay_cooldown == None` and `relay_unreachable_streak == 0` at
/// survey time, yet SQLite's `relay_answered_tx` -> `cooldown_ended_tx` still
/// marks sibling routes on that relay due when the first clean recheck
/// answers. Settlement must invalidate `cached_rechecks` immediately so the
/// sibling route is surveyed and rechecked instead of waiting behind cached
/// work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_rate_limited_cooldown_invalidates_cached_rechecks_and_runs_sibling_route() {
    let (account, clock, t0) = timed_account();
    let outage_since = t0 - 2 * HOUR;
    let route_due_1 = group(0xE1);
    let route_due_2 = group(0xE2);
    let route_sibling = group(0xE3);
    let sibling_late = every([0xE3; 32], outage_since + 60, outage_since + 61, 1)
        .into_iter()
        .next()
        .unwrap();

    // Hold after req 0 (`route_due_1` finishes) so we can confirm the runner
    // triggers survey 2 immediately on `route_due_1`'s settlement rather than
    // reusing the cache to run `route_due_2` without re-surveying.
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![sibling_late])
        .build();
    relay.gate.hold_from(1);
    record_caps(&account.app, RELAY, caps(500, true), t0);

    let policy = test_policy();
    for route in [&route_due_1, &route_due_2] {
        account.goal(route, t0 - DAY);
        account.live_boundary(route, RELAY, t0 - DAY, t0 - 1);
        account.rechecked(route, RELAY, t0 - RUNNER_RECHECK_INTERVAL_SECS);
        account.recheck_due(route);
    }
    account.goal(&route_sibling, t0 - DAY);
    account.live_boundary(&route_sibling, RELAY, t0 - DAY, t0 - 1);
    account.rechecked(&route_sibling, RELAY, t0 - 10);

    // Record a RateLimited-only cooldown > 1 hour ago that has already expired
    // by `t0`: `unreachable_streak == 0` and `cooldown_until <= t0`.
    record_attempt(
        &account.app,
        &route_due_1,
        RELAY,
        Outcome::RateLimited,
        &policy.unit,
        outage_since,
    );
    let health = account
        .app
        .recovery_relay_health(RELAY)
        .unwrap()
        .expect("relay health row");
    assert_eq!(health.unreachable_streak, 0);
    assert!(
        health
            .cooldown
            .is_some_and(|(since, until)| since == outage_since && until <= t0),
        "expected expired RateLimited cooldown before t0"
    );

    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&route_due_1, &[RELAY]),
            required(&route_due_2, &[RELAY]),
            required(&route_sibling, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&route_due_1, &route_due_2, &route_sibling] {
        host.tails.stand(route, RELAY, t0);
    }

    let (runner, handle) = runner(&host, policy);
    let task = runner.spawn();

    // After req 0 answers, `cooldown_ended_tx` marks `route_sibling` due and
    // `recheck::settle` must invalidate `cached_rechecks` so survey 2 runs
    // BEFORE req 1 (`relay.gate` is still held at 1) completes.
    wait_until(
        "first recheck settles expired RateLimited cooldown and triggers fresh survey",
        WAIT,
        || host.surveys() >= 2 && relay.gate.waiting() == 1,
    )
    .await;

    relay.gate.open();
    wait_until(
        "sibling route's late event discovered and admitted after cooldown ended",
        WAIT,
        || account.admitted_events() == 1,
    )
    .await;

    handle.shutdown();
    let _ = task.await;
}

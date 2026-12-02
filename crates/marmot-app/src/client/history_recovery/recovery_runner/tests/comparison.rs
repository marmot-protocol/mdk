//! Comparison and re-check units (PR 4c) over real account storage, against
//! the model relay answering NIP-77.

use super::*;
use storage_sqlite::TransportReconciliationItem;

impl Account {
    /// The account holds `events` on `route`: its reconciliation inventory.
    pub(super) fn hold(&self, route: &Route, events: &[Event]) {
        let items = events
            .iter()
            .map(|event| TransportReconciliationItem {
                event_id: event.id.to_bytes(),
                created_at: event.created_at.as_secs(),
            })
            .collect::<Vec<_>>();
        self.app
            .record_reconciliation_items(items.iter().map(|item| (route, item)))
            .unwrap();
    }

    fn record_caps(&self, relay: &str, caps: RelayCaps, now: u64) {
        self.app
            .record_recovery_relay_caps(
                relay,
                Some(RecoveryRelayCaps {
                    max_limit: caps.max_limit,
                    negentropy: caps.negentropy,
                }),
                now,
            )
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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - DAY;
    let held = spread([1; 32], floor, t0, 5_000);
    let missing = spread([1; 32], floor, t0, 12_000);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().chain(&missing).cloned().collect())
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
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

/// A unit compares only where the account already holds events in the owed
/// range; with nothing held, a sweep fetches the same events for fewer
/// requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_compares_where_the_account_holds_events_and_sweeps_elsewhere() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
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
    let routes = vec![required(&holding, &[RELAY]), required(&empty, &[RELAY])];
    let host = TestHost::new(&account, &clock, routes, &[&relay]);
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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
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
    account.record_caps(RELAY, caps(500, false), t0);
    account.record_caps(OTHER_RELAY, caps(500, true), t0);
    account.record_caps(BEST_EFFORT, caps(500, true), t0);
    let (mut runner, _handle) = runner(&host, test_policy());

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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - DAY;
    let events = every([1; 32], floor, t0, HOUR);
    account.hold(&route, &events);
    let compares = ModelRelay::new(OTHER_RELAY, caps(500, true))
        .with_events(events)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[OTHER_RELAY])],
        &[&compares],
    );
    account.goal(&route, floor);
    account.live_boundary(&route, OTHER_RELAY, floor, t0 - 1);
    host.tails.stand(&route, OTHER_RELAY, t0);
    account.record_caps(OTHER_RELAY, caps(500, true), t0);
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

/// A full pass is due again six hours after it finished, and at once after an
/// epoch gap, from the gap's bound. What it finds inside covered ranges
/// arrived late: it is staged and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_rechecks_six_hours_after_a_full_pass_and_at_once_after_an_epoch_gap() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - DAY;
    let held = every([1; 32], floor, t0, HOUR);
    let late = event([1; 32], floor + 90 * 60);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().cloned().chain([late.clone()]).collect())
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    account.live_boundary(&route, RELAY, floor, t0 - 1);
    host.tails.stand(&route, RELAY, t0);
    account.record_caps(RELAY, caps(500, true), t0);
    let (mut runner, handle) = runner(&host, test_policy());

    // No pass has finished yet, so one is due at once. It finds the late
    // event and finishes.
    let first = ran(runner.step().await);
    assert!(first.recheck);
    assert_eq!(relay.fetched_ids(), [late.id]);
    assert_eq!(handle.late_findings(), 1);
    assert_eq!(account.staged_events(&route), 1);
    let finished = account.unit(&route, RELAY).recheck.completed_at_seconds;
    let finished = finished.expect("the pass finished");
    let due = finished + RUNNER_RECHECK_INTERVAL_SECS;
    assert_eq!(idle(runner.step().await), Some(due));

    // Due six hours on, and not before.
    clock.advance_to(due - 1);
    assert_eq!(idle(runner.step().await), Some(due));
    clock.advance_to(due);
    let again = ran(runner.step().await);
    assert_eq!((again.recheck, again.outcome), (true, Outcome::NoProgress));
    assert_eq!(handle.late_findings(), 1, "nothing new arrived late");
    assert!(idle(runner.step().await) > Some(clock.now()));

    // An epoch gap makes the group's re-check due at once, from its bound.
    let bound = floor + 12 * HOUR;
    account
        .app
        .make_recovery_recheck_due(&route, None, Some(bound))
        .unwrap();
    handle.bump();
    assert_eq!(
        account.unit(&route, RELAY).recheck.completed_at_seconds,
        None
    );
    let compared_before = relay.comparisons().len();
    let gap = ran(runner.step().await);
    assert!(gap.recheck);
    let windows = &relay.comparisons()[compared_before..];
    assert!(!windows.is_empty());
    assert!(windows.iter().all(|window| window.since >= bound));
    assert!(
        account
            .unit(&route, RELAY)
            .recheck
            .completed_at_seconds
            .is_some()
    );
}

/// A pass the relay fails mid-way keeps every range covered and resumes
/// where it got to, not from the window's floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_resumes_a_failed_recheck_pass_and_uncovers_nothing() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - DAY;
    // Two covered ranges with a gap the goal does not reach: two comparison
    // calls in one pass.
    let older = (floor, floor + HOUR - 1);
    let newer = (floor + 2 * HOUR, t0 - 1);
    let held = every([1; 32], floor, t0, HOUR);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, newer.0);
    account.live_boundary(&route, RELAY, older.0, older.1);
    account.live_boundary(&route, RELAY, newer.0, newer.1);
    host.tails.stand(&route, RELAY, t0);
    account.record_caps(RELAY, caps(500, true), t0);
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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - DAY;
    let held = every([1; 32], floor, t0, HOUR);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    account.live_boundary(&route, RELAY, floor, t0 - 1);
    host.tails.stand(&route, RELAY, t0);
    account.record_caps(RELAY, caps(500, true), t0);
    // The relay failed once before, so an uncommitted settle leaves its streak intact.
    account
        .app
        .settle_recovery_recheck(&route, RELAY, Outcome::Unreachable, &test_policy().unit, t0)
        .unwrap();
    let streak = || {
        account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .unwrap()
            .unreachable_streak
    };
    assert_eq!(streak(), 1);
    let faults = account.fault_connection();
    faults
        .execute_batch(
            "CREATE TRIGGER fail_recheck_progress BEFORE UPDATE OF recheck_position_seconds
             ON account_recovery_units BEGIN SELECT RAISE(ABORT, 'recheck progress fault'); END;",
        )
        .unwrap();
    let attempts = || {
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .attempts
    };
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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - DAY;
    let older = (floor, floor + HOUR - 1);
    let newer = (floor + 2 * HOUR, t0 - 1);
    let held = every([1; 32], floor, t0, HOUR);
    account.hold(&route, &held);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, newer.0);
    account.live_boundary(&route, RELAY, older.0, older.1);
    account.live_boundary(&route, RELAY, newer.0, newer.1);
    host.tails.stand(&route, RELAY, t0);
    account.record_caps(RELAY, caps(500, true), t0);
    let (mut runner, _handle) = runner(&host, test_policy());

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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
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
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    host.tails.stand(&route, RELAY, t0);
    let policy = RecoveryRunnerPolicy {
        quantum: Duration::from_millis(500),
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
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .event_bytes,
        READ
    );
}

/// What a re-check finds is staged like any fetched history, so a full
/// relay's re-check waits even where its own debt holds the group's frontier:
/// the debt moves the frontier, the re-check never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_holds_a_full_relays_recheck_back_but_not_its_frontier_debt() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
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
    account.record_caps(RELAY, caps(500, true), t0);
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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let ceiling = t0 - HOUR / 2;
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    account.record_caps(RELAY, caps(500, true), t0);
    account.live_boundary(&route, RELAY, floor, t0);
    account.goal(&route, floor);
    let host = TestHost::new(
        &account,
        &clock,
        vec![RunnerRoute {
            goal_until: Some(ceiling),
            ..required(&route, &[RELAY])
        }],
        &[&relay],
    );
    let (mut runner, _handle) = runner(&host, test_policy());

    let summary = ran(runner.step().await);
    assert!(summary.recheck);
    let comparisons = relay.comparisons();
    assert!(!comparisons.is_empty());
    assert!(comparisons.iter().all(|window| window.until <= ceiling));
}

/// Surveying due re-checks reads ledger state in a bounded number of storage
/// lock acquisitions, independent of route count, while preserving every
/// unit's owed re-check seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_recheck_survey_batches_storage_reads_across_routes() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let relay_a = ModelRelay::new(RELAY, caps(500, true)).build();
    let relay_b = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
    account.record_caps(RELAY, caps(500, true), t0);
    account.record_caps(OTHER_RELAY, caps(500, true), t0);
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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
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
    account
        .app
        .begin_recovery_unit_attempt(&route, RELAY, None, t0 - 1)
        .unwrap();
    account
        .app
        .settle_recovery_unit(
            &route,
            RELAY,
            Outcome::Unanswered,
            &test_policy().unit,
            t0 - 1,
        )
        .unwrap();
    assert_eq!(
        account
            .app
            .retire_gone_recovery_units(&route, None, t0 - 1)
            .unwrap(),
        1
    );
    let late_in_covered = event([1; 32], floor + 30);
    let duplicate_in_covered = event([1; 32], floor + 31);
    let in_retired_hole = event([1; 32], retired_seconds[0]);
    // Mark `duplicate_in_covered` as already seen (e.g. delivered/ingested on
    // another path, absent from reconciliation inventory) so the merged batch
    // carries a seen covered-second event alongside an unseen covered-second
    // event and an unseen retired-second event: only the newly staged
    // covered-second event may count as a late finding.
    account
        .app
        .save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
            &StoredAccountState {
                label: "runner".to_owned(),
                seen_events: vec![duplicate_in_covered.id.to_hex()],
                ..StoredAccountState::default()
            },
            100_000,
            0,
            &[],
            &[],
        )
        .unwrap();
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![
            late_in_covered.clone(),
            duplicate_in_covered,
            in_retired_hole.clone(),
        ])
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&route, RELAY, t0);
    account.record_caps(RELAY, caps(500, true), t0);
    let (mut runner1, handle) = runner(&host, test_policy());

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
    account
        .app
        .begin_recovery_unit_attempt(&route2, RELAY, None, t0 - 1)
        .unwrap();
    account
        .app
        .settle_recovery_unit(
            &route2,
            RELAY,
            Outcome::Unanswered,
            &test_policy().unit,
            t0 - 1,
        )
        .unwrap();
    assert_eq!(
        account
            .app
            .retire_gone_recovery_units(&route2, None, t0 - 1)
            .unwrap(),
        1
    );
    let seen_covered = event([2; 32], floor + 10);
    let new_retired = event([2; 32], hole2);
    account
        .app
        .save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
            &StoredAccountState {
                label: "runner".to_owned(),
                seen_events: vec![seen_covered.id.to_hex()],
                ..StoredAccountState::default()
            },
            100_000,
            0,
            &[],
            &[],
        )
        .unwrap();
    let relay2 = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![seen_covered, new_retired])
        .build();
    let host2 = TestHost::new(
        &account,
        &clock,
        vec![required(&route2, &[RELAY])],
        &[&relay2],
    );
    host2.tails.stand(&route2, RELAY, t0);
    let (mut runner2, handle2) = runner(&host2, test_policy());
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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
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
    account.record_caps(RELAY, caps(500, true), t0);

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
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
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
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    account.record_caps(RELAY, caps(500, true), t0);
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
    app.record_recovery_relay_caps(
        RELAY,
        Some(RecoveryRelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }),
        t0,
    )
    .unwrap();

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

        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            base,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
        // On every 4th trial, also record an old covered span 60+ seconds below
        // `retention_floor` (immune to wall-clock ticks) to prove recheck clips
        // pre-retention coverage out completely.
        let pre_retention_sec = (trial % 4 == 0).then_some(retention_floor - 90);
        if let Some(old_sec) = pre_retention_sec {
            app.record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route,
                    relay: RELAY,
                    since_seconds: old_sec - 10,
                    until_seconds: old_sec + 10,
                    proof: RecoveryCoverageProof::LiveBoundary,
                }],
                split,
            )
            .unwrap();
        }
        for r in maximal_ranges(&covered_secs) {
            app.record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route,
                    relay: RELAY,
                    since_seconds: r.since,
                    until_seconds: r.until,
                    proof: RecoveryCoverageProof::LiveBoundary,
                }],
                split,
            )
            .unwrap();
        }
        // Materialize unit row and retire uncovered seconds in `[base, split]`
        // as RouteGone (leaving seconds above `split` untouched).
        app.begin_recovery_unit_attempt(&route, RELAY, None, split)
            .unwrap();
        app.settle_recovery_unit(
            &route,
            RELAY,
            Outcome::Unanswered,
            &test_policy().unit,
            split,
        )
        .unwrap();
        app.retire_gone_recovery_units(&route, None, split).unwrap();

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
                app.record_recovery_coverage(
                    &[RecoveryCoverageSlice {
                        route: &route,
                        relay: RELAY,
                        since_seconds: r.since,
                        until_seconds: r.until,
                        proof: RecoveryCoverageProof::LiveBoundary,
                    }],
                    t0 - 1,
                )
                .unwrap();
            }
        }
        // Cover `[end + 1, t0 - 1]` so nothing above `end` is owed debt.
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route,
                relay: RELAY,
                since_seconds: end + 1,
                until_seconds: t0 - 1,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            t0 - 1,
        )
        .unwrap();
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
                        held_items.push(TransportReconciliationItem {
                            event_id: ev.id.to_bytes(),
                            created_at: sec,
                        });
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
        app.save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
            &StoredAccountState {
                label: "recheck-prop".to_owned(),
                seen_events: seen_hex,
                ..StoredAccountState::default()
            },
            100_000,
            0,
            &[],
            &[],
        )
        .unwrap();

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
    let clock = Clock::new();
    // Stay strictly ahead of wall clock so `record_reconciliation_items` keeps
    // pre-floor rows intact and `transport_reconciliation_inventory_in_range`
    // filters them purely by `now - TRANSPORT_RECONCILIATION_RETENTION_SECS`.
    clock.advance(HOUR);
    let now = clock.now();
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
        // post-floor owed range well above `inv_floor` (60s margin so the
        // E2E runner's wall-clock elapsed seconds cannot shift the floor past it).
        if mode == 0 && owed_secs.iter().copied().max().unwrap() < inv_floor + 60 {
            let post_start = inv_floor + 60 + rng.range(10);
            for sec in post_start..=post_start + 5 {
                owed_secs.insert(sec);
            }
        }
        if mode == 0 {
            // Keep E2E mode 0 clear of `[inv_floor, inv_floor + 60)` so live
            // clock ticks during the loop cannot flip post-floor visibility;
            // exact `inv_floor` equality is covered directly by `mode == 2`.
            owed_secs.retain(|&s| s < inv_floor || s >= inv_floor + 60);
        }
        let ranges = maximal_ranges(&owed_secs);
        assert!(!ranges.is_empty());
        let first_since = ranges.first().unwrap().since;
        let last_until = ranges.last().unwrap().until;

        let negentropy = trial % 7 != 6;
        app.record_recovery_relay_caps(
            RELAY,
            Some(RecoveryRelayCaps {
                max_limit: Some(500),
                negentropy,
            }),
            now,
        )
        .unwrap();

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
                    inv_items.push(TransportReconciliationItem {
                        event_id: ev.id.to_bytes(),
                        created_at: sec,
                    });
                    expected_local.push(LocalItem {
                        created_at: sec,
                        id: ev.id,
                    });
                }
            }
        } else if pre_floor_inv_only {
            for &sec in owed_vec.iter().filter(|&&s| s < inv_floor).take(3) {
                let ev = event([route_byte; 32], sec);
                inv_items.push(TransportReconciliationItem {
                    event_id: ev.id.to_bytes(),
                    created_at: sec,
                });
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
                    inv_items.push(TransportReconciliationItem {
                        event_id: ev.id.to_bytes(),
                        created_at: sec,
                    });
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
            app.widen_recovery_coverage_goals(
                std::slice::from_ref(&route),
                first_since,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
            let mut covered = BTreeSet::new();
            for sec in first_since..=last_until {
                if !owed_secs.contains(&sec) {
                    covered.insert(sec);
                }
            }
            for r in maximal_ranges(&covered) {
                app.record_recovery_coverage(
                    &[RecoveryCoverageSlice {
                        route: &route,
                        relay: RELAY,
                        since_seconds: r.since,
                        until_seconds: r.until,
                        proof: RecoveryCoverageProof::LiveBoundary,
                    }],
                    now - 1,
                )
                .unwrap();
            }
            app.record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route,
                    relay: RELAY,
                    since_seconds: last_until + 1,
                    until_seconds: now - 1,
                    proof: RecoveryCoverageProof::LiveBoundary,
                }],
                now - 1,
            )
            .unwrap();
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

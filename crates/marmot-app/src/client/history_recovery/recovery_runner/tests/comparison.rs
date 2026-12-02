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

//! The runner's v5 audit rows: one per quantum it settles, one per unit or
//! route transition, raced begins coalesced per route, and none per survey.

use marmot_forensics::{
    RECOVERY_RUNNER_RACED_WINDOW_SECS, RecoveryRunnerBreak, RecoveryRunnerChange,
    RecoveryRunnerFetch, RecoveryRunnerFetchEnd, RecoveryRunnerOutcome, RecoveryRunnerPurpose,
    RecoveryRunnerRoute,
};

use super::*;
use crate::client::history_recovery::recovery_runner::audit;
use crate::history_notices::ledger_route_tag;

const GROUP_ID: [u8; 16] = [0x47; 16];

/// `route`'s required route on `relays`, carrying the MLS group [`GROUP_ID`].
fn grouped(route: &Route, relays: &[&str]) -> RunnerRoute {
    RunnerRoute {
        group_id: Some(GROUP_ID.to_vec()),
        ..required(route, relays)
    }
}

fn grouped_host(
    account: &Account,
    clock: &Clock,
    route: &Route,
    relay: &Arc<ModelRelay>,
) -> Arc<TestHost> {
    TestHost::new(account, clock, vec![grouped(route, &[relay.url])], &[relay])
}

fn changes(host: &TestHost) -> Vec<(Option<Vec<u8>>, RecoveryRunnerChange)> {
    host.take_audited()
        .into_iter()
        .filter_map(|(group, kind)| match kind {
            AuditEventKind::RecoveryRunnerChanged { change, .. } => Some((group, change)),
            _ => None,
        })
        .collect()
}

fn suspended_host(
    account: &Account,
    clock: &Clock,
    route: &Route,
    relay: &Arc<ModelRelay>,
    t0: u64,
) -> Arc<TestHost> {
    let mut suspended = grouped(route, &[RELAY]);
    suspended.unrecoverable = true;
    let host = TestHost::new(account, clock, vec![suspended], &[relay]);
    account.goal(route, t0 - HOUR);
    host.tails.stand(route, RELAY, t0);
    host
}

fn stalling_host(account: &Account, clock: &Clock, route: &Route, t0: u64) -> Arc<TestHost> {
    let floor = t0 - HOUR;
    let relay = stalling_relay([1; 32], floor).build();
    let host = grouped_host(account, clock, route, &relay);
    account.goal(route, floor);
    host.tails.stand(route, RELAY, t0);
    host
}

/// The fetch rows recorded so far, each with its group, taken with every
/// other row.
fn fetched(host: &TestHost) -> Vec<(Option<Vec<u8>>, AuditEventKind)> {
    host.take_audited()
        .into_iter()
        .filter(|(_, kind)| matches!(kind, AuditEventKind::RecoveryRunnerFetched { .. }))
        .collect()
}

/// A sweep that catches a group up writes one row for its group: what was
/// owed, how it fetched, and what it covered and staged. Idle surveys after
/// it write nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_audits_each_sweep_for_its_group() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(every([1; 32], floor, t0, 60))
        .build();
    let host = grouped_host(&account, &clock, &route, &relay);
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    let rows = fetched(&host);
    let [(group, row)] = rows.as_slice() else {
        panic!("one row per quantum, got {}", rows.len());
    };
    assert_eq!(group.as_deref(), Some(&GROUP_ID[..]));
    let AuditEventKind::RecoveryRunnerFetched {
        route_kind,
        obligation_id,
        retained_route,
        relay_url,
        best_effort,
        fetch,
        purpose,
        probe,
        owed_secs,
        owed_since_secs,
        owed_until_secs,
        outcome,
        end,
        newly_covered_secs,
        events_fetched,
        events_staged,
        raced,
        ..
    } = row
    else {
        unreachable!()
    };
    assert_eq!(
        (*route_kind, *fetch, *purpose, *outcome, *end),
        (
            RecoveryRunnerRoute::Group,
            RecoveryRunnerFetch::Sweep,
            RecoveryRunnerPurpose::Debt,
            RecoveryRunnerOutcome::Advanced,
            RecoveryRunnerFetchEnd::Finished,
        )
    );
    assert!(!retained_route && !best_effort && !probe);
    assert_eq!(*obligation_id, hex::encode(ledger_route_tag(&route)));
    assert!(relay_url.starts_with(RELAY));
    assert_eq!((*owed_since_secs, *owed_until_secs), (floor, t0 - 1));
    assert_eq!(*owed_secs, HOUR);
    assert_eq!(*newly_covered_secs, HOUR);
    assert_eq!((*events_fetched, *events_staged), (60, 60));
    assert_eq!(*raced, 0);

    for _ in 0..3 {
        idle(runner.step().await);
    }
    assert!(host.take_audited().is_empty(), "surveys write no rows");
}

/// A relay that cannot be reached is a row too, with how it failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_audits_a_fetch_its_relay_never_answered() {
    let (account, clock, t0, route) = group_account();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .unreachable()
        .build();
    let host = grouped_host(&account, &clock, &route, &relay);
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    let rows = fetched(&host);
    let [
        (
            Some(_),
            AuditEventKind::RecoveryRunnerFetched {
                outcome,
                end,
                newly_covered_secs,
                ..
            },
        ),
    ] = rows.as_slice()
    else {
        panic!("one group row for the failed quantum");
    };
    assert_eq!(
        (*outcome, *end, *newly_covered_secs),
        (
            RecoveryRunnerOutcome::Unreachable,
            RecoveryRunnerFetchEnd::TimedOut,
            0
        )
    );
}

/// A unit that answers without progress until its budget runs out writes
/// its six quanta and one break, with its park's revision. The broken unit
/// then writes nothing until its timed probe, which writes one probe fetch
/// and one failed probe under the same park.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_audits_a_unit_breaking_and_parking() {
    let (account, clock, t0, route) = group_account();
    let host = stalling_host(&account, &clock, &route, t0);
    let (mut runner, _handle) = runner(&host, test_policy());
    let broken = RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress);
    while account
        .app
        .recovery_unit(&route, RELAY)
        .unwrap()
        .map(|unit| unit.state)
        != Some(broken)
    {
        match runner.step().await {
            Step::Ran(summary) => assert_eq!(summary.outcome, Outcome::NoProgress),
            Step::Idle { next_due } => clock.advance_to(next_due.unwrap()),
            Step::Raced | Step::Stopped => panic!("the unit runs until it breaks"),
        }
    }

    let rows = host.take_audited();
    let quanta = rows
        .iter()
        .filter(|(_, kind)| {
            matches!(
                kind,
                AuditEventKind::RecoveryRunnerFetched {
                    outcome: RecoveryRunnerOutcome::NoProgress,
                    end: RecoveryRunnerFetchEnd::SaturatedSecond,
                    ..
                }
            )
        })
        .count();
    assert_eq!(quanta, 6);
    let changes = rows
        .iter()
        .filter_map(|(group, kind)| match kind {
            AuditEventKind::RecoveryRunnerChanged {
                change,
                obligation_id,
                relay_url,
                break_reason,
                park_revision,
                ..
            } => Some((
                group.clone(),
                *change,
                obligation_id.clone(),
                relay_url.is_some(),
                *break_reason,
                *park_revision,
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    let park = account
        .unit(&route, RELAY)
        .park
        .expect("a broken unit parks");
    assert_eq!(
        changes,
        [(
            Some(GROUP_ID.to_vec()),
            RecoveryRunnerChange::Broken,
            Some(hex::encode(ledger_route_tag(&route))),
            true,
            Some(RecoveryRunnerBreak::NoProgress),
            Some(park.revision),
        )]
    );

    let probe_at = idle(runner.step().await).expect("a broken unit waits for its timed probe");
    assert!(
        host.take_audited().is_empty(),
        "a parked unit writes nothing until its probe is due"
    );

    clock.advance_to(probe_at);
    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
    let rows = host.take_audited();
    let probes = rows
        .iter()
        .filter(|(_, kind)| {
            matches!(
                kind,
                AuditEventKind::RecoveryRunnerFetched {
                    probe: true,
                    outcome: RecoveryRunnerOutcome::NoProgress,
                    ..
                }
            )
        })
        .count();
    assert_eq!(probes, 1, "the due probe is one fetch row");
    let changes = rows
        .iter()
        .filter_map(|(_, kind)| match kind {
            AuditEventKind::RecoveryRunnerChanged {
                change,
                break_reason,
                park_revision,
                ..
            } => Some((*change, *break_reason, *park_revision)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        changes,
        [(
            RecoveryRunnerChange::ProbeFailed,
            Some(RecoveryRunnerBreak::NoProgress),
            Some(park.revision),
        )],
        "a failed probe stays under the same park"
    );
}

/// A route whose group froze is recorded once as suspended, and once as
/// resumed when it thaws; the surveys in between write nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_audits_a_route_suspended_and_resumed() {
    let (account, clock, t0, route) = group_account();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(every([1; 32], t0 - HOUR, t0, 60))
        .build();
    let host = suspended_host(&account, &clock, &route, &relay, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    idle(runner.step().await);
    idle(runner.step().await);
    assert_eq!(
        changes(&host),
        [(Some(GROUP_ID.to_vec()), RecoveryRunnerChange::Suspended)]
    );

    host.routes.lock().unwrap()[0].unrecoverable = false;
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(
        changes(&host),
        [(Some(GROUP_ID.to_vec()), RecoveryRunnerChange::Resumed)]
    );
}

/// A survey turn that fails after its closure wrote a suspension row, as
/// when the host's fence read fails, writes it once: the next survey finds
/// the route already recorded as suspended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_writes_a_suspension_once_when_its_survey_turn_fails() {
    let (account, clock, t0, route) = group_account();
    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let host = suspended_host(&account, &clock, &route, &relay, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    // The step's admission turn comes first; its survey turn fails.
    host.fail_fence_read(1);
    idle(runner.step().await);
    assert_eq!(host.debt_turns(), 2);
    clock.advance(DAY);
    idle(runner.step().await);
    assert_eq!(
        changes(&host),
        [(Some(GROUP_ID.to_vec()), RecoveryRunnerChange::Suspended)]
    );
}

/// A route already suspended when the recorder starts keeping rows is
/// recorded at the first survey after it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_records_a_suspension_found_before_audit_recording_began() {
    let (account, clock, t0, route) = group_account();
    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let host = suspended_host(&account, &clock, &route, &relay, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    host.audits.store(false, Ordering::SeqCst);
    idle(runner.step().await);
    host.audits.store(true, Ordering::SeqCst);
    idle(runner.step().await);
    assert_eq!(
        changes(&host),
        [(Some(GROUP_ID.to_vec()), RecoveryRunnerChange::Suspended)]
    );
}

/// Each `recovery_runner_held` row: its relay, frames, age and cooldown.
fn holds(host: &TestHost) -> Vec<(Option<String>, u64, u64, Option<u64>)> {
    host.take_audited()
        .into_iter()
        .filter_map(|(group, kind)| match kind {
            AuditEventKind::RecoveryRunnerHeld {
                relay_url,
                held_frames,
                oldest_age_secs,
                cooldown_until_secs,
                ..
            } => {
                assert_eq!(group.as_deref(), Some(GROUP_ID.as_slice()));
                Some((relay_url, held_frames, oldest_age_secs, cooldown_until_secs))
            }
            _ => None,
        })
        .collect()
}

fn hold(host: &TestHost, route: &Route, count: usize, oldest_sent_at: u64) {
    let held = HeldFrames {
        count,
        oldest_sent_at,
    };
    *host.held_frames.lock().unwrap() = BTreeMap::from([(route.clone(), held)]);
}

/// The audit says when live frames wait, how many and since when, and on
/// which cooldown, once per change (mdk#4908).
#[tokio::test(start_paused = true)]
async fn recovery_runner_audits_held_frames_and_the_cooldown_they_wait_on() {
    let (account, clock, t0, route) = group_account();
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = grouped_host(&account, &clock, &route, &relay);
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let policy = account.cool_relay(&route, t0);
    let (_, until) = account.health(RELAY).cooldown.unwrap();
    let (mut runner, handle) = runner(&host, policy);

    assert!(idle(runner.step().await).is_some());
    assert_eq!(holds(&host), [], "owed, but no frame waits");

    let relay_url = Some(audit::relay_url(RELAY));
    let age = || clock.now() - (t0 - 30);
    hold(&host, &route, 1, t0 - 30);
    assert!(idle(runner.step().await).is_some());
    assert_eq!(holds(&host), [(relay_url.clone(), 1, age(), Some(until))]);
    hold(&host, &route, 3, t0 - 30);
    assert!(idle(runner.step().await).is_some());
    assert_eq!(holds(&host), [], "another frame is no transition");

    // The relay reconnects and answers all it owed, and the hold goes on.
    hold(&host, &route, 2, t0 - 20);
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    let _ = run_until_idle(&mut runner, 10).await;
    assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
    assert_eq!(holds(&host), [], "no relay owes the hold anything");

    // Its live request lapses, so it owes again, no longer cooling.
    host.tails.lapse(&route, RELAY);
    let _ = runner.step().await;
    let age_now = clock.now() - (t0 - 20);
    assert_eq!(holds(&host), [(relay_url, 2, age_now, None)]);

    // The end has the most frames of the hold and its oldest.
    host.held_frames.lock().unwrap().clear();
    let _ = runner.step().await;
    assert_eq!(holds(&host), [(None, 3, age(), None)]);
    let _ = runner.step().await;
    assert_eq!(holds(&host), []);
}

/// A fence holds a group's frames on every route of the group, so a route
/// that carried none of them records the hold too.
#[tokio::test(start_paused = true)]
async fn recovery_runner_audits_a_hold_on_each_route_of_the_group() {
    let (account, clock, t0) = timed_account();
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let routes = [group(1), group(2)];
    for route in &routes {
        account.goal(route, t0 - HOUR);
    }
    let host = TestHost::new(
        &account,
        &clock,
        routes
            .iter()
            .map(|route| grouped(route, &[RELAY]))
            .collect(),
        &[&relay],
    );
    for route in &routes {
        host.tails.stand(route, RELAY, t0);
    }
    let policy = account.cool_relay(&routes[0], t0);
    hold(&host, &routes[0], 1, t0 - 30);
    let (mut runner, _handle) = runner(&host, policy);
    assert!(idle(runner.step().await).is_some());
    assert_eq!(holds(&host).len(), 2);
}

/// Raced begins are counted per route and written at most once per window;
/// a route's next fetch row takes what its open window holds.
#[test]
fn recovery_runner_coalesces_raced_begins_per_route() {
    let (route, other) = (group(1), group(2));
    let mut races = audit::Races::default();
    let t0 = 1_000;
    for at in t0..t0 + RECOVERY_RUNNER_RACED_WINDOW_SECS {
        assert!(races.raced(&route, at).is_none(), "the window is open");
    }
    assert!(races.raced(&other, t0).is_none());
    let Some(AuditEventKind::RecoveryRunnerRaced {
        route_kind,
        obligation_id,
        raced,
        window_secs,
    }) = races.raced(&route, t0 + RECOVERY_RUNNER_RACED_WINDOW_SECS)
    else {
        panic!("the race that ends the window writes its row");
    };
    assert_eq!(route_kind, RecoveryRunnerRoute::Group);
    assert_eq!(obligation_id, hex::encode(ledger_route_tag(&route)));
    assert_eq!(
        (raced, window_secs),
        (
            RECOVERY_RUNNER_RACED_WINDOW_SECS + 1,
            RECOVERY_RUNNER_RACED_WINDOW_SECS
        )
    );
    // A new window opens; the fetch row takes it and the other route's.
    assert!(races.raced(&route, t0 + 100).is_none());
    assert_eq!(races.take(&route), 1);
    assert_eq!(races.take(&route), 0);
    assert_eq!(races.take(&other), 1);
}

/// The retention prune's remainder changes, over real storage: a route that
/// gains a parked remainder, then one whose remainder a later prune widens.
#[test]
fn recovery_runner_audits_a_remainder_the_retention_floor_parked_and_widened() {
    let account = account();
    let route = group(1);
    let now = crate::unix_now_seconds();
    let floor = now - 30 * DAY;
    account.goal(&route, floor - DAY);
    let routes = [(route.clone(), vec![RELAY.to_owned()])];
    let recorded: Mutex<Vec<(Option<Vec<u8>>, AuditEventKind)>> = Mutex::default();
    let hook = |group: Option<&[u8]>, kind| {
        recorded
            .lock()
            .unwrap()
            .push((group.map(<[u8]>::to_vec), kind));
    };
    let group_of = |_: &Route| Some(GROUP_ID.to_vec());
    let prune = |floor| {
        let before = account.app.recovery_coverage_remainders().unwrap();
        account.app.prune_recovery_coverage(floor, &routes).unwrap();
        let after = account.app.recovery_coverage_remainders().unwrap();
        audit::remainders_changed(&hook, group_of, &before, &after);
    };

    prune(floor);
    // Nothing more below the same floor: the remainder stands, no row.
    prune(floor);
    // The floor moves on over seconds still owed: the remainder widens.
    prune(floor + HOUR);

    let rows = recorded.into_inner().unwrap();
    let changes = rows
        .iter()
        .map(|(group, kind)| match kind {
            AuditEventKind::RecoveryRunnerChanged {
                change,
                remainder_since_secs: Some(since),
                remainder_until_secs: Some(until),
                park_revision: Some(_),
                ..
            } => (group.clone(), *change, *since, *until),
            other => panic!("unexpected row {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert_eq!(
        changes[0],
        (
            Some(GROUP_ID.to_vec()),
            RecoveryRunnerChange::RemainderParked,
            floor - DAY,
            floor - 1
        )
    );
    assert_eq!(
        changes[1],
        (
            Some(GROUP_ID.to_vec()),
            RecoveryRunnerChange::RemainderWidened,
            floor - DAY,
            floor + HOUR - 1
        )
    );
}

/// A relay that broke while required and is now best effort keeps its unit
/// row and the probe a timer armed on it. Its fetch rows never claim a probe:
/// a best-effort relay keeps no retry state, and the strict writer drops a
/// row that says both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_never_marks_a_best_effort_fetch_as_a_probe() {
    let (account, clock, t0, route) = group_account();
    let host = stalling_host(&account, &clock, &route, t0);
    let (mut runner, _handle) = runner(&host, test_policy());
    let broken = RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress);
    while account
        .app
        .recovery_unit(&route, RELAY)
        .unwrap()
        .map(|unit| unit.state)
        != Some(broken)
    {
        match runner.step().await {
            Step::Ran(_) => {}
            Step::Idle { next_due } => clock.advance_to(next_due.unwrap()),
            Step::Raced | Step::Stopped => panic!("the unit runs until it breaks"),
        }
    }
    let probe_at = idle(runner.step().await).expect("a broken unit waits for its timed probe");
    {
        let mut routes = host.routes.lock().unwrap();
        routes[0].best_effort = std::mem::take(&mut routes[0].required);
    }
    clock.advance_to(probe_at);
    host.take_audited();

    assert!(ran(runner.step().await).best_effort);
    assert!(
        account.unit(&route, RELAY).probe,
        "best-effort settlement leaves the armed probe on the old unit row"
    );
    let rows = fetched(&host);
    assert!(
        matches!(
            rows.as_slice(),
            [(
                _,
                AuditEventKind::RecoveryRunnerFetched {
                    best_effort: true,
                    probe: false,
                    ..
                }
            )]
        ),
        "{rows:?}"
    );
}

/// A begin that races and so closes its route's window leaves the coalesced
/// row for the next survey turn: the raced step awaits no turn to write it,
/// and a survey that fails before its turn runs leaves it queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_writes_a_closed_race_window_in_its_next_survey() {
    let (account, clock, t0, route) = group_account();
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = grouped_host(&account, &clock, &route, &relay);
    let opened = t0 - HOUR;
    account.goal(&route, t0 - DAY);
    account.live_boundary(&route, RELAY, t0 - DAY, opened - 1);
    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let held = hold_all_credits_for_test(&credits);
    let (mut runner, _handle) = runner_sharing(&host, &credits);
    // An earlier race opened the route's window a full window ago.
    assert!(
        runner
            .races
            .lock()
            .unwrap()
            .raced(&route, t0 - RECOVERY_RUNNER_RACED_WINDOW_SECS)
            .is_none()
    );
    let stepping = tokio::spawn(async move {
        let step = runner.step().await;
        (runner, step)
    });
    wait_until("the survey", WAIT, || host.debt_turns() == 2).await;
    // While it waits for a credit, a new tail stands over the whole debt.
    host.tails.stand(&route, RELAY, opened);
    drop(held);

    let (mut runner, step) = stepping.await.unwrap();
    assert!(matches!(step, Step::Raced), "begin found nothing owed");
    assert!(
        host.take_audited().is_empty(),
        "the raced step writes nothing itself"
    );
    // A survey whose turn fails before its closure keeps the row queued. The
    // step's admission turn comes first.
    host.fail_debt_preparations(1, 1);
    idle(runner.step().await);
    assert!(host.take_audited().is_empty());
    runner.step().await;
    let rows = host
        .take_audited()
        .into_iter()
        .filter(|(_, kind)| matches!(kind, AuditEventKind::RecoveryRunnerRaced { .. }))
        .collect::<Vec<_>>();
    let tag = hex::encode(ledger_route_tag(&route));
    assert!(
        matches!(
            rows.as_slice(),
            [(
                Some(group),
                AuditEventKind::RecoveryRunnerRaced {
                    route_kind: RecoveryRunnerRoute::Group,
                    obligation_id,
                    raced: 2,
                    window_secs,
                }
            )] if *group == GROUP_ID.to_vec()
                && *obligation_id == tag
                && *window_secs >= RECOVERY_RUNNER_RACED_WINDOW_SECS
        ),
        "{rows:?}"
    );
}

/// A slice staged after its coverage mark went stale still commits its
/// events: coverage is not recorded, but the fetch row counts what it kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_counts_events_staged_under_a_stale_mark() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - HOUR;
    let events = every([1; 32], floor, t0, 10 * 60);
    let total = events.len() as u64;
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(events)
        .build();
    let host = grouped_host(&account, &clock, &route, &relay);
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    relay.gate.hold_from(0);
    let (outcome, ()) = tokio::join!(async { ran(runner.step().await).outcome }, async {
        wait_until("a held request", WAIT, || relay.gate.waiting() == 1).await;
        // Other routes' un-covers, each its own generation, push the log past
        // its row bound, so it no longer reaches the quantum's mark.
        let others = (0..5_000u32)
            .map(|n| group(2 + u8::try_from(n % 200).unwrap()))
            .collect::<Vec<_>>();
        for chunk in others.chunks(64) {
            account
                .app
                .uncover_recovery_coverage(chunk, 10, storage_sqlite::CopyFloorReason::Loss)
                .unwrap();
        }
        relay.gate.open();
    });
    assert_eq!(outcome, Outcome::Unanswered, "a stale mark proves nothing");
    let rows = fetched(&host);
    assert!(
        matches!(
            rows.as_slice(),
            [(
                _,
                AuditEventKind::RecoveryRunnerFetched {
                    newly_covered_secs: 0,
                    events_fetched,
                    events_staged,
                    ..
                }
            )] if *events_fetched == total && *events_staged == total
        ),
        "{rows:?}"
    );
}

/// A capped answer the sweep asks again in halves, down to a second the
/// relay cannot prove, still counts every event it returned, though none
/// was staged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_counts_events_in_answers_it_never_staged() {
    let (account, clock, t0, route) = group_account();
    let floor = t0 - HOUR;
    let relay = stalling_relay([1; 32], floor).build();
    let host = grouped_host(&account, &clock, &route, &relay);
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
    // Every request over the stalled second came back capped at two events.
    let returned = 2 * relay
        .queries()
        .iter()
        .filter(|query| query.since <= floor && floor <= query.until)
        .count() as u64;
    assert!(returned > 0);
    let rows = fetched(&host);
    assert!(
        matches!(
            rows.as_slice(),
            [(
                _,
                AuditEventKind::RecoveryRunnerFetched {
                    events_fetched,
                    events_staged: 0,
                    ..
                }
            )] if *events_fetched == returned
        ),
        "{rows:?}"
    );
}

//! Regression tests for active held-frame prioritization over quiet fenced
//! groups under `WakeScope::AllDebt` (`marmot-protocol/mdk#4446`).

use std::collections::BTreeSet;

use marmot_forensics::{AuditEventKind, RecoveryRunnerPurpose};

use super::*;

/// Deterministic distinct 32-byte `nostr_group_id` for index `0..65536`.
/// Big-endian bytes ensure lexicographical key ordering matches `idx`.
fn group_id_for(idx: u16) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[0] = 0x10;
    id[30..32].copy_from_slice(&idx.to_be_bytes());
    id
}

fn route_for(idx: u16) -> Route {
    Route::Group(group_id_for(idx))
}

/// Multiple required relays + NIP-77 comparison:
/// Under `WakeScope::AllDebt`, active background groups with actual buffered
/// live frames (`survey.held_frames`) placed at the end of a 64-group keyspace
/// must clear across both required relays (including NIP-77 comparison on the
/// second relay once the first relay stages their events) and admit before any
/// quiet fenced group sharing the same batched live REQ fences is swept. All
/// quiet fenced groups must still catch up cleanly afterward.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_prioritizes_active_held_frames_over_quiet_fenced_groups() {
    const GROUPS: u16 = 64;
    const ACTIVE_A: u16 = 62;
    const ACTIVE_B: u16 = 63;

    let account = account();
    let clock = Clock::frozen(1_760_000_000);
    let t0 = clock.now();
    let floor = t0 - 2 * HOUR;
    let since = t0 - HOUR;
    let oldest = t0 - 25 * 60;
    let requested = t0 - 20 * 60;

    let active_id_a = group_id_for(ACTIVE_A);
    let active_id_b = group_id_for(ACTIVE_B);
    let active_route_a = route_for(ACTIVE_A);
    let active_route_b = route_for(ACTIVE_B);
    let msg_a = event(active_id_a, since + 60);
    let msg_b = event(active_id_b, since + 120);

    let relay_a = ModelRelay::new(RELAY, caps(500, true))
        .with_group_batching()
        .with_events(vec![msg_a.clone(), msg_b.clone()])
        .build();
    let relay_b = ModelRelay::new(OTHER_RELAY, caps(500, true))
        .with_group_batching()
        .with_events(vec![msg_a, msg_b])
        .build();

    let mut routes = Vec::with_capacity(usize::from(GROUPS));
    let mut all_routes = Vec::with_capacity(usize::from(GROUPS));
    for idx in 0..GROUPS {
        let route = route_for(idx);
        account.goal(&route, floor);
        for relay in [RELAY, OTHER_RELAY] {
            account.live_boundary(&route, relay, floor, since - 1);
            account.rechecked(&route, relay, t0);
        }
        routes.push(required(&route, &[RELAY, OTHER_RELAY]));
        all_routes.push(route);
    }

    let host = TestHost::new(&account, &clock, routes, &[&relay_a, &relay_b]);
    for route in &all_routes {
        host.tails.stand(route, RELAY, requested);
        host.tails.stand(route, OTHER_RELAY, requested);
    }

    let mut counts = Vec::new();
    for relay in [RELAY, OTHER_RELAY] {
        for chunk in all_routes.chunks(50) {
            counts.push(LiveCount {
                routes: chunk.to_vec(),
                relay: relay.to_owned(),
                since,
                oldest_seen: Some(oldest),
            });
        }
    }
    host.set_counts(counts);
    host.set_held_frames(BTreeSet::from([
        active_route_a.clone(),
        active_route_b.clone(),
    ]));

    let policy = RecoveryRunnerPolicy {
        wake_scope: WakeScope::AllDebt,
        ..test_policy()
    };
    let (mut runner, _handle) = runner(&host, policy);

    let active_has_debt = || {
        [&active_route_a, &active_route_b].into_iter().any(|route| {
            !account.debt(route, RELAY, requested - 1).is_empty()
                || !account.debt(route, OTHER_RELAY, requested - 1).is_empty()
        })
    };

    let mut active_steps = 0usize;
    while active_has_debt() {
        let summary = ran(runner.step().await);
        assert!(
            summary.key.route == active_route_a || summary.key.route == active_route_b,
            "step {active_steps} swept quiet route before active held-frame groups cleared"
        );
        active_steps += 1;
        assert!(active_steps <= 6, "active groups should finish quickly");
    }

    // Drain staged admission immediately after the final active quantum settles
    // without launching any quiet fenced batch yet.
    assert!(runner.admit(None).await.is_ok());
    assert_eq!(account.admitted_events(), 2);

    // Zero quiet groups were touched on either relay before both active groups
    // cleared and admitted.
    for query in relay_a.batch_queries() {
        assert!(
            query
                .nostr_group_ids
                .iter()
                .all(|id| *id == active_id_a || *id == active_id_b),
            "Relay A swept a quiet group before active held-frame groups cleared"
        );
    }
    assert!(
        relay_b.batch_queries().is_empty(),
        "Relay B should have compared active groups before starting quiet batches"
    );
    assert_eq!(
        relay_b.comparisons().len(),
        2,
        "Relay B should use NIP-77 comparison for both staged active groups"
    );

    // Once fences release buffered frames, all 62 quiet fenced groups still
    // catch up completely.
    host.set_held_frames(BTreeSet::new());
    run_until_idle(&mut runner, 32).await;

    for route in &all_routes {
        assert!(account.debt(route, RELAY, requested - 1).is_empty());
        assert!(account.debt(route, OTHER_RELAY, requested - 1).is_empty());
    }
    assert!(host.fences().await.is_empty());
    assert_eq!(account.admitted_events(), 2);
}

/// Multiple recovery ranges (`ranges = 2`):
/// When groups carry an older empty hole (`ranges[0]`) plus a recent offline
/// gap (`ranges[1]`), an active `held_frames` group at the end of the keyspace
/// must finish BOTH ranges and admit its offline message before any quiet
/// fenced group is swept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_finishes_two_range_active_held_frames_before_quiet_fenced_groups() {
    const GROUPS: u16 = 64;
    const ACTIVE_IDX: u16 = 63;

    let account = account();
    let clock = Clock::frozen(1_760_000_000);
    let t0 = clock.now();
    let old_hole_since = t0 - 12 * HOUR;
    let old_hole_until = t0 - 10 * HOUR;
    let recent_since = t0 - 2 * HOUR;
    let oldest = t0 - 25 * 60;
    let requested = t0 - 20 * 60;

    let active_id = group_id_for(ACTIVE_IDX);
    let active_route = route_for(ACTIVE_IDX);
    let offline_msg = event(active_id, recent_since + 60);

    let relay_a = ModelRelay::new(RELAY, caps(500, true))
        .with_group_batching()
        .with_events(vec![offline_msg])
        .build();

    let mut routes = Vec::with_capacity(usize::from(GROUPS));
    let mut all_routes = Vec::with_capacity(usize::from(GROUPS));
    for idx in 0..GROUPS {
        let route = route_for(idx);
        account.goal(&route, old_hole_since);
        account.live_boundary(&route, RELAY, old_hole_until + 1, recent_since - 1);
        account.rechecked(&route, RELAY, t0);
        routes.push(required(&route, &[RELAY]));
        all_routes.push(route);
    }

    let host = TestHost::new(&account, &clock, routes, &[&relay_a]);
    for route in &all_routes {
        host.tails.stand(route, RELAY, requested);
    }
    let counts = all_routes
        .chunks(50)
        .map(|chunk| LiveCount {
            routes: chunk.to_vec(),
            relay: RELAY.to_owned(),
            since: recent_since,
            oldest_seen: Some(oldest),
        })
        .collect();
    host.set_counts(counts);
    host.set_held_frames(BTreeSet::from([active_route.clone()]));

    let policy = RecoveryRunnerPolicy {
        wake_scope: WakeScope::AllDebt,
        ..test_policy()
    };
    let (mut runner, _handle) = runner(&host, policy);

    let mut active_steps = 0usize;
    while !account.debt(&active_route, RELAY, requested - 1).is_empty() {
        let summary = ran(runner.step().await);
        assert_eq!(
            summary.key.route, active_route,
            "quiet group ran before two-range active held-frame group finished"
        );
        active_steps += 1;
        assert!(active_steps <= 4);
    }
    assert!(runner.admit(None).await.is_ok());
    assert_eq!(account.admitted_events(), 1);
    assert!(
        relay_a.batch_queries().is_empty(),
        "no quiet batch should run before the two-range active group is admitted"
    );

    host.set_held_frames(BTreeSet::new());
    run_until_idle(&mut runner, 32).await;
    for route in &all_routes {
        assert!(account.debt(route, RELAY, requested - 1).is_empty());
    }
    assert!(host.fences().await.is_empty());
}

/// Full priority class hierarchy and `RecoveryRunnerPurpose::Fenced` audit preservation:
/// Class 0 (open window + held_frames) >
/// Class 1 (open window / Inbox) >
/// Class 2 (background + held_frames) >
/// Class 3 (background + quiet fenced) >
/// Class 4 (background unfenced) >
/// Class 6 (best-effort),
/// even when higher-priority routes carry strictly larger debts. Quiet fenced
/// groups still record `LiveFence` fetch attribution in the forensic audit.
#[tokio::test(start_paused = true)]
async fn recovery_runner_orders_held_frames_ahead_of_quiet_fenced_and_quiet_fenced_ahead_of_unfenced()
 {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let since = t0 - 30 * 60;
    let oldest = t0 - 15 * 60;
    let requested = t0 - 10 * 60;

    let open_held = group(1);
    let open_quiet_fenced = group(2);
    let bg_held = group(3);
    let bg_quiet_fenced = group(4);
    let bg_unfenced = group(5);

    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let other = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();

    // Give higher-priority classes strictly larger owed durations than
    // lower-priority classes so serving order proves class precedence rather
    // than smallest-debt ordering.
    account.goal(&open_held, t0 - 6 * HOUR);
    account.goal(&Route::Inbox, t0 - 5 * HOUR);
    account.goal(&open_quiet_fenced, t0 - 4 * HOUR);
    account.goal(&bg_held, t0 - 3 * HOUR);
    account.goal(&bg_quiet_fenced, t0 - 2 * HOUR);
    account.goal(&bg_unfenced, t0 - HOUR);

    let bg_quiet_group_id = vec![4u8; 16];
    let routes = vec![
        RunnerRoute {
            window: true,
            best_effort: vec![OTHER_RELAY.to_owned()],
            ..required(&open_held, &[RELAY])
        },
        required(&Route::Inbox, &[RELAY]),
        RunnerRoute {
            window: true,
            ..required(&open_quiet_fenced, &[RELAY])
        },
        required(&bg_held, &[RELAY]),
        RunnerRoute {
            group_id: Some(bg_quiet_group_id.clone()),
            ..required(&bg_quiet_fenced, &[RELAY])
        },
        required(&bg_unfenced, &[RELAY]),
    ];

    let host = TestHost::new(&account, &clock, routes, &[&relay, &other]);
    for route in [
        &open_held,
        &Route::Inbox,
        &open_quiet_fenced,
        &bg_held,
        &bg_quiet_fenced,
        &bg_unfenced,
    ] {
        host.tails.stand(route, RELAY, requested);
    }
    host.tails.stand(&open_held, OTHER_RELAY, requested);

    // Batched live REQ arms fences on open_held, open_quiet_fenced, bg_held,
    // and bg_quiet_fenced; only open_held and bg_held have actual held_frames.
    host.set_counts(vec![LiveCount {
        routes: vec![
            open_held.clone(),
            open_quiet_fenced.clone(),
            bg_held.clone(),
            bg_quiet_fenced.clone(),
        ],
        relay: RELAY.to_owned(),
        since,
        oldest_seen: Some(oldest),
    }]);
    host.set_held_frames(BTreeSet::from([open_held.clone(), bg_held.clone()]));

    let (mut runner, _handle) = runner(&host, test_policy());
    let mut served = Vec::new();
    for _ in 0..7 {
        let summary = ran(runner.step().await);
        assert_eq!(summary.outcome, Outcome::Advanced);
        served.push((summary.key.route, summary.key.relay));
    }

    assert_eq!(
        served,
        vec![
            (open_held.clone(), RELAY.to_owned()), // Class 0: open window + held_frames
            (open_quiet_fenced, RELAY.to_owned()), // Class 1: open window (4h < Inbox 5h)
            (Route::Inbox, RELAY.to_owned()),      // Class 1: Inbox
            (bg_held, RELAY.to_owned()),           // Class 2: background + held_frames
            (bg_quiet_fenced, RELAY.to_owned()),   // Class 3: background + quiet fenced
            (bg_unfenced, RELAY.to_owned()),       // Class 4: background unfenced
            (open_held, OTHER_RELAY.to_owned()),   // Class 6: best-effort
        ]
    );

    // Verify quiet fenced routes still attribute their fetch to `Fenced`.
    let audited = host.take_audited();
    assert!(
        audited.iter().any(|(group, kind)| {
            group.as_deref() == Some(bg_quiet_group_id.as_slice())
                && matches!(
                    kind,
                    AuditEventKind::RecoveryRunnerFetched {
                        purpose: RecoveryRunnerPurpose::Fenced,
                        ..
                    }
                )
        }),
        "quiet fenced route must retain Fenced fetch attribution in audit rows"
    );
}

/// Slow-route demotion:
/// A slow / low-yield background group with `held_frames` must still demote
/// after `slow_route_demote_streak` into Class 5 (below quiet fenced Class 3
/// and unfenced Class 4), so it cannot starve quiet fenced groups.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_demoted_active_held_frames_yields_to_quiet_fenced_groups() {
    let account = account();
    let clock = Clock::frozen(1_760_000_000);
    let t0 = clock.now();
    let floor = t0 - 300;
    let since = t0 - 120;
    let oldest = t0 - 40;
    let requested = t0 - 10;

    let slow_active = group(1);
    let quiet_fenced = group(2);

    // Every slice reads >= 1024 bytes while covering <= 30s (< 60s), so each
    // quantum counts as low-yield slow.
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .reading_before_reply(2_048)
        .build();

    account.goal(&slow_active, floor);
    account.goal(&quiet_fenced, floor);
    account.live_boundary(&slow_active, RELAY, floor, t0 - 41);
    account.live_boundary(&quiet_fenced, RELAY, floor, t0 - 41);

    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&slow_active, &[RELAY]),
            required(&quiet_fenced, &[RELAY]),
        ],
        &[&relay],
    );
    host.tails.stand(&slow_active, RELAY, requested);
    host.tails.stand(&quiet_fenced, RELAY, requested);
    host.set_counts(vec![LiveCount {
        routes: vec![slow_active.clone(), quiet_fenced.clone()],
        relay: RELAY.to_owned(),
        since,
        oldest_seen: Some(oldest),
    }]);
    host.set_held_frames(BTreeSet::from([slow_active.clone()]));

    let mut policy = test_policy();
    policy.sweep.initial_delta = 30;
    policy.sweep.max_delta = 30;
    policy.slow_route_low_yield_bytes = 1_024;
    policy.slow_route_low_yield_max_new_seconds = 60;
    policy.unit.slow_route_demote_streak = 2;
    policy.unit.slow_route_backoff_streak = 4;

    let (mut runner, _handle) = runner(&host, policy);

    for expected_streak in 1..=2 {
        account
            .app
            .uncover_recovery_coverage(
                std::slice::from_ref(&slow_active),
                t0 - 40,
                storage_sqlite::CopyFloorReason::Loss,
            )
            .unwrap();
        let ran_unit = ran(runner.step().await);
        assert_eq!(ran_unit.key.route, slow_active);
        let sched = account
            .app
            .recovery_route_schedule(&slow_active, &policy.unit, clock.now())
            .unwrap();
        assert_eq!(sched.pacing.slow_streak, expected_streak);
        assert_eq!(sched.pacing.backoff_step, 0);
    }

    // Reopen debt on `slow_active` while it STILL has `held_frames`: now that
    // `route_demoted == true`, `quiet_fenced` (Class 3) MUST run ahead of
    // demoted `slow_active` (Class 5).
    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&slow_active),
            t0 - 40,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let next = ran(runner.step().await);
    assert_eq!(
        next.key.route, quiet_fenced,
        "quiet fenced group must run ahead of a demoted slow active held-frame group"
    );
    let resumed = ran(runner.step().await);
    assert_eq!(resumed.key.route, slow_active);
}

/// Fairness & non-starvation under continuously active / backed-off routes:
/// - Within Class 2, round-robin serves distinct active groups before repeating.
/// - An active `held_frames` group hitting `NoProgress` backs off and yields.
/// - A continuously re-fenced active `held_frames` group is bounded by its
///   per-route rolling-hour quota (`max_route_attempts_per_hour`), allowing
///   quiet fenced groups to proceed without indefinite starvation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_continuously_active_held_frames_cannot_starve_quiet_fenced_groups() {
    let account = account();
    let clock = Clock::frozen(1_760_000_000);
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let since = t0 - 30 * 60;
    let oldest = t0 - 15 * 60;
    let requested = t0 - 10 * 60;

    let noisy_active = group(1);
    let stalled_active = group(2);
    let quiet_fenced = group(3);

    // Relay serves normal answers for noisy_active & quiet_fenced, and stalls
    // (3 events in 1 second over cap=2, no NIP-77) on stalled_active.
    let relay = ModelRelay::new(RELAY, caps(2, false))
        .with_events((0..3).map(|_| event([2; 32], since)).collect())
        .build();

    for route in [&noisy_active, &stalled_active, &quiet_fenced] {
        account.goal(route, floor);
        account.live_boundary(route, RELAY, floor, since - 1);
    }

    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&noisy_active, &[RELAY]),
            required(&stalled_active, &[RELAY]),
            required(&quiet_fenced, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&noisy_active, &stalled_active, &quiet_fenced] {
        host.tails.stand(route, RELAY, requested);
    }
    host.set_counts(vec![LiveCount {
        routes: vec![
            noisy_active.clone(),
            stalled_active.clone(),
            quiet_fenced.clone(),
        ],
        relay: RELAY.to_owned(),
        since,
        oldest_seen: Some(oldest),
    }]);
    host.set_held_frames(BTreeSet::from([
        noisy_active.clone(),
        stalled_active.clone(),
    ]));

    let mut policy = test_policy();
    policy.unit.max_route_attempts_per_hour = 2;

    let (mut runner, _handle) = runner(&host, policy);

    let first = ran(runner.step().await);
    assert!(first.key.route == noisy_active || first.key.route == stalled_active);
    if first.key.route == noisy_active {
        account
            .app
            .uncover_recovery_coverage(
                std::slice::from_ref(&noisy_active),
                since,
                storage_sqlite::CopyFloorReason::Loss,
            )
            .unwrap();
    }
    let second = ran(runner.step().await);
    assert!(second.key.route == noisy_active || second.key.route == stalled_active);
    assert_ne!(
        first.key.route, second.key.route,
        "within Class 2, round-robin serves both active groups before repeating"
    );

    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&noisy_active),
            since,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let third = ran(runner.step().await);
    assert_eq!(third.key.route, noisy_active);

    // Even with newly uncovered debt while still in `held_frames`,
    // `noisy_active` has hit its per-route hourly quota and `stalled_active`
    // is backed off -> `quiet_fenced` runs immediately.
    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&noisy_active),
            since,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let fourth = ran(runner.step().await);
    assert_eq!(
        fourth.key.route, quiet_fenced,
        "quiet fenced group must run once active groups hit per-route quota or backoff"
    );
    assert!(account.debt(&quiet_fenced, RELAY, requested - 1).is_empty());
}

/// Existing `WakeScope::HeldFramesOnly` preservation:
/// Under `WakeScope::HeldFramesOnly`, only routes with actual `held_frames`
/// (or explicit caller `hints.held`) are fetched; quiet fenced routes sharing
/// the same batched live REQ fence remain untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_held_frames_only_wake_scope_still_skips_quiet_fenced_groups() {
    let account = account();
    let clock = Clock::frozen(1_760_000_000);
    let t0 = clock.now();
    let floor = t0 - 2 * HOUR;
    let since = t0 - HOUR;
    let oldest = t0 - 25 * 60;
    let requested = t0 - 20 * 60;

    let active = group(1);
    let quiet_a = group(2);
    let quiet_b = group(3);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_group_batching()
        .with_events(vec![event([1; 32], since + 60)])
        .build();

    for route in [&active, &quiet_a, &quiet_b] {
        account.goal(route, floor);
        account.live_boundary(route, RELAY, floor, since - 1);
        account.rechecked(route, RELAY, t0);
    }

    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&active, &[RELAY]),
            required(&quiet_a, &[RELAY]),
            required(&quiet_b, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&active, &quiet_a, &quiet_b] {
        host.tails.stand(route, RELAY, requested);
    }
    host.set_counts(vec![LiveCount {
        routes: vec![active.clone(), quiet_a.clone(), quiet_b.clone()],
        relay: RELAY.to_owned(),
        since,
        oldest_seen: Some(oldest),
    }]);
    host.set_held_frames(BTreeSet::from([active.clone()]));

    let policy = RecoveryRunnerPolicy {
        wake_scope: WakeScope::HeldFramesOnly,
        ..test_policy()
    };
    let (mut runner, _handle) = runner(&host, policy);
    run_until_idle(&mut runner, 10).await;

    assert!(account.debt(&active, RELAY, requested - 1).is_empty());
    assert_eq!(account.admitted_events(), 1);
    assert_eq!(
        account.debt(&quiet_a, RELAY, requested - 1),
        vec![range(since, requested - 1)]
    );
    assert_eq!(
        account.debt(&quiet_b, RELAY, requested - 1),
        vec![range(since, requested - 1)]
    );
}

/// Mixed-fence open-window batching guard:
/// Two open conversation windows on the same batch-enabled relay with
/// overlapping recovery debt must NOT be batched together when only one carries
/// a quiet fence, regardless of which conversation has the smaller debt. Each
/// must record its exact `RecoveryRunnerPurpose` (`Fenced` vs `Debt`). When
/// both open windows share the same fence state, they still batch normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_separates_mixed_fence_open_windows_and_preserves_audit_purpose() {
    for fenced_has_smaller_debt in [true, false] {
        let account = account();
        let clock = Clock::frozen(1_760_000_000);
        let t0 = clock.now();
        let since = t0 - HOUR;
        let oldest = t0 - 25 * 60;
        let requested = t0 - 20 * 60;

        let fenced_route = group(1);
        let unfenced_route = group(2);
        let fenced_group_id = vec![1u8; 16];
        let unfenced_group_id = vec![2u8; 16];

        // Swap which open conversation has smaller debt (2h vs 3h) while
        // keeping both windows overlapping on `[t0 - 2h, requested - 1]` so
        // each direction exercises the other route as batch primary.
        if fenced_has_smaller_debt {
            account.goal(&fenced_route, t0 - 2 * HOUR);
            account.goal(&unfenced_route, t0 - 3 * HOUR);
        } else {
            account.goal(&fenced_route, t0 - 3 * HOUR);
            account.goal(&unfenced_route, t0 - 2 * HOUR);
        }
        account.rechecked(&fenced_route, RELAY, t0);
        account.rechecked(&unfenced_route, RELAY, t0);

        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_group_batching()
            .build();
        let host = TestHost::new(
            &account,
            &clock,
            vec![
                RunnerRoute {
                    window: true,
                    group_id: Some(fenced_group_id.clone()),
                    ..required(&fenced_route, &[RELAY])
                },
                RunnerRoute {
                    window: true,
                    group_id: Some(unfenced_group_id.clone()),
                    ..required(&unfenced_route, &[RELAY])
                },
            ],
            &[&relay],
        );
        host.tails.stand(&fenced_route, RELAY, requested);
        host.tails.stand(&unfenced_route, RELAY, requested);
        // Only `fenced_route` carries a quiet fence (no buffered live frames).
        host.set_counts(vec![LiveCount {
            routes: vec![fenced_route.clone()],
            relay: RELAY.to_owned(),
            since,
            oldest_seen: Some(oldest),
        }]);

        let (mut runner, _handle) = runner(&host, test_policy());
        run_until_idle(&mut runner, 10).await;

        assert!(
            relay.batch_queries().is_empty(),
            "mixed-fence open windows must not share a sweep batch (fenced_has_smaller_debt={fenced_has_smaller_debt})"
        );
        assert_eq!(
            relay.queries().len(),
            2,
            "each open window should run its own single-route sweep (fenced_has_smaller_debt={fenced_has_smaller_debt})"
        );

        let fetch_purposes = |group_id: &[u8], audited: &[(Option<Vec<u8>>, AuditEventKind)]| {
            audited
                .iter()
                .filter_map(|(group, kind)| {
                    if group.as_deref() != Some(group_id) {
                        return None;
                    }
                    match kind {
                        AuditEventKind::RecoveryRunnerFetched { purpose, .. } => Some(*purpose),
                        _ => None,
                    }
                })
                .collect::<Vec<_>>()
        };

        let audited = host.take_audited();
        assert_eq!(
            fetch_purposes(&fenced_group_id, &audited),
            vec![RecoveryRunnerPurpose::Fenced],
            "quiet-fenced open window must record Fenced (fenced_has_smaller_debt={fenced_has_smaller_debt})"
        );
        assert_eq!(
            fetch_purposes(&unfenced_group_id, &audited),
            vec![RecoveryRunnerPurpose::Debt],
            "unfenced open window must record Debt (fenced_has_smaller_debt={fenced_has_smaller_debt})"
        );
    }

    // Matching fence states on two open windows still batch together cleanly
    // and attribute `Fenced` to both entries.
    let account = account();
    let clock = Clock::frozen(1_760_000_000);
    let t0 = clock.now();
    let since = t0 - HOUR;
    let oldest = t0 - 25 * 60;
    let requested = t0 - 20 * 60;

    let open_a = group(10);
    let open_b = group(11);
    let group_a = vec![10u8; 16];
    let group_b = vec![11u8; 16];
    account.goal(&open_a, t0 - 2 * HOUR);
    account.goal(&open_b, t0 - 2 * HOUR);
    account.rechecked(&open_a, RELAY, t0);
    account.rechecked(&open_b, RELAY, t0);

    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_group_batching()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            RunnerRoute {
                window: true,
                group_id: Some(group_a.clone()),
                ..required(&open_a, &[RELAY])
            },
            RunnerRoute {
                window: true,
                group_id: Some(group_b.clone()),
                ..required(&open_b, &[RELAY])
            },
        ],
        &[&relay],
    );
    host.tails.stand(&open_a, RELAY, requested);
    host.tails.stand(&open_b, RELAY, requested);
    host.set_counts(vec![LiveCount {
        routes: vec![open_a.clone(), open_b.clone()],
        relay: RELAY.to_owned(),
        since,
        oldest_seen: Some(oldest),
    }]);

    let (mut runner, _handle) = runner(&host, test_policy());
    run_until_idle(&mut runner, 10).await;

    let batches = relay.batch_queries();
    assert_eq!(
        batches.len(),
        1,
        "two quiet-fenced open windows with overlapping debt must still batch"
    );
    assert_eq!(batches[0].nostr_group_ids.len(), 2);
    let audited = host.take_audited();
    for group_id in [&group_a, &group_b] {
        assert!(audited.iter().any(|(group, kind)| {
            group.as_deref() == Some(group_id.as_slice())
                && matches!(
                    kind,
                    AuditEventKind::RecoveryRunnerFetched {
                        purpose: RecoveryRunnerPurpose::Fenced,
                        ..
                    }
                )
        }));
    }
}

//! Durable visit authority, pacing, stale results and torn-write protection.

use super::*;
use crate::{
    RecoveryCause, RecoveryCoverageProof, SqlCipherKey, SqliteAccountStorage,
    StoredEpochBackfillIntent,
};

use crate::app::recovery_coverage::fixtures::record;

fn gap(app: &SqliteAppStorage) -> RecoveryDemandTicket {
    app.pending_recovery_demands()
        .unwrap()
        .into_iter()
        .find(|d| d.cause == RecoveryCause::EpochGap)
        .unwrap()
        .ticket
}

#[test]
fn epoch_gap_visits_survive_reopen_and_fence_stale_or_duplicate_work() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x41; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    app.lock()
        .unwrap()
        .execute_batch("INSERT INTO cgka_groups (id,epoch,record) VALUES (x'0a',1,x'00');")
        .unwrap();
    let route = TransportReconciliationRoute::Group([1; 32]);
    let other = TransportReconciliationRoute::Group([2; 32]);
    let relay = "wss://relay.example";
    app.widen_recovery_coverage_goals(
        &[route.clone(), other.clone()],
        100,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    for r in [&route, &other] {
        record(
            &app,
            r,
            relay,
            100,
            1000,
            RecoveryCoverageProof::SweepSlice,
            1000,
        );
    }
    let intent = StoredEpochBackfillIntent {
        group_id_hex: "0a".into(),
        stalled_epoch: 1,
    };
    app.arm_epoch_backfill_intents(std::slice::from_ref(&intent))
        .unwrap();
    let ticket = gap(&app);
    let floors = [(route.clone(), 100)];
    let mark = app.recovery_coverage_mark().unwrap();
    app.lock()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER reject_gap_visit BEFORE INSERT ON account_recovery_coverage_uncovers
         BEGIN SELECT RAISE(ABORT,'injected gap-visit uncover'); END;",
        )
        .unwrap();
    match app.begin_recovery_epoch_gap_retry(ticket, &floors, 1000) {
        Err(StorageError::Backend(message)) => {
            assert!(message.contains("injected gap-visit uncover"))
        }
        other => panic!("expected injected gap-visit failure, got {other:?}"),
    }
    assert_eq!(app.recovery_epoch_gap_retry(ticket).unwrap(), None);
    assert_eq!(app.recovery_coverage_mark().unwrap(), mark);
    assert!(
        app.recovery_coverage_covers(&route, &[relay.into()], 100, 1000)
            .unwrap()
    );
    app.lock()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_gap_visit")
        .unwrap();
    assert!(
        app.begin_recovery_epoch_gap_retry(ticket, &floors, 1000)
            .unwrap()
    );
    let started = app.recovery_coverage_mark().unwrap();
    assert!(
        !app.begin_recovery_epoch_gap_retry(ticket, &floors, 1000)
            .unwrap()
    );
    assert_eq!(app.recovery_coverage_mark().unwrap(), started);
    assert!(
        app.recovery_coverage_covers(&other, &[relay.into()], 100, 1000)
            .unwrap()
    );
    assert!(
        app.finish_recovery_epoch_gap_retry(ticket, 1, 1000, 30, false)
            .unwrap()
    );
    assert!(
        !app.finish_recovery_epoch_gap_retry(ticket, 1, 1001, 30, false)
            .unwrap()
    );
    drop(app);
    drop(store);

    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    assert_eq!(
        app.recovery_epoch_gap_retry(ticket).unwrap(),
        Some(RecoveryEpochGapRetry {
            visits: 1,
            in_progress: false,
            exhausted: false,
            next_retry_at_seconds: 1030,
            visit_until_seconds: 1000,
        })
    );
    app.arm_epoch_backfill_intents(std::slice::from_ref(&intent))
        .unwrap();
    assert!(
        gap(&app) == ticket,
        "same-epoch polling cannot create fresh authority"
    );
    arm_released_epoch_tx(&app.lock().unwrap(), &[0x0a], 1, 1001).unwrap();
    let revised = gap(&app);
    assert!(revised != ticket);
    assert_eq!(app.recovery_epoch_gap_retry(ticket).unwrap(), None);
    assert_eq!(
        app.recovery_epoch_gap_retry(revised)
            .unwrap()
            .unwrap()
            .next_retry_at_seconds,
        1030,
        "a new receipt at the same epoch cannot reset pacing"
    );
    let ticket = revised;

    assert!(
        !app.begin_recovery_epoch_gap_retry(ticket, &floors, 1029)
            .unwrap()
    );
    assert!(
        app.begin_recovery_epoch_gap_retry(ticket, &floors, 1030)
            .unwrap()
    );
    // A same-epoch or older released receipt arriving while a visit is already
    // in flight must NOT bump `revision`, so the active visit can finish cleanly.
    arm_released_epoch_tx(&app.lock().unwrap(), &[0x0a], 1, 1031).unwrap();
    assert!(
        gap(&app) == ticket,
        "released receipt during an in-flight visit must not invalidate its revision"
    );
    arm_released_epoch_tx(&app.lock().unwrap(), &[0x0a], 0, 1032).unwrap();
    assert!(
        gap(&app) == ticket,
        "lower-epoch released receipt during an in-flight visit must not invalidate its revision"
    );
    let mark = app.recovery_coverage_mark().unwrap();
    drop(app);
    drop(store);

    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    let resumed = app.recovery_epoch_gap_retry(ticket).unwrap().unwrap();
    assert_eq!((resumed.visits, resumed.visit_until_seconds), (2, 1030));
    assert!(
        !app.begin_recovery_epoch_gap_retry(ticket, &floors, 1040)
            .unwrap()
    );
    assert_eq!(
        app.recovery_coverage_mark().unwrap(),
        mark,
        "restart resumes the visit, not its un-cover"
    );
    app.arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
        stalled_epoch: 2,
        ..intent.clone()
    }])
    .unwrap();
    let newer = gap(&app);
    assert!(newer != ticket);
    assert!(
        app.begin_recovery_epoch_gap_retry(newer, &floors, 1040)
            .unwrap()
    );
    assert!(
        !app.finish_recovery_epoch_gap_retry(ticket, 2, 1041, 60, false)
            .unwrap()
    );
    assert_eq!(
        app.recovery_epoch_gap_retry(newer).unwrap().unwrap().visits,
        1
    );
    assert!(
        app.finish_recovery_epoch_gap_retry(newer, 1, 1041, 30, true)
            .unwrap()
    );
    let notices = app.parked_group_recovery_obligations(&[0x0a]).unwrap();
    assert_eq!(notices.len(), 1);
    assert!(notices[0].ticket == newer);
    assert_eq!(notices[0].cause, RecoveryCause::EpochGap);
    assert!(
        !app.begin_recovery_epoch_gap_retry(newer, &floors, 9999)
            .unwrap()
    );

    // Same-epoch released receipt must NOT un-park or bump the revision of an
    // already-exhausted gap (no HistoryNotice park -> unpark -> re-park flicker).
    arm_released_epoch_tx(&app.lock().unwrap(), &[0x0a], 2, 1042).unwrap();
    assert!(
        gap(&app) == newer,
        "same-epoch receipt must not revise or un-park an exhausted gap"
    );
    let notices_after_release = app.parked_group_recovery_obligations(&[0x0a]).unwrap();
    assert_eq!(notices_after_release.len(), 1);
    assert!(notices_after_release[0].ticket == newer);
    assert!(
        !app.begin_recovery_epoch_gap_retry(newer, &floors, 9999)
            .unwrap()
    );
    assert!(
        app.recovery_epoch_gap_retry(newer)
            .unwrap()
            .unwrap()
            .exhausted,
        "same-epoch receipt cannot reset an exhausted budget"
    );
    app.rearm_all_recovery_units().unwrap();
    let explicit = gap(&app);
    assert!(explicit != newer);
    assert!(
        !app.finish_recovery_epoch_gap_retry(newer, 1, 9999, 30, true)
            .unwrap()
    );
    assert!(
        app.begin_recovery_epoch_gap_retry(explicit, &floors, 1050)
            .unwrap()
    );
    assert_eq!(
        app.recovery_epoch_gap_retry(explicit)
            .unwrap()
            .unwrap()
            .visits,
        1
    );
    app.clear_epoch_backfill_intents(&[StoredEpochBackfillIntent {
        stalled_epoch: 2,
        ..intent
    }])
    .unwrap();
    assert_eq!(
        app.recovery_epoch_gap_retry(explicit).unwrap(),
        None,
        "epoch recovery deletes its visit state"
    );
}

#[test]
fn scoped_epoch_gap_visit_preserves_best_effort_coverage_and_group_delete_purges_row() {
    use cgka_traits::storage::GroupStorage;

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let group = crate::base::test_support::gid(9);
    store
        .put_group(&crate::base::test_support::sample_group(
            group.clone(),
            4,
            1,
        ))
        .unwrap();
    let route = TransportReconciliationRoute::Group([9; 32]);
    let required = "wss://required.example";
    let best_effort = "wss://best-effort.example";
    app.widen_recovery_coverage_goals(std::slice::from_ref(&route), 100, CopyFloorReason::Clamp)
        .unwrap();
    for relay in [required, best_effort] {
        record(
            &app,
            &route,
            relay,
            100,
            1000,
            RecoveryCoverageProof::SweepSlice,
            1000,
        );
    }
    app.arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
        group_id_hex: hex::encode(group.as_slice()),
        stalled_epoch: 4,
    }])
    .unwrap();
    let gap = app
        .recovery_epoch_gap(group.as_slice())
        .unwrap()
        .expect("Gen-3 epoch gap row");
    let required_relays = vec![required.to_owned()];
    assert!(
        app.begin_recovery_epoch_gap_retry_scoped(
            gap.ticket,
            &[RecoveryEpochGapScope {
                route: &route,
                since_seconds: 800,
                relays: &required_relays,
            }],
            1000,
        )
        .unwrap()
    );
    // Required relay lost [800, 1000] but kept older [100, 799].
    assert!(
        app.recovery_coverage_covers(&route, &[required.into()], 100, 799)
            .unwrap(),
        "proved history before the bounded visit floor must stay covered"
    );
    assert!(
        !app.recovery_coverage_covers(&route, &[required.into()], 800, 1000)
            .unwrap(),
        "required relay must be uncovered inside the bounded visit window"
    );
    // Best-effort relay kept its full proved coverage untouched.
    assert!(
        app.recovery_coverage_covers(&route, &[best_effort.into()], 100, 1000)
            .unwrap(),
        "best-effort relay coverage must not be wiped by a required-only epoch-gap visit"
    );

    // Group deletion cleanly purges the Gen-3 epoch-gap row.
    store.delete_group(&group).unwrap();
    assert!(app.recovery_epoch_gap(group.as_slice()).unwrap().is_none());
    assert!(app.pending_epoch_backfill_intents().unwrap().is_empty());
}

#[test]
fn given_up_epoch_gaps_tracks_parked_and_retired_and_respects_epoch_advance() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let active_group = [1u8; 16];
    let parked_group = [2u8; 16];
    let retired_group = [3u8; 16];
    let route_parked = TransportReconciliationRoute::Group([2; 32]);

    for (group, epoch) in [
        (active_group, 5u64),
        (parked_group, 7u64),
        (retired_group, 9u64),
    ] {
        app.arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group),
            stalled_epoch: epoch,
        }])
        .unwrap();
    }

    // Active gaps are not given up.
    assert!(app.recovery_given_up_epoch_gaps().unwrap().is_empty());
    assert!(
        !app.recovery_epoch_gap_given_up(&active_group, Some(5))
            .unwrap()
    );

    // Exhausting `parked_group` marks it given up.
    let parked_ticket = app
        .recovery_epoch_gap(&parked_group)
        .unwrap()
        .unwrap()
        .ticket;
    assert!(
        app.begin_recovery_epoch_gap_retry(parked_ticket, &[(route_parked, 100)], 1_000)
            .unwrap()
    );
    assert!(
        app.finish_recovery_epoch_gap_retry(parked_ticket, 1, 1_010, 30, true)
            .unwrap()
    );

    // Exhausting then dismissing `retired_group` marks `retired = 1`.
    let route_retired = TransportReconciliationRoute::Group([3; 32]);
    let retired_ticket = app
        .recovery_epoch_gap(&retired_group)
        .unwrap()
        .unwrap()
        .ticket;
    assert!(
        app.begin_recovery_epoch_gap_retry(retired_ticket, &[(route_retired, 100)], 1_000)
            .unwrap()
    );
    assert!(
        app.finish_recovery_epoch_gap_retry(retired_ticket, 1, 1_010, 30, true)
            .unwrap()
    );
    let parked_retired = app
        .recovery_epoch_gap(&retired_group)
        .unwrap()
        .unwrap()
        .ticket;
    assert!(
        app.retire_parked_recovery_obligation(
            parked_retired.id,
            parked_retired.revision,
            1_020_000
        )
        .unwrap()
    );

    let given_up = app.recovery_given_up_epoch_gaps().unwrap();
    assert_eq!(
        given_up,
        vec![(parked_group.to_vec(), 7), (retired_group.to_vec(), 9)]
    );
    assert!(
        app.recovery_epoch_gap_given_up(&parked_group, Some(7))
            .unwrap()
    );
    assert!(
        app.recovery_epoch_gap_given_up(&retired_group, Some(9))
            .unwrap()
    );
    assert!(
        app.recovery_epoch_gap_given_up(&retired_group, None)
            .unwrap()
    );
    // Advancing local_epoch past stalled_epoch stops treating the gap as given up.
    assert!(
        !app.recovery_epoch_gap_given_up(&retired_group, Some(10))
            .unwrap()
    );
    assert!(
        !app.recovery_epoch_gap_given_up(&parked_group, Some(8))
            .unwrap()
    );

    // Explicit repair unparks `exhausted = 1`, while leaving user-dismissed
    // `retired = 1` intact.
    app.rearm_all_recovery_units().unwrap();
    assert_eq!(
        app.recovery_given_up_epoch_gaps().unwrap(),
        vec![(retired_group.to_vec(), 9)]
    );
    assert!(
        !app.recovery_epoch_gap_given_up(&parked_group, Some(7))
            .unwrap()
    );
    assert!(
        app.recovery_epoch_gap_given_up(&retired_group, Some(9))
            .unwrap()
    );
}

#[test]
fn uncover_for_catch_up_preserves_visit_budget_and_schedule_only_for_target_group() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let target_group = [11u8; 16];
    let other_group = [22u8; 16];
    let target_route = TransportReconciliationRoute::Group([11; 32]);
    let other_route = TransportReconciliationRoute::Group([22; 32]);
    let relay = "wss://relay.example".to_owned();
    let relays = [relay.clone()];

    for (group, route) in [(target_group, &target_route), (other_group, &other_route)] {
        app.arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group),
            stalled_epoch: 3,
        }])
        .unwrap();
        app.widen_recovery_coverage_goals(std::slice::from_ref(route), 100, CopyFloorReason::Clamp)
            .unwrap();
        record(
            &app,
            route,
            &relay,
            100,
            1_000,
            RecoveryCoverageProof::SweepSlice,
            1_000,
        );
    }

    // Complete visit 1 on both groups so both are in backoff until t = 1_600.
    let target_gap = app.recovery_epoch_gap(&target_group).unwrap().unwrap();
    let other_gap = app.recovery_epoch_gap(&other_group).unwrap().unwrap();
    let target_scope = [RecoveryEpochGapScope {
        route: &target_route,
        since_seconds: 800,
        relays: &relays,
    }];
    let other_scope = [RecoveryEpochGapScope {
        route: &other_route,
        since_seconds: 800,
        relays: &relays,
    }];
    assert!(
        app.begin_recovery_epoch_gap_retry_scoped(target_gap.ticket, &target_scope, 1_000)
            .unwrap()
    );
    assert!(
        app.begin_recovery_epoch_gap_retry_scoped(other_gap.ticket, &other_scope, 1_000)
            .unwrap()
    );
    assert!(
        app.finish_recovery_epoch_gap_retry(target_gap.ticket, 1, 1_000, 600, false)
            .unwrap()
    );
    assert!(
        app.finish_recovery_epoch_gap_retry(other_gap.ticket, 1, 1_000, 600, false)
            .unwrap()
    );
    for route in [&target_route, &other_route] {
        record(
            &app,
            route,
            &relay,
            800,
            1_050,
            RecoveryCoverageProof::SweepSlice,
            1_050,
        );
    }

    // Ordinary begin at t = 1_050 respects next_retry_at_seconds = 1_600.
    assert!(
        !app.begin_recovery_epoch_gap_retry_scoped(target_gap.ticket, &target_scope, 1_050)
            .unwrap()
    );
    // Add an unselected broken sibling relay on the SAME target_route with a
    // parked span overlapping [800, 1050]: uncovering only the healthy `relay`
    // must NOT arm a probe on the unselected broken sibling.
    let broken_sibling = "wss://broken-sibling.example".to_owned();
    let unit_policy = crate::app::recovery_units::TEST_POLICY;
    app.begin_recovery_unit_attempt(&target_route, &broken_sibling, None, 1_000)
        .unwrap();
    app.settle_recovery_unit(
        &target_route,
        &broken_sibling,
        crate::RecoveryUnitOutcome::Refused,
        &unit_policy,
        1_000,
    )
    .unwrap();
    let broken_before = app
        .recovery_unit(&target_route, &broken_sibling)
        .unwrap()
        .expect("broken sibling unit");
    assert!(matches!(
        broken_before.state,
        crate::RecoveryUnitState::Broken(_)
    ));
    assert!(!broken_before.probe);

    // Catch-up uncover reopens only target_group's route without spending a
    // visit, flipping in_progress, or shifting next_retry_at_seconds.
    assert!(
        app.uncover_recovery_epoch_gap_for_catch_up_scoped(target_gap.ticket, &target_scope)
            .unwrap()
    );
    let broken_after = app
        .recovery_unit(&target_route, &broken_sibling)
        .unwrap()
        .expect("broken sibling unit");
    assert_eq!(broken_after.state, broken_before.state);
    assert!(
        !broken_after.probe,
        "scoped catch-up uncover for healthy relay must not arm probe on unselected broken sibling"
    );
    let after_backoff_uncover = app.recovery_epoch_gap(&target_group).unwrap().unwrap();
    assert!(!after_backoff_uncover.in_progress);
    assert_eq!(after_backoff_uncover.visits, 1);
    assert_eq!(after_backoff_uncover.next_retry_at_seconds, 1_600);
    assert_eq!(after_backoff_uncover.visit_until_seconds, 1_000);
    assert!(!after_backoff_uncover.exhausted);
    assert!(
        !app.recovery_coverage_covers(&target_route, &relays, 800, 1_050)
            .unwrap()
    );
    // Unrelated group remains in backoff and covered.
    let other_after = app.recovery_epoch_gap(&other_group).unwrap().unwrap();
    assert!(!other_after.in_progress);
    assert_eq!(other_after.next_retry_at_seconds, 1_600);
    assert!(
        app.recovery_coverage_covers(&other_route, &relays, 800, 1_050)
            .unwrap()
    );

    // Works for an already in-progress visit too without altering visit_until_seconds.
    assert!(
        app.begin_recovery_epoch_gap_retry_scoped(target_gap.ticket, &target_scope, 1_600)
            .unwrap()
    );
    record(
        &app,
        &target_route,
        &relay,
        800,
        1_650,
        RecoveryCoverageProof::SweepSlice,
        1_650,
    );
    assert!(
        app.uncover_recovery_epoch_gap_for_catch_up_scoped(target_gap.ticket, &target_scope)
            .unwrap()
    );
    let after_in_progress = app.recovery_epoch_gap(&target_group).unwrap().unwrap();
    assert!(after_in_progress.in_progress);
    assert_eq!(after_in_progress.visits, 2);
    assert_eq!(after_in_progress.visit_until_seconds, 1_600);
    assert!(
        !app.recovery_coverage_covers(&target_route, &relays, 800, 1_650)
            .unwrap()
    );

    // Refuses exhausted/parked tickets and stale revisions.
    assert!(
        app.finish_recovery_epoch_gap_retry(target_gap.ticket, 2, 1_660, 30, true)
            .unwrap()
    );
    assert!(
        !app.uncover_recovery_epoch_gap_for_catch_up_scoped(target_gap.ticket, &target_scope)
            .unwrap()
    );
    let mut stale_ticket = other_after.ticket;
    stale_ticket.revision = stale_ticket.revision.saturating_add(1);
    assert!(
        !app.uncover_recovery_epoch_gap_for_catch_up_scoped(stale_ticket, &other_scope)
            .unwrap()
    );
}

#[test]
fn epoch_gap_recovery_open_sinces_matches_point_reads_and_orders_by_group_id() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();

    // Empty table fast path.
    assert!(app.epoch_gap_recovery_open_sinces().unwrap().is_empty());

    // Arm three groups in non-sorted group_id order: one active, one parked
    // (`exhausted = 1`), and one user-retired (`retired = 1`).
    let active_group = [0x03u8; 16];
    let parked_group = [0x01u8; 16];
    let retired_group = [0x02u8; 16];
    for (group, epoch) in [
        (active_group, 5u64),
        (parked_group, 7u64),
        (retired_group, 9u64),
    ] {
        app.arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group),
            stalled_epoch: epoch,
        }])
        .unwrap();
    }

    // Park `parked_group`.
    let parked_ticket = app
        .recovery_epoch_gap(&parked_group)
        .unwrap()
        .unwrap()
        .ticket;
    assert!(
        app.begin_recovery_epoch_gap_retry(
            parked_ticket,
            &[(TransportReconciliationRoute::Group([1; 32]), 100)],
            1_000,
        )
        .unwrap()
    );
    assert!(
        app.finish_recovery_epoch_gap_retry(parked_ticket, 1, 1_010, 30, true)
            .unwrap()
    );

    // Park and retire `retired_group`.
    let retired_ticket = app
        .recovery_epoch_gap(&retired_group)
        .unwrap()
        .unwrap()
        .ticket;
    assert!(
        app.begin_recovery_epoch_gap_retry(
            retired_ticket,
            &[(TransportReconciliationRoute::Group([2; 32]), 100)],
            1_000,
        )
        .unwrap()
    );
    assert!(
        app.finish_recovery_epoch_gap_retry(retired_ticket, 1, 1_010, 30, true)
            .unwrap()
    );
    let retired_parked = app
        .recovery_epoch_gap(&retired_group)
        .unwrap()
        .unwrap()
        .ticket;
    assert!(
        app.retire_parked_recovery_obligation(
            retired_parked.id,
            retired_parked.revision,
            1_020_000,
        )
        .unwrap()
    );

    let bulk = app.epoch_gap_recovery_open_sinces().unwrap();
    let expected: Vec<RecoveryEpochGapOpenSince> = [
        (parked_group, 7u64),
        (retired_group, 9u64),
        (active_group, 5u64),
    ]
    .into_iter()
    .map(|(group, stalled_epoch)| RecoveryEpochGapOpenSince {
        group_id: group.to_vec(),
        stalled_epoch,
        opened_at_ms: app
            .epoch_gap_recovery_open_since(&group, stalled_epoch)
            .unwrap()
            .expect("point query reports open_since for active, parked, and retired gaps"),
    })
    .collect();
    assert_eq!(bulk.len(), expected.len());
    assert!(
        bulk == expected,
        "bulk read must match point reads in group_id order"
    );

    // Clearing one intent removes only that group from the bulk read.
    app.clear_epoch_backfill_intents(&[StoredEpochBackfillIntent {
        group_id_hex: hex::encode(retired_group),
        stalled_epoch: 9,
    }])
    .unwrap();
    let after_clear = app.epoch_gap_recovery_open_sinces().unwrap();
    assert!(
        after_clear == vec![expected[0].clone(), expected[2].clone()],
        "cleared gap must disappear from bulk open-since read"
    );
}

//! Staging tests.

use super::*;
use crate::{
    RecoveryUnitOutcome, RecoveryUnitPolicy, RecoveryUnitSpan, SqlCipherKey, SqliteAccountStorage,
};
use cgka_traits::storage::StorageError;

const RELAY: &str = "wss://a.example";
const OTHER: &str = "wss://b.example";
const NOW: u64 = 1_000_000;
const ADMITTED: StagedRecoverySettlement = StagedRecoverySettlement::Admitted;

use crate::app::recovery_coverage::fixtures::{group, range, record, widen};

/// An event sent at second `id`.
fn delivery(id: u8) -> TransportDelivery {
    delivery_at(id, u64::from(id))
}

/// Event `id`, sent at second `at`.
fn delivery_at(id: u8, at: u64) -> TransportDelivery {
    test_delivery(id, at, 0x42, 7)
}

fn mark_seen(app: &SqliteAppStorage, id: u8) {
    app.lock()
        .unwrap()
        .execute_cached(
            "INSERT INTO seen_events(event_id, seen_at) VALUES (?1, 1)",
            [hex::encode([id; 32])],
        )
        .unwrap();
}

fn stage(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    relay: &str,
    events: &[TransportDelivery],
    covered: RecoveryCoverageRange,
    mark: RecoveryCoverageMark,
) -> RecoveryStaged {
    app.stage_recovery_slice(
        &RecoveryStagedSlice {
            route,
            relay,
            events,
            fetched_bytes: 1_000,
            covered: &[covered],
            proof: RecoveryCoverageProof::SweepSlice,
            mark,
        },
        NOW,
    )
    .unwrap()
}

fn staged_ids(read: &StagedRecoveryEvents) -> Vec<u8> {
    read.events
        .iter()
        .map(|event| event.delivery.message.id.as_slice()[0])
        .collect()
}

/// A slice stages its unseen events and records its coverage and its fetched
/// bytes; staging it again stages nothing new.
#[test]
fn a_slice_stages_unseen_events_and_its_coverage_together() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    mark_seen(&app, 2);
    let events = [delivery(1), delivery(2), delivery(3)];
    let mark = app.recovery_coverage_mark().unwrap();
    let staged = stage(&app, &route, RELAY, &events, range(0, 100), mark);
    assert_eq!(
        staged,
        RecoveryStaged {
            staged: 2,
            covered: true,
            newly_covered_seconds: 101,
        }
    );
    let read = app
        .staged_recovery_events(std::slice::from_ref(&route), NOW, 10)
        .unwrap();
    assert_eq!(staged_ids(&read), vec![1, 3]);
    assert!(read.events[0].delivery == delivery(1), "it round-trips");
    assert!(read.events[0].route == route && read.events[0].relay == RELAY);
    assert_eq!(
        app.recovery_unit_cursor(&route, RELAY, 0, 100).unwrap(),
        None
    );
    assert_eq!(app.recovery_account_usage(NOW).unwrap().event_bytes, 1_000);
    let again = stage(&app, &route, OTHER, &events, range(0, 100), mark);
    assert_eq!(again.staged, 0, "staging is keyed by event id");
    assert_eq!(
        app.staged_recovery_usage(std::slice::from_ref(&route), Some(RELAY))
            .unwrap()
            .events,
        2
    );
    assert_eq!(
        app.staged_recovery_usage(std::slice::from_ref(&route), Some(OTHER))
            .unwrap()
            .events,
        0
    );
}

/// A live boundary never stages, and neither does a slice with no relay.
#[test]
fn a_live_boundary_cannot_stage() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let mark = app.recovery_coverage_mark().unwrap();
    for (relay, proof) in [
        (RELAY, RecoveryCoverageProof::LiveBoundary),
        ("", RecoveryCoverageProof::SweepSlice),
    ] {
        let result = app.stage_recovery_slice(
            &RecoveryStagedSlice {
                route: &route,
                relay,
                events: &[delivery(1)],
                fetched_bytes: 0,
                covered: &[range(0, 100)],
                proof,
                mark,
            },
            NOW,
        );
        assert!(
            matches!(result, Err(StorageError::Serialization(ref message)) if message == "invalid recovery coverage")
        );
    }
    assert_eq!(
        app.staged_recovery_total().unwrap(),
        RecoveryStagedUsage::default()
    );
}

/// New loss after the fetch began is subtracted from what the slice proves;
/// its events stay staged.
#[test]
fn loss_since_the_mark_is_not_recorded_as_coverage() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let mark = app.recovery_coverage_mark().unwrap();
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        50,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    let staged = stage(&app, &route, RELAY, &[delivery(60)], range(0, 100), mark);
    assert_eq!(staged.staged, 1);
    assert_eq!(
        app.recovery_unit_cursor(&route, RELAY, 0, 100).unwrap(),
        Some(50)
    );
}

/// Reads merge routes oldest first by `(created_at, event id)`, stop before
/// `before_seconds` and honour the limit.
#[test]
fn reads_are_oldest_first_across_routes() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (a, b) = (group(1), group(2));
    let mark = app.recovery_coverage_mark().unwrap();
    stage(
        &app,
        &a,
        RELAY,
        &[delivery_at(1, 9), delivery_at(8, 5), delivery_at(7, 3)],
        range(0, 10),
        mark,
    );
    stage(&app, &b, RELAY, &[delivery_at(4, 5)], range(0, 10), mark);
    let routes = [a.clone(), b.clone()];
    assert_eq!(app.staged_recovery_routes().unwrap(), routes);
    assert_eq!(
        staged_ids(&app.staged_recovery_events(&routes, NOW, 10).unwrap()),
        vec![7, 4, 8, 1]
    );
    assert_eq!(
        staged_ids(&app.staged_recovery_events(&routes, 9, 10).unwrap()),
        vec![7, 4, 8]
    );
    assert_eq!(
        staged_ids(&app.staged_recovery_events(&routes, NOW, 2).unwrap()),
        vec![7, 4]
    );
    assert_eq!(
        staged_ids(
            &app.staged_recovery_events(std::slice::from_ref(&b), NOW, 10)
                .unwrap()
        ),
        vec![4]
    );
}

/// Only rows whose events are in the seen index leave.
#[test]
fn only_seen_rows_leave_staging() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let mark = app.recovery_coverage_mark().unwrap();
    stage(
        &app,
        &route,
        RELAY,
        &[delivery(1), delivery(3)],
        range(0, 10),
        mark,
    );
    mark_seen(&app, 1);
    let (one, three) = ([1u8; 32], [3u8; 32]);
    assert_eq!(
        app.settle_staged_recovery_events(&[(&one, ADMITTED), (&three, ADMITTED)])
            .unwrap(),
        [true, false]
    );
    assert_eq!(
        staged_ids(
            &app.staged_recovery_events(std::slice::from_ref(&route), NOW, 10)
                .unwrap()
        ),
        vec![3]
    );
    assert_eq!(app.staged_recovery_total().unwrap().events, 1);
}

/// A row the engine refused for its group's resources leaves though its
/// event is not seen, and its second stays covered: fetching it again would
/// only be refused again.
#[test]
fn a_refused_row_leaves_staging_and_stays_covered() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let base = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap() - 1_000;
    let mark = app.recovery_coverage_mark().unwrap();
    stage(
        &app,
        &route,
        RELAY,
        &[delivery_at(5, base + 5), delivery_at(6, base + 6)],
        range(base, base + 10),
        mark,
    );
    let refused = [5u8; 32];
    assert_eq!(
        app.settle_staged_recovery_events(&[(&refused, StagedRecoverySettlement::Refused)])
            .unwrap(),
        [true]
    );
    assert_eq!(
        staged_ids(
            &app.staged_recovery_events(std::slice::from_ref(&route), base + 10, 10)
                .unwrap()
        ),
        vec![6]
    );
    let relays = [RELAY.to_owned()];
    assert!(
        app.recovery_coverage_covers(&route, &relays, base, base + 10)
            .unwrap()
    );
    assert!(!already_seen(&app.lock().unwrap(), &refused).unwrap());
}

/// A batch's removal is one transaction: a failure part-way through removes
/// none of its rows, so each stays staged for the next admission to settle.
#[test]
fn a_failed_removal_leaves_the_whole_batch_staged() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let mark = app.recovery_coverage_mark().unwrap();
    stage(
        &app,
        &route,
        RELAY,
        &[delivery(1), delivery(2), delivery(3)],
        range(0, 10),
        mark,
    );
    for id in [1, 2, 3] {
        mark_seen(&app, id);
    }
    app.lock()
        .unwrap()
        .execute_batch(&format!(
            "CREATE TRIGGER fail_second BEFORE DELETE ON account_recovery_staged
             WHEN old.event_id = x'{}' BEGIN SELECT RAISE(ABORT, 'injected'); END",
            hex::encode([2u8; 32])
        ))
        .unwrap();
    let ids = [[1u8; 32], [2u8; 32], [3u8; 32]];
    let ids = ids
        .iter()
        .map(|id| (id.as_slice(), ADMITTED))
        .collect::<Vec<_>>();
    assert!(app.settle_staged_recovery_events(&ids).is_err());
    assert_eq!(app.staged_recovery_total().unwrap().events, 3);

    app.lock()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_second")
        .unwrap();
    assert_eq!(
        app.settle_staged_recovery_events(&ids).unwrap(),
        [true, true, true]
    );
    assert_eq!(app.staged_recovery_total().unwrap().events, 0);
}

/// A row that no longer decodes is reported, and discarding it owes its
/// second again on its route (inside the retention window; below it nothing
/// is owed).
#[test]
fn an_undecodable_row_is_discarded_and_its_second_owed_again() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let base = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap() - 1_000;
    let mark = app.recovery_coverage_mark().unwrap();
    stage(
        &app,
        &route,
        RELAY,
        &[delivery_at(5, base + 5), delivery_at(6, base + 6)],
        range(base, base + 10),
        mark,
    );
    app.lock()
        .unwrap()
        .execute_cached(
            "UPDATE account_recovery_staged SET metadata = X'00' WHERE event_id = ?1",
            [vec![5u8; 32]],
        )
        .unwrap();
    let read = app
        .staged_recovery_events(std::slice::from_ref(&route), base + 10, 10)
        .unwrap();
    assert_eq!(staged_ids(&read), vec![6]);
    assert_eq!(read.undecodable, vec![vec![5u8; 32]]);
    assert!(
        app.discard_undecodable_staged_recovery_event(&[5u8; 32])
            .unwrap()
    );
    assert!(
        !app.discard_undecodable_staged_recovery_event(&[5u8; 32])
            .unwrap()
    );
    let relays = [RELAY.to_owned()];
    assert!(
        !app.recovery_coverage_covers(&route, &relays, base + 5, base + 5)
            .unwrap()
    );
    assert!(
        app.recovery_coverage_covers(&route, &relays, base + 6, base + 10)
            .unwrap()
    );
    assert_eq!(
        app.recovery_unit_cursor(&route, RELAY, base, base + 10)
            .unwrap(),
        Some(base + 5)
    );
}

/// A route given back loses its staged rows, and each row's second is owed
/// again on it; other routes keep theirs.
#[test]
fn a_reclaimed_route_gives_back_its_rows_and_owes_their_seconds() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (gone, kept) = (group(1), group(2));
    let base = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap() - 1_000;
    let mark = app.recovery_coverage_mark().unwrap();
    stage(
        &app,
        &gone,
        RELAY,
        &[delivery_at(5, base + 5), delivery_at(6, base + 5)],
        range(base, base + 10),
        mark,
    );
    stage(
        &app,
        &kept,
        RELAY,
        &[delivery_at(7, base + 7)],
        range(base, base + 10),
        mark,
    );
    assert_eq!(
        app.reclaim_staged_recovery_routes(std::slice::from_ref(&gone))
            .unwrap(),
        2
    );
    assert_eq!(app.staged_recovery_routes().unwrap(), vec![kept.clone()]);
    let relays = [RELAY.to_owned()];
    assert!(
        !app.recovery_coverage_covers(&gone, &relays, base + 5, base + 5)
            .unwrap()
    );
    assert!(
        app.recovery_coverage_covers(&gone, &relays, base + 6, base + 10)
            .unwrap()
    );
    assert!(
        app.recovery_coverage_covers(&kept, &relays, base, base + 10)
            .unwrap()
    );
}

/// Coverage a slice proves stops being parked debt.
#[test]
fn staging_trims_the_units_parked_spans() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let policy = RecoveryUnitPolicy {
        break_after_no_progress: 1,
        ..crate::app::recovery_units::TEST_POLICY
    };
    widen(&app, &route, NOW - 100);
    app.begin_recovery_unit_attempt(&route, RELAY, None, NOW)
        .unwrap();
    app.settle_recovery_unit(&route, RELAY, RecoveryUnitOutcome::NoProgress, &policy, NOW)
        .unwrap();
    let mark = app.recovery_coverage_mark().unwrap();
    stage(&app, &route, RELAY, &[], range(NOW - 100, NOW - 51), mark);
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 50, NOW),
            retired: None
        }]
    );
}

/// A process that dies after staging and before settling keeps the events
/// and the coverage, and its unit is as the attempt began: the cursor is
/// past the slice, so nothing is fetched again, and the attempt stays
/// charged.
#[test]
fn a_crash_between_staging_and_settling_refetches_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x5c; 32]);
    let path = dir.path().join("session.sqlite");
    let route = group(1);
    {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let app = storage.app_storage();
        widen(&app, &route, 0);
        app.begin_recovery_unit_attempt(&route, RELAY, None, NOW)
            .unwrap();
        let mark = app.recovery_coverage_mark().unwrap();
        stage(&app, &route, RELAY, &[delivery(5)], range(0, 100), mark);
    }
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = storage.app_storage();
    assert_eq!(
        staged_ids(
            &app.staged_recovery_events(std::slice::from_ref(&route), NOW, 10)
                .unwrap()
        ),
        vec![5]
    );
    assert_eq!(
        app.recovery_unit_cursor(&route, RELAY, 0, 200).unwrap(),
        Some(101)
    );
    let unit = app.recovery_unit(&route, RELAY).unwrap().unwrap();
    assert_eq!((unit.no_progress, unit.next_attempt_at_seconds), (0, 0));
    assert_eq!(unit.last_served_at_seconds, Some(NOW));
    assert_eq!(app.recovery_account_usage(NOW).unwrap().attempts, 1);
}

/// A comparison's held set includes what any relay staged on the route in
/// its range, oldest first, and nothing from another route.
#[test]
fn staged_items_are_the_routes_from_every_relay_in_range() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let mark = app.recovery_coverage_mark().unwrap();
    stage(
        &app,
        &route,
        RELAY,
        &[delivery_at(1, 50), delivery_at(2, 10)],
        range(0, 100),
        mark,
    );
    stage(
        &app,
        &route,
        OTHER,
        &[delivery_at(3, 30)],
        range(0, 100),
        mark,
    );
    stage(
        &app,
        &route,
        RELAY,
        &[delivery_at(4, 200)],
        range(101, 300),
        mark,
    );
    stage(
        &app,
        &group(2),
        RELAY,
        &[delivery_at(5, 40)],
        range(0, 100),
        mark,
    );

    let items = app.staged_recovery_items(&route, 10, 50).unwrap();

    assert_eq!(
        items
            .iter()
            .map(|item| (item.event_id[0], item.created_at))
            .collect::<Vec<_>>(),
        vec![(2, 10), (3, 30), (1, 50)]
    );
    // An id that is not 32 bytes is no Nostr event: neither read lists it.
    app.lock()
        .unwrap()
        .execute_cached(
            "UPDATE account_recovery_staged SET event_id = X'02' WHERE event_id = ?1",
            [vec![2u8; 32]],
        )
        .unwrap();
    assert_eq!(
        app.staged_recovery_first_seconds(&[(&route, 10, 50)])
            .unwrap(),
        vec![Some(30)]
    );
    assert_eq!(
        app.staged_recovery_items_limited(&route, 10, 50, 1)
            .unwrap()
            .iter()
            .map(|item| (item.event_id[0], item.created_at))
            .collect::<Vec<_>>(),
        vec![(3, 30)],
        "malformed event_id rows must not consume LIMIT before valid 32-byte rows"
    );
    let other = group(2);
    let ranges = [
        (&route, 10, 50),
        (&route, 31, 199),
        (&route, 201, 300),
        (&other, 0, 100),
    ];
    assert_eq!(
        app.staged_recovery_first_seconds(&ranges).unwrap(),
        ranges
            .iter()
            .map(|(route, since, until)| {
                app.staged_recovery_items(route, *since, *until)
                    .unwrap()
                    .first()
                    .map(|item| item.created_at)
            })
            .collect::<Vec<_>>(),
        "one look finds each range's oldest as its own listing does"
    );
}

#[test]
fn stage_recovery_slice_counting_covered_counts_only_newly_inserted_covered_events() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let mark = app.recovery_coverage_mark().unwrap();

    // Pre-mark event 1 as seen (`already_seen` skip) and pre-stage event 2 from
    // another relay (`INSERT OR IGNORE -> 0` duplicate skip).
    mark_seen(&app, 1);
    stage(
        &app,
        &route,
        "wss://other.example",
        &[delivery_at(2, 12)],
        range(10, 20),
        mark,
    );

    let covered_ranges = [range(10, 20), range(30, 40)];
    let events = [
        delivery_at(1, 11), // in covered_ranges, already seen -> 0
        delivery_at(2, 12), // in covered_ranges, already staged -> 0
        delivery_at(3, 15), // in covered_ranges, newly inserted -> +1
        delivery_at(3, 15), // in covered_ranges, duplicate within same slice -> 0
        delivery_at(4, 25), // outside covered_ranges (retired hole), newly inserted -> staged only
        delivery_at(5, 35), // in covered_ranges, newly inserted -> +1
    ];
    let stage_recheck = |events: &[TransportDelivery], now| {
        app.stage_recovery_slice_counting_covered(
            &RecoveryStagedSlice {
                route: &route,
                relay: RELAY,
                events,
                fetched_bytes: 0,
                covered: &[range(10, 40)],
                proof: RecoveryCoverageProof::Recheck,
                mark,
            },
            &covered_ranges,
            now,
        )
        .unwrap()
    };
    let (staged, in_covered) = stage_recheck(&events, 100);
    assert!(staged.covered);
    assert_eq!(staged.staged, 3);
    assert_eq!(in_covered, 2);

    // Mixed batch where the only covered-second event is an already-staged
    // duplicate and only the retired-hole event is newly inserted -> 0 covered.
    let (staged_only_hole, in_covered_only_hole) =
        stage_recheck(&[delivery_at(2, 12), delivery_at(6, 26)], 101);
    assert!(staged_only_hole.covered);
    assert_eq!(staged_only_hole.staged, 1);
    assert_eq!(in_covered_only_hole, 0);
}

#[test]
fn stage_recovery_slice_reports_exact_newly_covered_seconds() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let mark = app.recovery_coverage_mark().unwrap();

    // Empty covered slice reports 0 newly covered seconds.
    let stage_empty = |covered: &[RecoveryCoverageRange], fetched_bytes| {
        app.stage_recovery_slice(
            &RecoveryStagedSlice {
                route: &route,
                relay: RELAY,
                events: &[],
                fetched_bytes,
                covered,
                proof: RecoveryCoverageProof::SweepSlice,
                mark,
            },
            NOW,
        )
        .unwrap()
    };
    let empty = stage_empty(&[], 42);
    assert_eq!(
        empty,
        RecoveryStaged {
            staged: 0,
            covered: true,
            newly_covered_seconds: 0,
        }
    );

    // Fresh range [100, 199] -> 100 newly covered seconds.
    let fresh = stage(&app, &route, RELAY, &[], range(100, 199), mark);
    assert_eq!(fresh.newly_covered_seconds, 100);

    // Staging the same range again -> 0 newly covered seconds.
    let repeat = stage(&app, &route, RELAY, &[], range(100, 199), mark);
    assert_eq!(repeat.newly_covered_seconds, 0);

    // Overlapping range [150, 249] -> 50 newly covered seconds ([200, 249]).
    let partial = stage(&app, &route, RELAY, &[], range(150, 249), mark);
    assert_eq!(partial.newly_covered_seconds, 50);

    // Pre-existing LiveBoundary coverage on [305, 324] is deduplicated across
    // proofs for multi-range slices ([300, 309], [320, 329] -> 5 + 5 = 10s).
    record(
        &app,
        &route,
        RELAY,
        305,
        324,
        RecoveryCoverageProof::LiveBoundary,
        NOW,
    );
    let multi = stage_empty(&[range(300, 309), range(320, 329)], 0);
    assert_eq!(multi.newly_covered_seconds, 10);

    // Overlapping input ranges in `slice.covered` are deduplicated: [400, 410] U [405, 415] = 16s.
    let overlapping_input = stage_empty(&[range(400, 410), range(405, 415)], 0);
    assert_eq!(overlapping_input.newly_covered_seconds, 16);

    // Mid-fetch uncover on [550, ..] subtracts from [500, 599], leaving 50 newly covered seconds.
    let pre_loss_mark = app.recovery_coverage_mark().unwrap();
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        550,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    let after_loss = stage(&app, &route, RELAY, &[], range(500, 599), pre_loss_mark);
    assert!(after_loss.covered);
    assert_eq!(after_loss.newly_covered_seconds, 50);

    // Stale mark (`pruned_through > mark`) records no coverage -> covered: false, newly_covered_seconds: 0.
    let stale_mark = app.recovery_coverage_mark().unwrap();
    app.lock()
        .unwrap()
        .execute(
            "UPDATE account_recovery_coverage_uncover_state
             SET generation = generation + 2, pruned_through = generation + 1
             WHERE singleton = 1",
            [],
        )
        .unwrap();
    let stale = stage(
        &app,
        &route,
        RELAY,
        &[delivery(7)],
        range(700, 799),
        stale_mark,
    );
    assert_eq!(
        stale,
        RecoveryStaged {
            staged: 1,
            covered: false,
            newly_covered_seconds: 0,
        }
    );
}

#[test]
fn staged_summary_cache_handles_incremental_updates_rollbacks_and_sibling_connections() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("staged-cache.sqlite");
    let key = crate::SqlCipherKey::raw([0x42; 32]);
    let storage1 = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
    let storage2 = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
    let app1 = storage1.app_storage();
    let app2 = storage2.app_storage();

    let route_a = group(1);
    let route_b = group(2);
    let route_c = group(3);

    // Cold read starts empty and warms cache.
    assert_eq!(app1.staged_recovery_routes().unwrap(), Vec::new());
    assert_eq!(
        app1.staged_recovery_total().unwrap(),
        RecoveryStagedUsage::default()
    );

    // Stage on route_a -> incremental refresh updates total and route list.
    let mark = app1.recovery_coverage_mark().unwrap();
    stage(&app1, &route_a, RELAY, &[delivery(1)], range(10, 20), mark);
    let usage_a = app1
        .staged_recovery_usage(std::slice::from_ref(&route_a), None)
        .unwrap();
    assert_eq!(usage_a.events, 1);
    assert_eq!(app1.staged_recovery_total().unwrap(), usage_a);
    assert_eq!(
        app1.staged_recovery_routes().unwrap(),
        vec![route_a.clone()]
    );

    // Rolled-back transaction that reads staged_recovery_total() mid-tx must
    // observe the uncommitted row inside the tx and restore committed totals
    // after rollback.
    let tx_err: Result<(), cgka_traits::storage::StorageError> = app1.with_transaction(|| {
        let mark = app1.recovery_coverage_mark()?;
        app1.stage_recovery_slice(
            &RecoveryStagedSlice {
                route: &route_b,
                relay: RELAY,
                events: &[delivery(2)],
                fetched_bytes: 0,
                covered: &[],
                proof: RecoveryCoverageProof::SweepSlice,
                mark,
            },
            NOW,
        )?;
        assert_eq!(app1.staged_recovery_total()?.events, 2);
        assert_eq!(
            app1.staged_recovery_routes()?,
            vec![route_a.clone(), route_b.clone()]
        );
        Err(cgka_traits::storage::StorageError::Backend(
            "intentional rollback".into(),
        ))
    });
    assert!(
        matches!(
            tx_err,
            Err(cgka_traits::storage::StorageError::Backend(ref msg))
                if msg == "intentional rollback"
        ),
        "transaction must reach the intentional rollback sentinel (got {tx_err:?})"
    );
    assert_eq!(app1.staged_recovery_total().unwrap(), usage_a);
    assert_eq!(
        app1.staged_recovery_routes().unwrap(),
        vec![route_a.clone()]
    );

    // Sibling connection commit invalidates app1 via PRAGMA data_version.
    let mark2 = app2.recovery_coverage_mark().unwrap();
    stage(&app2, &route_c, RELAY, &[delivery(3)], range(30, 40), mark2);
    let usage_c = app2
        .staged_recovery_usage(std::slice::from_ref(&route_c), None)
        .unwrap();
    assert_eq!(
        app1.staged_recovery_routes().unwrap(),
        vec![route_a.clone(), route_c.clone()]
    );
    assert_eq!(
        app1.staged_recovery_total().unwrap(),
        RecoveryStagedUsage {
            events: usage_a.events + usage_c.events,
            bytes: usage_a.bytes + usage_c.bytes,
        }
    );

    // Reclaiming route_a removes it cleanly via incremental update.
    app1.reclaim_staged_recovery_routes(std::slice::from_ref(&route_a))
        .unwrap();
    assert_eq!(app1.staged_recovery_routes().unwrap(), vec![route_c]);
    assert_eq!(app1.staged_recovery_total().unwrap(), usage_c);
}

#[test]
fn staged_summary_cache_observes_raw_external_commit_paired_with_counted_sibling_commit() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;

    thread_local! {
        static STAGED_SCANS: Cell<usize> = const { Cell::new(0) };
        static STAGED_ROUTE_READS: Cell<usize> = const { Cell::new(0) };
    }
    fn count_staged_sql(event: TraceEvent<'_>) {
        let TraceEvent::Stmt(_, sql) = event else {
            return;
        };
        let s = sql.trim_start();
        if s.starts_with("SELECT") && s.contains("FROM account_recovery_staged") {
            if s.contains("GROUP BY") {
                STAGED_SCANS.with(|c| c.set(c.get() + 1));
            } else {
                STAGED_ROUTE_READS.with(|c| c.set(c.get() + 1));
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("staged-external-sibling.sqlite");
    let app_storage = SqliteAccountStorage::from_connection_with_options(
        rusqlite::Connection::open(&db_path).unwrap(),
        crate::SqliteStorageOptions::default(),
    )
    .unwrap();
    let engine_storage = SqliteAccountStorage::from_connection_with_options(
        rusqlite::Connection::open(&db_path).unwrap(),
        crate::SqliteStorageOptions::default(),
    )
    .unwrap();
    let app = app_storage.app_storage();

    let route_a = group(1);
    let route_b = group(2);

    // 1. Warm the empty cache on `app` and confirm repeated warm reads +
    //    same-connection incremental dirty-route updates avoid full scans.
    assert_eq!(app.staged_recovery_total().unwrap().events, 0);
    STAGED_SCANS.with(|c| c.set(0));
    STAGED_ROUTE_READS.with(|c| c.set(0));
    app_storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_staged_sql))
        .unwrap();
    assert_eq!(app.staged_recovery_total().unwrap().events, 0);
    assert_eq!(STAGED_SCANS.with(Cell::get), 0);
    assert_eq!(STAGED_ROUTE_READS.with(Cell::get), 0);

    // 2. External process (raw SQLite connection outside `GroupWriteCounter`,
    //    with production `declared = false` — no `expect_uncounted_writes_for_test`)
    //    commits a staged row on `route_a`, AND in the same window our counted
    //    sibling `engine_storage` commits an unrelated `openmls_values` row.
    //    `app` must NEVER promote the stale cached zero across the
    //    `PRAGMA data_version` advance.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let (kind_a, id_a) = route_a.storage_key();
        raw.execute(
            "INSERT INTO account_recovery_staged
             (event_id, route_kind, route_id, relay, created_at_seconds, payload, metadata, format, bytes, staged_at_seconds)
             VALUES (X'11', ?1, ?2, ?3, 15, X'00', X'00', 1, 64, ?4)",
            params![kind_a, id_a, RELAY, NOW as i64],
        )
        .unwrap();
    }
    {
        let conn = engine_storage.lock().unwrap();
        conn.execute(
            "INSERT INTO openmls_values (provider_version, label, storage_key, value)
             VALUES (1, X'00', ?1, X'00')",
            [&[0x99u8; 32][..]],
        )
        .unwrap();
    }

    let total = app.staged_recovery_total().unwrap();
    assert_eq!(
        total.events, 1,
        "counted sibling commit in the same window must not mask a raw external commit to account_recovery_staged"
    );
    assert_eq!(total.bytes, 64);
    assert_eq!(app.staged_recovery_routes().unwrap(), vec![route_a.clone()]);

    // 3. Same-connection staged write on `route_b` refreshes incrementally
    //    (1 dirty-route lookup, 0 full GROUP BY scans).
    STAGED_SCANS.with(|c| c.set(0));
    STAGED_ROUTE_READS.with(|c| c.set(0));
    let mark2 = app.recovery_coverage_mark().unwrap();
    stage(&app, &route_b, RELAY, &[delivery(2)], range(30, 40), mark2);
    assert_eq!(app.staged_recovery_total().unwrap().events, 2);
    assert_eq!(
        app.staged_recovery_routes().unwrap(),
        vec![route_a, route_b]
    );
    assert_eq!(
        STAGED_SCANS.with(Cell::get),
        0,
        "same-connection staged write must refresh incrementally without full GROUP BY scan"
    );
    assert_eq!(
        STAGED_ROUTE_READS.with(Cell::get),
        1,
        "same-connection staged write must query only the single dirty route"
    );

    app_storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    engine_storage.close().unwrap();
    app_storage.close().unwrap();
}

/// Regression: during an incremental `with_staged_summary` dirty-route refresh
/// (when only `route_b` is in the dirty set and `route_a` is cached at zero),
/// a sibling connection may commit staging `route_a` and reclaiming `route_b`
/// right before the dirty-route SELECT runs. Rechecking `PRAGMA data_version`
/// after reading the dirty routes must detect the sibling commit and fall back
/// to the atomic full `GROUP BY` summary so the account is never reported empty
/// (`mdk#4625`).
#[test]
fn staged_summary_refresh_falls_back_on_concurrent_stage_then_reclaim_interleaving() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::{Cell, RefCell};

    struct InterleaveState {
        sibling_app: SqliteAppStorage,
        route_a: TransportReconciliationRoute,
        route_b: TransportReconciliationRoute,
        fired: bool,
    }

    thread_local! {
        static INTERLEAVE: RefCell<Option<InterleaveState>> = const { RefCell::new(None) };
        static DIRTY_READS: Cell<usize> = const { Cell::new(0) };
        static FALLBACK_SCANS: Cell<usize> = const { Cell::new(0) };
    }

    fn interleave_on_dirty_read(event: TraceEvent<'_>) {
        let TraceEvent::Stmt(_, sql) = event else {
            return;
        };
        let s = sql.trim_start();
        if s.starts_with("SELECT") && s.contains("FROM account_recovery_staged") {
            if s.contains("GROUP BY") {
                FALLBACK_SCANS.with(|c| c.set(c.get() + 1));
            } else if s.contains("WHERE route_kind = ?1") {
                DIRTY_READS.with(|c| c.set(c.get() + 1));
                INTERLEAVE.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    if let Some(state) = slot.as_mut()
                        && !state.fired
                    {
                        state.fired = true;
                        let mark = state.sibling_app.recovery_coverage_mark().unwrap();
                        stage(
                            &state.sibling_app,
                            &state.route_a,
                            RELAY,
                            &[delivery(3)],
                            range(40, 50),
                            mark,
                        );
                        let removed = state
                            .sibling_app
                            .reclaim_staged_recovery_routes(std::slice::from_ref(&state.route_b))
                            .unwrap();
                        assert_eq!(
                            removed, 2,
                            "sibling must reclaim both staged rows on route_b"
                        );
                    }
                });
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("staged-interleave.sqlite");
    let key = SqlCipherKey::raw([0x44; 32]);
    let app_storage = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
    let sibling_storage = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
    let app = app_storage.app_storage();
    let sibling_app = sibling_storage.app_storage();

    let route_a = group(1);
    let route_b = group(2);

    // 1. Warm the staged summary cache on `app` with `route_b` staged (1 event)
    //    and `route_a` absent (cached zero).
    let mark1 = app.recovery_coverage_mark().unwrap();
    stage(&app, &route_b, RELAY, &[delivery(1)], range(10, 20), mark1);
    assert_eq!(app.staged_recovery_total().unwrap().events, 1);

    // 2. Dirty ONLY `route_b` via `app` (same connection, so `data_version`
    //    still matches `cached.data_version` and the next summary read enters
    //    the incremental dirty-route refresh with `dirty = {route_b}`).
    let mark2 = app.recovery_coverage_mark().unwrap();
    stage(&app, &route_b, RELAY, &[delivery(2)], range(21, 30), mark2);

    // 3. Arm the trace hook so the sibling stages `route_a` and then reclaims
    //    `route_b` right before `app`'s dirty-route SELECT for `route_b` runs.
    INTERLEAVE.with(|slot| {
        *slot.borrow_mut() = Some(InterleaveState {
            sibling_app,
            route_a: route_a.clone(),
            route_b: route_b.clone(),
            fired: false,
        });
    });
    DIRTY_READS.with(|c| c.set(0));
    FALLBACK_SCANS.with(|c| c.set(0));
    app_storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(interleave_on_dirty_read),
        )
        .unwrap();

    let total = app.staged_recovery_total().unwrap();

    app_storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    let fired = INTERLEAVE.with(|slot| slot.borrow_mut().take().is_some_and(|s| s.fired));

    assert!(
        fired,
        "interleaving hook must have fired before route_b's dirty-route SELECT"
    );
    assert_eq!(
        DIRTY_READS.with(Cell::get),
        1,
        "dirty-route refresh must have attempted the single dirty route_b read"
    );
    assert_eq!(
        FALLBACK_SCANS.with(Cell::get),
        1,
        "post-read data_version mismatch must fall back to the atomic full GROUP BY summary"
    );
    assert_eq!(
        total.events, 1,
        "account must never be reported empty when route_a was staged before route_b was reclaimed"
    );
    assert!(
        total.bytes > 0,
        "fallback summary must retain route_a's staged bytes for admission backpressure"
    );
    assert_eq!(
        app.staged_recovery_routes().unwrap(),
        vec![route_a],
        "cached summary must reflect route_a and drop reclaimed route_b"
    );

    sibling_storage.close().unwrap();
    app_storage.close().unwrap();
}

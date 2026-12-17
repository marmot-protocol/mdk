use super::*;
use storage_sqlite::SqliteTimingOperation;

/// Verifies Slice B transaction batching and rollback safety (#4446):
/// 1. A 4-route proven batch (with non-zero bytes and slicing width updates)
///    settles in a single SQLite `WriteBegin` transaction (not 1 + 4 + 4).
/// 2. If SQLite rolls back the enclosing outer transaction mid-batch (injected
///    via `RAISE(ROLLBACK)` on route 3), every route certifies zero seconds and
///    remains tracked in `OpenAttempts` (no torn in-memory/SQLite state).
/// 3. A single-route settle with a slicing update (`record_recovery_unit_slicing`)
///    runs in 1 `WriteBegin` (not 2).
/// 4. `OpenAttempts::refund` across 4 open attempts runs in 1 `WriteBegin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batch_settle_uses_one_write_tx_and_preserves_open_attempts_on_outer_rollback()
 {
    // Phase 1: 4-route proven batch with events + slicing growth -> 1 WriteBegin
    // in the settle phase (after begin_batch completes).
    {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        let floor = t0 - HOUR;
        let routes = [group(1), group(2), group(3), group(4)];
        let events = vec![
            event([1; 32], floor + 60),
            event([2; 32], floor + 120),
            event([3; 32], floor + 180),
            event([4; 32], floor + 240),
        ];
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events(events)
            .with_group_batching()
            .build();
        let host = TestHost::new(
            &account,
            &clock,
            routes.iter().map(|r| required(r, &[RELAY])).collect(),
            &[&relay],
        );
        for route in &routes {
            account.goal(route, floor);
            host.tails.stand(route, RELAY, t0);
        }
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_obs = Arc::clone(&writes);
        account
            ._storage
            .set_timing_observer(Some(Arc::new(move |op, _, _| {
                if op == SqliteTimingOperation::WriteBegin {
                    writes_obs.fetch_add(1, Ordering::SeqCst);
                }
            })));

        let (mut runner, _handle) = runner(&host, test_policy());
        let open = runner.open_attempts();
        writes.store(0, Ordering::SeqCst);
        let summary = ran(runner.step().await);
        assert_eq!(summary.outcome, Outcome::Advanced);
        assert_eq!(summary.quanta, 4);
        assert_eq!(summary.advanced, 4);
        assert!(open.is_empty());
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
        // Expect exactly 2 WriteBegins total for the whole unfenced step:
        // 1 for `begin_batch` + 1 for `settle_proven_batch` (charge + 4 routes + 4 slicing).
        assert_eq!(
            writes.load(Ordering::SeqCst),
            2,
            "4-route proven batch step must use 1 begin tx + 1 batched settle tx"
        );
    }

    // Phase 2: outer transaction rollback mid-batch (RAISE(ROLLBACK) on g3)
    // leaves zero routes certified and keeps all 4 routes in `OpenAttempts`.
    {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        let floor = t0 - HOUR;
        let routes = [group(1), group(2), group(3), group(4)];
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_group_batching()
            .build();
        let host = TestHost::new(
            &account,
            &clock,
            routes.iter().map(|r| required(r, &[RELAY])).collect(),
            &[&relay],
        );
        for route in &routes {
            account.goal(route, floor);
            host.tails.stand(route, RELAY, t0);
        }
        let faults = account.fault_connection();
        faults
            .execute_batch(&format!(
                "CREATE TRIGGER rollback_g3_coverage BEFORE INSERT ON account_recovery_coverage
                 WHEN NEW.route_id = x'{}'
                 BEGIN SELECT RAISE(ROLLBACK, 'injected outer rollback'); END;",
                hex::encode([3u8; 32])
            ))
            .unwrap();

        let (mut runner, _handle) = runner(&host, test_policy());
        let open = runner.open_attempts();
        let summary = ran(runner.step().await);
        assert_eq!(summary.outcome, Outcome::LocalFailure);
        assert_eq!(summary.advanced, 0);
        for route in &routes {
            assert_eq!(
                account.debt(route, RELAY, t0 - 1),
                vec![range(floor, t0 - 1)],
                "outer rollback must leave every route in the batch uncertified"
            );
            assert!(
                open.contains(&unit_key(route, RELAY)),
                "outer rollback must keep every route open in OpenAttempts for refund/retry"
            );
        }

        // Phase 3: refunding all 4 open attempts on a failed outer tx restores
        // all 4 keys; on an open DB it runs in 1 WriteBegin.
        let closed = super::account();
        closed._storage.close().unwrap();
        open.refund(&closed.app, &test_policy().unit, clock.now());
        for route in &routes {
            assert!(
                open.contains(&unit_key(route, RELAY)),
                "failed outer refund transaction must retain open attempt keys for retry"
            );
        }
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_obs = Arc::clone(&writes);
        account
            ._storage
            .set_timing_observer(Some(Arc::new(move |op, _, _| {
                if op == SqliteTimingOperation::WriteBegin {
                    writes_obs.fetch_add(1, Ordering::SeqCst);
                }
            })));
        open.refund(&account.app, &test_policy().unit, clock.now());
        assert!(open.is_empty());
        assert_eq!(
            writes.load(Ordering::SeqCst),
            1,
            "OpenAttempts::refund must batch all 4 attempt refunds into one transaction"
        );
    }

    // Phase 4: single-route settle with slicing change uses 1 WriteBegin
    // (1 begin + 1 stage + 1 settle = 3 total, NOT 4 with a separate slicing tx).
    {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        let floor = t0 - HOUR;
        let g1 = group(1);
        let relay = ModelRelay::new(RELAY, caps(500, false)).build();
        let host = TestHost::new(&account, &clock, vec![required(&g1, &[RELAY])], &[&relay]);
        account.goal(&g1, floor);
        host.tails.stand(&g1, RELAY, t0);
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_obs = Arc::clone(&writes);
        account
            ._storage
            .set_timing_observer(Some(Arc::new(move |op, _, _| {
                if op == SqliteTimingOperation::WriteBegin {
                    writes_obs.fetch_add(1, Ordering::SeqCst);
                }
            })));
        let (mut runner, _handle) = runner(&host, test_policy());
        let summary = ran(runner.step().await);
        assert_eq!(summary.outcome, Outcome::Advanced);
        assert!(account.debt(&g1, RELAY, t0 - 1).is_empty());
        assert_eq!(
            writes.load(Ordering::SeqCst),
            3,
            "single-route step (begin + stage + settle-with-slicing) must use 3 WriteBegins"
        );
    }
}

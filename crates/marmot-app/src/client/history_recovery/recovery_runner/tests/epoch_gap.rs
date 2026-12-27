//! Visit pacing/exhaustion runs the real runner and durable ledger with a clock.

use super::*;

use storage_sqlite::{RecoveryDemandTicket, RecoveryEpochGapRetry, RecoveryEpochGapScope};

impl Account {
    fn covers(&self, route: &Route, relay: &str, since: u64, until: u64) -> bool {
        self.app
            .recovery_coverage_covers(route, &[relay.to_owned()], since, until)
            .unwrap()
    }

    fn arm_gap_ticket(&self) -> RecoveryDemandTicket {
        self.arm_gap();
        self.app.pending_recovery_demands().unwrap()[0].ticket
    }

    fn gap_retry(&self, ticket: RecoveryDemandTicket) -> RecoveryEpochGapRetry {
        self.app.recovery_epoch_gap_retry(ticket).unwrap().unwrap()
    }

    fn begin_gap_visit(&self, ticket: RecoveryDemandTicket, route: &Route, since: u64, now: u64) {
        self.app
            .begin_recovery_epoch_gap_retry_scoped(
                ticket,
                &[RecoveryEpochGapScope {
                    route,
                    since_seconds: since,
                    relays: &[],
                }],
                now,
            )
            .unwrap();
    }

    fn begin_final_visit(
        &self,
        ticket: RecoveryDemandTicket,
        route: &Route,
        start: u64,
        max_visits: u64,
    ) {
        let scopes = [RecoveryEpochGapScope {
            route,
            since_seconds: start - 100,
            relays: &[RELAY.to_owned(), OTHER_RELAY.to_owned()],
        }];
        // Advance durable visit count to the final exhausting visit (`visits == max_visits`)
        // pinned to `visit_until_seconds = start`.
        for visit in 1..max_visits {
            assert!(
                self.app
                    .begin_recovery_epoch_gap_retry_scoped(ticket, &scopes, start)
                    .unwrap()
            );
            assert!(
                self.app
                    .finish_recovery_epoch_gap_retry(ticket, visit, start, 0, false)
                    .unwrap()
            );
        }
        assert!(
            self.app
                .begin_recovery_epoch_gap_retry_scoped(ticket, &scopes, start)
                .unwrap()
        );
    }
}

/// Eight quiet relays answer in turn while the wall clock moves. With no live
/// tail to cap history, the next second must not keep this visit fetching.
#[tokio::test(start_paused = true)]
async fn epoch_gap_empty_sweeps_finish_as_the_clock_advances() {
    let (account, clock, start, route) = epoch_group();
    account.goal(&route, start - 100);
    let endpoints = QUIET_RELAYS;
    let owned = epoch_route(&route, &endpoints, 0x0a);
    let relays = endpoints.map(|url| ModelRelay::new(url, caps(500, false)).build());
    let host = TestHost::new(&account, &clock, vec![owned], &relays.each_ref());
    let ticket = account.arm_gap_ticket();
    let (mut owner, _) = runner(&host, test_policy());
    for _ in &relays {
        assert_eq!(ran(owner.step().await).outcome, Outcome::Advanced);
        clock.advance(1);
    }
    let due = idle(owner.step().await).expect("the unresolved visit backs off");
    let state = account.gap_retry(ticket);
    assert!(!state.in_progress && state.visits == 1);
    assert_eq!(due, state.next_retry_at_seconds);
    assert!(due > clock.now());
    for relay in &relays {
        let queries = relay.queries();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].until, start);
    }
    clock.advance_to(due);
    host.tails.stand(&route, OTHER_RELAY, due + 1);
    assert_eq!(ran(owner.step().await).outcome, Outcome::Advanced);
    assert_eq!(account.gap_retry(ticket).visits, 2);

    // One relay reconnects and a different standing tail silently lapses
    // while the other six are still being drained. Both expose fresh debt.
    clock.advance(3);
    host.connect(RELAY);
    host.tails.lapse(&route, OTHER_RELAY);
    run_until_idle(&mut owner, 12).await;
    for (index, relay) in relays.iter().enumerate() {
        let end = if index < 2 { clock.now() } else { due };
        assert_eq!(relay.queries().last().unwrap().until, end);
    }
}

// Paused time tests local-drain pacing without waiting on wall time.
#[tokio::test(start_paused = true)]
async fn epoch_gap_visit_waits_for_its_releasable_history() {
    let (account, clock, now, route) = epoch_group();
    account.goal(&route, now - 100);
    let ticket = account.arm_gap_ticket();
    account.begin_gap_visit(ticket, &route, now - 100, now);
    let count = test_policy().admission_per_turn as u64 * 4;
    let events = every([1; 32], now - count, now, 1);
    account.swept(&route, RELAY, &events, now - 100, now - 1);
    let owned = epoch_route(&route, &[RELAY], 0x0a);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(events.clone())
        .build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.tails.stand(&route, RELAY, now);
    host.ingest_seconds.store(5, Ordering::SeqCst);
    *host.debt_turn_latency.lock().unwrap() = Duration::from_millis(100);
    let (mut owner, _) = runner(&host, test_policy());
    // Observe a genuinely admitted prefix before its pass budget ends, rather
    // than assuming that a whole runner step means one worker batch.
    owner.run_pass(Duration::from_millis(100)).await;
    assert!(account.admitted_events() > 0);
    assert!(account.admitted_events() < events.len() as u64);
    assert!(
        account.gap_retry(ticket).in_progress,
        "a visit must not finish while its own fetched history is ready for admission"
    );
    *host.debt_turn_latency.lock().unwrap() = Duration::ZERO;
    for _ in 0..events.len() {
        if account.admitted_events() == events.len() as u64 {
            break;
        }
        owner.step().await;
    }
    assert_eq!(account.admitted_events(), events.len() as u64);
    let state = account.gap_retry(ticket);
    assert_eq!(
        state.visits, 1,
        "local admission must not spend return visits"
    );
    assert!(!state.in_progress);
    assert_eq!(
        state.next_retry_at_seconds,
        clock.now() + test_policy().unit.backoff_base_seconds
    );
}

// Paused time covers an outage longer than the entire ordinary visit schedule.
#[tokio::test(start_paused = true)]
async fn epoch_gap_outage_does_not_spend_unanswered_visit_budget() {
    let (account, clock, now, route) = epoch_group();
    account.goal(&route, now - 100);
    let ticket = account.arm_gap_ticket();
    let owned = epoch_route(&route, &[RELAY], 0x0a);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .unreachable()
        .build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.tails.stand(&route, RELAY, now);
    let (mut owner, _) = runner(&host, test_policy());
    assert_eq!(ran(owner.step().await).outcome, Outcome::Unreachable);
    owner.step().await;
    let state = account.gap_retry(ticket);
    assert!(
        state.in_progress,
        "an unanswered visit is still in progress during an outage"
    );
    clock.advance(3600);
    let (mut owner, handle) = runner(&host, test_policy());
    owner.step().await;
    let state = account.gap_retry(ticket);
    assert_eq!(state.visits, 1);
    assert!(!state.exhausted);
    relay.set_reachable(true);
    handle.relay_reconnected(RELAY);
    // A reconnect need not waive the unit's ordinary unreachable backoff.
    clock.advance_to(account.unit(&route, RELAY).next_attempt_at_seconds);
    assert_eq!(ran(owner.step().await).outcome, Outcome::Advanced);
    assert!(
        account.covers(&route, RELAY, now - 100, now - 1),
        "a reachable source resumes the unfinished visit without explicit repair"
    );
}

// Paused time makes a slow relay deterministic without a wall-clock wait.
#[tokio::test(start_paused = true)]
async fn ready_history_admission_does_not_wait_for_newer_network_debt() {
    for (gap_pending, turn_ms) in [(false, 0), (true, 0), (false, 100), (true, 100)] {
        let (account, clock, now, route) = epoch_group();
        // Keep sixteen batches at every production batch size: enlarging a
        // batch must not accidentally erase the scheduling regression.
        let since = now - test_policy().admission_per_turn as u64 * 16 - 20;
        account.goal(&route, since);
        if gap_pending {
            let ticket = account.arm_gap_ticket();
            account.begin_gap_visit(ticket, &route, since, now);
        }
        // Every staged event is below the required source's frontier. Only
        // newer history still needs the network, so none of these deliveries
        // needs to wait for that request to answer.
        let events = every([1; 32], since, now - 20, 1);
        account.swept(&route, RELAY, &events, since, now - 20);
        let owned = epoch_route(&route, &[RELAY], 0x0a);
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_latency(Duration::from_secs(2))
            .build();
        let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
        host.tails.stand(&route, RELAY, now);
        *host.debt_turn_latency.lock().unwrap() = Duration::from_millis(turn_ms);
        let (mut owner, _) = runner(&host, test_policy());
        // Ready history gets the same bounded pass when worker commands delay
        // its turns. A pending gap must not double its scheduling round trips.
        let budget = if turn_ms == 0 { 1 } else { 2 };
        owner.run_pass(Duration::from_secs(budget)).await;
        assert_eq!(
            account.admitted_events(),
            events.len() as u64,
            "ready history must drain before waiting on newer network debt; gap_pending={gap_pending}, turn_ms={turn_ms}"
        );
    }
}

// Paused time exercises relay backoff without waiting on wall time.
#[tokio::test(start_paused = true)]
async fn epoch_gap_revisits_a_healthy_source_while_another_is_unreachable() {
    let (account, clock, now, route) = epoch_group();
    account.goal(&route, now - 100);
    let owned = epoch_route(&route, &[RELAY, OTHER_RELAY], 0x0a);
    let healthy = ModelRelay::new(RELAY, caps(500, false)).build();
    let unavailable = ModelRelay::new(OTHER_RELAY, caps(500, false))
        .unreachable()
        .build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&healthy, &unavailable]);
    host.tails.stand(&route, RELAY, now);
    host.tails.stand(&route, OTHER_RELAY, now);
    account.arm_gap();
    let (mut owner, _) = runner(&host, test_policy());
    for _ in 0..16 {
        if healthy.requests() >= 2 {
            break;
        }
        if let Step::Idle { next_due: Some(at) } = owner.step().await {
            clock.advance_to(at);
        }
    }
    assert!(unavailable.requests() > 0);
    assert!(
        healthy.requests() >= 2,
        "an unavailable source must not block return visits to a healthy one"
    );
    assert!(
        !account.covers(&route, OTHER_RELAY, now - 100, now - 1),
        "a failed source's debt must remain uncovered"
    );
}

// Paused time makes admission cost observable without waiting on wall time.
#[tokio::test(start_paused = true)]
async fn epoch_gap_retry_is_not_starved_by_a_large_staged_admission() {
    let (account, clock, now, route) = epoch_group();
    account.goal(&route, now - 100);
    account.arm_gap();
    let ticket = account
        .app
        .pending_recovery_demands()
        .unwrap()
        .into_iter()
        .find(|d| d.cause == storage_sqlite::RecoveryCause::EpochGap)
        .unwrap()
        .ticket;
    account.begin_gap_visit(ticket, &route, now - 100, now);
    // The gap's own ready prefix must drain before another visit. This
    // separate group's backlog cannot postpone a due visit for the gap.
    let other_route = group(2);
    let count = test_policy().admission_per_turn as u64 * 4;
    let events = every([2; 32], now - count, now, 1);
    account.goal(&other_route, now - 100);
    account.swept(&route, RELAY, &[], now - 100, now - 1);
    account.swept(&other_route, RELAY, &events, now - 100, now - 1);
    let owned = epoch_route(&route, &[RELAY], 0x0a);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(events.clone())
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![owned, required(&other_route, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&other_route, RELAY, now);
    host.tails.stand(&route, RELAY, now);
    host.ingest_seconds.store(5, Ordering::SeqCst);
    let policy = test_policy();
    let (mut owner, _) = runner(&host, policy);
    owner.step().await;
    assert!(
        host.largest_admission_batch.load(Ordering::SeqCst) <= policy.admission_per_turn,
        "each worker command must keep admission bounded while checking due visits"
    );
    for _ in 0..4 {
        if account.gap_retry(ticket).visits >= 2 {
            break;
        }
        owner.step().await;
    }
    assert_eq!(account.gap_retry(ticket).visits, 2);
    assert!(
        account.admitted_events() < events.len() as u64,
        "the due missing-epoch visit must not wait for every newer staged event"
    );
}

// Paused time needs the current-thread runtime; network answers are immediate.
#[tokio::test(start_paused = true)]
async fn unresolved_epoch_gap_revisits_are_paced_bounded_and_suspendable() {
    for resolve_early in [false, true] {
        let (account, clock, now, route) = epoch_group();
        account.goal(&route, now - 100);
        account.live_boundary(&route, RELAY, now - 100, now - 1);
        let owned = epoch_route(&route, &[RELAY], 0x0a);
        let relay = Arc::new(ModelRelay::new(RELAY, caps(500, false)));
        let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
        host.tails.stand(&route, RELAY, now);
        let intent = gap_intent();
        account
            .app
            .arm_epoch_backfill_intents(std::slice::from_ref(&intent))
            .unwrap();
        let ticket = account
            .app
            .pending_recovery_demands()
            .unwrap()
            .into_iter()
            .find(|d| d.cause == storage_sqlite::RecoveryCause::EpochGap)
            .unwrap()
            .ticket;
        let policy = test_policy();
        let (mut owner, _) = runner(&host, policy);
        for visit in 1..=u64::from(policy.unit.break_after_no_progress) {
            let result = ran(owner.step().await);
            assert!(
                !result.recheck,
                "normal bounded runner quanta serve the reopened goal"
            );
            assert_eq!(account.gap_retry(ticket).visits, visit);
            assert!(matches!(owner.step().await, Step::Idle { .. }));
            let state = account.gap_retry(ticket);
            let requests = relay.requests();
            if resolve_early && visit == 2 {
                account
                    .app
                    .clear_epoch_backfill_intents(std::slice::from_ref(&intent))
                    .unwrap();
                clock.advance(3600);
                assert!(matches!(owner.step().await, Step::Idle { next_due: None }));
                assert_eq!(relay.requests(), requests);
                break;
            }
            if visit == u64::from(policy.unit.break_after_no_progress) {
                let notices = account
                    .app
                    .parked_group_recovery_obligations(&[0x0a])
                    .unwrap();
                assert_eq!(notices.len(), 1);
                assert_eq!(notices[0].cause, storage_sqlite::RecoveryCause::EpochGap);
                clock.advance(3600);
                assert!(matches!(owner.step().await, Step::Idle { next_due: None }));
                assert_eq!(relay.requests(), requests, "exhaustion stops network work");
                break;
            }
            let delay = (policy.unit.backoff_base_seconds << (visit - 1))
                .min(policy.unit.backoff_cap_seconds);
            assert_eq!(state.next_retry_at_seconds, clock.now() + delay);
            account
                .app
                .arm_epoch_backfill_intents(std::slice::from_ref(&intent))
                .unwrap();
            let (replacement, _) = runner(&host, policy);
            owner = replacement;
            clock.advance_to(state.next_retry_at_seconds - 1);
            assert!(
                matches!(owner.step().await,Step::Idle{next_due:Some(at)} if at == state.next_retry_at_seconds)
            );
            assert_eq!(
                relay.requests(),
                requests,
                "restart and duplicate observations cannot bypass pacing"
            );
            if visit == 1 {
                host.routes.lock().unwrap()[0].unrecoverable = true;
                clock.advance_to(state.next_retry_at_seconds + 1);
                assert!(matches!(owner.step().await, Step::Idle { next_due: None }));
                assert_eq!(relay.requests(), requests, "suspension grants no visit");
                host.routes.lock().unwrap()[0].unrecoverable = false;
            } else {
                clock.advance_to(state.next_retry_at_seconds);
            }
        }
    }
}

// Paused time steps through admission's holds without waiting on wall time.
#[tokio::test(start_paused = true)]
async fn a_refused_epoch_gap_is_visited_on_the_runners_schedule_and_never_while_held() {
    let (account, clock, now, route) = epoch_group();
    account.goal(&route, now - 100);
    let ticket = account.arm_gap_ticket();
    // The refusal's arm begins the first visit.
    account.begin_gap_visit(ticket, &route, now - 100, now);
    let events = every([1; 32], now - 100, now, 10);
    let owned = epoch_route(&route, &[RELAY], 0x0a);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(events.clone())
        .build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.tails.stand(&route, RELAY, now);
    // The engine refuses the group's second event for its resources.
    host.no_trace
        .lock()
        .unwrap()
        .insert(events[1].id.to_bytes().to_vec());
    let policy = test_policy();
    let (mut owner, _) = runner(&host, policy);

    // The visit sweeps its reopened goal.
    assert_eq!(ran(owner.step().await).outcome, Outcome::Advanced);
    let swept = relay.requests();

    // Admission then holds the group behind the refused event, twice as
    // long on each retry the engine refuses again. Nothing more is fetched
    // for the group meanwhile, and its visit stays open.
    let mut holds = Vec::new();
    for _ in 0..3 {
        let due = idle(owner.step().await).expect("the held group is retried");
        holds.push(due - clock.now());
        clock.advance_to(due);
    }
    let base = policy.local_failure_backoff_base_seconds;
    assert_eq!(holds, [base, 2 * base, 4 * base]);
    assert_eq!(
        relay.requests(),
        swept,
        "a group admission holds is never swept"
    );
    assert_eq!(account.admitted_events(), 1);
    let open = account.gap_retry(ticket);
    assert!(open.in_progress && open.visits == 1);

    // Once the engine takes it, the group drains and the visit finishes,
    // pacing the next one by the runner's own backoff.
    host.no_trace.lock().unwrap().clear();
    let in_progress = || account.gap_retry(ticket).in_progress;
    for _ in 0..8 {
        let step = owner.step().await;
        if !in_progress() {
            break;
        }
        if let Step::Idle {
            next_due: Some(due),
        } = step
        {
            clock.advance_to(due);
        }
    }
    let state = account.gap_retry(ticket);
    assert!(
        !state.in_progress,
        "the visit finishes once its group drains"
    );
    assert_eq!(state.visits, 1);
    assert_eq!(
        state.next_retry_at_seconds,
        clock.now() + policy.unit.backoff_base_seconds
    );
    assert_eq!(account.admitted_events(), events.len() as u64);
    assert!(
        account.app.pending_recovery_demands().unwrap()[0].ticket == ticket,
        "nothing re-armed the gap"
    );
}

/// A rejoined copy's epoch gap is in its own epochs (mdk#2660 row 11): its
/// visit starts at the rejoin's floor, so what the rejoin retired before the
/// copy stays retired and is never asked for, and the visit completes once
/// the copy's own span is covered: the runner asks coverage from the floor,
/// not from the older goal.
#[tokio::test(start_paused = true)]
async fn a_rejoined_copys_epoch_gap_visit_starts_at_its_floor() {
    let (account, clock, now, route) = epoch_group();
    account.goal(&route, now - 100);
    let floor = now - 50;
    assert!(
        account
            .app
            .settle_recovery_rejoin(&storage_sqlite::RecoveryRejoin {
                group_id: &[0x0a],
                install_epoch: 1,
                routes: &[(route.clone(), vec![RELAY.to_owned()])],
                floor_seconds: floor,
                now_seconds: now,
            })
            .unwrap()
    );
    let before = account.app.recovery_unit_spans(&route, RELAY).unwrap();
    let ticket = account.arm_gap_ticket();
    let owned = epoch_route(&route, &[RELAY], 0x0a);
    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.tails.stand(&route, RELAY, now);
    let (mut owner, _) = runner(&host, test_policy());
    for _ in 0..8 {
        owner.step().await;
        if account
            .app
            .recovery_epoch_gap_retry(ticket)
            .unwrap()
            .is_some_and(|state| !state.in_progress)
        {
            break;
        }
    }

    let state = account.gap_retry(ticket);
    assert_eq!(state.visits, 1);
    assert!(
        !state.in_progress,
        "the copy's own span completes the visit"
    );
    assert!(
        relay.queries().iter().all(|query| query.since >= floor),
        "nothing before the copy is asked for"
    );
    assert_eq!(
        account.app.recovery_unit_spans(&route, RELAY).unwrap(),
        before,
        "what the rejoin retired stays retired"
    );
    assert!(account.debt(&route, RELAY, now - 1).is_empty());
}

/// An epoch-gap return visit re-opens only a bounded recent window (24 h before
/// the gap opened) on required relays: days 2..30 of already-proved history on
/// required relays and all proved history on best-effort relays stay covered.
#[tokio::test(start_paused = true)]
async fn epoch_gap_visit_preserves_older_proved_coverage_and_best_effort_relays() {
    let (account, clock, now, route) = epoch_group();
    let thirty_days_ago = now - storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS;
    account.goal(&route, thirty_days_ago);
    account.swept(&route, RELAY, &[], thirty_days_ago, now - 1);
    account.swept(&route, OTHER_RELAY, &[], thirty_days_ago, now - 1);

    account.arm_gap();
    let mut owned = epoch_route(&route, &[RELAY], 0x0a);
    owned.best_effort = vec![OTHER_RELAY.to_owned()];
    let required_relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let best_effort_relay = ModelRelay::new(OTHER_RELAY, caps(500, false)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![owned],
        &[&required_relay, &best_effort_relay],
    );
    host.tails.stand(&route, RELAY, now);
    host.tails.stand(&route, OTHER_RELAY, now);
    let (mut owner, _) = runner(&host, test_policy());
    assert_eq!(ran(owner.step().await).outcome, Outcome::Advanced);
    let expected_floor =
        now - crate::client::history_recovery::recovery_coverage::EPOCH_GAP_UNCOVER_LOOKBACK_SECS;

    // Days 2..30 on the required relay were never uncovered or re-fetched.
    let queries = required_relay.queries();
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].since, expected_floor);
    assert!(
        account.covers(&route, RELAY, thirty_days_ago, expected_floor - 1),
        "older proved coverage before the bounded lookback window must remain intact"
    );
    // Best-effort relay was never uncovered or queried by the epoch-gap visit.
    assert!(
        best_effort_relay.queries().is_empty(),
        "best-effort relay must not be uncovered by an epoch-gap visit"
    );
    assert!(account.covers(&route, OTHER_RELAY, thirty_days_ago, now - 1));
}

/// Subsequent epoch-gap return visits widen progressively (24h -> 72h -> 7d ->
/// full route goal) so an older missing commit in a quiet group is reached
/// before the gap exhausts its visits and parks, while best-effort relays stay
/// untouched.
#[tokio::test(start_paused = true)]
async fn epoch_gap_return_visits_widen_to_full_goal_window_before_parking() {
    let (account, clock, start, route) = epoch_group();
    let day = crate::client::history_recovery::recovery_coverage::EPOCH_GAP_UNCOVER_LOOKBACK_SECS;
    let fifteen_days_ago = start - 15 * day;
    account.goal(&route, fifteen_days_ago);
    account.swept(&route, RELAY, &[], fifteen_days_ago, start - 1);
    account.swept(&route, OTHER_RELAY, &[], fifteen_days_ago, start - 1);

    account.arm_gap();
    // Pin opened_at_ms to `start` (matching the synthetic clock) so lookback
    // expectations are deterministic.
    account
        .app
        .execute_batch_for_test(&format!(
            "UPDATE account_recovery_epoch_gaps SET opened_at_ms = {}",
            start * 1_000
        ))
        .unwrap();

    let mut owned = epoch_route(&route, &[RELAY], 0x0a);
    owned.best_effort = vec![OTHER_RELAY.to_owned()];
    let required_relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let best_effort_relay = ModelRelay::new(OTHER_RELAY, caps(500, false)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![owned],
        &[&required_relay, &best_effort_relay],
    );
    host.tails.stand(&route, RELAY, start);
    host.tails.stand(&route, OTHER_RELAY, start);
    let mut policy = test_policy();
    policy.unit.break_after_no_progress = 6;
    policy.unit.backoff_base_seconds = 10;
    policy.unit.backoff_cap_seconds = 100;
    let (mut owner, _) = runner(&host, policy);

    let expected_floors = [
        start - day,
        start - 3 * day,
        start - 7 * day,
        fifteen_days_ago,
    ];
    for (idx, expected_since) in expected_floors.into_iter().enumerate() {
        let before_queries = required_relay.queries().len();
        assert_eq!(ran(owner.step().await).outcome, Outcome::Advanced);
        let queries = required_relay.queries();
        let visit_queries = &queries[before_queries..];
        assert!(
            !visit_queries.is_empty(),
            "visit {} must query the required relay",
            idx + 1
        );
        assert_eq!(
            visit_queries.iter().map(|query| query.since).min(),
            Some(expected_since),
            "visit {} must uncover from the expected progressive lookback floor",
            idx + 1
        );
        // Complete the visit and advance past its backoff for the next visit.
        let _ = owner.step().await;
        let gap = account
            .app
            .recovery_epoch_gap(&[0x0a])
            .unwrap()
            .expect("unparked gap");
        assert!(
            !gap.exhausted,
            "gap must reach full goal window before exhausting (visit {})",
            idx + 1
        );
        assert!(
            !gap.in_progress && gap.next_retry_at_seconds > clock.now(),
            "visit {} must finish and schedule next retry",
            idx + 1
        );
        clock.advance(gap.next_retry_at_seconds - clock.now());
        host.tails.stand(&route, RELAY, clock.now());
    }
    assert!(
        best_effort_relay.queries().is_empty(),
        "best-effort relay must remain untouched across all progressive visits"
    );
}

/// A retained prior route with no required relays must not block an epoch-gap
/// return visit on the group's servable route.
#[tokio::test(start_paused = true)]
async fn epoch_gap_visits_servable_route_despite_empty_required_retained_route() {
    let (account, clock, now, retained_route) = epoch_group();
    let current_route = group(2);
    account.goal(&retained_route, now - 200);
    account.goal(&current_route, now - 100);
    account.swept(&current_route, RELAY, &[], now - 100, now - 1);

    let ticket = account.arm_gap_ticket();

    let mut retained = epoch_route(&retained_route, &[], 0x0a);
    retained.goal_until = Some(now - 50);
    let current = epoch_route(&current_route, &[RELAY], 0x0a);
    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let host = TestHost::new(&account, &clock, vec![retained, current], &[&relay]);
    host.tails.stand(&current_route, RELAY, now);

    let (mut owner, _) = runner(&host, test_policy());
    assert_eq!(ran(owner.step().await).outcome, Outcome::Advanced);
    let due = idle(owner.step().await).expect("the visit finishes and schedules backoff");
    let state = account.gap_retry(ticket);
    assert_eq!(state.visits, 1);
    assert!(!state.in_progress);
    assert_eq!(due, state.next_retry_at_seconds);
    assert_eq!(relay.queries().len(), 1);
}

/// When every required source has stopped pursuing (e.g. broken without a live
/// probe), an epoch-gap visit must finish with backoff and eventually park
/// instead of staying frozen `in_progress = true` forever.
#[tokio::test(start_paused = true)]
async fn epoch_gap_finishes_and_parks_when_all_required_sources_stop_pursuing() {
    let (account, clock, now, route) = epoch_group();
    account.goal(&route, now - 100);
    let ticket = account.arm_gap_ticket();

    let owned = epoch_route(&route, &[RELAY], 0x0a);
    let relay = stalling_relay([1; 32], now - 100).build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.tails.stand(&route, RELAY, now);
    let policy = test_policy();
    let (mut owner, _) = runner(&host, policy);

    for _ in 0..48 {
        if let Step::Idle { next_due } = owner.step().await {
            let gap = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
            if gap.parked_at_ms.is_some() {
                break;
            }
            if let Some(at) = next_due {
                clock.advance_to(at);
            } else {
                break;
            }
        }
    }

    let gap = account
        .app
        .recovery_epoch_gap(&[0x0a])
        .unwrap()
        .expect("parked epoch gap remains until resolved or dismissed");
    assert_eq!(gap.ticket.id, ticket.id);
    assert!(
        gap.exhausted && gap.parked_at_ms.is_some(),
        "an epoch gap whose required sources all broke must park instead of locking in_progress"
    );
    assert!(!gap.in_progress);
    assert!(gap.visits >= u64::from(policy.unit.break_after_no_progress));
}

/// A `Retired` source that still owes servable debt outside its retired spans
/// must remain pursued during an epoch-gap visit so the runner fetches that
/// debt instead of finishing unanswered and parking early. Once that servable
/// debt is covered (leaving only the retired span uncovered), the visit
/// finishes cleanly without wedging `in_progress`.
#[tokio::test(start_paused = true)]
async fn epoch_gap_pursues_retired_source_with_servable_debt_then_finishes() {
    let (account, clock, now, route) = epoch_group();
    account.goal(&route, now - 100);
    // Retire `[now - 100, now - 50]` so the unit is `Retired` while
    // `[now - 49, now]` remains servable uncovered debt.
    account
        .app
        .settle_recovery_unit(
            &route,
            RELAY,
            Outcome::Refused,
            &test_policy().unit,
            now - 50,
        )
        .unwrap();
    assert_eq!(
        account
            .app
            .retire_gone_recovery_units(&route, Some(&[RELAY.to_owned()]), now - 50)
            .unwrap(),
        1
    );
    assert_eq!(
        account.unit(&route, RELAY).state,
        storage_sqlite::RecoveryUnitState::Retired
    );
    assert!(
        !account.debt(&route, RELAY, now).is_empty(),
        "retired unit must still owe debt outside its retired span"
    );

    let ticket = account.arm_gap_ticket();

    let owned = epoch_route(&route, &[RELAY], 0x0a);
    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.tails.stand(&route, RELAY, now);

    let (mut owner, _) = runner(&host, test_policy());
    // Step 1 opens the visit and must run a fetch on the retired source's
    // remaining servable debt instead of finishing unanswered immediately.
    assert_eq!(ran(owner.step().await).outcome, Outcome::Advanced);
    assert_eq!(
        relay.queries().len(),
        1,
        "runner must fetch servable debt outside the retired span"
    );
    // Step 2 sees no remaining servable debt and finishes the visit cleanly.
    let due =
        idle(owner.step().await).expect("visit finishes with backoff after servable debt drains");
    let state = account.gap_retry(ticket);
    assert_eq!(state.visits, 1);
    assert!(!state.in_progress);
    assert!(!state.exhausted);
    assert_eq!(due, state.next_retry_at_seconds);
}

/// An old retained route whose ceiling ended before the progressive visit
/// floor owes an empty interval on early visits and must not certify
/// `answered` while the group's active relays are unreachable.
#[tokio::test(start_paused = true)]
async fn epoch_gap_empty_retained_route_interval_does_not_certify_outage_as_answered() {
    let (account, clock, now, old_route) = epoch_group();
    let current_route = group(2);
    // Retained route ended 8 days ago (before visit 1's 24h floor) and was
    // already covered back then.
    let eight_days = 8 * 24 * 3600;
    account.goal(&old_route, now - eight_days - 100);
    account.swept(
        &old_route,
        RELAY,
        &[],
        now - eight_days - 100,
        now - eight_days,
    );
    account.goal(&current_route, now - 100);

    let ticket = account.arm_gap_ticket();

    let mut retained = epoch_route(&old_route, &[RELAY], 0x0a);
    retained.goal_until = Some(now - eight_days);
    let current = epoch_route(&current_route, &[RELAY], 0x0a);
    // Relay is unreachable during the visit.
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .unreachable()
        .build();
    let host = TestHost::new(&account, &clock, vec![retained, current], &[&relay]);
    host.tails.stand(&old_route, RELAY, now - eight_days);
    host.tails.stand(&current_route, RELAY, now);

    let (mut owner, _) = runner(&host, test_policy());
    assert_eq!(ran(owner.step().await).outcome, Outcome::Unreachable);
    // Even after the relay leaves the admission frontier during the transient
    // outage, the empty interval on `old_route` must NOT certify `answered` or
    // finish visit 1 while `current_route` is still pursued.
    let _ = idle(owner.step().await);
    let state = account.gap_retry(ticket);
    assert_eq!(state.visits, 1);
    assert!(
        state.in_progress,
        "empty retained-route interval must not finish an unanswered visit during an outage"
    );
    assert!(!state.exhausted);
}

/// A group with an active unresolved epoch gap must never join a multi-`#h`
/// quiet-sweep batch (neither as primary nor as a peer), while sibling quiet
/// groups on the same relay still batch together in one REQ.
#[tokio::test(start_paused = true)]
async fn epoch_gap_group_is_excluded_from_quiet_sweep_batches() {
    let (account, clock, now, gap_route) = epoch_group();
    let floor = now - HOUR;
    let quiet_a = group(2);
    let quiet_b = group(3);
    let batch_host = |account: &Account, gap_floor| {
        account.goal(&gap_route, gap_floor);
        account.goal(&quiet_a, floor);
        account.goal(&quiet_b, floor);
        account.arm_gap();
        let routes = vec![
            epoch_route(&gap_route, &[RELAY], 0x0a),
            epoch_route(&quiet_a, &[RELAY], 0x0b),
            epoch_route(&quiet_b, &[RELAY], 0x0c),
        ];
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_group_batching()
            .build();
        let host = TestHost::new(account, &clock, routes, &[&relay]);
        for route in [&gap_route, &quiet_a, &quiet_b] {
            host.tails.stand(route, RELAY, now);
        }
        (host, relay)
    };
    let (host, relay) = batch_host(&account, floor);

    let (mut owner, _) = runner(&host, test_policy());

    // Step 1 picks `gap_route` (lexicographically first at equal debt) and must
    // sweep it alone via single-route `fetch_slice`, NOT in a multi-`#h` batch.
    let first = ran(owner.step().await);
    assert_eq!(first.key.route, gap_route);
    assert_eq!(first.outcome, Outcome::Advanced);
    assert_eq!(first.quanta, 1);
    assert!(
        relay.batch_queries().is_empty(),
        "active epoch-gap group must not start a multi-#h batch"
    );
    assert_eq!(relay.queries().len(), 1);
    assert_eq!(
        relay.queries()[0].route,
        SweepRoute::Group {
            nostr_group_id: [1; 32]
        }
    );

    // Step 2 batches the two sibling quiet groups (`quiet_a` + `quiet_b`) in
    // one multi-`#h` REQ and never includes `gap_route`.
    let second = ran(owner.step().await);
    assert_eq!(second.outcome, Outcome::Advanced);
    assert_eq!(second.quanta, 2);
    let batches = relay.batch_queries();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].nostr_group_ids, vec![[2; 32], [3; 32]]);

    // Now test the peer-exclusion direction: give `quiet_a` smaller debt so it
    // is picked as primary ahead of `gap_route`, and verify `gap_route` is NOT
    // pulled in as a batch peer while `quiet_b` IS batched with `quiet_a`.
    let account2 = epoch_account();
    let (host2, relay2) = batch_host(&account2, now - 2 * HOUR);
    let (mut owner2, _) = runner(&host2, test_policy());
    let batch_step = ran(owner2.step().await);
    assert_eq!(batch_step.key.route, quiet_a);
    assert_eq!(batch_step.outcome, Outcome::Advanced);
    assert_eq!(batch_step.quanta, 2);
    let batches2 = relay2.batch_queries();
    assert_eq!(batches2.len(), 1);
    assert_eq!(
        batches2[0].nostr_group_ids,
        vec![[2; 32], [3; 32]],
        "active epoch-gap group must not be pulled into a sibling quiet batch as a peer"
    );
}

/// Non-final epoch-gap visits still advance while a sibling required relay is
/// in transient cooldown so healthy relays keep widening, but the final
/// exhausting visit must wait for every pursued required relay before parking
/// `NeedsDeepRepair`. Once that sibling's cooldown lifts and it either covers
/// the visit window (delivering any missing history) or definitively stops
/// pursuing (`Broken`), the final visit finishes and parks cleanly.
#[tokio::test(start_paused = true)]
async fn final_epoch_gap_visit_waits_for_cooling_sibling_relay_before_parking() {
    for other_recovers in [true, false] {
        let (account, clock, start, route) = epoch_group();
        account.goal(&route, start - 100);
        let ticket = account.arm_gap_ticket();

        let owned = epoch_route(&route, &[RELAY, OTHER_RELAY], 0x0a);
        let healthy = ModelRelay::new(RELAY, caps(500, false)).build();
        let sibling = if other_recovers {
            ModelRelay::new(OTHER_RELAY, caps(500, false))
                .with_events(vec![event([1; 32], start - 50)])
                .unreachable()
                .build()
        } else {
            // Once reachable, this relay withholds listed ids on the busy
            // second so it fails `NoProgress` without saturating until it
            // hits `Broken(NoProgress)`.
            ModelRelay::new(OTHER_RELAY, caps(2, true))
                .with_events((0..3).map(|_| event([1; 32], start - 100)).collect())
                .withholding_ids(usize::MAX)
                .unreachable()
                .build()
        };
        let host = TestHost::new(&account, &clock, vec![owned], &[&healthy, &sibling]);
        host.tails.stand(&route, RELAY, start);
        host.tails.stand(&route, OTHER_RELAY, start);
        let policy = test_policy();
        let max_visits = u64::from(policy.unit.break_after_no_progress);
        let (mut owner, _) = runner(&host, policy);

        // Drive visits 1..(max_visits - 1) while `OTHER_RELAY` is unreachable:
        // non-final visits must still finish and widen so `RELAY` keeps making
        // progress during a sibling outage.
        for expected_visit in 1..max_visits {
            let mut finished = false;
            for _ in 0..16 {
                let step = owner.step().await;
                let state = account.gap_retry(ticket);
                if state.visits == expected_visit && !state.in_progress {
                    assert!(
                        !state.exhausted,
                        "non-final visit {expected_visit} must not exhaust (other_recovers={other_recovers})"
                    );
                    clock.advance_to(state.next_retry_at_seconds);
                    finished = true;
                    break;
                }
                if let Step::Idle { next_due: Some(at) } = step {
                    clock.advance_to(at);
                }
            }
            assert!(
                finished,
                "non-final visit {expected_visit} must advance while sibling is unreachable (other_recovers={other_recovers})"
            );
        }

        // Open the final exhausting visit (`visits == max_visits`): `RELAY`
        // covers `[start - 100, start - 1]` while `OTHER_RELAY` is still in
        // transient cooldown (unreachable, not `Broken`).
        let mut waiting_due = None;
        for _ in 0..16 {
            let step = owner.step().await;
            let state = account.gap_retry(ticket);
            let healthy_covered = account.covers(&route, RELAY, start - 100, start - 1);
            if state.visits == max_visits
                && healthy_covered
                && let Step::Idle { next_due } = step
            {
                waiting_due = next_due;
                break;
            }
        }

        let gap = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
        let sibling_health = account
            .app
            .recovery_relay_health(OTHER_RELAY)
            .unwrap()
            .expect("sibling relay health recorded");
        assert!(
            sibling_health.cooldown.is_some() || sibling_health.unreachable_streak > 0,
            "sibling relay must be in transient cooldown/unreachable state (other_recovers={other_recovers})"
        );
        assert_eq!(gap.visits, max_visits);
        assert!(
            gap.in_progress && !gap.exhausted && gap.parked_at_ms.is_none(),
            "final visit must wait for cooling sibling relay before parking NeedsDeepRepair (other_recovers={other_recovers})"
        );
        assert!(
            account
                .app
                .parked_group_recovery_obligations(&[0x0a])
                .unwrap()
                .is_empty(),
            "no parked obligation may surface while sibling is only cooling down (other_recovers={other_recovers})"
        );
        let due = waiting_due.expect("runner must stay scheduled for sibling cooldown expiry");

        // Now the sibling relay becomes reachable when its cooldown expires.
        sibling.set_reachable(true);
        clock.advance_to(due);

        if other_recovers {
            let mut parked = false;
            for _ in 0..16 {
                let step = owner.step().await;
                let gap = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
                if gap.exhausted {
                    parked = true;
                    break;
                }
                if let Step::Idle { next_due: Some(at) } = step {
                    clock.advance_to(at);
                }
            }
            assert!(
                parked,
                "final visit must finish cleanly once recovered sibling covers the window"
            );
            assert_eq!(
                account.admitted_events(),
                1,
                "recovered sibling must deliver its missing event before visit finishes"
            );
            assert!(
                account.covers(&route, OTHER_RELAY, start - 100, start - 1),
                "recovered sibling must cover the final visit window"
            );
        } else {
            // While the sibling accumulates transient `NoProgress` failures
            // below `break_after_no_progress`, the final visit must STILL wait
            // until the sibling actually reaches `Broken(NoProgress)`.
            let mut saw_mid_no_progress_wait = false;
            let mut parked = false;
            for _ in 0..48 {
                let step = owner.step().await;
                let unit = account.unit(&route, OTHER_RELAY);
                let gap = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
                if unit.no_progress > 0 && unit.no_progress < policy.unit.break_after_no_progress {
                    assert!(
                        gap.in_progress && !gap.exhausted,
                        "final visit must keep waiting during sibling's transient NoProgress cooldown (no_progress={})",
                        unit.no_progress
                    );
                    saw_mid_no_progress_wait = true;
                }
                if gap.exhausted {
                    assert_eq!(
                        unit.state,
                        RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress),
                        "final visit must park only once the uncovered sibling breaks"
                    );
                    assert!(!gap.in_progress && gap.parked_at_ms.is_some());
                    parked = true;
                    break;
                }
                if let Step::Idle { next_due: Some(at) } = step {
                    clock.advance_to(at);
                } else if matches!(step, Step::Idle { next_due: None }) {
                    break;
                }
            }
            assert!(
                saw_mid_no_progress_wait,
                "test must exercise transient NoProgress cooldown before sibling breaks"
            );
            assert!(
                parked,
                "final visit must finish and park once the uncovered sibling breaks"
            );
        }
    }
}

/// On the final exhausting visit, `source_pursued_in_window` scopes debt
/// strictly to `[since, ceiling]`: a required relay whose visit window is
/// uncovered only because of retired spans must NOT wedge the final visit
/// `in_progress = true` just because unrelated newer debt exists past
/// `visit_until_seconds`.
#[tokio::test(start_paused = true)]
async fn final_epoch_gap_visit_ignores_newer_debt_past_visit_ceiling_when_window_is_retired() {
    let (account, clock, start, route) = epoch_group();
    account.goal(&route, start - 100);
    let ticket = account.arm_gap_ticket();

    let policy = test_policy();
    let max_visits = u64::from(policy.unit.break_after_no_progress);
    account.begin_final_visit(ticket, &route, start, max_visits);

    // Retire `[start - 100, start]` on `OTHER_RELAY` so its visit window is
    // uncovered (`recovery_coverage_covers == false`) yet owes zero servable
    // debt inside `[start - 100, start]`.
    account
        .app
        .settle_recovery_unit(&route, OTHER_RELAY, Outcome::Refused, &policy.unit, start)
        .unwrap();
    assert_eq!(
        account
            .app
            .retire_gone_recovery_units(&route, Some(&[OTHER_RELAY.to_owned()]), start)
            .unwrap(),
        1
    );
    assert_eq!(
        account.unit(&route, OTHER_RELAY).state,
        RecoveryUnitState::Retired
    );

    // Move wall clock past `visit_until_seconds = start` so `OTHER_RELAY` owes
    // unrelated newer debt in `(start, start + 59]` while staying unreachable.
    clock.advance(60);
    let now = clock.now();
    assert!(
        !account.covers(&route, OTHER_RELAY, start - 100, start),
        "retired visit window is uncovered"
    );
    assert!(
        account.debt(&route, OTHER_RELAY, start).is_empty(),
        "retired visit window owes no servable debt inside [since, visit_until]"
    );
    assert!(
        !account.debt(&route, OTHER_RELAY, now - 1).is_empty(),
        "unrelated newer debt must exist past visit_until_seconds"
    );

    let owned = epoch_route(&route, &[RELAY, OTHER_RELAY], 0x0a);
    let healthy = ModelRelay::new(RELAY, caps(500, false)).build();
    let retired_sibling = ModelRelay::new(OTHER_RELAY, caps(500, false))
        .unreachable()
        .build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&healthy, &retired_sibling]);
    host.tails.stand(&route, RELAY, now);
    host.tails.stand(&route, OTHER_RELAY, now);

    let (mut owner, _) = runner(&host, policy);
    let mut parked = false;
    for _ in 0..8 {
        let _ = owner.step().await;
        let gap = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
        if gap.exhausted {
            parked = true;
            break;
        }
    }

    let gap = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
    assert!(
        parked && gap.exhausted && !gap.in_progress && gap.parked_at_ms.is_some(),
        "final visit must not wedge on unrelated newer debt past visit_until when [since, ceiling] is retired"
    );
    assert_eq!(gap.visits, max_visits);
    assert!(
        account.covers(&route, RELAY, start - 100, start),
        "healthy required relay still proved the final visit window"
    );
    assert!(
        !account.debt(&route, OTHER_RELAY, now - 1).is_empty(),
        "unrelated newer debt past visit_until remains owed for ordinary recovery"
    );
}

/// A permanently unreachable required sibling relay must NOT wedge an answered
/// final epoch-gap visit forever: before `visit_until_seconds + backoff_cap_seconds`
/// the visit stays open and schedules a wake at or before the deadline; once the
/// durable bound elapses, the answered final visit parks `NeedsDeepRepair`.
/// Conversely, when NO required relay answered (all-offline device), elapsing
/// the bound must NOT falsely park the gap.
#[tokio::test(start_paused = true)]
async fn final_epoch_gap_visit_parks_after_backoff_cap_when_sibling_stays_unreachable() {
    for healthy_answers in [true, false] {
        let (account, clock, start, route) = epoch_group();
        account.goal(&route, start - 100);
        let ticket = account.arm_gap_ticket();

        let policy = test_policy();
        let max_visits = u64::from(policy.unit.break_after_no_progress);
        account.begin_final_visit(ticket, &route, start, max_visits);
        let deadline = start + policy.unit.backoff_cap_seconds;

        let owned = epoch_route(&route, &[RELAY, OTHER_RELAY], 0x0a);
        let primary = if healthy_answers {
            ModelRelay::new(RELAY, caps(500, false)).build()
        } else {
            ModelRelay::new(RELAY, caps(500, false))
                .unreachable()
                .build()
        };
        let dead_sibling = ModelRelay::new(OTHER_RELAY, caps(500, false))
            .unreachable()
            .build();
        let host = TestHost::new(&account, &clock, vec![owned], &[&primary, &dead_sibling]);
        host.tails.stand(&route, RELAY, start);
        host.tails.stand(&route, OTHER_RELAY, start);

        let (mut owner, _) = runner(&host, policy);

        // Drive until the runner idles before `deadline`: in both cases the gap
        // must stay `in_progress = true, exhausted = false` while waiting.
        let mut waiting_due = None;
        for _ in 0..16 {
            let step = owner.step().await;
            if let Step::Idle { next_due } = step {
                waiting_due = next_due;
                break;
            }
        }
        let gap_before = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
        assert!(
            gap_before.in_progress && !gap_before.exhausted && gap_before.parked_at_ms.is_none(),
            "before backoff_cap_seconds, final visit must remain open (healthy_answers={healthy_answers})"
        );
        if healthy_answers {
            let due = waiting_due
                .expect("answered final visit waiting on dead sibling must stay scheduled");
            assert!(
                due <= deadline,
                "final visit wake ({due}) must not overshoot backoff_cap deadline ({deadline})"
            );
        }

        // Advance past `deadline` while `dead_sibling` stays permanently
        // unreachable (pushing its cooldown past `deadline` too so the runner
        // sees it off-frontier right at `deadline`).
        clock.advance_to(deadline);
        let mut parked = false;
        for _ in 0..16 {
            let step = owner.step().await;
            let gap = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
            if gap.exhausted {
                parked = true;
                break;
            }
            if matches!(step, Step::Idle { .. }) {
                break;
            }
        }

        let gap_after = account.app.recovery_epoch_gap(&[0x0a]).unwrap().unwrap();
        if healthy_answers {
            assert!(
                parked
                    && gap_after.exhausted
                    && !gap_after.in_progress
                    && gap_after.parked_at_ms.is_some(),
                "answered final visit must park NeedsDeepRepair once backoff_cap_seconds elapses despite a permanently dead sibling"
            );
            assert!(
                !account
                    .app
                    .parked_group_recovery_obligations(&[0x0a])
                    .unwrap()
                    .is_empty(),
                "deep-repair obligation must surface once the bounded wait expires"
            );
        } else {
            assert!(
                !parked
                    && gap_after.in_progress
                    && !gap_after.exhausted
                    && gap_after.parked_at_ms.is_none(),
                "all-offline device with no answering relay must NOT falsely park after backoff_cap_seconds"
            );
        }
    }
}

/// A parked (`exhausted = 1`) or user-dismissed (`retired = 1`) `EpochGap`
/// quiesces periodic/post-cooldown NIP-77 rechecks and background `#h` offline-
/// gap sweeps (and drops out of `catching_up` and live fences), while `Inbox`
/// stays active, explicit `repair_full_history` unparks `exhausted = 1`, and
/// advancing `local_epoch > stalled_epoch` automatically resumes `#h` recovery.
#[tokio::test(start_paused = true)]
async fn parked_and_retired_epoch_gap_quiesces_rechecks_and_background_debt_until_repair_or_epoch_advance()
 {
    let account = account();
    let parked_gid = vec![0x11u8; 16];
    let retired_gid = vec![0x22u8; 16];
    let healthy_gid = vec![0x33u8; 16];
    account
        .fault_connection()
        .execute_batch(
            "INSERT INTO cgka_groups (id,epoch,record) VALUES (x'11111111111111111111111111111111',5,x'00');
             INSERT INTO cgka_groups (id,epoch,record) VALUES (x'22222222222222222222222222222222',7,x'00');
             INSERT INTO cgka_groups (id,epoch,record) VALUES (x'33333333333333333333333333333333',2,x'00');",
        )
        .unwrap();

    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let parked_route = group(1);
    let retired_route = group(2);
    let healthy_route = group(3);
    let inbox_route = Route::Inbox;

    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    record_caps(&account.app, RELAY, caps(500, true), t0);

    // Every route has covered history (for due NIP-77 rechecks) plus a fresh
    // uncovered tail `[t0 - 120, t0 - 1]` (background offline-gap debt).
    for route in [&parked_route, &retired_route, &healthy_route, &inbox_route] {
        account.goal(route, floor);
        account.live_boundary(route, RELAY, floor, t0 - 121);
        account.recheck_due(route);
    }

    // Arm & park `parked_gid` at stalled_epoch = 5 (`exhausted = 1`).
    account
        .app
        .arm_epoch_backfill_intents(&[
            storage_sqlite::StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&parked_gid),
                stalled_epoch: 5,
            },
            storage_sqlite::StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&retired_gid),
                stalled_epoch: 7,
            },
        ])
        .unwrap();
    let park = |group_id: &[u8], route: &Route| {
        let ticket = account
            .app
            .recovery_epoch_gap(group_id)
            .unwrap()
            .unwrap()
            .ticket;
        assert!(
            account
                .app
                .begin_recovery_epoch_gap_retry_scoped(
                    ticket,
                    &[storage_sqlite::RecoveryEpochGapScope {
                        route,
                        since_seconds: t0 - 120,
                        relays: &[RELAY.to_owned()],
                    }],
                    t0
                )
                .unwrap()
        );
        assert!(
            account
                .app
                .finish_recovery_epoch_gap_retry(ticket, 1, t0, 30, true)
                .unwrap()
        );
    };
    park(&parked_gid, &parked_route);

    // Arm, park, and user-dismiss `retired_gid` at stalled_epoch = 7 (`retired = 1`).
    park(&retired_gid, &retired_route);
    let parked_retired_ticket = account
        .app
        .recovery_epoch_gap(&retired_gid)
        .unwrap()
        .unwrap()
        .ticket;
    assert!(
        account
            .app
            .retire_parked_recovery_obligation(
                parked_retired_ticket.id,
                parked_retired_ticket.revision,
                t0 * 1_000,
            )
            .unwrap()
    );

    let make_route = |route: &Route, gid: &Vec<u8>, epoch: u64| RunnerRoute {
        group_id: Some(gid.clone()),
        local_epoch: Some(epoch),
        ..required(route, &[RELAY])
    };
    let routes = vec![
        make_route(&parked_route, &parked_gid, 5),
        make_route(&retired_route, &retired_gid, 7),
        make_route(&healthy_route, &healthy_gid, 2),
        required(&inbox_route, &[RELAY]),
    ];
    let host = TestHost::new(&account, &clock, routes, &[&relay]);
    for route in [&parked_route, &retired_route, &healthy_route, &inbox_route] {
        host.tails.stand(route, RELAY, t0);
    }
    // Live REQ captures on the parked and retired routes must NOT fence them.
    host.set_capture(
        vec![parked_route.clone(), retired_route.clone()],
        t0 - 120,
        t0 - 10,
    );

    let policy = test_policy();

    // 1. Survey excludes parked and retired groups from `catching_up` and from
    //    `live_fences`, while keeping `healthy_route` and `Inbox` active.
    let surveyed = host.survey(policy).await;
    assert!(surveyed.catching_up.contains(&healthy_route));
    assert!(surveyed.catching_up.contains(&inbox_route));
    assert!(
        !surveyed.catching_up.contains(&parked_route),
        "parked EpochGap must be excluded from catching_up"
    );
    assert!(
        !surveyed.catching_up.contains(&retired_route),
        "dismissed EpochGap must be excluded from catching_up"
    );
    assert!(
        host.fences().await.is_empty(),
        "parked and dismissed EpochGap groups must never fence live #h frames"
    );

    // 2. Background runner drains ONLY `healthy_route` and `Inbox` (both debt
    //    and due NIP-77 rechecks), running ZERO sweeps and ZERO rechecks on
    //    `parked_route` and `retired_route`, even after advancing 2 days.
    async fn drain_summaries(
        owner: &mut RecoveryRunner<TestHost>,
        max_steps: usize,
    ) -> Vec<QuantumSummary> {
        let mut ran_units = Vec::new();
        for _ in 0..max_steps {
            match owner.step().await {
                Step::Ran(summary) => ran_units.push(summary),
                Step::Raced => {}
                Step::Idle { .. } | Step::Stopped => break,
            }
        }
        ran_units
    }
    let (mut owner, _handle) = runner(&host, policy);
    let ran_first = drain_summaries(&mut owner, 20).await;
    assert!(
        ran_first
            .iter()
            .all(|unit| unit.key.route != parked_route && unit.key.route != retired_route),
        "background runner must never sweep or recheck parked/dismissed EpochGap groups"
    );
    assert!(account.debt(&healthy_route, RELAY, t0 - 1).is_empty());
    assert!(account.debt(&inbox_route, RELAY, t0 - 1).is_empty());
    assert!(
        !account.debt(&parked_route, RELAY, t0 - 1).is_empty(),
        "parked EpochGap background debt must stay untouched"
    );
    assert!(
        !account.debt(&retired_route, RELAY, t0 - 1).is_empty(),
        "dismissed EpochGap background debt must stay untouched"
    );

    // Advance 2 days past periodic recheck cadence: still zero sweeps/rechecks
    // for parked/retired routes.
    clock.advance(2 * DAY);
    let ran_after_2d = drain_summaries(&mut owner, 20).await;
    assert!(
        ran_after_2d
            .iter()
            .all(|unit| unit.key.route != parked_route && unit.key.route != retired_route),
        "periodic 24h rechecks must stay quiescent on parked/dismissed EpochGap groups"
    );

    // 3. Explicit `repair_full_history` unparks `exhausted = 1` (`parked_route`)
    //    while keeping user-dismissed `retired = 1` (`retired_route`) intact,
    //    and sweeps/rechecks everything during the explicit repair pass.
    let end = owner
        .repair(&PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(matches!(end, RepairEnd::Covered));
    assert!(
        account
            .app
            .recovery_route_schedules(&policy.unit, clock.now())
            .unwrap()
            .is_empty(),
        "explicit repair must clear route-level budget and pacing on exit"
    );
    let parked_after_repair = account
        .app
        .recovery_epoch_gap(&parked_gid)
        .unwrap()
        .expect("parked gap row remains unparked");
    assert!(!parked_after_repair.exhausted);
    assert!(parked_after_repair.parked_at_ms.is_none());
    assert_eq!(
        account.app.recovery_given_up_epoch_gaps().unwrap(),
        vec![(retired_gid.clone(), 7)],
        "explicit repair unparks exhausted=1 while keeping user-dismissed retired=1"
    );

    // Add fresh background offline-gap debt & due rechecks on both routes:
    // unparked `parked_route` resumes background recovery while dismissed
    // `retired_route` (still at local_epoch == 7) returns to quiescence.
    let t_after = clock.now();
    for route in [&parked_route, &retired_route] {
        account.loss(route, t_after - 60);
        account.recheck_due(route);
        host.tails.stand(route, RELAY, t_after);
    }
    let ran_post_repair = drain_summaries(&mut owner, 20).await;
    assert!(
        ran_post_repair
            .iter()
            .any(|unit| unit.key.route == parked_route),
        "unparked group must resume normal #h recovery after explicit repair"
    );
    assert!(
        ran_post_repair
            .iter()
            .all(|unit| unit.key.route != retired_route),
        "dismissed group must stay quiescent in background mode while local_epoch <= stalled_epoch"
    );

    // 4. Once a live Commit advances `retired_route`'s `local_epoch` past
    //    `stalled_epoch` (`8 > 7`), `#h` recovery (debt + recheck) resumes
    //    automatically.
    for route in host.routes.lock().unwrap().iter_mut() {
        if route.group_id.as_deref() == Some(retired_gid.as_slice()) {
            route.local_epoch = Some(8);
        }
    }
    let surveyed_resumed = host.survey(policy).await;
    assert!(
        surveyed_resumed.catching_up.contains(&retired_route),
        "advancing local_epoch > stalled_epoch must immediately resume catching_up"
    );
    let ran_resumed = drain_summaries(&mut owner, 20).await;
    assert!(
        ran_resumed
            .iter()
            .any(|unit| unit.key.route == retired_route && !unit.recheck),
        "advancing local_epoch > stalled_epoch must automatically resume #h debt sweeps"
    );
    assert!(
        ran_resumed
            .iter()
            .any(|unit| unit.key.route == retired_route && unit.recheck),
        "advancing local_epoch > stalled_epoch must automatically resume #h NIP-77 rechecks"
    );
    assert!(account.debt(&retired_route, RELAY, t_after - 1).is_empty());
}

/// If the sole required relay has a broken-unit probe that becomes due while
/// the final epoch-gap visit is in progress, admission must arm the due probe
/// before checking whether the visit has exhausted — otherwise admission would
/// prematurely park the gap before survey can arm and sweep the probe (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn epoch_gap_final_visit_arms_due_probe_before_admission_settles_visit() {
    let (account, clock, t0, route) = epoch_group();
    let policy = test_policy();
    let since = t0 - 100;
    account.goal(&route, since);

    let ticket = account.arm_gap_ticket();
    let scopes = [RecoveryEpochGapScope {
        route: &route,
        since_seconds: since,
        relays: &[RELAY.to_owned()],
    }];
    // Reach the final exhausting visit (`visits == max_visits`, in_progress == true).
    let max_visits = u64::from(policy.unit.break_after_no_progress);
    for visit in 1..max_visits {
        assert!(
            account
                .app
                .begin_recovery_epoch_gap_retry_scoped(ticket, &scopes, t0)
                .unwrap()
        );
        assert!(
            account
                .app
                .finish_recovery_epoch_gap_retry(ticket, visit, t0, 0, false)
                .unwrap()
        );
    }
    assert!(
        account
            .app
            .begin_recovery_epoch_gap_retry_scoped(ticket, &scopes, t0)
            .unwrap()
    );

    // Park the sole required relay as Broken with its timed probe due at `t0 + RUNNER_PROBE_BASE_SECS`.
    account
        .app
        .begin_recovery_unit_attempt(&route, RELAY, None, t0)
        .unwrap();
    let parked = account
        .app
        .settle_recovery_unit(&route, RELAY, Outcome::Refused, &policy.unit, t0)
        .unwrap();
    assert!(matches!(parked.state, RecoveryUnitState::Broken(_)));
    assert!(!parked.probe);
    let probe_at = parked.next_attempt_at_seconds;

    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![epoch_route(&route, &[RELAY], 0x0a)],
        &[&relay],
    );
    host.tails.stand(&route, RELAY, probe_at);
    let (mut owner, _handle) = runner(&host, policy);

    // Advance directly to when the probe is due. `step()` runs `admit()` BEFORE
    // `survey()`; arming the due probe inside admission keeps the final visit
    // alive so the probe actually sweeps and recovers the unit.
    clock.advance_to(probe_at);
    let summary = ran(owner.step().await);
    assert_eq!(
        (&summary.key.route, summary.outcome),
        (&route, Outcome::Advanced)
    );
    assert_eq!(account.unit(&route, RELAY).state, RecoveryUnitState::Active);
    assert!(
        account
            .app
            .recovery_given_up_epoch_gaps()
            .unwrap()
            .is_empty(),
        "due probe on final visit must not be pre-empted by premature gap exhaustion"
    );
}

/// While paused, admission skips durable fence persistence for a parked/dismissed
/// `EpochGap` group (`scoped_fence_groups` excludes given-up groups). If a live
/// Commit subsequently advances `local_epoch > stalled_epoch` while still paused
/// without changing the live capture or coverage mark, admission must invalidate
/// the settled capture entry, persist the fence with zero relay requests, and
/// retain the fence if live counts are lost on restart (`mdk#4625`).
// Single-thread runtime is sufficient: drives an in-memory `TestHost` and fake `Clock`.
#[tokio::test]
async fn paused_parked_group_epoch_advance_persists_settled_capture_fence_without_fetching() {
    let (account, clock, t0, route) = epoch_group();
    let since = t0 - 600;
    account.goal(&route, since);

    // Exhaust the group's epoch gap at `stalled_epoch = 1` so `is_group_given_up`
    // returns `true` while `local_epoch == Some(1)`.
    let ticket = account.arm_gap_ticket();
    let scopes = [RecoveryEpochGapScope {
        route: &route,
        since_seconds: since,
        relays: &[RELAY.to_owned()],
    }];
    assert!(
        account
            .app
            .begin_recovery_epoch_gap_retry_scoped(ticket, &scopes, t0)
            .unwrap()
    );
    assert!(
        account
            .app
            .finish_recovery_epoch_gap_retry(ticket, 1, t0, 0, true)
            .unwrap()
    );
    assert!(
        account
            .app
            .recovery_epoch_gap_given_up(&[0x0a], Some(1))
            .unwrap(),
        "exhausted gap must be given up at local_epoch == stalled_epoch (1)"
    );
    assert!(
        !account
            .app
            .recovery_epoch_gap_given_up(&[0x0a], Some(2))
            .unwrap(),
        "advancing local_epoch past stalled_epoch (2 > 1) must restore eligibility"
    );

    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let mut owned = epoch_route(&route, &[RELAY], 0x0a);
    owned.local_epoch = Some(1);
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.set_counts(vec![LiveCount {
        routes: vec![route.clone()],
        relay: RELAY.to_owned(),
        since: t0 - 600,
        oldest_seen: Some(t0 - 100),
    }]);

    let (mut owner, handle) = runner(&host, test_policy());
    handle.set_paused(true);

    // 1. First paused step: group is given up at epoch 1, so admission must not
    //    persist the fence yet (nor issue any relay fetch).
    let _ = idle(owner.step().await);
    assert_eq!(relay.requests(), 0);
    assert!(
        account.app.recovery_unit_fences().unwrap().is_empty(),
        "given-up group at epoch 1 must not persist live capture fence"
    );

    // 2. While still paused, a live Commit advances `local_epoch` to 2 without
    //    changing the live count or coverage mark. Admission must notice the
    //    group's eligibility change and persist the capture fence without
    //    fetching history.
    let mark_before = account.app.recovery_coverage_mark().unwrap();
    host.routes.lock().unwrap()[0].local_epoch = Some(2);
    let _ = idle(owner.step().await);
    assert_eq!(
        account.app.recovery_coverage_mark().unwrap(),
        mark_before,
        "coverage mark stayed unchanged across local_epoch advance"
    );
    assert_eq!(
        relay.requests(),
        0,
        "paused fence persistence after epoch advance must not fetch history"
    );
    let persisted = account.app.recovery_unit_fences().unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].route, route);
    assert_eq!(persisted[0].relay, RELAY);
    assert_eq!(persisted[0].range.since_seconds, t0 - 600);
    assert_eq!(persisted[0].range.until_seconds, t0 - 100);

    // 3. Drop live counts (simulating restart) and verify the persisted fence
    //    still holds live frames for the group.
    host.set_counts(Vec::new());
    let fences = host
        .debt_turn(None, |turn, _| admission::live_fences(turn))
        .await
        .unwrap()
        .unwrap();
    assert!(
        fences
            .iter()
            .any(|fence| fence.routes.contains(&route) && fence.release_before == t0 - 600),
        "persisted fence must survive losing live counts on restart"
    );
}

/// Regression for #2257's >256-event follow-up: on a non-NIP-77 relay holding
/// more than 256 events after an older missing commit, an epoch-gap sweep
/// pages across multiple slices, admits oldest-first so the missing commit is
/// delivered even when a later slice fails, never certifies coverage for any
/// partial or failed slice, and resumes cleanly once the relay recovers.
#[tokio::test(start_paused = true)]
async fn epoch_gap_sweep_pages_past_256_events_oldest_first_and_never_certifies_failed_pages() {
    let (account, clock, start, route) = epoch_group();
    let count: u64 = 300;
    let floor = start - count;
    let events = every([1; 32], floor, start, 1);
    assert_eq!(events.len(), 300);
    let missing_commit = &events[0];
    assert_eq!(missing_commit.created_at.as_secs(), floor);

    account.goal(&route, floor);
    account.arm_gap();

    let owned = epoch_route(&route, &[RELAY], 0x0a);
    // Cap 100 without NIP-77 forces multi-slice plain-REQ paging across >256 events.
    let relay = ModelRelay::new(RELAY, caps(100, false))
        .with_events(events.clone())
        .build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.tails.stand(&route, RELAY, start);

    // Slice width of 90s proves each 90-event page under cap=100, requiring at
    // least 4 pages across the 300-event window. Hold on the 3rd request so
    // page 1 (containing the oldest missing commit) and page 2 succeed, then
    // the relay drops mid-sweep.
    let mut policy = test_policy();
    policy.sweep.initial_delta = 90;
    policy.sweep.max_delta = 90;
    let (mut owner, handle) = runner(&host, policy);

    relay.gate.hold_from(2);
    let stepping = tokio::spawn(async move {
        let step = owner.step().await;
        (owner, step)
    });
    wait_until("third page request", WAIT, || relay.gate.waiting() == 1).await;
    relay.set_reachable(false);
    relay.gate.open();
    let (mut owner, partial) = stepping.await.unwrap();
    assert_eq!(ran(partial).outcome, Outcome::Advanced);

    // Pages 1 and 2 (`[floor, floor + 179]`) were proved; the failed 3rd page
    // and unfetched 4th page (`[floor + 180, start - 1]`) must NEVER be
    // certified as covered.
    assert!(
        account.covers(&route, RELAY, floor, floor + 179),
        "first two completed pages must be certified"
    );
    assert!(
        !account.covers(&route, RELAY, floor, start - 1),
        "partial/failed multi-page sweep must never certify the unfetched suffix"
    );
    let remaining_debt = account.debt(&route, RELAY, start - 1);
    assert_eq!(
        remaining_debt,
        vec![RecoveryCoverageRange {
            since_seconds: floor + 180,
            until_seconds: start - 1,
        }],
        "exact failed 3rd page and unfetched 4th page must remain owed"
    );

    // Admitting staged history delivers the older missing commit first, in
    // strict oldest-first order, even while the newer suffix is still owed.
    for _ in 0..32 {
        if account.admitted_events() > 0 {
            break;
        }
        owner.step().await;
    }
    assert!(
        account.admitted_events() > 0,
        "staged history from pages 1-2 must admit promptly"
    );
    let partial_admitted = account.admitted();
    assert!(
        partial_admitted.is_sorted(),
        "partial admission must be strictly oldest-first"
    );
    assert_eq!(
        partial_admitted[0],
        (
            missing_commit.created_at.as_secs(),
            missing_commit.id.to_bytes().to_vec(),
        ),
        "older missing commit beyond 256 newer events must be admitted first"
    );

    // Once the relay recovers, the sweep resumes from the uncertified frontier
    // across the remaining pages (>256 events total) and covers the full window.
    relay.set_reachable(true);
    handle.relay_reconnected(RELAY);
    for _ in 0..32 {
        if account.covers(&route, RELAY, floor, start - 1) && account.admitted_events() == count {
            break;
        }
        if let Step::Idle { next_due: Some(at) } = owner.step().await {
            clock.advance_to(at);
        }
    }

    assert!(
        account.covers(&route, RELAY, floor, start - 1),
        "resumed multi-page sweep must certify full coverage once all pages succeed"
    );
    assert!(
        relay.queries().len() >= 4,
        "300 events at cap=100 must page across at least 4 slices, got {}",
        relay.queries().len()
    );
    let mut expected: Vec<(u64, Vec<u8>)> = events
        .iter()
        .map(|ev| (ev.created_at.as_secs(), ev.id.to_bytes().to_vec()))
        .collect();
    expected.sort();
    assert_eq!(
        account.admitted(),
        expected,
        "all 300 events must be admitted strictly oldest-first"
    );
}

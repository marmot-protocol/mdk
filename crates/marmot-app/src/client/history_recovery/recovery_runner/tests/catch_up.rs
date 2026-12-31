//! Unit tests for `RecoveryRunner::catch_up_group` (mdk#2283): single-group
//! backoff/cooldown/breaker bypass, strict isolation of unrelated groups'
//! debt/windows/pacing, `Broken` relay protection, and deterministic
//! `StillBehind` / `TimedOut` / `Cancelled` outcomes.

use super::*;

use std::sync::atomic::AtomicBool;

use storage_sqlite::{RecoveryEpochGapScope, RecoveryRoutePacingUpdate, StoredEpochBackfillIntent};

type AdmittedOrder = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

/// Wrapper around `TestHost` that advances `target_group`'s `local_epoch` once
/// `trigger_event_id` is admitted oldest-first through `admit_staged`.
struct EpochAdvancingHost {
    inner: Arc<TestHost>,
    target_group: Vec<u8>,
    trigger_event_id: Vec<u8>,
    new_epoch: u64,
    admitted_order: AdmittedOrder,
}

#[async_trait]
impl RunnerHost for EpochAdvancingHost {
    async fn turn<T, F>(&self, turn: F) -> Option<T>
    where
        F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.inner.turn(turn).await
    }

    async fn scoped_turn<T, F>(
        &self,
        routes: BTreeSet<TransportReconciliationRoute>,
        turn: F,
    ) -> Option<T>
    where
        F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.inner.scoped_turn(routes, turn).await
    }

    async fn debt_turn<T, F>(
        &self,
        paused: Option<tokio::sync::watch::Receiver<bool>>,
        turn: F,
    ) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.inner.debt_turn(paused, turn).await
    }

    async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.inner.begin_turn(turn).await
    }

    async fn relay_caps(&self, relay: &str) -> Option<RelayCaps> {
        self.inner.relay_caps(relay).await
    }

    fn sweep_relay(
        &self,
        relay: &str,
        caps: Option<RelayCaps>,
        request_timeout: Duration,
    ) -> Option<Box<dyn SweepRelay>> {
        self.inner.sweep_relay(relay, caps, request_timeout)
    }

    fn compare_relay(
        &self,
        relay: &str,
        caps: RelayCaps,
        request_timeout: Duration,
    ) -> Option<Box<dyn CompareRelay>> {
        self.inner.compare_relay(relay, caps, request_timeout)
    }

    async fn deliveries(&self, relay: &str, event: Event) -> Option<Vec<TransportDelivery>> {
        self.inner.deliveries(relay, event).await
    }

    async fn admit_staged(
        &self,
        deliveries: Vec<TransportDelivery>,
        scope_group: Option<cgka_traits::GroupId>,
    ) -> Option<Vec<Result<Admitted, &'static str>>> {
        let mut saw_trigger = false;
        {
            let mut order = self.admitted_order.lock().unwrap();
            for delivery in &deliveries {
                let id = delivery.message.id.as_slice().to_vec();
                order.push((delivery.message.timestamp.0, id.clone()));
                if id == self.trigger_event_id {
                    saw_trigger = true;
                }
            }
        }
        let result = self.inner.admit_staged(deliveries, scope_group).await;
        if saw_trigger {
            let mut routes = self.inner.routes.lock().unwrap();
            for route in routes.iter_mut() {
                if route.group_id.as_deref() == Some(self.target_group.as_slice()) {
                    route.local_epoch = Some(self.new_epoch);
                }
            }
        }
        result
    }

    fn now_seconds(&self) -> u64 {
        self.inner.now_seconds()
    }

    fn surveyed(&self, catching_up: Arc<BTreeSet<TransportReconciliationRoute>>) {
        self.inner.surveyed(catching_up);
    }
}

/// A group stalled behind an epoch gap with ALL 6 backoff/cooldown layers
/// active (epoch-gap visit backoff, unit backoff, route slow pacing + route
/// quota, relay cooldown, in-memory local-failure hold, and account hourly
/// breaker), while an unrelated group also has an epoch gap in backoff, a
/// background window, route pacing, and owed debt on the same relay.
///
/// `catch_up_group` must bypass all 6 layers ONLY for the target group's
/// route, fetch & drain its events oldest-first, advance its epoch, return
/// `CaughtUp`, clear only the target group's route pacing/budget, and leave
/// the unrelated group's debt, epoch-gap backoff, route pacing, and background
/// window completely untouched.
#[tokio::test(start_paused = true)]
async fn catch_up_group_bypasses_all_backoffs_only_for_target_group_and_preserves_unrelated_window()
{
    let (account, clock, now) = timed_account();
    let policy = test_policy();
    let target_group = vec![0x0au8];
    let other_group = vec![0x0bu8];
    let target_route = group(0x0a);
    let other_route = group(0x0b);

    account.goal(&target_route, now - 600);
    account.goal(&other_route, now - 600);

    // Arm epoch gaps at stalled_epoch = 2 for both groups and put both visits
    // into long next_retry_at_seconds backoff.
    account
        .app
        .arm_epoch_backfill_intents(&[
            StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&target_group),
                stalled_epoch: 2,
            },
            StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&other_group),
                stalled_epoch: 2,
            },
        ])
        .unwrap();
    let target_gap = account
        .app
        .recovery_epoch_gap(&target_group)
        .unwrap()
        .unwrap();
    let other_gap = account
        .app
        .recovery_epoch_gap(&other_group)
        .unwrap()
        .unwrap();
    let required_relays = vec![RELAY.to_owned()];
    for (ticket, route) in [
        (target_gap.ticket, &target_route),
        (other_gap.ticket, &other_route),
    ] {
        assert!(
            account
                .app
                .begin_recovery_epoch_gap_retry_scoped(
                    ticket,
                    &[RecoveryEpochGapScope {
                        route,
                        since_seconds: now - 600,
                        relays: &required_relays,
                    }],
                    now - 60,
                )
                .unwrap()
        );
        assert!(
            account
                .app
                .finish_recovery_epoch_gap_retry(ticket, 1, now - 60, 3_600, false)
                .unwrap()
        );
    }

    // Cover target_route so only reopening target_group's visit creates debt on
    // target_route; leave other_route uncovered below `now` so we can verify
    // catch_up_group never fetches other_route even though it owes debt.
    record_boundary(&account.app, &target_route, RELAY, now - 600, now, now);

    // 2. Unit backoff + 3. Route slow pacing + 4. Relay cooldown on RELAY.
    for route in [&target_route, &other_route] {
        for step in 0..policy.unit.slow_route_backoff_streak {
            let at = now - 30 + u64::from(step);
            account
                .app
                .begin_recovery_unit_attempt(route, RELAY, None, at)
                .unwrap();
            account
                .app
                .settle_recovery_unit_with_pacing(
                    route,
                    RELAY,
                    Outcome::NoProgress,
                    None,
                    RecoveryRoutePacingUpdate::Slow,
                    &policy.unit,
                    at,
                )
                .unwrap();
        }
    }
    // Put RELAY into durable cooldown.
    for step in 0..policy.unit.cooldown_after_unreachable {
        let at = now - 10 + u64::from(step);
        account
            .app
            .begin_recovery_unit_attempt(&target_route, RELAY, None, at)
            .unwrap();
        account
            .app
            .settle_recovery_unit(&target_route, RELAY, Outcome::Unreachable, &policy.unit, at)
            .unwrap();
    }
    assert!(
        account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .and_then(|h| h.cooldown)
            .is_some_and(|(_, until)| until > now),
        "RELAY must be in active durable cooldown"
    );

    // 6. Trip the account hourly breaker so ordinary background recovery is paused.
    let mut breaker_policy = policy;
    breaker_policy.unit.max_attempts_per_hour = 1;
    assert!(
        account
            .app
            .recovery_account_paused_until(&breaker_policy.unit, now)
            .unwrap()
            .is_some_and(|until| until > now),
        "account hourly breaker must be tripped"
    );

    // Seed two ordered events for target_group on RELAY (older message at
    // now - 20, missing commit at now - 10), plus an event for other_group.
    let older_event = every([0x0a; 32], now - 20, now - 19, 1).pop().unwrap();
    let commit_event = every([0x0a; 32], now - 10, now - 9, 1).pop().unwrap();
    let other_event = every([0x0b; 32], now - 15, now - 14, 1).pop().unwrap();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![
            older_event.clone(),
            commit_event.clone(),
            other_event.clone(),
        ])
        .build();

    let mut owned_target = epoch_route(&target_route, &[RELAY], 0x0a);
    owned_target.local_epoch = Some(2);
    let mut owned_other = epoch_route(&other_route, &[RELAY], 0x0b);
    owned_other.local_epoch = Some(2);

    let inner = TestHost::new(&account, &clock, vec![owned_target, owned_other], &[&relay]);
    // Standing live tail at `now - 30` proves catch_up_group also fetches
    // events inside a standing live tail (`now - 20`, `now - 10` > `now - 30`).
    inner.tails.stand(&target_route, RELAY, now - 30);

    let admitted_order = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::new(EpochAdvancingHost {
        inner: Arc::clone(&inner),
        target_group: target_group.clone(),
        trigger_event_id: commit_event.id.as_bytes().to_vec(),
        new_epoch: 3,
        admitted_order: Arc::clone(&admitted_order),
    });

    let (mut owner, handle) = RecoveryRunner::new(
        Arc::clone(&host),
        breaker_policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );
    // 5. Seed an in-memory local-failure hold on target_route AND a passive
    // background window for other_group.
    let target_key = UnitKey {
        route: target_route.clone(),
        relay: RELAY.to_owned(),
    };
    let other_key = UnitKey {
        route: other_route.clone(),
        relay: RELAY.to_owned(),
    };
    owner.memory.settled(
        &Candidate {
            key: target_key.clone(),
            group_id: Some(target_group.clone()),
            best_effort: false,
            fetch_until: None,
            owed_seconds: 60,
            position: now - 60,
            first_until: now,
            last_served_at: None,
            due_at: 0,
            route_demoted: false,
            route_due_at: 0,
            relay_unreachable_streak: 0,
            relay_cooldown: None,
            blocked: false,
            recheck: false,
        },
        None,
        Outcome::LocalFailure,
        now,
        &breaker_policy,
    );
    owner
        .windows
        .entry(Some(other_group.clone()))
        .or_default()
        .insert(other_key.clone(), now - 5);

    // Run catch-up through the real spawned runner request path (`serve_request`).
    let task = owner.spawn();
    let end = handle
        .catch_up_group(
            target_group.clone(),
            2,
            PassBound::within(Duration::from_secs(5)),
        )
        .await
        .expect("runner answers CatchUpGroup");
    assert!(
        matches!(end, CatchUpEnd::CaughtUp { .. }),
        "expected CaughtUp after bypassing all backoffs for target group"
    );

    // Verify oldest-first admission strictly for target_group.
    let admitted = admitted_order.lock().unwrap().clone();
    assert_eq!(
        admitted,
        vec![
            (now - 20, older_event.id.as_bytes().to_vec()),
            (now - 10, commit_event.id.as_bytes().to_vec()),
        ],
        "target group's staged events must drain oldest-first and never include unrelated group"
    );

    // Verify RELAY was queried ONLY for target_route's `#h`, never other_route.
    let queries = relay.queries();
    assert!(!queries.is_empty());
    assert!(
        queries.iter().all(|query| query.route
            == SweepRoute::Group {
                nostr_group_id: [0x0a; 32]
            }),
        "catch_up_group must query only target_group's route"
    );

    // Verify target_route's pacing/budget was cleared while other_route's
    // pacing, budget, and epoch-gap backoff remain completely untouched.
    assert_eq!(
        account
            .app
            .recovery_route_schedule(&target_route, &breaker_policy.unit, now)
            .unwrap()
            .route_due_at(),
        0,
        "target group's route pacing must be cleared on exit"
    );
    assert!(
        account
            .app
            .recovery_route_schedule(&other_route, &breaker_policy.unit, now)
            .unwrap()
            .route_due_at()
            > now,
        "unrelated group's route pacing must stay intact"
    );
    let other_gap_after = account
        .app
        .recovery_epoch_gap(&other_group)
        .unwrap()
        .unwrap();
    assert!(
        !other_gap_after.in_progress && other_gap_after.next_retry_at_seconds > now,
        "unrelated group's epoch-gap backoff must stay untouched"
    );

    handle.shutdown();
    task.await.unwrap();
}

/// Verify `serve_request` for `Request::CatchUpGroup` removes only the target
/// group's passive background window and keeps unrelated groups' windows intact.
#[tokio::test(start_paused = true)]
async fn catch_up_group_preserves_unrelated_background_windows_and_skips_broken_relays() {
    let (account, clock, now) = timed_account();
    let policy = test_policy();
    let target_group = vec![0x0au8];
    let other_group = vec![0x0bu8];
    let target_route = group(0x0a);
    let other_route = group(0x0b);

    account.goal(&target_route, now - 300);
    account.goal(&other_route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();

    // Mark target_route on RELAY as Broken(Refused) without a live probe.
    account
        .app
        .begin_recovery_unit_attempt(&target_route, RELAY, None, now - 5)
        .unwrap();
    account
        .app
        .settle_recovery_unit(
            &target_route,
            RELAY,
            Outcome::Refused,
            &policy.unit,
            now - 5,
        )
        .unwrap();

    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let mut owned_target = epoch_route(&target_route, &[RELAY], 0x0a);
    owned_target.local_epoch = Some(1);
    let mut owned_other = epoch_route(&other_route, &[RELAY], 0x0b);
    owned_other.local_epoch = Some(1);
    let host = TestHost::new(&account, &clock, vec![owned_target, owned_other], &[&relay]);
    let (mut owner, _handle) = runner(&host, policy);
    let other_key = UnitKey {
        route: other_route.clone(),
        relay: RELAY.to_owned(),
    };
    let target_key = UnitKey {
        route: target_route.clone(),
        relay: RELAY.to_owned(),
    };
    owner
        .windows
        .entry(Some(other_group.clone()))
        .or_default()
        .insert(other_key.clone(), now - 10);
    owner
        .windows
        .entry(Some(target_group.clone()))
        .or_default()
        .insert(target_key.clone(), now - 10);

    let (reply_tx, reply_rx) = oneshot::channel();
    let mut lanes = JoinSet::new();
    let mut in_flight = InFlightLanes::default();
    let mut lane_cancel = owner.cancel.child_token();
    let mut quiet_lane_cancel = lane_cancel.child_token();
    let stopped = owner
        .serve_request(
            Request::CatchUpGroup {
                request: CatchUpRequest {
                    group_id: target_group.clone(),
                    start_epoch: 1,
                    reopen_gap: true,
                    exhausted_units: BTreeSet::new(),
                    cut_units: BTreeSet::new(),
                },
                bound: PassBound::within(Duration::from_secs(5)),
                reply: reply_tx,
            },
            &mut lanes,
            &mut in_flight,
            &mut lane_cancel,
            &mut quiet_lane_cancel,
        )
        .await;
    assert!(!stopped);
    assert!(
        matches!(reply_rx.await.unwrap(), CatchUpEnd::StillBehind),
        "broken relay without probe must be skipped and return StillBehind immediately"
    );
    assert_eq!(
        relay.requests(),
        0,
        "catch_up_group must not thrash permanently broken/refused relays"
    );
    assert!(
        !owner.windows.contains_key(&Some(target_group)),
        "target group's window clears after catch-up"
    );
    assert_eq!(
        owner
            .windows
            .get(&Some(other_group))
            .and_then(|units| units.get(&other_key))
            .copied(),
        Some(now - 10),
        "unrelated group's background window must remain untouched"
    );
}

/// Deterministic paused-clock coverage for `StillBehind` (empty relay answer),
/// `TimedOut` (budget expiration), and `Cancelled` (caller cancel mid-fetch),
/// plus proving a failed cooling relay does not consume a background reconnect
/// probe.
#[tokio::test(start_paused = true)]
async fn catch_up_group_returns_still_behind_timed_out_and_cancelled_deterministically() {
    // 1. Empty relay answer -> StillBehind immediately without waiting out budget.
    {
        let (account, clock, now, route) = epoch_group();
        let target_group = vec![0x0au8];
        account.goal(&route, now - 120);
        account
            .app
            .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&target_group),
                stalled_epoch: 1,
            }])
            .unwrap();
        let relay = ModelRelay::new(RELAY, caps(500, false)).build();
        let mut owned = epoch_route(&route, &[RELAY], 0x0a);
        owned.local_epoch = Some(1);
        let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
        let (mut owner, _) = runner(&host, test_policy());
        let started = tokio::time::Instant::now();
        let end = owner
            .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
            .await;
        assert!(matches!(end, CatchUpEnd::StillBehind));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "StillBehind must return immediately once relay answers empty"
        );
        assert_eq!(relay.requests(), 1);
    }

    // 2. Stalled relay -> TimedOut promptly when budget expires.
    {
        let (account, clock, now, route) = epoch_group();
        let target_group = vec![0x0au8];
        account.goal(&route, now - 120);
        account
            .app
            .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&target_group),
                stalled_epoch: 1,
            }])
            .unwrap();
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_latency(Duration::from_secs(30))
            .build();
        let mut owned = epoch_route(&route, &[RELAY], 0x0a);
        owned.local_epoch = Some(1);
        let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
        let (mut owner, _) = runner(&host, test_policy());
        let budget = Duration::from_secs(2);
        let started = tokio::time::Instant::now();
        let end = owner
            .catch_up_group(&target_group, 1, &PassBound::within(budget))
            .await;
        assert!(matches!(end, CatchUpEnd::TimedOut));
        assert!(started.elapsed() >= budget);
    }

    // 3. Caller cancellation mid-fetch -> Cancelled promptly, and an armed
    //    background reconnect probe stays armed when a cooling relay fails.
    {
        let (account, clock, now, route) = epoch_group();
        let target_group = vec![0x0au8];
        let policy = test_policy();
        account.goal(&route, now - 120);
        account
            .app
            .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&target_group),
                stalled_epoch: 1,
            }])
            .unwrap();
        // Put RELAY in cooldown and arm a background reconnect probe for its spell.
        for step in 0..policy.unit.cooldown_after_unreachable {
            let at = now - 10 + u64::from(step);
            account
                .app
                .begin_recovery_unit_attempt(&route, RELAY, None, at)
                .unwrap();
            account
                .app
                .settle_recovery_unit(&route, RELAY, Outcome::Unreachable, &policy.unit, at)
                .unwrap();
        }
        let spell_since = account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .and_then(|h| h.cooldown)
            .map(|(since, _)| since)
            .expect("cooldown spell active");
        let reached = Arc::new(AtomicBool::new(false));
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_latency(Duration::from_secs(30))
            .build();
        let mut owned = epoch_route(&route, &[RELAY], 0x0a);
        owned.local_epoch = Some(1);
        let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
        let (mut owner, _) = runner(&host, policy);
        owner
            .memory
            .relay_reconnected(RELAY, Some((spell_since, true)));

        let bound = PassBound::within(Duration::from_secs(10));
        let stop = bound.stop.clone();
        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            reached.store(true, Ordering::SeqCst);
            stop.cancel();
        });
        let end = owner.catch_up_group(&target_group, 1, &bound).await;
        cancel_task.await.unwrap();
        assert!(matches!(end, CatchUpEnd::Cancelled));
        // Armed background reconnect probe must not be spent by catch_up_group.
        let probe_candidate = Candidate {
            key: UnitKey {
                route: route.clone(),
                relay: RELAY.to_owned(),
            },
            group_id: Some(target_group),
            best_effort: false,
            fetch_until: None,
            owed_seconds: 60,
            position: now - 60,
            first_until: now,
            last_served_at: None,
            due_at: 0,
            route_demoted: false,
            route_due_at: 0,
            relay_unreachable_streak: policy.unit.cooldown_after_unreachable,
            relay_cooldown: Some((spell_since, now + 60)),
            blocked: false,
            recheck: false,
        };
        assert_eq!(
            owner.memory.probe_since(&probe_candidate),
            Some(spell_since),
            "background reconnect probe must remain armed after catch_up_group preemption"
        );
    }

    // 4. Cooling relay returning `Unreachable` during catch-up must return
    //    `StillBehind` and preserve the armed background reconnect probe.
    {
        let (account, clock, now, route) = epoch_group();
        let target_group = vec![0x0au8];
        let policy = test_policy();
        account.goal(&route, now - 120);
        account
            .app
            .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&target_group),
                stalled_epoch: 1,
            }])
            .unwrap();
        for step in 0..policy.unit.cooldown_after_unreachable {
            let at = now - 10 + u64::from(step);
            account
                .app
                .begin_recovery_unit_attempt(&route, RELAY, None, at)
                .unwrap();
            account
                .app
                .settle_recovery_unit(&route, RELAY, Outcome::Unreachable, &policy.unit, at)
                .unwrap();
        }
        let (spell_since, spell_until) = account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .and_then(|h| h.cooldown)
            .expect("cooldown spell active");
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .unreachable()
            .build();
        let mut owned = epoch_route(&route, &[RELAY], 0x0a);
        owned.local_epoch = Some(1);
        let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
        let (mut owner, _) = runner(&host, policy);
        owner
            .memory
            .relay_reconnected(RELAY, Some((spell_since, true)));

        let end = owner
            .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
            .await;
        assert!(matches!(end, CatchUpEnd::StillBehind));
        assert_eq!(relay.requests(), 1);
        let probe_candidate = Candidate {
            key: UnitKey {
                route: route.clone(),
                relay: RELAY.to_owned(),
            },
            group_id: Some(target_group),
            best_effort: false,
            fetch_until: None,
            owed_seconds: 60,
            position: now - 60,
            first_until: now,
            last_served_at: None,
            due_at: 0,
            route_demoted: false,
            route_due_at: 0,
            relay_unreachable_streak: policy.unit.cooldown_after_unreachable,
            relay_cooldown: Some((spell_since, spell_until)),
            blocked: false,
            recheck: false,
        };
        assert_eq!(
            owner.memory.probe_since(&probe_candidate),
            Some(spell_since),
            "cooling relay Unreachable during catch-up must not spend background reconnect probe"
        );
        let health = account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .expect("relay health");
        assert_eq!(
            health.cooldown,
            Some((spell_since, spell_until)),
            "active cooldown spell (since and until) must not be doubled by foreground catch-up"
        );
    }
}

/// Regression for #2283 review: discovering fresh NIP-11 relay capabilities
/// during `catch_up_group` must NOT call relay-wide `record_recovery_relay_caps`
/// and re-arm unrelated groups' `Broken` units sharing that relay.
#[tokio::test(start_paused = true)]
async fn catch_up_group_does_not_rearm_unrelated_broken_unit_on_same_relay() {
    let (account, clock, now) = timed_account();
    let policy = test_policy();
    let target_group = vec![0x0au8];
    let target_route = group(0x0a);
    let other_route = group(0x0b);

    account.goal(&target_route, now - 300);
    account.goal(&other_route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();

    // Park `other_group`'s unit on RELAY as Broken(Refused) under older caps
    // (max_limit = 100, negentropy = false), while RELAY now advertises fresh
    // NIP-11 caps (max_limit = 500, negentropy = true).
    let old_caps = storage_sqlite::RecoveryRelayCaps {
        max_limit: Some(100),
        negentropy: false,
    };
    account
        .app
        .begin_recovery_unit_attempt(&other_route, RELAY, Some(old_caps), now - 30)
        .unwrap();
    account
        .app
        .settle_recovery_unit(
            &other_route,
            RELAY,
            Outcome::Refused,
            &policy.unit,
            now - 30,
        )
        .unwrap();
    let other_before = account.unit(&other_route, RELAY);
    assert!(matches!(other_before.state, RecoveryUnitState::Broken(_)));
    assert!(!other_before.probe);

    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let mut owned_target = epoch_route(&target_route, &[RELAY], 0x0a);
    owned_target.local_epoch = Some(1);
    let mut owned_other = epoch_route(&other_route, &[RELAY], 0x0b);
    owned_other.local_epoch = Some(1);
    let host = TestHost::new(&account, &clock, vec![owned_target, owned_other], &[&relay]);
    let (mut owner, _) = runner(&host, policy);

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(matches!(end, CatchUpEnd::StillBehind));
    assert!(relay.requests() >= 1);

    let other_after = account.unit(&other_route, RELAY);
    assert_eq!(
        other_after.state, other_before.state,
        "catch_up_group must not re-arm an unrelated group's Broken unit on the same relay"
    );
    assert!(!other_after.probe);
    assert_eq!(other_after.planned_caps, Some(old_caps));
}

/// Regression for #2283 review: repeated caller `catch_up_group` calls against
/// an empty relay must NOT consume the automatic epoch-gap visit budget, park
/// the gap, push back `next_retry_at_seconds`, or lift the `GroupCatchingUp`
/// gate even after more than `break_after_no_progress` calls with runner
/// surveys in between.
#[tokio::test(start_paused = true)]
async fn repeated_catch_up_group_calls_do_not_exhaust_visit_budget_or_lift_gate() {
    let (account, clock, now, route) = epoch_group();
    let target_group = vec![0x0au8];
    let policy = test_policy();
    account.goal(&route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    let initial_gap = account
        .app
        .recovery_epoch_gap(&target_group)
        .unwrap()
        .unwrap();
    let relays = [RELAY.to_owned()];
    assert!(
        account
            .app
            .begin_recovery_epoch_gap_retry_scoped(
                initial_gap.ticket,
                &[RecoveryEpochGapScope {
                    route: &route,
                    since_seconds: now - 300,
                    relays: &relays,
                }],
                now - 10,
            )
            .unwrap()
    );
    assert!(
        account
            .app
            .finish_recovery_epoch_gap_retry(initial_gap.ticket, 1, now - 10, 600, false)
            .unwrap()
    );
    let expected_next_retry = (now - 10) + 600;
    record_boundary(&account.app, &route, RELAY, now - 300, now, now);

    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let mut owned = epoch_route(&route, &[RELAY], 0x0a);
    owned.local_epoch = Some(1);
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    let (mut owner, _) = runner(&host, policy);

    let attempts = policy.unit.break_after_no_progress as usize + 2;
    for _ in 0..attempts {
        let end = owner
            .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
            .await;
        assert!(matches!(end, CatchUpEnd::StillBehind));
        // Run an ordinary background survey (`epoch_gap::advance`) between calls.
        let step = owner
            .debt_turn(None, move |turn, admission| {
                crate::client::history_recovery::recovery_runner::epoch_gap::advance(
                    turn,
                    &policy,
                    &admission::Stalled::default(),
                    admission,
                )
            })
            .await
            .unwrap()
            .unwrap();
        assert!(!step.started, "automatic visit must remain in backoff");
    }

    let gap_after = account
        .app
        .recovery_epoch_gap(&target_group)
        .unwrap()
        .expect("epoch gap must remain active");
    assert_eq!(gap_after.visits, 1, "caller catch-up must not spend visits");
    assert!(!gap_after.in_progress);
    assert!(!gap_after.exhausted, "epoch gap must not park/exhaust");
    assert!(gap_after.parked_at_ms.is_none());
    assert_eq!(
        gap_after.next_retry_at_seconds, expected_next_retry,
        "automatic retry schedule must remain unchanged"
    );
    assert!(
        !account
            .app
            .epoch_gap_recovery_given_up(&target_group, 1)
            .unwrap(),
        "GroupCatchingUp gate must stay armed after repeated StillBehind catch-ups"
    );
    assert!(
        account
            .app
            .epoch_gap_recovery_open_since(&target_group, 1)
            .unwrap()
            .is_some()
    );
}

/// Regression for #2283 review: when an automatic visit is `in_progress` with
/// original `visit_until_seconds < now` and a healthy relay already covered
/// through `visit_until_seconds` while a sibling stalled, `catch_up_group` must
/// compare against the original `visit_until_seconds` (not `now`), re-open the
/// healthy relay, and fetch a late-arriving commit timestamped before
/// `visit_until_seconds`.
#[tokio::test(start_paused = true)]
async fn catch_up_group_refreshes_in_progress_visit_covered_through_original_visit_end() {
    let (account, clock, now, route) = epoch_group();
    let target_group = vec![0x0au8];
    let policy = test_policy();
    let visit_until = now - 20;
    let commit_ts = now - 30;
    account.goal(&route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    let gap = account
        .app
        .recovery_epoch_gap(&target_group)
        .unwrap()
        .unwrap();
    const RELAY_B: &str = "wss://b.example";
    let relays = [RELAY.to_owned(), RELAY_B.to_owned()];
    assert!(
        account
            .app
            .begin_recovery_epoch_gap_retry_scoped(
                gap.ticket,
                &[RecoveryEpochGapScope {
                    route: &route,
                    since_seconds: now - 300,
                    relays: &relays,
                }],
                visit_until,
            )
            .unwrap()
    );
    // Healthy RELAY already covered through `visit_until` (`now - 20`), leaving
    // `[visit_until + 1, now]` uncovered at `now`; RELAY_B stalled into
    // cooldown (off the admission frontier) and stays uncovered.
    record_boundary(
        &account.app,
        &route,
        RELAY,
        now - 300,
        visit_until,
        visit_until,
    );
    for step in 0..policy.unit.cooldown_after_unreachable {
        let at = visit_until + u64::from(step);
        account
            .app
            .begin_recovery_unit_attempt(&route, RELAY_B, None, at)
            .unwrap();
        account
            .app
            .settle_recovery_unit(&route, RELAY_B, Outcome::Unreachable, &policy.unit, at)
            .unwrap();
    }

    let missing_commit = every([1u8; 32], commit_ts, commit_ts + 1, 1).pop().unwrap();
    let trigger_id = missing_commit.id.as_bytes().to_vec();
    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![missing_commit])
        .build();
    let relay_b = ModelRelay::new(RELAY_B, caps(500, false))
        .unreachable()
        .build();
    let mut owned = epoch_route(&route, &[RELAY, RELAY_B], 0x0a);
    owned.local_epoch = Some(1);
    let inner = TestHost::new(&account, &clock, vec![owned], &[&relay_a, &relay_b]);
    let admitted_order: AdmittedOrder = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::new(EpochAdvancingHost {
        inner,
        target_group: target_group.clone(),
        trigger_event_id: trigger_id.clone(),
        new_epoch: 2,
        admitted_order: admitted_order.clone(),
    });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(
        matches!(end, CatchUpEnd::CaughtUp { .. }),
        "expected CaughtUp after refreshing healthy relay covered through original visit_until"
    );
    assert!(
        admitted_order
            .lock()
            .unwrap()
            .iter()
            .any(|(ts, id)| *ts == commit_ts && id == &trigger_id),
        "late-arriving commit dated before visit_until must be fetched and admitted"
    );
    // Original in-progress visit metadata must not have been mutated.
    let gap_after = account
        .app
        .recovery_epoch_gap(&target_group)
        .unwrap()
        .unwrap();
    assert_eq!(gap_after.visits, 1);
    assert_eq!(gap_after.visit_until_seconds, visit_until);
}

/// Regression for #2283: foreground `catch_up_group` attempts and fetched
/// event bytes must NOT charge `account_recovery_budget` and trip the shared
/// account hourly attempt OR byte breaker to pause unrelated groups.
#[tokio::test(start_paused = true)]
async fn catch_up_group_does_not_trip_shared_account_hourly_breaker() {
    let (account, clock, now, route) = epoch_group();
    let target_group = vec![0x0au8];
    let mut policy = test_policy();
    policy.unit.max_attempts_per_hour = 1;
    policy.unit.max_event_bytes_per_hour = 1;
    account.goal(&route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    assert!(
        account
            .app
            .recovery_account_paused_until(&policy.unit, now)
            .unwrap()
            .is_none()
    );

    // Deliver a real event (> 1 byte) so both attempt and byte budgets would
    // trip if foreground catch-up charged `account_recovery_budget`.
    let event = every([1u8; 32], now - 20, now - 19, 1).pop().unwrap();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![event])
        .build();
    let mut owned = epoch_route(&route, &[RELAY], 0x0a);
    owned.local_epoch = Some(1);
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    let (mut owner, _) = runner(&host, policy);

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(matches!(end, CatchUpEnd::StillBehind));
    assert!(relay.requests() >= 1);
    assert!(
        account
            .app
            .recovery_account_paused_until(&policy.unit, now)
            .unwrap()
            .is_none(),
        "foreground catch_up_group attempts and fetched bytes must not trip the shared account hourly breaker"
    );
}

/// Regression for #2283: when a group route has a healthy relay AND a broken
/// unarmed sibling relay on the SAME route, `catch_up_group`'s scoped coverage
/// uncover for the healthy relay must NOT arm a probe on the broken sibling.
#[tokio::test(start_paused = true)]
async fn catch_up_group_does_not_arm_unselected_broken_sibling_on_same_route() {
    const BROKEN_RELAY: &str = "wss://broken-sibling.example";
    let (account, clock, now, route) = epoch_group();
    let target_group = vec![0x0au8];
    let policy = test_policy();
    account.goal(&route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    // Mark BROKEN_RELAY as Broken(Refused) with a parked span overlapping the
    // uncovered window and probe == false.
    account
        .app
        .begin_recovery_unit_attempt(&route, BROKEN_RELAY, None, now - 30)
        .unwrap();
    account
        .app
        .settle_recovery_unit(
            &route,
            BROKEN_RELAY,
            Outcome::Refused,
            &policy.unit,
            now - 30,
        )
        .unwrap();
    let broken_before = account.unit(&route, BROKEN_RELAY);
    assert!(matches!(broken_before.state, RecoveryUnitState::Broken(_)));
    assert!(!broken_before.probe);

    let healthy_relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let broken_relay = ModelRelay::new(BROKEN_RELAY, caps(500, false)).build();
    let mut owned = epoch_route(&route, &[RELAY, BROKEN_RELAY], 0x0a);
    owned.local_epoch = Some(1);
    let host = TestHost::new(
        &account,
        &clock,
        vec![owned],
        &[&healthy_relay, &broken_relay],
    );
    let (mut owner, _) = runner(&host, policy);

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(matches!(end, CatchUpEnd::StillBehind));
    assert!(healthy_relay.requests() >= 1);
    assert_eq!(
        broken_relay.requests(),
        0,
        "broken unarmed sibling must not be fetched during catch-up"
    );
    let broken_after = account.unit(&route, BROKEN_RELAY);
    assert_eq!(broken_after.state, broken_before.state);
    assert!(
        !broken_after.probe,
        "uncovering the healthy relay on the same route must not arm a probe on the broken sibling"
    );
}

/// Regression for #2283: a target-only admission ingest failure during
/// `catch_up_group` must hold only the target group and must NOT set the
/// shared account-wide `admission.paused_until` pause.
#[tokio::test(start_paused = true)]
async fn catch_up_group_admission_ingest_failure_holds_only_target_group_without_account_pause() {
    struct FailingIngestHost {
        inner: Arc<TestHost>,
    }

    #[async_trait]
    impl RunnerHost for FailingIngestHost {
        async fn turn<T, F>(&self, turn: F) -> Option<T>
        where
            F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
            T: Send + 'static,
        {
            self.inner.turn(turn).await
        }

        async fn scoped_turn<T, F>(
            &self,
            routes: BTreeSet<TransportReconciliationRoute>,
            turn: F,
        ) -> Option<T>
        where
            F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
            T: Send + 'static,
        {
            self.inner.scoped_turn(routes, turn).await
        }

        async fn debt_turn<T, F>(
            &self,
            paused: Option<tokio::sync::watch::Receiver<bool>>,
            turn: F,
        ) -> Option<StorageResult<T>>
        where
            F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T>
                + Send
                + 'static,
            T: Send + 'static,
        {
            self.inner.debt_turn(paused, turn).await
        }

        async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
        where
            F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T>
                + Send
                + 'static,
            T: Send + 'static,
        {
            self.inner.begin_turn(turn).await
        }

        async fn relay_caps(&self, relay: &str) -> Option<RelayCaps> {
            self.inner.relay_caps(relay).await
        }

        fn sweep_relay(
            &self,
            relay: &str,
            caps: Option<RelayCaps>,
            request_timeout: Duration,
        ) -> Option<Box<dyn SweepRelay>> {
            self.inner.sweep_relay(relay, caps, request_timeout)
        }

        fn compare_relay(
            &self,
            relay: &str,
            caps: RelayCaps,
            request_timeout: Duration,
        ) -> Option<Box<dyn CompareRelay>> {
            self.inner.compare_relay(relay, caps, request_timeout)
        }

        async fn deliveries(&self, relay: &str, event: Event) -> Option<Vec<TransportDelivery>> {
            self.inner.deliveries(relay, event).await
        }

        async fn admit_staged(
            &self,
            deliveries: Vec<TransportDelivery>,
            _scope_group: Option<cgka_traits::GroupId>,
        ) -> Option<Vec<Result<Admitted, &'static str>>> {
            Some(vec![Err("target_ingest_failed"); deliveries.len()])
        }

        fn now_seconds(&self) -> u64 {
            self.inner.now_seconds()
        }

        fn surveyed(&self, catching_up: Arc<BTreeSet<TransportReconciliationRoute>>) {
            self.inner.surveyed(catching_up);
        }
    }

    let (account, clock, now) = timed_account();
    let target_group = vec![0x0au8];
    let target_route = group(0x0a);
    let other_route = group(0x0b);
    let policy = test_policy();
    account.goal(&target_route, now - 300);
    account.goal(&other_route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    let event = every([0x0a; 32], now - 20, now - 19, 1).pop().unwrap();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![event])
        .build();
    let mut owned_target = epoch_route(&target_route, &[RELAY], 0x0a);
    owned_target.local_epoch = Some(1);
    let mut owned_other = epoch_route(&other_route, &[RELAY], 0x0b);
    owned_other.local_epoch = Some(1);
    let inner = TestHost::new(
        &account,
        &clock,
        vec![owned_target.clone(), owned_other.clone()],
        &[&relay],
    );
    let host = Arc::new(FailingIngestHost { inner });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(matches!(end, CatchUpEnd::StillBehind));
    // Verify via ordinary background admission that the account-wide pause was
    // NOT tripped, `target_route` is held, and `other_route` remains unheld.
    let Ok(drained) = owner.admit(None).await else {
        panic!("background admit must run");
    };
    assert!(
        drained.stalled.holds(&owned_target),
        "target group must be held after its staged ingest failure"
    );
    assert!(
        !drained.stalled.holds(&owned_other),
        "unrelated group must not be paused by target-only catch-up admission failure"
    );
}

/// Regression for #2283 review (stranded-group frontier protection): when BOTH
/// required relays are unreachable and a newer event is already staged,
/// `catch_up_group` must preserve the ordinary admission frontier so newer
/// messages are NEVER admitted ahead of missing older history.
#[tokio::test(start_paused = true)]
async fn catch_up_group_stranded_unreachable_relays_keep_newer_staged_messages_behind_frontier() {
    const RELAY_B: &str = "wss://b.example";
    let (account, clock, now, route) = epoch_group();
    let target_group = vec![0x0au8];
    let policy = test_policy();
    account.goal(&route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();

    // Stage a newer event (timestamp `now - 10`) while both relays owe older
    // history starting at `now - 300`.
    let newer_event = every([1u8; 32], now - 10, now - 9, 1).pop().unwrap();
    let newer_id = newer_event.id.as_bytes().to_vec();
    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .unreachable()
        .build();
    let relay_b = ModelRelay::new(RELAY_B, caps(500, false))
        .unreachable()
        .build();
    let mut owned = epoch_route(&route, &[RELAY, RELAY_B], 0x0a);
    owned.local_epoch = Some(1);
    let inner = TestHost::new(&account, &clock, vec![owned], &[&relay_a, &relay_b]);
    let deliveries = inner.deliveries(RELAY, newer_event).await.unwrap();
    let mark = account.app.recovery_coverage_mark().unwrap();
    account
        .app
        .stage_recovery_slice(
            &storage_sqlite::RecoveryStagedSlice {
                route: &route,
                relay: RELAY,
                events: &deliveries,
                fetched_bytes: 0,
                covered: &[storage_sqlite::RecoveryCoverageRange {
                    since_seconds: now - 10,
                    until_seconds: now - 10,
                }],
                proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                mark,
            },
            now,
        )
        .unwrap();

    let admitted_order: AdmittedOrder = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::new(EpochAdvancingHost {
        inner,
        target_group: target_group.clone(),
        trigger_event_id: newer_id.clone(),
        new_epoch: 2,
        admitted_order: admitted_order.clone(),
    });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(matches!(end, CatchUpEnd::StillBehind));
    assert!(
        admitted_order.lock().unwrap().is_empty(),
        "stranded group with two unreachable relays must NOT admit newer staged input ahead of older owed history"
    );
    let still_staged = account
        .app
        .staged_recovery_events(std::slice::from_ref(&route), now, 10)
        .unwrap();
    assert_eq!(
        still_staged.events.len(),
        1,
        "newer staged event must remain safely in staging"
    );
}

/// Regression for #2283 review (slow-but-healthy relay frontier ordering):
/// when Relay A is slow (`2 s` latency on a `5 s` budget) and holds an OLDER
/// unique event while fast Relay B holds a NEWER commit, cutting Relay A at the
/// sibling-fairness sub-deadline (`1.75 s`) must NOT drop Relay A from the
/// frontier; after fast Relay B answers, Relay A gets the remaining budget,
/// finishes cleanly, and both events admit strictly oldest-first (`CaughtUp`).
#[tokio::test(start_paused = true)]
async fn catch_up_group_retries_slow_cut_relay_with_remaining_budget_and_admits_oldest_first() {
    const RELAY_B: &str = "wss://b.example";
    let (account, clock, now, route) = epoch_group();
    let target_group = vec![0x0au8];
    let policy = test_policy();
    account.goal(&route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();

    // Relay A (sorted first, slow 2s > 1.75s sub-deadline) holds older unique
    // message at `now - 40`; Relay B (fast) holds newer commit at `now - 20`.
    let older_unique = every([1u8; 32], now - 40, now - 39, 1).pop().unwrap();
    let newer_commit = every([1u8; 32], now - 20, now - 19, 1).pop().unwrap();
    let older_id = older_unique.id.as_bytes().to_vec();
    let newer_id = newer_commit.id.as_bytes().to_vec();
    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![older_unique])
        .with_latency(Duration::from_secs(2))
        .build();
    let relay_b = ModelRelay::new(RELAY_B, caps(500, false))
        .with_events(vec![newer_commit])
        .build();
    let mut owned = epoch_route(&route, &[RELAY, RELAY_B], 0x0a);
    owned.local_epoch = Some(1);
    let inner = TestHost::new(&account, &clock, vec![owned], &[&relay_a, &relay_b]);
    let admitted_order: AdmittedOrder = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::new(EpochAdvancingHost {
        inner,
        target_group: target_group.clone(),
        trigger_event_id: newer_id.clone(),
        new_epoch: 2,
        admitted_order: admitted_order.clone(),
    });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(
        matches!(end, CatchUpEnd::CaughtUp { .. }),
        "slow-but-healthy Relay A must receive remaining budget after Relay B answers"
    );
    assert_eq!(
        admitted_order.lock().unwrap().as_slice(),
        &[(now - 40, older_id), (now - 20, newer_id)],
        "older unique event from slow Relay A must admit BEFORE newer commit from fast Relay B"
    );
}

/// Catch-up cuts a relay's turn while its events are still arriving, on a
/// request for one second that cannot get narrower (mdk#5118): what came is
/// kept, the sibling gets its turn, and the relay is asked again within the
/// parent deadline without a strike. Cut there too, it still has none.
#[tokio::test(start_paused = true)]
async fn catch_up_group_retries_a_relay_cut_mid_reply_and_adds_no_strike() {
    const RELAY_B: &str = "wss://b.example";
    for recovers in [true, false] {
        let (account, clock, now, route) = epoch_group();
        let target_group = vec![0x0au8];
        let policy = test_policy();
        account.goal(&route, now - 300);
        account
            .app
            .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
                group_id_hex: hex::encode(&target_group),
                stalled_epoch: 1,
            }])
            .unwrap();
        // A strike each long before, A's first so its turn comes first, and a
        // width of one second.
        for (relay, at) in [(RELAY, now - 2 * HOUR), (RELAY_B, now - HOUR)] {
            record_attempt(
                &account.app,
                &route,
                relay,
                Outcome::NoProgress,
                &policy.unit,
                at,
            );
        }
        account
            .app
            .record_recovery_unit_slicing(&route, RELAY, 1, None)
            .unwrap();
        let events = every([1u8; 32], now - 300, now - 19, 1);
        let commit_id = events.last().unwrap().id.as_bytes().to_vec();
        let relay_a = ModelRelay::new(RELAY, caps(500, false))
            .with_events(events)
            .sending_when_cut()
            .build();
        relay_a.gate.hold_from(0);
        let relay_b = ModelRelay::new(RELAY_B, caps(500, false)).build();
        let mut owned = epoch_route(&route, &[RELAY, RELAY_B], 0x0a);
        owned.local_epoch = Some(1);
        let inner = TestHost::new(&account, &clock, vec![owned], &[&relay_a, &relay_b]);
        let admitted: AdmittedOrder = Arc::default();
        let host = Arc::new(EpochAdvancingHost {
            inner,
            target_group: target_group.clone(),
            trigger_event_id: commit_id,
            new_epoch: 2,
            admitted_order: admitted.clone(),
        });
        let (mut owner, _) = RecoveryRunner::new(
            Arc::clone(&host),
            policy,
            crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(
            ),
        );

        // Half of 14 s, less the settle reserve, is a turn of 6.25 s: a whole
        // wait, and under what a request may take in all.
        let bound = PassBound::within(Duration::from_secs(14));
        let catch_up = async {
            let mut request = CatchUpRequest {
                group_id: target_group.clone(),
                start_epoch: 1,
                reopen_gap: true,
                exhausted_units: BTreeSet::new(),
                cut_units: BTreeSet::new(),
            };
            // Resumed after admitting what came, as the session does.
            loop {
                match owner.catch_up_group_pass(request, &bound).await {
                    CatchUpEnd::NeedsSettle {
                        exhausted_units,
                        cut_units,
                    } => {
                        request = CatchUpRequest {
                            group_id: target_group.clone(),
                            start_epoch: 1,
                            reopen_gap: false,
                            exhausted_units,
                            cut_units,
                        };
                    }
                    end => break end,
                }
            }
        };
        let (end, (cut, retried)) = tokio::join!(catch_up, async {
            tokio::time::sleep(Duration::from_secs(8)).await;
            let kept = account.staged_events(&route) + admitted.lock().unwrap().len() as u64;
            let strikes = account.unit(&route, RELAY).no_progress;
            if recovers {
                relay_a.gate.open();
            }
            ((kept, relay_b.requests() > 0, relay_a.requests()), strikes)
        });
        assert_eq!(cut, (1, true, 2), "kept, then the sibling, then a retry");
        assert_eq!(retried, 1, "its turn's end is no strike");
        let asked = relay_a.queries();
        assert_eq!(asked[0].since, asked[0].until);
        assert_eq!(
            (asked[1].since, asked[1].until),
            (asked[0].since, asked[0].until)
        );
        if recovers {
            assert!(matches!(end, CatchUpEnd::CaughtUp { .. }));
        } else {
            assert!(matches!(end, CatchUpEnd::TimedOut));
            assert_eq!(relay_a.requests(), 2);
            assert_eq!(account.unit(&route, RELAY).no_progress, 1);
        }
    }
}

/// Regression for #5128 item 1: when a slow healthy first relay is cut by the
/// sibling-fairness sub-bound and the final untried sibling is hung and
/// already under cooldown, the hung cooling sibling must NOT receive the
/// entire remaining budget and starve the cut healthy relay's retry.
#[tokio::test(start_paused = true)]
async fn catch_up_group_retries_cut_healthy_relay_when_final_cooling_sibling_hangs() {
    const RELAY_B: &str = "wss://b.example";
    let (account, clock, now, route) = epoch_group();
    let target_group = vec![0x0au8];
    let policy = test_policy();
    account.goal(&route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();

    // Put Relay B into active durable cooldown so it sorts behind healthy
    // Relay A and is off the ordinary admission frontier while hanging on
    // sweeps.
    for step in 0..policy.unit.cooldown_after_unreachable {
        let at = now - 20 + u64::from(step);
        account
            .app
            .begin_recovery_unit_attempt(&route, RELAY_B, None, at)
            .unwrap();
        account
            .app
            .settle_recovery_unit(&route, RELAY_B, Outcome::Unreachable, &policy.unit, at)
            .unwrap();
    }

    // Relay A (healthy, slow 2s > 1.75s initial sub-deadline on a 5s budget)
    // holds the missing Commit; Relay B (cooling) hangs past the whole budget.
    let missing_commit = every([1u8; 32], now - 20, now - 19, 1).pop().unwrap();
    let commit_id = missing_commit.id.as_bytes().to_vec();
    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![missing_commit])
        .with_latency(Duration::from_secs(2))
        .build();
    let relay_b = ModelRelay::new(RELAY_B, caps(500, false))
        .with_latency(Duration::from_secs(60))
        .build();
    let mut owned = epoch_route(&route, &[RELAY, RELAY_B], 0x0a);
    owned.local_epoch = Some(1);
    let inner = TestHost::new(&account, &clock, vec![owned], &[&relay_a, &relay_b]);
    let admitted_order: AdmittedOrder = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::new(EpochAdvancingHost {
        inner,
        target_group: target_group.clone(),
        trigger_event_id: commit_id.clone(),
        new_epoch: 2,
        admitted_order: admitted_order.clone(),
    });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(
        matches!(end, CatchUpEnd::CaughtUp { .. }),
        "cut healthy Relay A must be retried instead of letting hung cooling Relay B consume the remaining budget"
    );
    assert_eq!(
        admitted_order.lock().unwrap().as_slice(),
        &[(now - 20, commit_id)],
        "missing commit from slow healthy Relay A must be admitted"
    );
}

/// Regression for #5128 item 4: on a continued in-progress visit, a standing
/// live tail predating the visit floor must not hide a relay whose durable
/// coverage already covered `[visit_floor, visit_until]` from catch-up's
/// repair-bounded refresh decision.
#[tokio::test(start_paused = true)]
async fn catch_up_group_refreshes_in_progress_visit_despite_older_standing_live_tail() {
    let (account, clock, now, route) = epoch_group();
    let target_group = vec![0x0au8];
    let policy = test_policy();
    let visit_floor = now - 300;
    let visit_until = now - 20;
    let commit_ts = now - 30;
    account.goal(&route, visit_floor);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    let gap = account
        .app
        .recovery_epoch_gap(&target_group)
        .unwrap()
        .unwrap();
    const RELAY_B: &str = "wss://b.example";
    let relays = [RELAY.to_owned(), RELAY_B.to_owned()];
    assert!(
        account
            .app
            .begin_recovery_epoch_gap_retry_scoped(
                gap.ticket,
                &[RecoveryEpochGapScope {
                    route: &route,
                    since_seconds: visit_floor,
                    relays: &relays,
                }],
                visit_until,
            )
            .unwrap()
    );
    // Healthy RELAY already covered `[visit_floor, visit_until]`, while RELAY_B
    // stalled into cooldown (off the admission frontier).
    record_boundary(
        &account.app,
        &route,
        RELAY,
        visit_floor,
        visit_until,
        visit_until,
    );
    for step in 0..policy.unit.cooldown_after_unreachable {
        let at = visit_until + u64::from(step);
        account
            .app
            .begin_recovery_unit_attempt(&route, RELAY_B, None, at)
            .unwrap();
        account
            .app
            .settle_recovery_unit(&route, RELAY_B, Outcome::Unreachable, &policy.unit, at)
            .unwrap();
    }

    let missing_commit = every([1u8; 32], commit_ts, commit_ts + 1, 1).pop().unwrap();
    let trigger_id = missing_commit.id.as_bytes().to_vec();
    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![missing_commit])
        .build();
    let relay_b = ModelRelay::new(RELAY_B, caps(500, false))
        .unreachable()
        .build();
    let mut owned = epoch_route(&route, &[RELAY, RELAY_B], 0x0a);
    owned.local_epoch = Some(1);
    let inner = TestHost::new(&account, &clock, vec![owned], &[&relay_a, &relay_b]);
    // Standing live tail predates `visit_floor`: live-tail ceiling is
    // `visit_floor - 101 < visit_floor`, which produces an empty range if
    // checked under `OwedBound::Live` instead of `OwedBound::Repair`.
    inner.tails.stand(&route, RELAY, visit_floor - 100);
    let admitted_order: AdmittedOrder = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::new(EpochAdvancingHost {
        inner,
        target_group: target_group.clone(),
        trigger_event_id: trigger_id.clone(),
        new_epoch: 2,
        admitted_order: admitted_order.clone(),
    });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(
        matches!(end, CatchUpEnd::CaughtUp { .. }),
        "older standing live tail must not suppress continued-visit refresh under repair bound"
    );
    assert!(
        admitted_order
            .lock()
            .unwrap()
            .iter()
            .any(|(ts, id)| *ts == commit_ts && id == &trigger_id),
        "late-arriving commit inside standing live tail must be fetched and admitted"
    );
}

/// Regression for #5128 item 4 follow-up: when a standing live subscription
/// starts INSIDE the continued visit window (`visit_floor < live_start <
/// visit_until`), the relay already covered only `[visit_floor, live_start - 1]`
/// (never past `live_start`). Continued-visit refresh must keep that live-tail
/// ceiling rather than demanding coverage past `live_start` up to `visit_until`.
#[tokio::test(start_paused = true)]
async fn catch_up_group_refreshes_in_progress_visit_with_live_tail_starting_inside_window() {
    const RELAY_B: &str = "wss://relay-b.example";
    let (account, clock, now) = timed_account();
    let target_group = vec![0x0au8];
    let route = TransportReconciliationRoute::Group([1u8; 32]);
    let visit_floor = now - 600;
    let visit_until = now - 10;
    let live_start = visit_floor + 200;
    let live_ceiling = live_start - 1;
    let commit_ts = visit_floor + 120;
    let policy = RecoveryRunnerPolicy::default();

    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    let gap = account
        .app
        .recovery_epoch_gap(&target_group)
        .unwrap()
        .expect("epoch gap armed");
    assert!(
        account
            .app
            .begin_recovery_epoch_gap_retry_scoped(
                gap.ticket,
                &[RecoveryEpochGapScope {
                    route: &route,
                    since_seconds: visit_floor,
                    relays: &[RELAY.to_owned(), RELAY_B.to_owned()],
                }],
                visit_until,
            )
            .unwrap()
    );
    // Healthy RELAY covered `[visit_floor, live_ceiling]` (stopping at the
    // live subscription start inside the visit window), while RELAY_B stalled
    // into cooldown.
    record_boundary(
        &account.app,
        &route,
        RELAY,
        visit_floor,
        live_ceiling,
        visit_until,
    );
    for step in 0..policy.unit.cooldown_after_unreachable {
        let at = visit_until + u64::from(step);
        account
            .app
            .begin_recovery_unit_attempt(&route, RELAY_B, None, at)
            .unwrap();
        account
            .app
            .settle_recovery_unit(&route, RELAY_B, Outcome::Unreachable, &policy.unit, at)
            .unwrap();
    }

    let missing_commit = every([1u8; 32], commit_ts, commit_ts + 1, 1).pop().unwrap();
    let trigger_id = missing_commit.id.as_bytes().to_vec();
    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![missing_commit])
        .build();
    let relay_b = ModelRelay::new(RELAY_B, caps(500, false))
        .unreachable()
        .build();
    let mut owned = epoch_route(&route, &[RELAY, RELAY_B], 0x0a);
    owned.local_epoch = Some(1);
    let inner = TestHost::new(&account, &clock, vec![owned], &[&relay_a, &relay_b]);
    // Standing live tail starts inside the visit window at `live_start`.
    inner.tails.stand(&route, RELAY, live_start);
    let admitted_order: AdmittedOrder = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::new(EpochAdvancingHost {
        inner,
        target_group: target_group.clone(),
        trigger_event_id: trigger_id.clone(),
        new_epoch: 2,
        admitted_order: admitted_order.clone(),
    });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(
        matches!(end, CatchUpEnd::CaughtUp { .. }),
        "live subscription starting inside the visit window must not prevent refreshing the finished relay"
    );
    assert!(
        admitted_order
            .lock()
            .unwrap()
            .iter()
            .any(|(ts, id)| *ts == commit_ts && id == &trigger_id),
        "late-arriving commit before the in-window live tail start must be fetched and admitted"
    );
}

/// Regression for #5128 item 4 follow-up: a retained prior route whose
/// `goal_until` precedes `visit_until_seconds` can never have coverage past
/// `goal_until`. Continued-visit refresh must cap the repair ceiling by
/// `route.goal_until` so the retained prior route is reopened cleanly.
#[tokio::test(start_paused = true)]
async fn catch_up_group_refreshes_retained_prior_route_capped_by_goal_until() {
    const RELAY_B: &str = "wss://relay-b.example";
    let (account, clock, now) = timed_account();
    let target_group = vec![0x0au8];
    let route = TransportReconciliationRoute::Group([2u8; 32]);
    let visit_floor = now - 600;
    let goal_until = now - 250;
    let visit_until = now - 10;
    let commit_ts = visit_floor + 120;
    let policy = RecoveryRunnerPolicy::default();

    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    let gap = account
        .app
        .recovery_epoch_gap(&target_group)
        .unwrap()
        .expect("epoch gap armed");
    assert!(
        account
            .app
            .begin_recovery_epoch_gap_retry_scoped(
                gap.ticket,
                &[RecoveryEpochGapScope {
                    route: &route,
                    since_seconds: visit_floor,
                    relays: &[RELAY.to_owned(), RELAY_B.to_owned()],
                }],
                visit_until,
            )
            .unwrap()
    );
    // Healthy RELAY covered `[visit_floor, goal_until]` (the retained prior
    // route's entire goal range, stopping before `visit_until`), while RELAY_B
    // stalled into cooldown.
    record_boundary(
        &account.app,
        &route,
        RELAY,
        visit_floor,
        goal_until,
        visit_until,
    );
    for step in 0..policy.unit.cooldown_after_unreachable {
        let at = visit_until + u64::from(step);
        account
            .app
            .begin_recovery_unit_attempt(&route, RELAY_B, None, at)
            .unwrap();
        account
            .app
            .settle_recovery_unit(&route, RELAY_B, Outcome::Unreachable, &policy.unit, at)
            .unwrap();
    }

    let missing_commit = every([2u8; 32], commit_ts, commit_ts + 1, 1).pop().unwrap();
    let trigger_id = missing_commit.id.as_bytes().to_vec();
    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![missing_commit])
        .build();
    let relay_b = ModelRelay::new(RELAY_B, caps(500, false))
        .unreachable()
        .build();
    let mut owned = epoch_route(&route, &[RELAY, RELAY_B], 0x0a);
    owned.local_epoch = Some(1);
    owned.goal_until = Some(goal_until);
    let inner = TestHost::new(&account, &clock, vec![owned], &[&relay_a, &relay_b]);
    // Standing live tail predates `visit_floor` so the repair-ceiling branch
    // runs and must respect `owned.goal_until`.
    inner.tails.stand(&route, RELAY, visit_floor - 100);
    let admitted_order: AdmittedOrder = Arc::new(Mutex::new(Vec::new()));
    let host = Arc::new(EpochAdvancingHost {
        inner,
        target_group: target_group.clone(),
        trigger_event_id: trigger_id.clone(),
        new_epoch: 2,
        admitted_order: admitted_order.clone(),
    });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(
        matches!(end, CatchUpEnd::CaughtUp { .. }),
        "retained prior route capped by goal_until must still reopen on continued visit"
    );
    assert!(
        admitted_order
            .lock()
            .unwrap()
            .iter()
            .any(|(ts, id)| *ts == commit_ts && id == &trigger_id),
        "late-arriving commit inside retained route goal_until must be fetched and admitted"
    );
}

/// Regression for #5128 item 6: an ingest error whose event remains staged
/// must advance the per-group failure count once (first retry delay), not
/// twice across batch settlement and the targeted catch-up failure branch.
#[tokio::test(start_paused = true)]
async fn catch_up_group_retained_ingest_failure_advances_group_hold_once() {
    struct FailingIngestHost {
        inner: Arc<TestHost>,
    }

    #[async_trait]
    impl RunnerHost for FailingIngestHost {
        async fn turn<T, F>(&self, turn: F) -> Option<T>
        where
            F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
            T: Send + 'static,
        {
            self.inner.turn(turn).await
        }

        async fn scoped_turn<T, F>(
            &self,
            routes: BTreeSet<TransportReconciliationRoute>,
            turn: F,
        ) -> Option<T>
        where
            F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
            T: Send + 'static,
        {
            self.inner.scoped_turn(routes, turn).await
        }

        async fn debt_turn<T, F>(
            &self,
            paused: Option<tokio::sync::watch::Receiver<bool>>,
            turn: F,
        ) -> Option<StorageResult<T>>
        where
            F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T>
                + Send
                + 'static,
            T: Send + 'static,
        {
            self.inner.debt_turn(paused, turn).await
        }

        async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
        where
            F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T>
                + Send
                + 'static,
            T: Send + 'static,
        {
            self.inner.begin_turn(turn).await
        }

        async fn relay_caps(&self, relay: &str) -> Option<RelayCaps> {
            self.inner.relay_caps(relay).await
        }

        fn sweep_relay(
            &self,
            relay: &str,
            caps: Option<RelayCaps>,
            request_timeout: Duration,
        ) -> Option<Box<dyn SweepRelay>> {
            self.inner.sweep_relay(relay, caps, request_timeout)
        }

        fn compare_relay(
            &self,
            relay: &str,
            caps: RelayCaps,
            request_timeout: Duration,
        ) -> Option<Box<dyn CompareRelay>> {
            self.inner.compare_relay(relay, caps, request_timeout)
        }

        async fn deliveries(&self, relay: &str, event: Event) -> Option<Vec<TransportDelivery>> {
            self.inner.deliveries(relay, event).await
        }

        async fn admit_staged(
            &self,
            deliveries: Vec<TransportDelivery>,
            _scope_group: Option<cgka_traits::GroupId>,
        ) -> Option<Vec<Result<Admitted, &'static str>>> {
            Some(vec![Err("target_ingest_failed"); deliveries.len()])
        }

        fn now_seconds(&self) -> u64 {
            self.inner.now_seconds()
        }

        fn surveyed(&self, catching_up: Arc<BTreeSet<TransportReconciliationRoute>>) {
            self.inner.surveyed(catching_up);
        }
    }

    let (account, clock, now) = timed_account();
    let target_group = vec![0x0au8];
    let target_route = group(0x0a);
    let policy = test_policy();
    account.goal(&target_route, now - 300);
    account
        .app
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(&target_group),
            stalled_epoch: 1,
        }])
        .unwrap();
    let event = every([0x0a; 32], now - 20, now - 19, 1).pop().unwrap();
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![event])
        .build();
    let mut owned_target = epoch_route(&target_route, &[RELAY], 0x0a);
    owned_target.local_epoch = Some(1);
    let inner = TestHost::new(&account, &clock, vec![owned_target.clone()], &[&relay]);
    let host = Arc::new(FailingIngestHost { inner });
    let (mut owner, _) = RecoveryRunner::new(
        Arc::clone(&host),
        policy,
        crate::runtime::account_worker::recovery_credits::private_recovery_credit_pool_for_test(),
    );

    let end = owner
        .catch_up_group(&target_group, 1, &PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(matches!(end, CatchUpEnd::StillBehind));

    let Ok(drained) = owner.admit(None).await else {
        panic!("background admit must run");
    };
    assert!(drained.stalled.holds(&owned_target));
    let expected_first_due = now + policy.local_failure_backoff_seconds(1);
    assert_eq!(
        drained.due,
        Some(expected_first_due),
        "single failed retained ingest must use first-failure backoff (1x), not double-counted (2x)"
    );
}

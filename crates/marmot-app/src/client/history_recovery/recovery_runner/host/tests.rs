//! The runner host over a real account: a directly owned client's in-place
//! pass, a spawned runner's stop, a repair caller's cancel and deadline, and
//! the chokepoints that wake the account's runner.

use cgka_traits::engine::GroupEvent;
use cgka_traits::storage::MessageStorage;
use futures::future::BoxFuture;
use nostr_sdk::local_relay::{LocalRelay, QueryPolicy, QueryPolicyResult};
use nostr_sdk::prelude::Filter;
use std::sync::Arc;
use std::time::Duration;
use storage_sqlite::{
    RecoveryCause, RecoveryCoverageProof, RecoveryCoverageSlice, RecoveryUnitOutcome,
    SqliteAppStorage, StoredEpochBackfillIntent, TransportReconciliationRoute,
};
use tokio::sync::watch;

use super::super::RecoveryRunner;
use super::super::open_attempts::AttemptKind;
use super::super::{PassBound, RecoveryRunnerPolicy, RepairEnd, RunnerHost, UnitKey};
use super::{
    AccountRunner, AccountRunnerHost, RunnerSeat, RunnerTurn, SpawnedRunner, serve_repair,
};
use crate::client::AppClient;
use crate::client::audit_recovery::recorded_v5_rows;
use crate::client::history_recovery::history_notices::park_recovery_for_test;
use crate::client::history_recovery::recovery_coverage::scenario_tests::{
    Fixture, clear_coverage_goals, fault_connection, fixture,
};
use crate::unix_now_seconds;

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

/// One account on a real relay, its client opened directly.
async fn direct_client() -> (tempfile::TempDir, LocalRelay, crate::MarmotApp, AppClient) {
    let relay = published_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let (dir, app, client) = direct_client_on(url).await;
    (dir, relay, app, client)
}

async fn direct_client_on(url: String) -> (tempfile::TempDir, crate::MarmotApp, AppClient) {
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let client = app.client("alice").await.unwrap();
    (dir, app, client)
}

/// Holds every bounded history request (a sweep's slice carries `until`, a
/// live REQ does not) until released, and says when one arrives.
#[derive(Clone, Debug, Default)]
struct HeldSweeps {
    reached: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl QueryPolicy for HeldSweeps {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        Box::pin(async move {
            if query.until.is_some() && query.ids.is_none() {
                let released = self.release.notified();
                tokio::pin!(released);
                released.as_mut().enable();
                self.reached.notify_one();
                released.await;
            }
            QueryPolicyResult::Accept
        })
    }
}

fn group_routes(client: &AppClient) -> Vec<TransportReconciliationRoute> {
    client
        .recovery_runner_routes()
        .into_iter()
        .map(|route| route.route)
        .filter(|route| matches!(route, TransportReconciliationRoute::Group(_)))
        .collect()
}

/// The inbox owes nothing on its relays, so only the groups' debt runs.
fn cover_inbox(client: &AppClient, storage: &SqliteAppStorage) {
    let now = unix_now_seconds();
    for route in client
        .recovery_runner_routes()
        .into_iter()
        .filter(|route| route.route == TransportReconciliationRoute::Inbox)
    {
        for relay in route.required.iter().chain(&route.best_effort) {
            storage
                .record_recovery_coverage(
                    &[RecoveryCoverageSlice {
                        route: &route.route,
                        relay,
                        since_seconds: 0,
                        until_seconds: now + DAY,
                        proof: RecoveryCoverageProof::Comparison,
                    }],
                    now + DAY,
                )
                .unwrap();
        }
    }
}

fn passes(client: &AppClient) -> u32 {
    match &client.history_recovery.state.recovery_runner {
        RunnerSeat::InPlace(seat) => seat.as_ref().as_ref().map_or(0, |seat| seat.passes),
        RunnerSeat::Absent => 0,
    }
}

/// A refusing inbox relay's park raises no notice and needs no dismissal
/// (mdk#3308). It survives a file-backed reopen with its probe time, the
/// probe that falls due recovers the unit quietly once the relay answers, and
/// fresh loss refused again parks quietly under a new revision, which a
/// replay of the same loss evidence leaves as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_inbox_park_stays_quiet_across_recovery_and_reopen() {
    use storage_sqlite::{CopyFloorReason, RecoveryLossCause, RecoveryUnitState};

    let relay = published_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let endpoint = transport_nostr::canonical_relay(&url);
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let config = crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let app = crate::MarmotApp::with_relay_and_config(dir.path(), &url, config.clone())
        .with_unvouched_relay_replies_for_test();
    let policy = RecoveryRunnerPolicy::default().unit;
    let now = unix_now_seconds();
    let route = TransportReconciliationRoute::Inbox;
    let floor = now - DAY;
    let storage = app.account_storage("alice").unwrap().app_storage();
    storage
        .widen_recovery_coverage_goals(std::slice::from_ref(&route), floor, CopyFloorReason::Clamp)
        .unwrap();
    // An hour ago the relay refused, so the unit's first probe is due now.
    storage
        .begin_recovery_unit_attempt(&route, &endpoint, None, now - HOUR)
        .unwrap();
    let parked = storage
        .settle_recovery_unit(
            &route,
            &endpoint,
            RecoveryUnitOutcome::Refused,
            &policy,
            now - HOUR,
        )
        .unwrap();
    assert!(matches!(parked.state, RecoveryUnitState::Broken(_)));
    assert_eq!(parked.next_attempt_at_seconds, now);

    let client = crate::tests::client_on_app_relay_plane(&app, "alice").await;
    assert!(client.history_notices().unwrap().is_empty());
    drop(client);
    app.inner.relay_plane.shutdown().await;
    app.close_storage().unwrap();
    drop(storage);
    drop(app);

    let app = crate::MarmotApp::with_relay_and_config(dir.path(), &url, config)
        .with_unvouched_relay_replies_for_test();
    let mut client = crate::tests::client_on_app_relay_plane(&app, "alice").await;
    let storage = app.account_storage("alice").unwrap().app_storage();
    let reopened = storage.recovery_unit(&route, &endpoint).unwrap().unwrap();
    assert_eq!(reopened.park, parked.park, "the park survives the reopen");
    assert_eq!(
        reopened.next_attempt_at_seconds,
        parked.next_attempt_at_seconds
    );
    assert!(client.history_notices().unwrap().is_empty());

    // The probe is due: the relay answers it, and the unit is active again.
    client.run_recovery_runner_pass().await.unwrap();
    let recovered = storage.recovery_unit(&route, &endpoint).unwrap().unwrap();
    assert_eq!(recovered.state, RecoveryUnitState::Active);
    assert!(recovered.park.is_none());
    assert!(client.history_notices().unwrap().is_empty());

    // Fresh loss, refused again, parks under a new revision, still quietly.
    let loss_floor = floor + HOUR;
    let loss_at = unix_now_seconds();
    let loss = || {
        storage
            .record_account_recovery_loss_routed(
                "alice",
                RecoveryLossCause::Queue,
                41,
                1,
                loss_at,
                Some(loss_floor),
                Some(&[(route.clone(), loss_floor)]),
            )
            .unwrap();
    };
    loss();
    client.synchronize_recovery_loss(&storage).unwrap();
    let now = unix_now_seconds();
    assert_eq!(
        storage.recovery_unit_debt(&route, &endpoint, now).unwrap()[0].since_seconds,
        loss_floor,
        "fresh loss reopens the history the relay proved"
    );
    storage
        .begin_recovery_unit_attempt(&route, &endpoint, None, now)
        .unwrap();
    let reparked = storage
        .settle_recovery_unit(
            &route,
            &endpoint,
            RecoveryUnitOutcome::Refused,
            &policy,
            now,
        )
        .unwrap();
    let revision = |unit: &storage_sqlite::RecoveryUnit| unit.park.map(|park| park.revision);
    assert!(revision(&reparked) > revision(&parked));
    assert_eq!(reparked.next_attempt_at_seconds, now + HOUR);
    assert!(client.history_notices().unwrap().is_empty());

    // The same loss evidence again changes nothing.
    let spans = storage.recovery_unit_spans(&route, &endpoint).unwrap();
    loss();
    client.synchronize_recovery_loss(&storage).unwrap();
    assert_eq!(
        storage.recovery_unit_spans(&route, &endpoint).unwrap(),
        spans
    );
    let unit = storage.recovery_unit(&route, &endpoint).unwrap().unwrap();
    assert_eq!(revision(&unit), revision(&reparked));
    assert!(!unit.probe, "unchanged evidence earns no probe");
    assert!(client.history_notices().unwrap().is_empty());

    drop(client);
    app.inner.relay_plane.shutdown().await;
    app.close_storage().unwrap();
}

/// A subscriber to the account's runner wake, with what it has seen marked.
fn wake(client: &AppClient) -> watch::Receiver<u64> {
    let mut wake = client.routing.recovery_runner_wake().subscribe();
    wake.borrow_and_update();
    wake
}

fn woken(wake: &mut watch::Receiver<u64>) -> bool {
    let changed = wake.has_changed().unwrap();
    wake.borrow_and_update();
    changed
}

/// Read through the real account host's debt turn, then publish the production
/// survey to the same status watch the runner uses. No relay work is scripted.
async fn restart_goal_survey(client: &mut AppClient) -> super::super::select::Survey {
    let counts = client.recovery_runner_live_counts().await.counts;
    let AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();
    let surveyed = tokio::spawn(async move {
        let result = host
            .debt_turn(move |turn, _admission| {
                let turn = super::super::DebtTurn {
                    live_counts: &counts,
                    ..*turn
                };
                let mut admission = super::super::Admission::new(&turn);
                assert!(
                    admission.live_fences().unwrap().is_empty(),
                    "restart debt and an empty live count never fence"
                );
                let given_up = admission.given_up_groups()?;
                super::super::select::survey(
                    &turn,
                    &RecoveryRunnerPolicy::default(),
                    &super::super::admission::Stalled::default(),
                    &mut admission,
                    &given_up,
                    None,
                )
            })
            .await
            .expect("the debt turn was served")
            .expect("route preparation and survey succeeded");
        host.surveyed(result.catching_up.clone());
        result
    });
    turns.recv().await.unwrap().serve(client).await;
    surveyed.await.unwrap()
}

/// One real debt turn on `client`: the fences it answers, as release points.
async fn debt_turn_fences(client: &mut AppClient) -> Vec<u64> {
    let AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();
    let fenced = tokio::spawn(async move {
        host.debt_turn(|_turn, admission| admission.live_fences())
            .await
            .expect("the debt turn was served")
            .expect("the fences were read")
    });
    turns.recv().await.unwrap().serve(client).await;
    let fences = fenced.await.unwrap();
    fences
        .into_iter()
        .map(|fence| fence.release_before)
        .collect()
}

/// The runner's debt turns age the ledger out of the retention window, as
/// grant settlement did before the runner owned debt: a capture its relay
/// never answered, older than the window, joins its route's parked remainder
/// and fences nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_debt_turn_parks_a_capture_older_than_the_retention_window() {
    let (mut fixture, route, aged) = aged_capture().await;

    assert_eq!(
        debt_turn_fences(&mut fixture.client).await,
        Vec::<u64>::new()
    );
    only_the_aged_capture_parked(&fixture, &route, aged);
}

/// Per-lane `begin_turn` skips account-level housekeeping (such as retention
/// pruning) while still refreshing live-frame fences after a successful turn so
/// NIP-11 caps changes that rearm broken units OR clear `saturated_second` on
/// active units immediately restore live fences before yielding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_begin_turn_skips_housekeeping_while_refreshing_live_fences() {
    // Part 1: `begin_turn` exposes current routes while skipping retention
    // pruning housekeeping; a full `debt_turn` then prunes and releases fences.
    {
        let (mut fixture, route, aged) = aged_capture().await;
        let AccountRunner {
            runner, mut turns, ..
        } = fixture.client.build_recovery_runner().await;
        let host = runner.host.clone();
        let route_check = route.clone();
        let begun = tokio::spawn(async move {
            host.begin_turn(move |turn, _admission| {
                Ok(turn.routes.iter().any(|entry| entry.route == route_check))
            })
            .await
            .expect("begin_turn was served")
            .expect("begin_turn succeeded")
        });
        turns.recv().await.unwrap().serve(&mut fixture.client).await;
        assert!(
            begun.await.unwrap(),
            "begin_turn must expose current routes"
        );
        assert!(
            fixture
                .storage
                .app_storage()
                .recovery_coverage_remainders()
                .unwrap()
                .is_empty(),
            "begin_turn must not run retention pruning housekeeping"
        );
        assert!(
            fixture
                .client
                .recovery_runner_live_counts()
                .await
                .held
                .contains(&route),
            "begin_turn must still push live fences for active persisted debt"
        );

        assert_eq!(
            debt_turn_fences(&mut fixture.client).await,
            Vec::<u64>::new()
        );
        only_the_aged_capture_parked(&fixture, &route, aged);
        assert!(
            fixture
                .client
                .recovery_runner_live_counts()
                .await
                .held
                .is_empty(),
            "debt_turn must clear live fences after housekeeping prunes the aged capture"
        );
    }

    // Part 2: drive real `select::begin_batch` inside `begin_turn` with changed
    // NIP-11 caps on an active saturated unit (zero broken units). Clearing
    // `saturated_second` puts the unit back on the group's frontier and
    // `begin_turn` must immediately re-arm the live fence.
    {
        use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;
        let mut fixture = fixture_on(
            vec!["wss://a.example".into()],
            None,
            Some(Duration::from_secs(120)),
        )
        .await;
        let ledger = fixture.storage.app_storage();
        let route = group_routes(&fixture.client).pop().unwrap();
        let relay = transport_nostr::canonical_relay("wss://a.example");
        // Settle initial route/copy housekeeping once before measuring the
        // unit's actual first owed second so the subsequent `debt_turn` does
        // not widen `goal_since` earlier than `saturated_second`.
        let _ = debt_turn_fences(&mut fixture.client).await;
        let now = unix_now_seconds();
        ledger
            .widen_recovery_coverage_goals(
                std::slice::from_ref(&route),
                now - 3600,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
        let first_owed = ledger
            .recovery_unit_debt(&route, &relay, now)
            .unwrap()
            .first()
            .expect("route has uncovered debt")
            .since_seconds;
        let owed = storage_sqlite::RecoveryCoverageRange {
            since_seconds: first_owed,
            until_seconds: now - 60,
        };
        ledger
            .set_recovery_unit_fences(&route, &relay, &[owed])
            .unwrap();
        let old_caps = storage_sqlite::RecoveryRelayCaps {
            max_limit: Some(100),
            negentropy: false,
        };
        ledger
            .record_recovery_relay_caps(&relay, Some(old_caps), now)
            .unwrap();
        let policy = RecoveryRunnerPolicy::default();
        ledger
            .begin_recovery_unit_attempt(&route, &relay, Some(old_caps), now)
            .unwrap();
        ledger
            .settle_recovery_unit_saturated(
                &route,
                &relay,
                storage_sqlite::RecoveryUnitOutcome::NoProgress,
                Some(owed.since_seconds),
                &policy.unit,
                now,
            )
            .unwrap();
        let before = ledger.recovery_unit(&route, &relay).unwrap().unwrap();
        assert_eq!(before.state, storage_sqlite::RecoveryUnitState::Active);
        assert_eq!(before.saturated_second, Some(owed.since_seconds));

        // While saturated at its first owed second, `debt_turn` releases the fence.
        assert_eq!(
            debt_turn_fences(&mut fixture.client).await,
            Vec::<u64>::new()
        );
        assert!(
            fixture
                .client
                .recovery_runner_live_counts()
                .await
                .held
                .is_empty(),
            "saturated unit must release its live fence before caps change"
        );

        // Drive real `select::begin_batch` inside `begin_turn` with updated
        // caps (`max_limit: 500`, zero broken units on the relay).
        let AccountRunner {
            runner, mut turns, ..
        } = fixture.client.build_recovery_runner().await;
        let host = runner.host.clone();
        let candidate = super::super::select::Candidate {
            key: super::super::UnitKey {
                route: route.clone(),
                relay: relay.clone(),
            },
            group_id: None,
            best_effort: false,
            fetch_until: Some(now),
            owed_seconds: owed.until_seconds - owed.since_seconds + 1,
            position: owed.since_seconds,
            first_until: owed.until_seconds,
            last_served_at: None,
            due_at: 0,
            route_demoted: false,
            route_due_at: 0,
            relay_unreachable_streak: 0,
            relay_cooldown: None,
            relay_observed_cap: None,
            blocked: false,
            recheck: false,
        };
        let new_caps = transport_nostr_adapter::sweep::RelayCaps {
            max_limit: Some(500),
            negentropy: false,
        };
        let begun = tokio::spawn(async move {
            host.begin_turn(move |turn, admission| {
                super::super::select::begin_batch(
                    turn,
                    admission,
                    &candidate,
                    &[],
                    Some(new_caps),
                    false,
                    &policy,
                    None,
                )
            })
            .await
            .expect("begin_turn was served")
            .expect("begin_batch succeeded")
        });
        turns.recv().await.unwrap().serve(&mut fixture.client).await;
        let _ = begun.await.unwrap();

        let after = ledger.recovery_unit(&route, &relay).unwrap().unwrap();
        assert_eq!(
            after.saturated_second, None,
            "updated NIP-11 caps must clear saturation on the active unit"
        );
        assert!(
            fixture
                .client
                .recovery_runner_live_counts()
                .await
                .held
                .contains(&route),
            "begin_turn must immediately restore the live fence when caps clear saturation"
        );
    }
}

/// A debt turn whose prune failed read no debt, so it is not a turn the
/// retry may prune behind: the retry prunes to the open's floor, and only the
/// aged capture parks, not the seconds the inbox's goal has slid by since the
/// open (mdk#3040).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_prune_leaves_its_retry_the_floor_it_read() {
    let (mut fixture, route, aged) = aged_capture().await;
    next_second().await;
    let faults = fault_connection(&fixture.client);
    faults
        .execute_batch(
            "CREATE TRIGGER fail_park BEFORE INSERT ON account_recovery_coverage_remainders
             BEGIN SELECT RAISE(FAIL, 'prune failed'); END;",
        )
        .unwrap();
    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();
    let failed = tokio::spawn(async move { host.debt_turn(|_, _| Ok(())).await });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    assert!(
        matches!(failed.await.unwrap(), Some(Err(_))),
        "the prune failed"
    );
    faults.execute_batch("DROP TRIGGER fail_park").unwrap();

    assert_eq!(
        debt_turn_fences(&mut fixture.client).await,
        Vec::<u64>::new()
    );
    only_the_aged_capture_parked(&fixture, &route, aged);
}

/// A fixture whose one group route owes a capture its relay never answered,
/// a month older than the retention window.
async fn aged_capture() -> (
    Fixture,
    TransportReconciliationRoute,
    storage_sqlite::RecoveryCoverageRange,
) {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;
    let fixture = fixture_on(
        vec!["wss://a.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    let ledger = fixture.storage.app_storage();
    let route = group_routes(&fixture.client).pop().unwrap();
    let relay = transport_nostr::canonical_relay("wss://a.example");
    let now = unix_now_seconds();
    let aged = storage_sqlite::RecoveryCoverageRange {
        since_seconds: now - 32 * DAY,
        until_seconds: now - 31 * DAY,
    };
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            aged.since_seconds,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    ledger
        .set_recovery_unit_fences(&route, &relay, &[aged])
        .unwrap();
    (fixture, route, aged)
}

/// Only the aged capture's route parked, from the capture up: the inbox's
/// goal the fixture's open seeded stays whole, whenever the debt turn came
/// after it (mdk#3040).
fn only_the_aged_capture_parked(
    fixture: &Fixture,
    route: &TransportReconciliationRoute,
    aged: storage_sqlite::RecoveryCoverageRange,
) {
    let remainders = fixture
        .storage
        .app_storage()
        .recovery_coverage_remainders()
        .unwrap();
    let [remainder] = remainders.as_slice() else {
        panic!("one parked remainder, not {}", remainders.len());
    };
    assert_eq!(&remainder.route, route);
    assert_eq!(remainder.range.since_seconds, aged.since_seconds);
    assert!(remainder.range.until_seconds >= aged.until_seconds);
}

/// A cursor-present reopen must owe a group added after cold start on each
/// relay. A quiet replay cannot erase that gap, and only proving both relays
/// clears the group's catching-up status (mdk#2862).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cursor_reopen_owes_each_relays_restart_gap_without_fencing() {
    for fail_open_write in [false, true] {
        cursor_reopen_owes_restart_gap(fail_open_write).await;
    }
}

async fn cursor_reopen_owes_restart_gap(fail_open_write: bool) {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::{
        fixture_on, reactivate_client,
    };
    let Fixture {
        client,
        storage,
        group,
        _dir,
        relay: _relay,
    } = fixture_on(
        vec!["wss://a.example".into(), "wss://b.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    clear_coverage_goals(&client);
    let app = client.app.clone();
    let ledger = storage.app_storage();
    let route = client
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
        .unwrap();
    assert_eq!(route.required.len(), 2);
    let now = unix_now_seconds();
    let last_proof = now - HOUR;
    for relay in &route.required {
        ledger
            .record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route.route,
                    relay,
                    since_seconds: now - 30 * DAY,
                    until_seconds: last_proof,
                    proof: RecoveryCoverageProof::Comparison,
                }],
                now,
            )
            .unwrap();
    }
    assert_eq!(ledger.recovery_coverage_goal(&route.route).unwrap(), None);
    assert!(client.state.last_transport_timestamp.is_some());
    assert!(
        app.inner
            .relay_plane
            .subscription_rebuild_since(app.load_state("alice").unwrap().last_transport_timestamp)
            .is_some(),
        "the persisted cursor must select the production incremental REQ path"
    );
    let faults = fail_open_write.then(|| fault_connection(&client));
    if let Some(faults) = &faults {
        faults
            .execute_batch(
                "CREATE TRIGGER fail_open_goal BEFORE INSERT ON account_recovery_coverage_goals
                 BEGIN SELECT RAISE(FAIL, 'open goal write failed'); END;",
            )
            .unwrap();
    }
    drop(client);

    // Open on the existing plane, without network maintenance: the goal must
    // exist before transport activation or any epoch-gap demand can supply it.
    let mut reopened = app
        .local_client_with_relay_plane("alice", &app.inner.relay_plane, None)
        .await
        .unwrap();
    assert!(reopened.state.last_transport_timestamp.is_some());
    let goal = ledger.recovery_coverage_goal(&route.route).unwrap();
    if let Some(faults) = faults {
        assert_eq!(goal, None, "the failed open write left no group goal");
        faults.execute_batch("DROP TRIGGER fail_open_goal").unwrap();
    } else {
        assert!(
            goal.is_some(),
            "account open must give a cursor-present group's route a goal"
        );
    }
    assert!(
        ledger
            .pending_recovery_demands()
            .unwrap()
            .iter()
            .all(|demand| demand.cause != RecoveryCause::IncrementalHistory),
        "ledger widening must not start the old owner's history job"
    );
    // Nothing is surveyed before the runner's first turn.
    let opened = reopened.account_recovery_status().unwrap();
    assert!(opened.catching_up_group_ids_hex.is_empty());
    assert!(!opened.inbox_catching_up);
    assert!(opened.notices.is_empty());

    reactivate_client(&mut reopened).await;
    let counts = reopened.recovery_runner_live_counts().await.counts;
    let group_counts = counts
        .iter()
        .filter(|count| count.routes.contains(&route.route))
        .collect::<Vec<_>>();
    assert_eq!(
        group_counts.len(),
        2,
        "both relays answered the quiet group"
    );
    assert!(group_counts.iter().all(|count| count.oldest_seen.is_none()));
    for (proved, relay) in route.required.iter().enumerate() {
        let survey = restart_goal_survey(&mut reopened).await;
        let remaining = survey
            .candidates
            .iter()
            .filter(|candidate| candidate.key.route == route.route)
            .collect::<Vec<_>>();
        assert_eq!(remaining.len(), route.required.len() - proved);
        for candidate in remaining {
            assert_eq!(candidate.position, last_proof + 1);
            assert!(!candidate.blocked);
        }
        assert_eq!(
            reopened
                .account_recovery_status()
                .unwrap()
                .catching_up_group_ids_hex,
            [hex::encode(group.as_slice())]
        );
        ledger
            .record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route.route,
                    relay,
                    since_seconds: last_proof + 1,
                    until_seconds: now + DAY,
                    proof: RecoveryCoverageProof::Comparison,
                }],
                now + DAY,
            )
            .unwrap();
    }
    let survey = restart_goal_survey(&mut reopened).await;
    assert!(
        survey
            .candidates
            .iter()
            .all(|candidate| candidate.key.route != route.route)
    );
    assert!(
        reopened
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .is_empty()
    );
}

/// A group becoming current during an open account gets a goal before the
/// runner selects work, with no restart or epoch-gap demand (mdk#2862).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_current_route_gets_a_standing_goal_before_the_runner_selects_it() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;
    let Fixture {
        mut client,
        storage,
        group,
        _dir,
        relay: _relay,
    } = fixture_on(
        vec!["wss://a.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    let ledger = storage.app_storage();
    let first_route = group_routes(&client).pop().unwrap();
    restart_goal_survey(&mut client).await;
    let first_goal = ledger.recovery_coverage_goal(&first_route).unwrap();
    assert!(first_goal.is_some());
    let second_group = client
        .create_group("after the first survey", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let route = client
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(second_group.as_slice()))
        .unwrap()
        .route;
    let before = unix_now_seconds();
    let mut settling_wake = wake(&client);
    let survey = restart_goal_survey(&mut client).await;
    assert!(
        !woken(&mut settling_wake),
        "settling a route change must not wake its own runner"
    );
    let candidate = survey
        .candidates
        .iter()
        .find(|candidate| candidate.key.route == route)
        .expect("a new group's retained history is runnable without an epoch gap");
    assert!(candidate.position <= before);
    let goal = ledger.recovery_coverage_goal(&route).unwrap().unwrap();
    assert!(goal >= before - 30 * DAY);
    assert!(goal <= unix_now_seconds() - 30 * DAY);
    let catching_up = client
        .account_recovery_status()
        .unwrap()
        .catching_up_group_ids_hex;
    assert!(catching_up.contains(&hex::encode(group.as_slice())));
    assert!(catching_up.contains(&hex::encode(second_group.as_slice())));
    assert_eq!(
        ledger.recovery_coverage_goal(&first_route).unwrap(),
        first_goal
    );
    let mut wake = wake(&client);
    restart_goal_survey(&mut client).await;
    assert!(
        !woken(&mut wake),
        "unchanged routes must not keep waking an idle runner"
    );
    assert_eq!(ledger.recovery_coverage_goal(&route).unwrap(), Some(goal));
}

/// With the gate on, an explicit sync runs one pass in place, and the pass
/// serves each unit due then once: two groups that each owe the last hour
/// are each swept once over the account's own relay pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_direct_clients_pass_serves_each_due_unit_once() {
    let (_dir, _relay, app, mut client) = direct_client().await;
    assert!(client.has_in_place_recovery_runner());
    client.sync().await.unwrap();
    assert_eq!(passes(&client), 1, "an explicit sync runs one pass");

    client
        .create_group("first", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    client
        .create_group("second", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let groups = group_routes(&client);
    assert_eq!(groups.len(), 2);
    let storage = app.account_storage("alice").unwrap().app_storage();
    let started = unix_now_seconds();
    // A loss owes the last hour: the quiet groups' live REQs, which their
    // relay answered with nothing, already proved it.
    storage
        .uncover_recovery_coverage(
            &groups,
            started - HOUR,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let before = storage.recovery_account_usage(started).unwrap().attempts;
    // Fresh service markers make this pass observable even when setup's
    // inbox turn happened in the same wall-clock second.
    fault_connection(&client)
        .execute(
            "UPDATE account_recovery_units SET last_served_at_seconds = NULL",
            [],
        )
        .unwrap();

    let report = client.run_recovery_runner_pass().await.unwrap();
    let served = storage
        .recovery_units()
        .unwrap()
        .into_iter()
        .filter(|unit| unit.last_served_at_seconds.is_some_and(|at| at >= started))
        .collect::<Vec<_>>();
    for group in &groups {
        assert!(
            served.iter().any(|unit| &unit.route == group),
            "each group's unit was served"
        );
    }
    assert_eq!(usize::try_from(report.quanta).unwrap(), served.len());
    assert_eq!(
        storage
            .recovery_account_usage(unix_now_seconds())
            .unwrap()
            .attempts
            - before,
        u64::from(report.quanta),
        "no unit ran twice"
    );
    assert!(report.advanced >= 2, "each group's empty hour was proved");
    assert_eq!(passes(&client), 2);
}

/// Admission writes a command's inventory rows once, after its last ingest
/// and before its settle. A crash between the two leaves a message the
/// account holds, still staged, with no row. Here Bob's own runner fetches,
/// stages and ingests Alice's message, and faults stop the inventory write
/// and the settle where a crash would. Restarted, the runner admits the
/// staged copy again as held: the message shows once, it gains its row,
/// staging lets it go, and the second it was sent in stays proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crash_before_the_inventory_write_readmits_the_held_message() {
    let (_relay, url) = published_relay::mock_relay().await;
    let bob_dir = tempfile::tempdir().unwrap();
    let bob = crate::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let app = process_app(bob_dir.path(), &url);
    let mut client = app.client("bob").await.unwrap();
    client.publish_key_package().await.unwrap();
    client.sync().await.unwrap();
    drop(client);
    app.inner.relay_plane.shutdown().await;
    let (_alice_dir, _alice_app, mut alice) = direct_client_on(url.clone()).await;
    let group = alice
        .create_group_with_options(
            "crash",
            &[bob.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                relays: Some(vec![url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let joined = one_shot_sync(bob_dir.path(), &url).await;
    assert_eq!(joined.joined_groups, std::slice::from_ref(&group));
    alice.send(&group, b"held across a crash").await.unwrap();

    let shown = |app: &crate::MarmotApp| {
        app.messages("bob")
            .unwrap()
            .into_iter()
            .filter(|message| message.plaintext == "held across a crash")
            .collect::<Vec<_>>()
    };
    let inventoried = |app: &crate::MarmotApp, route: &TransportReconciliationRoute| {
        app.account_storage("bob")
            .unwrap()
            .app_storage()
            .transport_reconciliation_inventory(route, unix_now_seconds() + 1)
            .unwrap()
            .items
    };
    // A loss owes the last hour before the restart: the pass fetches the
    // message, stages it and ingests it, then the faults stop it.
    let reopen = || process_app(bob_dir.path(), &url);
    let app = reopen();
    // Members share the group's Nostr route.
    let route = alice
        .recovery_runner_routes()
        .into_iter()
        .find(|candidate| candidate.group_id.as_deref() == Some(group.as_slice()))
        .unwrap()
        .route;
    app.account_storage("bob")
        .unwrap()
        .app_storage()
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            unix_now_seconds() - HOUR,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let mut client = app.client("bob").await.unwrap();
    let candidate = client
        .recovery_runner_routes()
        .into_iter()
        .find(|candidate| candidate.route == route)
        .unwrap();
    let faults = fault_connection(&client);
    faults
        .execute_batch(
            "CREATE TRIGGER crash_before_inventory BEFORE INSERT ON transport_reconciliation_items
             BEGIN SELECT RAISE(FAIL, 'crashed before the inventory write'); END;
             CREATE TRIGGER crash_before_settle BEFORE DELETE ON account_recovery_staged
             BEGIN SELECT RAISE(FAIL, 'crashed before the settle'); END;",
        )
        .unwrap();
    let _ = client.run_recovery_runner_pass().await;
    assert_eq!(shown(&app).len(), 1, "the pass ingested the message");
    let storage = app.account_storage("bob").unwrap().app_storage();
    let staged = storage
        .staged_recovery_events(std::slice::from_ref(&route), unix_now_seconds() + DAY, 2)
        .unwrap()
        .events;
    assert_eq!(staged.len(), 1, "its staged copy stayed");
    let event_id = <[u8; 32]>::try_from(staged[0].delivery.message.id.as_slice()).unwrap();
    assert!(
        !inventoried(&app, &route)
            .iter()
            .any(|item| item.event_id == event_id)
    );
    drop(client);
    app.inner.relay_plane.shutdown().await;
    faults
        .execute_batch("DROP TRIGGER crash_before_inventory; DROP TRIGGER crash_before_settle;")
        .unwrap();

    let app = reopen();
    let mut client = app.client("bob").await.unwrap();
    client.run_recovery_runner_pass().await.unwrap();
    assert_eq!(shown(&app).len(), 1, "the message shows once");
    let item = inventoried(&app, &route)
        .into_iter()
        .find(|item| item.event_id == event_id)
        .expect("the held message gained its row");
    let storage = app.account_storage("bob").unwrap().app_storage();
    assert_eq!(
        storage.staged_recovery_total().unwrap().events,
        0,
        "staging let the held copy go"
    );
    for relay in &candidate.required {
        assert!(
            storage
                .recovery_coverage_ranges(&route, relay)
                .unwrap()
                .iter()
                .any(|proved| proved.range.since_seconds <= item.created_at
                    && proved.range.until_seconds >= item.created_at),
            "the second the message was sent in stays proven"
        );
    }
    drop(client);
    app.inner.relay_plane.shutdown().await;
}

/// Bob's app over `dir` on `url`, as one `wn` process opens it.
fn process_app(dir: &std::path::Path, url: &str) -> crate::MarmotApp {
    crate::MarmotApp::with_relay_and_config(
        dir,
        url,
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
}

/// One `wn sync` process: a fresh direct client syncs once and exits.
async fn one_shot_sync(dir: &std::path::Path, url: &str) -> crate::SyncSummary {
    let app = process_app(dir, url);
    let mut client = app.client("bob").await.unwrap();
    assert!(client.has_in_place_recovery_runner());
    let summary = client.sync().await.unwrap();
    for group in &summary.joined_groups {
        client.accept_group_invite(group).unwrap();
    }
    drop(client);
    app.inner.relay_plane.shutdown().await;
    summary
}

use crate::tests::limited_relay as published_relay;

/// A one-shot sync, as `wn sync` runs it, shows a message sent just before
/// it. A fresh client owes the gap since its last sync, so its group's live
/// REQ is fenced until its pass answers that gap. This relay publishes no cap
/// and does not compare, so it cannot prove the second the message was sent
/// in: the pass's sweep stops there, its unit is saturated, and the group is
/// let go in the same pass. The frames the fence then releases are that
/// sync's to read. A sync that returned before reading them lost them with
/// its client, and no number of one-shot syncs showed the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_shot_syncs_read_what_their_pass_released() {
    let (_relay, url) = published_relay::relay_publishing(None).await;
    let bob_dir = tempfile::tempdir().unwrap();
    let bob = crate::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let app = process_app(bob_dir.path(), &url);
    let mut client = app.client("bob").await.unwrap();
    client.publish_key_package().await.unwrap();
    client.sync().await.unwrap();
    drop(client);
    app.inner.relay_plane.shutdown().await;

    let (_alice_dir, _alice_app, mut alice) = direct_client_on(url.clone()).await;
    let group = alice
        .create_group_with_options(
            "one shot",
            &[bob.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                relays: Some(vec![url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let joined = one_shot_sync(bob_dir.path(), &url).await;
    assert_eq!(joined.joined_groups, std::slice::from_ref(&group));

    alice.send(&group, b"seed from alice").await.unwrap();
    let mut shown = Vec::new();
    for _ in 0..3 {
        let synced = one_shot_sync(bob_dir.path(), &url).await;
        shown.push(
            synced
                .messages
                .into_iter()
                .map(|message| message.plaintext)
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(
        shown,
        [vec!["seed from alice".to_owned()], Vec::new(), Vec::new()],
        "the first sync after the send shows it, and only that one"
    );
}

async fn serve_goal_future<T>(
    client: &mut AppClient,
    turns: &mut tokio::sync::mpsc::Receiver<RunnerTurn>,
    future: impl std::future::Future<Output = T>,
) -> T {
    tokio::pin!(future);
    loop {
        tokio::select! {
            result = &mut future => return result,
            turn = turns.recv() => turn.unwrap().serve(client).await,
        }
    }
}

/// Failed mandatory goal writes must schedule a bounded local retry, retain
/// the prior status, and recover without a new route/receipt wake (#2862).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_route_goal_writes_retry_without_spinning_or_a_new_wake() {
    for failed_steps in [1, 4] {
        failed_route_goal_writes(failed_steps).await;
    }
}

async fn failed_route_goal_writes(failed_steps: usize) {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;
    let Fixture {
        mut client,
        storage,
        _dir,
        relay: _relay,
        ..
    } = fixture_on(
        vec!["wss://a.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    let ledger = storage.app_storage();
    restart_goal_survey(&mut client).await;
    let now = unix_now_seconds();
    for route in client.recovery_runner_routes() {
        for relay in route.required.iter().chain(&route.best_effort) {
            ledger
                .record_recovery_coverage(
                    &[RecoveryCoverageSlice {
                        route: &route.route,
                        relay,
                        since_seconds: 0,
                        until_seconds: now + DAY,
                        proof: RecoveryCoverageProof::Comparison,
                    }],
                    now,
                )
                .unwrap();
        }
    }
    let mut account = client.build_recovery_runner().await;
    let group = client
        .create_group("goal write failure", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let route = client
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
        .unwrap()
        .route;
    let previous_status = client
        .routing
        .subscribe_recovery_runner_catching_up()
        .borrow()
        .clone();
    let faults = fault_connection(&client);
    faults
        .execute_batch(
            "CREATE TRIGGER fail_route_goal BEFORE INSERT ON account_recovery_coverage_goals
             BEGIN SELECT RAISE(FAIL, 'route goal write failed'); END;",
        )
        .unwrap();
    let mut wake = wake(&client);
    for _ in 0..failed_steps {
        let before = unix_now_seconds();
        let step = serve_goal_future(
            &mut client,
            &mut account.turns,
            Box::pin(account.runner.step()),
        )
        .await;
        let super::super::Step::Idle {
            next_due: Some(due),
        } = step
        else {
            panic!("a failed goal write must schedule a local retry, not report no debt");
        };
        assert!(due > before, "persistent failure must not spin");
        assert!(
            due <= unix_now_seconds() + 60,
            "use the bounded local retry policy"
        );
        assert!(!woken(&mut wake), "failed preparation must not self-wake");
        assert!(
            client
                .routing
                .subscribe_recovery_runner_catching_up()
                .borrow()
                .clone()
                == previous_status
        );
        assert_eq!(ledger.recovery_coverage_goal(&route).unwrap(), None);
    }
    faults
        .execute_batch("DROP TRIGGER fail_route_goal")
        .unwrap();
    assert!(
        !woken(&mut wake),
        "removing the fault supplied no unrelated wake"
    );
    let host = account.runner.host.clone();
    let survey = serve_goal_future(
        &mut client,
        &mut account.turns,
        host.debt_turn(|turn, admission| {
            let given_up = admission.given_up_groups()?;
            super::super::select::survey(
                turn,
                &RecoveryRunnerPolicy::default(),
                &super::super::admission::Stalled::default(),
                admission,
                &given_up,
                None,
            )
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        survey
            .candidates
            .iter()
            .any(|candidate| candidate.key.route == route)
    );
    assert!(ledger.recovery_coverage_goal(&route).unwrap().is_some());
    host.surveyed(survey.catching_up);
    assert!(
        client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&hex::encode(group.as_slice()))
    );
}

/// An unavailable stored Welcome is a preparation failure, not proof that
/// the copy has no hint: a broad goal could never narrow after recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_welcome_metadata_never_widens_the_goal() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;
    use cgka_traits::storage::{GroupStorage, StorageError};
    let Fixture {
        mut client,
        storage,
        group,
        _dir,
        relay: _relay,
    } = fixture_on(
        vec!["wss://a.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    let ledger = storage.app_storage();
    let route = group_routes(&client).pop().unwrap();
    clear_coverage_goals(&client);
    assert_eq!(ledger.recovery_coverage_goal(&route).unwrap(), None);
    let welcome_at = unix_now_seconds() - 60 * 60;
    let mut record = storage.get_group(&group).unwrap();
    record.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(welcome_at));
    storage.put_group(&record).unwrap();
    let faults = fault_connection(&client);
    faults
        .execute(
            "UPDATE cgka_groups SET record = x'ff' WHERE id = ?1",
            [group.as_slice()],
        )
        .unwrap();
    let mut account = client.build_recovery_runner().await;
    let host = account.runner.host.clone();
    let read_route = route.clone();
    let result = serve_goal_future(
        &mut client,
        &mut account.turns,
        host.debt_turn(move |turn, _| turn.app.recovery_coverage_goal(&read_route)),
    )
    .await
    .unwrap();
    assert!(
        matches!(result, Err(StorageError::Serialization(_))),
        "unreadable metadata must fail preparation"
    );
    assert_eq!(ledger.recovery_coverage_goal(&route).unwrap(), None);

    let mut wake = wake(&client);
    storage.put_group(&record).unwrap();
    assert!(
        !woken(&mut wake),
        "restoring metadata emits no routing wake"
    );
    let goal = serve_goal_future(
        &mut client,
        &mut account.turns,
        host.debt_turn(move |turn, _| turn.app.recovery_coverage_goal(&route)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(goal, Some(welcome_at - 15 * 60));
}

/// With the gate on, a directly owned client's `next_event()` runs one pass
/// in place when it meets delivery loss, after the recovery it already runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_direct_clients_next_event_runs_a_pass_on_delivery_loss() {
    let (_dir, _relay, _app, mut client) = direct_client().await;
    client.sync().await.unwrap();
    assert_eq!(passes(&client), 1);
    client.discard_spilled_deliveries(&[]).unwrap();
    // Nothing surfaces, so `next_event()` keeps waiting after the pass.
    let waited = tokio::time::timeout(std::time::Duration::from_secs(5), client.next_event()).await;
    assert!(waited.is_err(), "the loss surfaces no event");
    assert_eq!(passes(&client), 2, "the loss runs one pass");
}

/// A direct client with the gate on and one group owing the last hour, on a
/// relay whose sweeps `hold` holds.
async fn held_client(
    hold: &HeldSweeps,
) -> (tempfile::TempDir, LocalRelay, AppClient, SqliteAppStorage) {
    let relay = published_relay::app_relay_builder()
        .query_policy(hold.clone())
        .build();
    relay.run().await.unwrap();
    let (dir, app, mut client) = direct_client_on(relay.url().await.to_string()).await;
    client
        .create_group("held", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let storage = app.account_storage("alice").unwrap().app_storage();
    // A loss owes the last hour: the quiet group's live REQ, which its relay
    // answered with nothing, already proved it.
    storage
        .uncover_recovery_coverage(
            &group_routes(&client),
            unix_now_seconds() - HOUR,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    cover_inbox(&client, &storage);
    (dir, relay, client, storage)
}

/// The attempts charged to the account's rolling hour.
fn charged(storage: &SqliteAppStorage) -> u64 {
    storage
        .recovery_account_usage(unix_now_seconds())
        .unwrap()
        .attempts
}

/// Serve a spawned runner's turns until its sweep waits on the relay.
async fn serve_until_held(runner: &mut SpawnedRunner, client: &mut AppClient, hold: &HeldSweeps) {
    loop {
        tokio::select! {
            () = hold.reached.notified() => break,
            turn = runner.next_turn() => turn.serve(client).await,
        }
    }
}

/// Stopping a spawned runner settles the quantum it preempted on the account's
/// client: the sweep held at the relay ends unanswered, which gives its
/// attempt back to the account's hour.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_runner_settles_the_quantum_it_preempted() {
    let hold = HeldSweeps::default();
    let (_dir, _relay, mut client, storage) = held_client(&hold).await;
    let before = charged(&storage);
    let mut runner = client.spawn_recovery_runner().await.unwrap();
    serve_until_held(&mut runner, &mut client, &hold).await;
    assert_eq!(charged(&storage), before + 1, "the quantum began");

    runner.stop(&mut client).await;
    assert_eq!(charged(&storage), before, "the preempted quantum settled");
    hold.release.notify_waiters();
}

/// `MarmotAppRuntime::shutdown` tears the relay plane down alongside the
/// worker's runner stop, so the request in flight can fail before the stop
/// reaches the runner. That cut is this process's teardown, not the relay's
/// verdict: the quantum settles as preempted and leaves its unit due, rather
/// than holding it back for the unreachable retry delay in the next process
/// to serve the account (mdk#3161).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_plane_shutdown_settles_the_cut_quantum_as_preempted() {
    let hold = HeldSweeps::default();
    let (_dir, relay, mut client, storage) = held_client(&hold).await;
    let relay_url = transport_nostr::canonical_relay(&relay.url().await.to_string());
    let routes = group_routes(&client);
    let [route] = routes.as_slice() else {
        panic!("one group route");
    };
    let before = charged(&storage);
    let mut runner = client.spawn_recovery_runner().await.unwrap();
    serve_until_held(&mut runner, &mut client, &hold).await;
    assert_eq!(charged(&storage), before + 1, "the quantum began");

    client.relay_plane.shutdown().await;
    // The cut quantum's settle, sent before any runner stop.
    runner.next_turn().await.serve(&mut client).await;

    let unit = storage
        .recovery_unit(route, &relay_url)
        .unwrap()
        .expect("the swept unit");
    assert!(
        unit.next_attempt_at_seconds <= unix_now_seconds(),
        "a teardown cut leaves the unit due"
    );
    assert_eq!(charged(&storage), before, "the preempted quantum settled");
    runner.stop(&mut client).await;
    hold.release.notify_waiters();
}

/// Fresh epoch-gap evidence must create durable work even if the route was
/// already swept. A failed handoff retries as one transaction, and polling an
/// unchanged obligation must not erase the replacement proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_epoch_gap_reopens_covered_history_once_and_atomically() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::{
        fixture_on, relay, routes,
    };
    let fixture = fixture_on(vec![relay()], Some(1), None).await;
    let client = &fixture.client;
    let app = fixture.storage.app_storage();
    let routes = routes(client);
    let group_route = routes
        .iter()
        .find(|route| matches!(route, TransportReconciliationRoute::Group(_)))
        .unwrap();
    let now = unix_now_seconds();
    let since = now - 2 * HOUR;
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(group_route),
        since,
        storage_sqlite::CopyFloorReason::Clamp,
    )
    .unwrap();
    let relay = relay();
    let cover = || {
        for route in &routes {
            app.record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route,
                    relay: &relay,
                    since_seconds: since,
                    until_seconds: now,
                    proof: RecoveryCoverageProof::SweepSlice,
                }],
                now,
            )
            .unwrap();
        }
    };
    cover();
    let mut wake = client.routing.recovery_runner_wake().subscribe();
    let intent = StoredEpochBackfillIntent {
        group_id_hex: hex::encode(fixture.group.as_slice()),
        stalled_epoch: 0,
    };
    let faults = fault_connection(client);
    faults
        .execute_batch(
            "CREATE TRIGGER fail_gap_uncover BEFORE INSERT ON account_recovery_coverage_uncovers
        BEGIN SELECT RAISE(ABORT, 'injected epoch-gap uncover'); END;",
        )
        .unwrap();
    match client.arm_epoch_gap_recovery(std::slice::from_ref(&intent)) {
        Err(crate::AppError::Storage(cgka_traits::storage::StorageError::Backend(message))) => {
            assert!(message.contains("injected epoch-gap uncover"));
        }
        other => panic!("expected injected epoch-gap uncover failure, got {other:?}"),
    }
    assert!(
        !app.pending_recovery_demands()
            .unwrap()
            .iter()
            .any(|d| d.cause == RecoveryCause::EpochGap)
    );
    assert!(
        app.recovery_coverage_covers(group_route, std::slice::from_ref(&relay), since, now)
            .unwrap()
    );
    assert!(
        !woken(&mut wake),
        "a rolled-back arm does not wake the runner"
    );
    faults
        .execute_batch("DROP TRIGGER fail_gap_uncover")
        .unwrap();
    let prior = app.recovery_coverage_mark().unwrap();
    client
        .arm_epoch_gap_recovery(std::slice::from_ref(&intent))
        .unwrap();
    assert!(woken(&mut wake));
    assert!(
        !app.recovery_coverage_covers(group_route, std::slice::from_ref(&relay), since, now)
            .unwrap()
    );
    assert!(
        app.recovery_coverage_covers(
            &TransportReconciliationRoute::Inbox,
            std::slice::from_ref(&relay),
            since,
            now
        )
        .unwrap()
    );
    assert!(app.recovery_coverage_goal(group_route).unwrap().unwrap() <= since);
    // A quantum already running before the arm cannot certify over it.
    app.record_recovery_coverage_since(
        &[RecoveryCoverageSlice {
            route: group_route,
            relay: &relay,
            since_seconds: since,
            until_seconds: now,
            proof: RecoveryCoverageProof::SweepSlice,
        }],
        now,
        prior,
    )
    .unwrap();
    assert!(
        !app.recovery_coverage_covers(group_route, std::slice::from_ref(&relay), since, now)
            .unwrap()
    );
    cover();
    let mark = app.recovery_coverage_mark().unwrap();
    client
        .arm_epoch_gap_recovery(std::slice::from_ref(&intent))
        .unwrap();
    assert_eq!(app.recovery_coverage_mark().unwrap(), mark);
    assert!(!woken(&mut wake));
    assert!(
        app.recovery_coverage_covers(group_route, std::slice::from_ref(&relay), since, now)
            .unwrap()
    );
    let newer = StoredEpochBackfillIntent {
        stalled_epoch: 1,
        ..intent
    };
    client.arm_epoch_gap_recovery(&[newer]).unwrap();
    assert!(woken(&mut wake));
    assert!(
        !app.recovery_coverage_covers(group_route, std::slice::from_ref(&relay), since, now)
            .unwrap()
    );
}

/// A settle the stop serves whose write fails leaves its attempt open, so the
/// stop still refunds it once the runner can send no more turns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_refunds_an_attempt_whose_settle_failed() {
    let hold = HeldSweeps::default();
    let (_dir, _relay, mut client, storage) = held_client(&hold).await;
    let before = charged(&storage);
    let mut runner = client.spawn_recovery_runner().await.unwrap();
    serve_until_held(&mut runner, &mut client, &hold).await;
    assert_eq!(charged(&storage), before + 1, "the quantum began");

    // The stop's first part, by hand: the preempted quantum's settle is
    // served and fails.
    let faults = fault_connection(&client);
    faults
        .execute_batch(
            "CREATE TRIGGER fail_settle BEFORE UPDATE OF attempt_minute ON account_recovery_units
             WHEN NEW.attempt_minute IS NULL BEGIN SELECT RAISE(ABORT, 'settle fault'); END;",
        )
        .unwrap();
    runner.handle.shutdown();
    while !runner.task.is_finished() {
        tokio::select! {
            turn = runner.next_turn() => SpawnedRunner::serve_stopping(turn, &mut client).await,
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }
    assert_eq!(charged(&storage), before + 1, "the failed settle kept it");
    assert!(!runner._refund.open.is_empty(), "its attempt stays open");

    faults.execute_batch("DROP TRIGGER fail_settle;").unwrap();
    runner.stop(&mut client).await;
    assert_eq!(charged(&storage), before, "the stop refunded it");
    hold.release.notify_waiters();
}

/// The account's runner, never spawned, with one attempt on `key` begun as
/// its begin turn begins one, owned as the worker owns a runner whose task
/// still waits on its relay. Returns it with the runner, which holds the
/// host its turns go through.
async fn begun_runner(
    client: &AppClient,
    storage: &SqliteAppStorage,
    key: &UnitKey,
) -> (SpawnedRunner, RecoveryRunner<AccountRunnerHost>) {
    let AccountRunner {
        runner,
        handle,
        turns,
        refund,
    } = client.build_recovery_runner().await;
    storage
        .begin_recovery_unit_attempt(&key.route, &key.relay, None, unix_now_seconds())
        .unwrap();
    runner.open_attempts().begun(key, AttemptKind::Debt);
    let spawned = SpawnedRunner {
        handle,
        task: tokio::spawn(std::future::pending()),
        turns,
        _refund: refund,
    };
    (spawned, runner)
}

/// A runner turn's audit sink records into the account's own v5 recorder,
/// which takes the breaker's row as written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_runner_turn_records_into_the_accounts_audit() {
    let relay = published_relay::app_relay().await;
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        relay.url().await.to_string(),
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let mut client = app.client("alice").await.unwrap();
    let AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();
    let recorded = tokio::spawn(async move {
        host.turn(|turn| {
            (turn.audit)(
                None,
                marmot_forensics::AuditEventKind::RecoveryRunnerPaused {
                    cap: marmot_forensics::RecoveryRunnerCap::Attempts,
                    attempts: 120,
                    event_bytes: 4096,
                    paused_for_secs: 1_800,
                    pauses: 1,
                    late_findings: 0,
                },
            );
        })
        .await
    });
    turns.recv().await.unwrap().serve(&mut client).await;
    recorded.await.unwrap().expect("the turn was served");

    let rows = recorded_v5_rows(&app, "recovery_runner_paused");
    assert_eq!(rows.len(), 1);
    let event = &rows[0]["event"];
    assert_eq!(
        (&event["cap"], &event["attempts"], &event["paused_for_secs"]),
        (&"attempts".into(), &120.into(), &1_800.into())
    );
    assert!(rows[0]["group_ref"].is_null());
}

/// The debt turn's retention prune records the remainder it parks into the
/// account's own v5 recorder, once: a later prune under the same floor
/// changes nothing and writes nothing. The inbox relay never answers, so no
/// live subscription covers the window before the prune does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retention_prune_records_the_remainder_it_parks() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_url = format!("ws://{}", silent.local_addr().unwrap());
    drop(silent);
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        relay_url,
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let mut client = app.client("alice").await.unwrap();
    let ledger = app.account_storage("alice").unwrap().app_storage();
    // Two hours on, the retention floor has overtaken history the open owed
    // the inbox and nothing proved.
    let later = unix_now_seconds() + 2 * 60 * 60;
    client.history_recovery.state.runner_pruned_floor = None;
    client.history_recovery.state.runner_prune_clock = later;
    client.prune_runner_retention(&ledger, later).unwrap();
    client.history_recovery.state.runner_pruned_floor = None;
    client.prune_runner_retention(&ledger, later).unwrap();

    let rows = recorded_v5_rows(&app, "recovery_runner_changed");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let event = &rows[0]["event"];
    assert_eq!(event["change"], "remainder_parked");
    assert_eq!(event["route_kind"], "inbox");
    assert!(
        rows[0]["group_ref"].is_null(),
        "the inbox is account-scoped"
    );
    let remainder = ledger.recovery_coverage_remainders().unwrap();
    let [remainder] = remainder.as_slice() else {
        panic!("one parked remainder");
    };
    assert_eq!(
        (&event["remainder_until_secs"], &event["park_revision"]),
        (
            &remainder.range.until_seconds.into(),
            &remainder.revision.into()
        )
    );
}

/// A deadline the stop has already passed.
fn passed() -> tokio::time::Instant {
    tokio::time::Instant::now() - Duration::from_secs(1)
}

/// A stop whose wait ends before the preempted quantum's settle comes, as
/// when its relay is slow to honour the cancel and the quantum still waits
/// out its grace, refunds the attempt as unanswered: the charge goes back and
/// the relay gets no verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_whose_settle_never_comes_refunds_the_attempt() {
    const RELAY: &str = "wss://slow.example";
    let (_dir, _relay, app, mut client) = direct_client().await;
    let storage = app.account_storage("alice").unwrap().app_storage();
    let route = TransportReconciliationRoute::Group([9; 32]);
    let key = UnitKey {
        route: route.clone(),
        relay: RELAY.to_owned(),
    };
    let before = charged(&storage);
    let (spawned, _runner) = begun_runner(&client, &storage, &key).await;
    assert_eq!(charged(&storage), before + 1, "the quantum began");

    spawned.stop(&mut client).await;
    assert_eq!(charged(&storage), before, "the stop refunded the attempt");
    let health = storage.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!((health.unreachable_streak, health.cooldown), (0, None));
}

/// A settle the runner sent by the stop's deadline is still served after the
/// deadline: its verdict, not a refund, decides the charge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settle_sent_by_the_stops_deadline_beats_the_refund() {
    const RELAY: &str = "wss://settled.example";
    let (_dir, _relay, app, mut client) = direct_client().await;
    let storage = app.account_storage("alice").unwrap().app_storage();
    let route = TransportReconciliationRoute::Group([9; 32]);
    let key = UnitKey {
        route: route.clone(),
        relay: RELAY.to_owned(),
    };
    let (spawned, runner) = begun_runner(&client, &storage, &key).await;
    let before = charged(&storage);

    // Its settle, sent and waiting: an answer without progress keeps the
    // charge and backs the unit off.
    let open = runner.open_attempts();
    let host = runner.host.clone();
    let settle = tokio::spawn(async move {
        host.turn(move |turn| {
            open.settled(&key);
            turn.app.settle_recovery_unit(
                &key.route,
                &key.relay,
                RecoveryUnitOutcome::NoProgress,
                &RecoveryRunnerPolicy::default().unit,
                turn.now,
            )
        })
        .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while spawned.turns.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the settle is sent");

    spawned.stop_by(&mut client, passed()).await;
    assert!(
        matches!(settle.await.unwrap(), Some(Ok(_))),
        "the settle was served"
    );
    assert_eq!(charged(&storage), before, "its verdict kept the charge");
    let unit = storage.recovery_unit(&route, RELAY).unwrap().unwrap();
    assert_eq!(unit.backoff_step, 1, "and backed the unit off");
}

/// A directly owned client's pass dropped mid-quantum refunds the attempt it
/// began, and leaves the seat for the next pass to build a runner in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_in_place_pass_refunds_its_attempt() {
    let hold = HeldSweeps::default();
    let (_dir, _relay, mut client, storage) = held_client(&hold).await;
    let before = charged(&storage);
    let mut pass = Box::pin(client.run_recovery_runner_pass());
    tokio::select! {
        () = hold.reached.notified() => {}
        _ = &mut pass => panic!("the pass ended before its sweep reached the relay"),
    }
    assert_eq!(charged(&storage), before + 1, "the pass began a quantum");

    drop(pass);
    assert_eq!(charged(&storage), before, "the dropped pass refunded it");
    assert!(
        matches!(&client.history_recovery.state.recovery_runner, RunnerSeat::InPlace(seat) if seat.is_none())
    );
    hold.release.notify_waiters();
}

/// An idle connected account's in-place passes charge nothing: the live
/// boundaries prove its history and its live tails are not owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_direct_clients_pass_never_charges_an_idle_connected_account() {
    let Fixture {
        mut client,
        storage,
        _dir,
        ..
    } = fixture().await;
    let app = storage.app_storage();
    let groups = group_routes(&client);
    assert!(!groups.is_empty());
    app.widen_recovery_coverage_goals(
        &groups,
        unix_now_seconds() - DAY,
        storage_sqlite::CopyFloorReason::Clamp,
    )
    .unwrap();
    client.seat_in_place().await;
    for _ in 0..2 {
        let report = client.run_recovery_runner_pass().await.unwrap();
        assert_eq!(report.quanta, 0);
    }
    assert_eq!(
        app.recovery_account_usage(unix_now_seconds())
            .unwrap()
            .attempts,
        0
    );
}

/// Each chokepoint that can change the account's debt or what the runner may
/// serve wakes it: loss import, goal widening, a route change, a released
/// receipt, a dismissal and a group lifecycle change. Reinstalling the same
/// routes does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_chokepoint_wakes_the_runner() {
    let Fixture {
        mut client,
        storage,
        group,
        _dir,
        ..
    } = fixture().await;
    let app: SqliteAppStorage = storage.app_storage();
    let mut wake = wake(&client);

    let floor = unix_now_seconds().saturating_sub(30);
    app.record_account_recovery_loss_bounded(
        "alice",
        storage_sqlite::RecoveryLossCause::Queue,
        41,
        3,
        unix_now_seconds(),
        Some(floor),
    )
    .unwrap();
    client.synchronize_recovery_loss(&app).unwrap();
    assert!(woken(&mut wake), "loss import");

    client.record_open_coverage_goals();
    assert!(woken(&mut wake), "goal widening");

    client.routing.replace(client.routing.snapshot());
    assert!(!woken(&mut wake), "the same routes change nothing");
    let routes = client
        .routing
        .snapshot()
        .group_routes
        .into_iter()
        .filter(|route| route.group_id == group)
        .collect::<Vec<_>>();
    client.routing.replace_group_routes(&group, Vec::new());
    assert!(woken(&mut wake), "a route removed");
    client.routing.replace_group_routes(&group, routes);
    assert!(woken(&mut wake), "a route added");

    let record = cgka_traits::MessageRecord {
        id: cgka_traits::MessageId::new(vec![0xfb; 32]),
        group_id: group.clone(),
        epoch: cgka_traits::EpochId(0),
        state: cgka_traits::MessageState::PeelDeferred,
        payload: Vec::new(),
        deferred_peel: None,
    };
    storage.put_message(&record).unwrap();
    storage.release_message_for_replay(&record).unwrap();
    assert_eq!(
        client
            .reconcile_released_transport_receipts()
            .unwrap()
            .len(),
        1
    );
    assert!(woken(&mut wake), "a released receipt");
    assert!(
        client
            .reconcile_released_transport_receipts()
            .unwrap()
            .is_empty()
    );
    assert!(!woken(&mut wake), "no release, no wake");

    client.observe_recovery_evidence(&marmot_session::AccountDeviceEffects {
        events: vec![GroupEvent::GroupUnrecoverable {
            group_id: group.clone(),
        }],
        ..Default::default()
    });
    assert!(woken(&mut wake), "a group lifecycle change");
    client.observe_recovery_evidence(&marmot_session::AccountDeviceEffects {
        events: vec![GroupEvent::EpochChanged {
            group_id: group.clone(),
            from: cgka_traits::EpochId(1),
            to: cgka_traits::EpochId(2),
        }],
        ..Default::default()
    });
    assert!(
        !woken(&mut wake),
        "an epoch change is not a lifecycle change"
    );

    let epoch = client.group_mls_state(&group).unwrap().epoch;
    app.arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
        group_id_hex: hex::encode(group.as_slice()),
        stalled_epoch: epoch,
    }])
    .unwrap();
    let gap = app
        .pending_recovery_demands()
        .unwrap()
        .into_iter()
        .find(|demand| demand.cause == RecoveryCause::EpochGap)
        .unwrap()
        .ticket
        .id;
    park_recovery_for_test(&storage, gap);
    let notice = client
        .history_notices()
        .unwrap()
        .into_iter()
        .find(|notice| notice.group_id_hex.is_some())
        .unwrap();
    woken(&mut wake);
    assert!(client.dismiss_history_notice(&notice.notice_id).unwrap());
    assert!(woken(&mut wake), "a dismissal");
}

/// Until the account's runner is built, nothing keeps route changes: a
/// worker builds its runner only once ownership preparation succeeds, and a
/// directly owned client seats one only after its open. A group given no
/// route before then leaves nothing for a later settle to retire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_route_changes_are_kept_before_the_runner_is_built() {
    let (_dir, _relay, app, mut client) = direct_client().await;
    let group = client
        .create_group("untracked", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    app.inner
        .relay_plane
        .deactivate_account_context(client.adapter.account_id())
        .await
        .unwrap();
    drop(client);
    let local = app
        .local_client_with_relay_plane("alice", &app.inner.relay_plane, None)
        .await
        .unwrap();
    assert!(!local.has_in_place_recovery_runner());
    assert!(
        local
            .routing
            .snapshot()
            .group_routes
            .iter()
            .any(|route| route.group_id == group),
        "the reopened client holds the group's route"
    );
    local.routing.replace_group_routes(&group, Vec::new());
    assert!(local.routing.take_route_changes().is_none());
}

/// A relay a group's own route replacement drops retires as route gone at
/// the runner's next debt turn, once the turn confirms it: the group still
/// has a route that no longer lists the relay. A group emptied for a while,
/// or a drop restored before the turn, retires nothing. A relay that comes
/// back owes the whole goal again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_dropped_from_its_route_retires_once_confirmed() {
    use cgka_traits::TransportEndpoint;
    use storage_sqlite::{RecoverySpanRetirement, RecoveryUnitState};
    let (_dir, _relay, app, mut client) = direct_client().await;
    let group = client
        .create_group("gone", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let storage = app.account_storage("alice").unwrap().app_storage();
    let installed = client
        .routing
        .snapshot()
        .group_routes
        .into_iter()
        .filter(|route| route.group_id == group)
        .collect::<Vec<_>>();
    let runner_route = client
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
        .unwrap();
    let (route, relay) = (runner_route.route, runner_route.required[0].clone());
    let now = unix_now_seconds();
    storage
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            now - HOUR,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    let policy = RecoveryRunnerPolicy::default().unit;
    for _ in 0..policy.break_after_no_progress {
        storage
            .begin_recovery_unit_attempt(&route, &relay, None, now)
            .unwrap();
        storage
            .settle_recovery_unit(
                &route,
                &relay,
                RecoveryUnitOutcome::NoProgress,
                &policy,
                now,
            )
            .unwrap();
    }
    let state = |storage: &SqliteAppStorage| {
        storage
            .recovery_unit(&route, &relay)
            .unwrap()
            .unwrap()
            .state
    };
    assert!(matches!(state(&storage), RecoveryUnitState::Broken(_)));
    client.settle_recovery_route_changes(&storage, now).unwrap();

    // Emptied while it may be waiting to hydrate, then back.
    client.routing.replace_group_routes(&group, Vec::new());
    client.settle_recovery_route_changes(&storage, now).unwrap();
    client
        .routing
        .replace_group_routes(&group, installed.clone());
    client.settle_recovery_route_changes(&storage, now).unwrap();
    assert!(matches!(state(&storage), RecoveryUnitState::Broken(_)));

    // Dropped and restored within one command.
    let mut moved = installed.clone();
    moved[0].endpoints = vec![TransportEndpoint("wss://other.example".to_owned())];
    client.routing.replace_group_routes(&group, moved.clone());
    client
        .routing
        .replace_group_routes(&group, installed.clone());
    client.settle_recovery_route_changes(&storage, now).unwrap();
    assert!(matches!(state(&storage), RecoveryUnitState::Broken(_)));
    assert_eq!(storage.parked_recovery_routes().unwrap().len(), 1);

    // Dropped for good: the group's route goes on without the relay.
    client.routing.replace_group_routes(&group, moved);
    client.settle_recovery_route_changes(&storage, now).unwrap();
    assert_eq!(state(&storage), RecoveryUnitState::Retired);
    assert!(
        storage
            .recovery_unit_spans(&route, &relay)
            .unwrap()
            .iter()
            .all(|span| span.retired == Some(RecoverySpanRetirement::RouteGone))
    );
    assert!(storage.parked_recovery_routes().unwrap().is_empty());
    assert!(
        storage
            .recovery_unit_debt(&route, &relay, now)
            .unwrap()
            .is_empty()
    );

    // Back on the route: it owes the whole goal again.
    client.routing.replace_group_routes(&group, installed);
    client.settle_recovery_route_changes(&storage, now).unwrap();
    assert_eq!(state(&storage), RecoveryUnitState::Active);
    assert!(
        storage
            .recovery_unit_spans(&route, &relay)
            .unwrap()
            .is_empty()
    );
    assert!(
        !storage
            .recovery_unit_debt(&route, &relay, now)
            .unwrap()
            .is_empty()
    );
}

/// A repair whose request settles well past its deadline, as an interrupted
/// one may for its grace, ends on the deadline: its caller never trips the
/// stop that only a cancel may, so it is not `Cancelled`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_past_its_deadline_is_never_cancelled_by_its_caller() {
    let (_dir, _relay, _app, mut client) = direct_client().await;
    let bound = PassBound::within(Duration::from_millis(100));
    let (_sender, mut turns) = tokio::sync::mpsc::channel::<RunnerTurn>(1);
    let ends = bound.clone();
    let repair = async move {
        tokio::time::sleep_until(ends.deadline + Duration::from_millis(400)).await;
        Some(if ends.stop.is_cancelled() {
            RepairEnd::Cancelled
        } else {
            RepairEnd::Deadline
        })
    };
    let served = serve_repair(&mut client, repair, &mut turns, &bound, &|| false).await;
    assert!(served.answered);
    assert!(matches!(served.end, RepairEnd::Deadline));
    assert!(!bound.stop.is_cancelled());
}

/// A cancel that comes as the runner reads its verdict, before the caller
/// trips the stop, as a spawned runner's may on another thread, still ends
/// the repair `Cancelled`: the caller decides that first, as today's path
/// does, over the covered window the runner answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_during_the_verdict_beats_the_covered_window_the_runner_answered() {
    let (_dir, _relay, _app, mut client) = direct_client().await;
    let bound = PassBound::within(Duration::from_secs(60));
    let (_sender, mut turns) = tokio::sync::mpsc::channel::<RunnerTurn>(1);
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    let repair = async {
        // The verdict turn: covered, with the stop not yet tripped.
        cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        Some(RepairEnd::Covered)
    };
    let served = serve_repair(&mut client, repair, &mut turns, &bound, &|| {
        cancelled.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    assert!(served.answered);
    assert!(matches!(served.end, RepairEnd::Cancelled));
}

/// A cancel that comes after the deadline armed the caller's backstop still
/// trips the stop, so the runner's quantum in flight is preempted then, and
/// the repair is `Cancelled`, not the `Deadline` the runner would answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_after_the_deadline_armed_the_backstop_still_preempts() {
    let (_dir, _relay, _app, mut client) = direct_client().await;
    let bound = PassBound::within(Duration::ZERO);
    let (_sender, mut turns) = tokio::sync::mpsc::channel::<RunnerTurn>(1);
    let ends = bound.clone();
    let repair = async move {
        // Runs on past its deadline, as a quantum in its interrupt grace may,
        // until the stop or well inside the backstop.
        tokio::select! {
            () = ends.stop.cancelled() => Some(RepairEnd::Cancelled),
            () = tokio::time::sleep(Duration::from_millis(600)) => Some(RepairEnd::Deadline),
        }
    };
    let cancel_at = tokio::time::Instant::now() + Duration::from_millis(150);
    let served = serve_repair(&mut client, repair, &mut turns, &bound, &|| {
        tokio::time::Instant::now() >= cancel_at
    })
    .await;
    assert!(bound.stop.is_cancelled(), "the late cancel trips the stop");
    assert!(served.answered);
    assert!(matches!(served.end, RepairEnd::Cancelled));
}

/// A runner whose turns come back to back, each waiting for the last, as
/// admission's do, keeps its caller's turn arm ready; its cancel is still
/// seen, and the runner ends on the stop it trips.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_of_turns_never_starves_a_repairs_cancel() {
    let (_dir, _relay, _app, mut client) = direct_client().await;
    let bound = PassBound::within(Duration::from_secs(60));
    let (sender, mut turns) = tokio::sync::mpsc::channel(1);
    let stop = bound.stop.clone();
    let repair = async move {
        while !stop.is_cancelled() {
            let (done, served) = tokio::sync::oneshot::channel();
            let turn = RunnerTurn {
                run: Box::new(move |_| {
                    Box::pin(async move {
                        let _ = done.send(());
                    })
                }),
                kind: super::RunnerTurnKind::Bookkeeping,
            };
            if sender.send(turn).await.is_err() || served.await.is_err() {
                return None;
            }
        }
        Some(RepairEnd::Cancelled)
    };
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    let served = tokio::time::timeout(Duration::from_secs(10), async {
        cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        serve_repair(&mut client, repair, &mut turns, &bound, &|| {
            cancelled.load(std::sync::atomic::Ordering::SeqCst)
        })
        .await
    })
    .await
    .expect("the cancel is seen between turns");
    assert!(served.answered);
    assert!(matches!(served.end, RepairEnd::Cancelled));
}

/// The app hands loss to durable debt before releasing the plane's cursor
/// fence. A failure after plane acknowledgment restores that fence and rolls
/// back both causes' reclamation; retry never certifies the missing history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_loss_handoff_restores_the_guard_after_reclaim_failure() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;
    use storage_sqlite::RecoveryLossCause;
    let Fixture {
        mut client,
        storage,
        _dir,
        relay: _relay,
        ..
    } = fixture_on(
        vec!["wss://a.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    let app = storage.app_storage();
    let route = group_routes(&client).pop().unwrap();
    let since = unix_now_seconds() - 100;
    for (cause, token, count) in [
        (RecoveryLossCause::Queue, 77, 2),
        (RecoveryLossCause::NotificationConsumer, 78, 0),
    ] {
        app.record_account_recovery_loss_routed(
            "alice",
            cause,
            token,
            count,
            unix_now_seconds(),
            Some(since),
            Some(&[(route.clone(), since)]),
        )
        .unwrap();
    }
    client.synchronize_recovery_loss(&app).unwrap();
    assert_eq!(app.converted_recovery_loss().unwrap().len(), 2);
    assert!(
        app.pending_recovery_demands()
            .unwrap()
            .iter()
            .all(|demand| !matches!(
                demand.cause,
                RecoveryCause::QueueLoss
                    | RecoveryCause::NotificationLoss
                    | RecoveryCause::SubscriptionReplay
                    | RecoveryCause::IncrementalHistory
                    | RecoveryCause::ExplicitHistory
            ))
    );
    // Same durable-marker adoption boundary the plane uses on reopen.
    client.adapter.start_delivery_overflow_recovery(77);
    assert!(client.adapter.delivery_loss_blocks_cursor());
    let faults = fault_connection(&client);
    faults
        .execute_batch(
            "CREATE TRIGGER fail_runner_loss_reclaim BEFORE DELETE ON
        account_delivery_loss_evidence WHEN OLD.cause = 1
        BEGIN SELECT RAISE(ABORT, 'injected runner loss reclaim'); END;",
        )
        .unwrap();
    match client.finish_runner_loss_import() {
        Err(crate::AppError::Storage(cgka_traits::storage::StorageError::Backend(message))) => {
            assert!(message.contains("injected runner loss reclaim"))
        }
        other => panic!("expected injected runner loss reclaim failure, got {other:?}"),
    }
    assert!(
        client.delivery_loss_blocks_cursor(),
        "failed reclaim restores the guard"
    );
    assert!(
        client
            .adapter
            .pending_delivery_overflow_generation()
            .is_some()
    );
    assert_eq!(
        app.converted_recovery_loss().unwrap().len(),
        2,
        "the earlier cause's reclamation rolls back too"
    );
    assert_eq!(
        app.recovery_loss_watermarks("alice", RecoveryLossCause::Queue)
            .unwrap()
            .len(),
        1
    );
    faults
        .execute_batch("DROP TRIGGER fail_runner_loss_reclaim")
        .unwrap();
    assert!(client.finish_runner_loss_import().unwrap());
    assert!(!client.delivery_loss_blocks_cursor());
    assert!(app.converted_recovery_loss().unwrap().is_empty());
    for cause in [
        RecoveryLossCause::Queue,
        RecoveryLossCause::NotificationConsumer,
    ] {
        assert!(
            app.recovery_loss_watermarks("alice", cause)
                .unwrap()
                .is_empty()
        );
    }
    assert!(app.recovery_coverage_goal(&route).unwrap().unwrap() <= since);
    assert!(
        app.recovery_coverage_ranges(&route, "wss://a.example")
            .unwrap()
            .is_empty(),
        "handoff is debt, never recovered coverage"
    );
}

/// The upgrade from a build before the runner owned history: the old owner's
/// pending queue loss converts into its routes' debt before the runner takes
/// any step, and the runner alone covers that debt with real sweeps, leaving
/// no notice behind. The relay's replies are ones the wire tap cannot vouch
/// for, so no live REQ proves the debt in the runner's place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upgraded_accounts_old_loss_converts_before_the_runner_covers_it() {
    // The earliest second the account owes: each route's debt on each
    // required relay up to that relay's live tail, as a debt turn reads it.
    // The live subscription proves the tail itself.
    async fn owed_from(client: &AppClient, storage: &SqliteAppStorage) -> Option<u64> {
        let now = unix_now_seconds();
        let tails = client.recovery_runner_live_tails(storage, now).await;
        let mut earliest = None::<u64>;
        for route in client.recovery_runner_routes() {
            for relay in &route.required {
                let until = tails.owed_until(&route.route, relay, now);
                for range in storage
                    .recovery_unit_debt(&route.route, relay, until)
                    .unwrap()
                {
                    earliest = Some(
                        earliest.map_or(range.since_seconds, |at: u64| at.min(range.since_seconds)),
                    );
                }
            }
        }
        earliest
    }
    async fn cover(client: &mut AppClient, storage: &SqliteAppStorage) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while owed_from(client, storage).await.is_some() {
                client
                    .run_recovery_runner_pass()
                    .await
                    .expect("an in-place runner");
            }
        })
        .await
        .expect("the runner covers what the account owes");
    }
    let queue_loss = |storage: &SqliteAppStorage| {
        storage
            .pending_recovery_demands()
            .unwrap()
            .iter()
            .any(|demand| demand.cause == RecoveryCause::QueueLoss)
    };

    let relay = published_relay::app_relay().await;
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        relay.url().await.to_string(),
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
    .with_unvouched_relay_replies_for_test();
    let mut client = app.client("alice").await.unwrap();
    client
        .create_group("upgrade", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let storage = app.account_storage("alice").unwrap().app_storage();
    // The new group's own history first, so what the reopen owes is the
    // conversion's.
    cover(&mut client, &storage).await;

    // Unimported durable delivery-loss evidence left on disk across reopen:
    // opening imports it into every route's ledger debt from its bound before
    // the runner takes a step, and the runner alone covers it with real sweeps.
    let now = unix_now_seconds();
    let bound = now - HOUR;
    let faults = fault_connection(&client);
    faults
        .execute_batch(&format!(
            "INSERT INTO account_delivery_loss_evidence (account_label, cause, marker_token,
                 pending_since, dropped_count, bound_state, bound_seconds, route_state)
             VALUES ('alice', 0, 42, {now}, 1, 1, {bound}, 0);"
        ))
        .unwrap();
    assert_eq!(
        owed_from(&client, &storage).await,
        None,
        "nothing is owed before the open imports the loss"
    );
    app.inner
        .relay_plane
        .deactivate_account_context(client.adapter.account_id())
        .await
        .unwrap();
    drop(client);
    let before = charged(&storage);

    // The open imports loss before it seats the runner: the loss is every
    // route's debt from its bound, and no runner attempt has run since.
    let mut client = app.client("alice").await.unwrap();
    assert!(client.has_in_place_recovery_runner());
    assert!(!queue_loss(&storage));
    assert_eq!(charged(&storage), before);
    assert!(
        owed_from(&client, &storage)
            .await
            .is_some_and(|since| since <= bound),
        "the imported loss is owed from its bound"
    );

    // The runner alone covers it, over the relay's real replies.
    cover(&mut client, &storage).await;
    assert!(charged(&storage) > before);
    assert!(client.history_notices().unwrap().is_empty());
}

/// An upgraded account whose old owner certified epoch gaps (mdk#3059): it
/// satisfied each once its relays answered for the gap's window, never once
/// the engine left the stalled epoch. One group is still at its gap's epoch,
/// with the stall evidence the 0.14.0 process persisted when it armed, so the
/// restored detector only re-assesses at that epoch and arms nothing again.
/// Conversion reopens the gaps; the runner visits the stalled group's with no
/// higher epoch, no released receipt and no inventory change behind it. The
/// host drops a gap whose group has moved past its epoch, and one whose group
/// the account has left, before any visit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upgraded_accounts_certified_epoch_gap_is_visited_only_while_its_group_is_stalled() {
    let relay = published_relay::app_relay().await;
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        relay.url().await.to_string(),
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let mut client = app.client("alice").await.unwrap();
    let stalled = client
        .create_group("stalled", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let recovered = client
        .create_group("recovered", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let left = client
        .create_group("left", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    client
        .update_group_profile(&recovered, Some("moved on"), None)
        .await
        .unwrap();
    let epoch = |client: &AppClient, group: &cgka_traits::GroupId| {
        client.group_mls_state(group).unwrap().epoch
    };
    let stalled_epoch = epoch(&client, &stalled);
    let recovered_epoch = epoch(&client, &recovered);
    assert!(
        recovered_epoch > 0,
        "the recovered group moved past its gap"
    );
    crate::tests::make_group_terminal(&client, &left, false);
    let storage = app.account_storage("alice").unwrap().app_storage();

    // What migration 0232 leaves after reopening pre-conversion `state = 1`
    // epoch gaps into `account_recovery_epoch_gaps`: each gap pending at
    // revision 2 before the host drops the recovered and left groups' rows.
    let now = unix_now_seconds();
    let gaps = [
        (&stalled, stalled_epoch, [0x51_u8; 16]),
        (&recovered, recovered_epoch - 1, [0x52; 16]),
        (&left, epoch(&client, &left), [0x53; 16]),
    ];
    let faults = fault_connection(&client);
    for (group, stalled_at, id) in &gaps {
        faults
            .execute(
                "INSERT INTO account_recovery_epoch_gaps (
                     group_id, id, revision, stalled_epoch, evidence_floor_epoch,
                     opened_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, 2, ?3, ?3, ?4, ?4)",
                rusqlite::params![
                    group.as_slice(),
                    id.as_slice(),
                    i64::try_from(*stalled_at).unwrap(),
                    i64::try_from(now * 1000).unwrap(),
                ],
            )
            .unwrap();
    }
    // Every gap the runner begins a visit on.
    faults
        .execute_batch(
            "CREATE TABLE test_gap_visits (obligation_id BLOB NOT NULL);
             CREATE TRIGGER test_log_gap_visit AFTER UPDATE OF visits ON account_recovery_epoch_gaps
             WHEN NEW.visits > OLD.visits
             BEGIN INSERT INTO test_gap_visits VALUES (NEW.id); END;",
        )
        .unwrap();
    app.inner
        .relay_plane
        .deactivate_account_context(client.adapter.account_id())
        .await
        .unwrap();
    drop(client);

    let mut client = app.client("alice").await.unwrap();
    assert!(client.has_in_place_recovery_runner());
    let gap = storage
        .pending_recovery_demands()
        .unwrap()
        .into_iter()
        .find(|demand| demand.group_id.as_deref() == Some(stalled.as_slice()))
        .expect("reopened stalled group gap survives open");
    assert_eq!(gap.eligibility, storage_sqlite::RecoveryEligibility::Ready);
    assert_eq!(gap.ticket.revision, 2);

    client
        .run_recovery_runner_pass()
        .await
        .expect("an in-place runner");

    let visited = faults
        .prepare("SELECT obligation_id FROM test_gap_visits")
        .unwrap()
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(visited, vec![vec![0x51_u8; 16]], "only the stalled gap");
    assert_eq!(
        storage
            .pending_recovery_demands()
            .unwrap()
            .into_iter()
            .filter(|demand| demand.cause == RecoveryCause::EpochGap)
            .map(|demand| demand.group_id)
            .collect::<Vec<_>>(),
        vec![Some(stalled.as_slice().to_vec())],
        "the host dropped the recovered and the left group's gaps"
    );
    assert_eq!(
        storage
            .recovery_epoch_gap_retry(gap.ticket)
            .unwrap()
            .map(|retry| retry.visits),
        Some(1)
    );
    assert_eq!(epoch(&client, &stalled), stalled_epoch);
}

/// A fresh account's open seeds the inbox's goal at the retention floor of
/// its own clock reading, and the runner's first debt turn comes in a later
/// second. Its prune leaves that goal whole: the seconds that slid out of the
/// window in between were never asked of a relay, so the pass sweeps them
/// instead of parking them, the next hourly prune finds nothing owed either,
/// and the account never shows a "history may be incomplete" notice
/// (mdk#3040).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_runner_sweeps_rather_than_parks_what_the_open_seeded() {
    let (_dir, _relay, app, mut client) = direct_client().await;
    next_second().await;

    client.run_recovery_runner_pass().await.unwrap();
    let storage = app.account_storage("alice").unwrap().app_storage();
    assert!(
        storage.recovery_coverage_remainders().unwrap().is_empty(),
        "the first prune parked a remainder"
    );
    // The pass surveyed, so a parked remainder would show as a notice.
    assert!(
        client
            .routing
            .subscribe_recovery_runner_catching_up()
            .borrow()
            .clone()
            .is_some_and(|units| units.is_empty())
    );
    assert!(client.account_recovery_status().unwrap().notices.is_empty());

    // The next prune comes once the floor has moved an hour, a debt turn
    // after the clock got there. The pass swept what the first prune kept.
    let later = unix_now_seconds() + HOUR;
    client.prune_runner_retention(&storage, later).unwrap();
    client.prune_runner_retention(&storage, later).unwrap();
    assert!(
        client
            .history_recovery
            .state
            .runner_pruned_floor
            .is_some_and(|floor| floor >= later - 30 * DAY)
    );
    assert!(
        storage.recovery_coverage_remainders().unwrap().is_empty(),
        "the hourly prune parked what the first prune kept"
    );
}

/// The host tells admission an event refused for its group's resources after
/// it could not be opened from one the engine kept no trace of for any other
/// reason: admission lets the first go, and holds its group behind the
/// second. A quarantined group's gate refuses before any peel, so its refusal
/// is the second kind: the event may open once the quarantine lifts.
#[tokio::test]
async fn admission_learns_an_event_was_refused_for_its_groups_resources() {
    use super::super::admission::Admitted;

    let dir = tempfile::tempdir().unwrap();
    let at = unix_now_seconds() - HOUR;
    let (app, mut client, route) =
        crate::tests::group_at_the_undecryptable_retention_cap(&dir, at).await;
    let mut inventory = Vec::new();
    let admitted = super::admit(
        &mut client,
        &route.probe(at, "past-the-cap"),
        &mut inventory,
    )
    .await;
    assert_eq!(admitted, Ok(Admitted::Refused));

    // Two ambiguous apply snapshots quarantine the group at the next open
    // without touching its stored state or its full backlog.
    drop(client);
    let storage = app.account_storage("alice").unwrap();
    for snapshot in ["openmls-apply-incident-a", "openmls-apply-incident-b"] {
        storage
            .create_group_snapshot(&route.group_id, snapshot)
            .unwrap();
    }
    let mut client = crate::tests::client_on_app_relay_plane(&app, "alice").await;
    assert_eq!(client.quarantined_groups().len(), 1);
    let admitted = super::admit(
        &mut client,
        &route.probe(at, "past-the-cap-quarantined"),
        &mut inventory,
    )
    .await;
    assert_eq!(admitted, Ok(Admitted::NoTrace));
}

/// `AppClient::note_connectivity_restored` wakes an idle spawned recovery
/// runner promptly so overdue work runs after mobile suspend/resume, and once
/// its survey finds nothing owed the runner returns to quiescence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connectivity_restored_wakes_idle_recovery_runner() {
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let app = crate::MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let mut client = crate::tests::client_on_app_relay_plane(&app, "alice").await;
    let mut runner = client.spawn_recovery_runner().await.unwrap();
    let mut surveyed = client.routing.subscribe_recovery_runner_catching_up();

    // Serve startup turns (admission planning + initial survey) until the
    // runner publishes its first survey and reaches idle, so the wake assertion
    // below cannot be satisfied by a pending startup turn.
    tokio::time::timeout(Duration::from_secs(5), async {
        while surveyed.borrow().is_none() {
            tokio::select! {
                turn = runner.next_turn() => turn.serve(&mut client).await,
                changed = surveyed.changed() => {
                    changed.expect("runner survey watch stays open");
                }
            }
        }
    })
    .await
    .expect("startup survey must complete before signaling connectivity");
    tokio::task::yield_now().await;

    // Signal connectivity restored and verify the idle runner wakes promptly.
    client.note_connectivity_restored().unwrap();
    tokio::time::timeout(Duration::from_secs(5), runner.next_turn())
        .await
        .expect("ConnectivityRestored must wake an idle recovery runner")
        .serve(&mut client)
        .await;

    runner.stop(&mut client).await;
}

/// Staged admission coalesces `refresh_group_routes` and `save_state` across a
/// batch of plain messages into one checkpoint instead of one per event, while
/// flushing immediately on structural (`routes_dirty`) events and preserving
/// staged rows for retry if the batch-end save fails (mdk#3941).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admit_staged_coalesces_plain_checkpoints_and_recovers_from_flush_failure() {
    use nostr_sdk::local_relay::{WritePolicy, WritePolicyResult};
    use nostr_sdk::prelude::Event;

    #[derive(Clone, Debug, Default)]
    struct CaptureWrites(Arc<std::sync::Mutex<Vec<Event>>>);

    impl WritePolicy for CaptureWrites {
        fn admit_event<'a>(
            &'a self,
            event: &'a Event,
            _addr: &'a std::net::SocketAddr,
        ) -> BoxFuture<'a, WritePolicyResult> {
            self.0.lock().unwrap().push(event.clone());
            Box::pin(async { WritePolicyResult::Accept })
        }
    }

    let captured = CaptureWrites::default();
    let (_relay, url) = published_relay::relay_publishing_with(
        published_relay::app_relay_builder().write_policy(captured.clone()),
        Some(500),
    )
    .await;
    let bob_dir = tempfile::tempdir().unwrap();
    let bob = crate::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let app = process_app(bob_dir.path(), &url);
    let mut client = app.client("bob").await.unwrap();
    client.publish_key_package().await.unwrap();
    client.sync().await.unwrap();
    drop(client);
    app.inner.relay_plane.shutdown().await;

    let (_alice_dir, _alice_app, mut alice) = direct_client_on(url.clone()).await;
    let group = alice
        .create_group_with_options(
            "coalesce-admit",
            &[bob.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                relays: Some(vec![url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let joined = one_shot_sync(bob_dir.path(), &url).await;
    assert_eq!(joined.joined_groups, std::slice::from_ref(&group));

    // Part 1: 5 plain messages admitted in one staged batch coalesce into 1
    // checkpoint save instead of 5.
    for index in 0..5 {
        alice
            .send(&group, format!("plain-{index}").as_bytes())
            .await
            .unwrap();
    }
    let route = alice
        .recovery_runner_routes()
        .into_iter()
        .find(|candidate| candidate.group_id.as_deref() == Some(group.as_slice()))
        .unwrap()
        .route;
    let app = process_app(bob_dir.path(), &url);
    let mut client = app.client("bob").await.unwrap();
    let storage = app.account_storage("bob").unwrap().app_storage();
    cover_inbox(&client, &storage);
    // Uncover AFTER `app.client("bob")` opened so `LiveCoverage` sees the
    // uncover mark advance and deterministically breaks the live tail for
    // `route`, guaranteeing all 5 messages are swept and admitted in one batch.
    storage
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            unix_now_seconds() - HOUR,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let telemetry = marmot_observability::PerformanceRecorder::default();
    client.runtime_telemetry = Some(telemetry.clone());
    let checkpoints = || {
        telemetry
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|op| op.operation == crate::RuntimePerformanceOperation::ProjectionCheckpoint)
            .map_or(0, |op| op.completed)
    };
    let before = checkpoints();
    client.run_recovery_runner_pass().await.unwrap();
    let plain_checkpoints = checkpoints() - before;
    let plain_texts = app
        .messages("bob")
        .unwrap()
        .into_iter()
        .map(|message| message.plaintext)
        .collect::<Vec<_>>();
    for index in 0..5 {
        assert!(
            plain_texts
                .iter()
                .any(|text| text == &format!("plain-{index}")),
            "missing projected message plain-{index} (got {plain_texts:?}, checkpoints={plain_checkpoints})"
        );
    }
    assert_eq!(
        plain_checkpoints, 1,
        "a 5-message plain staged admission batch must coalesce into 1 checkpoint save, got {plain_checkpoints}"
    );
    assert_eq!(
        storage.staged_recovery_total().unwrap().events,
        0,
        "all 5 staged rows must settle once their coalesced seen-events commit"
    );

    // Part 2: mixed single `admit_staged` batch [plain, plain, structural
    // Welcome (`routes_dirty == true`), plain] flushes immediately on the
    // structural Welcome and once more at batch end (2 checkpoints total, not
    // 4), holds the new group route pending consent, and projects every message.
    client.publish_key_package().await.unwrap();
    captured.0.lock().unwrap().clear();
    alice.send(&group, b"mixed-before-0").await.unwrap();
    alice.send(&group, b"mixed-before-1").await.unwrap();
    let group2 = alice
        .create_group_with_options(
            "joined-mid-batch",
            &[bob.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                relays: Some(vec![url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    alice.send(&group, b"mixed-after-0").await.unwrap();
    let raw_events = std::mem::take(&mut *captured.0.lock().unwrap());
    let AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();
    let mut mixed_deliveries = Vec::new();
    for event in raw_events {
        let kind = event.kind.as_u16();
        if kind != 445 && kind != 1059 {
            continue;
        }
        if let Some(deliveries) = host.deliveries(&url, event).await {
            mixed_deliveries.extend(deliveries);
        }
    }
    assert_eq!(
        mixed_deliveries.len(),
        4,
        "expected [plain, plain, welcome, plain] deliveries"
    );
    let before = checkpoints();
    let admit_task = tokio::spawn(async move { host.admit_staged(mixed_deliveries).await });
    turns.recv().await.unwrap().serve(&mut client).await;
    let outcomes = admit_task
        .await
        .unwrap()
        .expect("admit_staged returned outcomes");
    let mixed_checkpoints = checkpoints() - before;
    assert_eq!(
        outcomes,
        vec![Ok(super::super::admission::Admitted::Kept); 4]
    );
    let mixed_texts = app
        .messages("bob")
        .unwrap()
        .into_iter()
        .map(|message| message.plaintext)
        .collect::<Vec<_>>();
    for expected in ["mixed-before-0", "mixed-before-1", "mixed-after-0"] {
        assert!(
            mixed_texts.iter().any(|text| text == expected),
            "missing projected message {expected}"
        );
    }
    assert_eq!(
        mixed_checkpoints, 2,
        "mixed batch [2 plain, 1 Welcome, 1 plain] must run 2 checkpoints (Welcome + batch end), got {mixed_checkpoints}"
    );
    assert_eq!(
        app.group("bob", &hex::encode(group2.as_slice()))
            .unwrap()
            .expect("joined group record saved")
            .profile
            .name,
        "joined-mid-batch"
    );
    assert!(
        !client
            .routing
            .snapshot()
            .group_routes
            .iter()
            .any(|entry| entry.group_id == group2)
    );
    client.accept_group_invite(&group2).unwrap();
    assert!(
        client
            .routing
            .snapshot()
            .group_routes
            .iter()
            .any(|entry| entry.group_id == group2),
        "acceptance must activate the mid-batch Welcome route"
    );

    // Part 3: a transient save failure at the end of a deferred plain batch
    // keeps staged rows in `account_recovery_staged` and commits their pending
    // `seen_events` cleanly on the retry pass (even though `seen_events_index`
    // already saw them in memory as `AlreadyHeld`).
    alice.send(&group, b"retry-flush-0").await.unwrap();
    alice.send(&group, b"retry-flush-1").await.unwrap();
    storage
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            unix_now_seconds() - HOUR,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let faults = fault_connection(&client);
    faults
        .execute_batch(
            "CREATE TRIGGER fail_batch_seen_save BEFORE INSERT ON seen_events
             BEGIN SELECT RAISE(FAIL, 'injected batch flush failure'); END;",
        )
        .unwrap();
    let _ = client.run_recovery_runner_pass().await;
    assert_eq!(
        storage.staged_recovery_total().unwrap().events,
        2,
        "failed batch flush must keep both unsaved rows staged"
    );
    assert!(
        client.has_pending_recovered_batch_save(),
        "failed batch flush must leave pending seen_events unsaved in memory"
    );
    faults
        .execute_batch("DROP TRIGGER fail_batch_seen_save;")
        .unwrap();
    // Reset the runner's in-memory failure backoff (`paused_until`) while
    // keeping the same `AppClient` (with its in-memory `seen_events_index` and
    // unsaved `pending_seen_event_count`) so the retry exercises `AlreadyHeld`
    // flushing the deferred checkpoint.
    client.seat_in_place().await;
    client.run_recovery_runner_pass().await.unwrap();
    assert!(
        !client.has_pending_recovered_batch_save(),
        "retry pass must clear pending batch save state"
    );
    assert_eq!(
        storage.staged_recovery_total().unwrap().events,
        0,
        "retry pass must flush pending seen_events and settle both staged rows"
    );
    let retry_texts = app
        .messages("bob")
        .unwrap()
        .into_iter()
        .map(|message| message.plaintext)
        .collect::<Vec<_>>();
    assert!(retry_texts.iter().any(|text| text == "retry-flush-0"));
    assert!(retry_texts.iter().any(|text| text == "retry-flush-1"));
    drop(client);
    app.inner.relay_plane.shutdown().await;
}

/// Sleep into the next wall-clock second. The ledger's clock is wall-clock
/// seconds with no seam, so a test of a second boundary waits for one.
async fn next_second() {
    let into_second = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_millis();
    tokio::time::sleep(Duration::from_millis(u64::from(1_050 - into_second))).await;
}

/// `AccountRunnerHost::begin_turn` skips its trailing `live_fences()` rescan
/// when `select::begin_batch` runs with unchanged NIP-11 caps (no-op
/// `record_recovery_relay_caps`, even though `select.rs` calls
/// `admission.invalidate_debt()`), and immediately rescans and updates fences
/// when changed caps clear `saturated_second` (#4446).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_begin_turn_skips_live_fences_rescan_on_noop_caps_and_rescans_on_change() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;

    thread_local! {
        static FENCE_READS: Cell<usize> = const { Cell::new(0) };
    }
    fn count_fence_reads(event: TraceEvent<'_>) {
        let TraceEvent::Stmt(_, sql) = event else {
            return;
        };
        let s = sql.trim_start();
        if s.starts_with("SELECT") && s.contains("account_recovery_unit_fences") {
            FENCE_READS.with(|c| c.set(c.get() + 1));
        }
    }

    let mut fixture = fixture_on(
        vec!["wss://a.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    let ledger = fixture.storage.app_storage();
    let route = group_routes(&fixture.client).pop().unwrap();
    let relay = transport_nostr::canonical_relay("wss://a.example");
    let _ = debt_turn_fences(&mut fixture.client).await;
    let now = unix_now_seconds();
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            now - 3600,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    let first_owed = ledger
        .recovery_unit_debt(&route, &relay, now)
        .unwrap()
        .first()
        .expect("route has uncovered debt")
        .since_seconds;
    let owed = storage_sqlite::RecoveryCoverageRange {
        since_seconds: first_owed,
        until_seconds: now - 60,
    };
    ledger
        .set_recovery_unit_fences(&route, &relay, &[owed])
        .unwrap();
    let old_caps = storage_sqlite::RecoveryRelayCaps {
        max_limit: Some(100),
        negentropy: false,
    };
    ledger
        .record_recovery_relay_caps(&relay, Some(old_caps), now)
        .unwrap();
    let policy = RecoveryRunnerPolicy::default();
    ledger
        .begin_recovery_unit_attempt(&route, &relay, Some(old_caps), now)
        .unwrap();
    ledger
        .settle_recovery_unit_saturated(
            &route,
            &relay,
            storage_sqlite::RecoveryUnitOutcome::NoProgress,
            Some(owed.since_seconds),
            &policy.unit,
            now,
        )
        .unwrap();

    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();

    let make_candidate = || super::super::select::Candidate {
        key: super::super::UnitKey {
            route: route.clone(),
            relay: relay.clone(),
        },
        group_id: None,
        best_effort: false,
        fetch_until: Some(now),
        owed_seconds: owed.until_seconds - owed.since_seconds + 1,
        position: owed.since_seconds,
        first_until: owed.until_seconds,
        last_served_at: None,
        due_at: 0,
        route_demoted: false,
        route_due_at: 0,
        relay_unreachable_streak: 0,
        relay_cooldown: None,
        relay_observed_cap: None,
        blocked: false,
        recheck: false,
    };

    // Align to a fresh wall-clock second (retrying if the pair happens to
    // straddle a tick under load) so `debt_turn` and `begin_turn` share the
    // same unix second and the no-op skip is deterministic.
    let same_caps = transport_nostr_adapter::sweep::RelayCaps {
        max_limit: Some(100),
        negentropy: false,
    };
    let mut noop_verified = false;
    for _ in 0..3 {
        next_second().await;
        let sec_before = unix_now_seconds();
        let host_debt = host.clone();
        let seeded = tokio::spawn(async move {
            host_debt
                .debt_turn(|_, _| Ok(()))
                .await
                .expect("debt_turn served")
                .expect("debt_turn ok");
        });
        turns.recv().await.unwrap().serve(&mut fixture.client).await;
        seeded.await.unwrap();
        fixture
            .storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_fence_reads))
            .unwrap();
        FENCE_READS.with(|c| c.set(0));
        let host_noop = host.clone();
        let candidate = make_candidate();
        let noop = tokio::spawn(async move {
            host_noop
                .begin_turn(move |turn, admission| {
                    super::super::select::begin_batch(
                        turn,
                        admission,
                        &candidate,
                        &[],
                        Some(same_caps),
                        false,
                        &policy,
                        None,
                    )
                })
                .await
                .expect("begin_turn served")
                .expect("begin_batch ok")
        });
        turns.recv().await.unwrap().serve(&mut fixture.client).await;
        let _ = noop.await.unwrap();
        let sec_after = unix_now_seconds();
        if sec_before == sec_after {
            assert_eq!(
                FENCE_READS.with(Cell::get),
                0,
                "same-second begin_turn with unchanged caps must not rescan account_recovery_unit_fences"
            );
            noop_verified = true;
            break;
        }
    }
    assert!(
        noop_verified,
        "debt_turn and begin_turn should complete within the same wall-clock second"
    );

    // Changed caps that clear `saturated_second` must rescan and restore the fence.
    FENCE_READS.with(|c| c.set(0));
    let host_changed = host.clone();
    let candidate = make_candidate();
    let new_caps = transport_nostr_adapter::sweep::RelayCaps {
        max_limit: Some(500),
        negentropy: false,
    };
    let changed = tokio::spawn(async move {
        host_changed
            .begin_turn(move |turn, admission| {
                super::super::select::begin_batch(
                    turn,
                    admission,
                    &candidate,
                    &[],
                    Some(new_caps),
                    false,
                    &policy,
                    None,
                )
            })
            .await
            .expect("begin_turn served")
            .expect("begin_batch ok")
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    let _ = changed.await.unwrap();
    assert!(
        FENCE_READS.with(Cell::get) >= 1,
        "begin_turn with caps clearing saturation must rescan account_recovery_unit_fences"
    );
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert!(
        fixture
            .client
            .recovery_runner_live_counts()
            .await
            .held
            .contains(&route),
        "live fence must be restored after caps change clears saturation"
    );

    // Interleaved `uncover_recovery_coverage` (e.g. post-join or loss import)
    // with unchanged caps and ticket must advance `recovery_fence_revision`,
    // force a `begin_turn` rescan, and restore the live fence.
    ledger
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &route,
                relay: &relay,
                since_seconds: owed.since_seconds,
                until_seconds: now,
                proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();
    let host_debt2 = host.clone();
    let cleared = tokio::spawn(async move {
        host_debt2
            .debt_turn(|_, _| Ok(()))
            .await
            .expect("debt_turn served")
            .expect("debt_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    cleared.await.unwrap();
    assert!(
        fixture
            .client
            .recovery_runner_live_counts()
            .await
            .held
            .is_empty(),
        "covered capture must release its live fence before uncover"
    );
    let rev_before_uncover = ledger.recovery_fence_revision();
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            owed.since_seconds,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    assert!(
        ledger.recovery_fence_revision() > rev_before_uncover,
        "uncover_recovery_coverage must advance recovery_fence_revision"
    );
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_fence_reads))
        .unwrap();
    FENCE_READS.with(|c| c.set(0));
    let host_after_uncover = host.clone();
    let candidate = make_candidate();
    let after_uncover = tokio::spawn(async move {
        host_after_uncover
            .begin_turn(move |turn, admission| {
                super::super::select::begin_batch(
                    turn,
                    admission,
                    &candidate,
                    &[],
                    Some(new_caps),
                    false,
                    &policy,
                    None,
                )
            })
            .await
            .expect("begin_turn served")
            .expect("begin_batch ok")
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    let _ = after_uncover.await.unwrap();
    assert!(
        FENCE_READS.with(Cell::get) >= 1,
        "begin_turn after interleaved uncover must rescan account_recovery_unit_fences"
    );
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert!(
        fixture
            .client
            .recovery_runner_live_counts()
            .await
            .held
            .contains(&route),
        "live fence must be restored after interleaved uncover with unchanged caps and ticket"
    );

    // Interleaved `settle_recovery_unit` clearing `unreachable_streak` /
    // cooldown (simulating a concurrent lane's `Advanced` settlement) must
    // advance `recovery_fence_revision` and trigger a `begin_turn` rescan.
    let rev_before_unreachable = ledger.recovery_fence_revision();
    ledger
        .settle_recovery_unit(
            &route,
            &relay,
            storage_sqlite::RecoveryUnitOutcome::Unreachable,
            &policy.unit,
            now,
        )
        .unwrap();
    assert!(ledger.recovery_fence_revision() > rev_before_unreachable);
    let rev_before_advanced = ledger.recovery_fence_revision();
    ledger
        .settle_recovery_unit(
            &route,
            &relay,
            storage_sqlite::RecoveryUnitOutcome::Advanced,
            &policy.unit,
            now,
        )
        .unwrap();
    assert!(ledger.recovery_fence_revision() > rev_before_advanced);
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_fence_reads))
        .unwrap();
    FENCE_READS.with(|c| c.set(0));
    let host_after_settle = host.clone();
    let candidate = make_candidate();
    let after_settle = tokio::spawn(async move {
        host_after_settle
            .begin_turn(move |turn, admission| {
                super::super::select::begin_batch(
                    turn,
                    admission,
                    &candidate,
                    &[],
                    Some(new_caps),
                    false,
                    &policy,
                    None,
                )
            })
            .await
            .expect("begin_turn served")
            .expect("begin_batch ok")
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    let _ = after_settle.await.unwrap();
    assert!(
        FENCE_READS.with(Cell::get) >= 1,
        "begin_turn after interleaved settlement must rescan account_recovery_unit_fences"
    );
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
}

/// Regression for #4446 review round 2: when a group has two required relays —
/// A with old capture debt that left the frontier (`NoProgress`), and B
/// `Active`, `Unreachable`, fully covered through second `T` with no standing
/// tail — B's empty debt keeps `serves = true` at `T` (so A does not fence).
/// At `T + 1`, B's clock-capped `owed_until` grows by 1 second, stranding the
/// group with zero DB writes or ticket changes. Requiring exact-second match in
/// `LastFencedState` ensures `begin_turn` at `T + 1` rescans and restores A's
/// live fence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_begin_turn_rescans_at_next_second_when_tailless_sibling_debt_grows() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;

    let mut fixture = fixture_on(
        vec!["wss://a.example".into(), "wss://b.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    let ledger = fixture.storage.app_storage();
    let route = group_routes(&fixture.client).pop().unwrap();
    let relay_a = transport_nostr::canonical_relay("wss://a.example");
    let relay_b = transport_nostr::canonical_relay("wss://b.example");
    // Close relay B's group REQ so relay B has no standing live tail (its
    // `owed_until` is capped by `turn.now` and grows from `T` to `T + 1`).
    let mut b_subs: Vec<(String, String)> = Vec::new();
    {
        let observation = fixture.client.adapter.replay_admission().await;
        for source in observation
            .sources()
            .filter(|source| source.group_routes().next().is_some())
        {
            let id = source.id().to_owned();
            for ep in source.endpoints() {
                if transport_nostr::canonical_relay(ep.endpoint().as_str()) == relay_b {
                    b_subs.push((ep.endpoint().as_str().to_owned(), id.clone()));
                }
            }
        }
    }
    assert!(!b_subs.is_empty(), "fixture must subscribe to relay B");
    for (endpoint, id) in b_subs {
        fixture
            .relay
            .close_subscription(&cgka_traits::TransportEndpoint(endpoint), &id, "closed")
            .await;
    }
    let _ = debt_turn_fences(&mut fixture.client).await;
    let policy = RecoveryRunnerPolicy::default();

    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();

    let mut seeded_unfenced = false;
    for _ in 0..3 {
        next_second().await;
        let t = unix_now_seconds();
        let floor = t - 3600;
        ledger
            .widen_recovery_coverage_goals(
                std::slice::from_ref(&route),
                floor,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
        let capture = storage_sqlite::RecoveryCoverageRange {
            since_seconds: t - 600,
            until_seconds: t - 300,
        };
        ledger
            .set_recovery_unit_fences(&route, &relay_a, &[capture])
            .unwrap();
        // Relay A: left frontier (`NoProgress`), still `pursued` (Active, not saturated).
        ledger
            .settle_recovery_unit(
                &route,
                &relay_a,
                storage_sqlite::RecoveryUnitOutcome::NoProgress,
                &policy.unit,
                t,
            )
            .unwrap();
        // Relay B: `Active`, `Unreachable` (left frontier), fully covered from
        // its actual goal floor through `t` with no standing tail -> `serves = true`
        // at `t`, `serves = false` at `t + 1`.
        let b_first_owed = ledger
            .recovery_unit_debt(&route, &relay_b, t)
            .unwrap()
            .first()
            .map_or(floor, |range| range.since_seconds);
        ledger
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: &route,
                    relay: &relay_b,
                    since_seconds: b_first_owed.min(floor),
                    until_seconds: t,
                    proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                }],
                t,
            )
            .unwrap();
        assert!(
            ledger
                .recovery_unit_debt(&route, &relay_b, t)
                .unwrap()
                .is_empty(),
            "relay B must have zero debt through second T"
        );
        ledger
            .settle_recovery_unit(
                &route,
                &relay_b,
                storage_sqlite::RecoveryUnitOutcome::Unreachable,
                &policy.unit,
                t,
            )
            .unwrap();

        let host_debt = host.clone();
        let route_check = route.clone();
        let relay_b_check = relay_b.clone();
        let seeded = tokio::spawn(async move {
            host_debt
                .debt_turn(move |turn, _| Ok(turn.tails.history_end(&route_check, &relay_b_check)))
                .await
                .expect("debt_turn served")
                .expect("debt_turn ok")
        });
        turns.recv().await.unwrap().serve(&mut fixture.client).await;
        let b_tail = seeded.await.unwrap();
        assert_eq!(
            b_tail, None,
            "relay B must have no standing live tail after closing its group REQ"
        );
        if unix_now_seconds() == t {
            assert!(
                fixture
                    .client
                    .recovery_runner_live_counts()
                    .await
                    .held
                    .is_empty(),
                "at second T, covered tail-less sibling B must prevent stranding A's fence"
            );
            seeded_unfenced = true;
            break;
        }
    }
    assert!(
        seeded_unfenced,
        "setup and debt_turn should complete inside second T"
    );

    // Advance to T + 1 with zero DB writes, ticket changes, or caps changes.
    let rev_before = ledger.recovery_fence_revision();
    next_second().await;
    assert_eq!(ledger.recovery_fence_revision(), rev_before);

    let host_begin = host.clone();
    let begun = tokio::spawn(async move {
        host_begin
            .begin_turn(|_, _| Ok(()))
            .await
            .expect("begin_turn served")
            .expect("begin_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    begun.await.unwrap();

    assert!(
        fixture
            .client
            .recovery_runner_live_counts()
            .await
            .held
            .contains(&route),
        "at second T + 1, unchanged-input begin_turn must rescan and restore A's fence once B owes T + 1"
    );
}

mod rejoin;

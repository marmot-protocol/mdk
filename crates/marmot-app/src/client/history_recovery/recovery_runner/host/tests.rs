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

fn direct_app_on(url: String) -> (tempfile::TempDir, crate::MarmotApp) {
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    (dir, app)
}

async fn direct_client_on(url: String) -> (tempfile::TempDir, crate::MarmotApp, AppClient) {
    let (dir, app) = direct_app_on(url);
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

async fn single_relay_fixture() -> Fixture {
    crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on(
        vec!["wss://a.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await
}

async fn held_routes(
    fixture: &Fixture,
) -> std::collections::BTreeSet<TransportReconciliationRoute> {
    fixture.client.recovery_runner_live_counts().await.held
}

async fn empty_group(client: &mut AppClient, name: &str) -> cgka_traits::GroupId {
    client
        .create_group(name, &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
}

async fn published_bob(url: &str) -> (tempfile::TempDir, String, crate::MarmotApp) {
    let dir = tempfile::tempdir().unwrap();
    let bob = crate::AccountHome::open(dir.path())
        .create_account("bob")
        .unwrap();
    let app = process_app(dir.path(), url);
    let mut client = app.client("bob").await.unwrap();
    client.publish_key_package().await.unwrap();
    client.sync().await.unwrap();
    drop(client);
    app.inner.relay_plane.shutdown().await;
    (dir, bob.account_id_hex, app)
}

async fn invite_bob(
    alice: &mut AppClient,
    name: &str,
    bob: &str,
    url: &str,
) -> cgka_traits::GroupId {
    alice
        .create_group_with_options(
            name,
            &[bob],
            crate::AppCreateGroupOptions {
                relays: Some(vec![url.to_owned()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
}

fn group_route(client: &AppClient, group: &cgka_traits::GroupId) -> TransportReconciliationRoute {
    client
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
        .unwrap()
        .route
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
            .debt_turn(None, move |turn, _admission| {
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
        host.surveyed(Arc::new(result.catching_up.clone()));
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
        host.debt_turn(None, |_turn, admission| admission.live_fences())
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

async fn saturated_capture() -> (Fixture, UnitKey, storage_sqlite::RecoveryCoverageRange, u64) {
    let mut fixture = single_relay_fixture().await;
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
    (fixture, UnitKey { route, relay }, owed, now)
}

fn saturated_candidate(
    key: UnitKey,
    owed: storage_sqlite::RecoveryCoverageRange,
    now: u64,
) -> super::super::select::Candidate {
    super::super::select::Candidate {
        key,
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
        blocked: false,
        recheck: false,
    }
}

async fn begin_with_limit(
    host: &Arc<AccountRunnerHost>,
    turns: &mut tokio::sync::mpsc::Receiver<RunnerTurn>,
    client: &mut AppClient,
    candidate: super::super::select::Candidate,
    limit: u32,
) {
    let host = host.clone();
    let caps = transport_nostr_adapter::sweep::RelayCaps {
        max_limit: Some(limit),
        negentropy: false,
    };
    let policy = RecoveryRunnerPolicy::default();
    let begun = tokio::spawn(async move {
        host.begin_turn(move |turn, admission| {
            super::super::select::begin_batch(
                turn,
                admission,
                &candidate,
                &[],
                Some(caps),
                false,
                &policy,
                None,
            )
        })
        .await
        .expect("begin_turn was served")
        .expect("begin_batch succeeded")
    });
    turns.recv().await.unwrap().serve(client).await;
    let _ = begun.await.unwrap();
}

async fn serve_debt_turn(
    host: &Arc<AccountRunnerHost>,
    turns: &mut tokio::sync::mpsc::Receiver<RunnerTurn>,
    client: &mut AppClient,
) {
    let host = host.clone();
    let seeded = tokio::spawn(async move {
        host.debt_turn(None, |_, _| Ok(()))
            .await
            .expect("debt_turn served")
            .expect("debt_turn ok");
    });
    turns.recv().await.unwrap().serve(client).await;
    seeded.await.unwrap();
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
            held_routes(&fixture).await.contains(&route),
            "begin_turn must still push live fences for active persisted debt"
        );

        assert_eq!(
            debt_turn_fences(&mut fixture.client).await,
            Vec::<u64>::new()
        );
        only_the_aged_capture_parked(&fixture, &route, aged);
        assert!(
            held_routes(&fixture).await.is_empty(),
            "debt_turn must clear live fences after housekeeping prunes the aged capture"
        );
    }

    // Part 2: drive real `select::begin_batch` inside `begin_turn` with changed
    // NIP-11 caps on an active saturated unit (zero broken units). Clearing
    // `saturated_second` puts the unit back on the group's frontier and
    // `begin_turn` must immediately re-arm the live fence.
    {
        let (mut fixture, key, owed, now) = saturated_capture().await;
        let ledger = fixture.storage.app_storage();
        let UnitKey { route, relay } = &key;
        let before = ledger.recovery_unit(route, relay).unwrap().unwrap();
        assert_eq!(before.state, storage_sqlite::RecoveryUnitState::Active);
        assert_eq!(before.saturated_second, Some(owed.since_seconds));

        // While saturated at its first owed second, `debt_turn` releases the fence.
        assert_eq!(
            debt_turn_fences(&mut fixture.client).await,
            Vec::<u64>::new()
        );
        assert!(
            held_routes(&fixture).await.is_empty(),
            "saturated unit must release its live fence before caps change"
        );

        // Drive real `select::begin_batch` inside `begin_turn` with updated
        // caps (`max_limit: 500`, zero broken units on the relay).
        let AccountRunner {
            runner, mut turns, ..
        } = fixture.client.build_recovery_runner().await;
        begin_with_limit(
            &runner.host,
            &mut turns,
            &mut fixture.client,
            saturated_candidate(key.clone(), owed, now),
            500,
        )
        .await;

        let after = ledger.recovery_unit(route, relay).unwrap().unwrap();
        assert_eq!(
            after.saturated_second, None,
            "updated NIP-11 caps must clear saturation on the active unit"
        );
        assert!(
            held_routes(&fixture).await.contains(route),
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
    let failed = tokio::spawn(async move { host.debt_turn(None, |_, _| Ok(())).await });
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
    let fixture = single_relay_fixture().await;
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
    let Fixture {
        mut client,
        storage,
        group,
        _dir,
        relay: _relay,
    } = single_relay_fixture().await;
    let ledger = storage.app_storage();
    let first_route = group_routes(&client).pop().unwrap();
    restart_goal_survey(&mut client).await;
    let first_goal = ledger.recovery_coverage_goal(&first_route).unwrap();
    assert!(first_goal.is_some());
    let second_group = empty_group(&mut client, "after the first survey").await;
    let route = group_route(&client, &second_group);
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

    empty_group(&mut client, "first").await;
    empty_group(&mut client, "second").await;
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
    let (bob_dir, bob, _bob_app) = published_bob(&url).await;
    let (_alice_dir, _alice_app, mut alice) = direct_client_on(url.clone()).await;
    let group = invite_bob(&mut alice, "crash", &bob, &url).await;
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
    let route = group_route(&alice, &group);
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
    let (bob_dir, bob, _bob_app) = published_bob(&url).await;

    let (_alice_dir, _alice_app, mut alice) = direct_client_on(url.clone()).await;
    let group = invite_bob(&mut alice, "one shot", &bob, &url).await;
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
// Run the retry timer on Tokio's paused clock after opening the account.
#[tokio::test(flavor = "current_thread")]
async fn failed_route_goal_writes_retry_without_spinning_or_a_new_wake() {
    for failed_steps in [1, 4] {
        failed_route_goal_writes(failed_steps).await;
    }
}

async fn failed_route_goal_writes(failed_steps: usize) {
    let Fixture {
        mut client,
        storage,
        _dir,
        relay: _relay,
        ..
    } = single_relay_fixture().await;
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
    let group = empty_group(&mut client, "goal write failure").await;
    let route = group_route(&client, &group);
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
    for failure in 0..failed_steps {
        let mut step = Box::pin(account.runner.step());
        // Deliver the pending route change between admission and survey.
        // Otherwise admission fails too, and its outstanding one-second
        // timer wins over every survey retry in these back-to-back steps.
        let changes = client.routing.take_route_changes().unwrap();
        assert!(changes.changed, "the failed write must retain the change");
        loop {
            tokio::select! {
                _ = &mut step => panic!("the step skipped admission"),
                turn = account.turns.recv() => {
                    let turn = turn.unwrap();
                    let admission = turn.kind() == super::RunnerTurnKind::Debt;
                    turn.serve(&mut client).await;
                    if admission { break; }
                }
            }
        }
        client.routing.restore_route_changes(changes);
        let before = unix_now_seconds();
        let step = serve_goal_future(&mut client, &mut account.turns, step).await;
        let super::super::Step::Idle {
            next_due: Some(due),
        } = step
        else {
            panic!("a failed goal write must schedule a local retry, not report no debt");
        };
        let delay = 1 << failure;
        assert!(
            (before + delay..=unix_now_seconds() + delay).contains(&due),
            "goal write failure {failure} must retry in {delay}s, got due={due} from {before}"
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
    // Now let the same SQL fault reach both admission and survey. The
    // background loop must retry without another route change.
    tokio::time::pause();
    account.runner.wake.borrow_and_update();
    let mut runner = SpawnedRunner {
        task: account.runner.spawn(),
        handle: account.handle,
        turns: account.turns,
        _refund: account.refund,
    };
    let mut status = client.routing.subscribe_recovery_runner_catching_up();
    tokio::time::timeout(Duration::from_secs(1), runner.next_turn())
        .await
        .expect("the runner tries the pending goal")
        .serve(&mut client)
        .await;
    while let Ok(turn) = tokio::time::timeout(Duration::from_millis(1), runner.next_turn()).await {
        turn.serve(&mut client).await;
    }
    assert_eq!(ledger.recovery_coverage_goal(&route).unwrap(), None);
    faults
        .execute_batch("DROP TRIGGER fail_route_goal")
        .unwrap();
    assert!(
        !woken(&mut wake),
        "removing the fault supplied no unrelated wake"
    );
    tokio::time::timeout(Duration::from_secs((1 << failed_steps) + 1), async {
        loop {
            tokio::select! {
                changed = status.changed() => { changed.unwrap(); break; }
                turn = runner.next_turn() => turn.serve(&mut client).await,
            }
        }
    })
    .await
    .expect("the retry timer publishes the recovered survey");
    assert!(status.borrow().as_ref().unwrap().contains(&route));
    assert!(ledger.recovery_coverage_goal(&route).unwrap().is_some());
    runner.stop(&mut client).await;
    tokio::time::resume();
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
    use cgka_traits::storage::{GroupStorage, StorageError};
    let Fixture {
        mut client,
        storage,
        group,
        _dir,
        relay: _relay,
    } = single_relay_fixture().await;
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
        host.debt_turn(None, move |turn, _| {
            turn.app.recovery_coverage_goal(&read_route)
        }),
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
        host.debt_turn(None, move |turn, _| turn.app.recovery_coverage_goal(&route)),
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
    empty_group(&mut client, "held").await;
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
    // Unreachable privileged loopback port so parallel tests cannot recycle it.
    let relay_url = "ws://127.0.0.1:9/retention-prune-dead";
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
    let group = empty_group(&mut client, "untracked").await;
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
    let group = empty_group(&mut client, "gone").await;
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
    use storage_sqlite::RecoveryLossCause;
    let Fixture {
        mut client,
        storage,
        _dir,
        relay: _relay,
        ..
    } = single_relay_fixture().await;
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
    client.adapter.restore_delivery_overflow_guard(77);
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
    assert!(client.adapter.pending_delivery_overflow().is_some());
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
    empty_group(&mut client, "upgrade").await;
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
    let stalled = empty_group(&mut client, "stalled").await;
    let recovered = empty_group(&mut client, "recovered").await;
    let left = empty_group(&mut client, "left").await;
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
/// window in between were never asked of a relay, so the pass compares them
/// instead of parking them, the next hourly prune finds nothing owed either,
/// and the account never shows a "history may be incomplete" notice
/// (mdk#3040).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_runner_sweeps_rather_than_parks_what_the_open_seeded() {
    let local = published_relay::app_relay().await;
    let (_dir, app) = direct_app_on(local.url().await.to_string());
    // An empty live reply would prove the inbox before the pass compared it.
    let app = app.with_unvouched_relay_replies_for_test();
    let mut client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap().app_storage();
    let inbox = TransportReconciliationRoute::Inbox;
    let relay = client
        .recovery_runner_routes()
        .into_iter()
        .find(|r| r.route == inbox)
        .unwrap()
        .required
        .remove(0);
    let seeded = storage
        .recovery_coverage_goal(&inbox)
        .unwrap()
        .expect("open seeded an inbox goal");
    assert_eq!(
        storage.recovery_unit_debt(&inbox, &relay, seeded).unwrap()[0].since_seconds,
        seeded
    );
    next_second().await;
    assert!(seeded < unix_now_seconds() - 30 * DAY);
    let report = client.run_recovery_runner_pass().await.unwrap();
    assert_eq!(report.advanced, 1);
    assert!(
        storage
            .recovery_coverage_ranges(&inbox, &relay)
            .unwrap()
            .iter()
            .any(|proof| proof.proof == RecoveryCoverageProof::Comparison
                && proof.range.since_seconds == seeded),
        "the pass proved the oldest seeded second"
    );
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
    // after the clock got there. The pass proved what the first prune kept.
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
/// runner so its next survey sees debt incurred during suspend.
// A paused clock lets the startup turns drain before the connectivity edge.
#[tokio::test(flavor = "current_thread")]
async fn connectivity_restored_wakes_idle_recovery_runner() {
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let app = crate::MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let mut client = crate::tests::client_on_app_relay_plane(&app, "alice").await;
    let storage = app.account_storage("alice").unwrap().app_storage();
    cover_inbox(&client, &storage);
    tokio::time::pause();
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
    assert!(surveyed.borrow_and_update().as_ref().unwrap().is_empty());
    assert!(
        tokio::time::timeout(Duration::from_millis(1), runner.next_turn())
            .await
            .is_err()
    );
    let mut wake = wake(&client);
    let inbox = TransportReconciliationRoute::Inbox;
    storage
        .uncover_recovery_coverage(
            std::slice::from_ref(&inbox),
            unix_now_seconds() - HOUR,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    assert!(!woken(&mut wake));
    client.note_connectivity_restored().unwrap();
    assert!(woken(&mut wake));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                changed = surveyed.changed() => { changed.unwrap(); break; }
                turn = runner.next_turn() => turn.serve(&mut client).await,
            }
        }
    })
    .await
    .expect("connectivity wakes a fresh survey");
    assert!(surveyed.borrow().as_ref().unwrap().contains(&inbox));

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
    let (bob_dir, bob, _bob_app) = published_bob(&url).await;

    let (_alice_dir, _alice_app, mut alice) = direct_client_on(url.clone()).await;
    let group = invite_bob(&mut alice, "coalesce-admit", &bob, &url).await;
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
    let route = group_route(&alice, &group);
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
    // 4), installs the new group's route, and projects every message.
    client.publish_key_package().await.unwrap();
    captured.0.lock().unwrap().clear();
    alice.send(&group, b"mixed-before-0").await.unwrap();
    alice.send(&group, b"mixed-before-1").await.unwrap();
    let group2 = invite_bob(&mut alice, "joined-mid-batch", &bob, &url).await;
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
    let admit_task = tokio::spawn(async move { host.admit_staged(mixed_deliveries, None).await });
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
        client
            .routing
            .snapshot()
            .group_routes
            .iter()
            .any(|entry| entry.group_id == group2),
        "mid-batch Welcome must refresh group routes immediately"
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

    let (mut fixture, key, owed, now) = saturated_capture().await;
    let ledger = fixture.storage.app_storage();
    let UnitKey { route, relay } = &key;
    let policy = RecoveryRunnerPolicy::default();
    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = &runner.host;
    let make_candidate = || saturated_candidate(key.clone(), owed, now);

    // Align to a fresh wall-clock second (retrying if the pair happens to
    // straddle a tick under load) so `debt_turn` and `begin_turn` share the
    // same unix second and the no-op skip is deterministic.
    let mut noop_verified = false;
    for _ in 0..3 {
        next_second().await;
        let sec_before = unix_now_seconds();
        serve_debt_turn(host, &mut turns, &mut fixture.client).await;
        fixture
            .storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_fence_reads))
            .unwrap();
        FENCE_READS.with(|c| c.set(0));
        begin_with_limit(host, &mut turns, &mut fixture.client, make_candidate(), 100).await;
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
    begin_with_limit(host, &mut turns, &mut fixture.client, make_candidate(), 500).await;
    assert!(
        FENCE_READS.with(Cell::get) >= 1,
        "begin_turn with caps clearing saturation must rescan account_recovery_unit_fences"
    );
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert!(
        held_routes(&fixture).await.contains(route),
        "live fence must be restored after caps change clears saturation"
    );

    // Interleaved `uncover_recovery_coverage` (e.g. post-join or loss import)
    // with unchanged caps and ticket must advance `recovery_fence_revision`,
    // force a `begin_turn` rescan, and restore the live fence.
    ledger
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route,
                relay,
                since_seconds: owed.since_seconds,
                until_seconds: now,
                proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();
    serve_debt_turn(host, &mut turns, &mut fixture.client).await;
    assert!(
        held_routes(&fixture).await.is_empty(),
        "covered capture must release its live fence before uncover"
    );
    let rev_before_uncover = ledger.recovery_fence_revision();
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(route),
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
    begin_with_limit(host, &mut turns, &mut fixture.client, make_candidate(), 500).await;
    assert!(
        FENCE_READS.with(Cell::get) >= 1,
        "begin_turn after interleaved uncover must rescan account_recovery_unit_fences"
    );
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert!(
        held_routes(&fixture).await.contains(route),
        "live fence must be restored after interleaved uncover with unchanged caps and ticket"
    );

    // Interleaved `settle_recovery_unit` clearing `unreachable_streak` /
    // cooldown (simulating a concurrent lane's `Advanced` settlement) must
    // advance `recovery_fence_revision` and trigger a `begin_turn` rescan.
    let rev_before_unreachable = ledger.recovery_fence_revision();
    ledger
        .settle_recovery_unit(
            route,
            relay,
            storage_sqlite::RecoveryUnitOutcome::Unreachable,
            &policy.unit,
            now,
        )
        .unwrap();
    assert!(ledger.recovery_fence_revision() > rev_before_unreachable);
    let rev_before_advanced = ledger.recovery_fence_revision();
    ledger
        .settle_recovery_unit(
            route,
            relay,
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
    begin_with_limit(host, &mut turns, &mut fixture.client, make_candidate(), 500).await;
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
                .debt_turn(None, move |turn, _| {
                    Ok(turn.tails.history_end(&route_check, &relay_b_check))
                })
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
                held_routes(&fixture).await.is_empty(),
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
    // First exercise the paused scoped-refresh path with an empty scope
    // (simulating a quiet two-relay group under pause): because the group was
    // recorded as clock-sensitive at T + 1, the paused turn MUST recompute it
    // and restore A's live fence instead of reusing the stale unfenced plan
    // from T, while keeping `full_state.computed_at` distinct from `T + 1`.
    let rev_before = ledger.recovery_fence_revision();
    next_second().await;
    assert_eq!(ledger.recovery_fence_revision(), rev_before);

    let host_paused = host.clone();
    let paused = tokio::spawn(async move {
        host_paused
            .debt_turn(None, |_, admission| {
                admission.set_paused_refresh_scope(std::collections::BTreeSet::new());
                Ok(())
            })
            .await
            .expect("paused debt_turn served")
            .expect("paused debt_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    paused.await.unwrap();

    assert!(
        held_routes(&fixture).await.contains(&route),
        "at second T + 1, paused scoped refresh must recompute expired clock-sensitive quiet group and restore A's fence"
    );
    {
        let cached = host
            .last_fenced
            .lock()
            .unwrap()
            .clone()
            .expect("last_fenced populated");
        assert!(
            cached.full_state.computed_at < cached.last_state.computed_at,
            "paused scoped refresh must keep full_state.computed_at ({}) distinct from scoped last_state.computed_at ({})",
            cached.full_state.computed_at,
            cached.last_state.computed_at,
        );
    }

    // Re-cover B through a fresh second T2 so the group is unfenced again at
    // T2, then verify an unchanged-input `begin_turn` at T2 + 1 also rescans.
    let mut reseeded_unfenced = false;
    for _ in 0..3 {
        next_second().await;
        let t2 = unix_now_seconds();
        ledger
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: &route,
                    relay: &relay_b,
                    since_seconds: t2 - HOUR,
                    until_seconds: t2,
                    proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                }],
                t2,
            )
            .unwrap();
        serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
        if unix_now_seconds() == t2 {
            assert!(held_routes(&fixture).await.is_empty());
            reseeded_unfenced = true;
            break;
        }
    }
    assert!(
        reseeded_unfenced,
        "re-covering B and debt_turn should complete inside second T2"
    );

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
        held_routes(&fixture).await.contains(&route),
        "at second T + 1, unchanged-input begin_turn must rescan and restore A's fence once B owes T + 1"
    );
}

/// `AccountRunnerHost::turn` and `debt_turn`'s live-coverage write
/// (`recovery_runner_live_state` -> `record_recovery_coverage_since`) run
/// synchronous storage work via `run_blocking_in_place` when opted in so a
/// slow recovery storage turn or reconnect coverage write never starves a
/// single async worker thread (`mdk#4625`).
#[test]
fn account_runner_host_turn_does_not_starve_single_async_worker() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    static COVERAGE_PARK: Mutex<
        Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
    > = Mutex::new(None);
    static COVERAGE_PARKED_ONCE: AtomicBool = AtomicBool::new(false);

    fn park_on_coverage_write(event: TraceEvent<'_>) {
        let TraceEvent::Stmt(_, sql) = event else {
            return;
        };
        if !sql.contains("INTO account_recovery_coverage\n")
            && !sql.contains("INTO account_recovery_coverage ")
        {
            return;
        }
        if COVERAGE_PARKED_ONCE.swap(true, Ordering::SeqCst) {
            return;
        }
        let pair = COVERAGE_PARK.lock().unwrap().take();
        if let Some((entered_tx, release_rx)) = pair {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();

    let (_runner, host, mut turns, mut fixture) = rt.block_on(async {
        let mut fixture = fixture().await;
        fixture
            .client
            .runtime
            .set_block_in_place_on_multi_thread(true);
        let AccountRunner { runner, turns, .. } = fixture.client.build_recovery_runner().await;
        let host = runner.host.clone();
        (runner, host, turns, fixture)
    });

    let turn_task = rt.spawn(async move {
        host.turn(move |_turn| {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            7u32
        })
        .await
    });
    let serve_task = rt.spawn(async move {
        let turn = turns.recv().await.expect("turn queued");
        turn.serve(&mut fixture.client).await;
        fixture
    });

    let entered = entered_rx.recv_timeout(Duration::from_secs(10));

    // While the blocking closure is parked inside `turn.serve`, the 1-worker
    // runtime must still schedule and complete an independent async probe.
    // Use an OS wall-clock deadline outside `rt` and always release the
    // blocking closure before asserting so a regression fails cleanly instead
    // of hanging CI.
    let probe_result = if entered.is_ok() {
        let (probe_tx, probe_rx) = std::sync::mpsc::channel();
        let _probe = rt.spawn(async move {
            let _ = probe_tx.send(99u32);
        });
        Some(probe_rx.recv_timeout(Duration::from_secs(10)))
    } else {
        None
    };
    let _ = release_tx.send(());
    entered.expect("runner turn entered blocking closure");
    assert_eq!(
        probe_result
            .unwrap()
            .expect("single async worker must stay responsive during runner turn"),
        99
    );
    let result = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), turn_task)
            .await
            .expect("runner turn finishes after release")
            .unwrap()
    });
    assert_eq!(result, Some(7));
    let mut fixture = rt.block_on(serve_task).unwrap();

    // Phase 2: exercise `debt_turn` -> `recovery_runner_live_state` ->
    // `record_recovery_coverage_since` with a non-empty reconnect coverage
    // write parked inside SQLite while verifying the sole async worker stays
    // responsive to an independent async probe.
    let (cov_entered_tx, cov_entered_rx) = std::sync::mpsc::channel();
    let (cov_release_tx, cov_release_rx) = std::sync::mpsc::channel();
    COVERAGE_PARKED_ONCE.store(false, Ordering::SeqCst);
    *COVERAGE_PARK.lock().unwrap() = Some((cov_entered_tx, cov_release_rx));
    let (_runner2, host2, mut turns2) = rt.block_on(async {
        crate::client::history_recovery::recovery_coverage::scenario_tests::reactivate_client(
            &mut fixture.client,
        )
        .await;
        let read = fixture.client.recovery_runner_live_counts().await;
        fixture.client.fence_live_frames(read.ticket, &[]).await;
        let AccountRunner { runner, turns, .. } = fixture.client.build_recovery_runner().await;
        let host = runner.host.clone();
        fixture
            .storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(park_on_coverage_write),
            )
            .unwrap();
        (runner, host, turns)
    });

    let (debt_done_tx, mut debt_done_rx) = tokio::sync::oneshot::channel();
    let debt_task = rt.spawn(async move {
        let out = host2.debt_turn(None, |_, _| Ok(42u32)).await;
        let _ = debt_done_tx.send(());
        out
    });
    let serve_debt_task = rt.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut debt_done_rx => break,
                Some(turn) = turns2.recv() => {
                    turn.serve(&mut fixture.client).await;
                }
            }
        }
        fixture
    });

    let cov_entered = cov_entered_rx.recv_timeout(Duration::from_secs(10));
    let cov_probe_result = if cov_entered.is_ok() {
        let (cov_probe_tx, cov_probe_rx) = std::sync::mpsc::channel();
        let _cov_probe = rt.spawn(async move {
            let _ = cov_probe_tx.send(123u32);
        });
        Some(cov_probe_rx.recv_timeout(Duration::from_secs(10)))
    } else {
        None
    };
    let _ = cov_release_tx.send(());
    *COVERAGE_PARK.lock().unwrap() = None;
    cov_entered.expect("debt_turn entered record_recovery_coverage_since write");
    assert_eq!(
        cov_probe_result
            .unwrap()
            .expect("single async worker must stay responsive during reconnect coverage write"),
        123
    );
    let debt_result = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), debt_task)
            .await
            .expect("debt_turn finishes after coverage write release")
            .unwrap()
    });
    assert_eq!(debt_result.expect("debt_turn served").unwrap(), 42);
    let fixture = rt.block_on(serve_debt_task).unwrap();
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    drop(fixture);
}

/// Public one-shot `MarmotApp::sync_account()` drives `AccountRunnerHost` turns
/// on the caller's future without the worker `block_in_place` opt-in, so a
/// caller running inside a `LocalSet` on a multi-thread runtime must never
/// panic (`mdk#4625`).
#[test]
fn sync_account_survives_local_set_on_multi_thread_runtime() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let relay = published_relay::app_relay().await;
                let url = relay.url().await.to_string();
                let endpoint = transport_nostr::canonical_relay(&url);
                let dir = tempfile::tempdir().unwrap();
                crate::AccountHome::open(dir.path())
                    .create_account("alice")
                    .unwrap();
                let config =
                    crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
                let app = crate::MarmotApp::with_relay_and_config(dir.path(), &url, config)
                    .with_unvouched_relay_replies_for_test();
                // Seed real inbox debt so `sync_account` actually runs an
                // in-place `AccountRunnerHost` recovery pass inside `LocalSet`.
                let now = unix_now_seconds();
                let route = TransportReconciliationRoute::Inbox;
                let storage = app.account_storage("alice").unwrap().app_storage();
                storage
                    .widen_recovery_coverage_goals(
                        std::slice::from_ref(&route),
                        now.saturating_sub(HOUR),
                        storage_sqlite::CopyFloorReason::Clamp,
                    )
                    .unwrap();
                assert!(
                    !storage
                        .recovery_unit_debt(&route, &endpoint, now.saturating_sub(1))
                        .unwrap()
                        .is_empty()
                );

                let _summary = app
                    .sync_account("alice")
                    .await
                    .expect("sync_account opened client")
                    .expect("sync_account completed without sync failure");
                assert!(
                    storage.recovery_unit(&route, &endpoint).unwrap().is_some(),
                    "sync_account must execute the in-place recovery pass inside LocalSet"
                );
                assert!(
                    storage
                        .recovery_unit_debt(&route, &endpoint, now.saturating_sub(1))
                        .unwrap()
                        .is_empty(),
                    "in-place recovery pass must clear the seeded inbox debt inside LocalSet"
                );
                drop(storage);
                app.inner.relay_plane.shutdown().await;
                app.close_storage().unwrap();
            })
            .await;
    });
}

/// A complete paused worker wake — including a successful held-route sweep
/// (`Step::Ran(Advanced)`) that commits coverage via `scoped_turn` AND its
/// immediately following paused wake (`Step::Idle`) — must keep recovery-ledger
/// SQLite work bounded when the quiet fenced + epoch-gap ledger grows while the
/// held-route workload stays fixed (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_worker_wake_keeps_sqlite_work_bounded_as_quiet_fenced_ledger_grows() {
    use super::super::{PriorityHints, RecoveryRunnerHandle, Step};
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::collections::BTreeSet;

    thread_local! {
        static LEDGER_STEPS: std::cell::RefCell<(
            i64,
            std::collections::HashMap<String, i32>,
            Vec<String>,
        )> = std::cell::RefCell::new((0, std::collections::HashMap::new(), Vec::new()));
    }
    fn is_ledger_sql(sql: &str) -> bool {
        sql.contains("account_recovery_coverage")
            || sql.contains("account_recovery_units")
            || sql.contains("account_recovery_unit_spans")
            || sql.contains("account_recovery_unit_fences")
            || sql.contains("account_recovery_route_pacing")
            || sql.contains("account_recovery_route_budget")
            || sql.contains("account_recovery_epoch_gaps")
            || sql.contains("account_recovery_staged")
    }
    fn watch_ledger(event: TraceEvent<'_>) {
        LEDGER_STEPS.with_borrow_mut(|(total, starts, statements)| match event {
            TraceEvent::Stmt(stmt, raw_sql) => {
                let sql = stmt.sql().into_owned();
                if is_ledger_sql(&sql) {
                    starts
                        .entry(sql)
                        .or_insert_with(|| stmt.get_status(rusqlite::StatementStatus::VmStep));
                    statements.push(stmt.expanded_sql().unwrap_or_else(|| raw_sql.to_owned()));
                }
            }
            TraceEvent::Profile(stmt, _) => {
                let sql = stmt.sql();
                if let Some(before) = starts.remove(sql.as_ref()) {
                    *total +=
                        i64::from(stmt.get_status(rusqlite::StatementStatus::VmStep) - before);
                }
            }
            _ => {}
        });
    }

    async fn serve_step(
        runner: &mut RecoveryRunner<AccountRunnerHost>,
        turns: &mut tokio::sync::mpsc::Receiver<RunnerTurn>,
        client: &mut AppClient,
    ) -> Step {
        let step_fut = runner.step();
        tokio::pin!(step_fut);
        loop {
            tokio::select! {
                outcome = &mut step_fut => return outcome,
                Some(turn) = turns.recv() => {
                    turn.serve(client).await;
                }
            }
        }
    }

    struct HeldSweepTarget<'a> {
        route: &'a TransportReconciliationRoute,
        relay: &'a str,
        floor: u64,
        expected_catching_up: &'a [TransportReconciliationRoute],
    }

    async fn run_paused_sweep_and_followup_wake(
        runner: &mut RecoveryRunner<AccountRunnerHost>,
        handle: &RecoveryRunnerHandle,
        target: &HeldSweepTarget<'_>,
        turns: &mut tokio::sync::mpsc::Receiver<RunnerTurn>,
        client: &mut AppClient,
        storage: &storage_sqlite::SqliteAccountStorage,
    ) -> (i64, Vec<String>) {
        let held_route = target.route;
        let relay = target.relay;
        let floor = target.floor;
        let ledger = storage.app_storage();
        let now = unix_now_seconds();
        // Seed actual coverage on `held_route` before the unpaused seed turn so
        // the post-pause route-local uncover deletes real `account_recovery_coverage`
        // rows (bumping `recovery_fence_revision()` while leaving
        // `recovery_non_uncover_fence_revision()` unchanged).
        ledger
            .widen_recovery_coverage_goals(
                std::slice::from_ref(held_route),
                floor,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
        ledger
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: held_route,
                    relay,
                    since_seconds: floor,
                    until_seconds: now,
                    proof: RecoveryCoverageProof::SweepSlice,
                }],
                now,
            )
            .unwrap();
        ledger
            .set_recovery_unit_fences(
                held_route,
                relay,
                &[storage_sqlite::RecoveryCoverageRange {
                    since_seconds: now.saturating_sub(60),
                    until_seconds: now,
                }],
            )
            .unwrap();
        // Prime `last_fenced`, `known_catching_up`, and `catching_up_status_mark`
        // via one unpaused survey turn (representing steady-state foreground
        // operation before the app moves to background/paused, after live-REQ
        // counts are acknowledged and their fences reconciled).
        {
            let seed_fut = runner.survey_for_pick(None);
            tokio::pin!(seed_fut);
            let seeded = loop {
                tokio::select! {
                    outcome = &mut seed_fut => break outcome,
                    Some(turn) = turns.recv() => {
                        turn.serve(client).await;
                    }
                }
            };
            assert!(
                !matches!(seeded, Err(super::super::PrepareExit::Stopped)),
                "unpaused seed survey must succeed before pausing"
            );
        }
        for route in target.expected_catching_up {
            assert!(
                runner.known_catching_up.contains(route),
                "quiet catching-up route must be published in known_catching_up before pausing"
            );
        }
        client.pause_maintenance();
        // Run the first paused survey turn before tracing steady-state paused
        // wakes: `settled_captures` and `settled_staged` are initialized lazily
        // on the first paused turn (not during unpaused operation) and reused
        // across all subsequent paused wakes.
        {
            let prime_paused_fut = runner.survey_for_pick(None);
            tokio::pin!(prime_paused_fut);
            let primed = loop {
                tokio::select! {
                    outcome = &mut prime_paused_fut => break outcome,
                    Some(turn) = turns.recv() => {
                        turn.serve(client).await;
                    }
                }
            };
            assert!(
                !matches!(primed, Err(super::super::PrepareExit::Stopped)),
                "initial paused priming survey must succeed"
            );
        }
        handle.set_hints(PriorityHints {
            held: BTreeSet::from([held_route.clone()]),
            window: BTreeSet::new(),
        });

        // Exercise a real route-local uncover on `held_route` AFTER seeding and
        // pausing: removing the seeded coverage row advances BOTH
        // `recovery_coverage_mark()` and `recovery_fence_revision()` while
        // keeping `recovery_non_uncover_fence_revision()` stable so the host
        // and admission refresh only `held_route` instead of rescanning all
        // quiet active live-count groups.
        let mark_before_uncover = ledger.recovery_coverage_mark().unwrap();
        let rev_before_uncover = ledger.recovery_fence_revision();
        let non_uncover_before = ledger.recovery_non_uncover_fence_revision();
        ledger
            .uncover_recovery_coverage(
                std::slice::from_ref(held_route),
                floor,
                storage_sqlite::CopyFloorReason::Loss,
            )
            .unwrap();
        assert!(
            ledger.recovery_coverage_mark().unwrap() > mark_before_uncover,
            "route-local uncover after pausing must advance recovery_coverage_mark"
        );
        assert!(
            ledger.recovery_fence_revision() > rev_before_uncover,
            "deleting real coverage on held_route must advance recovery_fence_revision"
        );
        assert_eq!(
            ledger.recovery_non_uncover_fence_revision(),
            non_uncover_before,
            "route-local uncover must leave recovery_non_uncover_fence_revision unchanged"
        );

        LEDGER_STEPS.with_borrow_mut(|state| {
            state.0 = 0;
            state.1.clear();
            state.2.clear();
        });
        storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT | TraceEventCodes::SQLITE_TRACE_PROFILE,
                Some(watch_ledger),
            )
            .unwrap();

        let after_seed = runner.host.last_fenced.lock().unwrap().clone().unwrap();

        // 1. Paused held-route sweep executes and settles coverage via `scoped_turn`.
        let sweep_step = serve_step(runner, turns, client).await;
        match sweep_step {
            Step::Ran(summary) => {
                assert_eq!(summary.key.route, *held_route);
                assert_eq!(
                    summary.outcome,
                    storage_sqlite::RecoveryUnitOutcome::Advanced
                );
            }
            _ => panic!("paused held-route sweep must run and advance"),
        }
        let after_sweep = runner.host.last_fenced.lock().unwrap().clone().unwrap();
        let rev_after_sweep = ledger.recovery_fence_revision();
        assert_eq!(
            after_sweep.last_state.fence_revision, rev_after_sweep,
            "scoped sweep staging + settlement must keep last_fenced revision in sync"
        );
        assert!(
            after_sweep.dirty_routes.contains(held_route),
            "scoped sweep settlement must record held_route as dirty for the follow-up wake"
        );
        assert!(
            after_sweep.full_state == after_seed.full_state,
            "paused sweep must not trigger a full-account fence refresh"
        );

        // 2. Following paused wake immediately after settlement must stay scoped
        //    (reusing quiet fences via `dirty_routes`) instead of falling back
        //    to a full-account fence/epoch-gap scan.
        let followup_step = serve_step(runner, turns, client).await;
        assert!(
            matches!(followup_step, Step::Idle { .. }),
            "following paused wake after clearing held-route debt should finish Idle"
        );
        let after_followup = runner.host.last_fenced.lock().unwrap().clone().unwrap();
        assert!(
            after_followup.dirty_routes.is_empty(),
            "follow-up scoped refresh must drain dirty_routes"
        );
        assert!(
            after_followup.full_state == after_seed.full_state,
            "follow-up paused wake after scoped settlement must not fall back to a full fence scan"
        );
        for route in target.expected_catching_up {
            assert!(
                runner.known_catching_up.contains(route),
                "held-route paused sweep must preserve untouched quiet routes in known_catching_up"
            );
        }

        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        client.resume_maintenance();
        LEDGER_STEPS.with_borrow(|state| (state.0, state.2.clone()))
    }

    let server = published_relay::app_relay().await;
    let url = server.url().await.to_string();
    let relay = transport_nostr::canonical_relay(&url);
    // Unreachable privileged loopback port so parallel tests cannot recycle it.
    let dead_url = "ws://127.0.0.1:9/paused-wake-dead".to_owned();
    let dead_relay = transport_nostr::canonical_relay(&dead_url);
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let config = crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let app = crate::MarmotApp::with_relay_and_config(dir.path(), &url, config)
        .with_unvouched_relay_replies_for_test();
    let mut client = app.client("alice").await.unwrap();
    client.prepare_transport().await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    let now = unix_now_seconds();
    let floor = now.saturating_sub(HOUR);
    let policy = RecoveryRunnerPolicy::default();

    async fn create_group_route(
        client: &mut AppClient,
        name: &str,
        now: u64,
    ) -> (cgka_traits::GroupId, TransportReconciliationRoute) {
        let group_id = empty_group(client, name).await;
        let route = client
            .recovery_runner_routes_at(now)
            .unwrap()
            .into_iter()
            .find(|route| route.group_id.as_deref() == Some(group_id.as_slice()))
            .expect("created group has runner route")
            .route;
        (group_id, route)
    }

    let relay_caps = app
        .inner
        .relay_caps
        .caps_with_policy(&relay, &app.inner.config.relay_safety_policy())
        .await
        .map(|caps| storage_sqlite::RecoveryRelayCaps {
            max_limit: caps.max_limit,
            negentropy: caps.negentropy,
        });
    let (_, held_route) = create_group_route(&mut client, "held-group", now).await;
    let seed_quiet = |ledger: &storage_sqlite::SqliteAppStorage,
                      group_id: &cgka_traits::GroupId,
                      route: &TransportReconciliationRoute| {
        ledger
            .widen_recovery_coverage_goals(
                std::slice::from_ref(route),
                floor,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
        let slices: Vec<_> = (0u64..10)
            .map(|i| storage_sqlite::RecoveryCoverageSlice {
                route,
                relay: &relay,
                since_seconds: floor + i * 20,
                until_seconds: floor + i * 20 + 5,
                proof: storage_sqlite::RecoveryCoverageProof::LiveBoundary,
            })
            .collect();
        ledger.record_recovery_coverage(&slices, now).unwrap();
        ledger
            .begin_recovery_unit_attempt(route, &relay, relay_caps, now)
            .unwrap();
        ledger
            .settle_recovery_unit(
                route,
                &relay,
                storage_sqlite::RecoveryUnitOutcome::Refused,
                &policy.unit,
                now,
            )
            .unwrap();
        ledger
            .set_recovery_unit_fences(
                route,
                &relay,
                &[storage_sqlite::RecoveryCoverageRange {
                    since_seconds: now.saturating_sub(30),
                    until_seconds: now,
                }],
            )
            .unwrap();
        // Seed a parked/given-up epoch gap on each quiet group so growing the
        // quiet ledger also grows `account_recovery_epoch_gaps`.
        ledger
            .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
                group_id_hex: hex::encode(group_id.as_slice()),
                stalled_epoch: 5,
            }])
            .unwrap();
        let ticket = ledger
            .recovery_epoch_gap(group_id.as_slice())
            .unwrap()
            .expect("armed quiet epoch gap")
            .ticket;
        assert!(
            ledger
                .begin_recovery_epoch_gap_retry_scoped(
                    ticket,
                    &[storage_sqlite::RecoveryEpochGapScope {
                        route,
                        since_seconds: floor,
                        relays: std::slice::from_ref(&relay),
                    }],
                    now,
                )
                .unwrap()
        );
        assert!(
            ledger
                .finish_recovery_epoch_gap_retry(ticket, 1, now, 30, true)
                .unwrap()
        );
    };

    let ledger = storage.app_storage();
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&held_route),
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();

    // Wait until every group's live REQ has settled its initial EOSE so
    // background live-tail writes do not race the paused measurement window.
    async fn settle_live_tails(
        client: &mut AppClient,
        ledger: &storage_sqlite::SqliteAppStorage,
        routes: &[TransportReconciliationRoute],
        relay: &str,
    ) {
        client.sync_runtime_groups().await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                client.synchronize_native_replay().await.unwrap();
                while client.admit_native_turn(None).await.unwrap() {}
                let live = client.recovery_runner_live_counts().await;
                if !live.held.is_empty() {
                    client.fence_live_frames(live.ticket, &[]).await;
                }
                let (tails, _) = client
                    .recovery_runner_live_state(ledger, unix_now_seconds())
                    .await;
                if routes
                    .iter()
                    .all(|route| tails.history_end(route, relay).is_some())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("live group subscriptions settled EOSE");
    }

    // Small quiet baseline: 2 active quiet groups whose initial live REQs
    // receive stored history (producing non-empty `LiveCount` captures that
    // remain visible after ticket acknowledgment) plus fenced + parked-epoch-gap
    // state, and one active (non-broken) quiet group holding a staged event
    // behind its lagging frontier so `begin_turn` -> `plan_unit` ->
    // `Admission::backpressured` crosses the staging threshold on its fresh
    // `Admission`.
    let mut all_routes = vec![held_route.clone()];
    let mut base_quiet = Vec::new();
    for i in 0..2 {
        let (quiet_gid, quiet_route) =
            create_group_route(&mut client, &format!("quiet-base-{i}"), now).await;
        client
            .send(&quiet_gid, b"quiet-live-history")
            .await
            .unwrap();
        all_routes.push(quiet_route.clone());
        base_quiet.push((quiet_gid, quiet_route));
    }
    let mut catching_up_quiet = Vec::new();
    for i in 0..2 {
        let (_, quiet_route) =
            create_group_route(&mut client, &format!("quiet-catching-up-base-{i}"), now).await;
        all_routes.push(quiet_route.clone());
        catching_up_quiet.push(quiet_route);
    }
    let (_, lagging_quiet_route) = create_group_route(&mut client, "quiet-lagging", now).await;
    all_routes.push(lagging_quiet_route.clone());
    settle_live_tails(&mut client, &ledger, &all_routes, &relay).await;
    for (quiet_gid, quiet_route) in &base_quiet {
        seed_quiet(&ledger, quiet_gid, quiet_route);
    }
    ledger
        .widen_recovery_coverage_goals(
            &catching_up_quiet,
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    let stage_quiet_backlog = |ledger: &storage_sqlite::SqliteAppStorage,
                               routes: &[TransportReconciliationRoute],
                               per_route: usize,
                               id_salt: u16| {
        for (route_idx, route) in routes.iter().enumerate() {
            let TransportReconciliationRoute::Group(transport_group_id) = route else {
                panic!("quiet catching-up route must be a group route");
            };
            let events: Vec<cgka_traits::TransportDelivery> = (0..per_route)
                .map(|event_idx| {
                    let mut id = [0u8; 32];
                    id[..2].copy_from_slice(&id_salt.to_be_bytes());
                    id[2..6].copy_from_slice(&(route_idx as u32).to_be_bytes());
                    id[6..10].copy_from_slice(&(event_idx as u32).to_be_bytes());
                    id[31] = 0x9e;
                    cgka_traits::TransportDelivery {
                        account_id: cgka_traits::MemberId::new(vec![0x01; 32]),
                        group_id_hint: None,
                        message: cgka_traits::TransportMessage {
                            id: cgka_traits::MessageId::new(id.to_vec()),
                            payload: id.to_vec(),
                            timestamp: cgka_traits::Timestamp(now.saturating_sub(10)),
                            causal_deps: Vec::new(),
                            source: cgka_traits::TransportSource("nostr".to_owned()),
                            envelope: cgka_traits::TransportEnvelope::GroupMessage {
                                transport_group_id: transport_group_id.to_vec(),
                            },
                        },
                        received_at: cgka_traits::Timestamp(now.saturating_sub(10)),
                        source: cgka_traits::TransportDeliverySource {
                            transport: cgka_traits::TransportSource("nostr".to_owned()),
                            plane: cgka_traits::TransportDeliveryPlane::Group,
                            endpoint: None,
                            subscription_id: Some("recovery".to_owned()),
                            wire: None,
                        },
                    }
                })
                .collect();
            let mark = ledger.recovery_coverage_mark().unwrap();
            let staged = ledger
                .stage_recovery_slice(
                    &storage_sqlite::RecoveryStagedSlice {
                        route,
                        relay: &relay,
                        events: &events,
                        fetched_bytes: (per_route as u64) * 32,
                        covered: &[],
                        proof: RecoveryCoverageProof::SweepSlice,
                        mark,
                    },
                    now,
                )
                .unwrap();
            assert_eq!(
                staged.staged, per_route,
                "every quiet backlog event must be staged behind its frontier"
            );
        }
    };
    // Stage 2 rows on each of the 2 baseline quiet catching-up routes (4 rows
    // across 2 routes) behind their frontiers.
    stage_quiet_backlog(&ledger, &catching_up_quiet, 2, 1);
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&lagging_quiet_route),
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    let TransportReconciliationRoute::Group(quiet_transport_group_id) = lagging_quiet_route else {
        panic!("lagging quiet route must be a group route");
    };
    let staged_delivery = cgka_traits::TransportDelivery {
        account_id: cgka_traits::MemberId::new(vec![0x01; 32]),
        group_id_hint: None,
        message: cgka_traits::TransportMessage {
            id: cgka_traits::MessageId::new(vec![0x5a; 32]),
            payload: vec![0x5a; 32],
            timestamp: cgka_traits::Timestamp(now.saturating_sub(10)),
            causal_deps: Vec::new(),
            source: cgka_traits::TransportSource("nostr".to_owned()),
            envelope: cgka_traits::TransportEnvelope::GroupMessage {
                transport_group_id: quiet_transport_group_id.to_vec(),
            },
        },
        received_at: cgka_traits::Timestamp(now.saturating_sub(10)),
        source: cgka_traits::TransportDeliverySource {
            transport: cgka_traits::TransportSource("nostr".to_owned()),
            plane: cgka_traits::TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: Some("recovery".to_owned()),
            wire: None,
        },
    };
    let mark = ledger.recovery_coverage_mark().unwrap();
    let staged = ledger
        .stage_recovery_slice(
            &storage_sqlite::RecoveryStagedSlice {
                route: &lagging_quiet_route,
                relay: &relay,
                events: &[staged_delivery],
                fetched_bytes: 32,
                covered: &[],
                proof: RecoveryCoverageProof::SweepSlice,
                mark,
            },
            now,
        )
        .unwrap();
    assert_eq!(staged.staged, 1, "quiet backlog row must be staged");

    // Populate `account_recovery_coverage_released` via an actual receipt
    // release (`discard_undecodable_staged_recovery_event` -> `uncover_second_tx`)
    // so `recovery_coverage_newest_released` does NOT take its empty-table fast
    // path and `LiveCoverage`'s incremental released-bounds cache is exercised
    // across both `small` (2 quiet) and `large` (22 quiet) phases.
    let TransportReconciliationRoute::Group(held_transport_group_id) = held_route else {
        panic!("held route must be a group route");
    };
    let released_second = now.saturating_sub(30);
    let released_event_id = [0x6b; 32];
    let released_delivery = cgka_traits::TransportDelivery {
        account_id: cgka_traits::MemberId::new(vec![0x01; 32]),
        group_id_hint: None,
        message: cgka_traits::TransportMessage {
            id: cgka_traits::MessageId::new(released_event_id.to_vec()),
            payload: vec![0x6b; 32],
            timestamp: cgka_traits::Timestamp(released_second),
            causal_deps: Vec::new(),
            source: cgka_traits::TransportSource("nostr".to_owned()),
            envelope: cgka_traits::TransportEnvelope::GroupMessage {
                transport_group_id: held_transport_group_id.to_vec(),
            },
        },
        received_at: cgka_traits::Timestamp(released_second),
        source: cgka_traits::TransportDeliverySource {
            transport: cgka_traits::TransportSource("nostr".to_owned()),
            plane: cgka_traits::TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: Some("recovery".to_owned()),
            wire: None,
        },
    };
    let mark = ledger.recovery_coverage_mark().unwrap();
    ledger
        .stage_recovery_slice(
            &storage_sqlite::RecoveryStagedSlice {
                route: &held_route,
                relay: &relay,
                events: &[released_delivery],
                fetched_bytes: 32,
                covered: &[],
                proof: RecoveryCoverageProof::SweepSlice,
                mark,
            },
            now,
        )
        .unwrap();
    assert!(
        ledger
            .discard_undecodable_staged_recovery_event(&released_event_id)
            .unwrap(),
        "discarding staged event must release its receipt into account_recovery_coverage_released"
    );
    assert_eq!(
        ledger
            .recovery_coverage_newest_released(std::slice::from_ref(&held_route))
            .unwrap()
            .get(&held_route),
        Some(&released_second),
        "account_recovery_coverage_released must be non-empty before bounded-work measurements"
    );

    let AccountRunner {
        mut runner,
        handle,
        mut turns,
        ..
    } = client.build_recovery_runner().await;
    runner.policy.staging.group_events = 1;
    assert!(
        ledger.staged_recovery_total().unwrap().events >= runner.policy.staging.group_events,
        "staged backlog must cross group_events threshold so begin_turn exercises backpressured()"
    );

    let target = HeldSweepTarget {
        route: &held_route,
        relay: &relay,
        floor,
        expected_catching_up: &catching_up_quiet,
    };
    let (small_steps, small_stmts) = run_paused_sweep_and_followup_wake(
        &mut runner,
        &handle,
        &target,
        &mut turns,
        &mut client,
        &storage,
    )
    .await;
    assert!(
        small_steps > 0,
        "paused sweep + follow-up wake should query held route ledger"
    );

    // Grow the quiet fenced + catching-up ledger by 10x (20 extra active quiet
    // groups with non-empty live counts, goals, 10 coverage slices, parked
    // spans, broken unit rows, route budget rows, armed live-REQ fences, and
    // parked epoch gaps, plus 20 extra active quiet catching-up groups tracked
    // in `runner.known_catching_up`).
    let mut grown_quiet = Vec::new();
    for i in 0..20 {
        let (quiet_gid, quiet_route) =
            create_group_route(&mut client, &format!("quiet-grown-{i}"), now).await;
        client
            .send(&quiet_gid, b"quiet-live-history")
            .await
            .unwrap();
        all_routes.push(quiet_route.clone());
        grown_quiet.push((quiet_gid, quiet_route));
    }
    let mut grown_catching_up = Vec::new();
    for i in 0..20 {
        let (_, quiet_route) =
            create_group_route(&mut client, &format!("quiet-catching-up-grown-{i}"), now).await;
        all_routes.push(quiet_route.clone());
        grown_catching_up.push(quiet_route);
    }
    settle_live_tails(&mut client, &ledger, &all_routes, &relay).await;
    let live_counts = client.recovery_runner_live_counts().await;
    for (_, quiet_route) in base_quiet.iter().chain(grown_quiet.iter()) {
        assert!(
            live_counts
                .counts
                .iter()
                .any(|count| count.capture().is_some() && count.routes.contains(quiet_route)),
            "active quiet group must retain a visible non-empty live count capture"
        );
    }
    for (quiet_gid, quiet_route) in &grown_quiet {
        seed_quiet(&ledger, quiet_gid, quiet_route);
    }
    ledger
        .widen_recovery_coverage_goals(
            &grown_catching_up,
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    // Grow the quiet staging backlog by ~100x in rows (400 extra rows) and 10x
    // in routes (20 extra quiet staged routes) waiting behind their frontiers.
    stage_quiet_backlog(&ledger, &grown_catching_up, 20, 2);
    assert!(
        ledger.staged_recovery_total().unwrap().events >= 400,
        "large phase must carry >= 400 quiet staged rows behind their frontiers"
    );
    let added_chats = grown_quiet.len() + grown_catching_up.len();
    catching_up_quiet.extend(grown_catching_up);

    let target = HeldSweepTarget {
        route: &held_route,
        relay: &relay,
        floor,
        expected_catching_up: &catching_up_quiet,
    };
    let (large_steps, large_stmts) = run_paused_sweep_and_followup_wake(
        &mut runner,
        &handle,
        &target,
        &mut turns,
        &mut client,
        &storage,
    )
    .await;
    for (phase, stmts) in [("small", &small_stmts), ("large", &large_stmts)] {
        let released_max_reads = stmts
            .iter()
            .filter(|sql| {
                sql.contains("SELECT MAX(second) FROM account_recovery_coverage_released")
            })
            .count();
        assert!(
            released_max_reads <= 2,
            "paused sweep and follow-up wake ({phase}) must not query MAX(second) from account_recovery_coverage_released per quiet route (got {released_max_reads})"
        );
        for (idx, sql) in stmts.iter().enumerate() {
            assert!(
                !sql.trim_end().ends_with("FROM account_recovery_coverage")
                    && !sql.trim_end().ends_with("FROM account_recovery_unit_spans")
                    && !sql.contains("FROM account_recovery_unit_fences\n                 ORDER BY")
                    && !sql.contains(
                        "FROM account_recovery_route_budget\n                     WHERE route_kind = 1 AND minute"
                    )
                    && !sql.contains(
                        "FROM account_recovery_epoch_gaps\n                 WHERE exhausted"
                    )
                    && !sql.contains(
                        "FROM account_recovery_epoch_gaps\n                 WHERE retired = 0"
                    )
                    && !sql.contains("FROM account_recovery_staged\n             GROUP BY")
                    && !sql.trim_end().ends_with("FROM account_recovery_staged"),
                "paused sweep and follow-up wake ({phase}) must not full-scan quiet ledger or staging tables at idx={idx}/{}: {sql}",
                stmts.len(),
            );
        }
    }
    // Subscribing to the added chats ended the standing live tails, so this
    // sweep refreshes each quiet chat's status once, by key, for 51 to 61 VM
    // steps a chat. The top of that range is one more coverage row for half of
    // them, left behind when seeding crosses a second, so bound the cost of an
    // added chat instead of the ratio between the two phases.
    const MAX_STEPS_PER_ADDED_CHAT: i64 = 70;
    let added_chats = i64::try_from(added_chats).unwrap();
    assert!(
        large_steps - small_steps <= added_chats * MAX_STEPS_PER_ADDED_CHAT,
        "paused sweep + follow-up wake recovery-ledger VM steps grew by more than {MAX_STEPS_PER_ADDED_CHAT} for each of {added_chats} added quiet chats: small={small_steps}, large={large_steps}, small_stmts={}, large_stmts={}",
        small_stmts.len(),
        large_stmts.len(),
    );

    // Reclaim synthetic quiet staged rows before Phase 3 covers all routes for
    // its unpaused tail-less release check.
    ledger
        .reclaim_staged_recovery_routes(&catching_up_quiet)
        .unwrap();

    // Phase 3: quiet routes WITHOUT live tails keep established background
    // windows across maintenance pause (`runner.windows`). When a single
    // receipt is released while paused and a paused wake runs for a held
    // frame on `held_route`, `select::survey` must query
    // `recovery_coverage_newest_released` only for uncovered tracked routes
    // (O(1), not once per tracked quiet route), and the released receipt must
    // still be recovered when maintenance resumes.
    let mut tailless_quiet = Vec::new();
    let mut tailless_routes = Vec::new();
    for i in 0..20 {
        let (gid, route) =
            create_group_route(&mut client, &format!("quiet-tailless-{i}"), now).await;
        tailless_quiet.push((gid, route.clone()));
        tailless_routes.push(route);
    }
    settle_live_tails(&mut client, &ledger, &tailless_routes, &relay).await;
    // Break live tails on the 20 quiet routes via route-local loss so
    // `history_end` becomes `None` and an unpaused survey establishes durable
    // per-unit windows in `runner.windows`.
    ledger
        .uncover_recovery_coverage(
            &tailless_routes,
            floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let (tails_after_break, _) = client
        .recovery_runner_live_state(&ledger, unix_now_seconds())
        .await;
    for route in &tailless_routes {
        assert!(
            tails_after_break.history_end(route, &relay).is_none(),
            "route-local loss must break the standing live tail for quiet window test"
        );
    }
    // Discard the synthetic staged event on `lagging_quiet_route` before
    // covering it for Phase 3 so unpaused admission does not try to ingest a
    // synthetic raw-byte payload.
    assert!(
        ledger
            .discard_undecodable_staged_recovery_event(&[0x5a; 32])
            .unwrap()
    );
    let cover_until = unix_now_seconds();
    let inbox_route = TransportReconciliationRoute::Inbox;
    let cover_slices: Vec<_> = tailless_routes
        .iter()
        .chain(catching_up_quiet.iter())
        .chain(std::iter::once(&held_route))
        .chain(std::iter::once(&lagging_quiet_route))
        .chain(std::iter::once(&inbox_route))
        .map(|route| storage_sqlite::RecoveryCoverageSlice {
            route,
            relay: &relay,
            since_seconds: 0,
            until_seconds: cover_until,
            proof: RecoveryCoverageProof::SweepSlice,
        })
        .collect();
    ledger
        .record_recovery_coverage(&cover_slices, cover_until)
        .unwrap();
    handle.set_hints(PriorityHints::default());
    client.resume_maintenance();
    let _ = serve_step(&mut runner, &mut turns, &mut client).await;
    let tailless_set: BTreeSet<_> = tailless_routes.iter().cloned().collect();
    let tracked_tailless = runner
        .windows
        .values()
        .flat_map(|units| units.keys())
        .filter(|key| tailless_set.contains(&key.route))
        .count();
    assert_eq!(
        tracked_tailless, 20,
        "unpaused survey must establish background windows for all 20 tail-less quiet routes"
    );
    let (released_quiet_gid, released_quiet_route) = tailless_quiet[0].clone();
    // Anchor the 20 established pre-pause windows 60 seconds in the past so a
    // receipt released at `now - 30` lands strictly above the pre-pause window
    // cutoff without sleeping for wall-clock time.
    let pre_pause_window_until = cover_until.saturating_sub(60);
    let released_at = cover_until.saturating_sub(30);
    assert!(released_at > pre_pause_window_until);
    for units in runner.windows.values_mut() {
        for (key, until) in units.iter_mut() {
            if tailless_set.contains(&key.route) {
                *until = pre_pause_window_until;
            }
        }
    }

    client.pause_maintenance();
    let TransportReconciliationRoute::Group(released_quiet_transport_id) = released_quiet_route
    else {
        panic!("released quiet route must be a group route");
    };
    let quiet_released_event_id = [0x7c; 32];
    let quiet_released_delivery = cgka_traits::TransportDelivery {
        account_id: cgka_traits::MemberId::new(vec![0x01; 32]),
        group_id_hint: None,
        message: cgka_traits::TransportMessage {
            id: cgka_traits::MessageId::new(quiet_released_event_id.to_vec()),
            payload: vec![0x7c; 32],
            timestamp: cgka_traits::Timestamp(released_at),
            causal_deps: Vec::new(),
            source: cgka_traits::TransportSource("nostr".to_owned()),
            envelope: cgka_traits::TransportEnvelope::GroupMessage {
                transport_group_id: released_quiet_transport_id.to_vec(),
            },
        },
        received_at: cgka_traits::Timestamp(released_at),
        source: cgka_traits::TransportDeliverySource {
            transport: cgka_traits::TransportSource("nostr".to_owned()),
            plane: cgka_traits::TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: Some("recovery".to_owned()),
            wire: None,
        },
    };
    let mark = ledger.recovery_coverage_mark().unwrap();
    ledger
        .stage_recovery_slice(
            &storage_sqlite::RecoveryStagedSlice {
                route: &released_quiet_route,
                relay: &relay,
                events: &[quiet_released_delivery],
                fetched_bytes: 32,
                covered: &[],
                proof: RecoveryCoverageProof::SweepSlice,
                mark,
            },
            released_at,
        )
        .unwrap();
    assert!(
        ledger
            .discard_undecodable_staged_recovery_event(&quiet_released_event_id)
            .unwrap(),
        "discarding staged event on tail-less quiet route must release its receipt"
    );

    // Wake the paused runner for a held frame on `held_route` while all 20
    // tail-less quiet routes remain in `runner.windows`.
    handle.set_hints(PriorityHints {
        held: BTreeSet::from([held_route.clone()]),
        window: BTreeSet::new(),
    });
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&held_route),
            floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    LEDGER_STEPS.with_borrow_mut(|state| {
        state.0 = 0;
        state.1.clear();
        state.2.clear();
    });
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT | TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(watch_ledger),
        )
        .unwrap();
    let paused_step = serve_step(&mut runner, &mut turns, &mut client).await;
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    match paused_step {
        Step::Ran(summary) => {
            assert_eq!(summary.key.route, held_route);
            assert_eq!(
                summary.outcome,
                storage_sqlite::RecoveryUnitOutcome::Advanced
            );
        }
        _ => panic!("paused held-route wake must run held_route"),
    }
    let tailless_released_max_reads = LEDGER_STEPS.with_borrow(|state| {
        state
            .2
            .iter()
            .filter(|sql| {
                sql.contains("SELECT MAX(second) FROM account_recovery_coverage_released")
            })
            .count()
    });
    assert!(
        tailless_released_max_reads <= 4,
        "paused held-route wake with 20 tracked tail-less quiet routes must not query MAX(second) per quiet route (got {tailless_released_max_reads})"
    );
    let updated_window_until = runner
        .windows
        .get(&Some(released_quiet_gid.as_slice().to_vec()))
        .and_then(|units| {
            units.get(&UnitKey {
                route: released_quiet_route.clone(),
                relay: relay.clone(),
            })
        })
        .copied()
        .expect("released quiet route window must be retained across pause");
    assert!(
        updated_window_until >= released_at,
        "paused wake must extend retained window for the released quiet route ({updated_window_until} < {released_at})"
    );

    // Resume maintenance and verify that the released receipt at `released_at`
    // (above the pre-pause window cutoff) is actually recovered on resume.
    handle.set_hints(PriorityHints::default());
    client.resume_maintenance();
    let mut recovered_on_resume = false;
    let mut resume_steps = Vec::new();
    for _ in 0..8 {
        if ledger
            .recovery_unit_debt(&released_quiet_route, &relay, released_at)
            .unwrap()
            .is_empty()
        {
            recovered_on_resume = true;
            break;
        }
        let step = serve_step(&mut runner, &mut turns, &mut client).await;
        let desc = match &step {
            Step::Ran(summary) => format!(
                "Ran(route==released:{}, outcome={:?}, recheck={})",
                summary.key.route == released_quiet_route,
                summary.outcome,
                summary.recheck,
            ),
            Step::Idle { next_due } => format!("Idle(next_due={next_due:?})"),
            Step::Raced => "Raced".to_owned(),
            Step::Stopped => "Stopped".to_owned(),
        };
        let idle = matches!(step, Step::Idle { .. });
        resume_steps.push(desc);
        if idle {
            break;
        }
    }
    let remaining_debt = ledger
        .recovery_unit_debt(&released_quiet_route, &relay, released_at)
        .unwrap();
    assert!(
        recovered_on_resume || remaining_debt.is_empty(),
        "released receipt on tail-less quiet route must be recovered after maintenance resumes (released_at={released_at}, updated_window_until={updated_window_until}, remaining_debt={remaining_debt:?}, resume_steps={resume_steps:?})"
    );

    // Phase 4: Failed held-sweep case — re-establish the 404-row quiet staged
    // backlog across the 22 `catching_up_quiet` routes on `relay` behind their
    // frontiers, then run a paused held-route sweep against an unreachable
    // relay (`dead_relay`). Recording `dead_relay`'s unreachable health must
    // neither fall back to a full-account fence scan nor reopen admission for
    // the 22 quiet staged groups on `relay` on the follow-up paused wake.
    ledger
        .uncover_recovery_coverage(
            &catching_up_quiet,
            floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    stage_quiet_backlog(&ledger, &catching_up_quiet[..2], 2, 3);
    stage_quiet_backlog(&ledger, &catching_up_quiet[2..], 20, 4);
    assert!(
        ledger.staged_recovery_total().unwrap().events >= 400,
        "Phase 4 must carry >= 400 quiet staged rows behind their frontiers"
    );
    let failed_held_gid = client
        .create_group_with_options(
            "failed-held-group",
            &[],
            crate::AppCreateGroupOptions {
                relays: Some(vec![dead_url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("created failed held group");
    let failed_held_route = client
        .recovery_runner_routes_at(unix_now_seconds())
        .unwrap()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(failed_held_gid.as_slice()))
        .expect("failed held group has runner route")
        .route;
    let phase4_now = unix_now_seconds();
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&failed_held_route),
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    ledger
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &failed_held_route,
                relay: &dead_relay,
                since_seconds: floor,
                until_seconds: phase4_now,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            phase4_now,
        )
        .unwrap();
    {
        let seed_fut = runner.survey_for_pick(None);
        tokio::pin!(seed_fut);
        let seeded = loop {
            tokio::select! {
                outcome = &mut seed_fut => break outcome,
                Some(turn) = turns.recv() => {
                    turn.serve(&mut client).await;
                }
            }
        };
        assert!(!matches!(seeded, Err(super::super::PrepareExit::Stopped)));
    }
    client.pause_maintenance();
    // Prime paused admission caches (`settled_captures`, `settled_staged`) on
    // the first paused survey turn before tracing the steady-state paused
    // failed-relay wake.
    {
        let prime_paused_fut = runner.survey_for_pick(None);
        tokio::pin!(prime_paused_fut);
        let primed = loop {
            tokio::select! {
                outcome = &mut prime_paused_fut => break outcome,
                Some(turn) = turns.recv() => {
                    turn.serve(&mut client).await;
                }
            }
        };
        assert!(!matches!(primed, Err(super::super::PrepareExit::Stopped)));
    }
    handle.set_hints(PriorityHints {
        held: BTreeSet::from([failed_held_route.clone()]),
        window: BTreeSet::new(),
    });
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&failed_held_route),
            floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let after_failed_seed = runner.host.last_fenced.lock().unwrap().clone().unwrap();
    let relay_mark_before_fail = ledger.recovery_relay_health_mark();
    LEDGER_STEPS.with_borrow_mut(|state| {
        state.0 = 0;
        state.1.clear();
        state.2.clear();
    });
    storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT | TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(watch_ledger),
        )
        .unwrap();
    let failed_sweep = serve_step(&mut runner, &mut turns, &mut client).await;
    match failed_sweep {
        Step::Ran(summary) => {
            assert_eq!(summary.key.route, failed_held_route);
            assert_eq!(
                summary.outcome,
                storage_sqlite::RecoveryUnitOutcome::Unreachable,
                "failed held-route sweep against closed loopback port must record Unreachable"
            );
        }
        _ => panic!("paused failed held-route sweep must execute and record Unreachable"),
    }
    let (_, changed_relays) =
        ledger.recovery_relay_health_changed_relays_since(relay_mark_before_fail);
    assert_eq!(
        changed_relays,
        Some(vec![dead_relay.clone()]),
        "failed held sweep must record only dead_relay in relay_health_log"
    );
    let failed_followup = serve_step(&mut runner, &mut turns, &mut client).await;
    assert!(
        matches!(failed_followup, Step::Idle { .. }),
        "follow-up paused wake after failed held sweep finishes Idle"
    );
    let after_failed_followup = runner.host.last_fenced.lock().unwrap().clone().unwrap();
    assert!(
        after_failed_followup.full_state == after_failed_seed.full_state,
        "follow-up paused wake after failed held sweep on dead_relay must not fall back to a full fence scan"
    );
    storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    let (failed_steps, failed_stmts) = LEDGER_STEPS.with_borrow(|state| (state.0, state.2.clone()));
    let quiet_staged_event_reads = failed_stmts
        .iter()
        .filter(|sql| sql.contains("SELECT created_at_seconds, event_id"))
        .count();
    assert!(
        quiet_staged_event_reads <= 2,
        "failed held sweep on dead_relay + follow-up wake must not recheck the 22 quiet staged groups on relay (got {quiet_staged_event_reads} staged event reads)"
    );
    assert!(
        failed_steps <= small_steps + small_steps / 2,
        "failed held sweep + follow-up wake VM steps grew with quiet staged ledger: small={small_steps}, failed={failed_steps}, failed_stmts={}",
        failed_stmts.len(),
    );

    drop(ledger);
    drop(storage);
    drop(client);
    app.inner.relay_plane.shutdown().await;
    app.close_storage().unwrap();
}

/// Between survey and a paused lane's `begin_turn` for group A, group B can
/// admit a new live count (advancing `live.ticket`) while `inputs_hash` and
/// `recovery_fence_revision` remain unchanged (e.g. when pending delivery-loss
/// gating keeps the coverage recorder from publishing tails). A scoped paused
/// refresh for group A must NOT reuse the cached snapshot across a ticket
/// advance — doing so would acknowledge group B's ticket without computing B's
/// fence and clear B's provisional hold while B still owes history (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_begin_turn_rescans_when_live_ticket_advances_for_other_group() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;
    use cgka_traits::TransportEndpoint;
    use std::collections::BTreeSet;
    use transport_nostr_adapter::NostrSubscription;

    fn hold_relay_b(_sub: &NostrSubscription, endpoint: &TransportEndpoint) -> bool {
        endpoint.as_str() == "wss://b.example"
    }

    let now = unix_now_seconds();
    // Inside the 120s live REQ window (`since = now - 120 < stored_at <= now`)
    // so the admitted count leaves an unproven capture `[since, stored_at)`
    // that fences group B while group B owes history.
    let stored_at = now.saturating_sub(30);
    let mut fixture = fixture_on(
        vec!["wss://a.example".into()],
        Some(stored_at),
        Some(Duration::from_secs(120)),
    )
    .await;
    let route_a = group_routes(&fixture.client)
        .pop()
        .expect("fixture creates group A");

    // Hold relay B's replies before creating group B so group A has settled
    // EOSE while group B's live REQ has not yet admitted a count.
    fixture.relay.hold_replies(Some(hold_relay_b));
    let group_b = fixture
        .client
        .create_group_with_options(
            "group-b",
            &[],
            crate::AppCreateGroupOptions {
                relays: Some(vec!["wss://b.example".into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("created group B");
    fixture.client.sync_runtime_groups().await.unwrap();
    let route_b = fixture
        .client
        .recovery_runner_routes_at(now)
        .unwrap()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group_b.as_slice()))
        .expect("group B has runner route")
        .route;

    let ledger = fixture.storage.app_storage();
    let floor = now.saturating_sub(HOUR);
    ledger
        .widen_recovery_coverage_goals(
            &[route_a.clone(), route_b.clone()],
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();

    // Prevent `record_native_coverage_observing` from rewriting `live.tails` or
    // SQLite coverage between survey and begin so `inputs_hash` and
    // `recovery_fence_revision` stay identical while `live.ticket` advances.
    fixture.client.adapter.restore_delivery_overflow_guard(77);

    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();

    // Prime `last_fenced` (simulating a survey before group B admitted its
    // count): group A is settled, group B has no admitted live count yet.
    let host_seed = host.clone();
    let seed_task = tokio::spawn(async move {
        host_seed
            .debt_turn(None, |_, _| Ok(()))
            .await
            .expect("seed debt_turn served")
            .expect("seed debt_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    seed_task.await.unwrap();

    let after_seed = host.last_fenced.lock().unwrap().clone().unwrap();
    let rev_after_seed = ledger.recovery_fence_revision();
    let routing_after_seed = fixture.client.routing.version();
    assert!(
        !held_routes(&fixture).await.contains(&route_b),
        "group B must not be fenced before its live count is admitted"
    );

    // Admit group B's live count between survey and begin_turn without
    // modifying SQLite or `live.tails`.
    fixture.relay.hold_replies(None);
    fixture.relay.answer_held_replies().await;
    let live_after_b = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let live = fixture.client.recovery_runner_live_counts().await;
            if live.ticket != after_seed.last_state.ticket && live.held.contains(&route_b) {
                break live;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("group B live count admitted and provisionally held");
    assert_eq!(
        ledger.recovery_fence_revision(),
        rev_after_seed,
        "admitting group B's live count must leave fence_revision unchanged"
    );
    assert_eq!(
        fixture.client.routing.version(),
        routing_after_seed,
        "admitting group B's live count must leave routing_version unchanged"
    );

    // Now run a paused `begin_turn` scoped ONLY to group A (simulating a paused
    // lane for A starting after B's live count advanced the fence ticket).
    let host_begin = host.clone();
    let route_a_scope = route_a.clone();
    let begin_task = tokio::spawn(async move {
        host_begin
            .begin_turn(move |_, admission| {
                admission.set_paused_refresh_scope(BTreeSet::from([route_a_scope]));
                Ok(())
            })
            .await
            .expect("paused begin_turn served")
            .expect("paused begin_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    begin_task.await.unwrap();

    let after_begin = host.last_fenced.lock().unwrap().clone().unwrap();
    assert_eq!(
        after_begin.last_state.ticket, live_after_b.ticket,
        "begin_turn must acknowledge the new fence ticket"
    );
    assert_eq!(
        after_begin.full_state.ticket, live_after_b.ticket,
        "ticket advance must force a full fence refresh rather than scoped reuse"
    );
    assert!(
        held_routes(&fixture).await.contains(&route_b),
        "group B's live frames must stay held after group A's paused begin_turn answers the new ticket"
    );
}

/// On a direct client, an unpaused `debt_turn` must run
/// `check_direct_epoch_handoffs` BEFORE the turn body (`epoch_gap::advance`).
/// Otherwise a group whose local epoch has already moved past a due epoch gap
/// would burn a visit and durably uncover coverage before the handoff retired
/// the resolved gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_debt_turn_clears_resolved_epoch_gap_before_advancing_preserving_coverage() {
    let relay = published_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let canonical_relay = transport_nostr::canonical_relay(&url);
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        &url,
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let mut client = app.client("alice").await.unwrap();
    client.prepare_transport().await.unwrap();

    let group = empty_group(&mut client, "resolved-gap").await;
    client
        .update_group_profile(&group, Some("moved on"), None)
        .await
        .unwrap();
    let advanced_epoch = client.group_mls_state(&group).unwrap().epoch;
    assert!(advanced_epoch > 0, "group must advance past epoch 0");

    let now = unix_now_seconds();
    let floor = now.saturating_sub(HOUR);
    let route = client
        .recovery_runner_routes_at(now)
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.group_id.as_deref() == Some(group.as_slice()))
        .expect("group has runner route")
        .route;
    let storage = app.account_storage("alice").unwrap();
    let ledger = storage.app_storage();
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    ledger
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &route,
                relay: &canonical_relay,
                since_seconds: floor,
                until_seconds: now,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();

    // Seed a due epoch gap at `stalled_epoch = advanced_epoch - 1` (already
    // resolved by `advanced_epoch`) so `epoch_gap::advance` would open a retry
    // visit and uncover `[floor, now]` if it ran before `check_direct_epoch_handoffs`.
    let gap_id = [0x91_u8; 16];
    let opened_ms = i64::try_from(now.saturating_mul(1_000)).unwrap();
    fault_connection(&client)
        .execute(
            "INSERT INTO account_recovery_epoch_gaps (
                 group_id, id, revision, stalled_epoch, evidence_floor_epoch,
                 opened_at_ms, updated_at_ms, next_retry_at_seconds
             ) VALUES (?1, ?2, 1, ?3, ?3, ?4, ?4, 0)",
            rusqlite::params![
                group.as_slice(),
                gap_id.as_slice(),
                i64::try_from(advanced_epoch - 1).unwrap(),
                opened_ms,
            ],
        )
        .unwrap();
    assert!(
        ledger
            .recovery_epoch_gap(group.as_slice())
            .unwrap()
            .is_some(),
        "due epoch gap must exist before debt_turn"
    );

    let AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();
    let policy = runner.policy;
    let debt_task = tokio::spawn(async move {
        host.debt_turn(None, move |turn, admission| {
            let advanced = super::super::epoch_gap::advance(
                turn,
                &policy,
                &super::super::admission::Stalled::default(),
                admission,
            )?;
            Ok(advanced.started)
        })
        .await
        .expect("debt_turn served")
        .expect("debt_turn ok")
    });
    turns.recv().await.unwrap().serve(&mut client).await;
    let started_visit = debt_task.await.unwrap();

    assert!(
        !started_visit,
        "pre-turn check_direct_epoch_handoffs must clear the resolved gap before epoch_gap::advance can start a visit"
    );
    assert!(
        ledger
            .recovery_epoch_gap(group.as_slice())
            .unwrap()
            .is_none(),
        "resolved epoch gap must be cleared by pre-turn handoff"
    );
    assert!(
        ledger
            .recovery_unit_debt(&route, &canonical_relay, now)
            .unwrap()
            .is_empty(),
        "existing coverage must survive untouched when an already-resolved gap clears before epoch_gap::advance"
    );
}

/// `RecoveryRunner::run` reads `next_fence_expiration` on an async worker, so
/// a turn that kept `last_fenced` locked while it read the ledger would stall
/// that worker behind SQLite (mdk#4625).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_debt_turn_reads_the_ledger_without_holding_the_fence_state() {
    use std::cell::RefCell;
    use std::sync::TryLockError;

    /// Whether the fence state is locked now, the ledger statements seen, and
    /// how many of them ran while it was.
    struct Probe {
        locked: Box<dyn Fn() -> bool>,
        statements: usize,
        while_locked: usize,
    }

    thread_local! {
        static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
    }

    fn probe(event: rusqlite::trace::TraceEvent<'_>) {
        if !matches!(event, rusqlite::trace::TraceEvent::Stmt(..)) {
            return;
        }
        PROBE.with(|slot| {
            if let Some(probe) = slot.borrow_mut().as_mut() {
                probe.statements += 1;
                if (probe.locked)() {
                    probe.while_locked += 1;
                }
            }
        });
    }

    let mut fixture = fixture().await;
    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();
    fixture
        .storage
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(probe),
        )
        .unwrap();
    // The first turn has no earlier fences to compare with, the second does.
    for turn in ["first", "second"] {
        let state = Arc::clone(&host.last_fenced);
        PROBE.with(|slot| {
            *slot.borrow_mut() = Some(Probe {
                locked: Box::new(move || matches!(state.try_lock(), Err(TryLockError::WouldBlock))),
                statements: 0,
                while_locked: 0,
            });
        });
        let turn_host = host.clone();
        let task = tokio::spawn(async move { turn_host.debt_turn(None, |_, _| Ok(())).await });
        turns.recv().await.unwrap().serve(&mut fixture.client).await;
        task.await.unwrap().unwrap().unwrap();
        let probe = PROBE.with(|slot| slot.borrow_mut().take()).unwrap();
        assert!(probe.statements > 0, "the {turn} turn reads the ledger");
        assert_eq!(
            probe.while_locked, 0,
            "the {turn} turn ran ledger statements with the fence state locked"
        );
    }
    fixture
        .storage
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
        .unwrap();
    assert!(host.last_fenced.lock().unwrap().is_some());
}

/// If the wall clock moves backward across a relay cooldown expiry, a paused
/// scoped refresh for an unrelated route must NOT reuse a cached live-fence
/// snapshot computed at a later timestamp (`now < prev.last_state.computed_at`),
/// because the rolled-back clock places the relay back inside its cooldown and
/// requires re-fencing the sibling relay's older capture.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_scoped_fence_reuse_rejects_backward_clock_across_cooldown_expiry() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on;

    let mut fixture = fixture_on(
        vec!["wss://a.example".into(), "wss://b.example".into()],
        None,
        Some(Duration::from_secs(120)),
    )
    .await;
    let relay_a = transport_nostr::canonical_relay("wss://a.example");
    let relay_b = transport_nostr::canonical_relay("wss://b.example");
    let quiet_route = group_routes(&fixture.client).pop().unwrap();
    let other_gid = empty_group(&mut fixture.client, "unrelated-held").await;
    let now = unix_now_seconds();
    let other_route = fixture
        .client
        .recovery_runner_routes_at(now)
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.group_id.as_deref() == Some(other_gid.as_slice()))
        .expect("unrelated group has runner route")
        .route;
    // Settle initial route goals before seeding explicit test coverage/fences.
    let _ = debt_turn_fences(&mut fixture.client).await;

    let floor = now.saturating_sub(HOUR);
    let ledger = fixture.storage.app_storage();
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&quiet_route),
            floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    // Relay A owes `[now - 10, ..]` (no capture) and is in cooldown until
    // `now + 60` (active at `now`, expired at `now + 120`). Once its cooldown
    // expires it rejoins the frontier (`serves = true`), allowing unreachable
    // sibling Relay B's older capture to stop fencing; rolling the clock back
    // into Relay A's cooldown strands the group again so Relay B's older
    // capture must re-fence.
    ledger
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &quiet_route,
                relay: &relay_a,
                since_seconds: 0,
                until_seconds: now.saturating_sub(11),
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();
    // Relay B is unreachable (left frontier) and still owes `[now - 60, ..]`
    // with a stored fence over `[now - 60, now - 30]`.
    ledger
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &quiet_route,
                relay: &relay_b,
                since_seconds: 0,
                until_seconds: now.saturating_sub(61),
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();
    let fence_range = storage_sqlite::RecoveryCoverageRange {
        since_seconds: now.saturating_sub(60),
        until_seconds: now.saturating_sub(30),
    };
    ledger
        .set_recovery_unit_fences(&quiet_route, &relay_b, &[fence_range])
        .unwrap();
    let faults = fault_connection(&fixture.client);
    faults
        .execute(
            "INSERT INTO account_recovery_relays (
                 relay, unreachable_streak, cooldown_since_seconds, cooldown_until_seconds
             ) VALUES (?1, 0, ?2, ?3)",
            rusqlite::params![
                relay_a.as_str(),
                i64::try_from(now).unwrap(),
                i64::try_from(now + 60).unwrap(),
            ],
        )
        .unwrap();
    faults
        .execute(
            "INSERT INTO account_recovery_relays (relay, unreachable_streak) VALUES (?1, 1)",
            [relay_b.as_str()],
        )
        .unwrap();

    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();
    // Seed `last_fenced` via an initial debt turn, then rewrite it to match a
    // cached snapshot computed at `future_now = now + 120` (after `relay_a`'s
    // cooldown expired, when `relay_a` served the group and `quiet_route` was
    // unfenced).
    let host_seed = host.clone();
    let seed_task = tokio::spawn(async move {
        host_seed
            .debt_turn(None, |_, _| Ok(()))
            .await
            .expect("seed debt_turn served")
            .expect("seed debt_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    seed_task.await.unwrap();

    let future_now = unix_now_seconds().saturating_add(120);
    {
        let mut guard = host.last_fenced.lock().unwrap();
        let cached = Arc::make_mut(guard.as_mut().expect("last_fenced seeded"));
        assert!(
            cached
                .snapshot
                .fences
                .iter()
                .any(|fence| fence.routes.contains(&quiet_route)
                    && fence.release_before == fence_range.since_seconds),
            "at `now` inside relay_a's cooldown, both relays are off the frontier so relay_b's capture must fence"
        );
        cached.full_state.computed_at = future_now;
        cached.last_state.computed_at = future_now;
        cached.snapshot.fences.clear();
        cached.snapshot.clock_sensitive.clear();
    }

    // Run a paused `debt_turn` scoped ONLY to `other_route` at wall-clock `now`
    // (`< future_now`). Because the clock moved backward relative to
    // `cached.last_state.computed_at`, the host must reject scoped reuse and
    // recompute full live fences, restoring `quiet_route`'s fence.
    let host_paused = host.clone();
    let other_scope = other_route.clone();
    let paused_task = tokio::spawn(async move {
        host_paused
            .debt_turn(None, move |_, admission| {
                admission.set_paused_refresh_scope(std::collections::BTreeSet::from([other_scope]));
                Ok(())
            })
            .await
            .expect("paused debt_turn served")
            .expect("paused debt_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    paused_task.await.unwrap();

    let after = host.last_fenced.lock().unwrap().clone().unwrap();
    assert!(
        after.full_state.computed_at < future_now,
        "backward clock jump must trigger a full fence refresh instead of reusing the future snapshot"
    );
    assert!(
        after.snapshot.fences.iter().any(|fence| {
            fence.routes.contains(&quiet_route) && fence.release_before == fence_range.since_seconds
        }),
        "restored full fence refresh must re-fence quiet_route's older capture while relay_a is back inside its cooldown"
    );
}

/// Starting from a fully covered chat with maintenance paused, releasing a
/// receipt must surface the chat in `AppClient::account_recovery_status()` on
/// the paused wake without issuing any relay fetch (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_released_receipt_appears_in_account_recovery_status_without_relay_request() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Debug, Default)]
    struct CountHistoryRequests {
        count: Arc<AtomicUsize>,
    }

    impl QueryPolicy for CountHistoryRequests {
        fn admit_query<'a>(
            &'a self,
            query: &'a mut Filter,
            _addr: &'a std::net::SocketAddr,
        ) -> BoxFuture<'a, QueryPolicyResult> {
            Box::pin(async move {
                if query.until.is_some() && query.ids.is_none() {
                    self.count.fetch_add(1, Ordering::SeqCst);
                }
                QueryPolicyResult::Accept
            })
        }
    }

    let counter = CountHistoryRequests::default();
    let relay = published_relay::app_relay_builder()
        .query_policy(counter.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let (_dir, app, mut client) = direct_client_on(relay_url).await;
    let group = empty_group(&mut client, "covered").await;
    let group_hex = hex::encode(group.as_slice());
    let storage = app.account_storage("alice").unwrap();
    let ledger = storage.app_storage();
    let route = group_routes(&client).pop().unwrap();

    let AccountRunner {
        mut runner,
        mut turns,
        ..
    } = client.build_recovery_runner().await;

    // 1. Drain any initial unpaused debt so the chat is fully covered and
    //    absent from `account_recovery_status()`.
    loop {
        let step_fut = runner.step();
        tokio::pin!(step_fut);
        let step = loop {
            tokio::select! {
                outcome = &mut step_fut => break outcome,
                Some(turn) = turns.recv() => turn.serve(&mut client).await,
            }
        };
        if matches!(step, super::super::Step::Idle { .. }) {
            break;
        }
    }
    assert!(
        !client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&group_hex),
        "fully covered chat must start absent from account_recovery_status"
    );

    // 2. Pause maintenance and release a receipt on the covered chat (with no
    //    held live frame).
    client.pause_maintenance();
    let requests_before = counter.count.load(Ordering::SeqCst);
    let released_at = unix_now_seconds().saturating_sub(30);
    let released_event_id = [0x88; 32];
    ledger
        .record_reconciliation_items(std::iter::once((
            &route,
            &storage_sqlite::TransportReconciliationItem {
                event_id: released_event_id,
                created_at: released_at,
            },
        )))
        .unwrap();
    storage
        .release_message_for_replay(&cgka_traits::MessageRecord {
            id: cgka_traits::types::MessageId::new(released_event_id.to_vec()),
            group_id: group,
            epoch: cgka_traits::EpochId(1),
            state: cgka_traits::MessageState::Processed,
            payload: Vec::new(),
            deferred_peel: None,
        })
        .unwrap();

    // 3. Run one paused step: the chat must appear in `account_recovery_status`
    //    with zero bounded history requests sent to the relay.
    let paused_step = {
        let step_fut = runner.step();
        tokio::pin!(step_fut);
        loop {
            tokio::select! {
                outcome = &mut step_fut => break outcome,
                Some(turn) = turns.recv() => turn.serve(&mut client).await,
            }
        }
    };
    assert!(
        matches!(paused_step, super::super::Step::Idle { .. }),
        "paused step must stay idle without launching a background sweep"
    );
    assert_eq!(
        counter.count.load(Ordering::SeqCst),
        requests_before,
        "releasing a receipt while paused must not send any history relay request"
    );
    assert!(
        client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&group_hex),
        "chat that gained debt via a released receipt while paused must appear in account_recovery_status"
    );
    assert!(
        ledger.pending_epoch_backfill_intents().unwrap().is_empty(),
        "the status must come from the coverage, not from an armed epoch gap"
    );
}

/// If a quiet route's old batch reaches EOSE between surveys and a subscription
/// repack retires it via `remove_subscription` while the replacement batch's
/// EOSE stays pending, both surveys observe `history_end == None`. Recording
/// the retired live tail must still invalidate the route's stale tail-less
/// window, surface it in `account_recovery_status()` while paused with zero
/// history requests, and fetch the newly owed gap on resume without a
/// reconnect (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_subscription_repack_retiring_live_tail_while_replacement_pending_updates_status_and_resumes()
 {
    use futures::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_tungstenite::tungstenite::Message;

    let history_requests = Arc::new(AtomicUsize::new(0));
    let (hold_live_tx, hold_live_rx) = watch::channel(true);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}", listener.local_addr().unwrap());
    let canonical_relay = transport_nostr::canonical_relay(&relay_url);
    let server_history = Arc::clone(&history_requests);
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let history = Arc::clone(&server_history);
            let mut hold_rx = hold_live_rx.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let mut held_live_subs: Vec<String> = Vec::new();
                loop {
                    if !held_live_subs.is_empty() && !*hold_rx.borrow_and_update() {
                        for sub_id in held_live_subs.drain(..) {
                            let eose = serde_json::json!(["EOSE", sub_id]).to_string();
                            if ws.send(Message::Text(eose.into())).await.is_err() {
                                return;
                            }
                        }
                    }
                    tokio::select! {
                        biased;
                        changed = hold_rx.changed(), if !held_live_subs.is_empty() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                        frame = ws.next() => {
                            let Some(Ok(frame)) = frame else {
                                break;
                            };
                            let Message::Text(text) = frame else {
                                if let Message::Ping(payload) = frame {
                                    let _ = ws.send(Message::Pong(payload)).await;
                                }
                                continue;
                            };
                            let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) else {
                                continue;
                            };
                            let Some(arr) = parsed.as_array() else {
                                continue;
                            };
                            match arr.first().and_then(serde_json::Value::as_str) {
                                Some("EVENT") => {
                                    if let Some(id) = arr
                                        .get(1)
                                        .and_then(|ev| ev.get("id"))
                                        .and_then(serde_json::Value::as_str)
                                    {
                                        let ok = serde_json::json!(["OK", id, true, ""]).to_string();
                                        if ws.send(Message::Text(ok.into())).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                Some("CLOSE") => {
                                    if let Some(sub_id) =
                                        arr.get(1).and_then(serde_json::Value::as_str)
                                    {
                                        held_live_subs.retain(|id| id != sub_id);
                                    }
                                }
                                Some("REQ") => {
                                    let Some(sub_id) =
                                        arr.get(1).and_then(serde_json::Value::as_str)
                                    else {
                                        continue;
                                    };
                                    let filter = arr.get(2);
                                    let is_bounded_history = filter.is_some_and(|f| {
                                        f.get("until").is_some() && f.get("ids").is_none()
                                    });
                                    let is_live_group = filter.is_some_and(|f| {
                                        f.get("until").is_none()
                                            && f.get("ids").is_none()
                                            && f.get("kinds")
                                                .and_then(serde_json::Value::as_array)
                                                .is_some_and(|kinds| {
                                                    kinds.iter().any(|k| k.as_u64() == Some(445))
                                                })
                                    });
                                    if is_bounded_history {
                                        history.fetch_add(1, Ordering::SeqCst);
                                    }
                                    if is_live_group && *hold_rx.borrow_and_update() {
                                        held_live_subs.push(sub_id.to_owned());
                                    } else {
                                        let eose = serde_json::json!(["EOSE", sub_id]).to_string();
                                        if ws.send(Message::Text(eose.into())).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            });
        }
    });
    let (_dir, app, mut client) = direct_client_on(relay_url.clone()).await;
    let group_a = empty_group(&mut client, "repack-quiet").await;
    let group_a_hex = hex::encode(group_a.as_slice());
    let route_a = group_routes(&client).pop().unwrap();
    let storage = app.account_storage("alice").unwrap();
    let ledger = storage.app_storage();

    // Cover `group_a` through `settled_at = now - 30` with a goal at `floor`,
    // leaving `[settled_at + 1, now]` uncovered once the tail-less window is
    // renewed.
    let now = unix_now_seconds();
    let floor = now.saturating_sub(HOUR);
    let settled_at = now.saturating_sub(30);
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route_a),
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    ledger
        .record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route_a,
                relay: &canonical_relay,
                since_seconds: 0,
                until_seconds: settled_at,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            settled_at,
        )
        .unwrap();

    // Open transport while `hold_live_group_reqs == true` so `group_a`'s
    // initial live REQ stays awaiting EOSE (`history_end == None`).
    client.prepare_transport().await.unwrap();
    client.synchronize_native_replay().await.unwrap();

    let AccountRunner {
        mut runner,
        mut turns,
        ..
    } = client.build_recovery_runner().await;

    // Seed `group_a`'s settled tail-less window at `settled_at` and run an
    // initial paused survey so `status_route_fps` records `history_end == None`
    // and `catching_up` starts absent for `group_a`.
    runner
        .windows
        .entry(Some(group_a.as_slice().to_vec()))
        .or_default()
        .insert(
            UnitKey {
                route: route_a.clone(),
                relay: canonical_relay.clone(),
            },
            settled_at,
        );
    client.pause_maintenance();
    let initial_step = {
        let step_fut = runner.step();
        tokio::pin!(step_fut);
        loop {
            tokio::select! {
                outcome = &mut step_fut => break outcome,
                Some(turn) = turns.recv() => turn.serve(&mut client).await,
            }
        }
    };
    assert!(matches!(initial_step, super::super::Step::Idle { .. }));
    assert!(
        !client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&group_a_hex),
        "tail-less group_a covered through settled_at must start absent from account_recovery_status"
    );

    // 1. Between surveys: release the old batch's EOSE and wait until the
    //    adapter installs its standing `live_count` on `group_a`.
    hold_live_tx.send_replace(false);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let has_live = {
                let obs = client.adapter.replay_admission().await;
                obs.sources().any(|source| {
                    source
                        .group_routes()
                        .any(|r| TransportReconciliationRoute::Group(*r) == route_a)
                        && source.endpoints().any(|ep| ep.live_count().is_some())
                })
            };
            if has_live {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old batch must reach EOSE and install a standing live count");

    // 2. Re-arm `hold_live_tx` so the replacement batch's EOSE stays
    //    pending, mark `group_a` for reissue so the sync actually repacks its
    //    settled batch (#5271 preserves settled batches on ordinary joins),
    //    and retire the old batch through `remove_subscription` while the
    //    replacement batch still awaits EOSE (`history_end == None`).
    hold_live_tx.send_replace(true);
    let TransportReconciliationRoute::Group(route_a_id) = route_a else {
        panic!("expected group route for group_a");
    };
    client
        .adapter
        .mark_group_routes_for_reissue(&[route_a_id])
        .await;
    let _group_b = empty_group(&mut client, "repack-peer").await;
    client.synchronize_native_replay().await.unwrap();

    // Confirm no standing live count exists for `group_a` (replacement EOSE is
    // still pending, so both surveys observe `history_end == None`).
    {
        let obs = client.adapter.replay_admission().await;
        let has_live = obs.sources().any(|source| {
            source
                .group_routes()
                .any(|r| TransportReconciliationRoute::Group(*r) == route_a)
                && source.endpoints().any(|ep| ep.live_count().is_some())
        });
        assert!(
            !has_live,
            "replacement batch EOSE must still be pending during paused and resumed surveys"
        );
    }

    // 3. Run one paused survey: `group_a` must now appear in
    //    `account_recovery_status()` with zero bounded history requests.
    let history_before_paused = history_requests.load(Ordering::SeqCst);
    let paused_step = {
        let step_fut = runner.step();
        tokio::pin!(step_fut);
        loop {
            tokio::select! {
                outcome = &mut step_fut => break outcome,
                Some(turn) = turns.recv() => turn.serve(&mut client).await,
            }
        }
    };
    assert!(matches!(paused_step, super::super::Step::Idle { .. }));
    assert_eq!(
        history_requests.load(Ordering::SeqCst),
        history_before_paused,
        "paused survey after subscription repack must not send any history request"
    );
    assert!(
        client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&group_a_hex),
        "retiring group_a's live-tailed batch while replacement EOSE is pending must surface group_a in account_recovery_status"
    );

    // 4. Resume maintenance while the replacement batch's EOSE is STILL
    //    pending (and without reconnecting): the runner must sweep
    //    `[settled_at + 1, now]` and clear `group_a` from recovery status.
    client.resume_maintenance();
    loop {
        let step = {
            let step_fut = runner.step();
            tokio::pin!(step_fut);
            loop {
                tokio::select! {
                    outcome = &mut step_fut => break outcome,
                    Some(turn) = turns.recv() => turn.serve(&mut client).await,
                }
            }
        };
        if matches!(step, super::super::Step::Idle { .. }) {
            break;
        }
    }
    assert!(
        history_requests.load(Ordering::SeqCst) > history_before_paused,
        "resuming maintenance must fetch the newly owed interval without a reconnect"
    );
    let remaining_debt = ledger
        .recovery_unit_debt(&route_a, &canonical_relay, now)
        .unwrap();
    assert!(
        remaining_debt.is_empty(),
        "resumed sweep must cover [settled_at + 1, now] instead of reusing stale settled_at, remaining={remaining_debt:?}"
    );
    assert!(
        !client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&group_a_hex),
        "group_a must clear from account_recovery_status once resumed sweep covers the gap"
    );

    server_task.abort();
}

/// Regression: if a sibling database handle commits a non-uncover mutation
/// (such as clearing saturation via updated relay caps on a quiet route)
/// *during* an unrelated paused scoped `debt_turn` or `scoped_turn`, the host
/// must NOT advance `last_fenced`'s revision past the unattributed write. It
/// must fall back to a full fence computation and restore the quiet route's
/// live fence instead of leaving it omitted (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_scoped_refresh_falls_back_on_concurrent_sibling_write_during_turn() {
    let (mut fixture, key, owed, now) = saturated_capture().await;
    let sibling_storage = crate::MarmotApp::with_relays_and_config(
        fixture._dir.path(),
        vec!["wss://a.example".into()],
        crate::MarmotAppConfig::white_noise(),
    )
    .account_storage("alice")
    .unwrap();
    let sibling = sibling_storage.app_storage();
    assert!(
        !sibling.shares_connection_with(&fixture.storage.app_storage()),
        "test must exercise a genuine second SQLite connection to the same database file"
    );
    let UnitKey { route, relay } = key;
    let other_route = TransportReconciliationRoute::Group([0xee; 32]);
    let policy = RecoveryRunnerPolicy::default();
    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();

    // 1. Prime `last_fenced`: `route` is saturated, so its live fence is omitted.
    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert!(
        !held_routes(&fixture).await.contains(&route),
        "saturated route starts with its live fence omitted"
    );

    // 2. Run an unrelated paused scoped `debt_turn` on `other_route` that first
    //    caches `route`'s saturated (unfenced) state inside `admission` via
    //    `fenced_routes_for_scope` BEFORE the sibling handle clears `route`'s
    //    saturation mid-turn (raising relay `max_limit` from 100 -> 500).
    //    Because the sibling write moves `recovery_non_uncover_fence_revision`
    //    without belonging to this turn's scoped fence writes, `debt_turn` must
    //    invalidate `admission`'s cached reads, fall back to a full fence
    //    snapshot, and immediately restore `route`'s live fence.
    let sibling_for_debt = sibling.clone();
    let relay_for_debt = relay.clone();
    let route_for_debt = route.clone();
    let other_for_debt = other_route.clone();
    let host_for_debt = host.clone();
    let debt_task = tokio::spawn(async move {
        host_for_debt
            .debt_turn(None, move |_turn, admission| {
                // Populate `admission.read` with the pre-write saturated state
                // of `route` so the test proves the fallback invalidates
                // `admission` instead of reusing stale cached group data.
                let _ = admission.fenced_routes_for_scope(Some(
                    &std::collections::BTreeSet::from([route_for_debt]),
                ))?;
                sibling_for_debt.record_recovery_relay_caps(
                    &relay_for_debt,
                    Some(storage_sqlite::RecoveryRelayCaps {
                        max_limit: Some(500),
                        negentropy: false,
                    }),
                    now,
                )?;
                admission
                    .set_paused_refresh_scope(std::collections::BTreeSet::from([other_for_debt]));
                Ok(())
            })
            .await
            .expect("scoped debt_turn served")
            .expect("scoped debt_turn ok");
    });
    tokio::pin!(debt_task);
    loop {
        tokio::select! {
            done = &mut debt_task => {
                done.expect("scoped debt_turn task joined");
                break;
            }
            Some(turn) = turns.recv() => turn.serve(&mut fixture.client).await,
        }
    }
    assert!(
        held_routes(&fixture).await.contains(&route),
        "concurrent sibling write clearing saturation during an unrelated scoped debt_turn must restore route's live fence"
    );

    // 3. Re-saturate `route` at limit 500, prime `last_fenced` (fence omitted
    //    again), then run an unrelated `scoped_turn` for `other_route` while
    //    the sibling handle clears saturation mid-turn (limit 500 -> 600).
    //    `scoped_turn` must NOT advance `last_fenced`'s revision past the
    //    sibling write, so the next paused scoped `debt_turn` on `other_route`
    //    detects the unattributed revision advance and restores `route`'s fence.
    let caps_500 = storage_sqlite::RecoveryRelayCaps {
        max_limit: Some(500),
        negentropy: false,
    };
    sibling
        .begin_recovery_unit_attempt(&route, &relay, Some(caps_500), now)
        .unwrap();
    sibling
        .settle_recovery_unit_saturated(
            &route,
            &relay,
            RecoveryUnitOutcome::NoProgress,
            Some(owed.since_seconds),
            &policy.unit,
            now,
        )
        .unwrap();
    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert!(
        !held_routes(&fixture).await.contains(&route),
        "re-saturated route has its live fence omitted before scoped_turn"
    );

    let sibling_for_scoped = sibling.clone();
    let relay_for_scoped = relay.clone();
    let other_for_scoped = other_route.clone();
    let host_for_scoped = host.clone();
    let scoped_task = tokio::spawn(async move {
        host_for_scoped
            .scoped_turn(
                std::collections::BTreeSet::from([other_for_scoped]),
                move |_turn| {
                    sibling_for_scoped
                        .record_recovery_relay_caps(
                            &relay_for_scoped,
                            Some(storage_sqlite::RecoveryRelayCaps {
                                max_limit: Some(600),
                                negentropy: false,
                            }),
                            now,
                        )
                        .unwrap();
                },
            )
            .await
            .expect("scoped_turn served");
    });
    tokio::pin!(scoped_task);
    loop {
        tokio::select! {
            done = &mut scoped_task => {
                done.expect("scoped_turn task joined");
                break;
            }
            Some(turn) = turns.recv() => turn.serve(&mut fixture.client).await,
        }
    }

    let other_for_followup = other_route.clone();
    let host_for_followup = host.clone();
    let followup_task = tokio::spawn(async move {
        host_for_followup
            .debt_turn(None, move |_turn, admission| {
                admission.set_paused_refresh_scope(std::collections::BTreeSet::from([
                    other_for_followup,
                ]));
                Ok(())
            })
            .await
            .expect("follow-up scoped debt_turn served")
            .expect("follow-up scoped debt_turn ok");
    });
    tokio::pin!(followup_task);
    loop {
        tokio::select! {
            done = &mut followup_task => {
                done.expect("follow-up scoped debt_turn task joined");
                break;
            }
            Some(turn) = turns.recv() => turn.serve(&mut fixture.client).await,
        }
    }
    assert!(
        held_routes(&fixture).await.contains(&route),
        "concurrent sibling write during an unrelated scoped_turn must force the next paused turn to restore route's live fence"
    );

    // 4. Mid-turn route-local uncover: cover `route` so its live fence drops,
    //    prime `last_fenced`, then run a paused scoped `debt_turn` that caches
    //    `route`'s covered (unfenced) state in `admission` BEFORE the sibling
    //    handle uncovers `route` mid-turn. Even though `non_uncover_fence_revision`
    //    stays unchanged, `mid_turn_uncover` must invalidate `admission`'s
    //    cached reads before the scoped fence refresh so `route`'s fence is
    //    immediately restored.
    sibling
        .record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route,
                relay: &relay,
                since_seconds: owed.since_seconds,
                until_seconds: now,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();
    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert!(
        !held_routes(&fixture).await.contains(&route),
        "covered route starts with no live fence before mid-turn uncover"
    );

    let sibling_for_uncover = sibling.clone();
    let route_for_uncover = route.clone();
    let other_for_uncover = other_route.clone();
    let host_for_uncover = host.clone();
    let uncover_task = tokio::spawn(async move {
        host_for_uncover
            .debt_turn(None, move |_turn, admission| {
                let _ = admission.fenced_routes_for_scope(Some(
                    &std::collections::BTreeSet::from([route_for_uncover.clone()]),
                ))?;
                sibling_for_uncover.uncover_recovery_coverage(
                    std::slice::from_ref(&route_for_uncover),
                    owed.since_seconds,
                    storage_sqlite::CopyFloorReason::Loss,
                )?;
                admission.set_paused_refresh_scope(std::collections::BTreeSet::from([
                    other_for_uncover,
                ]));
                Ok(())
            })
            .await
            .expect("mid-turn uncover scoped debt_turn served")
            .expect("mid-turn uncover scoped debt_turn ok");
    });
    tokio::pin!(uncover_task);
    loop {
        tokio::select! {
            done = &mut uncover_task => {
                done.expect("mid-turn uncover task joined");
                break;
            }
            Some(turn) = turns.recv() => turn.serve(&mut fixture.client).await,
        }
    }
    assert!(
        held_routes(&fixture).await.contains(&route),
        "mid-turn sibling uncover must invalidate admission's cached reads and restore route's live fence"
    );

    // 5. Cross-process commit (raw SQLCipher connection outside
    //    `GroupWriteCounter` and `RecoveryFenceCounters`) paired with a counted
    //    sibling commit:
    //    (5a) Before an unrelated paused scoped `debt_turn`, a raw external
    //         connection clears saturation on `route` (without bumping any
    //         in-process revision counter) while `sibling` commits a counted
    //         write on `other_route`. `LastFencedState.data_version` must
    //         detect the external commit, fall back to a full fence snapshot,
    //         and restore `route`'s live fence.
    //    (5b) Mid-turn during an unrelated paused scoped `debt_turn` that first
    //         caches `route`'s saturated (unfenced) state in `admission`, the
    //         raw external connection clears saturation paired with a counted
    //         sibling commit. `mid_turn_external_commit` must invalidate
    //         `admission`'s cached reads and immediately restore `route`'s live
    //         fence.
    let db_path = fixture.client.app.account_storage_path("alice");
    let signing_keys = fixture
        .client
        .app
        .account_home()
        .load_signing_keys("alice")
        .unwrap();
    let db_key = fixture
        .client
        .app
        .sqlcipher_key(
            "alice",
            &signing_keys,
            &db_path,
            crate::sqlcipher::SqlcipherDatabaseKind::Session,
        )
        .unwrap();
    let raw_external = rusqlite::Connection::open(&db_path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &raw_external,
        &db_key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    let (route_kind, route_id) = match &route {
        TransportReconciliationRoute::Inbox => (0i64, Vec::new()),
        TransportReconciliationRoute::Group(id) => (1i64, id.to_vec()),
    };

    // 5a: re-saturate at limit 600, prime `last_fenced` (fence omitted), then
    // clear saturation via raw external SQL + counted sibling commit BEFORE
    // an unrelated paused scoped `debt_turn`.
    let caps_600 = storage_sqlite::RecoveryRelayCaps {
        max_limit: Some(600),
        negentropy: false,
    };
    sibling
        .begin_recovery_unit_attempt(&route, &relay, Some(caps_600), now)
        .unwrap();
    sibling
        .settle_recovery_unit_saturated(
            &route,
            &relay,
            RecoveryUnitOutcome::NoProgress,
            Some(owed.since_seconds),
            &policy.unit,
            now,
        )
        .unwrap();
    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert!(
        !held_routes(&fixture).await.contains(&route),
        "re-saturated route starts with its live fence omitted before external commit"
    );

    let rev_before_external = fixture
        .storage
        .app_storage()
        .recovery_non_uncover_fence_revision();
    raw_external
        .execute(
            "UPDATE account_recovery_relays
             SET caps_known = 1, caps_max_limit = 700, caps_negentropy = 0, caps_fetched_at_seconds = ?1
             WHERE relay = ?2",
            rusqlite::params![now as i64, &relay],
        )
        .unwrap();
    raw_external
        .execute(
            "UPDATE account_recovery_units
             SET saturated_second = NULL
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
            rusqlite::params![route_kind, &route_id, &relay],
        )
        .unwrap();
    assert_eq!(
        fixture
            .storage
            .app_storage()
            .recovery_non_uncover_fence_revision(),
        rev_before_external,
        "raw external SQLite write must not bump process-local recovery fence revisions"
    );
    // Pair the uncounted external write with a counted sibling commit on an
    // unrelated table (does not bump `recovery_non_uncover_fence_revision`).
    sibling
        .record_reconciliation_items(std::iter::once((
            &other_route,
            &storage_sqlite::TransportReconciliationItem {
                event_id: [0x91; 32],
                created_at: now,
            },
        )))
        .unwrap();
    assert_eq!(
        fixture
            .storage
            .app_storage()
            .recovery_non_uncover_fence_revision(),
        rev_before_external,
        "unrelated counted sibling commit must leave process-local recovery fence revision unchanged"
    );

    let other_for_ext_before = other_route.clone();
    let host_for_ext_before = host.clone();
    let ext_before_task = tokio::spawn(async move {
        host_for_ext_before
            .debt_turn(None, move |_turn, admission| {
                admission.set_paused_refresh_scope(std::collections::BTreeSet::from([
                    other_for_ext_before,
                ]));
                Ok(())
            })
            .await
            .expect("external-commit pre-turn scoped debt_turn served")
            .expect("external-commit pre-turn scoped debt_turn ok");
    });
    tokio::pin!(ext_before_task);
    loop {
        tokio::select! {
            done = &mut ext_before_task => {
                done.expect("external-commit pre-turn task joined");
                break;
            }
            Some(turn) = turns.recv() => turn.serve(&mut fixture.client).await,
        }
    }
    assert!(
        held_routes(&fixture).await.contains(&route),
        "raw external commit paired with a counted sibling commit must invalidate LastFencedState via data_version and restore route's live fence"
    );

    // 5b: re-saturate at limit 700, prime `last_fenced` (fence omitted), then
    // run an unrelated paused scoped `debt_turn` that caches `route`'s
    // saturated state in `admission` BEFORE the raw external connection clears
    // saturation mid-turn alongside a counted sibling commit.
    let caps_700 = storage_sqlite::RecoveryRelayCaps {
        max_limit: Some(700),
        negentropy: false,
    };
    sibling
        .begin_recovery_unit_attempt(&route, &relay, Some(caps_700), now)
        .unwrap();
    sibling
        .settle_recovery_unit_saturated(
            &route,
            &relay,
            RecoveryUnitOutcome::NoProgress,
            Some(owed.since_seconds),
            &policy.unit,
            now,
        )
        .unwrap();
    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert!(
        !held_routes(&fixture).await.contains(&route),
        "re-saturated route starts with its live fence omitted before mid-turn external commit"
    );

    let route_for_ext_mid = route.clone();
    let relay_for_ext_mid = relay.clone();
    let other_for_ext_mid = other_route.clone();
    let host_for_ext_mid = host.clone();
    let sibling_for_ext_mid = sibling.clone();
    let ext_mid_task = tokio::spawn(async move {
        host_for_ext_mid
            .debt_turn(None, move |_turn, admission| {
                // Populate `admission.read` with the pre-write saturated state
                // of `route` so the test proves the mid-turn `data_version`
                // fallback invalidates `admission` before recomputing fences.
                let _ = admission.fenced_routes_for_scope(Some(
                    &std::collections::BTreeSet::from([route_for_ext_mid]),
                ))?;
                raw_external
                    .execute(
                        "UPDATE account_recovery_relays
                         SET caps_known = 1, caps_max_limit = 800, caps_negentropy = 0, caps_fetched_at_seconds = ?1
                         WHERE relay = ?2",
                        rusqlite::params![now as i64, &relay_for_ext_mid],
                    )
                    .unwrap();
                raw_external
                    .execute(
                        "UPDATE account_recovery_units
                         SET saturated_second = NULL
                         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                        rusqlite::params![route_kind, &route_id, &relay_for_ext_mid],
                    )
                    .unwrap();
                sibling_for_ext_mid
                    .record_reconciliation_items(std::iter::once((
                        &other_for_ext_mid,
                        &storage_sqlite::TransportReconciliationItem {
                            event_id: [0x92; 32],
                            created_at: now,
                        },
                    )))
                    .unwrap();
                admission.set_paused_refresh_scope(std::collections::BTreeSet::from([
                    other_for_ext_mid,
                ]));
                Ok(())
            })
            .await
            .expect("external-commit mid-turn scoped debt_turn served")
            .expect("external-commit mid-turn scoped debt_turn ok");
    });
    tokio::pin!(ext_mid_task);
    loop {
        tokio::select! {
            done = &mut ext_mid_task => {
                done.expect("external-commit mid-turn task joined");
                break;
            }
            Some(turn) = turns.recv() => turn.serve(&mut fixture.client).await,
        }
    }
    assert!(
        held_routes(&fixture).await.contains(&route),
        "mid-turn raw external commit paired with a counted sibling commit must invalidate admission's cached reads and restore route's live fence"
    );

    // 6. Verify `AccountRunnerHost::next_fence_expiration()` surfaces an active
    //    relay cooldown expiration on the cached live-fence snapshot so the
    //    paused runner schedules a wake when it expires.
    sibling
        .begin_recovery_unit_attempt(&route, &relay, None, now)
        .unwrap();
    sibling
        .settle_recovery_unit(
            &route,
            &relay,
            RecoveryUnitOutcome::RateLimited,
            &policy.unit,
            now,
        )
        .unwrap();
    let expected_cooldown_until = sibling
        .recovery_relay_health(&relay)
        .unwrap()
        .and_then(|h| h.cooldown)
        .map(|(_, until)| until)
        .expect("RateLimited must arm a relay cooldown");
    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert_eq!(
        host.next_fence_expiration(),
        Some(expected_cooldown_until),
        "AccountRunnerHost::next_fence_expiration must report the cached clock-sensitive fence expiry"
    );

    sibling_storage.close().unwrap();
}

/// Regression: an unpaused `debt_turn` whose `record_fences_for_scope(..., None)`
/// persists a new capture fence must account for its own committed
/// `recovery_non_uncover_fence_revision` delta so the host's trailing
/// `live_fences_snapshot()` reuses `Admission`'s in-place updated cache instead
/// of calling `invalidate_all()` and rescanning `account_recovery_unit_fences`
/// and `account_recovery_units` a second time (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpaused_fence_write_reuses_admission_cache_without_host_rescan() {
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

    let now = unix_now_seconds();
    let mut fixture =
        crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on(
            vec!["wss://a.example".into()],
            Some(now - 30),
            Some(Duration::from_secs(120)),
        )
        .await;
    let ledger = fixture.storage.app_storage();
    let route = group_routes(&fixture.client).pop().unwrap();
    // Settle initial housekeeping before widening the goal so `debt_turn`
    // observes an owed live capture (`[now - 120, now - 30]`) with no
    // persisted fence row yet.
    let _ = debt_turn_fences(&mut fixture.client).await;
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            now - 3600,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    assert!(
        ledger.recovery_unit_fences().unwrap().is_empty(),
        "test starts with no persisted fence row yet"
    );

    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();
    let per_unit = RecoveryRunnerPolicy::default().fences_per_unit;
    let rev_before = ledger.recovery_non_uncover_fence_revision();

    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_fence_reads))
        .unwrap();
    FENCE_READS.with(|c| c.set(0));

    let host_for_turn = host.clone();
    let turn_task = tokio::spawn(async move {
        host_for_turn
            .debt_turn(None, move |_turn, admission| {
                admission.record_fences_for_scope(per_unit, None)
            })
            .await
            .expect("unpaused debt_turn served")
            .expect("unpaused debt_turn ok");
    });
    tokio::pin!(turn_task);
    loop {
        tokio::select! {
            done = &mut turn_task => {
                done.expect("unpaused debt_turn task joined");
                break;
            }
            Some(turn) = turns.recv() => turn.serve(&mut fixture.client).await,
        }
    }

    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();

    assert!(
        !ledger.recovery_unit_fences().unwrap().is_empty(),
        "unpaused admission turn must persist the new capture fence"
    );
    assert!(
        ledger.recovery_non_uncover_fence_revision() > rev_before,
        "persisting the capture fence must advance recovery_non_uncover_fence_revision"
    );
    assert!(
        held_routes(&fixture).await.contains(&route),
        "trailing host live_fences_snapshot must arm the live fence"
    );
    assert_eq!(
        FENCE_READS.with(Cell::get),
        1,
        "host must not invalidate Admission and rescan account_recovery_unit_fences after Admission's own unpaused fence write"
    );
}

/// Regression: an empty withheld EOSE (`["EOSE", sub_id, ["more"]]`) installs a
/// `withheld = true` count that `LiveCoverage::tails` excludes from standing
/// live tails. A subsequent `CLOSED` on that subscription while paused (without
/// a reconnect) must NOT record an ended live tail or discard the group's
/// settled `settled_at` cutoff (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_empty_withheld_eose_then_closed_preserves_settled_cutoff_without_reconnect() {
    use futures::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/", listener.local_addr().unwrap());
    let canonical_relay = transport_nostr::canonical_relay(&url);
    let history_requests = Arc::new(AtomicUsize::new(0));
    let history_requests_server = Arc::clone(&history_requests);
    let close_live_notify = Arc::new(tokio::sync::Notify::new());
    let close_live_server = Arc::clone(&close_live_notify);
    let withheld_eose_sent = Arc::new(tokio::sync::Notify::new());
    let withheld_eose_server = Arc::clone(&withheld_eose_sent);
    let closed_sent = Arc::new(tokio::sync::Notify::new());
    let closed_server = Arc::clone(&closed_sent);

    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let history_requests = Arc::clone(&history_requests_server);
            let close_live = Arc::clone(&close_live_server);
            let withheld_eose = Arc::clone(&withheld_eose_server);
            let closed = Arc::clone(&closed_server);
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let mut live_group_subs: Vec<String> = Vec::new();
                loop {
                    tokio::select! {
                        _ = close_live.notified() => {
                            for sub_id in live_group_subs.drain(..) {
                                let frame = serde_json::json!(["CLOSED", sub_id, "restricted: closed"]).to_string();
                                if ws.send(Message::Text(frame.into())).await.is_err() {
                                    return;
                                }
                            }
                            closed.notify_waiters();
                        }
                        frame = ws.next() => {
                            let Some(Ok(frame)) = frame else {
                                return;
                            };
                            let Message::Text(text) = frame else {
                                if let Message::Ping(payload) = frame {
                                    let _ = ws.send(Message::Pong(payload)).await;
                                }
                                continue;
                            };
                            let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) else {
                                continue;
                            };
                            let Some(arr) = parsed.as_array() else {
                                continue;
                            };
                            match arr.first().and_then(serde_json::Value::as_str) {
                                Some("EVENT") => {
                                    if let Some(id) = arr
                                        .get(1)
                                        .and_then(|ev| ev.get("id"))
                                        .and_then(serde_json::Value::as_str)
                                    {
                                        let ok = serde_json::json!(["OK", id, true, ""]).to_string();
                                        if ws.send(Message::Text(ok.into())).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                Some("CLOSE") => {
                                    if let Some(sub_id) =
                                        arr.get(1).and_then(serde_json::Value::as_str)
                                    {
                                        live_group_subs.retain(|id| id != sub_id);
                                    }
                                }
                                Some("REQ") => {
                                    let Some(sub_id) =
                                        arr.get(1).and_then(serde_json::Value::as_str)
                                    else {
                                        continue;
                                    };
                                    let filter = arr.get(2);
                                    let is_bounded_history = filter.is_some_and(|f| {
                                        f.get("until").is_some() && f.get("ids").is_none()
                                    });
                                    let is_live_group = filter.is_some_and(|f| {
                                        f.get("until").is_none()
                                            && f.get("ids").is_none()
                                            && f.get("kinds")
                                                .and_then(serde_json::Value::as_array)
                                                .is_some_and(|kinds| {
                                                    kinds.iter().any(|k| k.as_u64() == Some(445))
                                                })
                                    });
                                    if is_bounded_history {
                                        history_requests.fetch_add(1, Ordering::SeqCst);
                                        let eose = serde_json::json!(["EOSE", sub_id]).to_string();
                                        if ws.send(Message::Text(eose.into())).await.is_err() {
                                            return;
                                        }
                                    } else if is_live_group {
                                        live_group_subs.push(sub_id.to_owned());
                                        // Empty NIP-67 `more` EOSE -> `withheld = true`.
                                        let eose = serde_json::json!(["EOSE", sub_id, ["more"]]).to_string();
                                        if ws.send(Message::Text(eose.into())).await.is_err() {
                                            return;
                                        }
                                        withheld_eose.notify_waiters();
                                    } else {
                                        let eose = serde_json::json!(["EOSE", sub_id]).to_string();
                                        if ws.send(Message::Text(eose.into())).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        crate::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_device_groups(false),
    );
    let mut client = app.client("alice").await.unwrap();
    let ledger = app.account_storage("alice").unwrap().app_storage();

    let group_a = client
        .create_group("withheld-eose-closed", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_a_hex = hex::encode(group_a.as_slice());
    let route_a = group_routes(&client).pop().unwrap();

    let now = unix_now_seconds();
    let floor = now.saturating_sub(HOUR);
    let settled_at = now.saturating_sub(30);
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route_a),
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    ledger
        .record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route_a,
                relay: &canonical_relay,
                since_seconds: 0,
                until_seconds: settled_at,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            settled_at,
        )
        .unwrap();

    // Open transport and wait until the live group REQ has received the empty
    // withheld `["EOSE", sub_id, ["more"]]` reply.
    let eose_waiter = withheld_eose_sent.notified();
    tokio::pin!(eose_waiter);
    client.prepare_transport().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), eose_waiter)
        .await
        .expect("relay sent empty withheld EOSE");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            client.synchronize_native_replay().await.unwrap();
            let obs = client.adapter.replay_admission().await;
            let saw_withheld = obs.sources().any(|source| {
                source.group_routes().next().is_some()
                    && source
                        .endpoints()
                        .any(|ep| ep.live_count().is_some_and(|c| c.withheld))
            });
            drop(obs);
            if saw_withheld {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("adapter installed withheld live count");

    let AccountRunner {
        mut runner,
        mut turns,
        ..
    } = client.build_recovery_runner().await;

    // Seed `group_a`'s settled tail-less window at `settled_at`, pause, and
    // run the initial paused survey (group_a has no standing tail and stays
    // quiet at `settled_at`).
    runner
        .windows
        .entry(Some(group_a.as_slice().to_vec()))
        .or_default()
        .insert(
            UnitKey {
                route: route_a.clone(),
                relay: canonical_relay.clone(),
            },
            settled_at,
        );
    client.pause_maintenance();
    let initial_step = {
        let step_fut = runner.step();
        tokio::pin!(step_fut);
        loop {
            tokio::select! {
                outcome = &mut step_fut => break outcome,
                Some(turn) = turns.recv() => turn.serve(&mut client).await,
            }
        }
    };
    assert!(matches!(initial_step, super::super::Step::Idle { .. }));
    assert!(
        !client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&group_a_hex)
    );

    // Send `CLOSED` on the withheld live group REQ without reconnecting.
    let closed_waiter = closed_sent.notified();
    tokio::pin!(closed_waiter);
    close_live_notify.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), closed_waiter)
        .await
        .expect("relay sent CLOSED");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            client.synchronize_native_replay().await.unwrap();
            let obs = client.adapter.replay_admission().await;
            let live_cleared = obs.sources().all(|source| {
                source.group_routes().next().is_none()
                    || source.endpoints().all(|ep| ep.live_count().is_none())
            });
            drop(obs);
            if live_cleared {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("adapter processed CLOSED on withheld live group REQ");

    let history_before = history_requests.load(Ordering::SeqCst);
    let paused_step = {
        let step_fut = runner.step();
        tokio::pin!(step_fut);
        loop {
            tokio::select! {
                outcome = &mut step_fut => break outcome,
                Some(turn) = turns.recv() => turn.serve(&mut client).await,
            }
        }
    };
    assert!(matches!(paused_step, super::super::Step::Idle { .. }));
    assert_eq!(
        runner
            .windows
            .get(&Some(group_a.as_slice().to_vec()))
            .and_then(|units| {
                units.get(&UnitKey {
                    route: route_a.clone(),
                    relay: canonical_relay.clone(),
                })
            })
            .copied(),
        Some(settled_at),
        "CLOSED after empty withheld EOSE must preserve the settled cutoff"
    );
    assert!(
        !client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&group_a_hex),
        "CLOSED after empty withheld EOSE must not surface group_a as catching up"
    );

    // Resume maintenance without reconnecting: because `settled_at` stayed
    // preserved, resuming must issue zero history requests for `group_a`.
    client.resume_maintenance();
    let resumed_step = {
        let step_fut = runner.step();
        tokio::pin!(step_fut);
        loop {
            tokio::select! {
                outcome = &mut step_fut => break outcome,
                Some(turn) = turns.recv() => turn.serve(&mut client).await,
            }
        }
    };
    assert!(matches!(resumed_step, super::super::Step::Idle { .. }));
    assert_eq!(
        history_requests.load(Ordering::SeqCst),
        history_before,
        "resuming after CLOSED on a withheld EOSE must preserve settled_at and issue zero history requests"
    );

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_runner_host_uses_injected_session_clock() {
    let relay = published_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let clock = crate::ManualSessionClock::from_system_now();
    let (_dir, app) = direct_app_on(url);
    let app = app.with_session_clock_for_test(clock.clone());
    let mut client = app.client("alice").await.unwrap();

    let AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();

    clock.advance_secs(3_600);
    let expected = clock.wall_secs();
    assert_eq!(host.now_seconds(), expected);

    let turn_host = host.clone();
    let turn_now = tokio::spawn(async move {
        turn_host
            .turn(|turn| turn.now)
            .await
            .expect("turn was served")
    });
    turns.recv().await.unwrap().serve(&mut client).await;
    assert_eq!(turn_now.await.unwrap(), expected);

    let scoped_host = host.clone();
    let scoped_now = tokio::spawn(async move {
        scoped_host
            .scoped_turn(std::collections::BTreeSet::new(), |turn| turn.now)
            .await
            .expect("scoped_turn was served")
    });
    turns.recv().await.unwrap().serve(&mut client).await;
    assert_eq!(scoped_now.await.unwrap(), expected);

    let debt_host = host.clone();
    let debt_now = tokio::spawn(async move {
        debt_host
            .debt_turn(None, |turn, _| Ok(turn.now))
            .await
            .expect("debt_turn was served")
            .expect("debt_turn ok")
    });
    turns.recv().await.unwrap().serve(&mut client).await;
    assert_eq!(debt_now.await.unwrap(), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_runner_host_records_per_relay_recovery_failures_through_telemetry_export() {
    use crate::{
        RelayTelemetryExportConfig, RelayTelemetryExporter, RelayTelemetryResource,
        RelayTelemetryRuntimeConfig,
    };
    use marmot_observability::{ExportMetricValue, metric_names};
    use transport_nostr_adapter::{RelayRecoveryFailure, RelayRecoveryStats};

    let now = unix_now_seconds();
    let fixture = crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on(
        vec!["wss://a.example".into(), "wss://b.example".into()],
        Some(now - 30),
        Some(Duration::from_secs(120)),
    )
    .await;
    let AccountRunner { runner, .. } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();

    host.record_recovery_failure("wss://b.example", RelayRecoveryFailure::default())
        .await;
    host.record_recovery_failure(
        "wss://b.example",
        RelayRecoveryFailure {
            cooldown_escalated: true,
            unit_broken: false,
        },
    )
    .await;
    host.record_recovery_failure(
        "wss://b.example",
        RelayRecoveryFailure {
            cooldown_escalated: false,
            unit_broken: true,
        },
    )
    .await;

    let snapshot = fixture.client.relay_plane.relay_telemetry().await;
    assert_eq!(snapshot.recovery.len(), 1);
    let stats = snapshot.recovery[0];
    assert_eq!(
        stats,
        RelayRecoveryStats {
            relay_index: stats.relay_index,
            failures: 3,
            cooldown_escalations: 1,
            unit_breaks: 1,
        }
    );
    let snapshot_json = serde_json::to_string(&snapshot).expect("snapshot serializes");
    assert!(
        !snapshot_json.contains("b.example") && !snapshot_json.contains("a.example"),
        "local relay telemetry snapshot must never expose relay URLs: {snapshot_json}"
    );

    let rollup = fixture.client.relay_plane.telemetry_rollup().await;
    let entry = rollup
        .relays
        .iter()
        .find(|entry| entry.relay_index == stats.relay_index)
        .expect("failed relay present in rollup");
    assert_eq!(entry.recovery_failures, 3);
    assert_eq!(entry.recovery_cooldown_escalations, 1);
    assert_eq!(entry.recovery_unit_breaks, 1);

    // Without opt-in consent, no exporter is constructed and labels cannot resolve.
    let disabled = RelayTelemetryExportConfig::disabled();
    assert!(
        fixture
            .client
            .relay_plane
            .resolve_relay_labels(&disabled)
            .await
            .is_none()
    );

    // With opt-in consent, per-relay recovery failure metrics export under the
    // sole `relay` label.
    let config = RelayTelemetryExportConfig::enabled("https://otlp.example/v1/metrics")
        .with_runtime_config(RelayTelemetryRuntimeConfig {
            otlp_endpoint: Some("https://otlp.example/v1/metrics".into()),
            authorization_bearer_token: Some("token".into()),
            resource: Some(RelayTelemetryResource {
                service_version: "0.25.0".into(),
                service_instance_id: "8e1ca50b-05a2-4c31-a31c-1e69c75a9366".into(),
                deployment_environment: "staging".into(),
                tenant: "mdk-test".into(),
                os_type: "macos".into(),
                os_version: "15.0".into(),
                device_model_identifier: None,
            }),
        });
    marmot_observability::grant(&fixture.client.app.inner.product_analytics);
    let permit = fixture
        .client
        .app
        .usage_diagnostics_permit()
        .expect("granted permit");
    let exporter = RelayTelemetryExporter::new(&fixture.client.relay_plane, config, permit)
        .expect("opted-in exporter");
    let batch = exporter.build_batch().await;
    for (name, expected) in [
        (metric_names::RECOVERY_FAILURES, 3),
        (metric_names::RECOVERY_COOLDOWN_ESCALATIONS, 1),
        (metric_names::RECOVERY_UNIT_BREAKS, 1),
    ] {
        let point = batch
            .points
            .iter()
            .find(|p| p.name == name && p.relay.as_deref() == Some("wss://b.example/"))
            .unwrap_or_else(|| panic!("missing exported point {name} for wss://b.example/"));
        assert_eq!(point.value, ExportMetricValue::Counter(expected));
        assert!(point.failure.is_none());
    }
}

/// Caught-up fenced groups with a `left` tail-less relay do not arm a 1 Hz
/// `clock_expires_at = now + 1` cascade, and unchanged unpaused
/// `DebtHousekeeping::Full` turns (including zero-release `admit` +
/// `survey_for_pick` steps across 1-second clock advances) skip rebuilding
/// `live_fences_snapshot()`, re-pushing `fence_live_frames`, and repeating
/// full-account rejoin/epoch-gap housekeeping until an input actually moves
/// (mdk#5328).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unchanged_unpaused_full_debt_turns_and_zero_release_steps_skip_rebuilds() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::fixture_on_with_clock;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static FENCE_SELECTS: AtomicUsize = AtomicUsize::new(0);
    static GAP_SELECTS: AtomicUsize = AtomicUsize::new(0);
    fn trace_idle_reads(event: TraceEvent<'_>) {
        let TraceEvent::Stmt(_, sql) = event else {
            return;
        };
        let trimmed = sql.trim_start();
        if !trimmed.starts_with("SELECT") {
            return;
        }
        if trimmed.contains("account_recovery_unit_fences") {
            FENCE_SELECTS.fetch_add(1, Ordering::Relaxed);
        }
        if trimmed.contains("account_recovery_epoch_gaps") {
            GAP_SELECTS.fetch_add(1, Ordering::Relaxed);
        }
    }

    let clock = crate::ManualSessionClock::from_system_now();
    let t0 = clock.wall_secs();
    let mut fixture = fixture_on_with_clock(
        vec!["wss://a.example".into(), "wss://b.example".into()],
        Some(t0 - 30),
        Some(Duration::from_secs(120)),
        clock.clone(),
    )
    .await;
    let ledger = fixture.storage.app_storage();
    let route = group_routes(&fixture.client).pop().unwrap();
    let relay_a = transport_nostr::canonical_relay("wss://a.example");
    let relay_b = transport_nostr::canonical_relay("wss://b.example");

    // Close relay B's live group subscription so relay B has no standing live
    // tail (`max_future_until == None`), while relay A retains its non-empty
    // `LiveCount` capture `[t0 - 120, t0 - 30]`.
    let mut b_subs = Vec::new();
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

    let floor = t0 - HOUR;
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    for relay in [&relay_a, &relay_b] {
        ledger
            .record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route,
                    relay,
                    since_seconds: 0,
                    until_seconds: t0,
                    proof: RecoveryCoverageProof::SweepSlice,
                }],
                t0,
            )
            .unwrap();
    }
    cover_inbox(&fixture.client, &ledger);
    let policy = RecoveryRunnerPolicy::default();
    ledger
        .settle_recovery_unit(
            &route,
            &relay_b,
            RecoveryUnitOutcome::Unreachable,
            &policy.unit,
            t0,
        )
        .unwrap();

    let AccountRunner {
        mut runner,
        mut turns,
        ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();

    async fn run_one_step(
        runner: &mut RecoveryRunner<AccountRunnerHost>,
        turns: &mut tokio::sync::mpsc::Receiver<RunnerTurn>,
        client: &mut AppClient,
    ) -> super::super::Step {
        let step = runner.step();
        tokio::pin!(step);
        loop {
            tokio::select! {
                biased;
                out = &mut step => break out,
                Some(turn) = turns.recv() => turn.serve(client).await,
            }
        }
    }

    // 1. Seed the host via a real unpaused zero-release `admit` + `survey` step.
    let first_step = run_one_step(&mut runner, &mut turns, &mut fixture.client).await;
    assert!(matches!(
        first_step,
        super::super::Step::Idle { next_due: None }
    ));
    assert_eq!(
        host.next_fence_expiration(),
        None,
        "caught-up fenced group with left tail-less relay B must not arm a 1 Hz fence expiration"
    );
    assert!(held_routes(&fixture).await.is_empty());
    let seeded_fenced = host
        .last_fenced
        .lock()
        .unwrap()
        .clone()
        .expect("initial debt turn must populate last_fenced");

    // 2. Across 1-second and multi-second clock advances with no expired
    //    `clock_sensitive` entries and unchanged inputs, unpaused
    //    `DebtHousekeeping::Full` turns skip `live_fences_snapshot()`,
    //    `fence_live_frames`, and redundant rejoin / epoch-gap housekeeping.
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_idle_reads))
        .unwrap();
    for delta in [1u64, 5] {
        clock.advance_secs(delta);
        FENCE_SELECTS.store(0, Ordering::Relaxed);
        GAP_SELECTS.store(0, Ordering::Relaxed);

        serve_debt_turn(&host, &mut turns, &mut fixture.client).await;

        assert_eq!(
            FENCE_SELECTS.load(Ordering::Relaxed),
            0,
            "unchanged unpaused full debt_turn after +{delta}s must not rebuild live_fences_snapshot"
        );
        assert_eq!(
            GAP_SELECTS.load(Ordering::Relaxed),
            0,
            "unchanged unpaused full debt_turn after +{delta}s must skip queue_epoch_gap_handoffs"
        );
        let after = host.last_fenced.lock().unwrap().clone().unwrap();
        assert!(
            Arc::ptr_eq(&seeded_fenced, &after),
            "unchanged unpaused full debt_turn after +{delta}s must reuse last_fenced without re-pushing fence_live_frames"
        );
    }

    // 3. A subsequent unpaused zero-release `runner.step()` (`admit` +
    //    `survey_for_pick`) at the next second also keeps `last_fenced` intact
    //    without rebuilding live fences.
    clock.advance_secs(1);
    let follow_step = run_one_step(&mut runner, &mut turns, &mut fixture.client).await;
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert!(matches!(
        follow_step,
        super::super::Step::Idle { next_due: None }
    ));
    let after_step = host.last_fenced.lock().unwrap().clone().unwrap();
    assert!(
        Arc::ptr_eq(&seeded_fenced, &after_step),
        "zero-release admit + survey_for_pick must not rebuild or re-push unchanged live fences"
    );

    // 4. When capture coverage is actually lost, the next unpaused `debt_turn`
    //    invalidates `last_fenced`, rebuilds `live_fences_snapshot()`, and
    //    immediately re-fences the route.
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            t0 - 120,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    let after_uncover = host.last_fenced.lock().unwrap().clone().unwrap();
    assert!(
        !Arc::ptr_eq(&seeded_fenced, &after_uncover),
        "uncovering capture debt must replace cached live_fences_snapshot"
    );
    assert!(
        held_routes(&fixture).await.contains(&route),
        "rebuilt live_fences_snapshot must immediately re-fence route"
    );

    // 5. Through the warmed host, a changed group copy invalidates
    //    `last_housekeeping` and settles on the next full `debt_turn`.
    use cgka_traits::storage::GroupStorage as _;
    let _ = fixture.client.history_recovery.take_recovery_copy_settled();
    assert_eq!(
        ledger.recovery_copy(fixture.group.as_slice()).unwrap(),
        Some(storage_sqlite::RecoveryCopy::Settled(0)),
        "warmed host must already have settled the initial copy"
    );
    assert!(
        host.last_housekeeping.lock().unwrap().is_some(),
        "warmed host must carry a populated housekeeping snapshot"
    );
    let mut copy = fixture.storage.get_group(&fixture.group).unwrap();
    copy.join_epoch = cgka_traits::EpochId(0);
    copy.local_copy_install_epoch = cgka_traits::EpochId(1);
    copy.local_copy_welcome_created_at = Some(cgka_traits::Timestamp(t0 - HOUR));
    fixture.storage.put_group(&copy).unwrap();

    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert_eq!(
        ledger.recovery_copy(fixture.group.as_slice()).unwrap(),
        Some(storage_sqlite::RecoveryCopy::Settled(1)),
        "warmed host must invalidate housekeeping and settle the changed copy"
    );
    assert!(
        fixture.client.history_recovery.take_recovery_copy_settled(),
        "settling a changed copy through the warmed host must mark recovery_copy_settled"
    );
    assert!(
        host.last_housekeeping.lock().unwrap().is_some(),
        "successful settlement must re-warm housekeeping state"
    );

    // 6. A failed copy settlement through the warmed host must discard
    //    `last_housekeeping` and retry on the next turn once the fault clears,
    //    even with no subsequent DB version, engine-write, or route change.
    ledger
        .execute_batch_for_test(
            "CREATE TEMP TRIGGER fail_warmed_copy_settle
             BEFORE UPDATE ON account_recovery_copies
             BEGIN SELECT RAISE(ABORT, 'injected warmed copy settle fault'); END;",
        )
        .unwrap();
    copy.join_epoch = cgka_traits::EpochId(0);
    copy.local_copy_install_epoch = cgka_traits::EpochId(2);
    copy.local_copy_welcome_created_at = Some(cgka_traits::Timestamp(t0 - 30 * 60));
    fixture.storage.put_group(&copy).unwrap();

    let host_fail = host.clone();
    let failed_turn = tokio::spawn(async move { host_fail.debt_turn(None, |_, _| Ok(())).await });
    turns.recv().await.unwrap().serve(&mut fixture.client).await;
    assert!(
        failed_turn
            .await
            .unwrap()
            .expect("debt_turn served")
            .is_err(),
        "injected trigger must fail copy settlement during debt_turn"
    );
    assert!(
        host.last_housekeeping.lock().unwrap().is_none(),
        "failed housekeeping must discard last_housekeeping instead of stamping a clean entry"
    );
    assert_eq!(
        ledger.recovery_copy(fixture.group.as_slice()).unwrap(),
        Some(storage_sqlite::RecoveryCopy::Settled(1)),
        "failed settlement must leave previous copy intact"
    );

    let dv_before_drop = ledger.data_version().unwrap();
    let ew_before_drop = fixture.client.engine_storage.write_count();
    ledger
        .execute_batch_for_test("DROP TRIGGER fail_warmed_copy_settle;")
        .unwrap();
    assert_eq!(
        ledger.data_version().unwrap(),
        dv_before_drop,
        "dropping temp trigger on the same connection must not bump data_version"
    );
    assert_eq!(
        fixture.client.engine_storage.write_count(),
        ew_before_drop,
        "dropping temp trigger must not bump engine_writes"
    );

    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert_eq!(
        ledger.recovery_copy(fixture.group.as_slice()).unwrap(),
        Some(storage_sqlite::RecoveryCopy::Settled(2)),
        "next debt_turn after fault clears must retry and settle the changed copy"
    );
    assert!(
        fixture.client.history_recovery.take_recovery_copy_settled(),
        "retried settlement must mark recovery_copy_settled"
    );
}

/// A sibling DB connection committing between the epoch-gap scan and the
/// `last_housekeeping` stamp in `prepare_debt_housekeeping` must discard the
/// housekeeping cache entry instead of stamping the newer `data_version` as
/// already inspected; otherwise a resolved epoch gap with a future retry would
/// be skipped on the next unchanged turn and spend a visit / uncover coverage
/// when due (mdk#5328).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sibling_commit_between_housekeeping_scan_and_stamp_discards_cache_and_settles_gap() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    static POST_SCAN_COMMIT: StdMutex<Option<Box<dyn FnOnce() + Send>>> = StdMutex::new(None);
    static COMMIT_FIRED: AtomicBool = AtomicBool::new(false);

    struct TraceCleanup<'a> {
        storage: &'a storage_sqlite::SqliteAccountStorage,
    }
    impl Drop for TraceCleanup<'_> {
        fn drop(&mut self) {
            let _ = self
                .storage
                .trace_queries_for_test(TraceEventCodes::empty(), None);
            *POST_SCAN_COMMIT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
    }

    fn commit_on_gap_scan_finish(event: TraceEvent<'_>) {
        let TraceEvent::Profile(stmt, _) = event else {
            return;
        };
        let sql = stmt.sql();
        if !sql.contains("SELECT group_id, stalled_epoch")
            || !sql.contains("FROM account_recovery_epoch_gaps")
        {
            return;
        }
        if let Some(commit) = POST_SCAN_COMMIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            commit();
            COMMIT_FIRED.store(true, Ordering::SeqCst);
        }
    }

    let relay = published_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let canonical_relay = transport_nostr::canonical_relay(&url);
    let clock = crate::ManualSessionClock::from_system_now();
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        &url,
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
    .with_session_clock_for_test(clock.clone());
    let mut client = app.client("alice").await.unwrap();
    client.prepare_transport().await.unwrap();

    let group = empty_group(&mut client, "sibling-post-scan-gap").await;
    client
        .update_group_profile(&group, Some("moved on"), None)
        .await
        .unwrap();
    let advanced_epoch = client.group_mls_state(&group).unwrap().epoch;
    assert!(advanced_epoch > 0, "group must advance past epoch 0");
    assert!(
        client.has_in_place_recovery_runner(),
        "direct client must run check_direct_epoch_handoffs during debt_turn"
    );

    let t0 = clock.wall_secs();
    let floor = t0.saturating_sub(HOUR);
    let route = client
        .recovery_runner_routes_at(t0)
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.group_id.as_deref() == Some(group.as_slice()))
        .expect("group has runner route")
        .route;
    let storage = app.account_storage("alice").unwrap();
    let ledger = storage.app_storage();
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    ledger
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &route,
                relay: &canonical_relay,
                since_seconds: floor,
                until_seconds: t0,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            t0,
        )
        .unwrap();

    let AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();
    let policy = runner.policy;

    // Commit a resolved epoch gap with a future retry (`t0 + 60`) on a sibling
    // DB connection right after `try_queue_epoch_gap_handoffs` finishes its
    // `account_recovery_epoch_gaps` scan and before `prepare_debt_housekeeping`
    // reads the post-housekeeping `data_version` to stamp `last_housekeeping`.
    let sibling = fault_connection(&client);
    let group_bytes = group.as_slice().to_vec();
    let stalled_epoch = i64::try_from(advanced_epoch - 1).unwrap();
    let opened_ms = i64::try_from(t0.saturating_mul(1_000)).unwrap();
    let future_retry = i64::try_from(t0 + 60).unwrap();
    COMMIT_FIRED.store(false, Ordering::SeqCst);
    *POST_SCAN_COMMIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(move || {
        let gap_id = [0x92_u8; 16];
        sibling
            .execute(
                "INSERT INTO account_recovery_epoch_gaps (
                     group_id, id, revision, stalled_epoch, evidence_floor_epoch,
                     opened_at_ms, updated_at_ms, next_retry_at_seconds
                 ) VALUES (?1, ?2, 1, ?3, ?3, ?4, ?4, ?5)",
                rusqlite::params![
                    group_bytes.as_slice(),
                    gap_id.as_slice(),
                    stalled_epoch,
                    opened_ms,
                    future_retry,
                ],
            )
            .unwrap();
    }));

    let started_first = {
        let _cleanup = TraceCleanup { storage: &storage };
        storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_PROFILE,
                Some(commit_on_gap_scan_finish),
            )
            .unwrap();
        let host_first = host.clone();
        let debt_task = tokio::spawn(async move {
            host_first
                .debt_turn(None, move |turn, admission| {
                    let advanced = super::super::epoch_gap::advance(
                        turn,
                        &policy,
                        &super::super::admission::Stalled::default(),
                        admission,
                    )?;
                    Ok(advanced.started)
                })
                .await
                .expect("debt_turn served")
                .expect("debt_turn ok")
        });
        turns.recv().await.unwrap().serve(&mut client).await;
        debt_task.await.unwrap()
    };

    assert!(
        COMMIT_FIRED.load(Ordering::SeqCst),
        "sibling commit hook must fire after try_queue_epoch_gap_handoffs scans"
    );
    assert!(
        !started_first,
        "future-retry gap must not start a visit on the first turn"
    );
    assert!(
        ledger
            .recovery_epoch_gap(group.as_slice())
            .unwrap()
            .is_some(),
        "sibling-committed gap must still be present after the first turn"
    );
    assert!(
        host.last_housekeeping.lock().unwrap().is_none(),
        "prepare_debt_housekeeping must discard its cache entry when data_version changes during housekeeping"
    );

    // Advance the clock until the resolved gap's retry is due, with no further
    // DB writes (`data_version` unchanged). The next turn must re-run
    // housekeeping and settle the resolved gap before `epoch_gap::advance` can
    // spend a visit or uncover coverage.
    clock.advance_secs(60);
    let host_second = host.clone();
    let debt_task = tokio::spawn(async move {
        host_second
            .debt_turn(None, move |turn, admission| {
                let advanced = super::super::epoch_gap::advance(
                    turn,
                    &policy,
                    &super::super::admission::Stalled::default(),
                    admission,
                )?;
                Ok(advanced.started)
            })
            .await
            .expect("second debt_turn served")
            .expect("second debt_turn ok")
    });
    turns.recv().await.unwrap().serve(&mut client).await;
    let started_second = debt_task.await.unwrap();

    assert!(
        !started_second,
        "next turn must settle the sibling-committed resolved gap before epoch_gap::advance can start a visit"
    );
    assert!(
        ledger
            .recovery_epoch_gap(group.as_slice())
            .unwrap()
            .is_none(),
        "resolved epoch gap committed between scan and stamp must be cleared on the next turn"
    );
    assert!(
        ledger
            .recovery_unit_debt(&route, &canonical_relay, t0)
            .unwrap()
            .is_empty(),
        "existing coverage must survive untouched when the resolved gap settles on the next turn"
    );
}

/// Changing the adapter's replay generation must invalidate `LastFencedState`
/// and re-push `fence_live_frames` even when `fence_ticket` and every other
/// cached input collide:
/// 1. Delayed activation (`None -> activate`, durable fence with `ticket 0 == 0`).
/// 2. Reactivation (`v1 -> v2`, empty carried frames with durable fence and
///    `ticket 0 == 0`) through the paused scoped refresh guard.
/// 3. Reactivation (`v3 -> v4`, empty carried frames) when a non-zero
///    `fence_ticket` collides across generations.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_activation_and_reactivation_repush_live_fences_when_ticket_collides() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::{
        fixture_on_with_clock, reactivate_client,
    };

    let clock = crate::ManualSessionClock::from_system_now();
    let t0 = clock.wall_secs();
    let Fixture {
        _dir,
        relay,
        client,
        storage,
        group: _,
    } = fixture_on_with_clock(vec!["wss://a.example".into()], None, None, clock).await;
    let ledger = storage.app_storage();
    let route = group_routes(&client).pop().unwrap();
    let relay_a = transport_nostr::canonical_relay("wss://a.example");
    let app = client.app.clone();
    let retention_floor =
        t0.saturating_sub(storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS);
    let capture = storage_sqlite::RecoveryCoverageRange {
        since_seconds: t0 - 600,
        until_seconds: t0 - 300,
    };
    ledger
        .widen_recovery_coverage_goals(
            &[route.clone(), TransportReconciliationRoute::Inbox],
            retention_floor,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    ledger
        .set_recovery_unit_fences(&route, &relay_a, &[capture])
        .unwrap();
    cover_inbox(&client, &ledger);

    // 1. Delayed activation (`None -> activate`, durable fence `ticket 0 == 0`):
    //    seed `last_fenced` while no replay coverage is active, then activate
    //    before EOSE arrives (`ticket` stays `0`, `replay_generation` moves `0 -> v1`).
    relay.hold_replies(Some(|_, _| true));
    app.inner
        .relay_plane
        .deactivate_account_context(client.adapter.account_id())
        .await
        .unwrap();
    drop(client);
    let mut client = app
        .local_client_with_relay_plane("alice", &app.inner.relay_plane, None)
        .await
        .unwrap();
    let before_activate = client.recovery_runner_live_counts().await;
    assert_eq!(before_activate.replay_generation, 0);
    assert!(before_activate.held.is_empty());
    let zero_ticket = before_activate.ticket;

    let AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();

    serve_debt_turn(&host, &mut turns, &mut client).await;
    let after_inactive = host
        .last_fenced
        .lock()
        .unwrap()
        .clone()
        .expect("inactive debt_turn must populate last_fenced");
    assert_eq!(after_inactive.full_state.replay_generation, 0);
    assert_eq!(after_inactive.full_state.ticket, zero_ticket);
    assert!(
        after_inactive.snapshot.fences.iter().any(|fence| {
            fence.routes.contains(&route) && fence.release_before == capture.since_seconds
        }),
        "durable capture debt must compute a live fence before activation"
    );
    assert!(
        client.recovery_runner_live_counts().await.held.is_empty(),
        "no adapter coverage exists before activation"
    );

    client.prepare_transport().await.unwrap();
    let v1_obs = client.recovery_runner_live_counts().await;
    assert!(
        v1_obs.replay_generation > 0,
        "activation must advance replay_generation from 0"
    );
    assert_eq!(
        v1_obs.ticket, zero_ticket,
        "pre-EOSE activation must keep fence_ticket at 0"
    );
    assert!(
        v1_obs.held.is_empty(),
        "fresh activation has no owner fence until fence_live_frames is pushed"
    );

    serve_debt_turn(&host, &mut turns, &mut client).await;
    let after_v1 = host.last_fenced.lock().unwrap().clone().unwrap();
    assert!(!Arc::ptr_eq(&after_inactive, &after_v1));
    assert!(
        super::LastFencedState {
            replay_generation: after_v1.full_state.replay_generation,
            ..after_inactive.full_state
        } == after_v1.full_state,
        "delayed activation must differ only in replay_generation"
    );
    assert_eq!(
        after_v1.full_state.replay_generation,
        v1_obs.replay_generation
    );
    assert!(
        client
            .recovery_runner_live_counts()
            .await
            .held
            .contains(&route),
        "fence_live_frames must be pushed after delayed activation even when ticket 0 == 0"
    );

    // 2. Reactivation (`v1 -> v2`, empty carried frames, durable fence `0 == 0`):
    //    even a paused scoped `debt_turn` with an empty scope must reject stale
    //    `replay_generation` and re-push `fence_live_frames`.
    client.prepare_transport().await.unwrap();
    let v2_obs = client.recovery_runner_live_counts().await;
    assert!(
        v2_obs.replay_generation > v1_obs.replay_generation,
        "reactivation must advance replay_generation"
    );
    assert_eq!(v2_obs.ticket, zero_ticket);
    assert!(
        v2_obs.held.is_empty(),
        "reactivation with empty carried frames drops the prior coverage's owner fence"
    );

    let host_paused = host.clone();
    let paused_task = tokio::spawn(async move {
        host_paused
            .debt_turn(None, |_, admission| {
                admission.set_paused_refresh_scope(std::collections::BTreeSet::new());
                Ok(())
            })
            .await
            .expect("paused debt_turn served")
            .expect("paused debt_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut client).await;
    paused_task.await.unwrap();

    let after_v2 = host.last_fenced.lock().unwrap().clone().unwrap();
    assert!(!Arc::ptr_eq(&after_v1, &after_v2));
    assert!(
        super::LastFencedState {
            replay_generation: after_v2.full_state.replay_generation,
            ..after_v1.full_state
        } == after_v2.full_state,
        "reactivation with empty carried frames must differ only in replay_generation"
    );
    assert_eq!(
        after_v2.full_state.replay_generation,
        v2_obs.replay_generation
    );
    assert!(
        client
            .recovery_runner_live_counts()
            .await
            .held
            .contains(&route),
        "paused scoped debt_turn must re-push fence_live_frames after reactivation"
    );

    // 3. Reactivation (`v3 -> v4`, empty carried frames) when a non-zero
    //    `fence_ticket` collides across generations: `fence_live_frames` must
    //    still be pushed to answer and release the newly armed fence.
    relay.hold_replies(None);
    *relay.stored_before_eose.lock().unwrap() = Some(t0 - 30);
    ledger
        .set_recovery_unit_fences(&route, &relay_a, &[])
        .unwrap();
    ledger
        .record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route,
                relay: &relay_a,
                since_seconds: 0,
                until_seconds: t0,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            t0,
        )
        .unwrap();

    reactivate_client(&mut client).await;
    serve_debt_turn(&host, &mut turns, &mut client).await;
    let after_v3 = host.last_fenced.lock().unwrap().clone().unwrap();
    assert_ne!(after_v3.full_state.ticket, zero_ticket);
    assert!(
        client.recovery_runner_live_counts().await.held.is_empty(),
        "v3 debt_turn must answer and release the counted live REQ fence"
    );

    reactivate_client(&mut client).await;
    client.record_native_coverage(&ledger).await;
    let v4_obs = client.recovery_runner_live_counts().await;
    assert!(v4_obs.replay_generation > after_v3.full_state.replay_generation);
    assert_ne!(v4_obs.ticket, zero_ticket);
    assert!(
        v4_obs.held.contains(&route),
        "v4 counted live REQ must hold route until fence_live_frames answers it"
    );

    // Collide `last_fenced`'s non-zero ticket (and post-native-coverage DB
    // revisions) with `v4` while keeping `v3`'s older `replay_generation`.
    let pre_v4_rev = ledger.recovery_fence_revision();
    let pre_v4_non_uncover_rev = ledger.recovery_non_uncover_fence_revision();
    {
        let mut guard = host.last_fenced.lock().unwrap();
        let cached = Arc::make_mut(guard.as_mut().expect("last_fenced seeded"));
        cached.full_state.ticket = v4_obs.ticket;
        cached.last_state.ticket = v4_obs.ticket;
        cached.full_state.fence_revision = pre_v4_rev;
        cached.last_state.fence_revision = pre_v4_rev;
        cached.full_state.non_uncover_fence_revision = pre_v4_non_uncover_rev;
        cached.last_state.non_uncover_fence_revision = pre_v4_non_uncover_rev;
    }
    let before_v4 = host.last_fenced.lock().unwrap().clone().unwrap();

    serve_debt_turn(&host, &mut turns, &mut client).await;
    let after_v4 = host.last_fenced.lock().unwrap().clone().unwrap();
    assert!(!Arc::ptr_eq(&before_v4, &after_v4));
    assert!(
        super::LastFencedState {
            replay_generation: after_v4.full_state.replay_generation,
            ..before_v4.full_state
        } == after_v4.full_state,
        "colliding non-zero fence_ticket reactivation must differ only in replay_generation"
    );
    assert_eq!(
        after_v4.full_state.replay_generation,
        v4_obs.replay_generation
    );
    assert!(
        client.recovery_runner_live_counts().await.held.is_empty(),
        "fence_live_frames must be pushed when a non-zero fence_ticket collides"
    );
}

/// A transient SQLite read error on `cgka_groups` during
/// `try_queue_epoch_gap_handoffs` must keep `last_housekeeping` retryable
/// (`ran_epoch_gap_handoffs == false`) for both durable epoch-gap intents and
/// buffered `pending_recovery_arm_writes` candidates, and once the read fault
/// clears with no other state change the next unchanged full `Debt` turn must
/// retry using a single `cgka_groups` lookup per candidate and retire the
/// terminal group's recovery state (mdk#5328).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_terminal_group_read_keeps_epoch_gap_handoffs_retryable_on_next_unchanged_debt_turn()
{
    use cgka_traits::storage::GroupStorage as _;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static GROUP_RECORD_READS: AtomicUsize = AtomicUsize::new(0);

    struct TraceCleanup<'a> {
        storage: &'a storage_sqlite::SqliteAccountStorage,
    }
    impl Drop for TraceCleanup<'_> {
        fn drop(&mut self) {
            let _ = self
                .storage
                .trace_queries_for_test(TraceEventCodes::empty(), None);
        }
    }

    fn count_group_record_reads(event: TraceEvent<'_>) {
        let TraceEvent::Stmt(_, sql) = event else {
            return;
        };
        let trimmed = sql.trim_start();
        if trimmed.starts_with("SELECT") && trimmed.contains("FROM cgka_groups") {
            GROUP_RECORD_READS.fetch_add(1, Ordering::SeqCst);
        }
    }

    let mut fixture = single_relay_fixture().await;
    let engine_storage = fixture.client.engine_storage.clone();
    let ledger = fixture.storage.app_storage();

    // Mark the group terminal and prune its routes so `settle_recovery_rejoins`
    // and `recovery_runner_routes_at` do not read `cgka_groups` for it.
    let mut record = engine_storage.get_group(&fixture.group).unwrap();
    let stalled_epoch = record.epoch.0;
    record.removed = true;
    engine_storage.put_group(&record).unwrap();
    fixture.client.refresh_routing().unwrap();

    let AccountRunner {
        runner, mut turns, ..
    } = fixture.client.build_recovery_runner().await;
    let host = runner.host.clone();

    // Warm housekeeping once so dropped-route settlement and any other routed
    // group's copy metadata are cached before injecting the read fault.
    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    assert!(
        host.last_housekeeping
            .lock()
            .unwrap()
            .is_some_and(|hk| hk.ran_epoch_gap_handoffs),
        "initial warm full Debt turn must settle housekeeping"
    );

    // Part 1: durable epoch-gap intent for the terminal group.
    let nw_before_arm = engine_storage.recovery_notice_write_count();
    let intent = StoredEpochBackfillIntent {
        group_id_hex: hex::encode(fixture.group.as_slice()),
        stalled_epoch,
    };
    ledger
        .arm_epoch_backfill_intents(std::slice::from_ref(&intent))
        .unwrap();
    assert!(
        engine_storage.recovery_notice_write_count() > nw_before_arm,
        "arming durable epoch-gap intent must bump recovery_notice_write_count"
    );
    assert_eq!(ledger.pending_epoch_backfill_intents().unwrap().len(), 1);

    // Shadow `cgka_groups` with a malformed TEMP table so `runtime.group_record`
    // fails with a SQLite read error during `try_queue_epoch_gap_handoffs`.
    engine_storage
        .execute_batch_for_test("CREATE TEMP TABLE cgka_groups (unread);")
        .unwrap();

    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    let failed_hk =
        host.last_housekeeping.lock().unwrap().expect(
            "full Debt turn with failed cgka_groups read still populates base housekeeping",
        );
    assert!(
        !failed_hk.ran_epoch_gap_handoffs,
        "failed cgka_groups read during durable epoch-gap scan must leave ran_epoch_gap_handoffs = false"
    );
    assert_eq!(
        ledger.pending_epoch_backfill_intents().unwrap().len(),
        1,
        "durable epoch-gap row must remain pending until the terminal read succeeds"
    );

    // Clear the transient read fault without bumping any housekeeping input.
    let dv_before = ledger.data_version().unwrap();
    let ew_before = engine_storage.write_count();
    let nw_before = engine_storage.recovery_notice_write_count();
    let rv_before = fixture.client.routing.version();
    engine_storage
        .execute_batch_for_test("DROP TABLE temp.cgka_groups;")
        .unwrap();
    assert_eq!(ledger.data_version().unwrap(), dv_before);
    assert_eq!(engine_storage.write_count(), ew_before);
    assert_eq!(engine_storage.recovery_notice_write_count(), nw_before);
    assert_eq!(fixture.client.routing.version(), rv_before);

    // The very next unchanged full Debt turn must retry the scan, read
    // `cgka_groups` only once for the candidate (combined epoch + terminal
    // lookup), retire the terminal group's durable row, and stamp settled.
    {
        let _cleanup = TraceCleanup {
            storage: &engine_storage,
        };
        GROUP_RECORD_READS.store(0, Ordering::SeqCst);
        engine_storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(count_group_record_reads),
            )
            .unwrap();
        serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    }
    assert_eq!(
        GROUP_RECORD_READS.load(Ordering::SeqCst),
        1,
        "try_queue_epoch_gap_handoffs must inspect epoch and terminal state in one group_record lookup"
    );
    assert!(
        ledger.pending_epoch_backfill_intents().unwrap().is_empty(),
        "next unchanged full Debt turn must retry and retire the terminal group's epoch-gap row"
    );
    assert!(
        host.last_housekeeping
            .lock()
            .unwrap()
            .is_some_and(|hk| hk.ran_epoch_gap_handoffs),
        "successful retry must stamp ran_epoch_gap_handoffs"
    );

    // Part 2: buffered `pending_recovery_arm_writes` candidate (no durable row
    // in `account_recovery_epoch_gaps`). Previously, `group_is_terminal`
    // swallowed the SQLite read error as `false` and stamped
    // `ran_epoch_gap_handoffs = true`.
    fixture
        .client
        .history_recovery
        .state
        .pending_recovery_arm_writes
        .insert(fixture.group.clone(), stalled_epoch);
    engine_storage
        .execute_batch_for_test("CREATE TEMP TABLE cgka_groups (unread);")
        .unwrap();

    serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    let failed_buffered_hk =
        host.last_housekeeping.lock().unwrap().expect(
            "full Debt turn with failed buffered-arm read still populates base housekeeping",
        );
    assert!(
        !failed_buffered_hk.ran_epoch_gap_handoffs,
        "failed cgka_groups read for buffered arm candidate must leave ran_epoch_gap_handoffs = false"
    );
    assert!(
        fixture
            .client
            .history_recovery
            .state
            .pending_recovery_arm_writes
            .contains_key(&fixture.group),
        "buffered arm for unreadable terminal group must remain pending until retry"
    );

    let dv_before = ledger.data_version().unwrap();
    let ew_before = engine_storage.write_count();
    let nw_before = engine_storage.recovery_notice_write_count();
    let rv_before = fixture.client.routing.version();
    engine_storage
        .execute_batch_for_test("DROP TABLE temp.cgka_groups;")
        .unwrap();
    assert_eq!(ledger.data_version().unwrap(), dv_before);
    assert_eq!(engine_storage.write_count(), ew_before);
    assert_eq!(engine_storage.recovery_notice_write_count(), nw_before);
    assert_eq!(fixture.client.routing.version(), rv_before);

    {
        let _cleanup = TraceCleanup {
            storage: &engine_storage,
        };
        GROUP_RECORD_READS.store(0, Ordering::SeqCst);
        engine_storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(count_group_record_reads),
            )
            .unwrap();
        serve_debt_turn(&host, &mut turns, &mut fixture.client).await;
    }
    assert_eq!(
        GROUP_RECORD_READS.load(Ordering::SeqCst),
        1,
        "retrying buffered arm candidate must perform one group_record lookup"
    );
    assert!(
        fixture
            .client
            .history_recovery
            .state
            .pending_recovery_arm_writes
            .is_empty(),
        "next unchanged full Debt turn must retry and retire the buffered terminal arm"
    );
    assert!(
        host.last_housekeeping
            .lock()
            .unwrap()
            .is_some_and(|hk| hk.ran_epoch_gap_handoffs),
        "successful retry of buffered terminal arm must stamp ran_epoch_gap_handoffs"
    );
}

mod rejoin;

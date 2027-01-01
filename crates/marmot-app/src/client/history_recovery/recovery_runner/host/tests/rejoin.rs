//! A group copy that turns Unrecoverable and is replaced by the real
//! automatic rejoin, as the account's recovery runner serves it (mdk#2660
//! row 11): two direct clients on one relay that records every bounded
//! group-message request.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cgka_traits::storage::GroupStorage;
use futures::future::BoxFuture;
use nostr_sdk::local_relay::{QueryPolicy, QueryPolicyResult};
use nostr_sdk::prelude::{Filter, Kind, SingleLetterTag};
use storage_sqlite::{
    RecoveryCopy, RecoveryLossCause, RecoverySpanRetirement, TransportReconciliationRoute,
};

use super::HOUR;
use crate::client::AppClient;
use crate::{HistoryNotice, HistoryNoticeCause, unix_now_seconds};

/// Every bounded group-message history request (a sweep's slice carries
/// `until`, a live REQ does not), as its `#h` values, `since` and `until`.
#[derive(Clone, Debug, Default)]
struct GroupSweeps(Arc<Mutex<Vec<GroupSweep>>>);

type GroupSweep = (Vec<String>, u64, u64);

impl GroupSweeps {
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// The `since` and `until` of each request for `route` after the first
    /// `skip`.
    fn bounds(&self, skip: usize, route: &str) -> Vec<(u64, u64)> {
        self.0.lock().unwrap()[skip..]
            .iter()
            .filter(|(routes, ..)| routes.iter().any(|tagged| tagged == route))
            .map(|(_, since, until)| (*since, *until))
            .collect()
    }
}

impl QueryPolicy for GroupSweeps {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        Box::pin(async move {
            if let Some(until) = query.until
                && query.ids.is_none()
                && query
                    .kinds
                    .as_ref()
                    .is_some_and(|kinds| kinds.contains(&Kind::MlsGroupMessage))
            {
                let routes = query
                    .generic_tags
                    .get(&SingleLetterTag::LOWERCASE_H)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect();
                let since = query.since.map_or(0, |since| since.as_secs());
                self.0
                    .lock()
                    .unwrap()
                    .push((routes, since, until.as_secs()));
            }
            QueryPolicyResult::Accept
        })
    }
}

/// Close `client`, run `closed`, and open its account again on the app's
/// relay plane, as a restarted worker does.
async fn reopen(app: &crate::MarmotApp, client: AppClient, closed: impl FnOnce()) -> AppClient {
    let label = client.state.label.clone();
    let account = client.adapter.account_id().clone();
    drop(client);
    app.inner
        .relay_plane
        .deactivate_account_context(&account)
        .await
        .unwrap();
    closed();
    crate::tests::client_on_app_relay_plane(app, &label).await
}

fn rejoin_notices(notices: &[HistoryNotice], group_hex: &str) -> Vec<String> {
    notices
        .iter()
        .filter(|notice| notice.group_id_hex.as_deref() == Some(group_hex))
        .inspect(|notice| assert_eq!(notice.cause, HistoryNoticeCause::BeforeRejoin))
        .map(|notice| notice.notice_id.clone())
        .collect()
}

/// While Bob's copy is Unrecoverable its route is never swept or charged,
/// though it owes six hours. Once the real automatic rejoin replaces the
/// copy, everything the route owed below the new copy's floor is retired as
/// before this copy and never asked for, the new copy's span is fetched from
/// that floor, and the group shows exactly one rejoin notice: a reopen raises
/// no second one, and its dismissal sticks across a reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejoined_copy_owes_only_its_own_span_and_says_so_once() {
    let sweeps = GroupSweeps::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(sweeps.clone())
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        crate::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_dev_settlement_quiescence_ms(0),
    );
    for account in [&alice, &bob] {
        crate::tests::remember_test_member_inbox(&app, &account.account_id_hex, &url);
    }
    // Bob runs as a worker does: a checkpointed cursor, and REQs rebuilt from
    // it less the runtime lookback, so no live REQ reaches back over his debt.
    let mut state = app.load_state(&bob.label).unwrap();
    state.last_transport_timestamp = Some(unix_now_seconds().saturating_sub(60));
    app.save_state(&state).unwrap();
    let mut bob_client = crate::tests::client_on_app_relay_plane(&app, &bob.label).await;
    bob_client.publish_key_package().await.unwrap();
    let mut alice_client = app.client(&alice.label).await.unwrap();
    let group = alice_client
        .create_group("rejoin", &["bob"])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_hex = hex::encode(group.as_slice());
    bob_client.sync().await.unwrap();
    bob_client.accept_group_invite(&group).unwrap();
    bob_client.sync().await.unwrap();
    let route = bob_client
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
        .expect("Bob's copy is routed")
        .route;
    let TransportReconciliationRoute::Group(nostr_group_id) = &route else {
        unreachable!("a group's route");
    };
    let route_hex = hex::encode(nostr_group_id);
    let relay_name = transport_nostr::canonical_relay(&url);

    // History from before the halt that the copy never fetched.
    let storage = app.account_storage(&bob.label).unwrap();
    let ledger = storage.app_storage();
    let lost_from = unix_now_seconds() - 6 * HOUR;
    ledger
        .record_account_recovery_loss_bounded(
            &bob.label,
            RecoveryLossCause::NotificationConsumer,
            7,
            0,
            unix_now_seconds(),
            Some(lost_from),
        )
        .unwrap();
    bob_client.synchronize_recovery_loss(&ledger).unwrap();

    // Bob's copy halts as an already-pruned device opens it.
    let mut halted = storage.get_group(&group).unwrap();
    halted.unrecoverable = true;
    let halted_at = sweeps.len();
    let mut bob_client = reopen(&app, bob_client, || storage.put_group(&halted).unwrap()).await;
    let unit = ledger.recovery_unit(&route, &relay_name).unwrap();
    bob_client.sync().await.unwrap();
    assert!(
        sweeps.bounds(halted_at, &route_hex).is_empty(),
        "a suspended copy's route is never swept"
    );
    assert!(
        ledger.recovery_unit(&route, &relay_name).unwrap() == unit,
        "nor charged"
    );
    assert!(
        !ledger
            .recovery_unit_debt(&route, &relay_name, lost_from)
            .unwrap()
            .is_empty(),
        "though it owes"
    );
    assert!(bob_client.history_notices().unwrap().is_empty());

    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            bob_client.run_due_maintenance().await.unwrap();
            alice_client.sync().await.unwrap();
            alice_client.run_due_maintenance().await.unwrap();
            bob_client.sync().await.unwrap();
            let copy = storage.get_group(&group).unwrap();
            if !copy.unrecoverable
                && copy.local_copy_install_epoch > halted.local_copy_install_epoch
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the real automatic rejoin replaces Bob's copy");
    bob_client.sync().await.unwrap();
    let copy = storage.get_group(&group).unwrap();
    let floor = crate::history_floor(
        copy.local_copy_welcome_created_at
            .expect("a replacement Welcome has a time")
            .0,
    )
    .0;
    assert!(floor > lost_from);

    let asked = sweeps.bounds(halted_at, &route_hex);
    assert_eq!(
        asked.iter().map(|(since, _)| since).min(),
        Some(&floor),
        "the new copy's span is fetched from its floor, and nothing below it"
    );
    assert!(
        ledger
            .recovery_unit_debt(&route, &relay_name, floor)
            .unwrap()
            .is_empty(),
        "nothing below the floor is owed, and the floor itself is fetched"
    );
    let spans = ledger.recovery_unit_spans(&route, &relay_name).unwrap();
    assert!(
        spans
            .iter()
            .all(|span| span.range.until_seconds < floor && span.retired.is_some())
    );
    assert!(
        spans.iter().any(|span| {
            span.retired == Some(RecoverySpanRetirement::BeforeThisCopy)
                && span.range.since_seconds <= lost_from
                && lost_from <= span.range.until_seconds
        }),
        "what the old copy owed retires as before this copy"
    );
    assert_eq!(
        ledger.recovery_copy(group.as_slice()).unwrap(),
        Some(RecoveryCopy::Settled(copy.local_copy_install_epoch.0))
    );
    // Read at the floor, where the ledger still records the old copy's debt:
    // the seconds after it are proved as sweeps and, on a worker, the live
    // tail reach them.
    assert!(
        !ledger
            .recovery_coverage_debt(&route, std::slice::from_ref(&relay_name), floor)
            .unwrap()
            .is_empty()
    );
    assert!(
        bob_client
            .group_history_proved(group.as_slice(), floor)
            .await
            .unwrap(),
        "the new copy's history is proved: what lay before it is not its to prove"
    );
    let notices = bob_client.history_notices().unwrap();
    let ids = rejoin_notices(&notices, &group_hex);
    assert_eq!(ids.len(), 1, "exactly one notice, the rejoin's");
    assert_eq!(
        bob_client
            .group_recovery_status(&group)
            .unwrap()
            .history_notice_ids,
        ids
    );

    let mut bob_client = reopen(&app, bob_client, || {}).await;
    bob_client.sync().await.unwrap();
    assert_eq!(
        bob_client.history_notices().unwrap(),
        notices,
        "a reopen raises no second notice"
    );
    assert!(bob_client.dismiss_history_notice(&ids[0]).unwrap());
    assert!(rejoin_notices(&bob_client.history_notices().unwrap(), &group_hex).is_empty());

    let mut bob_client = reopen(&app, bob_client, || {}).await;
    bob_client.sync().await.unwrap();
    assert!(rejoin_notices(&bob_client.history_notices().unwrap(), &group_hex).is_empty());
    assert!(!bob_client.dismiss_history_notice(&ids[0]).unwrap());
    relay.shutdown();
}

/// A relay that joins a rejoined group's route after the rejoin settles it at
/// the next debt turn that carries it: what lay before the copy retires there
/// as before this copy too, and the relay owes only the new copy's span.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_added_after_a_rejoin_owes_only_the_new_copys_span() {
    use cgka_traits::{EpochId, TransportEndpoint};
    let (_dir, _relay, app, mut client) = super::direct_client().await;
    let group = super::empty_group(&mut client, "later").await;
    let account = app.account_storage("alice").unwrap();
    let ledger = account.app_storage();
    let installed = client
        .routing
        .snapshot()
        .group_routes
        .into_iter()
        .filter(|route| route.group_id == group)
        .collect::<Vec<_>>();
    let route = |client: &AppClient| {
        client
            .recovery_runner_routes()
            .into_iter()
            .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
            .expect("the group is routed")
    };
    let runner_route = route(&client);
    let now = unix_now_seconds();
    ledger
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&runner_route.route),
            now - 6 * HOUR,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();

    // A replacement Welcome installed a new copy two hours ago.
    let mut copy = account.get_group(&group).unwrap();
    copy.join_epoch = EpochId(0);
    copy.local_copy_install_epoch = EpochId(copy.local_copy_install_epoch.0 + 1);
    copy.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(now - 2 * HOUR));
    account.put_group(&copy).unwrap();
    client.settle_recovery_rejoins(&ledger, now).unwrap();
    let floor = crate::history_floor(now - 2 * HOUR).0;
    let owes_from_floor = |relay: &str| {
        let debt = ledger
            .recovery_unit_debt(&runner_route.route, relay, now)
            .unwrap();
        debt.len() == 1 && debt[0].since_seconds == floor
    };
    assert!(owes_from_floor(&runner_route.required[0]));

    let mut added = installed;
    added[0]
        .endpoints
        .push(TransportEndpoint("wss://later.example".to_owned()));
    client.routing.replace_group_routes(&group, added);
    client.settle_recovery_route_changes(&ledger, now).unwrap();
    let carried = route(&client);
    let later = carried
        .required
        .iter()
        .chain(&carried.best_effort)
        .find(|relay| !runner_route.required.contains(relay))
        .expect("the route carries the added relay")
        .clone();
    client.settle_recovery_rejoins(&ledger, now).unwrap();
    assert!(
        owes_from_floor(&later),
        "the added relay owes only the new copy's span"
    );
    let spans = ledger
        .recovery_unit_spans(&runner_route.route, &later)
        .unwrap();
    assert!(!spans.is_empty());
    assert!(spans.iter().all(|span| {
        span.retired == Some(RecoverySpanRetirement::BeforeThisCopy)
            && span.range.until_seconds < floor
    }));
    assert_eq!(
        rejoin_notices(
            &client.history_notices().unwrap(),
            &hex::encode(group.as_slice())
        )
        .len(),
        1,
        "the added relay raises no second notice"
    );
}

/// Steady-state `settle_recovery_rejoins` and `recovery_runner_routes_at`
/// perform zero `cgka_groups` (`engine_storage.get_group`) and zero
/// `account_recovery_copies` SQLite reads after initial settlement; a group
/// write (bumping `group_write_generation.committed`), carried-route change,
/// or settlement error immediately invalidates the entry so the next turn
/// re-reads and settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settled_recovery_copies_cache_avoids_steady_state_group_reads_and_invalidates_on_change_or_error()
 {
    use cgka_traits::{EpochId, TransportEndpoint};
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::RefCell;

    thread_local! {
        static TRACED_SQL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }
    fn trace_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(statement, _) = event {
            let sql = statement.sql().to_ascii_lowercase();
            TRACED_SQL.with_borrow_mut(|queries| queries.push(sql));
        }
    }
    let trace_counts = |engine: &storage_sqlite::SqliteAccountStorage,
                        app_storage: &storage_sqlite::SqliteAccountStorage,
                        run: &mut dyn FnMut()|
     -> (usize, usize) {
        TRACED_SQL.with_borrow_mut(Vec::clear);
        engine
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_sql))
            .unwrap();
        app_storage
            .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_sql))
            .unwrap();
        run();
        engine
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        app_storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        TRACED_SQL.with_borrow(|queries| {
            let group_reads = queries
                .iter()
                .filter(|sql| sql.contains("cgka_groups"))
                .count();
            let copy_reads = queries
                .iter()
                .filter(|sql| sql.contains("account_recovery_copies"))
                .count();
            (group_reads, copy_reads)
        })
    };

    let (_dir, _relay, app, mut client) = super::direct_client().await;
    let group = super::empty_group(&mut client, "cache-check").await;
    let account = app.account_storage("alice").unwrap();
    let engine_storage = client.engine_storage.clone();
    let ledger = account.app_storage();
    let now = unix_now_seconds();
    let welcome_at = now - 2 * HOUR;
    let mut copy = account.get_group(&group).unwrap();
    copy.join_epoch = EpochId(0);
    copy.local_copy_install_epoch = EpochId(0);
    copy.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(welcome_at));
    account.put_group(&copy).unwrap();

    // 1. Initial settle reads `cgka_groups` and writes `account_recovery_copies`.
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
    });
    assert!(group_reads >= 1, "initial settle must read cgka_groups");
    assert!(
        copy_reads >= 1,
        "initial settle must consult account_recovery_copies"
    );

    // 2. Steady-state calls perform 0 `cgka_groups` reads and 0
    //    `account_recovery_copies` reads across both `settle_recovery_rejoins`
    //    and `recovery_runner_routes_at`.
    let mut observed_welcome_floor = None;
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        for _ in 0..3 {
            client.settle_recovery_rejoins(&ledger, now).unwrap();
            let route = client
                .recovery_runner_routes_at(now)
                .unwrap()
                .into_iter()
                .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
                .expect("group route");
            observed_welcome_floor = route.welcome_floor;
        }
    });
    assert_eq!(
        group_reads, 0,
        "steady-state settle_recovery_rejoins + recovery_runner_routes_at must do 0 cgka_groups reads"
    );
    assert_eq!(
        copy_reads, 0,
        "steady-state settle_recovery_rejoins must do 0 account_recovery_copies reads"
    );
    assert_eq!(
        observed_welcome_floor,
        Some(crate::history_floor(welcome_at).0)
    );

    // 3. Normal group write (same install epoch, bumps committed generation):
    //    `settle_recovery_rejoins` re-reads `cgka_groups` once, skips
    //    `account_recovery_copies`, and returns to 0 reads in steady state.
    copy.epoch = EpochId(copy.epoch.0 + 1);
    account.put_group(&copy).unwrap();
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
    });
    assert_eq!(
        group_reads, 1,
        "group write must cause one cgka_groups re-read"
    );
    assert_eq!(
        copy_reads, 0,
        "unchanged install_epoch + carried routes must skip account_recovery_copies"
    );
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
        let _ = client.recovery_runner_routes_at(now).unwrap();
    });
    assert_eq!((group_reads, copy_reads), (0, 0));

    // 4. Replacement rejoin write (bumps install_epoch + welcome_created_at):
    //    `recovery_runner_routes_at` sees the new welcome_floor immediately on
    //    generation mismatch, and `settle_recovery_rejoins` settles the rejoin.
    let rejoin_welcome_at = now - HOUR;
    copy.join_epoch = EpochId(0);
    copy.local_copy_install_epoch = EpochId(1);
    copy.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(rejoin_welcome_at));
    account.put_group(&copy).unwrap();
    let (group_reads, _) = trace_counts(&engine_storage, &account, &mut || {
        let route = client
            .recovery_runner_routes_at(now)
            .unwrap()
            .into_iter()
            .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
            .expect("group route");
        observed_welcome_floor = route.welcome_floor;
    });
    assert!(
        group_reads >= 1,
        "generation mismatch must fall back to engine_storage.get_group in recovery_runner_routes_at"
    );
    assert_eq!(
        observed_welcome_floor,
        Some(crate::history_floor(rejoin_welcome_at).0)
    );
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
    });
    assert_eq!(
        group_reads, 1,
        "rejoin write must cause cgka_groups re-read in settle_recovery_rejoins"
    );
    assert!(
        copy_reads >= 1,
        "new install_epoch must settle account_recovery_copies"
    );
    assert_eq!(
        ledger.recovery_copy(group.as_slice()).unwrap(),
        Some(RecoveryCopy::Settled(1))
    );
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
        let _ = client.recovery_runner_routes_at(now).unwrap();
    });
    assert_eq!((group_reads, copy_reads), (0, 0));

    // 5. Carried-route change (without touching `cgka_groups`) causes re-read
    //    and settlement of the added relay.
    let mut installed = client
        .routing
        .snapshot()
        .group_routes
        .into_iter()
        .filter(|route| route.group_id == group)
        .collect::<Vec<_>>();
    installed[0]
        .endpoints
        .push(TransportEndpoint("wss://added.example".to_owned()));
    client.routing.replace_group_routes(&group, installed);
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
    });
    assert_eq!(
        group_reads, 1,
        "carried-route change must trigger cgka_groups re-read"
    );
    assert!(
        copy_reads >= 1,
        "carried-route change must consult account_recovery_copies"
    );
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
        let _ = client.recovery_runner_routes_at(now).unwrap();
    });
    assert_eq!((group_reads, copy_reads), (0, 0));

    // 6. Settle error drops any stale entry before fallible work so the next
    //    turn retries even with no further group write or route change.
    let faults =
        crate::client::history_recovery::recovery_coverage::scenario_tests::fault_connection(
            &client,
        );
    faults
        .execute_batch(
            "CREATE TRIGGER fail_copy_settle BEFORE UPDATE ON account_recovery_copies
             BEGIN SELECT RAISE(ABORT, 'injected copy settle fault'); END;",
        )
        .unwrap();
    copy.join_epoch = EpochId(0);
    copy.local_copy_install_epoch = EpochId(2);
    copy.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(now - 30 * 60));
    account.put_group(&copy).unwrap();
    assert!(
        client.settle_recovery_rejoins(&ledger, now).is_err(),
        "injected trigger must fail settlement"
    );
    faults
        .execute_batch("DROP TRIGGER fail_copy_settle;")
        .unwrap();
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
    });
    assert_eq!(
        group_reads, 1,
        "failed settle must not leave stale cache entry; next turn retries"
    );
    assert!(copy_reads >= 1);
    assert_eq!(
        ledger.recovery_copy(group.as_slice()).unwrap(),
        Some(RecoveryCopy::Settled(2))
    );
    let (group_reads, copy_reads) = trace_counts(&engine_storage, &account, &mut || {
        client.settle_recovery_rejoins(&ledger, now).unwrap();
        let _ = client.recovery_runner_routes_at(now).unwrap();
    });
    assert_eq!((group_reads, copy_reads), (0, 0));
}

/// A same-connection `cgka_groups` rejoin write that commits after
/// `prepare_debt_housekeeping` and before `run_debt_turn` finishes (for
/// example while an in-flight background `debt_turn` yields across
/// `recovery_runner_live_state(...).await`) must not be absorbed into
/// `last_housekeeping`; otherwise the next `debt_turn` skips
/// `settle_recovery_rejoins` and the rejoin notice is never raised.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_connection_rejoin_write_during_debt_turn_is_not_swallowed_by_housekeeping_cache() {
    use super::super::RunnerHost as _;

    let (_dir, _relay, app, mut client) = super::direct_client().await;
    let group = super::empty_group(&mut client, "mid-turn-rejoin").await;
    let storage = app.account_storage("alice").unwrap();
    let ledger = storage.app_storage();
    let now = unix_now_seconds();

    let super::AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();

    // 1. Warm `last_housekeeping` and settle the initial copy (install_epoch 0).
    super::serve_debt_turn(&host, &mut turns, &mut client).await;
    let _ = client.history_recovery.take_recovery_copy_settled();
    assert_eq!(
        ledger.recovery_copy(group.as_slice()).unwrap(),
        Some(RecoveryCopy::Settled(0))
    );

    // 2. Run a full `debt_turn` during which a same-connection `put_group`
    //    writes a replacement Welcome copy after `prepare_debt_housekeeping`
    //    has already run and before `run_debt_turn` finishes.
    let mid_storage = storage.clone();
    let mid_group = group.clone();
    let host_mid = host.clone();
    let mid_turn = tokio::spawn(async move {
        host_mid
            .debt_turn(None, move |_turn, _admission| {
                let mut copy = mid_storage.get_group(&mid_group).unwrap();
                copy.join_epoch = cgka_traits::EpochId(0);
                copy.local_copy_install_epoch =
                    cgka_traits::EpochId(copy.local_copy_install_epoch.0 + 1);
                copy.local_copy_welcome_created_at =
                    Some(cgka_traits::transport::Timestamp(now - 2 * HOUR));
                mid_storage.put_group(&copy).unwrap();
                Ok(())
            })
            .await
            .expect("debt_turn served")
            .expect("debt_turn ok");
    });
    turns.recv().await.unwrap().serve(&mut client).await;
    mid_turn.await.unwrap();
    assert_eq!(
        ledger.recovery_copy(group.as_slice()).unwrap(),
        Some(RecoveryCopy::Settled(0)),
        "mid-turn write happened after prepare_debt_housekeeping"
    );

    // 3. The very next `debt_turn` must observe the changed group copy and
    //    settle the rejoin instead of hitting a stale housekeeping cache.
    super::serve_debt_turn(&host, &mut turns, &mut client).await;
    assert_eq!(
        ledger.recovery_copy(group.as_slice()).unwrap(),
        Some(RecoveryCopy::Settled(1)),
        "next debt_turn must settle the rejoin written during the prior turn"
    );
    assert!(
        client.history_recovery.take_recovery_copy_settled(),
        "settling the rejoin must mark recovery_copy_settled for host announcement"
    );
}

/// `LastHousekeepingState` tracks committed writes across routed groups, so a
/// non-terminal pending epoch-gap intent on an unrouted group must leave
/// `ran_epoch_gap_handoffs = false`. Otherwise a subsequent `cgka_groups`
/// transition on that unrouted group (without changing `routing_version`,
/// `data_version`, or `notice_writes`) would be skipped on the next turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unrouted_non_terminal_epoch_gap_stays_uncached_for_housekeeping() {
    let (_dir, _relay, app, mut client) = super::direct_client().await;
    let group = super::empty_group(&mut client, "unrouted-gap").await;
    let storage = app.account_storage("alice").unwrap();
    let ledger = storage.app_storage();
    let mut record = storage.get_group(&group).unwrap();

    ledger
        .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group.as_slice()),
            stalled_epoch: record.epoch.0,
        }])
        .unwrap();
    client.routing.replace_group_routes(&group, Vec::new());

    let super::AccountRunner {
        runner, mut turns, ..
    } = client.build_recovery_runner().await;
    let host = runner.host.clone();

    super::serve_debt_turn(&host, &mut turns, &mut client).await;
    let hk = host
        .last_housekeeping
        .lock()
        .unwrap()
        .expect("full debt turn populates base housekeeping");
    assert!(
        !hk.ran_epoch_gap_handoffs,
        "unrouted non-terminal epoch-gap intent must keep ran_epoch_gap_handoffs = false"
    );
    assert_eq!(ledger.pending_epoch_backfill_intents().unwrap().len(), 1);

    // Mark the unrouted group terminal on the same connection: neither
    // `routed_max_committed`, `routing_version`, `data_version`, nor
    // `notice_writes` moves, yet the next turn must re-scan and retire the gap.
    record.removed = true;
    storage.put_group(&record).unwrap();
    super::serve_debt_turn(&host, &mut turns, &mut client).await;
    assert!(
        ledger.pending_epoch_backfill_intents().unwrap().is_empty(),
        "next debt_turn must re-scan and retire the unrouted terminal group's epoch gap"
    );
    assert!(
        host.last_housekeeping
            .lock()
            .unwrap()
            .is_some_and(|hk| hk.ran_epoch_gap_handoffs),
        "retiring the unrouted gap allows housekeeping to cache epoch-gap handoffs again"
    );
}

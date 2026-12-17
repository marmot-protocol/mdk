//! Explicit repair through the account's runner, a directly owned client's
//! in-place one or a worker's spawned one, with today's verdicts: a re-arm at
//! a step boundary, then passes until the window is covered
//! (`BelowRetentionWindow`), the runner can serve nothing (`CoverageUnproven`),
//! the budget ends (`Deadline`) or the caller stops waiting (`Cancelled`).
//! A client with no runner proves nothing (`CoverageUnproven`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use nostr_sdk::local_relay::{LocalRelay, QueryPolicy, QueryPolicyResult};
use nostr_sdk::prelude::{Filter, MachineReadablePrefix};
use storage_sqlite::{
    RecoveryCoverageProof, RecoveryCoverageRange, RecoveryCoverageSlice, RecoveryStagedSlice,
    RecoveryUnitOutcome, RecoveryUnitState, SqliteAppStorage, TransportReconciliationRoute,
};

use super::super::RecoveryRunnerPolicy;
use super::super::host::SpawnedRunner;
use crate::client::AppClient;
use crate::{AppError, FullHistoryRepairIncompleteReason as Reason, unix_now_seconds};

const DAY: u64 = 24 * 60 * 60;

/// What a relay does with a bounded history request (a sweep's slice carries
/// `until`, a live REQ does not).
#[derive(Clone, Debug, Default)]
struct Sweeps {
    /// Hold it until released, and say when one arrives.
    hold: bool,
    /// Hold only the first one, say when it arrives, and refuse it once
    /// released.
    refuse_first: bool,
    reached: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    /// Requests held so far.
    held: Arc<std::sync::atomic::AtomicUsize>,
}

impl QueryPolicy for Sweeps {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        Box::pin(async move {
            if query.until.is_none() || query.ids.is_some() {
                return QueryPolicyResult::Accept;
            }
            if self.refuse_first {
                if self.held.fetch_add(1, Ordering::SeqCst) > 0 {
                    return QueryPolicyResult::Accept;
                }
                let released = self.release.notified();
                tokio::pin!(released);
                released.as_mut().enable();
                self.reached.notify_one();
                released.await;
                return QueryPolicyResult::reject(
                    MachineReadablePrefix::Error,
                    "restricted: held for the test",
                );
            }
            if self.hold {
                self.held.fetch_add(1, Ordering::SeqCst);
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

/// One account with one group on a local relay whose sweeps `sweeps`
/// governs, its client opened directly.
async fn client(
    sweeps: &Sweeps,
) -> (
    tempfile::TempDir,
    LocalRelay,
    AppClient,
    SqliteAppStorage,
    TransportReconciliationRoute,
) {
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(sweeps.clone())
        .build();
    relay.run().await.unwrap();
    let (dir, client, storage, route) = client_on(relay.url().await.to_string()).await;
    (dir, relay, client, storage, route)
}

/// One account with one group on the relay at `relay_url`, its client opened
/// directly.
async fn client_on(
    relay_url: String,
) -> (
    tempfile::TempDir,
    AppClient,
    SqliteAppStorage,
    TransportReconciliationRoute,
) {
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        relay_url,
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    // The quiet group's own empty live REQ would prove the history these
    // tests owe, so its replies are ones the wire tap cannot vouch for.
    let app = app.with_unvouched_relay_replies_for_test();
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("repair", &[])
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
    let storage = app.account_storage("alice").unwrap().app_storage();
    (dir, client, storage, route)
}

/// A TCP forwarder to a relay whose `close` takes the relay away for
/// certain. `LocalRelay::shutdown` stops only the connection handlers idle
/// when it fires: one busy with a client message misses it and keeps serving
/// that connection.
struct RelaySockets {
    url: String,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl RelaySockets {
    async fn forward(relay: &LocalRelay) -> Self {
        let upstream = relay.url().await.to_string();
        let upstream = upstream
            .strip_prefix("ws://")
            .unwrap()
            .trim_end_matches('/')
            .to_owned();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut sockets = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => {
                        let (mut incoming, _) = accepted.unwrap();
                        let upstream = upstream.clone();
                        sockets.spawn(async move {
                            let mut outgoing = tokio::net::TcpStream::connect(upstream).await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await;
                        });
                    }
                }
            }
            sockets.shutdown().await;
        });
        Self { url, stop, task }
    }

    /// Close every forwarded socket and the listener: nothing answers at
    /// `url` once this returns.
    async fn close(self) {
        let _ = self.stop.send(());
        self.task.await.unwrap();
    }
}

fn reason(result: Result<crate::SyncSummary, crate::ClassifiedSyncFailure>) -> Reason {
    match result.map_err(|failure| failure.source) {
        Err(AppError::FullHistoryRepairIncomplete { reason, .. }) => reason,
        other => panic!("an incomplete repair, not {other:?}"),
    }
}

fn charged(storage: &SqliteAppStorage) -> u64 {
    storage
        .recovery_account_usage(unix_now_seconds())
        .unwrap()
        .attempts
}

/// The inbox owes nothing on its relays, so only the group's debt runs.
fn cover_inbox(client: &AppClient, storage: &SqliteAppStorage) {
    let now = unix_now_seconds();
    for route in client
        .recovery_runner_routes()
        .into_iter()
        .filter(|route| route.route == TransportReconciliationRoute::Inbox)
    {
        for relay in &route.required {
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

/// A repair re-arms a parked route, then serves the
/// whole retained window: covered on every relay, it ends below the window,
/// as today, never in success.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_re_arms_and_covers_the_window_then_ends_below_it() {
    let sweeps = Sweeps::default();
    let (_dir, _relay, mut client, storage, route) = client(&sweeps).await;
    assert!(client.repairs_through_runner(None));
    let relay = client
        .recovery_runner_routes()
        .into_iter()
        .find(|candidate| candidate.route == route)
        .unwrap()
        .required
        .remove(0);
    let now = unix_now_seconds();
    storage
        .begin_recovery_unit_attempt(&route, &relay, None, now)
        .unwrap();
    storage
        .settle_recovery_unit(
            &route,
            &relay,
            RecoveryUnitOutcome::Refused,
            &RecoveryRunnerPolicy::default().unit,
            now,
        )
        .unwrap();
    assert_eq!(storage.parked_recovery_routes().unwrap().len(), 1);

    let result = client
        .repair_full_history_cancellable(&|| false, None)
        .await;
    assert_eq!(reason(result), Reason::BelowRetentionWindow);
    assert!(storage.parked_recovery_routes().unwrap().is_empty());
    let floor = unix_now_seconds() - storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS;
    for candidate in client.recovery_runner_routes() {
        for relay in &candidate.required {
            assert_eq!(
                storage
                    .recovery_unit(&candidate.route, relay)
                    .unwrap()
                    .unwrap()
                    .state,
                RecoveryUnitState::Active
            );
            assert!(
                storage
                    .recovery_coverage_goal(&candidate.route)
                    .unwrap()
                    .is_some_and(|goal| goal <= floor + 60),
                "the goal reaches the retention floor"
            );
        }
    }
}

/// A unit backing off after an answer without progress is served at once: a
/// repair re-arms it too, rather than ending unproven before it retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_serves_a_unit_that_was_backing_off() {
    let (_dir, _relay, mut client, storage, route) = client(&Sweeps::default()).await;
    let relay = client
        .recovery_runner_routes()
        .into_iter()
        .find(|candidate| candidate.route == route)
        .unwrap()
        .required
        .remove(0);
    let now = unix_now_seconds();
    storage
        .begin_recovery_unit_attempt(&route, &relay, None, now)
        .unwrap();
    let backing_off = storage
        .settle_recovery_unit(
            &route,
            &relay,
            RecoveryUnitOutcome::NoProgress,
            &RecoveryRunnerPolicy::default().unit,
            now,
        )
        .unwrap();
    assert!(backing_off.next_attempt_at_seconds > now);

    let result = client
        .repair_full_history_cancellable(&|| false, None)
        .await;
    assert_eq!(reason(result), Reason::BelowRetentionWindow);
}

/// A unit that broke during the repair leaves its parked spans out of its
/// debt; that is never a covered window. Here the inbox's relay refused it,
/// as one that will not compare does, while the group is covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_inbox_is_never_a_covered_window() {
    let (_dir, _relay, client, storage, route) = client(&Sweeps::default()).await;
    let now = unix_now_seconds();
    let routes = client.recovery_runner_routes();
    storage
        .widen_recovery_coverage_goals(
            &routes
                .iter()
                .map(|route| route.route.clone())
                .collect::<Vec<_>>(),
            now - DAY,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    for candidate in &routes {
        for relay in &candidate.required {
            if candidate.route == route {
                storage
                    .record_recovery_coverage(
                        &[RecoveryCoverageSlice {
                            route: &candidate.route,
                            relay,
                            since_seconds: 0,
                            until_seconds: now + DAY,
                            proof: RecoveryCoverageProof::Comparison,
                        }],
                        now + DAY,
                    )
                    .unwrap();
            } else {
                storage
                    .begin_recovery_unit_attempt(&candidate.route, relay, None, now)
                    .unwrap();
                storage
                    .settle_recovery_unit(
                        &candidate.route,
                        relay,
                        RecoveryUnitOutcome::Refused,
                        &RecoveryRunnerPolicy::default().unit,
                        now,
                    )
                    .unwrap();
                assert!(
                    storage
                        .recovery_unit_debt(&candidate.route, relay, now)
                        .unwrap()
                        .is_empty(),
                    "its parked spans are out of its debt"
                );
            }
        }
    }
    assert!(
        routes
            .iter()
            .any(|candidate| candidate.route == TransportReconciliationRoute::Inbox)
    );
    assert!(!client.repaired_window(&storage, now).await.unwrap());
}

/// Staging covers what a sweep fetched before the engine admits it. An event
/// the engine kept no trace of stays staged, so its route is no covered
/// window however much the ledger proves, as today's repair does not
/// certify a window with unadmitted work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unadmitted_staged_event_is_never_a_covered_window() {
    let (_dir, _relay, client, storage, route) = client(&Sweeps::default()).await;
    let now = unix_now_seconds();
    let routes = client.recovery_runner_routes();
    storage
        .widen_recovery_coverage_goals(
            &routes
                .iter()
                .map(|route| route.route.clone())
                .collect::<Vec<_>>(),
            now - DAY,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    for candidate in &routes {
        for relay in &candidate.required {
            storage
                .record_recovery_coverage(
                    &[RecoveryCoverageSlice {
                        route: &candidate.route,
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
    assert!(client.repaired_window(&storage, now).await.unwrap());

    let relay = routes
        .iter()
        .find(|candidate| candidate.route == route)
        .unwrap()
        .required[0]
        .clone();
    let staged = storage
        .stage_recovery_slice(
            &RecoveryStagedSlice {
                route: &route,
                relay: &relay,
                events: &[unadmitted(&route, now - 60)],
                fetched_bytes: 0,
                covered: &[RecoveryCoverageRange {
                    since_seconds: now - DAY,
                    until_seconds: now,
                }],
                proof: RecoveryCoverageProof::SweepSlice,
                mark: storage.recovery_coverage_mark().unwrap(),
            },
            now + DAY,
        )
        .unwrap();
    assert_eq!(staged.staged, 1);
    assert!(
        storage
            .recovery_unit_debt(&route, &relay, now)
            .unwrap()
            .is_empty(),
        "the ledger covers the staged second"
    );
    assert!(!client.repaired_window(&storage, now).await.unwrap());
}

/// A group message on `route` the engine has never seen.
fn unadmitted(route: &TransportReconciliationRoute, at: u64) -> cgka_traits::TransportDelivery {
    use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
    let TransportReconciliationRoute::Group(transport_group_id) = route else {
        panic!("a group route");
    };
    let at = Timestamp(at);
    let source = TransportSource("nostr".to_owned());
    cgka_traits::TransportDelivery {
        account_id: cgka_traits::MemberId::new(vec![1; 32]),
        group_id_hint: None,
        message: TransportMessage {
            id: cgka_traits::MessageId::new(vec![9; 32]),
            payload: vec![9; 32],
            timestamp: at,
            causal_deps: Vec::new(),
            source: source.clone(),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: transport_group_id.to_vec(),
            },
        },
        received_at: at,
        source: cgka_traits::TransportDeliverySource {
            transport: source,
            plane: cgka_traits::TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: Some("recovery".to_owned()),
            wire: None,
        },
    }
}

/// With its relay gone the runner can serve nothing: the first pass finds
/// the relay unreachable, and the next serves nothing while it cools down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_the_runner_cannot_serve_is_coverage_unproven() {
    let relay = crate::tests::limited_relay::app_relay().await;
    let sockets = RelaySockets::forward(&relay).await;
    let (_dir, mut client, _, _) = client_on(sockets.url.clone()).await;
    sockets.close().await;
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        client.repair_full_history_cancellable(&|| false, None),
    )
    .await
    .expect("the repair ends within its budget");
    assert_eq!(reason(result), Reason::CoverageUnproven);
}

/// The caller stops waiting mid-quantum: the repair is cancelled, and the
/// runner ends it on its stop, so the held request is interrupted and its
/// quantum settles unanswered, giving its attempt back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_repair_gives_its_open_attempt_back() {
    let sweeps = Sweeps {
        hold: true,
        ..Sweeps::default()
    };
    let (_dir, _relay, mut client, storage, _) = client(&sweeps).await;
    cover_inbox(&client, &storage);
    let before = charged(&storage);
    let stop = Arc::new(AtomicBool::new(false));
    let held = {
        let (sweeps, stop) = (sweeps.clone(), stop.clone());
        tokio::spawn(async move {
            sweeps.reached.notified().await;
            stop.store(true, Ordering::SeqCst);
        })
    };
    let cancelled = || stop.load(Ordering::SeqCst);
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        client.repair_full_history_cancellable(&cancelled, None),
    )
    .await
    .expect("a cancelled repair returns");
    held.await.unwrap();
    assert_eq!(reason(result), Reason::Cancelled);
    assert_eq!(charged(&storage), before, "the open attempt was given back");
    sweeps.release.notify_waiters();
}

/// The budget ends while a sweep waits on its relay: the deadline, not an
/// unproven verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_whose_budget_ends_mid_quantum_meets_its_deadline() {
    let sweeps = Sweeps {
        hold: true,
        ..Sweeps::default()
    };
    let (_dir, _relay, mut client, storage, _) = client(&sweeps).await;
    cover_inbox(&client, &storage);
    let result = client
        .repair_full_history_through_runner(&|| false, Duration::from_secs(2), None)
        .await;
    assert_eq!(reason(result), Reason::Deadline);
    sweeps.release.notify_waiters();
}

/// The worker's runner takes a repair only once its own step ends. One waiting
/// on a credit that other accounts hold still leaves the repair to its
/// budget: the deadline, never a wait past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_behind_a_step_waiting_on_a_credit_meets_its_deadline() {
    use crate::runtime::account_worker::recovery_credits::{
        hold_all_credits_for_test, private_recovery_credit_pool_for_test,
    };
    let (_dir, _relay, mut client, storage, route) = client(&Sweeps::default()).await;
    cover_inbox(&client, &storage);
    storage
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            unix_now_seconds() - DAY,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    client.history_recovery.state.recovery_credits = private_recovery_credit_pool_for_test();
    let _held = hold_all_credits_for_test(&client.history_recovery.state.recovery_credits);
    let mut spawned = client.spawn_recovery_runner().await.unwrap();
    // Its turns until it waits on a credit, after which it sends none.
    while let Ok(turn) = tokio::time::timeout(Duration::from_millis(500), spawned.next_turn()).await
    {
        turn.serve(&mut client).await;
    }

    let result = tokio::time::timeout(
        Duration::from_secs(20),
        client.repair_full_history_through_runner(
            &|| false,
            Duration::from_secs(2),
            Some(&mut spawned),
        ),
    )
    .await
    .expect("the repair keeps to its budget");
    assert_eq!(reason(result), Reason::Deadline);
    spawned.stop(&mut client).await;
}

/// Serve `spawned`'s turns on `client` until nothing arrives for a while,
/// and return how many of its requests the relay held meanwhile.
async fn serve_until_quiet(
    client: &mut AppClient,
    spawned: &mut SpawnedRunner,
    sweeps: &Sweeps,
) -> usize {
    while let Ok(turn) = tokio::time::timeout(Duration::from_millis(500), spawned.next_turn()).await
    {
        turn.serve(client).await;
    }
    sweeps.held.load(Ordering::SeqCst)
}

/// A worker repair cancelled mid-quantum ends its pass before it answers:
/// the held request is interrupted and its quantum settles on a turn the
/// caller serves, so its attempt is back once the repair returns. The runner
/// is not shut down; it answers the next pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_worker_repair_settles_its_quantum_before_it_answers() {
    use cgka_traits::storage::GroupStorage;
    let sweeps = Sweeps {
        hold: true,
        ..Sweeps::default()
    };
    let (_dir, _relay, mut client, storage, route) = client(&sweeps).await;
    cover_inbox(&client, &storage);
    // A newly joined copy owes only its standing window before explicit
    // repair widens it to retention. Cover that window so this test's first
    // held quantum belongs to the repair, not automatic startup recovery.
    let current = client
        .recovery_runner_routes()
        .into_iter()
        .find(|current| current.route == route)
        .unwrap();
    let group = cgka_traits::GroupId::new(current.group_id.unwrap());
    let account_storage = client.app.account_storage(&client.state.label).unwrap();
    let now = unix_now_seconds();
    let mut record = account_storage.get_group(&group).unwrap();
    record.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(now));
    account_storage.put_group(&record).unwrap();
    for relay in current.required {
        storage
            .record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route: &route,
                    relay: &relay,
                    since_seconds: now - 15 * 60,
                    until_seconds: now + DAY,
                    proof: RecoveryCoverageProof::Comparison,
                }],
                now,
            )
            .unwrap();
    }
    let mut spawned = client.spawn_recovery_runner().await.unwrap();
    assert_eq!(
        serve_until_quiet(&mut client, &mut spawned, &sweeps).await,
        0,
        "nothing is owed before the repair"
    );
    let before = charged(&storage);
    let stop = Arc::new(AtomicBool::new(false));
    let held = {
        let (sweeps, stop) = (sweeps.clone(), stop.clone());
        tokio::spawn(async move {
            sweeps.reached.notified().await;
            stop.store(true, Ordering::SeqCst);
        })
    };
    let cancelled = || stop.load(Ordering::SeqCst);
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        client.repair_full_history_through_runner(
            &cancelled,
            Duration::from_secs(60),
            Some(&mut spawned),
        ),
    )
    .await
    .expect("a cancelled repair returns");
    held.await.unwrap();
    assert_eq!(reason(result), Reason::Cancelled);
    assert_eq!(
        charged(&storage),
        before,
        "the held request settled before the repair answered"
    );

    let handle = spawned.handle().clone();
    let pass = handle.run_pass(Duration::from_secs(1));
    tokio::pin!(pass);
    let report = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                biased;
                report = &mut pass => break report,
                turn = spawned.next_turn() => turn.serve(&mut client).await,
            }
        }
    })
    .await
    .expect("the runner answers a pass");
    assert!(report.is_some(), "the runner was not shut down");
    sweeps.release.notify_waiters();
    spawned.stop(&mut client).await;
}

/// A worker repair requested while the runner's own quantum waits on its
/// relay re-arms only once that quantum has settled. Here the relay refuses
/// the held request, parking the unit; a re-arm before that settle would be
/// undone by it, and the repair could not serve the unit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_worker_repair_re_arms_after_the_quantum_in_flight_settles() {
    let sweeps = Sweeps {
        refuse_first: true,
        ..Sweeps::default()
    };
    let (_dir, _relay, mut client, storage, route) = client(&sweeps).await;
    cover_inbox(&client, &storage);
    storage
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            unix_now_seconds() - DAY,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    let relay = client
        .recovery_runner_routes()
        .into_iter()
        .find(|candidate| candidate.route == route)
        .unwrap()
        .required
        .remove(0);
    let mut spawned = client.spawn_recovery_runner().await.unwrap();
    let reached = sweeps.reached.notified();
    tokio::pin!(reached);
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                biased;
                () = &mut reached => break,
                turn = spawned.next_turn() => turn.serve(&mut client).await,
            }
        }
    })
    .await
    .expect("the runner's own quantum reaches the relay");
    let release = {
        let sweeps = sweeps.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            sweeps.release.notify_waiters();
        })
    };
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        client.repair_full_history_through_runner(
            &|| false,
            Duration::from_secs(30),
            Some(&mut spawned),
        ),
    )
    .await
    .expect("the repair ends within its budget");
    release.await.unwrap();
    assert_eq!(reason(result), Reason::BelowRetentionWindow);
    assert_eq!(
        storage
            .recovery_unit(&route, &relay)
            .unwrap()
            .unwrap()
            .state,
        RecoveryUnitState::Active
    );
    spawned.stop(&mut client).await;
}

/// The verdict's precedence is today's: the caller's cancel, even over a
/// covered window (one it accepted while the last settle or the verdict was
/// served); a covered window, even past the deadline; then the deadline;
/// then a pass that served nothing.
#[test]
fn a_cancel_wins_over_a_covered_window_and_a_covered_window_over_the_deadline() {
    use super::super::{PassBound, RepairEnd};
    use super::verdict_end;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let cancelled = PassBound::within(Duration::from_secs(60));
    cancelled.stop.cancel();
    assert!(matches!(
        verdict_end(&cancelled, true, true),
        Some(RepairEnd::Cancelled)
    ));
    let late = PassBound::within(Duration::ZERO);
    assert!(matches!(
        verdict_end(&late, true, true),
        Some(RepairEnd::Covered)
    ));
    assert!(matches!(
        verdict_end(&late, false, true),
        Some(RepairEnd::Deadline)
    ));
    let open = PassBound::within(Duration::from_secs(60));
    assert!(matches!(
        verdict_end(&open, false, false),
        Some(RepairEnd::Unproven)
    ));
    assert!(verdict_end(&open, false, true).is_none());
}

/// A caller already cancelled re-arms nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_cancelled_before_it_starts_re_arms_nothing() {
    let (_dir, _relay, mut client, storage, _) = client(&Sweeps::default()).await;
    let units = storage.recovery_units().unwrap().len();
    let result = client.repair_full_history_cancellable(&|| true, None).await;
    assert_eq!(reason(result), Reason::Cancelled);
    assert_eq!(storage.recovery_units().unwrap().len(), units);
}

/// A repair on a client that never built a runner, as a worker's before its
/// ownership preparation succeeds, touches no unit: a parked unit stays
/// parked, and nothing can prove the repair.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_before_any_runner_re_arms_nothing() {
    let (_dir, _relay, client, storage, route) = client(&Sweeps::default()).await;
    let relay = client
        .recovery_runner_routes()
        .into_iter()
        .find(|candidate| candidate.route == route)
        .unwrap()
        .required
        .remove(0);
    let now = unix_now_seconds();
    storage
        .begin_recovery_unit_attempt(&route, &relay, None, now)
        .unwrap();
    storage
        .settle_recovery_unit(
            &route,
            &relay,
            RecoveryUnitOutcome::Refused,
            &RecoveryRunnerPolicy::default().unit,
            now,
        )
        .unwrap();
    let app = client.app.clone();
    app.inner
        .relay_plane
        .deactivate_account_context(client.adapter.account_id())
        .await
        .unwrap();
    drop(client);
    let mut local = app
        .local_client_with_relay_plane("alice", &app.inner.relay_plane, None)
        .await
        .unwrap();
    assert!(!local.repairs_through_runner(None));
    let units = storage.recovery_units().unwrap();
    assert_eq!(storage.parked_recovery_routes().unwrap().len(), 1);

    let result = local.repair_full_history_cancellable(&|| false, None).await;
    assert_eq!(reason(result), Reason::CoverageUnproven);
    assert!(
        storage.recovery_units().unwrap() == units,
        "no unit re-armed"
    );
    assert_eq!(storage.parked_recovery_routes().unwrap().len(), 1);
}

/// Explicit repair must still require a real NIP-77 re-check completing at
/// `at >= requested` on brand-new unseeded `LiveBoundary`-only routes,
/// previously baseline-seeded `LiveBoundary` routes, and freshly caught-up
/// debt units — 5(a) baseline seeding must never let `repair::repaired`
/// certify a route without running its NIP-77 pass.
#[test]
fn explicit_repair_still_rechecks_fresh_live_boundary_and_caught_up_units() {
    use super::super::admission::{Admission, Stalled};
    use super::super::tails::OwedBound;
    use super::super::{DebtTurn, EMPTY_ROUTES, RunnerRoute, recheck, select};
    use storage_sqlite::{
        CopyFloorReason, RecoveryRelayCaps, SqliteAccountStorage,
        TRANSPORT_RECONCILIATION_RETENTION_SECS,
    };

    const RELAY: &str = "wss://repair-recheck.example";
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let app = storage.app_storage();
    let t0 = 10_000_000u64;
    let floor = t0 - TRANSPORT_RECONCILIATION_RETENTION_SECS;
    let policy = RecoveryRunnerPolicy::default();

    let unseeded_live = TransportReconciliationRoute::Group([1; 32]);
    let seeded_live = TransportReconciliationRoute::Group([2; 32]);
    let caught_up = TransportReconciliationRoute::Group([3; 32]);

    app.record_recovery_relay_caps(
        RELAY,
        Some(RecoveryRelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }),
        t0,
    )
    .unwrap();
    app.widen_recovery_coverage_goals(
        &[
            unseeded_live.clone(),
            seeded_live.clone(),
            caught_up.clone(),
        ],
        t0 - 3_600,
        CopyFloorReason::Clamp,
    )
    .unwrap();
    for route in [&unseeded_live, &seeded_live, &caught_up] {
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route,
                relay: RELAY,
                since_seconds: t0 - 3_600,
                until_seconds: t0,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            t0,
        )
        .unwrap();
    }

    // 1) `seeded_live` was already surveyed/seeded at `t0`; `caught_up` just
    //    completed initial debt catch-up at `t0`; `unseeded_live` has never
    //    been touched yet (no row in `account_recovery_units`).
    assert_eq!(
        app.seed_recovery_recheck_baselines(&[(&seeded_live, RELAY)], t0)
            .unwrap(),
        1
    );
    app.begin_recovery_unit_attempt(&caught_up, RELAY, None, t0)
        .unwrap();
    app.settle_recovery_unit(
        &caught_up,
        RELAY,
        RecoveryUnitOutcome::Advanced,
        &policy.unit,
        t0,
    )
    .unwrap();
    assert!(app.recovery_unit(&unseeded_live, RELAY).unwrap().is_none());
    assert_eq!(
        app.recovery_unit(&seeded_live, RELAY)
            .unwrap()
            .unwrap()
            .recheck
            .completed_at_seconds,
        Some(t0)
    );
    assert_eq!(
        app.recovery_unit(&caught_up, RELAY)
            .unwrap()
            .unwrap()
            .recheck
            .completed_at_seconds,
        Some(t0)
    );

    let runner_route = |route: &TransportReconciliationRoute, byte: u8| RunnerRoute {
        route: route.clone(),
        group_id: Some(vec![byte; 16]),
        local_epoch: None,
        required: vec![RELAY.to_owned()],
        best_effort: Vec::new(),
        unrecoverable: false,
        window: false,
        goal_until: None,
        welcome_floor: None,
    };
    let routes = vec![
        runner_route(&unseeded_live, 1),
        runner_route(&seeded_live, 2),
        runner_route(&caught_up, 3),
    ];
    let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};

    // 2) Explicit `repair::rearm` at `requested = t0 + 10` must ensure the
    //    missing `unseeded_live` row and clear `recheck_completed_at_seconds`
    //    on all three routes.
    let requested = t0 + 10;
    let rearm_tails = OwedBound::Repair(requested);
    let rearm_turn = DebtTurn {
        app: &app,
        routes: &routes,
        inbox: [0; 32],
        now: requested,
        tails: &rearm_tails,
        live_counts: &[],
        live_held_frames: &EMPTY_ROUTES,
        audit: &noop_audit,
        audits: false,
        repair_until: None,
    };
    let mut admission = Admission::new(&rearm_turn);
    assert_eq!(
        super::rearm(&rearm_turn, &mut admission).unwrap(),
        requested
    );

    for route in [&unseeded_live, &seeded_live, &caught_up] {
        let unit = app
            .recovery_unit(route, RELAY)
            .unwrap()
            .expect("repair::rearm must ensure every required route has a unit row");
        assert_eq!(unit.recheck.completed_at_seconds, None);
        assert_eq!(unit.recheck.position_seconds, None);
        assert!(unit.recheck.revision >= 1);
    }

    // 3) Simulate the repair's debt catch-up covering `[floor, requested]` on
    //    all three routes (calling normal debt begin/settle). `INSERT OR
    //    IGNORE` must NEVER overwrite the repair-armed `NULL`, so
    //    `repair::repaired` must STILL return `false` until real NIP-77
    //    re-checks finish at `at >= requested`.
    let repair_now = requested + 2;
    for route in [&unseeded_live, &seeded_live, &caught_up] {
        app.begin_recovery_unit_attempt(route, RELAY, None, repair_now)
            .unwrap();
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route,
                relay: RELAY,
                since_seconds: floor,
                until_seconds: requested,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            repair_now,
        )
        .unwrap();
        app.settle_recovery_unit(
            route,
            RELAY,
            RecoveryUnitOutcome::Advanced,
            &policy.unit,
            repair_now,
        )
        .unwrap();
        assert_eq!(
            app.recovery_unit(route, RELAY)
                .unwrap()
                .unwrap()
                .recheck
                .completed_at_seconds,
            None,
            "debt catch-up during repair must never stamp recheck_completed_at_seconds"
        );
    }

    let repair_tails = OwedBound::Repair(requested);
    let repair_turn = DebtTurn {
        app: &app,
        routes: &routes,
        inbox: [0; 32],
        now: repair_now,
        tails: &repair_tails,
        live_counts: &[],
        live_held_frames: &EMPTY_ROUTES,
        audit: &noop_audit,
        audits: false,
        repair_until: Some(requested),
    };
    assert!(
        !super::repaired(&repair_turn, requested).unwrap(),
        "repair::repaired must wait for real NIP-77 passes even after debt catch-up"
    );

    // 4) Survey under explicit repair schedules all three routes as due now.
    let mut survey_admission = Admission::new(&repair_turn);
    let given_up = survey_admission.given_up_groups().unwrap();
    let surveyed = select::survey(
        &repair_turn,
        &policy,
        &Stalled::default(),
        &mut survey_admission,
        &given_up,
        None,
    )
    .unwrap();
    assert_eq!(surveyed.rechecks.len(), 3);
    assert!(
        surveyed
            .rechecks
            .iter()
            .all(|candidate| candidate.due_at == 0 && candidate.owed_seconds > 0)
    );

    // 5) Once real NIP-77 re-checks finish at `at >= requested` for all three,
    //    `repair::repaired` certifies the window.
    let finished_at = requested + 5;
    for route in [&unseeded_live, &seeded_live, &caught_up] {
        let rev = app
            .recovery_unit(route, RELAY)
            .unwrap()
            .unwrap()
            .recheck
            .revision;
        assert!(
            app.record_recovery_recheck(route, RELAY, rev, 0, true, finished_at)
                .unwrap()
        );
    }
    let _ = recheck::owed(
        &repair_turn,
        &routes[0],
        &super::super::UnitKey {
            route: unseeded_live,
            relay: RELAY.to_owned(),
        },
        app.recovery_unit(&routes[0].route, RELAY)
            .unwrap()
            .unwrap()
            .recheck,
    )
    .unwrap();
    assert!(
        super::repaired(&repair_turn, requested).unwrap(),
        "repair::repaired succeeds once every required NIP-77 unit completes at >= requested"
    );
}

/// A route (or batch of routes) that joins AFTER `repair::rearm` has already
/// run must still have its unit row materialized with
/// `recheck_completed_at_seconds = NULL` when `select::begin_batch` starts its
/// first debt attempt under `repair_until = Some(...)`, so `repair::repaired`
/// cannot certify it before a real NIP-77 re-check pass completes.
#[test]
fn mid_repair_joined_routes_still_require_recheck_before_repair_certifies() {
    use super::super::admission::{Admission, Stalled};
    use super::super::tails::OwedBound;
    use super::super::{DebtTurn, EMPTY_ROUTES, RunnerRoute, select};
    use storage_sqlite::{
        CopyFloorReason, RecoveryRelayCaps, SqliteAccountStorage,
        TRANSPORT_RECONCILIATION_RETENTION_SECS,
    };

    const RELAY: &str = "wss://repair-mid-join.example";
    let group = |byte: u8| TransportReconciliationRoute::Group([byte; 32]);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let app = storage.app_storage();
    let policy = RecoveryRunnerPolicy::default();
    let t0 = 10_000_000u64;
    let floor = t0 - TRANSPORT_RECONCILIATION_RETENTION_SECS;
    let existing = group(1);
    let mid_single = group(2);
    let mid_batch_a = group(3);
    let mid_batch_b = group(4);

    app.record_recovery_relay_caps(
        RELAY,
        Some(RecoveryRelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }),
        t0,
    )
    .unwrap();
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&existing),
        t0 - 3_600,
        CopyFloorReason::Clamp,
    )
    .unwrap();
    app.record_recovery_coverage(
        &[RecoveryCoverageSlice {
            route: &existing,
            relay: RELAY,
            since_seconds: t0 - 3_600,
            until_seconds: t0,
            proof: RecoveryCoverageProof::LiveBoundary,
        }],
        t0,
    )
    .unwrap();

    let runner_route = |route: &TransportReconciliationRoute, byte: u8| RunnerRoute {
        route: route.clone(),
        group_id: Some(vec![byte; 16]),
        required: vec![RELAY.to_owned()],
        best_effort: Vec::new(),
        unrecoverable: false,
        window: false,
        goal_until: None,
        welcome_floor: None,
        local_epoch: None,
    };
    let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};

    // 1) Explicit `repair::rearm` runs when ONLY `existing` exists.
    let requested = t0 + 10;
    let rearm_routes = vec![runner_route(&existing, 1)];
    let rearm_tails = OwedBound::Repair(requested);
    let rearm_turn = DebtTurn {
        app: &app,
        routes: &rearm_routes,
        inbox: [0; 32],
        now: requested,
        tails: &rearm_tails,
        live_counts: &[],
        live_held_frames: &EMPTY_ROUTES,
        audit: &noop_audit,
        audits: false,
        repair_until: None,
    };
    let mut rearm_admission = Admission::new(&rearm_turn);
    assert_eq!(
        super::rearm(&rearm_turn, &mut rearm_admission).unwrap(),
        requested
    );

    // Finish debt + re-check on `existing`.
    let repair_now = requested + 2;
    app.record_recovery_coverage(
        &[RecoveryCoverageSlice {
            route: &existing,
            relay: RELAY,
            since_seconds: floor,
            until_seconds: requested,
            proof: RecoveryCoverageProof::SweepSlice,
        }],
        repair_now,
    )
    .unwrap();
    let existing_rev = app
        .recovery_unit(&existing, RELAY)
        .unwrap()
        .unwrap()
        .recheck
        .revision;
    assert!(
        app.record_recovery_recheck(&existing, RELAY, existing_rev, 0, true, repair_now)
            .unwrap()
    );

    // 2) Three brand-new routes appear MID-REPAIR with debt and NO unit rows:
    //    `mid_single` takes the Single path in `select::begin_batch`, while
    //    `mid_batch_a` + `mid_batch_b` take the multi-route Batch path.
    app.widen_recovery_coverage_goals(
        &[mid_single.clone(), mid_batch_a.clone(), mid_batch_b.clone()],
        requested - 1_200,
        CopyFloorReason::Clamp,
    )
    .unwrap();
    for route in [&mid_single, &mid_batch_a, &mid_batch_b] {
        assert!(app.recovery_unit(route, RELAY).unwrap().is_none());
    }

    let all_routes = vec![
        runner_route(&existing, 1),
        runner_route(&mid_single, 2),
        runner_route(&mid_batch_a, 3),
        runner_route(&mid_batch_b, 4),
    ];
    let repair_tails = OwedBound::Repair(requested);
    let repair_turn = DebtTurn {
        app: &app,
        routes: &all_routes,
        inbox: [0; 32],
        now: repair_now,
        tails: &repair_tails,
        live_counts: &[],
        live_held_frames: &EMPTY_ROUTES,
        audit: &noop_audit,
        audits: false,
        repair_until: Some(requested),
    };
    let mut admission = Admission::new(&repair_turn);
    let given_up = admission.given_up_groups().unwrap();
    let surveyed = select::survey(
        &repair_turn,
        &policy,
        &Stalled::default(),
        &mut admission,
        &given_up,
        None,
    )
    .unwrap();
    let candidate = |route: &TransportReconciliationRoute| {
        surveyed
            .candidates
            .iter()
            .find(|c| c.key.route == *route)
            .cloned()
            .expect("mid-repair route must be surveyed as owed debt")
    };

    // Single path in `select::begin_batch`.
    let single_begun = select::begin_batch(
        &repair_turn,
        &mut admission,
        &candidate(&mid_single),
        &[],
        None,
        false,
        &policy,
        None,
    )
    .unwrap();
    assert!(matches!(single_begun, Some(select::BegunBatch::Single(_))));

    // Batch path in `select::begin_batch`.
    let batch_begun = select::begin_batch(
        &repair_turn,
        &mut admission,
        &candidate(&mid_batch_a),
        &[candidate(&mid_batch_b)],
        None,
        false,
        &policy,
        None,
    )
    .unwrap();
    assert!(matches!(
        batch_begun,
        Some(select::BegunBatch::Batch { ref entries, .. }) if entries.len() == 2
    ));

    // Cover and settle debt on all three mid-repair routes.
    for route in [&mid_single, &mid_batch_a, &mid_batch_b] {
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route,
                relay: RELAY,
                since_seconds: requested - 1_200,
                until_seconds: requested,
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            repair_now,
        )
        .unwrap();
        app.settle_recovery_unit(
            route,
            RELAY,
            RecoveryUnitOutcome::Advanced,
            &policy.unit,
            repair_now,
        )
        .unwrap();
        let unit = app
            .recovery_unit(route, RELAY)
            .unwrap()
            .expect("debt attempt must create the unit row");
        assert_eq!(
            unit.recheck.completed_at_seconds, None,
            "mid-repair debt begin/settle must leave recheck_completed_at_seconds NULL"
        );
    }

    // 3) Debt is drained on all routes, yet `repair::repaired` MUST return
    //    `false` and `select::survey` MUST schedule all three mid-repair
    //    routes for an immediate NIP-77 re-check.
    assert!(
        !super::repaired(&repair_turn, requested).unwrap(),
        "mid-repair joined routes must NOT be certified before their NIP-77 re-check runs"
    );
    let mut recheck_admission = Admission::new(&repair_turn);
    let after_given_up = recheck_admission.given_up_groups().unwrap();
    let after_debt = select::survey(
        &repair_turn,
        &policy,
        &Stalled::default(),
        &mut recheck_admission,
        &after_given_up,
        None,
    )
    .unwrap();
    let due_rechecks: std::collections::BTreeSet<_> = after_debt
        .rechecks
        .iter()
        .filter(|c| c.due_at <= repair_now && c.owed_seconds > 0)
        .map(|c| c.key.route.clone())
        .collect();
    assert_eq!(
        due_rechecks,
        std::collections::BTreeSet::from([
            mid_single.clone(),
            mid_batch_a.clone(),
            mid_batch_b.clone(),
        ])
    );

    // 4) Once all three mid-repair routes complete real NIP-77 re-checks at
    //    `at >= requested`, `repair::repaired` finally certifies the repair.
    let finished_at = repair_now + 5;
    for route in [&mid_single, &mid_batch_a, &mid_batch_b] {
        let rev = app
            .recovery_unit(route, RELAY)
            .unwrap()
            .unwrap()
            .recheck
            .revision;
        assert!(
            app.record_recovery_recheck(route, RELAY, rev, 0, true, finished_at)
                .unwrap()
        );
    }
    assert!(
        super::repaired(&repair_turn, requested).unwrap(),
        "repair::repaired succeeds once mid-repair joined routes finish real NIP-77 passes"
    );
}

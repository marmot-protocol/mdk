//! The account worker runs its recovery runner: the runner spawns with the
//! worker, serves the account's debt over its own relay pool, answers a pass,
//! stops with `shutdown_and_close` even while a quantum waits on its relay,
//! gives a preempted quantum's attempt back across a reconnect, serves an
//! explicit repair, one queued during startup too, announces what it catches
//! up, across a reconnect too, and keeps no durable send waiting behind its
//! sweeps.

use super::*;
use crate::runtime::account_worker::recovery_credits::{MAX_CONCURRENT_JOBS, available_credits};
use cgka_traits::EpochId;
use cgka_traits::storage::GroupStorage;
use futures::future::BoxFuture;
use nostr_sdk::local_relay::{QueryPolicy, QueryPolicyResult};
use nostr_sdk::prelude::{Filter, SingleLetterTag};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use storage_sqlite::TransportReconciliationRoute;

const HOUR: u64 = 60 * 60;
const SETTLE: Duration = Duration::from_secs(30);

/// Holds every bounded history request for the armed group route until
/// released: a sweep's slice carries `until`, a live REQ does not.
#[derive(Clone, Debug, Default)]
struct HeldSweep {
    route: Arc<Mutex<Option<String>>>,
    release: Arc<tokio::sync::Notify>,
    changed: Arc<tokio::sync::Notify>,
    /// The earliest `since` a held request asked from.
    oldest_since: Arc<AtomicU64>,
    /// Requests it has held.
    held: Arc<AtomicUsize>,
}

impl HeldSweep {
    fn arm(&self, route: &str) {
        self.oldest_since.store(u64::MAX, Ordering::SeqCst);
        *self.route.lock().unwrap() = Some(route.to_owned());
    }

    fn release(&self) {
        *self.route.lock().unwrap() = None;
        self.release.notify_waiters();
    }

    async fn wait_until(&self, what: &str, condition: impl Fn() -> bool) {
        timeout(SETTLE, async {
            loop {
                let notified = self.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if condition() {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect(what);
    }
}

async fn recv_or_lagged(
    events: &mut broadcast::Receiver<MarmotAppEvent>,
) -> Option<MarmotAppEvent> {
    match events.recv().await {
        Ok(event) => Some(event),
        Err(broadcast::error::RecvError::Lagged(_)) => None,
        Err(broadcast::error::RecvError::Closed) => panic!("runtime event stream closed"),
    }
}

struct ReleaseOnDrop(HeldSweep);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl QueryPolicy for HeldSweep {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        Box::pin(async move {
            let released = self.release.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            let held = self.route.lock().unwrap().as_ref().is_some_and(|route| {
                query.until.is_some()
                    && query.ids.is_none()
                    && query
                        .generic_tags
                        .get(&SingleLetterTag::LOWERCASE_H)
                        .is_some_and(|values| values.contains(route))
            });
            if held {
                let since = query.since.map_or(0, |since| since.as_secs());
                self.oldest_since.fetch_min(since, Ordering::SeqCst);
                self.held.fetch_add(1, Ordering::SeqCst);
                self.changed.notify_waiters();
                released.await;
            }
            QueryPolicyResult::Accept
        })
    }
}

/// One account with one group on `url`, whose route owes the last hour, and
/// the runtime that serves it. Its relay replies are
/// ones the wire tap cannot vouch for: the quiet group's own empty live REQs
/// would otherwise prove the hour it owes.
struct RunnerWorker {
    _dir: tempfile::TempDir,
    app: MarmotApp,
    runtime: super::super::super::MarmotAppRuntime,
    label: String,
    route: TransportReconciliationRoute,
    route_hex: String,
    group: GroupId,
    credits: Arc<super::super::recovery_credits::RecoveryCreditPool>,
}

impl RunnerWorker {
    async fn start(url: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let config =
            crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let app = MarmotApp::with_relay_and_config(dir.path(), url.to_owned(), config.clone())
            .with_unvouched_relay_replies_for_test();
        let runtime = super::super::super::MarmotAppRuntime::new(app.clone());
        runtime.reconcile_accounts().await.unwrap();
        let group = runtime
            .create_group_with_options(
                &account.label,
                "runner host",
                &[],
                AppCreateGroupOptions {
                    relays: Some(vec![url.to_owned()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let route_hex = app
            .group(&account.label, &hex::encode(&group))
            .unwrap()
            .unwrap()
            .nostr_routing
            .nostr_group_id_hex;
        let route = TransportReconciliationRoute::Group(
            hex::decode(&route_hex).unwrap().try_into().unwrap(),
        );
        runtime.shutdown_and_close().await.unwrap();

        // A closed runtime closes its app; the next one opens its own.
        let app = MarmotApp::with_relay_and_config(dir.path(), url.to_owned(), config);
        app.account_storage(&account.label)
            .unwrap()
            .app_storage()
            .widen_recovery_coverage_goals(
                std::slice::from_ref(&route),
                crate::unix_now_seconds() - HOUR,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
        let app = app.with_unvouched_relay_replies_for_test();
        let runtime = super::super::super::MarmotAppRuntime::new(app.clone());
        let credits = runtime
            .shared_services()
            .use_private_recovery_credit_pool_for_test();
        runtime.reconcile_accounts().await.unwrap();
        Self {
            _dir: dir,
            app,
            runtime,
            label: account.label,
            route,
            route_hex,
            group,
            credits,
        }
    }

    /// Lose the group route's last day, as a loss import would.
    fn lose_a_day(&self) {
        self.app
            .account_storage(&self.label)
            .unwrap()
            .app_storage()
            .uncover_recovery_coverage(
                std::slice::from_ref(&self.route),
                crate::unix_now_seconds() - 24 * HOUR,
                storage_sqlite::CopyFloorReason::Loss,
            )
            .unwrap();
    }

    fn group_hex(&self) -> String {
        hex::encode(self.group.as_slice())
    }

    /// When the runner last began a quantum on the group's unit, if ever.
    fn served_at(&self) -> Option<u64> {
        self.app
            .account_storage(&self.label)
            .unwrap()
            .app_storage()
            .recovery_units()
            .unwrap()
            .into_iter()
            .filter(|unit| unit.route == self.route)
            .filter_map(|unit| unit.last_served_at_seconds)
            .max()
    }

    async fn served_after(&self, at: u64) {
        timeout(SETTLE, async {
            while self.served_at().is_none_or(|served| served < at) {
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("the runner serves the group's debt");
    }

    /// Ask the worker's runner for one pass, off the worker.
    async fn pass(
        &self,
    ) -> oneshot::Receiver<Option<crate::client::history_recovery::recovery_runner::PassReport>>
    {
        let (respond, report) = oneshot::channel();
        self.runtime
            .accounts()
            .worker_commands(&self.label)
            .await
            .unwrap()
            .send(
                LifecycleCommand::RecoveryRunnerPassForTest {
                    budget: Duration::from_secs(10),
                    respond,
                }
                .into(),
            )
            .await
            .unwrap();
        report
    }
}

/// The runner's survey is the account's recovery status:
/// lost history puts the group in it, announced once per change, and once
/// served it leaves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_workers_runner_announces_what_it_catches_up() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let hold = HeldSweep::default();
    let _release = ReleaseOnDrop(hold.clone());
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hold.clone())
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    timeout(SETTLE, worker.pass().await).await.unwrap().unwrap();
    let group_hex = worker.group_hex();
    let status = || async {
        worker
            .runtime
            .account_recovery_status(&worker.label)
            .await
            .unwrap()
    };
    let mut events = worker.runtime.subscribe();

    // Lose a day whose sweep the relay holds, and ask for the pass that
    // finds it: the group is catching up.
    hold.arm(&worker.route_hex);
    worker.lose_a_day();
    let _pass = worker.pass().await;
    timeout(SETTLE, async {
        loop {
            if matches!(
                recv_or_lagged(&mut events).await,
                Some(MarmotAppEvent::RecoveryStatusChanged { .. })
            ) && status()
                .await
                .catching_up_group_ids_hex
                .contains(&group_hex)
            {
                break;
            }
        }
    })
    .await
    .expect("the group's newly owed day is catching up and announced");

    // Re-subscribe before releasing so buffered phase-1 events cannot satisfy phase 2.
    let mut events = worker.runtime.subscribe();
    hold.release();
    timeout(SETTLE, async {
        loop {
            if matches!(
                recv_or_lagged(&mut events).await,
                Some(MarmotAppEvent::RecoveryStatusChanged { .. })
            ) && !status()
                .await
                .catching_up_group_ids_hex
                .contains(&group_hex)
            {
                break;
            }
        }
    })
    .await
    .expect("the served day leaves the status and is announced");
    worker.runtime.shutdown_and_close().await.unwrap();
}

/// A host that re-reads the status on `RecoveryStatusChanged` sees the
/// survey the event announces: the worker publishes the read state before it
/// emits (mdk#3273). The relay holds the sweep of the owed day, so once the
/// runner has found it owed it surveys no more and nothing else announces
/// anything: a read after every event that misses the group fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_right_after_the_recovery_event_sees_the_survey_it_announces() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let hold = HeldSweep::default();
    let _release = ReleaseOnDrop(hold.clone());
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hold.clone())
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    timeout(SETTLE, worker.pass().await).await.unwrap().unwrap();
    let group_hex = worker.group_hex();
    // Re-read at each event, as a host does, until a read shows `catching`.
    async fn read_at_events(
        worker: &RunnerWorker,
        events: &mut broadcast::Receiver<MarmotAppEvent>,
        group_hex: &str,
        catching: bool,
    ) {
        loop {
            if !matches!(
                events.recv().await.unwrap(),
                MarmotAppEvent::RecoveryStatusChanged { .. }
            ) {
                continue;
            }
            let status = worker
                .runtime
                .account_recovery_status(&worker.label)
                .await
                .unwrap();
            if status
                .catching_up_group_ids_hex
                .iter()
                .any(|group| group == group_hex)
                == catching
            {
                return;
            }
        }
    }

    let mut events = worker.runtime.subscribe();
    hold.arm(&worker.route_hex);
    worker.lose_a_day();
    let _pass = worker.pass().await;
    timeout(
        SETTLE,
        read_at_events(&worker, &mut events, &group_hex, true),
    )
    .await
    .expect("a read after the announcing event shows the group catching up");

    hold.release();
    timeout(
        SETTLE,
        read_at_events(&worker, &mut events, &group_hex, false),
    )
    .await
    .expect("a read after the announcing event shows it caught up");
    worker.runtime.shutdown_and_close().await.unwrap();
}

/// A reconnect gives the worker a new client, which keeps its own record of
/// what the runner catches up: the new runner's survey is announced too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnected_workers_runner_still_announces_what_it_catches_up() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let hold = HeldSweep::default();
    let _release = ReleaseOnDrop(hold.clone());
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hold.clone())
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    timeout(SETTLE, worker.pass().await).await.unwrap().unwrap();
    let held = |count: usize| {
        let hold = hold.clone();
        async move {
            hold.wait_until("a sweep of the owed day reaches the relay", || {
                hold.held.load(Ordering::SeqCst) >= count
            })
            .await;
        }
    };

    // Lose a day whose sweep the relay holds: the runner, stuck in that
    // quantum, surveys no more once the change is announced.
    hold.arm(&worker.route_hex);
    worker.lose_a_day();
    let mut events = worker.runtime.subscribe();
    let _pass = worker.pass().await;
    held(1).await;
    timeout(SETTLE, async {
        while !matches!(
            recv_or_lagged(&mut events).await,
            Some(MarmotAppEvent::RecoveryStatusChanged { .. })
        ) {}
    })
    .await
    .expect("the change is announced");

    // Re-subscribe before triggering reconnect so buffered phase-1 events cannot satisfy phase 2.
    let mut events = worker.runtime.subscribe();
    // The reconnect's client starts knowing nothing; its runner's first
    // survey finds the day still owed, and that is announced.
    worker
        .runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    held(2).await;
    timeout(SETTLE, async {
        while !matches!(
            recv_or_lagged(&mut events).await,
            Some(MarmotAppEvent::RecoveryStatusChanged { .. })
        ) {}
    })
    .await
    .expect("the new runner's survey is announced");
    let group_hex = worker.group_hex();
    assert!(
        worker
            .runtime
            .account_recovery_status(&worker.label)
            .await
            .unwrap()
            .catching_up_group_ids_hex
            .contains(&group_hex)
    );
    hold.release();
    timeout(SETTLE, worker.runtime.shutdown_and_close())
        .await
        .unwrap()
        .unwrap();
}

/// An explicit repair runs through the worker's runner, which the worker
/// keeps serving meanwhile: the retained window covered, it ends below it, as
/// today. That is its best end, so subscribers hear of no account error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_workers_runner_serves_an_explicit_repair() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    let mut events = worker.runtime.subscribe();
    let repaired = timeout(
        Duration::from_secs(90),
        worker.runtime.repair_full_history(&worker.label),
    )
    .await
    .expect("the repair ends within its budget");
    assert_eq!(
        repaired.unwrap_err().full_history_repair_incomplete(),
        Some((
            crate::FullHistoryRepairIncompleteReason::BelowRetentionWindow,
            false
        ))
    );
    let floor = crate::unix_now_seconds() - storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS;
    assert!(
        worker
            .app
            .account_storage(&worker.label)
            .unwrap()
            .app_storage()
            .recovery_coverage_goal(&worker.route)
            .unwrap()
            .is_some_and(|goal| goal <= floor + 60),
        "the repair owed the whole retained window"
    );
    loop {
        match events.try_recv() {
            Ok(event) => assert!(
                !matches!(event, MarmotAppEvent::AccountError(_)),
                "{event:?}"
            ),
            Err(end) => break assert_eq!(end, broadcast::error::TryRecvError::Empty),
        }
    }
    worker.runtime.shutdown_and_close().await.unwrap();
}

/// A repair queued while the worker's initial catch-up runs replays after it
/// through the worker's runner, spawned before the replay: it re-arms the
/// group's broken unit, whose next timed probe is an hour away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_queued_during_startup_goes_through_the_runner() {
    use crate::client::history_recovery::recovery_runner::RecoveryRunnerPolicy;
    use storage_sqlite::{RecoveryUnitBreak, RecoveryUnitOutcome, RecoveryUnitState};

    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    worker.runtime.shutdown_and_close().await.unwrap();

    // Break the group's unit, as a refusing relay does.
    let app = MarmotApp::with_relay_and_config(
        worker._dir.path(),
        url.clone(),
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let storage = app.account_storage(&worker.label).unwrap().app_storage();
    let relay_url = storage
        .recovery_units()
        .unwrap()
        .into_iter()
        .find(|unit| unit.route == worker.route)
        .expect("the first run served the group")
        .relay;
    let now = crate::unix_now_seconds();
    storage
        .begin_recovery_unit_attempt(&worker.route, &relay_url, None, now)
        .unwrap();
    storage
        .settle_recovery_unit(
            &worker.route,
            &relay_url,
            RecoveryUnitOutcome::Refused,
            &RecoveryRunnerPolicy::default().unit,
            now,
        )
        .unwrap();
    let state = || {
        storage
            .recovery_unit(&worker.route, &relay_url)
            .unwrap()
            .unwrap()
            .state
    };
    assert_eq!(
        state(),
        RecoveryUnitState::Broken(RecoveryUnitBreak::Refused)
    );

    let runtime = super::super::super::MarmotAppRuntime::new(app.clone());
    let _credits = runtime
        .shared_services()
        .use_private_recovery_credit_pool_for_test();
    let startup = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(SETTLE, startup.wait())
        .await
        .expect("the worker reaches its initial catch-up");
    let commands = runtime
        .accounts()
        .worker_commands(&worker.label)
        .await
        .unwrap();
    let (respond, repaired) = oneshot::channel();
    commands
        .send(LifecycleCommand::RepairFullHistory { respond }.into())
        .await
        .unwrap();
    // The repair entered startup replay before this.
    held_unit_took_queued_commands(&commands).await;
    timeout(SETTLE, startup.wait()).await.unwrap();

    let repaired = timeout(Duration::from_secs(90), repaired)
        .await
        .expect("the repair ends within its budget")
        .unwrap();
    assert_eq!(
        repaired
            .unwrap_err()
            .source
            .full_history_repair_incomplete(),
        Some((
            crate::FullHistoryRepairIncompleteReason::BelowRetentionWindow,
            false
        ))
    );
    assert_eq!(
        state(),
        RecoveryUnitState::Active,
        "the runner re-armed the broken unit"
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// The worker's runner serves the group's owed hour over the account's relay
/// pool and answers a pass, and every credit it took is back once it has
/// stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_workers_runner_serves_debt_and_answers_a_pass() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    let report = timeout(SETTLE, worker.pass().await)
        .await
        .expect("the pass ends within its budget")
        .unwrap();
    assert!(report.is_some(), "the worker's runner answers a pass");
    worker.runtime.shutdown_and_close().await.unwrap();
    assert_eq!(available_credits(&worker.credits), MAX_CONCURRENT_JOBS);
}

/// `shutdown_and_close` stops the runner while its quantum waits on a relay
/// that never answers: the close returns, the pass waiting on that quantum
/// ends, and the quantum's credit is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_and_close_stops_the_runner_mid_quantum() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let hold = HeldSweep::default();
    let _release = ReleaseOnDrop(hold.clone());
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hold.clone())
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    // Drain startup debt before arming the hold so no background lane can
    // start on the widened day and be preempted by `drain_lanes` when the
    // explicit pass below arrives (mdk#4054).
    timeout(SETTLE, worker.pass().await)
        .await
        .expect("the pass ends within its budget")
        .unwrap();

    // Lose the last day, and ask for the pass that sweeps it into the hold.
    hold.arm(&worker.route_hex);
    worker.lose_a_day();
    let pass = worker.pass().await;
    hold.wait_until(
        "the pass's sweep of the newly owed day reaches the relay",
        || hold.oldest_since.load(Ordering::SeqCst) < started - HOUR,
    )
    .await;
    assert!(
        available_credits(&worker.credits) < MAX_CONCURRENT_JOBS,
        "the quantum holds its credit"
    );

    timeout(SETTLE, worker.runtime.shutdown_and_close())
        .await
        .expect("shutdown does not wait on the held quantum")
        .unwrap();
    let _ended = timeout(SETTLE, pass)
        .await
        .expect("the pass ends with its runner");
    assert_eq!(available_credits(&worker.credits), MAX_CONCURRENT_JOBS);
}

/// A reconnect stops the worker's runner mid-quantum while storage is open:
/// the preempted quantum, which had made no progress, gives its attempt back
/// before the next runner begins its own on the same debt, so the account is
/// charged once for the two. The inbox owes the reconnect's gap too, and is
/// charged its own attempt when its comparison runs first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_mid_quantum_gives_the_preempted_attempt_back() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let hold = HeldSweep::default();
    let _release = ReleaseOnDrop(hold.clone());
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hold.clone())
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    // A pass waits for the step in flight, so what the account owed at start
    // is served first.
    timeout(SETTLE, worker.pass().await)
        .await
        .expect("the pass ends within its budget")
        .unwrap();
    let storage = worker
        .app
        .account_storage(&worker.label)
        .unwrap()
        .app_storage();
    let charged = || {
        storage
            .recovery_account_usage(crate::unix_now_seconds())
            .unwrap()
            .attempts
    };
    let held = |count: usize| {
        let hold = hold.clone();
        async move {
            hold.wait_until("a sweep of the owed day reaches the relay", || {
                hold.held.load(Ordering::SeqCst) >= count
            })
            .await;
        }
    };

    let inbox_served = || {
        storage
            .recovery_units()
            .unwrap()
            .into_iter()
            .filter(|unit| unit.route == TransportReconciliationRoute::Inbox)
            .filter_map(|unit| unit.last_served_at_seconds)
            .max()
    };
    // Serves stamp whole seconds: advance past any startup serve before
    // holding the group sweep so the reconnect does not burn the held
    // request's timeout waiting for the clock to tick (mdk#3961).
    let startup_inbox = inbox_served();
    while startup_inbox.is_some_and(|served| crate::unix_now_seconds() <= served) {
        sleep(Duration::from_millis(25)).await;
    }
    let after_startup = crate::unix_now_seconds();

    // Lose the last day, as a loss import would, and ask for the pass that
    // sweeps it into the hold: its first request waits there.
    hold.arm(&worker.route_hex);
    storage
        .uncover_recovery_coverage(
            std::slice::from_ref(&worker.route),
            crate::unix_now_seconds() - 24 * HOUR,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let _pass = worker.pass().await;
    held(1).await;
    let in_flight = charged();
    let before_reconnect = hold.held.load(Ordering::SeqCst);

    worker
        .runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    held(before_reconnect + 1).await;
    let inbox = u64::from(inbox_served().is_some_and(|served| served >= after_startup));
    assert_eq!(
        charged(),
        in_flight + inbox,
        "the preempted attempt was given back before the next one began"
    );
    hold.release();
    timeout(SETTLE, worker.runtime.shutdown_and_close())
        .await
        .unwrap()
        .unwrap();
}

/// Each group the account joins gets a fresh activation, which replaces the
/// account's replay coverage while the runner's fences hold the group's live
/// frames. Those frames move to the new coverage, so no join costs recovery
/// loss: nothing un-covers every route, and the joined groups and the inbox
/// catch up at a cost that grows with the joins. Losing the held frames made
/// each join account-wide loss, every route owed again, and on a relay that
/// cannot compare, the inbox never caught up.
///
/// Send each message in a later second than its join's activation owes, so
/// it exercises live delivery across the joins. A message in the owed range
/// could instead arrive through the recovery sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successive_group_joins_lose_nothing_and_catch_up() {
    const GROUPS: u64 = 6;
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let creator = home.create_account("creator").unwrap();
    let joiner = home.create_account("joiner").unwrap();
    let config = crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    crate::tests::remember_test_member_inbox(&app, &joiner.account_id_hex, &url);
    let runtime = super::super::super::MarmotAppRuntime::new(app.clone());
    let _credits = runtime
        .shared_services()
        .use_private_recovery_credit_pool_for_test();
    runtime.reconcile_accounts().await.unwrap();
    runtime.publish_key_package(&joiner.label).await.unwrap();
    let storage = app.account_storage(&joiner.label).unwrap().app_storage();
    let before = storage.recovery_coverage_mark().unwrap();
    let mut events = runtime.subscribe();
    let mut groups = Vec::new();
    for index in 0..GROUPS {
        let group = runtime
            .create_group_with_options(
                &creator.label,
                &format!("join {index}"),
                std::slice::from_ref(&joiner.account_id_hex),
                AppCreateGroupOptions {
                    relays: Some(vec![url.clone()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        // An account-wide un-cover fails the assertions below; stop waiting.
        let owed = timeout(Duration::from_secs(20), async {
            loop {
                let route = app
                    .group(&joiner.label, &hex::encode(&group))
                    .unwrap()
                    .map(|group| {
                        TransportReconciliationRoute::Group(
                            hex::decode(group.nostr_routing.nostr_group_id_hex)
                                .unwrap()
                                .try_into()
                                .unwrap(),
                        )
                    });
                if let Some(route) = route
                    && storage
                        .recovery_coverage_lost_since(before)
                        .unwrap()
                        .is_none_or(|lost| lost.contains(&route))
                {
                    return crate::unix_now_seconds();
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the joiner's post-join history becomes owed");
        while crate::unix_now_seconds() <= owed {
            sleep(Duration::from_millis(20)).await;
        }
        runtime
            .send_message(
                &creator.label,
                &group,
                format!("hello {index}").into_bytes(),
            )
            .await
            .unwrap();
        groups.push(hex::encode(&group));
    }
    timeout(Duration::from_secs(40), async {
        loop {
            let joined = groups
                .iter()
                .all(|group| app.group(&joiner.label, group).unwrap().is_some());
            let status = runtime.account_recovery_status(&joiner.label).await;
            if joined
                && status.is_ok_and(|status| {
                    status.catching_up_group_ids_hex.is_empty() && !status.inbox_catching_up
                })
            {
                break;
            }
            let _ = recv_or_lagged(&mut events).await;
        }
    })
    .await
    .expect("every joined group and the inbox catch up");
    let lost = storage
        .recovery_coverage_lost_since(before)
        .unwrap()
        .expect("no join un-covered every route");
    assert!(
        lost.iter()
            .all(|route| matches!(route, TransportReconciliationRoute::Group(_))),
        "only joined groups owe their post-join history"
    );
    let attempts = storage
        .recovery_account_usage(crate::unix_now_seconds())
        .unwrap()
        .attempts;
    // A joined route's goal and its post-join history, plus the inbox, with
    // slack: a route that keeps owing the seconds up to now costs more.
    assert!(
        attempts <= 4 * GROUPS,
        "{attempts} attempts for {GROUPS} successive joins"
    );
    timeout(SETTLE, runtime.shutdown_and_close())
        .await
        .unwrap()
        .unwrap();
}

/// Every join restarts the account's live REQs. With a short rebuild
/// lookback, each restarted REQ starts after its quiet group's last event and
/// finds nothing. A relay that sent no event before EOSE proves the REQ's
/// whole window, so a join leaves no sliver owed on the routes it restarted,
/// and recovery grows with the joins, not with joins times routes. Counting
/// only what the SDK delivered left each quiet route a sliver per join: a
/// burst of joins tripped the account's hourly breaker, and the fences then
/// held every live message (mdk#2660).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_quiet_joins_costs_recovery_linear_in_the_joins() {
    const GROUPS: u64 = 12;
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let creator = home.create_account("creator").unwrap();
    let joiner = home.create_account("joiner").unwrap();
    let config = crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let mut app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    app.inner_mut().relay_plane =
        crate::MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(1), true);
    crate::tests::remember_test_member_inbox(&app, &joiner.account_id_hex, &url);
    let runtime = super::super::super::MarmotAppRuntime::new(app.clone());
    let _credits = runtime
        .shared_services()
        .use_private_recovery_credit_pool_for_test();
    runtime.reconcile_accounts().await.unwrap();
    runtime.publish_key_package(&joiner.label).await.unwrap();
    let storage = app.account_storage(&joiner.label).unwrap().app_storage();
    let mut events = runtime.subscribe();
    let mut groups = Vec::new();
    for index in 0..GROUPS {
        let group = hex::encode(
            runtime
                .create_group_with_options(
                    &creator.label,
                    &format!("quiet {index}"),
                    std::slice::from_ref(&joiner.account_id_hex),
                    AppCreateGroupOptions {
                        relays: Some(vec![url.clone()]),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members"),
        );
        // One join at a time, so each restarts the REQs of every group
        // joined before it, and the next group's commit lands in a later
        // second, past the earlier groups' last events.
        timeout(Duration::from_secs(20), async {
            while app.group(&joiner.label, &group).unwrap().is_none() {
                let _ = recv_or_lagged(&mut events).await;
            }
        })
        .await
        .expect("the joiner joins");
        // Publish the joiner's replacement KeyPackage before the next invite
        // so the creator's lookup does not race with the shared directory
        // journal fence and report the joiner `Incomplete` (mdk#3951).
        runtime.run_due_maintenance(&joiner.label).await.unwrap();
        let replaced = runtime
            .key_package_maintenance_status(&joiner.label)
            .await
            .unwrap()
            .expect("joiner has a KeyPackage lifecycle");
        assert!(replaced.pending_replacement.is_none());
        let joined = crate::unix_now_seconds();
        while crate::unix_now_seconds() <= joined + 1 {
            sleep(Duration::from_millis(20)).await;
        }
        groups.push(group);
    }
    timeout(Duration::from_secs(60), async {
        loop {
            let status = runtime.account_recovery_status(&joiner.label).await;
            if status.is_ok_and(|status| {
                status.catching_up_group_ids_hex.is_empty() && !status.inbox_catching_up
            }) {
                break;
            }
            let _ = recv_or_lagged(&mut events).await;
        }
    })
    .await
    .expect("every joined group and the inbox catch up");
    let attempts = storage
        .recovery_account_usage(crate::unix_now_seconds())
        .unwrap()
        .attempts;
    // Each join costs its group's post-join collection and one inbox
    // comparison: the join restarts the inbox REQ, and the seconds the old
    // one vouched for stay owed until the new one's EOSE is placed, which
    // the runner does not wait for. The account's open and its KeyPackage
    // publication restart the inbox REQ too, so each costs one more when it
    // falls in a second the first join's restart does not (24 measured
    // unloaded, 25 under load). A sliver per restarted route cost about
    // GROUPS * GROUPS / 2 (57, 68 and 76 measured).
    assert!(
        attempts <= 2 * GROUPS + 2,
        "{attempts} attempts for {GROUPS} quiet joins"
    );
    timeout(SETTLE, runtime.shutdown_and_close())
        .await
        .unwrap()
        .unwrap();
}

/// A rejoin of a copy that is not suspended and already catching up (a
/// consented fork discard, a reentry) leaves the runner's survey unchanged:
/// the group still owes its new copy's span, and with its relay cooling down
/// no sweep follows. Its notice still reaches hosts (mdk#2660 row 11). The
/// worker publishes after the debt turn that raised it; here the group's
/// rebuilt live REQs announce it too, so this pins the contract, not that
/// publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejoin_the_survey_does_not_show_is_still_announced() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let started = crate::unix_now_seconds();
    let worker = RunnerWorker::start(&url).await;
    worker.served_after(started).await;
    timeout(SETTLE, worker.pass().await).await.unwrap().unwrap();
    let storage = worker.app.account_storage(&worker.label).unwrap();
    let mut events = worker.runtime.subscribe();

    // The group's relay rate-limited it and cools down: a lost day keeps the
    // group catching up, and nothing is swept.
    storage
        .app_storage()
        .settle_recovery_unit(
            &worker.route,
            &transport_nostr::canonical_relay(&url),
            storage_sqlite::RecoveryUnitOutcome::RateLimited,
            &crate::client::history_recovery::recovery_runner::RecoveryRunnerPolicy::default().unit,
            crate::unix_now_seconds(),
        )
        .unwrap();
    worker.lose_a_day();
    timeout(SETTLE, worker.pass().await).await.unwrap().unwrap();
    timeout(SETTLE, async {
        while !matches!(
            recv_or_lagged(&mut events).await,
            Some(MarmotAppEvent::RecoveryStatusChanged { .. })
        ) {}
    })
    .await
    .expect("the group is catching up");

    // Re-subscribe before installing the replacement Welcome so buffered phase-1
    // events cannot satisfy the rejoin announcement check.
    let mut events = worker.runtime.subscribe();
    // A replacement Welcome installs a new copy two hours old. The next debt
    // turn retires what lay before it; the new copy's span is still owed.
    let mut copy = storage.get_group(&worker.group).unwrap();
    copy.join_epoch = EpochId(0);
    copy.local_copy_install_epoch = EpochId(copy.local_copy_install_epoch.0 + 1);
    copy.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(
        crate::unix_now_seconds() - 2 * HOUR,
    ));
    storage.put_group(&copy).unwrap();
    timeout(SETTLE, worker.pass().await).await.unwrap().unwrap();
    // Read before any command: every command's completion publishes too.
    let (mut notices_changed, mut status_changed) = (false, false);
    timeout(SETTLE, async {
        while !(notices_changed && status_changed) {
            if let Some(event) = recv_or_lagged(&mut events).await {
                notices_changed |= matches!(event, MarmotAppEvent::HistoryNoticesChanged { .. });
                status_changed |= matches!(event, MarmotAppEvent::RecoveryStatusChanged { .. });
            }
        }
    })
    .await
    .expect("the rejoin's notice is announced");

    let status = worker
        .runtime
        .account_recovery_status(&worker.label)
        .await
        .unwrap();
    let group_hex = worker.group_hex();
    assert!(
        status.catching_up_group_ids_hex.contains(&group_hex),
        "the group still catches up its new copy's span"
    );
    let rejoins = status
        .notices
        .iter()
        .filter(|notice| notice.group_id_hex.as_deref() == Some(group_hex.as_str()))
        .map(|notice| notice.cause)
        .collect::<Vec<_>>();
    assert_eq!(rejoins, [crate::HistoryNoticeCause::BeforeRejoin]);
    worker.runtime.shutdown_and_close().await.unwrap();
}

mod attachment;

/// Counts the bounded history requests (sweeps) a relay answers; it holds
/// none, so the runner's relay lanes return as fast as the relay replies.
#[derive(Clone, Debug)]
struct CountedSweeps {
    before: u64,
    observed: tokio::sync::watch::Sender<usize>,
}

impl QueryPolicy for CountedSweeps {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        if query
            .until
            .is_some_and(|until| until.as_secs() < self.before)
            && query.ids.is_none()
            && query
                .generic_tags
                .contains_key(&SingleLetterTag::LOWERCASE_H)
        {
            self.observed.send_modify(|count| *count += 1);
        }
        Box::pin(async { QueryPolicyResult::Accept })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_and_downloads_complete_during_recovery() {
    const GROUPS: usize = 12;
    const GAPS: u64 = 8;
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let (observed, mut sweeps) = tokio::sync::watch::channel(0);
    let history = CountedSweeps {
        before: crate::unix_now_seconds(),
        observed,
    };
    let mut relays = Vec::new();
    let mut urls = Vec::new();
    for _ in 0..3 {
        let relay = crate::tests::limited_relay::app_relay_builder()
            .query_policy(history.clone())
            .build();
        relay.run().await.unwrap();
        urls.push(relay.url().await.to_string());
        relays.push(relay);
    }
    let dir = tempfile::tempdir().unwrap();
    let label = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap()
        .label;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let config = crate::MarmotAppConfig::default()
        .with_deployment(crate::MarmotDeployment {
            new_group_media_endpoints: vec![base_url],
            ..crate::MarmotDeployment::neutral()
        })
        .with_allow_loopback_relay_endpoints(true)
        .with_allow_loopback_blob_endpoints(true)
        .with_attachment_acquisition_mode(crate::AttachmentAcquisitionMode::HostManaged);
    let app = MarmotApp::with_relay_and_config(dir.path(), urls[0].clone(), config);
    let mut client = app.client(&label).await.unwrap();
    let mut create = async |name: String, relay: &String| {
        let group = client
            .create_group_with_options(
                &name,
                &[],
                AppCreateGroupOptions {
                    relays: Some(vec![relay.clone()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let route = app
            .group(&label, &hex::encode(&group))
            .unwrap()
            .unwrap()
            .nostr_routing
            .nostr_group_id_hex;
        let route =
            TransportReconciliationRoute::Group(hex::decode(route).unwrap().try_into().unwrap());
        (group, route)
    };
    let (healthy, _) = create("healthy".into(), &urls[0]).await;
    let mut owing = Vec::with_capacity(GROUPS);
    for (index, relay) in urls.iter().cycle().take(GROUPS).enumerate() {
        owing.push(create(format!("owing {index}"), relay).await.1);
    }
    let attachment = attachment::prepare(&client, &healthy, listener);
    drop(client);

    // Stagger the missing hours so the runner cannot serve the whole relay
    // in one query. Only pre-startup history requests count as sweeps.
    let now = crate::unix_now_seconds();
    let storage = app.account_storage(&label).unwrap();
    for (index, (route, relay)) in owing.iter().zip(urls.iter().cycle()).enumerate() {
        let relay = transport_nostr::canonical_relay(relay);
        let floor = now - (2 * GAPS * HOUR + index as u64 * 60);
        let storage = storage.app_storage();
        storage
            .widen_recovery_coverage_goals(
                std::slice::from_ref(route),
                floor,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
        let slices: Vec<_> = (0..GAPS)
            .map(|i| storage_sqlite::RecoveryCoverageSlice {
                route,
                relay: &relay,
                since_seconds: floor + (2 * i + 1) * HOUR,
                until_seconds: if i + 1 == GAPS {
                    now
                } else {
                    floor + (2 * i + 2) * HOUR
                },
                proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
            })
            .collect();
        storage.record_recovery_coverage(&slices, now).unwrap();
    }
    drop(storage);

    let app = app.with_unvouched_relay_replies_for_test();
    let runtime = super::super::super::MarmotAppRuntime::new(app.clone());
    let _credits = runtime
        .shared_services()
        .use_private_recovery_credit_pool_for_test();
    runtime.reconcile_accounts().await.unwrap();
    timeout(SETTLE, sweeps.wait_for(|count| *count >= 3))
        .await
        .expect("group sweeps started after reopening the account")
        .unwrap();

    let send = timeout(Duration::from_secs(5), async {
        let accepted = runtime
            .submit_text(
                &label,
                &healthy,
                "while recovery sweeps".into(),
                "storm".into(),
            )
            .await
            .unwrap();
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        loop {
            if let Some(crate::LocalSendStatus::Completed(summary)) = runtime
                .local_send_status(&label, &healthy, "storm")
                .unwrap()
            {
                assert_eq!(
                    summary.accept_disposition,
                    cgka_traits::SendAcceptDisposition::Published
                );
                assert_eq!(summary.message_ids, [accepted.message_id_hex]);
                break;
            }
            tick.tick().await;
        }
    })
    .await;
    let download = timeout(
        Duration::from_secs(5),
        attachment.download(&runtime, &label, &healthy),
    )
    .await;
    sweeps.borrow_and_update();
    let next_sweep = timeout(SETTLE, sweeps.changed()).await;
    runtime.shutdown_and_close().await.unwrap();
    send.expect("healthy-group send stalled during recovery");
    download.expect("explicit download stalled during recovery");
    next_sweep
        .expect("group sweeps continued after foreground work")
        .unwrap();
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_download_returns_bytes_before_an_unrelated_chat_hydrates() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::default()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec![base_url],
                ..crate::MarmotDeployment::neutral()
            })
            .with_dev_startup_hydration_batch_delay_ms(30_000)
            .with_allow_loopback_blob_endpoints(true)
            .with_attachment_acquisition_mode(crate::AttachmentAcquisitionMode::HostManaged),
    )
    .with_test_relay_client(relay.clone());
    let mut setup = app.client("alice").await.unwrap();
    let chat = setup
        .create_group("photo", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    setup
        .create_group("unrelated", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let photo = attachment::prepare(&setup, &chat, listener);
    drop(setup);
    relay.block_next_subscribe();

    let runtime = crate::MarmotAppRuntime::new(app);
    runtime.reconcile_accounts().await.unwrap();
    let acquired = timeout(Duration::from_secs(5), async {
        photo.download(&runtime, "alice", &chat).await;
        runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap()
    })
    .await;
    relay.release_subscribe();
    runtime.shutdown_and_close().await.unwrap();
    assert!(acquired.expect("explicit download waited for relay activation") > 0);
}

/// `serve_runner_turn` leaves `maintenance_due_dirty` untouched on
/// `Bookkeeping`, `Begin`, and unchanged `Debt` turns (which write only runner
/// ledger tables), while marking `maintenance_due_dirty = true` on `Admit`
/// turns and on `Debt` turns that mutate recovery obligations or copies
/// (mdk#5328).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_runner_turn_dirties_maintenance_due_only_on_admit_or_obligation_change() {
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let canonical_url = transport_nostr::canonical_relay(&url);
    let clock = crate::ManualSessionClock::from_system_now();
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let config = crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config)
        .with_unvouched_relay_replies_for_test()
        .with_session_clock_for_test(clock.clone());
    let mut client = app.client(&account.label).await.unwrap();
    let group = client
        .create_group_with_options(
            "runner-maintenance-due",
            &[],
            AppCreateGroupOptions {
                relays: Some(vec![url]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    client.sync().await.unwrap();
    let route = client
        .recovery_runner_routes()
        .into_iter()
        .find(|entry| entry.group_id.as_deref() == Some(group.as_slice()))
        .expect("group route")
        .route;
    let account_storage = app.account_storage(&account.label).unwrap();
    let ledger = account_storage.app_storage();
    let (events, _rx) = RuntimeEventSender::channel(16);
    let (mut runner, mut turns) = client.build_recovery_runner_for_test().await;

    async fn drive_pass(
        runner: &mut crate::client::history_recovery::recovery_runner::RecoveryRunner<
            crate::client::history_recovery::recovery_runner::host::AccountRunnerHost,
        >,
        turns: &mut tokio::sync::mpsc::Receiver<RunnerTurn>,
        client: &mut AppClient,
        events: &RuntimeEventSender,
        account_id_hex: &str,
        account_label: &str,
        mut on_turn: impl FnMut(RunnerTurnKind, bool),
    ) -> crate::client::history_recovery::recovery_runner::PassReport {
        let pass = runner.run_pass(Duration::from_secs(10));
        tokio::pin!(pass);
        loop {
            tokio::select! {
                biased;
                report = &mut pass => break report,
                Some(turn) = turns.recv() => {
                    let kind = turn.kind();
                    let mut dirty = false;
                    serve_runner_turn(
                        turn,
                        client,
                        events,
                        account_id_hex,
                        account_label,
                        &mut dirty,
                    )
                    .await;
                    on_turn(kind, dirty);
                }
            }
        }
    }

    // Settle initial first-copy bookkeeping before asserting steady-state turns.
    let _ = drive_pass(
        &mut runner,
        &mut turns,
        &mut client,
        &events,
        &account.account_id_hex,
        &account.label,
        |_, _| {},
    )
    .await;

    // 1. Empty-window sweep exercises `Debt`, `Begin`, and `Bookkeeping` turns
    //    without touching session maintenance inputs: none may dirty
    //    `maintenance_due_dirty`.
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            clock.wall_secs().saturating_sub(HOUR),
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let mut seen = Vec::new();
    let report = drive_pass(
        &mut runner,
        &mut turns,
        &mut client,
        &events,
        &account.account_id_hex,
        &account.label,
        |kind, dirty| {
            assert!(
                !dirty,
                "ledger-only {kind:?} turn must not dirty maintenance_due_dirty"
            );
            seen.push(kind);
        },
    )
    .await;
    assert!(
        report.quanta >= 1,
        "pass must run at least one sweep quantum"
    );
    assert!(seen.contains(&RunnerTurnKind::Debt));
    assert!(seen.contains(&RunnerTurnKind::Begin));
    assert!(seen.contains(&RunnerTurnKind::Bookkeeping));
    assert!(!seen.contains(&RunnerTurnKind::Admit));

    // 2. Sweeping a window carrying an unseen event stages (`Bookkeeping`: clean)
    //    and admits (`Admit`: dirties `maintenance_due_dirty`).
    client.send(&group, b"hello").await.unwrap();
    // Forget the locally-recorded seen id in both SQLite and `client`'s
    // in-memory receipt index so the sweep stages, admits, re-persists
    // `seen_events`, and settles the staged row without holding the group.
    ledger
        .execute_batch_for_test("DELETE FROM seen_events;")
        .unwrap();
    client.state.seen_events.clear();
    client.seen_events_index = std::iter::empty::<String>().collect();
    client.pending_seen_event_count = 0;
    clock.advance_secs(5);
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            clock.wall_secs().saturating_sub(60),
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let mut saw_admit = false;
    let _ = drive_pass(
        &mut runner,
        &mut turns,
        &mut client,
        &events,
        &account.account_id_hex,
        &account.label,
        |kind, dirty| match kind {
            RunnerTurnKind::Admit => {
                assert!(dirty, "Admit turn must dirty maintenance_due_dirty");
                saw_admit = true;
            }
            RunnerTurnKind::Bookkeeping | RunnerTurnKind::Begin | RunnerTurnKind::Debt => {
                assert!(
                    !dirty,
                    "non-Admit {kind:?} turn without notice/copy mutation must stay clean"
                );
            }
        },
    )
    .await;
    assert!(
        saw_admit,
        "sweep of published message must execute an Admit turn"
    );
    assert_eq!(
        ledger.staged_recovery_total().unwrap().events,
        0,
        "admitted event must settle out of staging cleanly"
    );

    // 3. A `Debt` turn that parks an epoch gap in `account_recovery_epoch_gaps`
    //    bumps `recovery_notice_write_count` and dirties `maintenance_due_dirty`.
    let epoch = account_storage.get_group(&group).unwrap().epoch.0;
    let visit_until = clock.wall_secs();
    ledger
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &route,
                relay: &canonical_url,
                since_seconds: 0,
                until_seconds: visit_until,
                proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
            }],
            visit_until,
        )
        .unwrap();
    ledger
        .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group.as_slice()),
            stalled_epoch: epoch,
        }])
        .unwrap();
    let break_after =
        crate::client::history_recovery::recovery_runner::RecoveryRunnerPolicy::default()
            .unit
            .break_after_no_progress;
    ledger
        .execute_batch_for_test(&format!(
            "UPDATE account_recovery_epoch_gaps
             SET in_progress = 1, visits = {break_after}, visit_until_seconds = {visit_until},
                 next_retry_at_seconds = 0, exhausted = 0, parked_at_ms = NULL;"
        ))
        .unwrap();
    let mut debt_dirtied = false;
    let _ = drive_pass(
        &mut runner,
        &mut turns,
        &mut client,
        &events,
        &account.account_id_hex,
        &account.label,
        |kind, dirty| {
            if kind == RunnerTurnKind::Debt && dirty {
                debt_dirtied = true;
            }
        },
    )
    .await;
    assert!(
        debt_dirtied,
        "Debt turn parking an epoch gap must dirty maintenance_due_dirty"
    );
    assert!(
        !ledger.recovery_given_up_epoch_gaps().unwrap().is_empty(),
        "epoch gap must be parked after final visit settles"
    );
}

/// A `Debt` turn on a managed worker can queue an epoch-gap handoff without
/// writing a recovery notice, leaving `maintenance_due_dirty` clean when
/// `serve_runner_turn` finishes. When convergence scheduling then completes
/// that handoff and writes a replacement epoch gap, the client must signal the
/// worker so `adopt_schedule_signals` dirties `maintenance_due_dirty` and the
/// worker recalculates a previously clean maintenance schedule instead of
/// keeping the stale earlier deadline (mdk#5328).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_epoch_handoff_from_debt_turn_signals_maintenance_due_recalculation() {
    use cgka_traits::engine::SendIntent;
    use cgka_traits::ingest::{DeferralLineage, IngestOutcome};
    use cgka_traits::storage::MaintenanceStorage as _;
    use cgka_traits::{
        MaintenanceObligation, MaintenancePhase, MaintenanceTrigger, MessageId, Timestamp,
        TransportDelivery, TransportDeliveryPlane, TransportDeliverySource,
    };
    use transport_nostr_peeler::{KIND_MARMOT_GROUP_MESSAGE, NostrTransportEvent};

    fn delivery_for(
        client: &AppClient,
        event: &NostrTransportEvent,
        plane: TransportDeliveryPlane,
    ) -> TransportDelivery {
        TransportDelivery {
            account_id: client.runtime.session().self_id(),
            group_id_hint: None,
            message: event.to_transport_message().unwrap(),
            received_at: Timestamp(client.wall_now_seconds()),
            source: TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        }
    }

    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_account = home.create_account("alice").unwrap();
    let bob_account = home.create_account("bob").unwrap();
    let clock = crate::ManualSessionClock::from_system_now();
    let config = crate::MarmotAppConfig::white_noise()
        .with_device_groups(false)
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0);
    let app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config)
        .with_test_relay_client(relay.clone())
        .with_session_clock_for_test(clock.clone());
    crate::tests::remember_test_member_inbox(
        &app,
        &bob_account.account_id_hex,
        "wss://relay.example",
    );

    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("deferred-handoff-due", &[&bob_account.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let welcome = relay
        .attempted_events()
        .into_iter()
        .find(|event| {
            event.kind == 1059
                && event.tags.iter().any(|tag| {
                    tag.first().is_some_and(|value| value == "p")
                        && tag.get(1) == Some(&bob_account.account_id_hex)
                })
        })
        .expect("Bob's founding Welcome");
    bob.ingest_received_delivery(delivery_for(
        &bob,
        &welcome,
        TransportDeliveryPlane::AccountInbox,
    ))
    .await
    .unwrap();
    bob.sync().await.unwrap();
    bob.accept_group_invite(&group).unwrap();
    // Settle initial account maintenance (such as relay-list replication) so
    // only our synthetic Retry obligation and epoch-gap hold drive `try_maintenance_due`.
    alice.run_due_maintenance().await.unwrap();

    // Managed-worker mode: reopen Alice via `local_client_with_relay_plane`
    // (the exact constructor used by account workers, leaving `RunnerSeat::Absent`)
    // so her `Debt` turn queues the handoff without running `check_direct_epoch_handoffs`.
    drop(alice);
    let mut alice = app
        .local_client_with_relay_plane("alice", &app.inner.relay_plane, None)
        .await
        .unwrap();
    alice.prepare_transport().await.unwrap();
    assert!(
        !alice.has_in_place_recovery_runner(),
        "test must exercise the managed-worker path without an in-place runner"
    );

    let account_storage = app.account_storage("alice").unwrap();
    let ledger = account_storage.app_storage();
    let canonical_relay = transport_nostr::canonical_relay("wss://relay.example");
    let route = alice
        .recovery_runner_routes()
        .into_iter()
        .find(|entry| entry.group_id.as_deref() == Some(group.as_slice()))
        .expect("group route")
        .route;
    let now_wall = alice.wall_now_seconds();
    for covered in [&route, &TransportReconciliationRoute::Inbox] {
        ledger
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: covered,
                    relay: &canonical_relay,
                    since_seconds: 0,
                    until_seconds: now_wall,
                    proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                }],
                now_wall,
            )
            .unwrap();
    }

    let (events, _rx) = RuntimeEventSender::channel(16);
    let (mut runner, mut turns) = alice.build_recovery_runner_for_test().await;

    async fn run_one_step(
        runner: &mut crate::client::history_recovery::recovery_runner::RecoveryRunner<
            crate::client::history_recovery::recovery_runner::host::AccountRunnerHost,
        >,
        turns: &mut tokio::sync::mpsc::Receiver<RunnerTurn>,
        client: &mut AppClient,
        events: &RuntimeEventSender,
        account_id_hex: &str,
        account_label: &str,
        maintenance_due_dirty: &mut bool,
    ) -> Vec<RunnerTurnKind> {
        let mut kinds = Vec::new();
        let step = runner.step();
        tokio::pin!(step);
        loop {
            tokio::select! {
                biased;
                _ = &mut step => break kinds,
                Some(turn) = turns.recv() => {
                    kinds.push(turn.kind());
                    serve_runner_turn(
                        turn,
                        client,
                        events,
                        account_id_hex,
                        account_label,
                        maintenance_due_dirty,
                    )
                    .await;
                }
            }
        }
    }

    // Warm up initial first-copy settlement so the later `Debt` turn writes
    // nothing to `account_recovery_copies`.
    let mut warmup_dirty = false;
    let _ = run_one_step(
        &mut runner,
        &mut turns,
        &mut alice,
        &events,
        &alice_account.account_id_hex,
        &alice_account.label,
        &mut warmup_dirty,
    )
    .await;

    // Bob advances twice (commit1: old -> old+1, commit2: old+1 -> old+2) and
    // speaks at old+2. Alice retains those old+2 messages while at `old_epoch`,
    // then advances partially to `old_epoch + 1` via `commit1`.
    let old_epoch = alice.runtime.group_record(&group).unwrap().epoch.0;
    let c1_cursor = relay.attempted_events().len();
    bob.runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    let commit1 = relay
        .attempted_events()
        .into_iter()
        .skip(c1_cursor)
        .find(|event| event.kind == KIND_MARMOT_GROUP_MESSAGE)
        .expect("Bob's commit1");

    bob.runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    let msg_cursor = relay.attempted_events().len();
    let threshold = alice.history_recovery.test_state().epoch_stall.threshold();
    for index in 0..threshold {
        bob.send(&group, format!("deferred-{index}").as_bytes())
            .await
            .unwrap();
    }
    for event in relay
        .attempted_events()
        .into_iter()
        .skip(msg_cursor)
        .filter(|event| event.kind == KIND_MARMOT_GROUP_MESSAGE)
    {
        let delivery = delivery_for(&alice, &event, TransportDeliveryPlane::Group);
        assert!(matches!(
            alice
                .runtime
                .ingest_delivery(&delivery)
                .await
                .unwrap()
                .outcome,
            IngestOutcome::TransportDeferred { .. }
        ));
    }
    let evidence = alice
        .runtime
        .deferred_stall_evidence(&group, threshold)
        .unwrap();
    assert_eq!(evidence.rows.len(), threshold);
    assert_eq!(evidence.lineage, DeferralLineage::Uncontested);

    let commit1_delivery = delivery_for(&alice, &commit1, TransportDeliveryPlane::Group);
    let _ = alice
        .runtime
        .ingest_delivery(&commit1_delivery)
        .await
        .unwrap();
    alice.runtime.advance_convergence(&group).await.unwrap();
    while alice.runtime.deferred_peel_cutoff_delay_ms(&group).unwrap() == Some(0) {
        alice.runtime.advance_convergence(&group).await.unwrap();
    }
    let advanced_epoch = alice.runtime.group_record(&group).unwrap().epoch.0;
    assert_eq!(advanced_epoch, old_epoch + 1);
    assert_eq!(
        alice
            .runtime
            .deferred_stall_evidence_since(&group, EpochId(old_epoch), threshold)
            .unwrap()
            .rows
            .len(),
        threshold,
        "deferred old+2 rows must remain retained after peeling at advanced_epoch"
    );

    // Settle baseline startup maintenance checks (component migration,
    // KeyPackage lifecycle) so only the obligation we add below drives
    // `retry_while_owed`.
    alice.run_due_maintenance().await.unwrap();
    assert!(
        !alice.try_maintenance_due().unwrap().retry_while_owed,
        "baseline maintenance must be quiescent before inserting the self-update obligation"
    );

    // Seed the superseded epoch gap at `old_epoch` with a future retry so the
    // `Debt` turn queues the handoff without running an epoch-gap visit or
    // writing to `account_recovery_epoch_gaps`. Because `old_epoch < advanced_epoch`,
    // `epoch_gap_hold_ends()` does NOT hold the group yet.
    ledger
        .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group.as_slice()),
            stalled_epoch: old_epoch,
        }])
        .unwrap();
    ledger
        .execute_batch_for_test(&format!(
            "UPDATE account_recovery_epoch_gaps SET next_retry_at_seconds = {};",
            now_wall + HOUR
        ))
        .unwrap();

    // Persist an open `Retry`-phase self-update obligation on `group`. Without
    // a matching-epoch gap hold, `try_maintenance_due()` marks maintenance owed
    // every 15 s (`retry_while_owed == true`).
    account_storage
        .put_maintenance_obligation(&MaintenanceObligation {
            id: MessageId::new([0x5a_u8; 32]),
            group_id: group.clone(),
            trigger: MaintenanceTrigger::Periodic,
            phase: MaintenancePhase::Retry,
            created_at: Timestamp(now_wall),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: None,
            sampled_jitter_ms: 0,
            not_before: None,
            attempt_count: 1,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();

    alice.maintenance_due_dirty_from_client = false;
    let _ = alice.take_pending_convergence_groups();
    assert!(
        alice.epoch_gap_hold_ends().unwrap().held.is_empty(),
        "superseded old_epoch gap must not hold maintenance at advanced_epoch"
    );

    // Establish a previously clean maintenance schedule aiming at the earlier
    // 15 s retry deadline.
    let now_instant = TokioInstant::now();
    let maintenance_last_run = Some(MaintenanceRun {
        wall: now_wall,
        at: now_instant,
    });
    let due_before = alice.try_maintenance_due().unwrap();
    assert!(
        due_before.retry_while_owed,
        "unheld Retry obligation must make maintenance owed at the earlier 15 s deadline"
    );
    let plan_before = maintenance_plan(due_before, maintenance_last_run, now_wall, now_instant);
    let mut sched = schedule::Schedule::opened();
    sched.ran(schedule::Job::SessionMaintenance, false, now_instant);
    sched.reschedule(
        schedule::Job::SessionMaintenance,
        plan_before.at,
        plan_before.wall,
    );
    let before_next_at = sched
        .next_for_job_at(schedule::Job::SessionMaintenance, now_instant, now_wall)
        .expect("initial clean schedule must arm SessionMaintenance");
    let mut maintenance_due_dirty = false;

    // 1. Run a `Debt` turn through `serve_runner_turn`: it queues the epoch-gap
    //    handoff without writing a notice, leaving `maintenance_due_dirty` clean.
    let kinds = run_one_step(
        &mut runner,
        &mut turns,
        &mut alice,
        &events,
        &alice_account.account_id_hex,
        &alice_account.label,
        &mut maintenance_due_dirty,
    )
    .await;
    assert!(
        kinds.contains(&RunnerTurnKind::Debt),
        "runner step must execute a Debt turn"
    );
    assert!(
        !maintenance_due_dirty,
        "Debt turn that only queues a handoff without writing a notice leaves maintenance_due_dirty clean"
    );
    assert!(
        alice
            .history_recovery
            .test_state()
            .pending_epoch_handoffs
            .contains_key(&group),
        "Debt turn must queue the deferred epoch-gap handoff"
    );

    // 2. Convergence scheduling finishes the handoff, writes the replacement
    //    epoch gap at `advanced_epoch`, and signals `maintenance_due_dirty_from_client`.
    let mut scheduled_convergence = ScheduledConvergence::new(Duration::ZERO);
    schedule_pending_convergence_groups(&mut scheduled_convergence, &mut alice);
    assert!(
        !alice
            .history_recovery
            .test_state()
            .pending_epoch_handoffs
            .contains_key(&group),
        "convergence scheduling must finish the queued epoch-gap handoff"
    );
    let replacement = ledger
        .recovery_epoch_gap(group.as_slice())
        .unwrap()
        .expect("replacement epoch gap must be written");
    assert_eq!(
        replacement.stalled_epoch, advanced_epoch,
        "replacement gap must be armed at advanced_epoch"
    );
    assert!(
        alice.maintenance_due_dirty_from_client,
        "writing the replacement gap must signal the worker via maintenance_due_dirty_from_client"
    );

    // 3. `adopt_schedule_signals` turns the previously clean schedule dirty,
    //    and recalculating `try_maintenance_due` replaces the stale earlier
    //    15 s deadline with the held deadline.
    adopt_schedule_signals(
        &mut sched,
        &mut alice,
        &mut maintenance_due_dirty,
        now_instant,
    );
    assert!(
        maintenance_due_dirty,
        "adopt_schedule_signals must dirty the previously clean maintenance schedule"
    );
    assert!(!alice.maintenance_due_dirty_from_client);

    let held_after = alice.epoch_gap_hold_ends().unwrap().held;
    assert!(
        held_after.iter().any(|(gid, _)| gid == &group),
        "replacement gap at advanced_epoch must now hold the group's self-update"
    );
    let due_after = alice.try_maintenance_due().unwrap();
    assert!(
        !due_after.retry_while_owed,
        "held Retry obligation must no longer retry every 15 s"
    );
    let plan_after = maintenance_plan(due_after, maintenance_last_run, now_wall, now_instant);
    sched.reschedule(
        schedule::Job::SessionMaintenance,
        plan_after.at,
        plan_after.wall,
    );
    let after_next_at = sched
        .next_for_job_at(schedule::Job::SessionMaintenance, now_instant, now_wall)
        .expect("recalculated schedule must arm SessionMaintenance");
    assert!(
        after_next_at > before_next_at,
        "recalculated schedule must move off the stale earlier deadline ({after_next_at:?} vs {before_next_at:?})"
    );
    assert!(
        plan_after
            .wall
            .is_some_and(|wall| wall > now_wall + schedule::RETRY_WHILE_OWED.as_secs()),
        "recalculated wall deadline must move past the 15 s retry window ({:?} vs now={now_wall})",
        plan_after.wall
    );
}

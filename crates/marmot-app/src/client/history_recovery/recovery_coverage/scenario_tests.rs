//! The coverage ledger driven through the real client seams: native
//! admission, loss import and receipt release. Its fixture is the caught-up
//! account other coverage and recovery runner tests open.
use std::sync::Arc;
use std::time::Duration;

use storage_sqlite::{
    CopyFloorReason, SqliteAccountStorage, SqliteAppStorage,
    TRANSPORT_RECONCILIATION_RETENTION_SECS, TransportReconciliationRoute,
};

use crate::client::AppClient;
use crate::client::history_recovery::recovery_runner::LiveTailRead;
use crate::tests::{ScriptedPushRelayClient, client_on_app_relay_plane};
use crate::unix_now_seconds;

pub(super) const RELAY: &str = "wss://relay.example";

/// When the one stored event the fixture relay returns before each EOSE was
/// created. It is older than every window the fixture asks for, which no
/// real relay returns; it only makes each count prove its REQ's whole window,
/// so scenarios can watch that proof come and go.
pub(super) const STORED_AT: u64 = 1;

/// The ledger's spelling of the fixture relay.
pub(in crate::client) fn relay() -> String {
    transport_nostr::canonical_relay(RELAY)
}

pub(in crate::client) struct Fixture {
    pub(in crate::client::history_recovery) _dir: tempfile::TempDir,
    pub(in crate::client::history_recovery) relay: Arc<ScriptedPushRelayClient>,
    pub(in crate::client) client: AppClient,
    pub(in crate::client) storage: SqliteAccountStorage,
    pub(in crate::client::history_recovery) group: cgka_traits::GroupId,
}

/// One account with one group and a checkpointed cursor whose live
/// subscriptions have reached native boundary admission: the normal
/// caught-up input state. Runner-owned cursor permission can precede counts,
/// so it alone does not settle this fixture.
pub(in crate::client) async fn fixture() -> Fixture {
    fixture_with_stored(Some(STORED_AT)).await
}

/// [`fixture`], with the relay returning one stored event created at
/// `stored` before each EOSE, or none.
pub(super) async fn fixture_with_stored(stored: Option<u64>) -> Fixture {
    fixture_on(vec![RELAY.into()], stored, None).await
}

pub(in crate::client::history_recovery) async fn fixture_on(
    relays: Vec<String>,
    stored: Option<u64>,
    lookback: Option<Duration>,
) -> Fixture {
    fixture_on_config(
        relays,
        stored,
        lookback,
        crate::MarmotAppConfig::white_noise(),
        None,
    )
    .await
}

pub(in crate::client::history_recovery) async fn fixture_on_with_clock(
    relays: Vec<String>,
    stored: Option<u64>,
    lookback: Option<Duration>,
    clock: crate::ManualSessionClock,
) -> Fixture {
    fixture_on_config(
        relays,
        stored,
        lookback,
        crate::MarmotAppConfig::white_noise(),
        Some(clock),
    )
    .await
}

pub(super) fn scripted_app(
    relays: Vec<String>,
    config: crate::MarmotAppConfig,
    lookback: Option<Duration>,
) -> (
    tempfile::TempDir,
    Arc<ScriptedPushRelayClient>,
    crate::MarmotApp,
) {
    let dir = tempfile::tempdir().unwrap();
    crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut app = crate::MarmotApp::with_relays_and_config(dir.path(), relays, config)
        .with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane =
        transport_nostr::MarmotRelayPlane::new_with_directory_fetcher_for_test(
            lookback,
            relay.clone(),
            relay.clone(),
            app.inner.config.allow_loopback_relay_endpoints,
        );
    (dir, relay, app)
}

pub(super) fn set_recent_cursor(app: &crate::MarmotApp) {
    let mut state = app.load_state("alice").unwrap();
    state.last_transport_timestamp = Some(app.wall_now_seconds().saturating_sub(60));
    app.save_state(&state).unwrap();
}

async fn fixture_on_config(
    relays: Vec<String>,
    stored: Option<u64>,
    lookback: Option<Duration>,
    config: crate::MarmotAppConfig,
    clock: Option<crate::ManualSessionClock>,
) -> Fixture {
    let endpoints = relays.clone();
    let (dir, relay, mut app) = scripted_app(relays, config, lookback);
    if let Some(clock) = clock {
        app = app.with_session_clock_for_test(clock);
    }
    *relay.stored_before_eose.lock().unwrap() = stored;
    set_recent_cursor(&app);
    relay
        .connect_relays(&endpoints.iter().map(String::as_str).collect::<Vec<_>>())
        .await;
    let mut client = client_on_app_relay_plane(&app, "alice").await;
    let group = client
        .create_group("coverage ledger", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    await_admission(&mut client, false)
        .await
        .expect("the scripted native windows reach owner admission");
    release_held_live_frames(&client).await;
    let storage = app.account_storage("alice").unwrap();
    Fixture {
        _dir: dir,
        relay,
        client,
        storage,
        group,
    }
}

/// The runner's answer for an account with nothing owed behind its live
/// window: every group the live counts hold is released with no fence, as
/// the runner's fence turn does, and the boundaries that frees are recorded,
/// as its next read of the live tails does. A counted live REQ is held until
/// then.
pub(in crate::client::history_recovery) async fn release_held_live_frames(client: &AppClient) {
    let read = client.recovery_runner_live_counts().await;
    if read.held.is_empty() {
        return;
    }
    client.fence_live_frames(read.ticket, &[]).await;
    let storage = client.app.account_storage(&client.state.label).unwrap();
    client.record_native_coverage(&storage.app_storage()).await;
}

/// A second connection to the account's database, only to inject write
/// faults or set up durable state no seam writes.
pub(in crate::client::history_recovery) fn fault_connection(
    client: &AppClient,
) -> rusqlite::Connection {
    let app = &client.app;
    let label = &client.state.label;
    let path = app.account_storage_path(label);
    let keys = app.account_home().load_signing_keys(label).unwrap();
    let key = app
        .sqlcipher_key(label, &keys, &path, crate::SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let connection = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
}

/// Drop every route's coverage goal. Native replay gives each route a goal
/// from its REQ window as soon as the fixture's subscriptions are admitted;
/// a test of the first goal some other seam writes starts from none, as an
/// account opened from before the ledger did.
pub(in crate::client::history_recovery) fn clear_coverage_goals(client: &AppClient) {
    fault_connection(client)
        .execute("DELETE FROM account_recovery_coverage_goals", [])
        .unwrap();
}

/// Start the account's REQs again, as a reconnect does, wait until the new
/// generation's boundaries are admitted, and answer as the runner does with
/// nothing owed ([`release_held_live_frames`]).
pub(super) async fn reactivate(fixture: &mut Fixture) {
    reactivate_client(&mut fixture.client).await;
    release_held_live_frames(&fixture.client).await;
}

pub(in crate::client::history_recovery) async fn reactivate_client(client: &mut AppClient) {
    client.prepare_transport().await.unwrap();
    await_admission(client, false)
        .await
        .expect("the new generation reaches owner admission");
}

pub(super) fn await_admission(
    client: &mut AppClient,
    require_source: bool,
) -> impl Future<Output = Result<(), tokio::time::error::Elapsed>> {
    crate::client::boxed(move || {
        tokio::time::timeout(Duration::from_secs(5), async move {
            loop {
                client.synchronize_native_replay().await.unwrap();
                let observation = client.adapter.replay_admission().await;
                if client
                    .recovery_owner
                    .native_replay_authorizes(observation.generation())
                    && (!require_source || observation.sources().next().is_some())
                    && observation
                        .sources()
                        .all(|source| source.endpoints().all(|endpoint| endpoint.admitted()))
                {
                    break;
                }
                drop(observation);
                tokio::task::yield_now().await;
            }
        })
    })
}

pub(in crate::client) fn routes(client: &AppClient) -> Vec<TransportReconciliationRoute> {
    client
        .current_coverage_routes()
        .into_iter()
        .map(|current| current.route)
        .collect()
}

/// Whether `route` owes anything on the fixture relay at `now`, as debt that
/// drives work reads it: the ledger's debt short of the live tail.
pub(super) async fn owed(
    fixture: &Fixture,
    route: &TransportReconciliationRoute,
    now: u64,
) -> bool {
    let app = fixture.storage.app_storage();
    let tails = fixture.client.live_tails(&app, now).await;
    !app.recovery_coverage_debt(route, &[relay()], tails.owed_until(route, &relay(), now))
        .unwrap()
        .is_empty()
}

pub(super) fn group_route(
    routes: impl IntoIterator<Item = TransportReconciliationRoute>,
) -> TransportReconciliationRoute {
    routes
        .into_iter()
        .find(|route| matches!(route, TransportReconciliationRoute::Group(_)))
        .expect("the group's route")
}

/// A receipt for `event_id` on `group_route`, sent at `sent`, whose stored
/// message can be released for replay.
pub(super) fn receipt(
    fixture: &Fixture,
    app: &SqliteAppStorage,
    group_route: &TransportReconciliationRoute,
    event_id: [u8; 32],
    sent: u64,
) -> cgka_traits::MessageRecord {
    use cgka_traits::storage::MessageStorage;
    let item = storage_sqlite::TransportReconciliationItem {
        event_id,
        created_at: sent,
    };
    app.record_reconciliation_items(std::iter::once((group_route, &item)))
        .unwrap();
    let record = cgka_traits::MessageRecord {
        id: cgka_traits::MessageId::new(item.event_id.to_vec()),
        group_id: fixture.group.clone(),
        epoch: cgka_traits::EpochId(0),
        state: cgka_traits::MessageState::PeelDeferred,
        payload: Vec::new(),
        deferred_peel: None,
    };
    fixture.storage.put_message(&record).unwrap();
    record
}

/// Release a new [`receipt`] for replay.
pub(super) fn release_receipt(
    fixture: &Fixture,
    app: &SqliteAppStorage,
    group_route: &TransportReconciliationRoute,
    event_id: [u8; 32],
    sent: u64,
) {
    use cgka_traits::storage::MessageStorage;
    let record = receipt(fixture, app, group_route, event_id, sent);
    fixture.storage.release_message_for_replay(&record).unwrap();
}

fn notify_loss(fixture: &Fixture, app: &SqliteAppStorage, floor: Option<u64>) {
    app.record_account_recovery_loss_bounded(
        "alice",
        storage_sqlite::RecoveryLossCause::NotificationConsumer,
        7,
        0,
        unix_now_seconds(),
        floor,
    )
    .unwrap();
    fixture.client.synchronize_recovery_loss(app).unwrap();
}

/// Queue loss whose drops named their routes un-covers only those routes,
/// from their own bounds: the inbox, where nothing was dropped, stays covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routed_queue_loss_uncovers_only_its_routes() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let routes = routes(&fixture.client);
    let group = group_route(routes.iter().cloned());
    let floor = unix_now_seconds().saturating_sub(30);
    app.record_account_recovery_loss_routed(
        "alice",
        storage_sqlite::RecoveryLossCause::Queue,
        41,
        3,
        unix_now_seconds(),
        Some(floor),
        Some(&[(group.clone(), floor)]),
    )
    .unwrap();
    fixture.client.synchronize_recovery_loss(&app).unwrap();
    let now = unix_now_seconds();
    for route in &routes {
        assert_eq!(
            owed(&fixture, route, now).await,
            *route == group,
            "only the group lost deliveries"
        );
    }
}

/// A restored generation's new drops arrive under a fresh token, so they
/// import as new loss and cost coverage: first the route they name, then
/// every route once a drop names none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_generations_new_loss_uncovers_its_routes() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let routes = routes(&fixture.client);
    let group = group_route(routes.iter().cloned());
    let inbox = TransportReconciliationRoute::Inbox;
    assert!(routes.contains(&inbox));
    let floor = unix_now_seconds().saturating_sub(30);
    let lose = |token, count, lost: Option<&[(TransportReconciliationRoute, u64)]>| {
        app.record_account_recovery_loss_routed(
            "alice",
            storage_sqlite::RecoveryLossCause::Queue,
            token,
            count,
            unix_now_seconds(),
            Some(floor),
            lost,
        )
        .unwrap();
        fixture.client.synchronize_recovery_loss(&app).unwrap();
    };
    let owed = async |route: &TransportReconciliationRoute| {
        owed(&fixture, route, unix_now_seconds()).await
    };
    lose(41, 50, Some(&[(group.clone(), floor)]));
    assert!(!owed(&inbox).await);

    // Restored after a restart: the plane counts new drops under a fresh
    // token.
    lose(42, 1, Some(&[(inbox.clone(), floor)]));
    assert!(owed(&inbox).await, "the restored generation lost the inbox");
    lose(42, 2, None);
    for route in &routes {
        assert!(
            owed(route).await,
            "a drop that named no route costs every route"
        );
    }
}

/// A receipt released while its live REQ stays open is not delivered again
/// by that REQ, so the next observation of the unchanged boundary leaves its
/// second owed, with no loss pending to hold the boundary back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receipt_released_under_a_live_boundary_stays_owed() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    fixture.client.record_native_coverage(&app).await;
    let group_route = group_route(routes(&fixture.client));
    let sent = unix_now_seconds().saturating_sub(60);
    let relays = [relay()];
    assert!(
        app.recovery_coverage_covers(&group_route, &relays, sent - 1, sent + 1)
            .unwrap(),
        "the live boundary covers the event's second"
    );
    release_receipt(&fixture, &app, &group_route, [0xfc; 32], sent);
    fixture.client.record_native_coverage(&app).await;
    assert!(
        !app.recovery_coverage_covers(&group_route, &relays, sent, sent)
            .unwrap(),
        "the released second stays owed"
    );
    assert!(
        app.recovery_coverage_covers(&group_route, &relays, sent - 1, sent - 1)
            .unwrap()
            && app
                .recovery_coverage_covers(&group_route, &relays, sent + 1, sent + 1)
                .unwrap(),
        "the rest of the window stays covered"
    );
}

/// A notification lag charges no delivery count, but it is loss. One whose
/// routes are unknown un-covers every current route from the lag's REQ floor,
/// and each owes from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notification_lag_uncovers_every_route_from_its_floor() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let routes = routes(&fixture.client);
    assert_eq!(routes.len(), 2);
    let floor = unix_now_seconds() - 30;
    for route in &routes {
        assert!(!owed(&fixture, route, unix_now_seconds()).await);
        assert!(
            app.recovery_coverage_covers(route, &[relay()], floor - 1, floor)
                .unwrap()
        );
    }
    notify_loss(&fixture, &app, Some(floor));
    for route in &routes {
        assert!(
            app.recovery_coverage_ranges(route, &relay())
                .unwrap()
                .iter()
                .all(|proved| proved.range.until_seconds < floor),
            "the lag un-covers its routes from the floor"
        );
        assert!(
            app.recovery_coverage_goal(route)
                .unwrap()
                .is_some_and(|goal| goal <= floor)
        );
        assert!(
            app.recovery_coverage_covers(route, &[relay()], floor - 1, floor - 1)
                .unwrap()
        );
        assert!(owed(&fixture, route, unix_now_seconds()).await);
    }
}

/// A notification lag whose REQ floor is unknown un-covers every current
/// route's whole window: nothing it proved survives, and each owes from its
/// standing goal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_lag_with_no_floor_uncovers_every_routes_whole_window() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let routes = routes(&fixture.client);
    for route in &routes {
        assert!(!owed(&fixture, route, unix_now_seconds()).await);
        assert!(
            !app.recovery_coverage_ranges(route, &relay())
                .unwrap()
                .is_empty()
        );
    }
    notify_loss(&fixture, &app, None);
    for route in &routes {
        assert!(
            app.recovery_coverage_ranges(route, &relay())
                .unwrap()
                .is_empty(),
            "an unknown floor un-covers the whole window"
        );
        assert!(owed(&fixture, route, unix_now_seconds()).await);
    }
}

/// A lag on the account's own SDK context carries each route's REQ floor, and
/// the worker records it per route: each route owes from its own floor, so
/// the inbox REQ's wider window no longer drags the group's debt back with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notification_lag_uncovers_each_route_from_its_own_floor() {
    let mut fixture = fixture().await;
    let app = fixture.storage.app_storage();
    for route in routes(&fixture.client) {
        assert!(!owed(&fixture, &route, unix_now_seconds()).await);
    }
    let group = group_route(routes(&fixture.client));
    let TransportReconciliationRoute::Group(group_id) = group else {
        unreachable!()
    };
    let proved = app.recovery_coverage_ranges(&group, &relay()).unwrap();
    let since = proved.iter().map(|p| p.range.since_seconds).min().unwrap();
    let until = proved.iter().map(|p| p.range.until_seconds).max().unwrap();
    assert!(
        since < until
            && app
                .recovery_coverage_covers(&group, &[relay()], since, until)
                .unwrap()
    );
    let account = fixture.client.adapter.account_id().clone();
    fixture
        .client
        .app
        .inner
        .relay_plane
        .simulate_routed_notification_lag_for_test(
            &account,
            1,
            transport_nostr_adapter::NostrNotificationLossBounds {
                floor: transport_nostr_adapter::NostrNotificationLossFloor::Since(since),
                routes: Some(std::collections::BTreeMap::from([
                    (transport_nostr::DeliveryRoute::Inbox, since),
                    (transport_nostr::DeliveryRoute::Group(group_id), until),
                ])),
            },
        );
    let received = tokio::time::timeout(
        Duration::from_secs(5),
        fixture.client.receive_next_delivery(),
    )
    .await
    .expect("the lag reaches the worker")
    .unwrap();
    assert!(matches!(
        received,
        transport_nostr::AccountDeliveryReceive::Overflow(_)
    ));
    assert!(
        app.recovery_coverage_ranges(&TransportReconciliationRoute::Inbox, &relay())
            .unwrap()
            .iter()
            .all(|proved| proved.range.until_seconds < since),
        "the inbox owes from its own floor"
    );
    assert!(
        app.recovery_coverage_covers(&group, &[relay()], since, until - 1)
            .unwrap(),
        "the group keeps what lies below its own floor"
    );
    assert!(
        !app.recovery_coverage_covers(&group, &[relay()], until, until)
            .unwrap(),
        "the group owes from its own floor"
    );
}

/// A group copy's Welcome time starts only its route's standing goal, never
/// below the retained window: loss below it still owes from its own floor,
/// and explicit repair wants the whole window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copys_welcome_time_starts_only_its_standing_goal() {
    use cgka_traits::storage::GroupStorage;
    let mut fixture = fixture().await;
    clear_coverage_goals(&fixture.client);
    let app = fixture.storage.app_storage();
    let now = unix_now_seconds();
    let welcome_at = now - 6 * 60 * 60;
    let mut record = fixture.storage.get_group(&fixture.group).unwrap();
    record.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(welcome_at));
    fixture.storage.put_group(&record).unwrap();
    let current = fixture.client.current_coverage_routes();
    let group_route = current
        .iter()
        .find(|current| current.group_id.as_deref() == Some(fixture.group.as_slice()))
        .expect("the group is subscribed")
        .route
        .clone();
    let welcome_floor = crate::history_floor(welcome_at).0;
    for current in &current {
        let expected = if current.route == group_route {
            welcome_floor
        } else {
            super::retention_floor(now)
        };
        assert_eq!(
            fixture.client.standing_floor(current, now).unwrap(),
            expected
        );
    }
    assert_eq!(
        app.recovery_coverage_goal(&group_route).unwrap(),
        None,
        "nothing wanted the new group's route yet"
    );

    fixture.client.record_open_coverage_goals();
    // The pass reads the clock itself, which may have ticked since `now`.
    let recorded_by = unix_now_seconds();
    assert_eq!(
        app.recovery_coverage_goal(&group_route).unwrap(),
        Some(welcome_floor)
    );
    let inbox_goal = app
        .recovery_coverage_goal(&TransportReconciliationRoute::Inbox)
        .unwrap()
        .expect("the inbox has a standing goal");
    assert!(
        (super::retention_floor(now)..=super::retention_floor(recorded_by)).contains(&inbox_goal)
    );

    // Loss from before the Welcome owes from its own floor.
    let lost_from = welcome_at - 60 * 60;
    notify_loss(&fixture, &app, Some(lost_from));
    assert_eq!(
        app.recovery_coverage_goal(&group_route).unwrap(),
        Some(lost_from)
    );

    // A Welcome older than the window starts nothing below it, and one still
    // ahead of now (the joining clock ran fast) is ignored, even inside the
    // allowance.
    for welcome_at in [
        now - TRANSPORT_RECONCILIATION_RETENTION_SECS - 60 * 60,
        now + 10 * 60,
        now + 60 * 60,
    ] {
        record.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(welcome_at));
        fixture.storage.put_group(&record).unwrap();
        for current in &fixture.client.current_coverage_routes() {
            assert_eq!(
                fixture.client.standing_floor(current, now).unwrap(),
                super::retention_floor(now)
            );
        }
    }
}

/// Runtime startup defers MLS hydration. Its standing goal must still use
/// the persisted Welcome hint, since a later goal cannot narrow it (#2862).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_open_starts_the_goal_at_the_durable_welcome_floor() {
    use cgka_traits::storage::GroupStorage;
    let Fixture {
        client,
        storage,
        group,
        _dir,
        relay: _relay,
    } = fixture_on(vec![RELAY.into()], None, Some(Duration::from_secs(120))).await;
    clear_coverage_goals(&client);
    let app = client.app.clone();
    let route = client
        .current_coverage_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group.as_slice()))
        .unwrap()
        .route;
    let ledger = storage.app_storage();
    assert_eq!(ledger.recovery_coverage_goal(&route).unwrap(), None);
    let welcome_at = unix_now_seconds() - 60 * 60;
    let mut record = storage.get_group(&group).unwrap();
    record.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(welcome_at));
    storage.put_group(&record).unwrap();
    drop(client);

    let reopened = app
        .local_client_with_relay_plane_and_hydration(
            "alice",
            &app.inner.relay_plane,
            None,
            true,
            None,
        )
        .await
        .unwrap();
    let error = crate::AppError::from(reopened.runtime.group_record(&group).unwrap_err());
    assert!(matches!(
        error.as_engine_error(),
        Some(cgka_traits::error::EngineError::GroupNotHydrated(_))
    ));
    assert_eq!(
        ledger.recovery_coverage_goal(&route).unwrap(),
        Some(welcome_at - 15 * 60),
        "deferred startup must not pin the group to the 30-day retention floor"
    );
}

/// `recovery_runner_routes_at` derives `welcome_floor` dynamically from the
/// cached `welcome_created_at` against `now`: founder groups (`None`) always
/// yield `None`, and a future-skewed Welcome (`welcome > now`) yields `None`
/// while `now < welcome` and automatically yields `Some(history_floor(welcome))`
/// once `now >= welcome` without a restart or cache invalidation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_routes_computes_welcome_floor_dynamically_for_future_skewed_welcome() {
    use cgka_traits::storage::GroupStorage;

    let mut fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let now = unix_now_seconds();
    let group_route_for = |client: &AppClient, at: u64| {
        client
            .recovery_runner_routes_at(at)
            .unwrap()
            .into_iter()
            .find(|route| route.group_id.as_deref() == Some(fixture.group.as_slice()))
            .expect("the group is routed")
    };

    // Founder group (`local_copy_welcome_created_at == None`) gets `None`.
    fixture.client.settle_recovery_rejoins(&app, now).unwrap();
    assert_eq!(group_route_for(&fixture.client, now).welcome_floor, None);
    for inbox in fixture
        .client
        .recovery_runner_routes_at(now)
        .unwrap()
        .into_iter()
        .filter(|route| route.route == TransportReconciliationRoute::Inbox)
    {
        assert_eq!(inbox.welcome_floor, None);
    }

    // Future-skewed Welcome (`welcome_at > now`): yields `None` while
    // `now < welcome_at`, and automatically yields `Some(history_floor(welcome_at))`
    // once `now >= welcome_at` using the same cached entry (no restart or re-settle).
    let welcome_at = now + 10 * 60;
    let mut record = fixture.storage.get_group(&fixture.group).unwrap();
    record.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(welcome_at));
    fixture.storage.put_group(&record).unwrap();
    fixture.client.settle_recovery_rejoins(&app, now).unwrap();

    assert_eq!(
        group_route_for(&fixture.client, now).welcome_floor,
        None,
        "future-skewed Welcome must yield None while now < welcome"
    );
    assert_eq!(
        group_route_for(&fixture.client, welcome_at - 1).welcome_floor,
        None,
        "one second before welcome still yields None"
    );
    assert_eq!(
        group_route_for(&fixture.client, welcome_at).welcome_floor,
        Some(crate::history_floor(welcome_at).0),
        "once now >= welcome, welcome_floor activates automatically without restart or cache invalidation"
    );
}

#[derive(Default)]
struct CapturedMessages(std::sync::Mutex<Vec<(String, String)>>);

impl tracing::field::Visit for CapturedMessages {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0
                .lock()
                .unwrap()
                .push((String::new(), format!("{value:?}")));
        }
    }
}

struct RecoveryCoverageTraceRecorder(Arc<std::sync::Mutex<Vec<(String, String)>>>);

impl tracing::Subscriber for RecoveryCoverageTraceRecorder {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == super::TARGET
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut msg = CapturedMessages::default();
        event.record(&mut msg);
        let text = msg
            .0
            .into_inner()
            .unwrap()
            .into_iter()
            .map(|(_, value)| value)
            .collect::<Vec<_>>()
            .join(" ");
        self.0
            .lock()
            .unwrap()
            .push((event.metadata().target().to_owned(), text));
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

#[test]
fn epoch_gap_visit_floor_widens_by_visit_and_clamps_to_goal_and_retention() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let app = storage.app_storage();
    let route = TransportReconciliationRoute::Group([0x44; 32]);
    let day = super::EPOCH_GAP_UNCOVER_LOOKBACK_SECS;
    assert_eq!(day, 86_400);

    let now = 2_000_000_000_u64;
    let retention_floor = now - 30 * day;
    let goal = now - 20 * day;
    widen(&app, &route, goal);

    // Non-multiple of 1_000 ensures `/ 1_000` diverges from `% 1_000` and `* 1_000`.
    let anchor = now - 100;
    let opened_at_ms = anchor * 1_000 + 500;
    let recent = TransportReconciliationRoute::Group([0x45; 32]);
    let recent_goal = now - 6 * 3600;
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&recent),
        recent_goal,
        storage_sqlite::CopyFloorReason::Clamp,
    )
    .unwrap();
    assert_eq!(
        super::epoch_gap_visit_floor(&app, &recent, opened_at_ms, 1, now, retention_floor).unwrap(),
        recent_goal
    );
    let floor = |opened, visit, retention| {
        super::epoch_gap_visit_floor(&app, &route, opened, visit, now, retention).unwrap()
    };
    assert_eq!(floor(opened_at_ms, 0, retention_floor), anchor - day);
    assert_eq!(floor(opened_at_ms, 1, retention_floor), anchor - day);
    assert_eq!(floor(opened_at_ms, 2, retention_floor), anchor - 3 * day);
    assert_eq!(floor(opened_at_ms, 3, retention_floor), anchor - 7 * day);
    assert_eq!(floor(opened_at_ms, 4, retention_floor), goal);

    // Forward clock skew clamps anchor to `now`, and high retention clamps the lookback.
    assert_eq!(floor((now + 10_000) * 1_000, 1, retention_floor), now - day);
    assert_eq!(floor(opened_at_ms, 3, anchor - 5 * day), anchor - 5 * day);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn current_coverage_routes_excludes_required_relays_from_best_effort() {
    let other = "wss://other.example";
    let config =
        crate::MarmotAppConfig::white_noise().with_recovery_operated_relays(vec![RELAY.to_owned()]);
    let fixture = fixture_on_config(
        vec![RELAY.into(), other.into()],
        Some(STORED_AT),
        None,
        config,
        None,
    )
    .await;

    let current = fixture.client.current_coverage_routes();
    let expected_other = transport_nostr::canonical_relay(other);
    for route in &current {
        assert_eq!(route.required, vec![relay()]);
        assert_eq!(route.best_effort, vec![expected_other.clone()]);
    }
    let route_groups = fixture.client.current_route_groups();
    assert_eq!(current.len(), route_groups.len());
    for (route, group_id) in &route_groups {
        assert!(
            current
                .iter()
                .any(|entry| &entry.route == route && &entry.group_id == group_id)
        );
    }
    assert!(
        route_groups
            .iter()
            .any(|(route, gid)| *route == TransportReconciliationRoute::Inbox && gid.is_none())
    );
    assert!(
        route_groups
            .iter()
            .any(|(_, gid)| gid.as_deref() == Some(fixture.group.as_slice()))
    );
}

fn audited_group(
    name: &str,
) -> impl Future<
    Output = (
        tempfile::TempDir,
        crate::MarmotApp,
        AppClient,
        cgka_traits::GroupId,
    ),
> + '_ {
    crate::client::boxed(|| async move {
        let (dir, relay_mock, app) = scripted_app(
            vec![RELAY.into()],
            crate::MarmotAppConfig::white_noise(),
            None,
        );
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();
        *relay_mock.stored_before_eose.lock().unwrap() = Some(STORED_AT);
        relay_mock.connect_relays(&[RELAY]).await;
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let group = client
            .create_group(name, &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        (dir, app, client, group)
    })
}

fn widen(app: &SqliteAppStorage, route: &TransportReconciliationRoute, floor: u64) {
    app.widen_recovery_coverage_goals(std::slice::from_ref(route), floor, CopyFloorReason::Clamp)
        .unwrap();
}

fn uncover(app: &SqliteAppStorage, route: &TransportReconciliationRoute, floor: u64) {
    app.uncover_recovery_coverage(std::slice::from_ref(route), floor, CopyFloorReason::Loss)
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_runner_retention_respects_step_boundary_and_attributes_group_remainders() {
    let (_dir, app, mut client, _group) = audited_group("prune attr").await;
    let ledger = app.account_storage("alice").unwrap().app_storage();
    let group_route = group_route(routes(&client));

    let now = unix_now_seconds();
    let t1 = now + 2 * 60 * 60;
    let floor1 = super::retention_floor(t1);
    widen(&ledger, &group_route, floor1 - 600);
    client.history_recovery.state.runner_pruned_floor = None;
    client.history_recovery.state.runner_prune_clock = t1;
    client.prune_runner_retention(&ledger, t1).unwrap();
    assert_eq!(
        client.history_recovery.state.runner_pruned_floor,
        Some(floor1)
    );

    let rows = crate::client::audit_recovery::recorded_v5_rows(&app, "recovery_runner_changed");
    assert!(
        rows.iter().any(|row| {
            row["event"]["change"] == "remainder_parked"
                && row["event"]["route_kind"] == "group"
                && row["group_ref"].is_string()
        }),
        "expected group remainder_parked with group_ref in {rows:?}"
    );

    // One second short of the 1-hour step contract (`RUNNER_RETENTION_PRUNE_STEP_SECS`): skipped.
    let before_step = t1 + 3_599;
    client.history_recovery.state.runner_prune_clock = before_step;
    client.prune_runner_retention(&ledger, before_step).unwrap();
    assert_eq!(
        client.history_recovery.state.runner_pruned_floor,
        Some(floor1),
        "step - 1 must not advance runner_pruned_floor"
    );

    // Exactly 1 hour later: prunes and advances.
    let at_step = t1 + 3_600;
    client.history_recovery.state.runner_prune_clock = at_step;
    client.prune_runner_retention(&ledger, at_step).unwrap();
    assert_eq!(
        client.history_recovery.state.runner_pruned_floor,
        Some(super::retention_floor(at_step)),
        "exact step boundary must run prune and advance runner_pruned_floor"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_history_proved_parked_until_and_unrecoverable_reflect_ledger_and_group_state() {
    use cgka_traits::storage::GroupStorage;

    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let group_route = group_route(routes(&fixture.client));
    let unknown_gid = [0x9a_u8; 16];
    let now = unix_now_seconds();

    let client = &fixture.client;
    let group = fixture.group.as_slice();
    let proved = async || client.group_history_proved(group, now).await.unwrap();
    assert!(
        !client
            .group_history_proved(&unknown_gid, now)
            .await
            .unwrap()
    );
    assert_eq!(client.group_parked_until(&unknown_gid).unwrap(), None);
    assert!(!client.group_unrecoverable(&unknown_gid));
    assert!(!client.group_unrecoverable(group));

    // Without coverage proof, group_history_proved is false; once covered through `now`, true.
    let goal = now - 600;
    widen(&app, &group_route, goal);
    uncover(&app, &group_route, goal);
    assert!(!proved().await);
    app.record_recovery_coverage(
        &[storage_sqlite::RecoveryCoverageSlice {
            route: &group_route,
            relay: &relay(),
            since_seconds: goal,
            until_seconds: now,
            proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
        }],
        now,
    )
    .unwrap();
    assert!(proved().await);

    // Staging an event on an otherwise-covered route flips `group_history_proved` to false.
    let transport_group_id = match &group_route {
        TransportReconciliationRoute::Group(id) => id.to_vec(),
        TransportReconciliationRoute::Inbox => unreachable!(),
    };
    let staged_delivery = cgka_traits::TransportDelivery {
        account_id: cgka_traits::MemberId::new(vec![0x01; 32]),
        group_id_hint: None,
        message: cgka_traits::TransportMessage {
            id: cgka_traits::MessageId::new(vec![0xaa; 32]),
            payload: vec![0xaa; 32],
            timestamp: cgka_traits::Timestamp(now),
            causal_deps: Vec::new(),
            source: cgka_traits::TransportSource("nostr".to_owned()),
            envelope: cgka_traits::TransportEnvelope::GroupMessage { transport_group_id },
        },
        received_at: cgka_traits::Timestamp(now),
        source: cgka_traits::TransportDeliverySource {
            transport: cgka_traits::TransportSource("nostr".to_owned()),
            plane: cgka_traits::TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: Some("recovery".to_owned()),
            wire: None,
        },
    };
    app.stage_recovery_slice(
        &storage_sqlite::RecoveryStagedSlice {
            route: &group_route,
            relay: &relay(),
            events: &[staged_delivery],
            fetched_bytes: 0,
            covered: &[],
            proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
            mark: app.recovery_coverage_mark().unwrap(),
        },
        now,
    )
    .unwrap();
    assert!(app.staged_recovery_routes().unwrap().contains(&group_route));
    assert!(!proved().await);
    app.reclaim_staged_recovery_routes(std::slice::from_ref(&group_route))
        .unwrap();

    // Parking older owed history exposes its exact until_seconds via group_parked_until.
    let park_until = now - 300;
    uncover(&app, &group_route, goal);
    app.prune_recovery_coverage(park_until, &[(group_route.clone(), vec![relay()])])
        .unwrap();
    assert_eq!(
        client.group_parked_until(group).unwrap(),
        Some(park_until - 1)
    );
    assert_eq!(client.group_parked_until(&unknown_gid).unwrap(), None);

    // Clearing the route goal causes group_history_proved to return false.
    clear_coverage_goals(&fixture.client);
    assert!(!proved().await);

    // Marking the group unrecoverable flips group_unrecoverable to true.
    let mut record = fixture.storage.get_group(&fixture.group).unwrap();
    record.unrecoverable = true;
    fixture.storage.put_group(&record).unwrap();
    assert!(client.group_unrecoverable(group));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settle_recovery_route_changes_and_tracing_audit_cover_edge_branches() {
    use cgka_traits::storage::GroupStorage;

    // 1. log_failure emits a TARGET warn event.
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = RecoveryCoverageTraceRecorder(captured.clone());
    tracing::subscriber::with_default(subscriber, || {
        super::log_failure(
            "record_native_coverage",
            &crate::AppError::Storage(cgka_traits::storage::StorageError::Backend(
                "test-failure".into(),
            )),
        );
    });
    {
        let logs = captured.lock().unwrap();
        assert!(
            logs.iter().any(|(target, msg)| target == super::TARGET
                && msg.contains("coverage ledger write skipped")),
            "expected log_failure tracing event, got {logs:?}"
        );
    }

    // 2. settle_recovery_route_changes: retired == 0 emits no RetiredGone audit row;
    //    settle_recovery_rejoins: Unknown -> settled copy, adding a relay emits trace iff relays > 0.
    let (_dir, app, mut client, group) = audited_group("route and rejoin edges").await;
    let ledger = app.account_storage("alice").unwrap().app_storage();
    let storage = app.account_storage("alice").unwrap();
    let now = unix_now_seconds();
    client.routing.track_route_changes();
    let _ = client.routing.take_route_changes();

    // Drop a relay that never created any recovery units (retired == 0).
    let mut installed = client
        .routing
        .snapshot()
        .group_routes
        .into_iter()
        .filter(|r| r.group_id == group)
        .collect::<Vec<_>>();
    let drop_relay = |client: &mut AppClient, endpoint: String| {
        let mut extra = installed.clone();
        extra[0]
            .endpoints
            .push(cgka_traits::TransportEndpoint(endpoint));
        client.routing.replace_group_routes(&group, extra);
        let _ = client.routing.take_route_changes();
        client
            .routing
            .replace_group_routes(&group, installed.clone());
    };
    drop_relay(&mut client, "wss://unused-drop.example".to_owned());
    let health_before = marmot_forensics::ForensicRecorder::health_snapshot(&client.audit);
    assert_eq!(health_before.serialization_failures, 0);
    client.settle_recovery_route_changes(&ledger, now).unwrap();
    assert_eq!(
        marmot_forensics::ForensicRecorder::health_snapshot(&client.audit).serialization_failures,
        health_before.serialization_failures,
        "retired == 0 must not emit an invalid units=0 RetiredGone audit event"
    );
    let retired = || {
        crate::client::audit_recovery::recorded_v5_rows(&app, "recovery_runner_changed")
            .into_iter()
            .filter(|row| row["event"]["change"] == "retired_gone")
            .collect::<Vec<_>>()
    };
    let retired_rows = retired();
    assert!(
        retired_rows.is_empty(),
        "retired == 0 must not record RetiredGone: {retired_rows:?}"
    );

    // Drop a group relay that holds debt (`retired == 1`) -> unit retires & attributes RetiredGone.
    let group_route = TransportReconciliationRoute::Group(
        installed[0].transport_group_id.clone().try_into().unwrap(),
    );
    let dropped_group_relay = transport_nostr::canonical_relay("wss://retired-group-drop.example");
    let begin = |route: &TransportReconciliationRoute, relay: &str| {
        ledger
            .begin_recovery_unit_attempt(route, relay, None, now)
            .unwrap();
    };
    let unit_state = |route: &TransportReconciliationRoute, relay: &str| {
        ledger.recovery_unit(route, relay).unwrap().unwrap().state
    };
    widen(&ledger, &group_route, now - 3_600);
    begin(&group_route, &dropped_group_relay);
    drop_relay(&mut client, dropped_group_relay.clone());
    client.settle_recovery_route_changes(&ledger, now).unwrap();
    assert_eq!(
        unit_state(&group_route, &dropped_group_relay),
        storage_sqlite::RecoveryUnitState::Retired
    );
    let group_retired_rows = retired();
    assert!(
        group_retired_rows.iter().any(|row| {
            row["event"]["route_kind"] == "group"
                && row["event"]["units"] == 1
                && row["group_ref"].is_string()
        }),
        "expected group RetiredGone with units=1 and group_ref in {group_retired_rows:?}"
    );

    // Inbox drop confirms only while `local_inbox_endpoints` is non-empty; clearing all leaves units active.
    let inbox_route = TransportReconciliationRoute::Inbox;
    let dropped_inbox_relay = transport_nostr::canonical_relay("wss://inbox-drop.example");
    widen(&ledger, &inbox_route, now - 3_600);
    uncover(&ledger, &inbox_route, now - 3_600);
    begin(&inbox_route, &dropped_inbox_relay);
    begin(&inbox_route, &relay());
    let mut routing_state = client.routing.snapshot();
    routing_state.local_inbox_endpoints = vec![
        cgka_traits::TransportEndpoint(RELAY.to_owned()),
        cgka_traits::TransportEndpoint(dropped_inbox_relay.clone()),
    ];
    client.routing.replace(routing_state.clone());
    let _ = client.routing.take_route_changes();
    routing_state.local_inbox_endpoints = vec![cgka_traits::TransportEndpoint(RELAY.to_owned())];
    client.routing.replace(routing_state.clone());
    client.settle_recovery_route_changes(&ledger, now).unwrap();
    assert_eq!(
        unit_state(&inbox_route, &dropped_inbox_relay),
        storage_sqlite::RecoveryUnitState::Retired
    );
    routing_state.local_inbox_endpoints = Vec::new();
    client.routing.replace(routing_state.clone());
    client.settle_recovery_route_changes(&ledger, now).unwrap();
    assert_ne!(
        unit_state(&inbox_route, &relay()),
        storage_sqlite::RecoveryUnitState::Retired
    );
    routing_state.local_inbox_endpoints = vec![cgka_traits::TransportEndpoint(RELAY.to_owned())];
    client.routing.replace(routing_state);
    let _ = client.routing.take_route_changes();

    // When a terminal group's last route ends (`ended == true`), its remainders are cleared even
    // while unrelated routes remain carried.
    let group2 = client
        .create_group("ended route remainder", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let group2_route = TransportReconciliationRoute::Group(
        client
            .routing
            .snapshot()
            .group_routes
            .into_iter()
            .find(|r| r.group_id == group2)
            .unwrap()
            .transport_group_id
            .try_into()
            .unwrap(),
    );
    let _ = client.routing.take_route_changes();
    let goal2 = now - 3_600;
    widen(&ledger, &group2_route, goal2);
    uncover(&ledger, &group2_route, goal2);
    ledger
        .prune_recovery_coverage(now - 1_800, &[(group2_route.clone(), vec![relay()])])
        .unwrap();
    let has_remainder = || {
        ledger
            .recovery_coverage_remainders()
            .unwrap()
            .iter()
            .any(|remainder| remainder.route == group2_route)
    };
    assert!(has_remainder());
    let mut record2 = storage.get_group(&group2).unwrap();
    record2.removed = true;
    storage.put_group(&record2).unwrap();
    client.routing.replace_group_routes(&group2, Vec::new());
    client.settle_recovery_route_changes(&ledger, now).unwrap();
    assert!(
        !has_remainder(),
        "ended group route must pass relays=None and clear its parked remainders"
    );

    // Rejoin settlement: first settle epoch 1, verify relays == 0 emits no "later relay" log;
    // then add a relay so `retire_before_recovery_copy` retires 1 unit (relays > 0) and emits the log.
    let mut record = storage.get_group(&group).unwrap();
    record.join_epoch = cgka_traits::types::EpochId(0);
    record.local_copy_install_epoch = cgka_traits::types::EpochId(1);
    record.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(now - 600));
    storage.put_group(&record).unwrap();
    client.settle_recovery_rejoins(&ledger, now).unwrap();

    captured.lock().unwrap().clear();
    // Force cache check with no added relay -> relays == 0 -> no trace.
    client
        .history_recovery
        .state
        .settled_recovery_copies
        .clear();
    let logs_retirement = |client: &mut AppClient| {
        tracing::subscriber::with_default(RecoveryCoverageTraceRecorder(captured.clone()), || {
            client.settle_recovery_rejoins(&ledger, now).unwrap();
        });
        captured
            .lock()
            .unwrap()
            .iter()
            .any(|(_, msg)| msg.contains("retired on a later relay"))
    };
    assert!(
        !logs_retirement(&mut client),
        "relays == 0 must not emit later-relay trace"
    );

    // Seed an active recovery unit for a newly added relay, add it to routing, and re-settle.
    let added_url = "wss://added-rejoin.example";
    widen(&ledger, &group_route, now - 3_600);
    begin(&group_route, &transport_nostr::canonical_relay(added_url));
    installed[0]
        .endpoints
        .push(cgka_traits::TransportEndpoint(added_url.to_owned()));
    client.routing.replace_group_routes(&group, installed);
    captured.lock().unwrap().clear();
    assert!(
        logs_retirement(&mut client),
        "relays > 0 must emit later-relay trace"
    );

    // RecoveryCopy::Unknown records the current install epoch silently without settling a rejoin.
    let faults = fault_connection(&client);
    faults
        .execute_batch(
            "UPDATE account_recovery_copies
             SET install_epoch = NULL, floor_seconds = NULL,
                 notice_revision = NULL, noticed_at_seconds = NULL",
        )
        .unwrap();
    let settle_uncached = |client: &mut AppClient| {
        client
            .history_recovery
            .state
            .settled_recovery_copies
            .clear();
        client.history_recovery.state.recovery_copy_settled = false;
        client.settle_recovery_rejoins(&ledger, now).unwrap();
    };
    settle_uncached(&mut client);
    assert_eq!(
        ledger.recovery_copy(group.as_slice()).unwrap(),
        Some(storage_sqlite::RecoveryCopy::Settled(1)),
        "RecoveryCopy::Unknown must record install epoch"
    );
    assert_eq!(
        ledger.recovery_copy_floor(group.as_slice()).unwrap(),
        None,
        "RecoveryCopy::Unknown must not settle a rejoin floor"
    );
    assert!(
        !client.history_recovery.state.recovery_copy_settled,
        "RecoveryCopy::Unknown must settle silently"
    );

    // An unrecoverable group settles nothing even when its install epoch advances.
    record.unrecoverable = true;
    record.local_copy_install_epoch = cgka_traits::types::EpochId(2);
    storage.put_group(&record).unwrap();
    settle_uncached(&mut client);
    assert_eq!(
        ledger.recovery_copy(group.as_slice()).unwrap(),
        Some(storage_sqlite::RecoveryCopy::Settled(1)),
        "unrecoverable group must not record epoch 2"
    );
    assert!(!client.history_recovery.state.recovery_copy_settled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_recovery_copies_retry_a_failed_batch() {
    use cgka_traits::storage::{GroupStorage, StorageError};
    use storage_sqlite::RecoveryCopy;

    let Fixture {
        _dir,
        mut client,
        storage,
        group,
        ..
    } = fixture().await;
    let ledger = storage.app_storage();
    let now = unix_now_seconds();
    let batch = u32::try_from(super::FIRST_COPY_BATCH_SIZE).unwrap();
    let last = batch + 2;
    let mut routing = client.routing.snapshot();
    let mut route = routing.group_routes.remove(0);
    routing.group_routes.clear();
    let mut record = storage.get_group(&group).unwrap();
    for i in 1..=last {
        record.id = cgka_traits::GroupId::new(i.to_be_bytes().to_vec());
        storage.put_group(&record).unwrap();
        route.group_id = record.id.clone();
        route.transport_group_id = i.to_be_bytes().repeat(8);
        routing.group_routes.push(route.clone());
    }
    client.routing.replace(routing);
    client.history_recovery.state.recovery_copy_settled = false;
    ledger
        .execute_batch_for_test(
            "CREATE TEMP TRIGGER fail_second BEFORE INSERT ON account_recovery_copies
             WHEN NEW.group_id = X'00000002'
             BEGIN SELECT RAISE(ABORT, 'second copy failed'); END;",
        )
        .unwrap();
    assert!(matches!(
        client.settle_recovery_rejoins(&ledger, now),
        Err(StorageError::Backend(message)) if message.contains("second copy failed")
    ));
    assert_eq!(ledger.recovery_copy(&1_u32.to_be_bytes()).unwrap(), None);
    assert!(!client.history_recovery.state.recovery_copy_settled);

    // Make a copy appear after discovery, during the final short batch.
    // The full batch must stay committed and the contested one must retry.
    ledger
        .execute_batch_for_test(&format!(
            "DROP TRIGGER fail_second;
             CREATE TEMP TRIGGER competing_copy AFTER INSERT ON account_recovery_copies
             WHEN NEW.group_id = X'{:08X}'
             BEGIN INSERT INTO account_recovery_copies (group_id, install_epoch, floor_seconds)
                   VALUES (X'{last:08X}', 0, 100); END;",
            batch + 1,
        ))
        .unwrap();
    assert!(matches!(
        client.settle_recovery_rejoins(&ledger, now),
        Err(StorageError::AlreadyExists)
    ));
    assert_eq!(
        ledger.recovery_copy(&batch.to_be_bytes()).unwrap(),
        Some(RecoveryCopy::Settled(0))
    );
    assert_eq!(
        ledger.recovery_copy(&(batch + 1).to_be_bytes()).unwrap(),
        None
    );
    assert!(client.history_recovery.state.recovery_copy_settled);

    ledger
        .execute_batch_for_test("DROP TRIGGER competing_copy")
        .unwrap();
    client.history_recovery.state.recovery_copy_settled = false;
    client.settle_recovery_rejoins(&ledger, now).unwrap();
    for i in 1..=last {
        assert_eq!(
            ledger.recovery_copy(&i.to_be_bytes()).unwrap(),
            Some(RecoveryCopy::Settled(0))
        );
    }
    assert!(client.history_recovery.state.recovery_copy_settled);
}

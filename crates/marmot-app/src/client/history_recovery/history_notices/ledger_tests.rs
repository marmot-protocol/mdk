//! What the coverage ledger parks raises no notice (mdk#3308), and the
//! account's recovery status reads what the runner catches up (mdk#2660
//! phase 4).

use std::collections::BTreeSet;

use cgka_traits::{GroupId, GroupStorage};
use storage_sqlite::{
    RecoveryDemandTicket, RecoveryUnitOutcome, RecoveryUnitState, SqliteAppStorage,
    TransportReconciliationRoute,
};

use super::{arm_gaps, hide_group, notice_app};
use crate::client::history_recovery::history_notices::LiveFacts;
use crate::client::history_recovery::recovery_runner::RecoveryRunnerPolicy;
use crate::history_notices::{encode_notice_id, ledger_route_tag};
use crate::tests::client_on_app_relay_plane;
use crate::{AccountRecoveryStatus, AppClient, MarmotApp};

const RELAY: &str = "wss://relay.example";
const DAY: u64 = 24 * 60 * 60;

/// One account with one group, its client opened directly, and the group's
/// current route.
pub(super) async fn fixture(
    dir: &tempfile::TempDir,
) -> (
    AppClient,
    SqliteAppStorage,
    GroupId,
    TransportReconciliationRoute,
) {
    opened(&notice_app(dir)).await
}

async fn opened(
    app: &MarmotApp,
) -> (
    AppClient,
    SqliteAppStorage,
    GroupId,
    TransportReconciliationRoute,
) {
    let mut client = client_on_app_relay_plane(app, "alice").await;
    let (group, route) = create_routed_group(&mut client, "ledger notices").await;
    let storage = app.account_storage("alice").unwrap().app_storage();
    (client, storage, group, route)
}

fn create_routed_group<'a>(
    client: &'a mut AppClient,
    name: &'static str,
) -> impl Future<Output = (GroupId, TransportReconciliationRoute)> + 'a {
    crate::client::boxed(|| async move {
        let group = client
            .create_group(name, &[])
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
        (group, route)
    })
}

/// The `recovery_need_changed` rows recorded with `change`.
fn need_changed(app: &MarmotApp, change: &str) -> Vec<serde_json::Value> {
    crate::client::audit_recovery::recorded_v5_rows(app, "recovery_need_changed")
        .into_iter()
        .filter(|row| row["event"]["change"] == change)
        .collect()
}

/// Break `route`'s unit on the relay the way a refusing relay does.
fn park(app: &SqliteAppStorage, route: &TransportReconciliationRoute) {
    park_on(app, route, RELAY);
}

/// Break `route`'s unit on `relay` the way a refusing relay does.
fn park_on(app: &SqliteAppStorage, route: &TransportReconciliationRoute, relay: &str) {
    let now = crate::unix_now_seconds();
    app.begin_recovery_unit_attempt(route, relay, None, now)
        .unwrap();
    let unit = app
        .settle_recovery_unit(
            route,
            relay,
            RecoveryUnitOutcome::Refused,
            &RecoveryRunnerPolicy::default().unit,
            now,
        )
        .unwrap();
    assert!(matches!(unit.state, RecoveryUnitState::Broken(_)));
}

/// What the runner's survey would publish: these routes catching up.
pub(super) fn catching_up(client: &AppClient, routes: &[&TransportReconciliationRoute]) {
    let routes = routes
        .iter()
        .map(|route| (*route).clone())
        .collect::<BTreeSet<_>>();
    client
        .routing
        .recovery_runner_catching_up()
        .send_replace(Some(std::sync::Arc::new(routes)));
}

/// Neither a broken unit's park, on a group route or the inbox, nor a
/// remainder the retention floor overtook is evidence that messages are
/// missing, so none raises a notice, a notice change or a `notice_shown`
/// row, however caught up the runner is. A ledger notice id an earlier
/// release showed dismisses nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ledger_parks_and_remainders_raise_no_notice() {
    let dir = tempfile::tempdir().unwrap();
    let app = notice_app(&dir);
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let (mut client, storage, group, route) = opened(&app).await;
    client.take_history_notice_changes();
    let now = crate::unix_now_seconds();
    storage
        .widen_recovery_coverage_goals(
            std::slice::from_ref(&route),
            now - 2 * DAY,
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
    storage
        .prune_recovery_coverage(now - DAY, &[(route.clone(), vec![RELAY.to_owned()])])
        .unwrap();
    assert_eq!(storage.recovery_coverage_remainders().unwrap().len(), 1);
    park(&storage, &route);
    park(&storage, &TransportReconciliationRoute::Inbox);
    for surveyed in [&[][..], &[&route][..]] {
        catching_up(&client, surveyed);
        assert!(client.history_notices().unwrap().is_empty());
        let status = client.group_recovery_status(&group).unwrap();
        assert!(!status.history_may_be_incomplete && status.history_notice_ids.is_empty());
        assert!(client.account_recovery_status().unwrap().notices.is_empty());
    }
    assert_eq!(client.take_history_notice_changes(), None);
    assert!(need_changed(&app, "notice_shown").is_empty());

    let revision = storage.parked_recovery_routes().unwrap()[0].revision;
    let old = encode_notice_id(RecoveryDemandTicket {
        id: ledger_route_tag(&route),
        revision,
    });
    assert!(!client.dismiss_history_notice(&old).unwrap());
    assert!(matches!(
        storage.recovery_unit(&route, RELAY).unwrap().unwrap().state,
        RecoveryUnitState::Broken(_)
    ));
    assert_eq!(storage.recovery_coverage_remainders().unwrap().len(), 1);
    assert!(need_changed(&app, "notice_dismissed").is_empty());
}

/// The status reports the groups and inbox the runner's last survey found
/// catching up. A survey change the worker saw, or a notice change, owes
/// hosts one announcement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_reports_what_the_runner_catches_up() {
    let dir = tempfile::tempdir().unwrap();
    let (mut client, _, group, route) = fixture(&dir).await;
    assert_eq!(
        client.account_recovery_status().unwrap(),
        AccountRecoveryStatus::default(),
        "nothing surveyed yet"
    );
    assert!(!client.take_recovery_status_changed(false));

    let gone = TransportReconciliationRoute::Group([0xee; 32]);
    catching_up(
        &client,
        &[&route, &TransportReconciliationRoute::Inbox, &gone],
    );
    let status = client.account_recovery_status().unwrap();
    assert_eq!(
        status.catching_up_group_ids_hex,
        vec![hex::encode(group.as_slice())],
        "a route no group holds now is not listed"
    );
    assert!(status.inbox_catching_up);
    assert!(status.notices.is_empty());
    client.history_recovery.state.recovery_status_owed = true;
    assert!(client.take_recovery_status_changed(false));
    assert!(
        !client.take_recovery_status_changed(false),
        "announced once"
    );

    // A notice change is a status change too.
    assert!(client.take_recovery_status_changed(true));

    catching_up(&client, &[]);
    let status = client.account_recovery_status().unwrap();
    assert!(status.catching_up_group_ids_hex.is_empty() && !status.inbox_catching_up);
}

/// The answers mark the survey they read: a survey that changes what is
/// catching up afterwards is seen, and until one does the answers agree with
/// a live read. The runner sends only changes, so a survey that finds the
/// same set leaves the mark unmoved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answers_mark_a_survey_that_lands_after_them() {
    let dir = tempfile::tempdir().unwrap();
    let (client, _, group, route) = fixture(&dir).await;
    let unmoved = client.read_recovery().unwrap();
    catching_up(&client, &[&route]);
    assert!(unmoved.survey().landed_since(), "the first survey lands");

    let answers = client.read_recovery().unwrap();
    assert!(!answers.survey().landed_since());
    let published = answers.account_status(&LiveFacts(&client)).unwrap();
    assert_eq!(published, client.account_recovery_status().unwrap());
    let same = std::sync::Arc::new(BTreeSet::from([route.clone()]));
    let sent = client
        .routing
        .recovery_runner_catching_up()
        .send_if_modified(|last| {
            let changed = last.as_ref() != Some(&same);
            *last = Some(std::sync::Arc::clone(&same));
            changed
        });
    assert!(
        !sent && !answers.survey().landed_since(),
        "the same set is no survey"
    );

    catching_up(&client, &[]);
    assert!(answers.survey().landed_since());
    assert_eq!(
        published.catching_up_group_ids_hex,
        vec![hex::encode(group.as_slice())]
    );
    assert!(
        client
            .account_recovery_status()
            .unwrap()
            .catching_up_group_ids_hex
            .is_empty(),
        "a live read after the survey differs only in what is catching up"
    );
}

/// Raise `group`'s rejoin notice the way a debt turn settles a replaced
/// copy, over its current `route`.
pub(super) fn rejoin(
    app: &SqliteAppStorage,
    group: &GroupId,
    route: &TransportReconciliationRoute,
) {
    let now = crate::unix_now_seconds();
    assert!(
        app.settle_recovery_rejoin(&storage_sqlite::RecoveryRejoin {
            group_id: group.as_slice(),
            install_epoch: 99,
            routes: &[(route.clone(), vec![RELAY.to_owned()])],
            floor_seconds: now - DAY,
            now_seconds: now,
        })
        .unwrap()
    );
}

/// One recovery read gives each group's notice ids as its recovery status
/// lists them, through every change that moves them: parking, an
/// account-wide occurrence (no group's), a rejoin, a copy turned
/// Unrecoverable, a group turned device group, a route gone and a dismissal.
/// What A compares, a group's notices before the facts apply, moves on every
/// change its change generation does not count; a change only to the facts
/// moves the generation instead (mdk#3273). The routes are read without any
/// group's record, and list what the runner's routes list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_groups_notices_move_with_what_they_read() {
    let dir = tempfile::tempdir().unwrap();
    let (mut client, app, group, route) = fixture(&dir).await;
    let (other, other_route) = create_routed_group(&mut client, "other notices").await;
    let storage = client.app.account_storage("alice").unwrap();
    let unknown = GroupId::new(vec![0xa5; 16]);
    let read = |client: &AppClient| {
        assert_eq!(
            client.current_route_groups(),
            client
                .recovery_runner_routes()
                .into_iter()
                .map(|route| (route.route, route.group_id))
                .collect::<Vec<_>>()
        );
        let read = client.read_recovery().unwrap();
        let facts = LiveFacts(client);
        for id in [&group, &other] {
            assert_eq!(
                read.group_notice_ids(id, &facts),
                client.group_recovery_status(id).unwrap().history_notice_ids
            );
        }
        assert!(read.group_notice_ids(&unknown, &facts).is_empty());
        // Each notice the host is shown is among its group's ids.
        for notice in read.notices(&facts) {
            if let Some(hex) = &notice.group_id_hex {
                let group_id = GroupId::new(hex::decode(hex).unwrap());
                assert!(
                    read.group_notice_ids(&group_id, &facts)
                        .contains(&notice.notice_id)
                );
            }
        }
        read
    };
    let ids =
        |client: &AppClient, id: &GroupId| read(client).group_notice_ids(id, &LiveFacts(client));
    let generation = |client: &AppClient, id: &GroupId| {
        client
            .runtime
            .group_change_generations([id])
            .pop()
            .unwrap()
            .state
    };
    assert!(ids(&client, &group).is_empty());

    arm_gaps(&client, &app, [&group, &other]);
    for demand in app.pending_recovery_demands().unwrap() {
        super::park_recovery_for_test(&storage, demand.ticket.id);
    }
    assert_eq!(ids(&client, &group).len(), 1);
    assert_eq!(read(&client).notices(&LiveFacts(&client)).len(), 2);

    rejoin(&app, &group, &route);
    rejoin(&app, &other, &other_route);
    assert_eq!(
        (ids(&client, &group).len(), ids(&client, &other).len()),
        (2, 2)
    );

    // Facts only: the compared notices stay and the generation moves.
    let (notices, at) = (
        read(&client).group_notices(&other).clone(),
        generation(&client, &other),
    );
    let mut halted = storage.get_group(&other).unwrap();
    halted.unrecoverable = true;
    storage.put_group(&halted).unwrap();
    assert_eq!(
        ids(&client, &other).len(),
        1,
        "an Unrecoverable copy's rejoin notice waits; its parked one stays"
    );
    assert!(*read(&client).group_notices(&other) == notices);
    assert!(!generation(&client, &other).unchanged_since(&at));

    let (notices, at) = (
        read(&client).group_notices(&group).clone(),
        generation(&client, &group),
    );
    hide_group(&app, &group);
    assert_eq!(
        ids(&client, &group).len(),
        1,
        "a hidden group's rejoin notice goes; its parked one stays"
    );
    assert!(*read(&client).group_notices(&group) == notices);
    assert!(!generation(&client, &group).unchanged_since(&at));
    app.execute_batch_for_test("DELETE FROM device_groups")
        .unwrap();
    let rejoin_id = ids(&client, &group)[1].clone();

    // A route lives in memory: the compared notices move, the generation
    // does not.
    let (notices, at) = (
        read(&client).group_notices(&group).clone(),
        generation(&client, &group),
    );
    let routes = client
        .routing
        .snapshot()
        .group_routes
        .into_iter()
        .filter(|route| route.group_id == group)
        .collect::<Vec<_>>();
    client.routing.replace_group_routes(&group, Vec::new());
    assert_eq!(
        ids(&client, &group).len(),
        1,
        "a rejoin notice shows only while its group is routed"
    );
    assert!(*read(&client).group_notices(&group) != notices);
    assert!(generation(&client, &group).unchanged_since(&at));
    client.routing.replace_group_routes(&group, routes);
    assert_eq!(ids(&client, &group).len(), 2);

    assert!(client.dismiss_history_notice(&rejoin_id).unwrap());
    assert_eq!(ids(&client, &group).len(), 1);
    assert!(*read(&client).group_notices(&group) != notices);
}

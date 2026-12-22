//! A generated account's relay lists count as published only once a relay is
//! seen serving them, and are repaired until every intended relay does
//! (mdk#4202). Each relay here keeps only what it accepted
//! ([`ScriptedPushRelayClient::serve_per_relay`]).

use std::sync::Arc;
use std::time::Duration;

use cgka_traits::TransportEndpoint;
use marmot_account::AccountHome;
use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST};

use super::ScriptedPushRelayClient;
use crate::relay_list_replication::RelayListAvailability;
use crate::{
    AccountRelayListBootstrap, AccountSetupReadiness, AccountSetupRequest, MarmotApp,
    MarmotAppRuntime, UserProfileMetadata,
};

const ADVERTISED: &str = "wss://advertised.example";
const SECONDARY: &str = "wss://secondary.example";
const LISTS: [u64; 2] = [KIND_NIP65_RELAY_LIST, KIND_MARMOT_INBOX_RELAY_LIST];

fn endpoint(url: &str) -> TransportEndpoint {
    TransportEndpoint(url.to_owned())
}

fn per_relay_client() -> Arc<ScriptedPushRelayClient> {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    relay.serve_per_relay();
    relay
}

fn setup_request(advertised: &[&str], route: &[&str]) -> AccountSetupRequest {
    AccountSetupRequest {
        default_relays: advertised.iter().copied().map(endpoint).collect(),
        bootstrap_relays: route.iter().copied().map(endpoint).collect(),
        inbox_relays: advertised.iter().copied().map(endpoint).collect(),
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    }
}

/// The ids of the lists `relay` serves at `url`, by kind.
fn list_ids(relay: &ScriptedPushRelayClient, url: &str) -> Vec<Vec<String>> {
    LISTS
        .iter()
        .map(|kind| {
            relay
                .served_by(url, *kind)
                .into_iter()
                .map(|event| event.id)
                .collect()
        })
        .collect()
}

/// Wait for `runtime`'s background generated setup to finish, and return
/// the account's readiness after.
async fn finish_setup(runtime: &MarmotAppRuntime, label: &str) -> AccountSetupReadiness {
    tokio::time::timeout(
        Duration::from_secs(20),
        runtime.join_generated_setup_tasks_for_test(),
    )
    .await
    .expect("background setup finishes");
    runtime.account_setup_readiness(label).unwrap()
}

/// Wait until `runtime` reports the account's background setup failed, as
/// it does after each attempt that did not finish.
async fn wait_for_setup_failure(
    events: &mut tokio::sync::broadcast::Receiver<crate::MarmotAppEvent>,
) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(crate::MarmotAppEvent::AccountError(error)) = events.recv().await
                && error.message.starts_with("generated account publication")
            {
                return;
            }
        }
    })
    .await
    .expect("a setup attempt reports its failure");
}

/// The advertised relay acknowledges both lists and keeps nothing, while an
/// unadvertised route relay keeps them. Inviters read the advertised relay,
/// so setup must not report the account network-ready, and must keep
/// waiting past its usual attempt limit: once that relay keeps what it
/// accepts, setup sends it the same signed lists and finishes, and a fresh
/// reader resolves both lists there. Without the readback, setup finished on
/// the acknowledgements alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_waits_until_an_advertised_relay_serves_the_lists() {
    let directory = tempfile::tempdir().unwrap();
    let relay = per_relay_client();
    relay.set_relay_forgetful(ADVERTISED, true);
    let app =
        MarmotApp::with_relay(directory.path(), ADVERTISED).with_test_relay_client(relay.clone());
    let runtime = MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    let local = runtime
        .create_identity_local_ready(setup_request(&[ADVERTISED], &[ADVERTISED, SECONDARY]))
        .await
        .unwrap();
    let label = local.account.label.clone();

    // As many attempts as an ordinary setup failure gets.
    for _ in 0..3 {
        wait_for_setup_failure(&mut events).await;
    }
    let acknowledged = list_ids(&relay, SECONDARY);
    assert!(
        acknowledged.iter().all(|ids| ids.len() == 1),
        "the unadvertised relay keeps both lists: {acknowledged:?}"
    );
    assert_eq!(list_ids(&relay, ADVERTISED), vec![Vec::<String>::new(); 2]);
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::Publishing,
        "lists no advertised relay serves are not network readiness"
    );

    relay.set_relay_forgetful(ADVERTISED, false);
    assert_eq!(
        finish_setup(&runtime, &label).await,
        AccountSetupReadiness::NetworkReady,
        "network readiness once the advertised relay keeps the lists"
    );

    assert_eq!(
        list_ids(&relay, ADVERTISED),
        acknowledged,
        "the advertised relay gets the original signed lists"
    );
    assert_one_signature_per_list(&relay);
    let reader_directory = tempfile::tempdir().unwrap();
    let reader = MarmotApp::with_relay(reader_directory.path(), ADVERTISED)
        .with_test_relay_client(relay.clone());
    let status = reader
        .directory()
        .resolve_account_relay_list_status_for_account_id(
            &local.account.account_id_hex,
            vec![endpoint(ADVERTISED)],
        )
        .await
        .expect("a fresh reader resolves both lists");
    assert!(status.complete, "both lists resolve: {:?}", status.missing);
    runtime.shutdown().await;
}

/// Setup only ever resends the lists it signed first.
fn assert_one_signature_per_list(relay: &ScriptedPushRelayClient) {
    for kind in LISTS {
        let signed = relay
            .attempted_events()
            .into_iter()
            .filter(|event| event.kind == kind)
            .map(|event| event.id)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(signed.len(), 1, "kind {kind} is resent, never re-signed");
    }
}

/// With one advertised relay healthy and another down, setup finishes on the
/// healthy one. The down relay stays owed across a restart, and the worker's
/// maintenance sends it the original lists once it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_repairs_a_relay_that_was_down_at_setup_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let relay = per_relay_client();
    relay.set_relay_down(SECONDARY, true);
    let request = setup_request(&[ADVERTISED, SECONDARY], &[ADVERTISED, SECONDARY]);
    let app =
        MarmotApp::with_relay(directory.path(), ADVERTISED).with_test_relay_client(relay.clone());
    let runtime = MarmotAppRuntime::new(app.clone());
    let local = runtime.create_identity_local_ready(request).await.unwrap();
    let label = local.account.label.clone();
    assert_eq!(
        finish_setup(&runtime, &label).await,
        AccountSetupReadiness::NetworkReady,
        "degraded network readiness"
    );
    let served = list_ids(&relay, ADVERTISED);
    assert_eq!(list_ids(&relay, SECONDARY), vec![Vec::<String>::new(); 2]);
    runtime.shutdown().await;
    drop(runtime);
    drop(app);

    relay.set_relay_down(SECONDARY, false);
    let app =
        MarmotApp::with_relay(directory.path(), ADVERTISED).with_test_relay_client(relay.clone());
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.start().await.unwrap();
    runtime.run_due_maintenance(&label).await.unwrap();
    assert_eq!(
        list_ids(&relay, SECONDARY),
        served,
        "the returning relay serves the original lists"
    );
    assert!(
        app.account_home()
            .relay_list_replication(&label)
            .unwrap()
            .is_none(),
        "the replication record clears"
    );
    runtime.shutdown().await;
}

fn bootstrap_app() -> (
    tempfile::TempDir,
    MarmotApp,
    Arc<ScriptedPushRelayClient>,
    String,
) {
    let directory = tempfile::tempdir().unwrap();
    let account = AccountHome::open(directory.path())
        .create_nostr_account()
        .unwrap();
    let relay = per_relay_client();
    let app =
        MarmotApp::with_relay(directory.path(), ADVERTISED).with_test_relay_client(relay.clone());
    (directory, app, relay, account.label)
}

fn two_advertised() -> AccountRelayListBootstrap {
    AccountRelayListBootstrap::new(vec![endpoint(ADVERTISED), endpoint(SECONDARY)], Vec::new())
}

async fn restore_secondary(app: &MarmotApp, relay: &ScriptedPushRelayClient, label: &str) {
    relay.set_relay_down(SECONDARY, false);
    assert_eq!(
        app.replicate_relay_lists(label).await.unwrap(),
        RelayListAvailability::Served
    );
    assert!(
        LISTS
            .iter()
            .all(|kind| relay.served_by(SECONDARY, *kind).len() == 1)
    );
}

/// While no relay answers, a pass sends nothing and the lists stay owed;
/// the healthy path after that finishes in one pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_relays_leave_the_lists_owed_without_sending() {
    let (_directory, app, relay, label) = bootstrap_app();
    relay.set_relay_down(ADVERTISED, true);
    relay.set_relay_down(SECONDARY, true);
    let _ = app
        .publish_generated_account_bootstrap(
            &label,
            two_advertised(),
            &UserProfileMetadata::default(),
        )
        .await;
    let sent = relay.attempted_events().len();

    assert_eq!(
        app.replicate_relay_lists(&label).await.unwrap(),
        RelayListAvailability::Unconfirmed
    );
    assert_eq!(
        relay.attempted_events().len(),
        sent,
        "an unanswered read proves no absence, so nothing is resent"
    );
    assert!(
        app.account_home()
            .relay_list_replication(&label)
            .unwrap()
            .is_some()
    );

    relay.set_relay_down(ADVERTISED, false);
    restore_secondary(&app, &relay, &label).await;
}

/// A newer list this account signs replaces the owed one: the relay that
/// missed the older list gets the newer one instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_list_replaces_the_owed_one() {
    let (_directory, app, relay, label) = bootstrap_app();
    relay.set_relay_down(SECONDARY, true);
    app.publish_generated_account_bootstrap(
        &label,
        two_advertised(),
        &UserProfileMetadata::default(),
    )
    .await
    .unwrap();
    let older = relay.served_by(ADVERTISED, KIND_NIP65_RELAY_LIST);
    app.publish_account_relay_list_kind(
        &label,
        "nip65",
        vec![endpoint(ADVERTISED)],
        vec![endpoint(ADVERTISED)],
    )
    .await
    .unwrap();

    relay.set_relay_down(SECONDARY, false);
    assert_eq!(
        app.replicate_relay_lists(&label).await.unwrap(),
        RelayListAvailability::Served
    );

    let replicated = relay.served_by(SECONDARY, KIND_NIP65_RELAY_LIST);
    assert_eq!(replicated.len(), 1);
    assert!(
        !older.contains(&replicated[0]),
        "the superseded list is not replicated"
    );
    assert_eq!(
        relay
            .served_by(SECONDARY, KIND_MARMOT_INBOX_RELAY_LIST)
            .len(),
        1,
        "the still-current inbox list is"
    );
}

/// Lists count as served only on a relay the current NIP-65 list advertises.
/// After a newer list moves the account to a relay that is down, the relay
/// that served the older lists no longer establishes availability.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_list_decides_which_relays_establish_availability() {
    let (_directory, app, relay, label) = bootstrap_app();
    app.publish_generated_account_bootstrap(
        &label,
        AccountRelayListBootstrap::new(vec![endpoint(ADVERTISED)], Vec::new()),
        &UserProfileMetadata::default(),
    )
    .await
    .unwrap();
    relay.set_relay_down(SECONDARY, true);
    let _ = app
        .publish_account_relay_list_kind(
            &label,
            "nip65",
            vec![endpoint(SECONDARY)],
            vec![endpoint(SECONDARY)],
        )
        .await;

    assert_eq!(
        app.replicate_relay_lists(&label).await.unwrap(),
        RelayListAvailability::Unconfirmed,
        "the no-longer-advertised relay does not count"
    );

    restore_secondary(&app, &relay, &label).await;
}

/// Readback asks at most the relay plane's route limit of relays per
/// request, so an account whose route and advertised relays together exceed
/// it still has its lists confirmed everywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_relays_than_one_read_allows_are_read_back_in_batches() {
    let (_directory, app, relay, label) = bootstrap_app();
    let relays = |name: &str| {
        (0..9)
            .map(|index| endpoint(&format!("wss://{name}{index}.example")))
            .collect::<Vec<_>>()
    };
    let advertised = relays("advertised");
    let route = relays("route");
    let missing = &route[8].0;
    relay.set_relay_forgetful(missing, true);
    app.publish_generated_account_bootstrap(
        &label,
        AccountRelayListBootstrap::new(advertised.clone(), route.clone()),
        &UserProfileMetadata::default(),
    )
    .await
    .unwrap();

    assert_eq!(
        app.replicate_relay_lists(&label).await.unwrap(),
        RelayListAvailability::Served
    );
    assert_eq!(list_ids(&relay, missing), vec![Vec::<String>::new(); 2]);
    assert!(
        app.account_home()
            .relay_list_replication(&label)
            .unwrap()
            .is_some(),
        "a route-only relay still owes both lists"
    );
    let signed = list_ids(&relay, &advertised[0].0);
    assert!(signed.iter().all(|ids| ids.len() == 1));
    relay.set_relay_forgetful(missing, false);
    assert_eq!(
        app.replicate_relay_lists(&label).await.unwrap(),
        RelayListAvailability::Served
    );
    for target in advertised.iter().chain(&route) {
        assert_eq!(list_ids(&relay, &target.0), signed, "{}", target.0);
    }
    assert!(
        app.account_home()
            .relay_list_replication(&label)
            .unwrap()
            .is_none(),
        "every one of the 18 relays was seen serving both lists"
    );
}

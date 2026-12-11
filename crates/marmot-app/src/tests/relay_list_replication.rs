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

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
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
/// so setup must not report the account network-ready; after a restart with
/// that relay keeping what it accepts, setup sends it the same signed lists
/// and finishes, and a fresh reader resolves both lists there. Without the
/// readback, setup finished on the acknowledgements alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_waits_until_an_advertised_relay_serves_the_lists_across_restart() {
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

    wait_for_setup_failure(&mut events).await;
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
    runtime.shutdown().await;
    drop(runtime);
    drop(app);

    relay.set_relay_forgetful(ADVERTISED, false);
    let app =
        MarmotApp::with_relay(directory.path(), ADVERTISED).with_test_relay_client(relay.clone());
    let runtime = MarmotAppRuntime::new(app);
    runtime.start().await.unwrap();
    wait_for(
        "network readiness once the advertised relay keeps the lists",
        || runtime.account_setup_readiness(&label).unwrap() == AccountSetupReadiness::NetworkReady,
    )
    .await;

    assert_eq!(
        list_ids(&relay, ADVERTISED),
        acknowledged,
        "the advertised relay gets the original signed lists"
    );
    for kind in LISTS {
        let signed = relay
            .attempted_events()
            .into_iter()
            .filter(|event| event.kind == kind)
            .map(|event| event.id)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(signed.len(), 1, "kind {kind} is resent, never re-signed");
    }
    assert_eq!(
        AccountHome::open(directory.path())
            .accounts()
            .unwrap()
            .len(),
        1,
        "repair keeps the one identity"
    );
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
    wait_for("degraded network readiness", || {
        runtime.account_setup_readiness(&label).unwrap() == AccountSetupReadiness::NetworkReady
    })
    .await;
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
    wait_for("the returning relay to serve both lists", || {
        list_ids(&relay, SECONDARY) == served
    })
    .await;
    wait_for("the replication record to clear", || {
        app.account_home()
            .relay_list_replication(&label)
            .unwrap()
            .is_none()
    })
    .await;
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
    relay.set_relay_down(SECONDARY, false);
    assert_eq!(
        app.replicate_relay_lists(&label).await.unwrap(),
        RelayListAvailability::Served
    );
    assert!(
        LISTS
            .iter()
            .all(|kind| relay.served_by(SECONDARY, *kind).len() == 1)
    );
}

/// A newer list this account signs while the older one is still owed ends
/// the older one's replication: it is never sent to the relay that missed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_list_ends_replication_of_the_older_one() {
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
    app.replicate_relay_lists(&label).await.unwrap();

    assert!(
        relay
            .served_by(SECONDARY, KIND_NIP65_RELAY_LIST)
            .iter()
            .all(|event| !older.contains(event)),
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

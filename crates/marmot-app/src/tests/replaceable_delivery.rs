//! Replaceable identity records keep reaching relays a one-ack quorum
//! cancelled (mdk#2216). Saves still return on the first acknowledgement.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use cgka_traits::{TransportEndpoint, TransportEndpointRejectionCategory};
use marmot_account::AccountHome;
use transport_nostr::DirectoryRelayEventRecord;
use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST};
use transport_nostr_peeler::NostrTransportEvent;

use super::{MemberResolutionDirectoryFetcher, ScriptedPushRelayClient};
use crate::{
    AccountRelayListBootstrap, KIND_NOSTR_CONTACT_LIST, KIND_NOSTR_METADATA, ManualSessionClock,
    MarmotApp, MarmotAppConfig, MarmotRelayPlane, UserProfileMetadata,
};

const FAST: &str = "wss://fast.example";
const SLOW: &str = "wss://slow.example";

fn endpoint(url: &str) -> TransportEndpoint {
    TransportEndpoint(url.to_owned())
}

fn two_relay_bootstrap() -> AccountRelayListBootstrap {
    AccountRelayListBootstrap::new(vec![endpoint(FAST), endpoint(SLOW)], Vec::new())
}

fn named_profile(name: &str) -> UserProfileMetadata {
    UserProfileMetadata {
        name: Some(name.into()),
        ..UserProfileMetadata::default()
    }
}

fn bootstrap_profile() -> UserProfileMetadata {
    UserProfileMetadata {
        created_at: 42,
        ..named_profile("Chosen Heron")
    }
}

fn quorum_app() -> (
    tempfile::TempDir,
    MarmotApp,
    Arc<ScriptedPushRelayClient>,
    String,
) {
    let directory = tempfile::tempdir().unwrap();
    let account = AccountHome::open(directory.path())
        // Production accounts are labelled by id; the copy registry
        // resolves the account that way before scheduling.
        .create_nostr_account()
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    relay.accept_first_endpoint_only();
    let app = MarmotApp::with_relay(directory.path(), FAST).with_test_relay_client(relay.clone());
    (directory, app, relay, account.label)
}

/// Wait until `SLOW` accepted every `kind` record on its own, then require
/// that the retry carried the identical signed event.
async fn assert_completed_to_slow_relay(relay: &ScriptedPushRelayClient, kinds: &[u64]) {
    assert_completed_to(relay, SLOW, kinds).await;
}

async fn assert_completed_to(relay: &ScriptedPushRelayClient, cut_off: &str, kinds: &[u64]) {
    wait_for_acceptance(relay, cut_off, kinds).await;
    let events = relay.attempted_events();
    for kind in kinds {
        let ids = events
            .iter()
            .filter(|event| event.kind == *kind)
            .map(|event| (event.id.clone(), event.sig.is_some()))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            ids.len(),
            1,
            "kind {kind} completion must resend the acknowledged signed event: {ids:?}"
        );
        assert!(
            ids.iter().all(|(_, signed)| *signed),
            "kind {kind} must be signed before its first send"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_save_completes_quorum_cancelled_relays() {
    let (_directory, app, relay, label) = quorum_app();

    app.publish_user_profile(&label, named_profile("Chosen Heron"), two_relay_bootstrap())
        .await
        .expect("the first acknowledgement confirms the save");

    assert_completed_to_slow_relay(&relay, &[KIND_NOSTR_METADATA]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_list_save_completes_quorum_cancelled_relays() {
    let (_directory, app, relay, label) = quorum_app();

    app.publish_account_follow_list(&label, &[], two_relay_bootstrap())
        .await
        .expect("the first acknowledgement confirms the save");

    assert_completed_to_slow_relay(&relay, &[KIND_NOSTR_CONTACT_LIST]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_save_completes_quorum_cancelled_relays() {
    let (_directory, app, relay, label) = quorum_app();

    app.publish_account_relay_lists(&label, two_relay_bootstrap())
        .await
        .expect("the first acknowledgement confirms the save");

    assert_completed_to_slow_relay(
        &relay,
        &[KIND_NIP65_RELAY_LIST, KIND_MARMOT_INBOX_RELAY_LIST],
    )
    .await;
}

/// Someone blocked on one relay only is still reachable for every client that
/// reads another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_list_save_completes_quorum_cancelled_relays() {
    let (_directory, mut app, relay, label) = quorum_app();
    // An edit first reads the current list from the relays: none is there.
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        None,
        relay.clone(),
        Arc::new(MemberResolutionDirectoryFetcher::default()),
        false,
    );
    app.publish_account_relay_lists(&label, two_relay_bootstrap())
        .await
        .unwrap();
    let blocked = nostr::prelude::Keys::generate().public_key().to_hex();

    app.set_user_blocked(&label, &blocked, true)
        .await
        .expect("the first acknowledgement confirms the block");

    assert_completed_to_slow_relay(&relay, &[nostr_directory::MUTE_LIST_KIND]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sticker_list_save_completes_quorum_cancelled_relays() {
    // Sticker reads go to real relays; publishes go to the scripted one.
    let reads = [
        nostr_sdk::local_relay::MockRelay::run().await.unwrap(),
        nostr_sdk::local_relay::MockRelay::run().await.unwrap(),
    ];
    let urls = vec![
        reads[0].url().await.to_string(),
        reads[1].url().await.to_string(),
    ];
    let directory = tempfile::tempdir().unwrap();
    let label = AccountHome::open(directory.path())
        .create_nostr_account()
        .unwrap()
        .label;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    relay.accept_first_endpoint_only();
    let app = MarmotApp::with_relays_and_config(
        directory.path(),
        urls,
        MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    )
    .with_test_relay_client(relay.clone());
    let author = nostr::prelude::Keys::generate().public_key().to_hex();

    app.uninstall_sticker_pack(&label, &format!("30031:{author}:pack"))
        .await
        .expect("the first acknowledgement confirms the change");

    let (_, sent_to) = relay
        .attempted_routes()
        .into_iter()
        .find(|(kind, _)| *kind == 10031)
        .expect("the installed list is published");
    assert_completed_to(&relay, sent_to[1].as_str(), &[10031]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generated_bootstrap_completes_quorum_cancelled_relays() {
    let (_directory, app, relay, label) = quorum_app();
    let profile = bootstrap_profile();

    app.publish_generated_account_bootstrap(&label, two_relay_bootstrap(), &profile)
        .await
        .expect("the first acknowledgement confirms bootstrap");

    assert_completed_to_slow_relay(
        &relay,
        &[
            KIND_NIP65_RELAY_LIST,
            KIND_MARMOT_INBOX_RELAY_LIST,
            KIND_NOSTR_CONTACT_LIST,
            KIND_NOSTR_METADATA,
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fully_acknowledged_profile_save_schedules_no_completion() {
    let directory = tempfile::tempdir().unwrap();
    let account = AccountHome::open(directory.path())
        // Production accounts are labelled by id; the copy registry
        // resolves the account that way before scheduling.
        .create_nostr_account()
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(directory.path(), FAST).with_test_relay_client(relay.clone());

    app.publish_user_profile(
        &account.label,
        UserProfileMetadata::default(),
        two_relay_bootstrap(),
    )
    .await
    .unwrap();
    let copies = app
        .inner
        .public_indexer_copy_tasks
        .lock()
        .unwrap()
        .by_account
        .remove(&account.account_id_hex)
        .unwrap_or_default();
    for copy in copies {
        copy.await.unwrap();
    }
    let attempts = relay.attempted_routes();
    assert_eq!(relay.accepted_routes(), attempts);
    assert_eq!(
        attempts,
        vec![(KIND_NOSTR_METADATA, vec![endpoint(FAST), endpoint(SLOW)])],
        "relays that acknowledged must not be sent the record again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successive_saves_of_one_kind_author_strictly_increasing_timestamps() {
    let (_directory, app, relay, label) = quorum_app();

    for name in ["First", "Second", "Third"] {
        app.publish_user_profile(&label, named_profile(name), two_relay_bootstrap())
            .await
            .unwrap();
        app.publish_account_follow_list(&label, &[], two_relay_bootstrap())
            .await
            .unwrap();
    }

    // Relays keep the lower event id on a `created_at` tie, so a completion
    // that lands after a same-second newer save could otherwise win.
    for kind in [KIND_NOSTR_METADATA, KIND_NOSTR_CONTACT_LIST] {
        let mut authored = Vec::new();
        for event in relay.attempted_events() {
            if event.kind == kind && !authored.iter().any(|(id, _)| *id == event.id) {
                authored.push((event.id, event.created_at));
            }
        }
        assert_eq!(authored.len(), 3, "kind {kind} authors one event per save");
        assert!(
            authored.windows(2).all(|pair| pair[0].1 < pair[1].1),
            "kind {kind} versions must have strictly increasing created_at: {authored:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rapid_profile_saves_cache_the_authored_timestamp() {
    let (_directory, app, relay, label) = quorum_app();
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let save = |name: &'static str| {
        runtime.publish_user_profile(&label, named_profile(name), two_relay_bootstrap())
    };
    save("First").await.unwrap();
    save("Second").await.unwrap();
    let returned = save("Third").await.unwrap();

    let authored = newest_authored(&relay, KIND_NOSTR_METADATA);
    assert_eq!(
        returned.created_at, authored,
        "the returned profile must carry the published event's timestamp"
    );
    // A late copy of the second save must not replace the third.
    let account_id_hex = app.account_home().account(&label).unwrap().account_id_hex;
    app.directory()
        .remember_directory_profile_if_newer_for_test(
            &account_id_hex,
            &UserProfileMetadata {
                name: Some("Second".into()),
                created_at: authored - 1,
                ..UserProfileMetadata::default()
            },
        )
        .unwrap();
    let cached = app
        .directory()
        .directory_entry_for_account_id(&account_id_hex)
        .unwrap()
        .and_then(|entry| entry.profile)
        .unwrap();
    assert_eq!(cached.name.as_deref(), Some("Third"));
    assert_eq!(cached.created_at, authored);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopened_app_authors_after_previously_published_versions() {
    let (directory, app, relay, label) = quorum_app();
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    for name in ["First", "Second", "Third"] {
        runtime
            .publish_user_profile(&label, named_profile(name), two_relay_bootstrap())
            .await
            .unwrap();
        app.publish_account_relay_lists(&label, two_relay_bootstrap())
            .await
            .unwrap();
    }
    runtime.shutdown().await;
    drop(runtime);
    drop(app);

    let reopened =
        MarmotApp::with_relay(directory.path(), FAST).with_test_relay_client(relay.clone());
    let profile_floor = newest_authored(&relay, KIND_NOSTR_METADATA);
    let relay_list_floor = newest_authored(&relay, KIND_NIP65_RELAY_LIST);
    let attempted_before = relay.attempted_events().len();
    reopened
        .publish_user_profile(&label, named_profile("Fourth"), two_relay_bootstrap())
        .await
        .unwrap();
    reopened
        .publish_account_relay_lists(&label, two_relay_bootstrap())
        .await
        .unwrap();

    let after = relay.attempted_events().split_off(attempted_before);
    for (kind, floor) in [
        (KIND_NOSTR_METADATA, profile_floor),
        (KIND_NIP65_RELAY_LIST, relay_list_floor),
    ] {
        let created_at = after
            .iter()
            .find(|event| event.kind == kind)
            .map(|event| event.created_at)
            .unwrap();
        assert!(
            created_at > floor,
            "kind {kind} after reopen authored {created_at}, not after {floor}"
        );
    }
}

/// Wait until `SLOW` accepted every `kind` record on its own.
async fn wait_for_slow_acceptance(relay: &ScriptedPushRelayClient, kinds: &[u64]) {
    wait_for_acceptance(relay, SLOW, kinds).await;
}

async fn wait_for_acceptance(relay: &ScriptedPushRelayClient, cut_off: &str, kinds: &[u64]) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let routes = relay.accepted_routes();
            if kinds
                .iter()
                .all(|kind| routes.contains(&(*kind, vec![endpoint(cut_off)])))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "acknowledged kinds {kinds:?} never reached the cut-off relay; routes: {:?}",
            relay.accepted_routes()
        )
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_batch_completes_acknowledged_records_when_another_fails() {
    for (failing, acknowledged) in [
        (KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST),
        (KIND_NIP65_RELAY_LIST, KIND_MARMOT_INBOX_RELAY_LIST),
    ] {
        let (_directory, app, relay, label) = quorum_app();
        relay.fail_publishes_of_kind(failing);

        app.publish_account_relay_lists(&label, two_relay_bootstrap())
            .await
            .expect_err("a failed record still fails the save");

        wait_for_slow_acceptance(&relay, &[acknowledged]).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_batch_completes_acknowledged_records_when_another_fails() {
    let (_directory, app, relay, label) = quorum_app();
    relay.fail_publishes_of_kind(KIND_NIP65_RELAY_LIST);

    app.publish_generated_account_bootstrap(&label, two_relay_bootstrap(), &bootstrap_profile())
        .await
        .is_err()
        .then_some(())
        .expect("a failed record still fails bootstrap");

    wait_for_slow_acceptance(
        &relay,
        &[
            KIND_MARMOT_INBOX_RELAY_LIST,
            KIND_NOSTR_CONTACT_LIST,
            KIND_NOSTR_METADATA,
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_bootstrap_caches_the_authored_profile_timestamp() {
    let (_directory, app, relay, label) = quorum_app();
    let profile = bootstrap_profile();
    for _ in 0..3 {
        app.publish_generated_account_bootstrap(&label, two_relay_bootstrap(), &profile)
            .await
            .unwrap();
    }

    let authored = newest_authored(&relay, KIND_NOSTR_METADATA);
    let account_id_hex = app.account_home().account(&label).unwrap().account_id_hex;
    let cached = app
        .directory()
        .directory_entry_for_account_id(&account_id_hex)
        .unwrap()
        .and_then(|entry| entry.profile)
        .unwrap();
    assert_eq!(
        cached.created_at, authored,
        "bootstrap must cache the signed kind-0 timestamp so a reopen floor stays ahead"
    );
}

/// The version a save replaces may come from another device or app whose clock
/// runs ahead. Relays keep the later version, so a save dated by this device's
/// clock alone would lose to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_is_dated_after_the_version_another_device_wrote() {
    let (_directory, app, relay, label) = quorum_app();
    let ahead = crate::unix_now_seconds() + 60;
    let lists_fast = |tag: &str| vec![vec![tag.to_owned(), FAST.to_owned()]];
    let records = [
        (KIND_NOSTR_METADATA, Vec::new(), r#"{"name":"Elsewhere"}"#),
        (KIND_NOSTR_CONTACT_LIST, Vec::new(), ""),
        (KIND_NIP65_RELAY_LIST, lists_fast("r"), ""),
        (KIND_MARMOT_INBOX_RELAY_LIST, lists_fast("relay"), ""),
    ];
    for (kind, tags, content) in records.clone() {
        let event = written_elsewhere(&app, &label, kind, tags, content, ahead).await;
        see(&app, event);
    }

    app.publish_user_profile(&label, named_profile("Here"), two_relay_bootstrap())
        .await
        .unwrap();
    app.publish_account_follow_list(&label, &["22".repeat(32).as_str()], two_relay_bootstrap())
        .await
        .unwrap();
    app.publish_account_relay_lists(&label, two_relay_bootstrap())
        .await
        .unwrap();

    let losing = records
        .map(|(kind, ..)| (kind, newest_authored(&relay, kind)))
        .into_iter()
        .filter(|(_, created_at)| *created_at <= ahead)
        .collect::<Vec<_>>();
    assert_eq!(losing, [], "saves not dated after the version from {ahead}");
}

/// A record of this account that another device or app wrote.
async fn written_elsewhere(
    app: &MarmotApp,
    label: &str,
    kind: u64,
    tags: Vec<Vec<String>>,
    content: &str,
    created_at: u64,
) -> NostrTransportEvent {
    let account = app.account_home().account(label).unwrap();
    let signer = app.account_signer_for_summary(&account).unwrap();
    let event = NostrTransportEvent::new_unsigned_at(
        account.account_id_hex,
        kind,
        tags,
        content.to_owned(),
        created_at,
    );
    transport_nostr_adapter::sign_transport_event_for_publish(signer.as_nostr_signer(), &event)
        .await
        .unwrap()
}

/// Let this device see `event` without asking for it.
fn see(app: &MarmotApp, event: NostrTransportEvent) {
    app.directory()
        .ingest_directory_relay_event(DirectoryRelayEventRecord {
            endpoints: vec![endpoint(FAST)],
            event,
        })
        .unwrap();
}

/// A save is dated after every version this device has seen, so it must also
/// start from the newest one. That one can arrive while the save waits for a
/// relay that still answers with an older profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_save_keeps_a_newer_version_that_arrives_while_a_relay_answers() {
    let (_directory, mut app, relay, label) = quorum_app();
    let now = crate::unix_now_seconds();
    let older = r#"{"name":"Before","banner":"https://example.test/old.png","website":"https://old.example"}"#;
    let newer = r#"{"name":"Elsewhere","banner":"https://example.test/new.png","website":"https://new.example"}"#;
    let older = written_elsewhere(&app, &label, KIND_NOSTR_METADATA, vec![], older, now - 60).await;
    let newer = written_elsewhere(&app, &label, KIND_NOSTR_METADATA, vec![], newer, now).await;
    let lagging = Arc::new(MemberResolutionDirectoryFetcher::default());
    lagging.events.lock().unwrap().push(older);
    let (asked, answer) = lagging.hold_fetches_for_kind(KIND_NOSTR_METADATA);
    app.inner_mut().relay_plane =
        MarmotRelayPlane::new_with_directory_fetcher_for_test(None, relay.clone(), lagging, false);
    let runtime = crate::MarmotAppRuntime::new(app.clone());

    let mut save = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .publish_user_profile(&label, named_profile("Here"), two_relay_bootstrap())
                .await
        }
    });
    tokio::select! {
        () = asked.notified() => {}
        ended = &mut save => panic!("the save ended before it asked a relay: {ended:?}"),
    }
    see(&app, newer);
    answer.notify_one();
    save.await.unwrap().expect("save the profile");

    let sent = relay
        .attempted_events()
        .into_iter()
        .find(|event| event.kind == KIND_NOSTR_METADATA)
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&sent.content).unwrap(),
        serde_json::json!({
            "name": "Here",
            "banner": "https://example.test/new.png",
            "website": "https://new.example",
        })
    );
    runtime.shutdown().await;
}

/// A version that arrives once the save has read the profile is not part of
/// it, so the save must not be dated after that version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_save_does_not_outdate_a_version_it_did_not_read() {
    let (_directory, mut app, relay, label) = quorum_app();
    let ahead = crate::unix_now_seconds() + 60;
    let content = r#"{"name":"Elsewhere"}"#;
    let unread = written_elsewhere(&app, &label, KIND_NOSTR_METADATA, vec![], content, ahead).await;
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        None,
        relay.clone(),
        Arc::new(MemberResolutionDirectoryFetcher::default()),
        false,
    );
    let runtime = crate::MarmotAppRuntime::new(app.clone());

    let edit = |_| {
        see(&app, unread);
        named_profile("Here")
    };
    runtime
        .update_user_profile(&label, edit, two_relay_bootstrap())
        .await
        .expect("save the profile");

    let saved = newest_authored(&relay, KIND_NOSTR_METADATA);
    assert!(saved < ahead, "{saved} replaces the version from {ahead}");
    let account_id_hex = app.account_home().account(&label).unwrap().account_id_hex;
    let kept = app
        .directory()
        .directory_entry_for_account_id(&account_id_hex)
        .unwrap()
        .and_then(|entry| entry.profile)
        .unwrap();
    assert_eq!(kept.name.as_deref(), Some("Elsewhere"));
    assert_eq!(kept.created_at, ahead);
    runtime.shutdown().await;
}

/// A version dated beyond the directory's future limit was stored while a clock
/// was wrong, here by another app. Relays would refuse a save dated after it,
/// and it must not come back over the save: the next partial one would undo the
/// first. It still counts for what the user did not change, not the version
/// before it, which a relay that refused it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_beyond_the_future_limit_neither_dates_nor_undoes_a_profile_save() {
    let (_directory, mut app, relay, label) = quorum_app();
    let account_id_hex = app.account_home().account(&label).unwrap().account_id_hex;
    let now = crate::unix_now_seconds();
    let beyond = now + app.inner.config.directory_max_future_skew.as_secs() + 60;
    let held = UserProfileMetadata {
        about: Some("Elsewhere".into()),
        lud16: Some("new@pay.example".into()),
        created_at: beyond,
        ..named_profile("Elsewhere")
    };
    app.directory()
        .remember_directory_profile(&account_id_hex, &held)
        .unwrap();
    let older = r#"{"name":"Before","about":"Before","lud16":"old@pay.example"}"#;
    let older = written_elsewhere(&app, &label, KIND_NOSTR_METADATA, vec![], older, now - 60).await;
    let lagging = Arc::new(MemberResolutionDirectoryFetcher::default());
    lagging.events.lock().unwrap().push(older);
    app.inner_mut().relay_plane =
        MarmotRelayPlane::new_with_directory_fetcher_for_test(None, relay.clone(), lagging, false);
    let runtime = crate::MarmotAppRuntime::new(app.clone());

    let name = |current| UserProfileMetadata {
        name: Some("Here".into()),
        ..current
    };
    let about = |current| UserProfileMetadata {
        about: Some("Here".into()),
        ..current
    };
    runtime
        .update_user_profile(&label, name, two_relay_bootstrap())
        .await
        .expect("save the name");
    runtime
        .update_user_profile(&label, about, two_relay_bootstrap())
        .await
        .expect("save the about text");

    let saved = relay
        .attempted_events()
        .into_iter()
        .filter(|event| event.kind == KIND_NOSTR_METADATA)
        .max_by_key(|event| event.created_at)
        .unwrap();
    assert!(saved.created_at < beyond, "dated after {beyond}: {saved:?}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&saved.content).unwrap(),
        serde_json::json!({"name": "Here", "about": "Here", "lud16": "new@pay.example"})
    );
    runtime.shutdown().await;
}

const MINUTE: u64 = 60;
const DAY: u64 = 24 * 60 * MINUTE;
const RECORD_KINDS: [u64; 4] = [
    KIND_NOSTR_METADATA,
    KIND_NOSTR_CONTACT_LIST,
    KIND_NIP65_RELAY_LIST,
    KIND_MARMOT_INBOX_RELAY_LIST,
];

/// [`quorum_app`] under a clock the test moves, and the second it starts at.
fn clocked_quorum_app() -> (
    tempfile::TempDir,
    MarmotApp,
    Arc<ScriptedPushRelayClient>,
    String,
    ManualSessionClock,
    u64,
) {
    let (directory, app, relay, label) = quorum_app();
    let clock = ManualSessionClock::from_system_now();
    let now = clock.wall_secs();
    let app = app.with_session_clock_for_test(clock.clone());
    (directory, app, relay, label, clock, now)
}

fn reopened(
    directory: &tempfile::TempDir,
    relay: &Arc<ScriptedPushRelayClient>,
    clock: &ManualSessionClock,
) -> MarmotApp {
    MarmotApp::with_relay(directory.path(), FAST)
        .with_test_relay_client(relay.clone())
        .with_session_clock_for_test(clock.clone())
}

/// Every relay refuses these records, as relays do with a date too far ahead.
fn refuse_records(relay: &ScriptedPushRelayClient, kinds: &[u64]) {
    for kind in kinds {
        for url in [FAST, SLOW] {
            relay.refuse_publishes_of_kind_at(
                *kind,
                url,
                TransportEndpointRejectionCategory::Invalid,
            );
        }
    }
}

/// Save each of [`RECORD_KINDS`] once, whatever the relays answer.
async fn save_every_record(app: &MarmotApp, label: &str) {
    let _ = app
        .publish_account_relay_lists(label, two_relay_bootstrap())
        .await;
    let _ = app
        .publish_user_profile(label, named_profile("Saved"), two_relay_bootstrap())
        .await;
    let _ = app
        .publish_account_follow_list(label, &[], two_relay_bootstrap())
        .await;
}

/// The dates of the versions of `kind` sent so far.
fn authored_dates(relay: &ScriptedPushRelayClient, kind: u64) -> BTreeSet<u64> {
    let sent = relay.attempted_events().into_iter();
    sent.filter(|event| event.kind == kind)
        .map(|event| event.created_at)
        .collect()
}

/// While this device's clock was a day ahead, relays refused what it saved.
/// With the clock right again, the dates left behind must not date the next
/// saves, or relays refuse them too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_save_from_beyond_the_future_limit_does_not_date_later_ones() {
    let (_directory, app, relay, label, clock, now) = clocked_quorum_app();
    clock.advance_secs(DAY);
    // Generated setup keeps its profile here before a relay has it.
    let kept = UserProfileMetadata {
        created_at: clock.wall_secs() - 1,
        ..named_profile("Kept")
    };
    app.directory()
        .remember_directory_profile(&label, &kept)
        .unwrap();
    refuse_records(&relay, &RECORD_KINDS);
    save_every_record(&app, &label).await;

    clock.set_wall_ms(now * 1000);
    relay.stop_refusing_publishes();
    // A setup that starts again publishes the same four records.
    app.publish_generated_account_bootstrap(&label, two_relay_bootstrap(), &kept)
        .await
        .unwrap();
    save_every_record(&app, &label).await;

    for kind in RECORD_KINDS {
        assert_eq!(
            authored_dates(&relay, kind),
            BTreeSet::from([now, now + 1, now + DAY]),
            "kind {kind}: the refused save and the two after it"
        );
    }
}

/// Relays took the saves made ten minutes ahead, and refused those a day
/// ahead. They keep the first over any dated earlier, so the next saves
/// follow those and not the refused ones, also after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_refused_save_the_accepted_one_before_it_dates_later_ones() {
    let (directory, app, relay, label, clock, now) = clocked_quorum_app();
    let accepted = now + 10 * MINUTE;
    clock.set_wall_ms(accepted * 1000);
    save_every_record(&app, &label).await;
    clock.set_wall_ms((now + DAY) * 1000);
    refuse_records(&relay, &RECORD_KINDS);
    save_every_record(&app, &label).await;
    drop(app);

    clock.set_wall_ms(now * 1000);
    relay.stop_refusing_publishes();
    save_every_record(&reopened(&directory, &relay, &clock), &label).await;

    for kind in RECORD_KINDS {
        assert_eq!(
            authored_dates(&relay, kind),
            BTreeSet::from([accepted, accepted + 1, now + DAY]),
            "kind {kind}: the accepted save, the refused one and the one after them"
        );
    }
}

/// The save that takes the place of a refused one counts itself: without an
/// answer it dates the next ones, also after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_save_after_a_refused_one_dates_later_ones() {
    let (directory, app, relay, label, clock, now) = clocked_quorum_app();
    let accepted = now + 10 * MINUTE;
    clock.set_wall_ms(accepted * 1000);
    save_every_record(&app, &label).await;
    clock.set_wall_ms((now + DAY) * 1000);
    refuse_records(&relay, &RECORD_KINDS);
    save_every_record(&app, &label).await;

    clock.set_wall_ms(now * 1000);
    relay.stop_refusing_publishes();
    relay.fail_publishes_as_possibly_exposed();
    save_every_record(&app, &label).await;
    save_every_record(&app, &label).await;
    drop(app);
    save_every_record(&reopened(&directory, &relay, &clock), &label).await;

    let after_the_accepted_one = (accepted..=accepted + 3).chain([now + DAY]);
    let expected = after_the_accepted_one.collect::<BTreeSet<_>>();
    for kind in RECORD_KINDS {
        assert_eq!(authored_dates(&relay, kind), expected, "kind {kind}");
    }
}

/// A save whose answer never came may be on a relay, and this device's clock
/// may have fallen behind since. So the next saves are dated after it, also
/// after a restart, until relays refuse a date that far ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_save_dates_later_ones_until_relays_refuse() {
    let (directory, app, relay, label, clock, now) = clocked_quorum_app();
    clock.advance_secs(DAY);
    relay.fail_publishes_as_possibly_exposed();
    save_every_record(&app, &label).await;
    drop(app);

    clock.set_wall_ms(now * 1000);
    relay.allow_publishes();
    refuse_records(&relay, &RECORD_KINDS);
    let app = reopened(&directory, &relay, &clock);
    save_every_record(&app, &label).await;
    let unanswered_and_refused = BTreeSet::from([now + DAY, now + DAY + 1]);
    for kind in RECORD_KINDS {
        assert_eq!(authored_dates(&relay, kind), unanswered_and_refused);
    }

    relay.stop_refusing_publishes();
    save_every_record(&app, &label).await;
    for kind in RECORD_KINDS {
        assert!(authored_dates(&relay, kind).contains(&now), "kind {kind}");
    }
}

/// A relay can take one list of a save and refuse the other. The save fails,
/// but the list it took still dates the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_accepted_in_part_dates_later_ones_record_by_record() {
    let (_directory, app, relay, label, clock, now) = clocked_quorum_app();
    clock.advance_secs(DAY);
    refuse_records(&relay, &[KIND_MARMOT_INBOX_RELAY_LIST]);
    app.publish_account_relay_lists(&label, two_relay_bootstrap())
        .await
        .expect_err("the inbox list is refused");

    clock.set_wall_ms(now * 1000);
    relay.stop_refusing_publishes();
    app.publish_account_relay_lists(&label, two_relay_bootstrap())
        .await
        .unwrap();

    assert_eq!(
        authored_dates(&relay, KIND_NIP65_RELAY_LIST),
        BTreeSet::from([now + DAY, now + DAY + 1])
    );
    assert_eq!(
        authored_dates(&relay, KIND_MARMOT_INBOX_RELAY_LIST),
        BTreeSet::from([now, now + DAY])
    );
}

/// A relay that answers `duplicate` holds the version, as after a lost answer.
/// It dates the next saves, although another relay refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_that_a_relay_holds_already_dates_later_ones() {
    let (_directory, app, relay, label, clock, now) = clocked_quorum_app();
    clock.advance_secs(DAY);
    for kind in RECORD_KINDS {
        for (url, answer) in [
            (FAST, TransportEndpointRejectionCategory::Duplicate),
            (SLOW, TransportEndpointRejectionCategory::Invalid),
        ] {
            relay.refuse_publishes_of_kind_at(kind, url, answer);
        }
    }
    save_every_record(&app, &label).await;

    clock.set_wall_ms(now * 1000);
    relay.stop_refusing_publishes();
    save_every_record(&app, &label).await;

    for kind in RECORD_KINDS {
        assert_eq!(
            authored_dates(&relay, kind),
            BTreeSet::from([now + DAY, now + DAY + 1]),
            "kind {kind}"
        );
    }
}

fn newest_authored(relay: &ScriptedPushRelayClient, kind: u64) -> u64 {
    relay
        .attempted_events()
        .into_iter()
        .filter(|event| event.kind == kind)
        .map(|event| event.created_at)
        .max()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopened_app_authors_follow_lists_after_previous_versions() {
    let (directory, app, relay, label) = quorum_app();
    let followed = "22".repeat(32);
    app.publish_account_follow_list(&label, &[], two_relay_bootstrap())
        .await
        .unwrap();
    app.publish_account_follow_list(&label, &[followed.as_str()], two_relay_bootstrap())
        .await
        .unwrap();
    let floor = newest_authored(&relay, KIND_NOSTR_CONTACT_LIST);
    drop(app);

    let reopened =
        MarmotApp::with_relay(directory.path(), FAST).with_test_relay_client(relay.clone());
    reopened
        .publish_account_follow_list(&label, &[], two_relay_bootstrap())
        .await
        .unwrap();

    assert!(
        newest_authored(&relay, KIND_NOSTR_CONTACT_LIST) > floor,
        "a follow list saved after reopening must be newer than {floor}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopened_app_authors_after_versions_from_failed_batches() {
    let (directory, app, relay, label) = quorum_app();
    relay.fail_publishes_of_kind(KIND_NIP65_RELAY_LIST);
    let profile = UserProfileMetadata {
        name: Some("Bootstrap".into()),
        created_at: 42,
        ..UserProfileMetadata::default()
    };
    for _ in 0..3 {
        assert!(
            app.publish_generated_account_bootstrap(&label, two_relay_bootstrap(), &profile)
                .await
                .is_err()
        );
    }
    let floor = newest_authored(&relay, KIND_NOSTR_METADATA);
    drop(app);
    relay.allow_all_publish_kinds();

    let reopened =
        MarmotApp::with_relay(directory.path(), FAST).with_test_relay_client(relay.clone());
    reopened
        .publish_user_profile(&label, named_profile("Edited"), two_relay_bootstrap())
        .await
        .unwrap();

    assert!(
        newest_authored(&relay, KIND_NOSTR_METADATA) > floor,
        "a profile edit after reopening must be newer than failed-batch version {floor}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resumed_indexer_copy_authors_after_the_persisted_floor() {
    let (directory, app, relay, label) = quorum_app();
    let kinds = [
        KIND_NOSTR_METADATA,
        KIND_NIP65_RELAY_LIST,
        KIND_MARMOT_INBOX_RELAY_LIST,
    ];
    let future = crate::unix_now_seconds() + 60;
    for kind in kinds {
        app.account_home()
            .advance_replaceable_record_floor(&label, kind, future)
            .unwrap();
    }
    app.publish_account_relay_lists(&label, two_relay_bootstrap())
        .await
        .unwrap();
    app.publish_user_profile(&label, named_profile("Saved"), two_relay_bootstrap())
        .await
        .unwrap();
    let floors = kinds.map(|kind| {
        let saved = newest_authored(&relay, kind);
        assert!(saved > future);
        (kind, saved)
    });
    drop(app);

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let reopened =
        MarmotApp::with_relay(directory.path(), FAST).with_test_relay_client(relay.clone());
    let status = reopened.account_relay_list_status(&label).unwrap();
    let copy = reopened
        .prepare_generated_account_indexer_copy(
            &label,
            &status,
            &named_profile("Saved"),
            &[endpoint("wss://index.example")],
        )
        .await
        .unwrap()
        .expect("indexers configured");
    copy.run().await;

    let routes = relay.accepted_routes();
    assert_eq!(routes.len(), floors.len());
    for (kind, floor) in floors {
        assert!(routes.contains(&(kind, vec![endpoint("wss://index.example")])));
        assert!(
            newest_authored(&relay, kind) > floor,
            "resumed indexer copy of kind {kind} must be authored after {floor}"
        );
    }
}

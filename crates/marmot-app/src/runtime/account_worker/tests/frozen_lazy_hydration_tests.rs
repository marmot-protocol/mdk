use std::collections::HashSet;
use std::sync::Arc;

use cgka_traits::{
    GroupId, IngestOutcome, InputRejectionCategory, MemberId, MessageId, Timestamp,
    TransportDelivery, TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint,
    TransportEnvelope, TransportMessage, TransportSource,
};
use marmot_account::AccountHome;
use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp as NostrTimestamp};
use tokio::sync::oneshot;
use transport_nostr_adapter::NostrRelayEvent;
use transport_nostr_peeler::NostrTransportEvent;

use super::*;
use crate::tests::{
    ScriptedPushRelayClient, client_on_app_relay_plane, remember_test_member_inbox,
};
use crate::{
    AppClient, CursorPersistence, MarmotApp, MarmotAppConfig, MarmotAppRuntime,
    NotificationCollectionStatus, NotificationWakeSource,
};

const RELAY_URL: &str = "wss://relay.example";

struct ThreeGroupFixture {
    alice_dir: tempfile::TempDir,
    _bob_dir: tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    _bob_app: MarmotApp,
    bob: AppClient,
    group_a: GroupId,
    group_b: GroupId,
    group_c: GroupId,
    cursor_before: Option<u64>,
}

async fn deliver_new_events_to_plane(
    relay: &ScriptedPushRelayClient,
    from: usize,
    plane: &transport_nostr::MarmotRelayPlane,
) -> usize {
    let events = relay.published_events.lock().unwrap()[from..].to_vec();
    let next = from + events.len();
    for event in events {
        let _ = plane
            .handle_relay_event_for_test(NostrRelayEvent {
                endpoint: TransportEndpoint(RELAY_URL.to_owned()),
                subscription_id: Some("frozen-lazy-hydration".to_owned()),
                event,
            })
            .await;
    }
    next
}

async fn subscribe_read_state(
    runtime: &MarmotAppRuntime,
    account: &str,
) -> tokio::sync::watch::Receiver<Arc<crate::client::read_state::ReadState>> {
    let (respond, subscribed) = oneshot::channel();
    runtime
        .accounts()
        .worker_commands(account)
        .await
        .unwrap()
        .send(AccountWorkerCommand::SubscribeReadStateForTest { respond })
        .await
        .unwrap();
    subscribed
        .await
        .unwrap()
        .expect("worker publishes read state")
}

async fn setup_three_groups_for_alice_and_bob() -> ThreeGroupFixture {
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice_account = AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob_account = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let alice_app = MarmotApp::with_relay_and_config(
        alice_dir.path(),
        RELAY_URL,
        MarmotAppConfig::white_noise(),
    )
    .with_test_relay_client(relay.clone());
    let bob_app =
        MarmotApp::with_relay_and_config(bob_dir.path(), RELAY_URL, MarmotAppConfig::white_noise())
            .with_test_relay_client(relay.clone());

    remember_test_member_inbox(&alice_app, &bob_account.account_id_hex, RELAY_URL);
    remember_test_member_inbox(&bob_app, &alice_account.account_id_hex, RELAY_URL);
    alice_app
        .set_local_notifications_enabled("alice", true)
        .unwrap();

    let mut alice = client_on_app_relay_plane(&alice_app, "alice").await;
    alice.publish_key_package().await.unwrap();
    let mut bob = client_on_app_relay_plane(&bob_app, "bob").await;

    let mut cursor = relay.published_events.lock().unwrap().len();
    let mut group_ids = Vec::with_capacity(3);
    for name in ["Group A", "Group B", "Group C"] {
        let group = bob
            .create_group(name, &[alice_account.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture member");
        cursor = deliver_new_events_to_plane(&relay, cursor, &alice_app.inner.relay_plane).await;
        alice.sync().await.unwrap();
        alice.accept_group_invite(&group).unwrap();
        group_ids.push(group);
    }

    // Deliver one initial message in Group A while Advance is active so Alice
    // has a non-None durable transport cursor before reopening Frozen.
    bob.send(&group_ids[0], b"baseline message").await.unwrap();
    let _ = deliver_new_events_to_plane(&relay, cursor, &alice_app.inner.relay_plane).await;
    alice.sync().await.unwrap();

    let cursor_before = alice_app
        .load_state("alice")
        .unwrap()
        .last_transport_timestamp;
    assert!(
        cursor_before.is_some(),
        "baseline Advance sync must establish a durable transport cursor"
    );

    drop(alice);
    alice_app.close_storage().unwrap();
    drop(alice_app);

    ThreeGroupFixture {
        alice_dir,
        _bob_dir: bob_dir,
        relay,
        _bob_app: bob_app,
        bob,
        group_a: group_ids[0].clone(),
        group_b: group_ids[1].clone(),
        group_c: group_ids[2].clone(),
        cursor_before,
    }
}

fn open_alice_app(
    alice_dir: &tempfile::TempDir,
    relay: &Arc<ScriptedPushRelayClient>,
    cursor_persistence: CursorPersistence,
) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        alice_dir.path(),
        RELAY_URL,
        MarmotAppConfig::white_noise().with_cursor_persistence(cursor_persistence),
    )
    .with_test_relay_client(relay.clone())
}

fn signed_unknown_group_event(created_at: u64) -> NostrTransportEvent {
    let keys = Keys::generate();
    let unknown_route_hex = hex::encode([0x5a_u8; 32]);
    let event = EventBuilder::new(Kind::Custom(445), "opaque-unknown-group-payload")
        .tag(Tag::parse(["h", &unknown_route_hex]).unwrap())
        .custom_created_at(NostrTimestamp::from(created_at))
        .finalize(&keys)
        .unwrap();
    NostrTransportEvent {
        id: event.id.to_hex(),
        pubkey: event.pubkey.to_hex(),
        created_at: event.created_at.as_secs(),
        kind: u64::from(event.kind.as_u16()),
        tags: event
            .tags
            .iter()
            .map(|tag| tag.as_slice().to_vec())
            .collect(),
        content: event.content,
        sig: Some(event.sig.to_string()),
    }
}

/// Opening a multi-group account under `CursorPersistence::Frozen` (the iOS
/// NSE runtime path) must hydrate 0 groups at open, hydrate ONLY the targeted
/// group on an incoming push while decrypting/projecting its notification and
/// preserving the frozen cursor, reuse that group on a second push, ignore
/// unknown-group traffic without hydrating unrelated groups, and leave normal
/// `CursorPersistence::Advance` open behavior unchanged. Each test-injected
/// push is awaited on the live worker before starting the wake because
/// `ScriptedPushRelayClient` does not replay events across a Frozen wake's
/// fresh activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_runtime_hydrates_only_pushed_group_and_preserves_cursor_and_notification() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;

    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    frozen_runtime.reconcile_accounts().await.unwrap();
    frozen_runtime.catch_up_accounts().await.unwrap();

    // 1) Frozen open + initial catch-up hydrates 0 of 3 groups.
    let read_state = subscribe_read_state(&frozen_runtime, "alice").await;
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        3,
        "Frozen open must keep all 3 groups unhydrated (0 hydrated)"
    );
    {
        let snapshot = read_state.borrow();
        assert!(snapshot.groups[&fx.group_a].awaits_hydration);
        assert!(snapshot.groups[&fx.group_b].awaits_hydration);
        assert!(snapshot.groups[&fx.group_c].awaits_hydration);
    }

    // 2) Push #1 for Group A hydrates ONLY Group A and returns its notification.
    // Wait for the worker to ingest each injected frame before calling
    // `collect_notifications_after_wake`: under `CursorPersistence::Frozen`,
    // `CatchUp` forces a fresh activation whose scope replacement drops
    // unconsumed non-retained test frames that `ScriptedPushRelayClient` does
    // not replay on REQ.
    let cursor = fx.relay.published_events.lock().unwrap().len();
    fx.bob.send(&fx.group_a, b"hello in group A").await.unwrap();
    let (cursor, _) = deliver_and_await_worker_ingest(
        &fx.relay,
        &frozen_runtime,
        &frozen_app,
        cursor,
        "hello in group A",
    )
    .await;

    let wake1 = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake1.error, None);
    assert_eq!(wake1.status, NotificationCollectionStatus::NewData);
    let group_a_hex = hex::encode(fx.group_a.as_slice());
    assert!(
        wake1.notifications.iter().any(|n| {
            n.group_id_hex == group_a_hex && n.preview_text.as_deref() == Some("hello in group A")
        }),
        "expected decrypted notification for Group A, got: {:?}",
        wake1.notifications
    );
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        2,
        "push for Group A must hydrate only Group A (leaving B and C unhydrated)"
    );
    {
        let snapshot = read_state.borrow();
        assert!(!snapshot.groups[&fx.group_a].awaits_hydration);
        assert!(snapshot.groups[&fx.group_b].awaits_hydration);
        assert!(snapshot.groups[&fx.group_c].awaits_hydration);
    }
    assert_eq!(
        frozen_app
            .load_state("alice")
            .unwrap()
            .last_transport_timestamp,
        fx.cursor_before,
        "Frozen wake must not advance durable transport cursor"
    );

    // 3) Push #2 for Group A reuses already-hydrated Group A cleanly.
    fx.bob
        .send(&fx.group_a, b"second push in group A")
        .await
        .unwrap();
    let _ = deliver_and_await_worker_ingest(
        &fx.relay,
        &frozen_runtime,
        &frozen_app,
        cursor,
        "second push in group A",
    )
    .await;

    let wake2 = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake2.error, None);
    assert_eq!(wake2.status, NotificationCollectionStatus::NewData);
    assert!(
        wake2.notifications.iter().any(|n| {
            n.group_id_hex == group_a_hex
                && n.preview_text.as_deref() == Some("second push in group A")
        }),
        "expected second decrypted notification for Group A, got: {:?}",
        wake2.notifications
    );
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        2,
        "second push for Group A must reuse Group A and leave B and C unhydrated"
    );
    assert_eq!(
        frozen_app
            .load_state("alice")
            .unwrap()
            .last_transport_timestamp,
        fx.cursor_before,
        "second Frozen wake must still not advance durable transport cursor"
    );

    // 4) Unknown-group event does not hydrate unrelated groups B and C.
    let unknown_event = signed_unknown_group_event(fx.cursor_before.unwrap_or(1_700_000_000) + 60);
    let _ = frozen_app
        .inner
        .relay_plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: TransportEndpoint(RELAY_URL.to_owned()),
            subscription_id: Some("frozen-unknown".to_owned()),
            event: unknown_event,
        })
        .await;
    frozen_runtime.catch_up_accounts().await.unwrap();
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        2,
        "unknown-group push must not hydrate Groups B or C"
    );

    frozen_runtime.shutdown().await;
    frozen_app.close_storage().unwrap();
    drop(frozen_app);

    // 5) Control: normal CursorPersistence::Advance open still hydrates all 3 groups.
    let live_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Advance);
    let live_runtime = MarmotAppRuntime::new(live_app.clone());
    live_runtime.reconcile_accounts().await.unwrap();
    live_runtime.catch_up_accounts().await.unwrap();
    assert_eq!(
        live_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        0,
        "normal CursorPersistence::Advance open must still hydrate all stored groups"
    );
    live_runtime.shutdown().await;
}

/// Hand bob's newest sends to Alice's relay plane and wait until Alice's
/// worker has ingested `text` on its own and published its `MessageReceived`,
/// so the next wake starts after the event it must report. Returns the next
/// relay cursor and the message's id.
async fn deliver_and_await_worker_ingest(
    relay: &ScriptedPushRelayClient,
    runtime: &MarmotAppRuntime,
    app: &MarmotApp,
    from: usize,
    text: &str,
) -> (usize, String) {
    let mut observed = runtime.subscribe();
    let next = deliver_new_events_to_plane(relay, from, &app.inner.relay_plane).await;
    let message_id_hex = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            match observed.recv().await {
                Ok(MarmotAppEvent::MessageReceived(received))
                    if received.message.plaintext == text =>
                {
                    break received.message.message_id_hex;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before the worker ingested the push")
                }
            }
        }
    })
    .await
    .expect("Alice's worker ingests the pushed message without a wake");
    (next, message_id_hex)
}

/// Wait until the wall clock's Unix second is past `second`. Notification
/// watermarks and retention expiry are `SystemTime` seconds, which paused
/// Tokio time cannot move.
async fn wait_until_clock_passes(second: u64) {
    while crate::notifications::unix_now_seconds() <= second {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Overrun the runtime's bounded event channel so a wake listener lags and
/// the events it held are overwritten.
fn overrun_runtime_events(runtime: &MarmotAppRuntime) {
    for _ in 0..2_048 {
        let _ = runtime.events.send(MarmotAppEvent::LinkedDevicesChanged {
            account_id_hex: String::new(),
            account_label: String::new(),
        });
    }
}

fn wake_previews(wake: &crate::BackgroundNotificationCollection) -> Vec<(String, Option<String>)> {
    wake.notifications
        .iter()
        .map(|n| (n.group_id_hex.clone(), n.preview_text.clone()))
        .collect()
}

/// A `CursorPersistence::Frozen` runtime (the iOS NSE) reports, at the next
/// wake, a message its worker ingested while no wake was collecting, and
/// reports it only once (#3939, #4028). Each push here is ingested and
/// published before its wake starts, as when a relay delivers a message over
/// an open socket ahead of its APNs push.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_wake_reports_message_ingested_before_the_wake_exactly_once() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    frozen_runtime.reconcile_accounts().await.unwrap();
    frozen_runtime.catch_up_accounts().await.unwrap();
    let group_a_hex = hex::encode(fx.group_a.as_slice());

    let mut cursor = fx.relay.published_events.lock().unwrap().len();
    for text in ["hello in group A", "second push in group A"] {
        fx.bob.send(&fx.group_a, text.as_bytes()).await.unwrap();
        cursor =
            deliver_and_await_worker_ingest(&fx.relay, &frozen_runtime, &frozen_app, cursor, text)
                .await
                .0;
        let wake = frozen_runtime
            .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
            .await;
        assert_eq!(wake.error, None);
        assert_eq!(
            wake.status,
            NotificationCollectionStatus::NewData,
            "the wake must report {text:?}, which the worker ingested before the wake began"
        );
        assert_eq!(
            wake_previews(&wake),
            vec![(group_a_hex.clone(), Some(text.to_owned()))]
        );
    }

    let wake = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake.error, None);
    assert_eq!(
        (wake.status, wake_previews(&wake)),
        (NotificationCollectionStatus::NoData, Vec::new()),
        "a wake must not report a message an earlier wake already reported"
    );

    frozen_runtime.shutdown().await;
}

/// When a `CursorPersistence::Frozen` runtime's wake listener falls more
/// than the event channel's capacity behind between wakes, the next wake
/// rebuilds from stored messages: it still reports the message ingested
/// since the previous wake, and not one that wake already reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_lagged_wake_recovers_messages_since_the_last_wake_once() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    frozen_runtime.reconcile_accounts().await.unwrap();
    frozen_runtime.catch_up_accounts().await.unwrap();
    let group_a_hex = hex::encode(fx.group_a.as_slice());
    let reported = (group_a_hex.clone(), Some("reported by wake 1".to_owned()));
    let between = (group_a_hex, Some("ingested between wakes".to_owned()));

    let cursor = fx.relay.published_events.lock().unwrap().len();
    fx.bob
        .send(&fx.group_a, b"reported by wake 1")
        .await
        .unwrap();
    let (cursor, _) = deliver_and_await_worker_ingest(
        &fx.relay,
        &frozen_runtime,
        &frozen_app,
        cursor,
        "reported by wake 1",
    )
    .await;
    let wake1 = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake_previews(&wake1), vec![reported.clone()]);

    fx.bob
        .send(&fx.group_a, b"ingested between wakes")
        .await
        .unwrap();
    deliver_and_await_worker_ingest(
        &fx.relay,
        &frozen_runtime,
        &frozen_app,
        cursor,
        "ingested between wakes",
    )
    .await;
    // Recovery keeps rows observed in its watermark's own second, so let the
    // clock pass the ingest's second: a watermark taken at this wake would
    // then exclude the message.
    wait_until_clock_passes(crate::notifications::unix_now_seconds()).await;
    overrun_runtime_events(&frozen_runtime);

    let wake2 = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake2.error, None);
    assert_eq!(wake2.status, NotificationCollectionStatus::NewData);
    let previews = wake_previews(&wake2);
    assert!(
        previews.contains(&between),
        "a lagged wake must recover the message ingested since the last wake: {previews:?}"
    );
    assert!(
        !previews.contains(&reported),
        "a lagged wake must not repeat what an earlier wake reported: {previews:?}"
    );

    frozen_runtime.shutdown().await;
}

/// A foreground (`CursorPersistence::Advance`) runtime's wake reports only
/// what arrives while it collects: a message the worker ingested before the
/// wake was already delivered live, so the wake must not notify it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advance_wake_does_not_report_message_ingested_before_the_wake() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let live_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Advance);
    let live_runtime = MarmotAppRuntime::new(live_app.clone());
    live_runtime.reconcile_accounts().await.unwrap();
    live_runtime.catch_up_accounts().await.unwrap();

    let cursor = fx.relay.published_events.lock().unwrap().len();
    let text = "seen in the foreground";
    fx.bob.send(&fx.group_a, text.as_bytes()).await.unwrap();
    deliver_and_await_worker_ingest(&fx.relay, &live_runtime, &live_app, cursor, text).await;

    let wake = live_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake.error, None);
    assert_eq!(
        (wake.status, wake_previews(&wake)),
        (NotificationCollectionStatus::NoData, Vec::new()),
        "a foreground runtime's wake must not re-report a message delivered before it"
    );

    live_runtime.shutdown().await;
}

/// A wake the host cancels after it took a message's event off a
/// `CursorPersistence::Frozen` runtime's listener leaves that message to the
/// next wake: a cancelled UniFFI call aborts the wake's task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_cancelled_wake_leaves_drained_messages_to_the_next_wake() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    frozen_runtime.reconcile_accounts().await.unwrap();
    frozen_runtime.catch_up_accounts().await.unwrap();
    let group_a_hex = hex::encode(fx.group_a.as_slice());

    let cursor = fx.relay.published_events.lock().unwrap().len();
    let text = "drained by a cancelled wake";
    fx.bob.send(&fx.group_a, text.as_bytes()).await.unwrap();
    deliver_and_await_worker_ingest(&fx.relay, &frozen_runtime, &frozen_app, cursor, text).await;

    let runtime_for_wake = frozen_runtime.clone();
    let cancelled = tokio::spawn(async move {
        runtime_for_wake
            .collect_notifications_after_wake(30_000, NotificationWakeSource::ApnsNse)
            .await
    });
    // The wake listener is now the channel's only receiver, so once nothing
    // is queued the wake has taken the message's event.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !frozen_runtime.events.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the wake drains the held event");
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());

    let wake = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake.error, None);
    assert_eq!(
        wake_previews(&wake),
        vec![(group_a_hex, Some(text.to_owned()))],
        "the next wake must report what the cancelled wake drained"
    );

    frozen_runtime.shutdown().await;
}

/// Receive a message on a `CursorPersistence::Frozen` runtime, let bob delete
/// it before any wake, optionally overrun the event channel so the wake lags
/// and rebuilds from storage, and check the wake never shows its text.
async fn assert_frozen_wake_withholds_deleted_message(lagged: bool) {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    frozen_runtime.reconcile_accounts().await.unwrap();
    frozen_runtime.catch_up_accounts().await.unwrap();
    let group_a_hex = hex::encode(fx.group_a.as_slice());

    let cursor = fx.relay.published_events.lock().unwrap().len();
    let text = "deleted before the wake";
    fx.bob.send(&fx.group_a, text.as_bytes()).await.unwrap();
    let (cursor, message_id_hex) =
        deliver_and_await_worker_ingest(&fx.relay, &frozen_runtime, &frozen_app, cursor, text)
            .await;
    fx.bob
        .delete_message(&fx.group_a, &message_id_hex)
        .await
        .unwrap();
    deliver_new_events_to_plane(&fx.relay, cursor, &frozen_app.inner.relay_plane).await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !frozen_app
            .reaction_target("alice", &group_a_hex, &message_id_hex)
            .unwrap()
            .is_some_and(|row| row.deleted)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Alice's worker applies the deletion without a wake");
    if lagged {
        overrun_runtime_events(&frozen_runtime);
    }

    let wake = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake.error, None);
    assert!(
        wake.notifications
            .iter()
            .all(|n| n.preview_text.as_deref() != Some(text)),
        "a wake (lagged: {lagged}) must not show a deleted message's text: {:?}",
        wake.notifications
    );

    frozen_runtime.shutdown().await;
}

/// A `CursorPersistence::Frozen` wake never shows the text of a held message
/// that was deleted before the wake reported it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_wake_withholds_a_held_message_deleted_before_the_wake() {
    assert_frozen_wake_withholds_deleted_message(false).await;
}

/// A lagged `CursorPersistence::Frozen` wake, which rebuilds from raw stored
/// events, never shows the text of a message deleted before the wake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_lagged_wake_withholds_a_message_deleted_before_the_wake() {
    assert_frozen_wake_withholds_deleted_message(true).await;
}

/// A `CursorPersistence::Frozen` wake never shows the text of a held message
/// whose disappearing-message retention expired, and storage pruned it,
/// before the wake reported it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_wake_withholds_a_held_message_whose_retention_expired() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    frozen_runtime.reconcile_accounts().await.unwrap();
    frozen_runtime.catch_up_accounts().await.unwrap();
    let group_a_hex = hex::encode(fx.group_a.as_slice());

    let cursor = fx.relay.published_events.lock().unwrap().len();
    let text = "disappears before the wake";
    fx.bob
        .update_message_retention(&fx.group_a, 1)
        .await
        .unwrap();
    fx.bob.send(&fx.group_a, text.as_bytes()).await.unwrap();
    let (_, message_id_hex) =
        deliver_and_await_worker_ingest(&fx.relay, &frozen_runtime, &frozen_app, cursor, text)
            .await;
    wait_until_clock_passes(crate::notifications::unix_now_seconds()).await;
    frozen_app
        .secure_prune_expired_account_app_events(
            "alice",
            &group_a_hex,
            crate::notifications::unix_now_seconds(),
        )
        .unwrap();
    assert!(
        frozen_app
            .reaction_target("alice", &group_a_hex, &message_id_hex)
            .unwrap()
            .is_none(),
        "retention must have pruned the message's row"
    );

    let wake = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake.error, None);
    assert!(
        wake.notifications
            .iter()
            .all(|n| n.preview_text.as_deref() != Some(text)),
        "a wake must not show an expired message's text: {:?}",
        wake.notifications
    );

    frozen_runtime.shutdown().await;
}

/// Direct `AppClient` open under `CursorPersistence::Frozen` also hydrates 0
/// groups at open, ignores unknown-group deliveries without hydrating existing
/// groups, and joins an inbound GiftWrap/Welcome without hydrating unrelated
/// existing groups.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_direct_client_unknown_group_and_welcome_do_not_hydrate_unrelated_groups() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let alice_id_hex = AccountHome::open(fx.alice_dir.path())
        .account("alice")
        .unwrap()
        .account_id_hex;
    let alice_member_id = MemberId::new(hex::decode(&alice_id_hex).unwrap());

    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let mut alice = client_on_app_relay_plane(&frozen_app, "alice").await;

    // 1) Direct client open in Frozen mode hydrates 0 of 3 groups.
    let unhydrated_open: HashSet<GroupId> =
        alice.runtime.unhydrated_group_ids().into_iter().collect();
    assert_eq!(
        unhydrated_open.len(),
        3,
        "Frozen direct client open must hydrate 0 of 3 groups"
    );
    assert!(unhydrated_open.contains(&fx.group_a));
    assert!(unhydrated_open.contains(&fx.group_b));
    assert!(unhydrated_open.contains(&fx.group_c));

    // 2) Unknown-group delivery directly through session/engine ingest hydrates 0 groups.
    let ts = Timestamp(fx.cursor_before.unwrap_or(1_700_000_000) + 10);
    let unknown_delivery = TransportDelivery {
        account_id: alice_member_id,
        group_id_hint: None,
        source: TransportDeliverySource {
            transport: TransportSource("nostr".to_owned()),
            plane: TransportDeliveryPlane::Group,
            endpoint: Some(TransportEndpoint(RELAY_URL.to_owned())),
            subscription_id: Some("frozen-unknown-direct".to_owned()),
            wire: None,
        },
        received_at: ts,
        message: TransportMessage {
            id: MessageId::new([0x99_u8; 32].to_vec()),
            payload: vec![0xaa, 0xbb, 0xcc],
            timestamp: ts,
            causal_deps: Vec::new(),
            source: TransportSource("nostr".to_owned()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: [0x77_u8; 32].to_vec(),
            },
        },
    };
    let ingest = alice
        .runtime
        .ingest_delivery(&unknown_delivery)
        .await
        .unwrap();
    assert_eq!(
        ingest.outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::UnknownGroup,
        }
    );
    assert_eq!(
        alice.runtime.unhydrated_group_ids().len(),
        3,
        "unknown-group delivery must leave all 3 existing groups unhydrated"
    );

    // 3) Inbound GiftWrap / Welcome joins Group D without hydrating Groups A, B, or C.
    let cursor = fx.relay.published_events.lock().unwrap().len();
    let group_d = fx
        .bob
        .create_group("Group D", &[alice_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture member");
    let _ = deliver_new_events_to_plane(&fx.relay, cursor, &frozen_app.inner.relay_plane).await;
    alice.sync().await.unwrap();

    let group_d_hex = hex::encode(group_d.as_slice());
    assert!(
        frozen_app.group("alice", &group_d_hex).unwrap().is_some(),
        "Welcome push in Frozen mode must join Group D"
    );
    let unhydrated_after_welcome: HashSet<GroupId> =
        alice.runtime.unhydrated_group_ids().into_iter().collect();
    assert_eq!(
        unhydrated_after_welcome.len(),
        3,
        "GiftWrap/Welcome for Group D must not hydrate unrelated existing Groups A, B, or C"
    );
    assert!(unhydrated_after_welcome.contains(&fx.group_a));
    assert!(unhydrated_after_welcome.contains(&fx.group_b));
    assert!(unhydrated_after_welcome.contains(&fx.group_c));
    assert!(!unhydrated_after_welcome.contains(&group_d));
    assert_eq!(
        frozen_app
            .load_state("alice")
            .unwrap()
            .last_transport_timestamp,
        fx.cursor_before,
        "Welcome join in Frozen mode must preserve frozen cursor"
    );
    drop(alice);
}

/// Notification reply action (`send_message` on a `CursorPersistence::Frozen`
/// runtime) must lazily hydrate ONLY the target group and leave unrelated
/// groups unhydrated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_runtime_send_reply_hydrates_only_target_group() {
    let fx = setup_three_groups_for_alice_and_bob().await;

    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    frozen_runtime.reconcile_accounts().await.unwrap();
    frozen_runtime.catch_up_accounts().await.unwrap();

    let read_state = subscribe_read_state(&frozen_runtime, "alice").await;
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        3
    );

    frozen_runtime
        .send_message("alice", &fx.group_b, b"quick reply in group B".to_vec())
        .await
        .unwrap();

    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        2,
        "replying to Group B must hydrate only Group B, leaving Groups A and C unhydrated"
    );
    {
        let snapshot = read_state.borrow();
        assert!(snapshot.groups[&fx.group_a].awaits_hydration);
        assert!(!snapshot.groups[&fx.group_b].awaits_hydration);
        assert!(snapshot.groups[&fx.group_c].awaits_hydration);
    }

    frozen_runtime.shutdown().await;
}

/// Reconnecting a `CursorPersistence::Frozen` worker after a transport
/// consumer exit must preserve lazy per-group hydration instead of draining
/// all user groups eagerly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_worker_reconnect_preserves_lazy_hydration() {
    let fx = setup_three_groups_for_alice_and_bob().await;

    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let alice_id = MemberId::new(
        hex::decode(
            frozen_app
                .account_home()
                .account("alice")
                .unwrap()
                .account_id_hex,
        )
        .unwrap(),
    );
    let frozen_runtime = MarmotAppRuntime::new(frozen_app);
    frozen_runtime.start().await.unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if fx.relay.inbox_subscription_count(&alice_id) >= 1
                && matches!(
                    frozen_runtime
                        .unhydrated_group_count_for_test("alice")
                        .await,
                    Ok(3)
                )
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Frozen startup should activate transport while keeping all 3 groups unhydrated");

    let subscriptions_before = fx.relay.inbox_subscription_count(&alice_id);
    frozen_runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();

    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if fx.relay.inbox_subscription_count(&alice_id) > subscriptions_before {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Frozen worker should reconnect after transport consumer exit");

    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        3,
        "Frozen worker reconnect must keep all 3 user groups unhydrated"
    );

    frozen_runtime.shutdown().await;
}

/// Opening a fresh `CursorPersistence::Frozen` runtime (`start()`), letting
/// startup transport activation and `drain_frozen_startup()` complete, and then
/// calling `collect_notifications_after_wake()` must activate live transport
/// and drain once (not twice), while delivering push #1 via the eager wake
/// listener, keeping unrelated groups unhydrated, and leaving the durable
/// cursor untouched (mdk#4669). A second wake on the same reused runtime must
/// still perform a fresh activation and drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_fresh_wake_activates_and_drains_once_then_reused_wake_reactivates() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let alice_id = MemberId::new(
        hex::decode(
            frozen_app
                .account_home()
                .account("alice")
                .unwrap()
                .account_id_hex,
        )
        .unwrap(),
    );
    let group_a_hex = hex::encode(fx.group_a.as_slice());

    let inbox_subs_before_start = fx.relay.inbox_subscription_count(&alice_id);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    frozen_runtime.start().await.unwrap();
    // Deterministically place the worker past startup sync in its main loop
    // before calling `collect_notifications_after_wake()`, and confirm
    // `drain_in_flight_work()` does not invalidate startup reuse.
    crate::worker_fences::worker_startup_finished(&frozen_runtime, "alice")
        .await
        .unwrap();
    frozen_runtime.drain_in_flight_work().await.unwrap();

    let after_startup = frozen_runtime
        .shared_services()
        .app_performance_telemetry()
        .snapshot();
    assert_eq!(
        fx.relay.inbox_subscription_count(&alice_id),
        inbox_subs_before_start + 1
    );
    assert_eq!(after_startup.account_transport_activation.attempts, 1);
    assert_eq!(after_startup.account_subscription_registration.attempts, 1);
    assert_eq!(after_startup.account_sync.attempts, 1);
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        3
    );

    // Push #1 arrives on the active startup subscription and is captured by the
    // eager wake listener before wake #1 dispatches `CatchUp`.
    let cursor = fx.relay.published_events.lock().unwrap().len();
    fx.bob
        .send(&fx.group_a, b"push 1 in group A")
        .await
        .unwrap();
    let (cursor, _) = deliver_and_await_worker_ingest(
        &fx.relay,
        &frozen_runtime,
        &frozen_app,
        cursor,
        "push 1 in group A",
    )
    .await;

    let wake1 = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake1.error, None);
    assert_eq!(wake1.status, NotificationCollectionStatus::NewData);
    assert_eq!(
        wake_previews(&wake1),
        vec![(group_a_hex.clone(), Some("push 1 in group A".to_owned()))]
    );
    let after_wake1 = frozen_runtime
        .shared_services()
        .app_performance_telemetry()
        .snapshot();
    assert_eq!(
        fx.relay.inbox_subscription_count(&alice_id),
        inbox_subs_before_start + 1,
        "first Frozen wake after startup must not tear down and reinstall relay subscriptions"
    );
    assert_eq!(
        after_wake1.account_transport_activation.attempts, 1,
        "first Frozen wake after startup must activate live transport only once"
    );
    assert_eq!(
        after_wake1.account_subscription_registration.attempts, 1,
        "first Frozen wake after startup must register group subscriptions only once"
    );
    assert_eq!(
        after_wake1.account_sync.attempts, 1,
        "first Frozen wake after startup must reuse the startup drain instead of draining twice"
    );
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        2,
        "wake #1 must hydrate only Group A and leave Groups B and C unhydrated"
    );
    assert_eq!(
        frozen_app
            .load_state("alice")
            .unwrap()
            .last_transport_timestamp,
        fx.cursor_before,
        "wake #1 must keep the durable transport cursor frozen"
    );

    // Push #2 on the same reused Frozen runtime must perform a fresh activation
    // and drain and observe only push #2.
    fx.bob
        .send(&fx.group_a, b"push 2 in group A")
        .await
        .unwrap();
    let _ = deliver_and_await_worker_ingest(
        &fx.relay,
        &frozen_runtime,
        &frozen_app,
        cursor,
        "push 2 in group A",
    )
    .await;

    let wake2 = frozen_runtime
        .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
        .await;
    assert_eq!(wake2.error, None);
    assert_eq!(wake2.status, NotificationCollectionStatus::NewData);
    assert_eq!(
        wake_previews(&wake2),
        vec![(group_a_hex, Some("push 2 in group A".to_owned()))]
    );
    let after_wake2 = frozen_runtime
        .shared_services()
        .app_performance_telemetry()
        .snapshot();
    assert_eq!(
        fx.relay.inbox_subscription_count(&alice_id),
        inbox_subs_before_start + 2,
        "a second wake on a reused Frozen runtime must perform a fresh activation"
    );
    assert_eq!(after_wake2.account_transport_activation.attempts, 2);
    assert_eq!(after_wake2.account_sync.attempts, 2);
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        2,
        "wake #2 must keep Groups B and C unhydrated"
    );
    assert_eq!(
        frozen_app
            .load_state("alice")
            .unwrap()
            .last_transport_timestamp,
        fx.cursor_before,
        "wake #2 must still keep the durable transport cursor frozen"
    );

    frozen_runtime.shutdown().await;
}

/// If a `CursorPersistence::Frozen` worker joins a new group via Welcome after
/// startup drain finished and before the first `CatchUp`, that first `CatchUp`
/// must drain the newly subscribed group route without tearing down and
/// reinstalling the account activation (`require_fresh_activation`), while a
/// subsequent `CatchUp` still forces a fresh activation (mdk#4669).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_startup_reuse_drains_newly_joined_group_without_reactivation() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
    let alice_id_hex = frozen_app
        .account_home()
        .account("alice")
        .unwrap()
        .account_id_hex;
    let alice_id = MemberId::new(hex::decode(&alice_id_hex).unwrap());

    let inbox_subs_before_start = fx.relay.inbox_subscription_count(&alice_id);
    let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
    let mut events = frozen_runtime.subscribe();
    frozen_runtime.start().await.unwrap();
    crate::worker_fences::worker_startup_finished(&frozen_runtime, "alice")
        .await
        .unwrap();

    // Bob invites Alice to Group D after startup drain finished; Alice receives
    // the Welcome on the live startup subscription and installs Group D's route.
    let cursor = fx.relay.published_events.lock().unwrap().len();
    let group_d = fx
        .bob
        .create_group("Group D", &[alice_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture member");
    let _ = deliver_new_events_to_plane(&fx.relay, cursor, &frozen_app.inner.relay_plane).await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::GroupJoined { group_id, .. }) if group_id == group_d => break,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before Group D joined")
                }
            }
        }
    })
    .await
    .expect("live startup subscription joins Group D");
    // Finish the receive turn (including post-join group route registration).
    crate::worker_fences::worker_round_trip(&frozen_runtime, "alice")
        .await
        .unwrap();

    // This subscription missed startup. Its first marker must cover the
    // fresh drain, even though the reused one also drains a new route.
    let mut late = frozen_runtime.subscribe_notification_events().unwrap();
    // First CatchUp drains the newly subscribed Group D route WITHOUT tearing
    // down and reinstalling the live account activation.
    frozen_runtime.catch_up_accounts().await.unwrap();
    let after_first = frozen_runtime
        .shared_services()
        .app_performance_telemetry()
        .snapshot();
    assert_eq!(
        fx.relay.inbox_subscription_count(&alice_id),
        inbox_subs_before_start + 1,
        "draining a newly joined group route on the first Frozen CatchUp must not re-activate the account"
    );
    assert_eq!(after_first.account_transport_activation.attempts, 1);
    assert_eq!(after_first.account_sync.attempts, 2);
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        3,
        "Groups A, B, and C must remain unhydrated after joining Group D"
    );

    // Second CatchUp still forces a fresh Frozen activation and drain.
    let fresh = frozen_runtime.catch_up_accounts_reporting().await.unwrap();
    let first_marker = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id } = late
                .recv_event()
                .await
                .expect("open notification subscription")
            {
                break catch_up_id;
            }
        }
    })
    .await
    .expect("fresh drain completes");
    assert_eq!(first_marker, fresh.catch_up_id);
    let after_second = frozen_runtime
        .shared_services()
        .app_performance_telemetry()
        .snapshot();
    assert_eq!(
        fx.relay.inbox_subscription_count(&alice_id),
        inbox_subs_before_start + 2
    );
    assert_eq!(after_second.account_transport_activation.attempts, 2);
    assert_eq!(after_second.account_sync.attempts, 3);

    frozen_runtime.shutdown().await;
}

/// A `CursorPersistence::Frozen` worker must NOT reuse its startup drain when
/// startup transport activation failed, when `notify_connectivity_restored()`
/// fired before the first wake, or when a mutating command (`send_message`) ran
/// before the first wake (mdk#4669).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_startup_reuse_invalidates_on_failure_connectivity_and_mutation() {
    let fx = setup_three_groups_for_alice_and_bob().await;
    let alice_id = MemberId::new(
        hex::decode(
            AccountHome::open(fx.alice_dir.path())
                .account("alice")
                .unwrap()
                .account_id_hex,
        )
        .unwrap(),
    );

    // 1) Failed startup transport activation must not be reused: the first
    // CatchUp retries activation and succeeds.
    {
        let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
        fx.relay.fail_next_subscribe();
        let inbox_subs_before = fx.relay.inbox_subscription_count(&alice_id);
        let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
        frozen_runtime.start().await.unwrap();
        crate::worker_fences::worker_startup_finished(&frozen_runtime, "alice")
            .await
            .unwrap();
        let after_failed_startup = frozen_runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot();
        assert_eq!(after_failed_startup.account_sync.failures, 1);
        assert_eq!(after_failed_startup.account_sync.successes, 0);

        frozen_runtime.catch_up_accounts().await.unwrap();
        let after_retry = frozen_runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot();
        assert_eq!(
            after_retry.account_sync.attempts, 2,
            "CatchUp after a failed Frozen startup must run a fresh drain"
        );
        assert_eq!(after_retry.account_sync.successes, 1);
        assert!(
            fx.relay.inbox_subscription_count(&alice_id) > inbox_subs_before,
            "CatchUp after a failed Frozen startup must activate live transport"
        );
        frozen_runtime.shutdown().await;
        frozen_app.close_storage().unwrap();
    }

    // 2) ConnectivityRestored before the first CatchUp invalidates startup
    // reuse so the first wake freshly re-activates and drains.
    {
        let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
        let inbox_subs_before = fx.relay.inbox_subscription_count(&alice_id);
        let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
        frozen_runtime.start().await.unwrap();
        crate::worker_fences::worker_startup_finished(&frozen_runtime, "alice")
            .await
            .unwrap();

        frozen_runtime.notify_connectivity_restored().await.unwrap();
        frozen_runtime.catch_up_accounts().await.unwrap();

        let after_catch_up = frozen_runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot();
        assert_eq!(
            fx.relay.inbox_subscription_count(&alice_id),
            inbox_subs_before + 2,
            "CatchUp after ConnectivityRestored must perform a fresh activation"
        );
        assert_eq!(after_catch_up.account_transport_activation.attempts, 2);
        assert_eq!(after_catch_up.account_sync.attempts, 2);
        frozen_runtime.shutdown().await;
        frozen_app.close_storage().unwrap();
    }

    // 3) A mutating command (`send_message`, e.g. from a quick reply) before
    // the first CatchUp invalidates startup reuse so a later CatchUp runs
    // freshly.
    {
        let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
        let inbox_subs_before = fx.relay.inbox_subscription_count(&alice_id);
        let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
        frozen_runtime.start().await.unwrap();
        crate::worker_fences::worker_startup_finished(&frozen_runtime, "alice")
            .await
            .unwrap();

        frozen_runtime
            .send_message("alice", &fx.group_b, b"quick reply".to_vec())
            .await
            .unwrap();
        frozen_runtime.catch_up_accounts().await.unwrap();

        let after_catch_up = frozen_runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot();
        assert_eq!(
            fx.relay.inbox_subscription_count(&alice_id),
            inbox_subs_before + 2,
            "CatchUp after a host mutation must perform a fresh activation"
        );
        assert_eq!(after_catch_up.account_transport_activation.attempts, 2);
        assert_eq!(after_catch_up.account_sync.attempts, 2);
        frozen_runtime.shutdown().await;
        frozen_app.close_storage().unwrap();
    }
}

/// A relay dropping a startup subscription with `CLOSED` — either before EOSE
/// (which settles startup drain without completing it) or after EOSE (which
/// preserves historical completion while ending the live REQ) — must prevent
/// the first Frozen wake from skipping activation so the replacement REQ is
/// issued and serves the pending message on wake #1 (mdk#4669).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_startup_reuse_reissues_dropped_subscription_on_first_wake() {
    let mut fx = setup_three_groups_for_alice_and_bob().await;
    let endpoint = TransportEndpoint(RELAY_URL.to_owned());
    let group_a_hex = hex::encode(fx.group_a.as_slice());

    async fn wait_for_group_sub(
        relay: &ScriptedPushRelayClient,
        from: usize,
        group: &GroupId,
        require_held: bool,
    ) -> transport_nostr_adapter::NostrSubscription {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if let Some(sub) =
                    relay
                        .accepted_subscriptions()
                        .into_iter()
                        .skip(from)
                        .find(|sub| {
                            sub.carries_group(group)
                                && (!require_held || relay.has_held_reply(&sub.subscription_id()))
                        })
                {
                    return sub;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("worker should issue the group subscription")
    }

    // 1) Pre-EOSE CLOSED during startup settles `drain_frozen_startup` without
    // completing it; wake #1 must reissue the dropped subscription and serve
    // the pending message.
    {
        let subs_before = fx.relay.accepted_subscriptions().len();
        fx.relay.hold_replies(Some(|sub, _| sub.is_group_route()));
        let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
        let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
        frozen_runtime.start().await.unwrap();

        let startup_group_sub = wait_for_group_sub(&fx.relay, subs_before, &fx.group_a, true).await;
        fx.relay
            .close_subscription(
                &endpoint,
                &startup_group_sub.subscription_id(),
                "restricted: startup drop",
            )
            .await;
        crate::worker_fences::worker_startup_finished(&frozen_runtime, "alice")
            .await
            .unwrap();

        let event_cursor = fx.relay.published_events.lock().unwrap().len();
        fx.bob
            .send(&fx.group_a, b"pending after pre-eose close")
            .await
            .unwrap();
        let pending_events = fx.relay.published_events.lock().unwrap()[event_cursor..].to_vec();

        let subs_after_startup = fx.relay.accepted_subscriptions().len();
        let wake_runtime = frozen_runtime.clone();
        let wake = tokio::spawn(async move {
            wake_runtime
                .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
                .await
        });

        let replacement =
            wait_for_group_sub(&fx.relay, subs_after_startup, &fx.group_a, true).await;
        assert_ne!(
            replacement.subscription_id(),
            startup_group_sub.subscription_id(),
            "first wake after pre-EOSE CLOSED must issue a replacement group subscription"
        );
        fx.relay.hold_replies(None);
        let replacement_id = replacement.subscription_id();
        fx.relay
            .release_held_replies(|sub, _| sub.subscription_id() == replacement_id)
            .await;
        for event in &pending_events {
            fx.relay
                .deliver_relay_event(&endpoint, &replacement_id, event);
        }
        fx.relay.replies_handled().await;

        let wake1 = wake.await.unwrap();
        assert_eq!(wake1.error, None);
        assert_eq!(wake1.status, NotificationCollectionStatus::NewData);
        assert_eq!(
            wake_previews(&wake1),
            vec![(
                group_a_hex.clone(),
                Some("pending after pre-eose close".to_owned()),
            )]
        );
        let telemetry = frozen_runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot();
        assert_eq!(telemetry.account_transport_activation.attempts, 2);
        assert_eq!(telemetry.account_sync.attempts, 2);

        frozen_runtime.shutdown().await;
        frozen_app.close_storage().unwrap();
    }

    // 2) Post-EOSE CLOSED after startup completed preserves historical EOSE
    // completion, but ends the live REQ; wake #1 must still reissue it and
    // serve the pending message.
    {
        fx.relay.hold_replies(None);
        let subs_before = fx.relay.accepted_subscriptions().len();
        let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
        let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
        frozen_runtime.start().await.unwrap();
        crate::worker_fences::worker_startup_finished(&frozen_runtime, "alice")
            .await
            .unwrap();

        let startup_group_sub =
            wait_for_group_sub(&fx.relay, subs_before, &fx.group_a, false).await;
        let event_cursor = fx.relay.published_events.lock().unwrap().len();
        fx.bob
            .send(&fx.group_a, b"pending after post-eose close")
            .await
            .unwrap();
        let pending_events = fx.relay.published_events.lock().unwrap()[event_cursor..].to_vec();

        fx.relay
            .close_subscription(
                &endpoint,
                &startup_group_sub.subscription_id(),
                "error: dropped after eose",
            )
            .await;

        fx.relay.hold_replies(Some(|sub, _| sub.is_group_route()));
        let subs_after_startup = fx.relay.accepted_subscriptions().len();
        let wake_runtime = frozen_runtime.clone();
        let wake = tokio::spawn(async move {
            wake_runtime
                .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
                .await
        });

        let replacement =
            wait_for_group_sub(&fx.relay, subs_after_startup, &fx.group_a, true).await;
        assert_ne!(
            replacement.subscription_id(),
            startup_group_sub.subscription_id(),
            "first wake after post-EOSE CLOSED must issue a replacement group subscription"
        );
        fx.relay.hold_replies(None);
        let replacement_id = replacement.subscription_id();
        fx.relay
            .release_held_replies(|sub, _| sub.subscription_id() == replacement_id)
            .await;
        for event in &pending_events {
            fx.relay
                .deliver_relay_event(&endpoint, &replacement_id, event);
        }
        fx.relay.replies_handled().await;

        let wake1 = wake.await.unwrap();
        assert_eq!(wake1.error, None);
        assert_eq!(wake1.status, NotificationCollectionStatus::NewData);
        assert_eq!(
            wake_previews(&wake1),
            vec![(
                group_a_hex.clone(),
                Some("pending after post-eose close".to_owned()),
            )]
        );
        let telemetry = frozen_runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot();
        assert_eq!(telemetry.account_transport_activation.attempts, 2);
        assert_eq!(telemetry.account_sync.attempts, 2);

        frozen_runtime.shutdown().await;
        frozen_app.close_storage().unwrap();
    }

    // 3) Startup EOSE carrying a NIP-67 `auth` hint marks `live_count.withheld`
    // while settling input. Even if authentication succeeds before wake #1
    // without the SDK resending the REQ, wake #1 must reissue it so the
    // previously withheld message is delivered.
    {
        let subs_before = fx.relay.accepted_subscriptions().len();
        fx.relay.hold_replies(Some(|sub, _| sub.is_group_route()));
        let frozen_app = open_alice_app(&fx.alice_dir, &fx.relay, CursorPersistence::Frozen);
        let frozen_runtime = MarmotAppRuntime::new(frozen_app.clone());
        frozen_runtime.start().await.unwrap();

        let startup_group_sub = wait_for_group_sub(&fx.relay, subs_before, &fx.group_a, true).await;
        fx.relay
            .answer_held_reply_with_auth_hint(&endpoint, &startup_group_sub.subscription_id())
            .await;
        crate::worker_fences::worker_startup_finished(&frozen_runtime, "alice")
            .await
            .unwrap();

        let event_cursor = fx.relay.published_events.lock().unwrap().len();
        fx.bob
            .send(&fx.group_a, b"withheld until auth")
            .await
            .unwrap();
        let pending_events = fx.relay.published_events.lock().unwrap()[event_cursor..].to_vec();

        let subs_after_startup = fx.relay.accepted_subscriptions().len();
        let wake_runtime = frozen_runtime.clone();
        let wake = tokio::spawn(async move {
            wake_runtime
                .collect_notifications_after_wake(1_200, NotificationWakeSource::ApnsNse)
                .await
        });

        let replacement =
            wait_for_group_sub(&fx.relay, subs_after_startup, &fx.group_a, true).await;
        assert_ne!(
            replacement.subscription_id(),
            startup_group_sub.subscription_id(),
            "first wake after auth-withheld startup EOSE must issue a replacement group subscription"
        );
        fx.relay.hold_replies(None);
        let replacement_id = replacement.subscription_id();
        fx.relay
            .release_held_replies(|sub, _| sub.subscription_id() == replacement_id)
            .await;
        for event in &pending_events {
            fx.relay
                .deliver_relay_event(&endpoint, &replacement_id, event);
        }
        fx.relay.replies_handled().await;

        let wake1 = wake.await.unwrap();
        assert_eq!(wake1.error, None);
        assert_eq!(wake1.status, NotificationCollectionStatus::NewData);
        assert_eq!(
            wake_previews(&wake1),
            vec![(group_a_hex, Some("withheld until auth".to_owned()))]
        );
        let telemetry = frozen_runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot();
        assert_eq!(telemetry.account_transport_activation.attempts, 2);
        assert_eq!(telemetry.account_sync.attempts, 2);

        frozen_runtime.shutdown().await;
        frozen_app.close_storage().unwrap();
    }
}

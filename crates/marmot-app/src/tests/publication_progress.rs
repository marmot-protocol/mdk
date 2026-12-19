//! Source projection must not wait for the rest of a queued publication batch.
use super::*;

async fn queued_messages(app: &MarmotApp) -> (AppClient, cgka_traits::GroupId, Vec<String>) {
    let mut client = client_on_app_relay_plane(app, "alice").await;
    let group = client
        .create_group("publication progress", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let sender = hex::encode(client.runtime.session().self_id().as_slice());
    let mut ids = Vec::new();
    for content in ["first queued message", "second queued message"] {
        let event = build_inner_event(
            &AppMessageIntent::Chat {
                content: content.to_owned(),
            },
            &sender,
            unix_now_seconds(),
        )
        .unwrap();
        client
            .record_send_intent_projection(&group, &sender, &event)
            .unwrap();
        client
            .runtime
            .session_mut()
            .queue_app_message_with_audit_context(
                group.clone(),
                event.encode().unwrap(),
                None,
                Default::default(),
            )
            .await
            .unwrap();
        ids.push(event.id);
    }
    (client, group, ids)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_publication_projects_first_message_before_later_publish_finishes() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let (mut client, group, ids) = queued_messages(&app).await;
    let published_before = relay.published_events.lock().unwrap().len();
    let updates = Arc::new(std::sync::Mutex::new(Vec::new()));
    let progress = updates.clone();
    relay.block_next_publish();
    let advance = client.advance_convergence_with_projection_progress(
        &group,
        Some(Arc::new(move |update| {
            progress.lock().unwrap().push(update);
        })),
    );
    tokio::pin!(advance);
    tokio::select! {
        result = &mut advance => panic!("batch returned before first hold: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_publish()) => result.unwrap()
    }
    relay.block_next_publish();
    relay.release_publish();
    tokio::select! {
        result = &mut advance => panic!("batch returned before second hold: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_publish()) => result.unwrap()
    }
    assert_eq!(
        relay.published_events.lock().unwrap().len(),
        published_before + 1,
        "the first message is accepted while the second remains at the relay hold"
    );
    let rows = app
        .timeline_messages_with_query(
            "alice",
            storage_sqlite::TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                ..Default::default()
            },
        )
        .unwrap()
        .messages;
    let first = rows
        .iter()
        .find(|row| row.message_id_hex == ids[0])
        .unwrap();
    assert!(
        first.source_message_id_hex.is_some(),
        "the first accepted publication must leave Pending while the second publish is held"
    );
    assert_eq!(
        first.source_message_id_hex.as_deref(),
        Some(
            relay
                .published_events
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .id
                .as_str()
        ),
        "the early source must identify this exact accepted relay event"
    );
    assert!(
        updates.lock().unwrap().iter().any(|update| update
            .timeline_messages
            .iter()
            .any(|row| row.message_id_hex == ids[0]
                && row.source_message_id_hex == first.source_message_id_hex)),
        "the worker sink receives the committed source before the tail completes"
    );
    assert!(
        rows.iter()
            .find(|row| row.message_id_hex == ids[1])
            .unwrap()
            .source_message_id_hex
            .is_none()
    );
    relay.release_publish();
    let summary = tokio::time::timeout(Duration::from_secs(5), advance)
        .await
        .unwrap()
        .unwrap();
    assert!(
        summary.projection_updates.is_empty(),
        "immediate updates must not be replayed as stale final snapshots"
    );
    assert_eq!(updates.lock().unwrap().len(), 2);
}

fn projection_connection(app: &MarmotApp) -> rusqlite::Connection {
    let path = app.account_storage_path("alice");
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &path, SqlcipherDatabaseKind::Session)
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

/// Projection failure cannot discard the unstaged publication tail. Retained
/// receipts repair both rows after reopen without publishing their bytes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_publication_projection_failure_reopens_without_republishing() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let (mut client, group, ids) = queued_messages(&app).await;
    let connection = projection_connection(&app);
    connection
        .execute_batch(
            "CREATE TRIGGER fail_projection BEFORE UPDATE ON app_events
        WHEN NEW.source_message_id_hex IS NOT NULL AND OLD.source_message_id_hex IS NULL
        BEGIN SELECT RAISE(ABORT, 'injected source write failure'); END;",
        )
        .unwrap();
    let attempts = relay.attempted_event_ids().len();
    client
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    assert_eq!(
        relay.attempted_event_ids().len(),
        attempts + 2,
        "both queued messages publish despite early projection failure"
    );
    assert_eq!(
        client
            .runtime
            .session()
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .len(),
        2
    );
    for id in &ids {
        assert!(
            app.timeline_message("alice", &hex::encode(group.as_slice()), id)
                .unwrap()
                .unwrap()
                .source_message_id_hex
                .is_none()
        );
    }
    drop(client);
    connection
        .execute_batch("DROP TRIGGER fail_projection")
        .unwrap();
    drop(connection);
    let mut reopened = app
        .local_client_with_relay_plane("alice", &app.inner.relay_plane, None)
        .await
        .unwrap();
    reopened.prepare_transport().await.unwrap();
    let before_replay = relay.attempted_event_ids();
    let summary = reopened
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    assert_eq!(summary.projection_updates.len(), 2);
    assert!(
        reopened
            .runtime
            .session()
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty()
    );
    for id in &ids {
        assert!(
            app.timeline_message("alice", &hex::encode(group.as_slice()), id)
                .unwrap()
                .unwrap()
                .source_message_id_hex
                .is_some()
        );
    }
    assert!(
        reopened
            .advance_convergence_after_runtime_sync(&group)
            .await
            .unwrap()
            .projection_updates
            .is_empty()
    );
    assert_eq!(
        relay.attempted_event_ids(),
        before_replay,
        "receipt replay and idempotent finalization never republish"
    );
}

/// Cancelling a batch must drop its callback as well as its network wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_publication_cancel_removes_scoped_observer() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let (mut client, group, _) = queued_messages(&app).await;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = calls.clone();
    relay.block_next_publish();
    let mut advance = Box::pin(
        client
            .runtime
            .advance_convergence_with_publication_progress(
                &group,
                Arc::new(move |_, _| {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }),
            ),
    );
    tokio::select! {
        result = &mut advance => panic!("batch returned before hold: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_publish()) => result.unwrap()
    }
    drop(advance);
    assert_eq!(
        Arc::strong_count(&calls),
        1,
        "cancelled callback must release its captured state"
    );
    relay.release_publish();
    client
        .send(&group, b"ordinary send after cancellation")
        .await
        .unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// An early acceptance updates source metadata only; it cannot recreate an
/// absent event or clear a convergence withdrawal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_publication_progress_does_not_revive_deleted_or_withdrawn_rows() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://progress.example").with_test_relay_client(relay);
    let (mut client, group, ids) = queued_messages(&app).await;
    let connection = projection_connection(&app);
    connection
        .execute(
            "DELETE FROM app_events WHERE message_id_hex = ?1",
            [&ids[0]],
        )
        .unwrap();
    app.invalidate_timeline_app_event(
        "alice",
        &hex::encode(group.as_slice()),
        &ids[1],
        "epoch_invalidated",
    )
    .unwrap();
    client
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM app_events WHERE message_id_hex = ?1",
            [&ids[0]],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    let row = app
        .timeline_message("alice", &hex::encode(group.as_slice()), &ids[1])
        .unwrap()
        .unwrap();
    assert_eq!(
        row.invalidation_status.as_deref(),
        Some("epoch_invalidated")
    );
}

/// A mixed batch error must not place an early source snapshot after the
/// finalizer's newer guarded revival of the same local row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_publication_mixed_failure_keeps_progress_before_revival() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let (mut client, group, ids) = queued_messages(&app).await;
    let group_hex = hex::encode(group.as_slice());
    app.invalidate_timeline_app_event(
        "alice",
        &group_hex,
        &ids[0],
        crate::LOCAL_PUBLISH_FAILED_REASON,
    )
    .unwrap();
    relay.block_next_publish();
    {
        let advance = client.advance_convergence_after_runtime_sync(&group);
        tokio::pin!(advance);
        tokio::select! {
            result = &mut advance => panic!("batch returned before first hold: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_publish()) => result.unwrap()
        }
        relay.block_next_publish();
        relay.release_publish();
        tokio::select! {
            result = &mut advance => panic!("batch returned before second hold: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_publish()) => result.unwrap()
        }
        let row = app
            .timeline_message("alice", &group_hex, &ids[0])
            .unwrap()
            .unwrap();
        assert!(row.source_message_id_hex.is_some());
        assert_eq!(
            row.invalidation_status.as_deref(),
            Some(crate::LOCAL_PUBLISH_FAILED_REASON),
            "the early path must leave revival to the guarded finalizer"
        );
        relay.reject_next_publish();
        relay.release_publish();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), advance)
                .await
                .unwrap()
                .is_err()
        );
    }
    let summary = tokio::time::timeout(Duration::from_secs(5), client.next_event())
        .await
        .expect("committed progress must reach the public consumer")
        .unwrap();
    assert!(client.take_pending_projection_updates().is_empty());
    assert!(
        client
            .take_pending_applied_sync_summary()
            .projection_updates
            .is_empty(),
        "the public consumer transfers the retained output exactly once"
    );
    let first_snapshots = summary
        .projection_updates
        .iter()
        .flat_map(|update| &update.timeline_messages)
        .filter(|row| row.message_id_hex == ids[0])
        .collect::<Vec<_>>();
    assert!(first_snapshots.len() >= 2);
    assert_eq!(
        first_snapshots
            .first()
            .unwrap()
            .invalidation_status
            .as_deref(),
        Some(crate::LOCAL_PUBLISH_FAILED_REASON)
    );
    assert_eq!(
        first_snapshots.last().unwrap().invalidation_status,
        None,
        "the final delivered snapshot must supersede earlier failed state"
    );
}

/// Dropping a later network wait must retain already committed publication
/// updates for the next public consumer without sending accepted bytes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_publication_cancel_retains_committed_progress_once() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let (mut client, group, ids) = queued_messages(&app).await;
    relay.block_next_publish();
    {
        let advance = client.advance_convergence_after_runtime_sync(&group);
        tokio::pin!(advance);
        tokio::select! {
            result = &mut advance => panic!("batch returned before first hold: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_publish()) => result.unwrap()
        }
        relay.block_next_publish();
        relay.release_publish();
        tokio::select! {
            result = &mut advance => panic!("batch returned before second hold: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_publish()) => result.unwrap()
        }
    }
    let accepted = relay.published_event_ids().last().unwrap().clone();
    let summary = tokio::time::timeout(Duration::from_secs(5), client.next_event())
        .await
        .expect("committed progress must reach the public consumer")
        .unwrap();
    let first = summary
        .projection_updates
        .iter()
        .flat_map(|update| &update.timeline_messages)
        .filter(|row| row.message_id_hex == ids[0])
        .collect::<Vec<_>>();
    assert_eq!(first.len(), 1, "cancellation retains the committed prefix");
    let source = first[0].source_message_id_hex.clone();
    assert!(source.is_some());
    assert!(client.take_pending_projection_updates().is_empty());
    assert!(
        client
            .take_pending_applied_sync_summary()
            .projection_updates
            .is_empty()
    );
    relay.release_publish();
    let resumed = client
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    assert!(
        resumed
            .projection_updates
            .iter()
            .flat_map(|update| &update.timeline_messages)
            .all(|row| row.message_id_hex != ids[0]),
        "delivered progress must not repeat"
    );
    assert_eq!(
        app.timeline_message("alice", &hex::encode(group.as_slice()), &ids[0])
            .unwrap()
            .unwrap()
            .source_message_id_hex,
        source
    );
    assert_eq!(
        relay
            .attempted_event_ids()
            .iter()
            .filter(|id| **id == accepted)
            .count(),
        1
    );
}

/// The finalizer can suspend after guarded revival. Cancellation must keep the
/// older source snapshot before that revival in the shared retained summary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_publication_cancel_finalizer_keeps_progress_before_revival() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let (mut client, group, ids) = queued_messages(&app).await;
    let group_hex = hex::encode(group.as_slice());
    let pending_route = client
        .create_group_with_options_and_telemetry(
            "pending route",
            &[],
            Default::default(),
            &marmot_observability::PerformanceRecorder::default(),
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
        .group_id;
    // Leave a real uninstalled group route for the finalizer's route refresh.
    client
        .routing
        .replace_group_routes(&pending_route, Vec::new());
    app.invalidate_timeline_app_event(
        "alice",
        &group_hex,
        &ids[0],
        crate::LOCAL_PUBLISH_FAILED_REASON,
    )
    .unwrap();
    relay.block_next_subscribe();
    {
        let advance = client.advance_convergence_after_runtime_sync(&group);
        tokio::pin!(advance);
        tokio::select! {
            result = &mut advance => panic!("finalizer should block: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_subscribe()) => result.unwrap()
        }
        let row = app
            .timeline_message("alice", &group_hex, &ids[0])
            .unwrap()
            .unwrap();
        assert!(row.source_message_id_hex.is_some());
        assert!(
            row.invalidation_status.is_none(),
            "the finalizer already revived the row"
        );
    }
    relay.release_subscribe();
    let attempts = relay.attempted_event_ids();
    let summary = tokio::time::timeout(Duration::from_secs(5), client.next_event())
        .await
        .expect("committed progress must reach the public consumer")
        .unwrap();
    let first = summary
        .projection_updates
        .iter()
        .flat_map(|update| &update.timeline_messages)
        .filter(|row| row.message_id_hex == ids[0])
        .collect::<Vec<_>>();
    assert_eq!(first.len(), 2);
    assert_eq!(
        first[0].invalidation_status.as_deref(),
        Some(crate::LOCAL_PUBLISH_FAILED_REASON)
    );
    assert!(first[1].invalidation_status.is_none());
    assert!(client.take_pending_projection_updates().is_empty());
    assert!(
        client
            .take_pending_applied_sync_summary()
            .projection_updates
            .is_empty()
    );
    assert!(
        client
            .advance_convergence_after_runtime_sync(&group)
            .await
            .unwrap()
            .projection_updates
            .is_empty()
    );
    assert_eq!(
        relay.attempted_event_ids(),
        attempts,
        "repair must not republish accepted messages"
    );
}

/// The primary selected-conversation stream must expose a committed source while
/// the real worker is still waiting on a later publication in the same pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_publication_updates_live_window_before_later_publish_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let (client, group, ids) = queued_messages(&app).await;
    drop(client);
    struct HeldSchedule(String);
    impl Drop for HeldSchedule {
        fn drop(&mut self) {
            crate::runtime::account_worker::HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
                .lock()
                .unwrap()
                .remove(&self.0);
        }
    }
    crate::runtime::account_worker::HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
        .lock()
        .unwrap()
        .insert(account.account_id_hex.clone());
    let held_schedule = HeldSchedule(account.account_id_hex);
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let mut window = runtime
        .open_conversation_window("alice", &group, Default::default())
        .await
        .unwrap();
    while window.snapshot.presentation.header.epoch.is_none() {
        window.snapshot = tokio::time::timeout(Duration::from_secs(5), window.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    assert!(window.snapshot.presentation.header.capabilities.can_send);
    assert!(
        window
            .snapshot
            .page
            .page()
            .messages
            .iter()
            .find(|row| row.message_id_hex == ids[0])
            .unwrap()
            .source_message_id_hex
            .is_none()
    );
    let published_before = relay.published_events.lock().unwrap().len();
    relay.block_next_publish();
    drop(held_schedule);
    // The due pass may start before the wake command is answered. Drive the
    // relay holds concurrently instead of waiting on that command behind them.
    let observe = async {
        tokio::time::timeout(Duration::from_secs(10), relay.wait_for_blocked_publish())
            .await
            .unwrap();
        relay.block_next_publish();
        relay.release_publish();
        tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_publish())
            .await
            .unwrap();
        assert_eq!(
            relay.published_events.lock().unwrap().len(),
            published_before + 1
        );
        let expected_source = relay
            .published_events
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .id
            .clone();
        let committed = app
            .timeline_message("alice", &hex::encode(group.as_slice()), &ids[0])
            .unwrap()
            .unwrap();
        assert_eq!(
            committed.source_message_id_hex.as_ref(),
            Some(&expected_source)
        );
        let observed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let snapshot = window.recv().await.unwrap().unwrap();
                if snapshot.page.page().messages.iter().any(|row| {
                    row.message_id_hex == ids[0]
                        && row.source_message_id_hex.as_ref() == Some(&expected_source)
                }) {
                    break snapshot;
                }
            }
        })
        .await;
        // Release even on a consumer timeout so the queued wake can finish.
        relay.release_publish();
        observed
    };
    // The wake is a worker command: a read answered from the published read
    // state would not wake the worker for its due pass.
    let (wake, observed) = tokio::join!(
        crate::worker_fences::worker_round_trip(&runtime, "alice"),
        observe,
    );
    runtime.shutdown_and_close().await.unwrap();
    wake.unwrap();
    let observed = observed.expect("live conversation must show the first accepted source before the later publication is released");
    assert!(observed.presentation.header.epoch.is_some());
    assert!(observed.presentation.header.capabilities.can_send);
    assert!(
        observed
            .page
            .page()
            .messages
            .iter()
            .find(|row| row.message_id_hex == ids[1])
            .unwrap()
            .source_message_id_hex
            .is_none()
    );
}

enum ForegroundSend {
    Durable,
    Direct,
    Draft,
    Tagged,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_send_yields_retry() {
    send_during_secondary_retry(ForegroundSend::Direct).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draft_send_yields_retry() {
    send_during_secondary_retry(ForegroundSend::Draft).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tagged_send_yields_retry() {
    send_during_secondary_retry(ForegroundSend::Tagged).await;
}

/// A due, confirmed replica retry cannot retain the owner while a new send waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_send_interrupts_due_secondary_retry_and_updates_live_window() {
    send_during_secondary_retry(ForegroundSend::Durable).await;
}

async fn send_during_secondary_retry(foreground: ForegroundSend) {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let mut client = client_on_app_relay_plane(&app, "alice").await;
    let group = client
        .create_group_with_options(
            "secondary retry progress",
            &[],
            AppCreateGroupOptions {
                relays: Some(vec![
                    "wss://index.example".to_owned(),
                    "wss://progress.example".to_owned(),
                ]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    drop(client);
    // A recent announce keeps the creator's first send from owing a push
    // announce, so the indexer's next publish is the text's retry.
    app.record_group_push_gossip_announce(
        "alice",
        &hex::encode(group.as_slice()),
        crate::notifications::unix_now_ms(),
        None,
    )
    .unwrap();
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let mut window = runtime
        .open_conversation_window("alice", &group, Default::default())
        .await
        .unwrap();
    while window.snapshot.presentation.header.epoch.is_none() {
        window.snapshot = tokio::time::timeout(Duration::from_secs(5), window.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    // Fail the initial secondary relay attempt so the fanout schedules its
    // normal persisted retry deadline (quorum-met secondary sends now finish
    // in detached background tails instead of being cancelled into a retry).
    relay
        .unavailable_endpoints
        .lock()
        .unwrap()
        .push("wss://index.example".to_owned());
    let first = runtime
        .submit_text(
            "alice",
            &group,
            "confirmed before retry".to_owned(),
            "secondary-first".to_owned(),
        )
        .await
        .unwrap();
    let original_source = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = window.recv().await.unwrap().unwrap();
            if let Some(source) = snapshot
                .page
                .page()
                .messages
                .iter()
                .find(|row| row.message_id_hex == first.message_id_hex)
                .and_then(|row| row.source_message_id_hex.clone())
            {
                break source;
            }
        }
    })
    .await
    .expect("initial publication must reach quorum with secondary ACK withheld");
    // Wait until pass 1's secondary failure is recorded (inline or on the
    // detached tail), then switch wss://index.example from unavailable to
    // blocked so the scheduled secondary retry holds its ACK in flight.
    let storage = app.account_storage("alice").unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        use cgka_traits::storage::OutboundFanoutStorage;
        loop {
            let recorded = storage
                .list_outbound_fanouts()
                .unwrap()
                .iter()
                .any(|fanout| {
                    fanout.target_status(0)
                        == Some(cgka_traits::FanoutTargetStatus::RetryableUnavailable)
                });
            if recorded {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("initial secondary relay failure must be persisted for retry");
    relay.unavailable_endpoints.lock().unwrap().clear();
    relay
        .block_indexer_publish
        .store(true, std::sync::atomic::Ordering::SeqCst);
    // The notification proves the ordinary persisted retry deadline has
    // elapsed and its ACK wait is in flight, reproducing the device overlap
    // without policy overrides.
    tokio::time::timeout(
        Duration::from_secs(40),
        relay.indexer_publish_started.notified(),
    )
    .await
    .expect("confirmed secondary retry must start on its normal deadline");
    let attempts_before = relay.attempted_events.lock().unwrap().len();
    assert_eq!(
        relay.attempted_events.lock().unwrap().last().unwrap().id,
        original_source,
        "the held operation must be the exact already-accepted publication's retry"
    );
    let observed = tokio::time::timeout(Duration::from_secs(3), async {
        let message_id = match foreground {
            ForegroundSend::Durable => {
                runtime
                    .submit_text(
                        "alice",
                        &group,
                        "foreground during secondary retry".to_owned(),
                        "secondary-foreground".to_owned(),
                    )
                    .await
                    .unwrap()
                    .message_id_hex
            }
            ForegroundSend::Direct | ForegroundSend::Draft | ForegroundSend::Tagged => {
                let sent = if matches!(foreground, ForegroundSend::Direct) {
                    runtime
                        .send_message("alice", &group, b"direct during secondary retry".to_vec())
                        .await
                        .unwrap()
                } else if matches!(foreground, ForegroundSend::Tagged) {
                    runtime
                        .send_tagged_text(
                            "alice",
                            &group,
                            "tagged during secondary retry".into(),
                            vec![],
                        )
                        .await
                        .unwrap()
                } else {
                    let initial = runtime
                        .selected_message_draft("alice", &hex::encode(group.as_slice()))
                        .unwrap();
                    let saved = runtime
                        .save_message_draft_if_revision(
                            "alice",
                            &initial.revision,
                            "draft during secondary retry",
                            None,
                            vec![],
                        )
                        .unwrap();
                    runtime
                        .send_message_draft("alice", &group, saved.revision, vec![])
                        .await
                        .unwrap()
                };
                assert_eq!(
                    sent.accept_disposition,
                    cgka_traits::SendAcceptDisposition::Published
                );
                assert_eq!(sent.published, 1);
                sent.message_ids.into_iter().next().unwrap()
            }
        };
        loop {
            let snapshot = window.recv().await.unwrap().unwrap();
            if snapshot
                .page
                .page()
                .messages
                .iter()
                .any(|row| row.message_id_hex == message_id && row.source_message_id_hex.is_some())
            {
                break snapshot;
            }
        }
    })
    .await;
    // Release even on RED so neither a relay hold nor shutdown hides the failure.
    relay
        .block_indexer_publish
        .store(false, std::sync::atomic::Ordering::SeqCst);
    relay.indexer_publish_release.notify_waiters();
    runtime.shutdown_and_close().await.unwrap();
    let observed = observed
        .expect("new send must publish and project while the old secondary ACK remains withheld");
    assert!(observed.presentation.header.capabilities.can_send);
    assert!(relay.attempted_events.lock().unwrap().len() > attempts_before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_start_publishes_another_groups_send_before_a_retained_secondary_ack() {
    use cgka_traits::storage::OutboundFanoutStorage;
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://healthy.example")
        .with_test_relay_client(relay.clone());
    let mut setup = app.client("alice").await.unwrap();
    let a = setup
        .create_group_with_options(
            "retained secondary",
            &[],
            AppCreateGroupOptions {
                relays: Some(vec![
                    "wss://index.example".into(),
                    "wss://primary.example".into(),
                ]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .unwrap();
    let b = setup
        .create_group("healthy", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    app.record_group_push_gossip_announce(
        "alice",
        &hex::encode(a.as_slice()),
        crate::notifications::unix_now_ms(),
        None,
    )
    .unwrap();
    relay.make_endpoints_unavailable(&["wss://index.example"]);
    let sent = setup.send(&a, b"accepted on the primary").await.unwrap();
    let source = app
        .timeline_message("alice", &hex::encode(a.as_slice()), &sent.message_ids[0])
        .unwrap()
        .unwrap()
        .source_message_id_hex
        .unwrap();
    let storage = app.account_storage("alice").unwrap();
    let mut fanout = storage
        .list_outbound_fanouts_for_group(&a)
        .unwrap()
        .into_iter()
        .find(|f| {
            f.published_message_id()
                .is_some_and(|id| hex::encode(id.as_slice()) == source)
        })
        .expect("group A must retain the exact event its primary relay accepted");
    assert_eq!(fanout.outcome().accepted_targets, 1);
    assert_eq!(fanout.request().required_acks, 1);
    assert_eq!(fanout.wake_targets_for_restored_connectivity(), 1);
    setup.runtime.put_outbound_fanout(&fanout).unwrap();
    drop(setup);

    relay.make_endpoints_unavailable(&[]);
    relay.block_indexer_publish.store(true, Ordering::SeqCst);
    relay.block_next_subscribe();
    let runtime = MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe_events();
    runtime.reconcile_accounts().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), relay.wait_for_blocked_subscribe())
        .await
        .expect("startup must reach activation");
    let accepted = runtime
        .submit_text(
            "alice",
            &b,
            "send during startup".into(),
            "startup-b".into(),
        )
        .await
        .unwrap();
    let attempts = relay.attempted_event_ids().len();
    relay.release_subscribe();
    tokio::time::timeout(
        Duration::from_secs(5),
        relay.indexer_publish_started.notified(),
    )
    .await
    .expect("the due secondary must be retried after activation");
    assert!(relay.attempted_event_ids()[attempts..].contains(&source));
    let b_hex = hex::encode(b.as_slice());
    let published = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(source) = app
                .timeline_message("alice", &b_hex, &accepted.message_id_hex)
                .unwrap()
                .and_then(|row| row.source_message_id_hex)
            {
                break source;
            }
            events.recv().await.expect("runtime event stream closed");
        }
    })
    .await;
    let before_release = relay.published_event_ids();
    relay.block_indexer_publish.store(false, Ordering::SeqCst);
    relay.indexer_publish_release.notify_waiters();
    let settled = tokio::time::timeout(Duration::from_secs(5), async {
        // Tail retirement changes the outbox but does not emit a runtime event.
        let mut probe = tokio::time::interval(Duration::from_millis(10));
        while storage
            .outbound_fanout(fanout.message_id())
            .unwrap()
            .is_some()
        {
            probe.tick().await;
        }
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
    let published = published.expect("group B must publish before group A's secondary ACK");
    assert!(before_release.contains(&published));
    assert_eq!(before_release.iter().filter(|id| *id == &source).count(), 1);
    settled.expect("the secondary ACK must retire group A's retained fanout without a host wake");
    assert_eq!(
        relay
            .published_event_ids()
            .iter()
            .filter(|id| *id == &source)
            .count(),
        2
    );
}

use super::super::MAX_NATIVE_ADMISSION_PER_TURN;
use super::*;

fn fault_connection(client: &AppClient) -> rusqlite::Connection {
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

fn reject_cursor_save(connection: &rusqlite::Connection) {
    connection.execute_batch(
        "CREATE TRIGGER fail_native_cursor BEFORE UPDATE OF last_transport_timestamp ON account_state
         WHEN NEW.last_transport_timestamp > OLD.last_transport_timestamp
         BEGIN SELECT RAISE(FAIL, 'injected native cursor failure'); END;",
    ).unwrap();
}

fn receipt_count(connection: &rusqlite::Connection, id: &str) -> i64 {
    connection
        .query_row(
            "SELECT count(*) FROM seen_events WHERE event_id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn a_rejected_cursor_seal_preserves_the_during_save_spill_on_reopen() {
    use crate::client::audit_recovery::recorded_v5_rows;
    use crate::tests::{LiveCursorFixture, run_composed_app_runtime_test_on_one_thread};
    use transport_nostr::{AccountDeliveryReceive, AccountDeliveryWait};

    // The synchronous seal probe must run without another task holding the adapter lock.
    run_composed_app_runtime_test_on_one_thread("rejected-cursor-with-spill", || async {
        let mut fixture = LiveCursorFixture::open_audited().await;
        let cursor = fixture.cursor_before;
        let prefix = fixture
            .delivery(fixture.probe(cursor + 4_000, "prefix"))
            .await;
        fixture
            .client
            .admit_recovered_delivery(&prefix, InventoryWrite::Immediate)
            .await
            .unwrap();
        assert_eq!(
            fixture.client.state.last_transport_timestamp,
            Some(cursor + 4_000)
        );
        assert_eq!(fixture.persisted(), Some(cursor));

        let db = fault_connection(&fixture.client);
        reject_cursor_save(&db);
        let spill = fixture.probe(cursor + 1_000, "during rejected save");
        let delivery = fixture.delivery(spill.clone()).await;
        fixture.land_during_seal(crate::client::CursorSeal::After, delivery);
        let result = fixture
            .client
            .checkpoint_sync_prefix(&mut SyncSummary::default(), false, 1)
            .await;
        assert!(
            matches!(result, Err(SyncCheckpointError::BeforePersistence(error))
            if error.to_string().contains("injected native cursor failure"))
        );
        assert_eq!(fixture.persisted(), Some(cursor));
        assert_eq!(
            fixture.client.checkpointed_transport_timestamp,
            Some(cursor)
        );
        assert!(recorded_v5_rows(&fixture.app, "transport_cursor_advanced").is_empty());
        assert!(
            fixture
                .client
                .adapter
                .try_receive_account_delivery()
                .is_none()
        );
        let wake = timeout(
            Duration::from_secs(5),
            fixture.client.adapter.receive_account_delivery_or_spill(),
        )
        .await
        .unwrap();
        assert!(matches!(wake, AccountDeliveryWait::SpillReady));
        fixture.wait_for_spilled(&spill.id).await;
        assert_eq!(receipt_count(&db, &spill.id), 0);

        let after = fixture
            .delivery(fixture.probe(cursor + 1_001, "after rollback"))
            .await;
        let plane = fixture.app.inner.relay_plane.clone();
        plane.route_account_delivery_for_test(after.clone());
        let Some(AccountDeliveryReceive::Delivery(queued)) =
            fixture.client.adapter.try_receive_account_delivery()
        else {
            panic!("a successful rollback lets this input queue again");
        };
        assert_eq!(queued.message.id, after.message.id);
        let seal = fixture.client.seal_transport_cursor();
        assert_eq!(
            fixture.client.checkpointed_transport_timestamp,
            Some(cursor + 1_121)
        );
        let rollback = fixture.client.finish_transport_cursor(
            Some(seal),
            marmot_forensics::TransportCursorTrigger::DrainCheckpoint,
            Err(AppError::BlockingTask("discard cursor probe".into())),
        );
        assert!(matches!(rollback, Err(AppError::BlockingTask(_))));
        assert_eq!(
            fixture.client.checkpointed_transport_timestamp,
            Some(cursor)
        );
        let below_probe = fixture
            .delivery(fixture.probe(cursor + 1_000, "after probe rollback"))
            .await;
        plane.route_account_delivery_for_test(below_probe.clone());
        let Some(AccountDeliveryReceive::Delivery(queued)) =
            fixture.client.adapter.try_receive_account_delivery()
        else {
            panic!("discarding the probe must restore the routing floor");
        };
        assert_eq!(queued.message.id, below_probe.message.id);
        let below_settled = fixture
            .delivery(fixture.probe(cursor - 121, "below settled floor"))
            .await;
        let below_settled_id = below_settled.message.id.clone();
        plane.route_account_delivery_for_test(below_settled);
        let Some(AccountDeliveryReceive::Delivery(queued)) =
            fixture.client.adapter.try_receive_account_delivery()
        else {
            panic!("rollback must keep the settled floor below which input queues");
        };
        assert_eq!(queued.message.id, below_settled_id);
        db.execute_batch("DROP TRIGGER fail_native_cursor").unwrap();
        assert_eq!(fixture.persisted(), Some(cursor));
        drop(db);

        let mut reopened = fixture.reopen().await;
        assert_eq!(
            reopened
                .client
                .subscription_rebuild_since()
                .map(|since| since.0),
            Some(cursor - 120)
        );
        reopened.client.sync().await.unwrap();
        assert!(
            reopened
                .client
                .transport_receipts()
                .unwrap()
                .contains(&spill.id)
        );
        let db = fault_connection(&reopened.client);
        assert_eq!(receipt_count(&db, &spill.id), 1);
        assert!(
            reopened
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .spilled_account_deliveries(8, i64::MAX as u64)
                .unwrap()
                .deliveries
                .is_empty()
        );
    });
}

fn fail_message(connection: &rusqlite::Connection, group: &GroupId) {
    connection
        .execute_batch(&format!(
            "CREATE TRIGGER fail_native_message BEFORE INSERT ON cgka_messages
             WHEN NEW.group_id = x'{}'
             BEGIN SELECT RAISE(FAIL, 'injected native backend failure'); END;",
            hex::encode(group.as_slice()),
        ))
        .unwrap();
}

fn visible_messages(client: &AppClient, group: &GroupId) -> Vec<crate::AppMessageRecord> {
    client
        .app
        .messages_with_query(
            "receiver",
            crate::AppMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
                limit: None,
            },
        )
        .unwrap()
}

#[test]
fn native_cursor_save_retry() {
    use crate::tests::run_composed_app_runtime_test_on_one_thread;

    // `seal_transport_cursor` acquires the adapter lock with `now_or_never()`
    // and defers on contention; run on one thread so background relay-plane
    // tasks cannot transiently hold the adapter lock during the seal (#4573).
    run_composed_app_runtime_test_on_one_thread("native-cursor-save-retry", || async {
        let mut fixture = crypto_fixture().await;
        let (events, expected) = encrypted_texts(&mut fixture.sender, &fixture.group).await;
        let event = events[0].clone();
        // Wait for any post-join replay admission from `crypto_fixture` to
        // settle before rewinding the cursor and injecting the save fault.
        timeout(Duration::from_secs(5), async {
            loop {
                let mut changes = fixture.receiver.adapter.replay_changes().await;
                let observation = fixture.receiver.adapter.replay_admission().await;
                let drained = !observation.pending && !observation.spill_pending;
                drop(observation);
                if drained {
                    break;
                }
                super::super::native_ingress::wait_native_change(&mut changes).await;
            }
        })
        .await
        .expect("fixture replay admission settles before cursor fault test");
        let baseline = unix_now_seconds().saturating_sub(600);
        let connection = fault_connection(&fixture.receiver);
        connection
            .execute(
                "UPDATE account_state SET last_transport_timestamp=?1 WHERE label='receiver'",
                [baseline as i64],
            )
            .unwrap();
        fixture.receiver.state.last_transport_timestamp = Some(baseline);
        fixture.receiver.checkpointed_transport_timestamp = Some(baseline);
        reject_cursor_save(&connection);
        lease_native(&mut fixture.receiver, &fixture.group, vec![event.clone()]).await;
        assert!(
            fixture.receiver.next_event().await.is_err(),
            "the cursor save error remains observable"
        );
        assert_eq!(
            visible_messages(&fixture.receiver, &fixture.group).len(),
            1,
            "the MLS input was durable before its cursor save failed"
        );
        assert_eq!(
            fixture
                .receiver
                .app
                .load_state("receiver")
                .unwrap()
                .last_transport_timestamp,
            Some(baseline)
        );

        connection
            .execute_batch("DROP TRIGGER fail_native_cursor")
            .unwrap();
        let summary = timeout(Duration::from_secs(5), fixture.receiver.next_event())
            .await
            .expect("a cursor retry must not need another relay event")
            .unwrap();
        assert_eq!(summary.messages.len(), 1);
        assert_eq!(
            expected.get(&summary.messages[0].message_id_hex),
            Some(&summary.messages[0].plaintext)
        );
        assert_eq!(visible_messages(&fixture.receiver, &fixture.group).len(), 1);
        assert!(
            fixture
                .receiver
                .app
                .load_state("receiver")
                .unwrap()
                .last_transport_timestamp
                .is_some_and(|cursor| cursor >= event.event.created_at)
        );
        fixture.receiver.admit_native_turn(None).await.unwrap();
        assert!(
            fixture
                .receiver
                .take_pending_applied_sync_summary()
                .messages
                .is_empty(),
            "cursor settlement must not publish duplicate plaintext"
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_native_restores_cursor() {
    let mut fixture = crypto_fixture().await;
    let (events, _) = encrypted_texts(&mut fixture.sender, &fixture.group).await;
    let event = events[0].clone();
    let baseline = unix_now_seconds().saturating_sub(600);
    let connection = fault_connection(&fixture.receiver);
    connection
        .execute(
            "UPDATE account_state SET last_transport_timestamp=?1 WHERE label='receiver'",
            [baseline as i64],
        )
        .unwrap();
    fixture.receiver.state.last_transport_timestamp = Some(baseline);
    fixture.receiver.checkpointed_transport_timestamp = Some(baseline);
    lease_native(&mut fixture.receiver, &fixture.group, vec![event.clone()]).await;
    // Stop after durable message admission and ACK, before the automatic
    // cursor save. Reopen loses the process-local cursor save intent.
    fixture.receiver.admit_native_frame().await.unwrap();
    assert_eq!(visible_messages(&fixture.receiver, &fixture.group).len(), 1);
    let app = fixture.receiver.app.clone();
    assert_eq!(
        app.load_state("receiver").unwrap().last_transport_timestamp,
        Some(baseline)
    );
    drop(fixture.receiver);
    fixture.receiver = client_on_app_relay_plane(&app, "receiver").await;
    fixture.receiver.prepare_transport().await.unwrap();
    lease_native(&mut fixture.receiver, &fixture.group, vec![event.clone()]).await;
    // A turn defers the save it owes while the reopened plane's replay
    // admission settles, or while another plane task holds the state the
    // cursor seal reads without waiting. The intent survives the deferral, so
    // later turns save it without another delivery.
    timeout(Duration::from_secs(10), async {
        loop {
            fixture.receiver.admit_native_turn(None).await.unwrap();
            if app
                .load_state("receiver")
                .unwrap()
                .last_transport_timestamp
                .is_some_and(|cursor| cursor >= event.event.created_at)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the redelivered duplicate restores the cursor save");
    assert_eq!(visible_messages(&fixture.receiver, &fixture.group).len(), 1);
    assert!(
        fixture
            .receiver
            .take_pending_applied_sync_summary()
            .messages
            .is_empty(),
        "an already-held replay repairs its floor without duplicate plaintext notifications"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_spill_ack_is_durable() {
    let mut fixture = crypto_fixture().await;
    let (events, _) = encrypted_texts(&mut fixture.sender, &fixture.group).await;
    let event = events[0].clone();
    let deliveries = fixture
        .receiver
        .adapter
        .recovered_deliveries(event.clone())
        .await
        .unwrap();
    let id = deliveries[0].message.id.clone();
    let storage = fixture
        .receiver
        .app
        .account_storage("receiver")
        .unwrap()
        .app_storage();
    storage
        .spill_account_deliveries(
            &deliveries,
            crate::client::delivery_spill::ACCOUNT_DELIVERY_SPILL_LIMITS,
            unix_now_seconds(),
        )
        .unwrap();
    let seq = storage
        .spilled_account_deliveries(8, i64::MAX as u64)
        .unwrap()
        .deliveries[0]
        .seq;
    lease_native(&mut fixture.receiver, &fixture.group, vec![event]).await;
    fixture
        .receiver
        .recovery_owner
        .retained_spill
        .insert(id.clone(), seq);
    let connection = fault_connection(&fixture.receiver);
    connection.execute_batch("CREATE TRIGGER fail_native_settlement BEFORE DELETE ON account_delivery_spill BEGIN SELECT RAISE(FAIL, 'injected native ACK failure'); END;").unwrap();
    for _ in 0..3 {
        assert!(fixture.receiver.next_event().await.is_err());
        assert_eq!(
            fixture.receiver.recovery_owner.retained_spill.get(&id),
            Some(&seq)
        );
        assert_eq!(
            fixture
                .receiver
                .recovery_owner
                .native_batch
                .as_ref()
                .unwrap()
                .delivery()
                .unwrap()
                .message
                .id,
            id
        );
        assert_eq!(visible_messages(&fixture.receiver, &fixture.group).len(), 1);
    }
    connection
        .execute_batch("DROP TRIGGER fail_native_settlement")
        .unwrap();
    let summary = fixture.receiver.next_event().await.unwrap();
    assert_eq!(
        summary.messages.len(),
        1,
        "the committed plaintext is returned exactly once after settlement"
    );
    assert!(
        !fixture
            .receiver
            .recovery_owner
            .retained_spill
            .contains_key(&id)
    );
    assert!(
        storage
            .spilled_account_deliveries(8, i64::MAX as u64)
            .unwrap()
            .deliveries
            .is_empty()
    );
    fixture.receiver.admit_native_turn(None).await.unwrap();
    assert!(
        fixture
            .receiver
            .take_pending_applied_sync_summary()
            .messages
            .is_empty(),
        "an acknowledged spill must not publish duplicate plaintext"
    );
    assert_eq!(visible_messages(&fixture.receiver, &fixture.group).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_native_ack_retries_the_durable_front_before_its_suffix() {
    use super::super::native_ingress::NativeFrontier;
    use std::{future::Future, task::Poll};

    let mut fixture = crypto_fixture().await;
    let (mut events, expected) =
        encrypted_text_prefix(&mut fixture.sender, &fixture.group, 3).await;
    events.sort_unstable_by(|a, b| a.event.id.cmp(&b.event.id));
    let ids = events
        .iter()
        .map(|frame| frame.event.id.clone())
        .collect::<Vec<_>>();
    let delivery = fixture
        .receiver
        .adapter
        .recovered_deliveries(events[0].clone())
        .await
        .unwrap()
        .pop()
        .unwrap();
    let storage = fixture
        .receiver
        .app
        .account_storage("receiver")
        .unwrap()
        .app_storage();
    storage
        .spill_account_deliveries(
            std::slice::from_ref(&delivery),
            crate::client::delivery_spill::ACCOUNT_DELIVERY_SPILL_LIMITS,
            unix_now_seconds(),
        )
        .unwrap();
    let seq = storage
        .spilled_account_deliveries(8, i64::MAX as u64)
        .unwrap()
        .deliveries[0]
        .seq;
    lease_native(&mut fixture.receiver, &fixture.group, events).await;
    fixture
        .receiver
        .recovery_owner
        .retained_spill
        .insert(delivery.message.id.clone(), seq);
    let db = fault_connection(&fixture.receiver);
    let before = fixture.receiver.checkpointed_transport_timestamp;
    {
        let ingest = PAUSE_BEFORE_SESSION_INGEST.scope((), fixture.receiver.admit_native_frame());
        tokio::pin!(ingest);
        assert!(futures::poll!(&mut ingest).is_pending());
    }
    assert_eq!(receipt_count(&db, &ids[0]), 0);
    assert_eq!(fixture.receiver.checkpointed_transport_timestamp, before);
    assert_eq!(fixture.receiver.recovery_owner.native_cursor_target, None);
    assert!(matches!(
        fixture
            .receiver
            .take_native_batch(Some(&fixture.group))
            .await,
        NativeFrontier::Ready
    ));
    assert_eq!(
        fixture
            .receiver
            .recovery_owner
            .native_batch
            .as_ref()
            .unwrap()
            .delivery()
            .unwrap()
            .message
            .id,
        delivery.message.id,
    );

    let adapter = fixture.receiver.adapter.clone();
    let guard = adapter.replay_admission().await;
    {
        let mut ingest = std::pin::pin!(fixture.receiver.admit_native_frame());
        timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| {
                assert!(
                    ingest.as_mut().poll(cx).is_pending(),
                    "the guard must block ACK"
                );
                if receipt_count(&db, &ids[0]) == 1
                    && storage
                        .spilled_account_deliveries(8, i64::MAX as u64)
                        .unwrap()
                        .deliveries
                        .is_empty()
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("receipt and row settlement finish before ACK");
    }
    drop(guard);
    assert_eq!(fixture.receiver.recovery_owner.native_cursor_target, None);
    assert_eq!(visible_messages(&fixture.receiver, &fixture.group).len(), 1);
    assert!(matches!(
        fixture
            .receiver
            .take_native_batch(Some(&fixture.group))
            .await,
        NativeFrontier::Ready
    ));
    for (index, id) in ids.iter().enumerate() {
        let front = fixture
            .receiver
            .recovery_owner
            .native_batch
            .as_ref()
            .unwrap()
            .delivery()
            .unwrap();
        assert_eq!(hex::encode(front.message.id.as_slice()), *id);
        let (ingested, _) = fixture.receiver.admit_native_frame().await.unwrap();
        assert_eq!(ingested, index != 0, "retry skips only the committed front");
    }
    assert!(matches!(
        fixture
            .receiver
            .take_native_batch(Some(&fixture.group))
            .await,
        NativeFrontier::Empty
    ));
    let messages = fixture
        .receiver
        .take_pending_applied_sync_summary()
        .messages;
    assert_eq!(messages.len(), ids.len());
    let unique = messages
        .iter()
        .map(|message| &message.message_id_hex)
        .collect::<BTreeSet<_>>();
    assert_eq!(unique.len(), ids.len());
    for message in messages {
        assert_eq!(
            expected.get(&message.message_id_hex),
            Some(&message.plaintext)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_error_stays_visible() {
    let mut fixture = crypto_fixture().await;
    let (events, expected) = encrypted_texts(&mut fixture.sender, &fixture.group).await;
    let event = events[0].clone();
    let connection = fault_connection(&fixture.receiver);
    fail_message(&connection, &fixture.group);
    lease_native(&mut fixture.receiver, &fixture.group, vec![event]).await;
    for _ in 0..3 {
        assert!(fixture.receiver.next_event().await.is_err());
        assert!(fixture.receiver.sync().await.is_err());
        assert!(visible_messages(&fixture.receiver, &fixture.group).is_empty());
    }
    connection
        .execute_batch("DROP TRIGGER fail_native_message")
        .unwrap();
    let summary = fixture.receiver.next_event().await.unwrap();
    assert_eq!(summary.messages.len(), 1);
    let message = &summary.messages[0];
    assert_eq!(
        expected.get(&message.message_id_hex),
        Some(&message.plaintext)
    );
    fixture.receiver.admit_native_turn(None).await.unwrap();
    assert!(
        fixture
            .receiver
            .take_pending_applied_sync_summary()
            .messages
            .is_empty(),
        "retrying a settled native input must not publish duplicate plaintext"
    );
    assert_eq!(visible_messages(&fixture.receiver, &fixture.group).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_receipts_yield() {
    let mut fixture = crypto_fixture().await;
    let (mut events, _) = encrypted_texts(&mut fixture.sender, &fixture.group).await;
    events.truncate(4 * MAX_NATIVE_ADMISSION_PER_TURN + 1);
    events.sort_by_key(|event| (event.event.created_at, event.event.id.clone()));
    let held = 3 * MAX_NATIVE_ADMISSION_PER_TURN;
    for event in &events[..held] {
        let deliveries = fixture
            .receiver
            .adapter
            .recovered_deliveries(event.clone())
            .await
            .unwrap();
        fixture
            .receiver
            .admit_recovered_delivery(
                &deliveries[0],
                crate::client::sync::InventoryWrite::Immediate,
            )
            .await
            .unwrap();
    }
    fixture.receiver.take_pending_applied_sync_summary();
    lease_native(&mut fixture.receiver, &fixture.group, events).await;
    for _ in 0..3 {
        assert!(fixture.receiver.admit_native_turn(None).await.unwrap());
        assert!(
            fixture
                .receiver
                .take_pending_applied_sync_summary()
                .messages
                .is_empty()
        );
        assert_eq!(
            visible_messages(&fixture.receiver, &fixture.group).len(),
            held
        );
    }
    assert!(fixture.receiver.admit_native_turn(None).await.unwrap());
    assert_eq!(
        fixture
            .receiver
            .take_pending_applied_sync_summary()
            .messages
            .len(),
        MAX_NATIVE_ADMISSION_PER_TURN
    );
    assert!(fixture.receiver.admit_native_turn(None).await.unwrap());
    assert_eq!(
        fixture
            .receiver
            .take_pending_applied_sync_summary()
            .messages
            .len(),
        1
    );
    fixture.receiver.admit_native_turn(None).await.unwrap();
    assert!(
        fixture
            .receiver
            .take_pending_applied_sync_summary()
            .messages
            .is_empty(),
        "settled receipts must not publish duplicate plaintext"
    );
    assert_eq!(
        visible_messages(&fixture.receiver, &fixture.group).len(),
        held + MAX_NATIVE_ADMISSION_PER_TURN + 1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_error_keeps_fairness() {
    let mut fixture = crypto_fixture().await;
    let (events, expected) = encrypted_texts(&mut fixture.sender, &fixture.group).await;
    let event = events[0].clone();
    let receiver_id = fixture
        .receiver
        .app
        .account_home()
        .account("receiver")
        .unwrap()
        .account_id_hex;
    let healthy_group = fixture
        .sender
        .create_group("independent native backlog", &[&receiver_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    fixture.receiver.sync().await.unwrap();
    fixture
        .receiver
        .accept_group_invite(&healthy_group)
        .unwrap();
    fixture.receiver.sync_runtime_groups().await.unwrap();
    let (mut healthy_events, healthy_expected) =
        encrypted_texts(&mut fixture.sender, &healthy_group).await;
    // More than two turns must remain eligible independently of the failing
    // group. Whichever ready ticket wins first, it cannot drain this backlog
    // before the other group's first failed turn.
    let healthy_count = 2 * MAX_NATIVE_ADMISSION_PER_TURN + 1;
    healthy_events.truncate(healthy_count);
    let connection = fault_connection(&fixture.receiver);
    fail_message(&connection, &fixture.group);
    let mut deliveries = fixture
        .receiver
        .adapter
        .recovered_deliveries(event)
        .await
        .unwrap();
    for event in healthy_events {
        deliveries.extend(
            fixture
                .receiver
                .adapter
                .recovered_deliveries(event)
                .await
                .unwrap(),
        );
    }
    let storage = fixture
        .receiver
        .app
        .account_storage("receiver")
        .unwrap()
        .app_storage();
    assert_eq!(
        storage
            .spill_account_deliveries(
                &deliveries,
                crate::client::delivery_spill::ACCOUNT_DELIVERY_SPILL_LIMITS,
                unix_now_seconds(),
            )
            .unwrap(),
        vec![storage_sqlite::DeliverySpillDisposition::Stored; healthy_count + 1]
    );
    let app = fixture.receiver.app.clone();
    let group = fixture.group.clone();
    drop(fixture.receiver);
    drop(fixture.sender);
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut notices = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(30), async {
        loop {
            if let crate::MarmotAppEvent::AccountError(error) = notices.recv().await.unwrap()
                && error.account_label == "receiver"
                && error.message.starts_with("native replay admission failed")
            {
                break;
            }
        }
    })
    .await
    .expect("retained native backend failure is observable to runtime consumers");
    // reconcile_accounts acknowledges local readiness, not completion of the
    // sender's initial sync. PublishKeyPackage is a mutation on that startup
    // FIFO and may also generate keys; its latency is not an admission timer.
    // Exercise public serviceability separately from the error-rate window.
    timeout(Duration::from_secs(30), async {
        for _ in 0..4 {
            crate::worker_fences::worker_round_trip(&runtime, "receiver")
                .await
                .unwrap();
        }
        runtime.publish_key_package("sender").await.unwrap();
    })
    .await
    .expect("native failure backoff does not starve public commands or another account");

    // Subscribe afresh so startup/publication latency cannot turn legitimate
    // retries into an apparent flood. An arbitrary-phase window can include
    // one scheduled retry, plus one for each complete second if the executor
    // resumes late. The paused worker test pins the exact 1–60s deadlines.
    let mut paced_notices = runtime.subscribe();
    let pacing_started = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut failures = 0_u64;
    loop {
        match paced_notices.try_recv() {
            Ok(crate::MarmotAppEvent::AccountError(error))
                if error.account_label == "receiver"
                    && error.message.starts_with("native replay admission failed") =>
            {
                failures += 1;
                let allowed_failures = pacing_started.elapsed().as_secs().saturating_add(1);
                assert!(
                    failures <= allowed_failures,
                    "the same deterministic native failure must not exceed the one-second minimum retry spacing"
                );
            }
            Ok(_) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
            Err(error) => panic!("native pacing observation lost runtime events: {error}"),
        }
    }
    timeout(Duration::from_secs(20), async {
        loop {
            let visible = app
                .messages_with_query(
                    "receiver",
                    crate::AppMessageQuery {
                        group_id_hex: Some(hex::encode(healthy_group.as_slice())),
                        kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
                        limit: None,
                    },
                )
                .unwrap();
            if visible.len() == healthy_count {
                for message in visible {
                    assert_eq!(
                        healthy_expected.get(&message.message_id_hex),
                        Some(&message.plaintext)
                    );
                }
                break;
            }
            assert!(visible.len() < healthy_count);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect(
        "a failed native group must rotate behind independent native backlog in the same account",
    );
    assert!(
        app.messages_with_query(
            "receiver",
            crate::AppMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
                limit: None,
            }
        )
        .unwrap()
        .is_empty(),
        "the failed group's backend fault remains active throughout independent progress"
    );
    assert!(
        runtime.catch_up_accounts().await.is_err(),
        "an explicit drain must still expose the retained failure"
    );
    connection
        .execute_batch("DROP TRIGGER fail_native_message")
        .unwrap();
    timeout(Duration::from_secs(30), async {
        loop {
            let visible = app
                .messages_with_query(
                    "receiver",
                    crate::AppMessageQuery {
                        group_id_hex: Some(hex::encode(group.as_slice())),
                        kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
                        limit: None,
                    },
                )
                .unwrap();
            if let [message] = visible.as_slice() {
                assert_eq!(
                    expected.get(&message.message_id_hex),
                    Some(&message.plaintext)
                );
                break;
            }
            assert!(visible.is_empty());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("releasing the persistent fault lets the retained frame ingest exactly once");
    runtime.drain_in_flight_work().await.unwrap();
    assert!(
        storage
            .spilled_account_deliveries(8, i64::MAX as u64)
            .unwrap()
            .deliveries
            .is_empty()
    );
    drop(connection);
    runtime.shutdown_and_close().await.unwrap();
}

/// A real Welcome's post-join history prerequisite must progress under the
/// new owner once ordinary count/boundary evidence is settled. Cursor and
/// projection tests do not assert the engine maintenance/history-fetch handoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_owned_history_starts_grace_without_fabricating_coverage() {
    let mut fixture = crypto_fixture().await;
    fixture
        .receiver
        .advance_post_join_maintenance_subscriptions()
        .await
        .unwrap();
    fixture.receiver.sync().await.unwrap();
    fixture
        .receiver
        .advance_post_join_maintenance_subscriptions()
        .await
        .unwrap();
    let status = fixture.receiver.maintenance_status(&fixture.group).unwrap();
    let post_join = status
        .obligations
        .iter()
        .find(|job| job.trigger == cgka_traits::MaintenanceTrigger::PostJoin)
        .expect("real Welcome created the post-join obligation");
    assert_eq!(
        post_join.phase,
        cgka_traits::MaintenancePhase::Grace,
        "runner-owned history must supply the post-join boundary without an old comparison grant"
    );
    let fetch = fixture
        .receiver
        .runtime
        .post_join_history_fetch(&fixture.group)
        .unwrap()
        .expect("the joined copy owns its fetch");
    assert_eq!(
        fetch.completion.map(|value| value.outcome),
        None,
        "a scripted empty EOSE without a sweep backend cannot certify history"
    );
    let before = post_join.clone();
    let app = fixture.receiver.app.clone();
    drop(fixture.receiver);
    let mut receiver = client_on_app_relay_plane(&app, "receiver").await;
    receiver.prepare_transport().await.unwrap();
    receiver
        .advance_post_join_maintenance_subscriptions()
        .await
        .unwrap();
    let after = receiver
        .runtime
        .maintenance_obligations_for_group(&fixture.group)
        .unwrap()
        .into_iter()
        .find(|job| job.trigger == cgka_traits::MaintenanceTrigger::PostJoin)
        .unwrap();
    assert_eq!(
        after.eose_deadline_at, before.eose_deadline_at,
        "unfinished collection does not move maintenance's EOSE deadline on reopen"
    );
    assert_eq!(
        after.grace_until, before.grace_until,
        "unfinished collection does not restart grace on reopen"
    );
    assert_eq!(
        receiver
            .runtime
            .post_join_history_fetch(&fixture.group)
            .unwrap(),
        Some(fetch),
        "reopening an unfinished fetch preserves its durable identity and deadline"
    );
}

use crate::tests::limited_relay as post_join_relay;

/// Actual SDK acquisition, encrypted history admission, durable completion,
/// and client replacement at the app handoff. The capped relay supplies wire
/// evidence, not the asserted maintenance or fetched state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_owned_history_releases_post_join_maintenance() {
    let (_relay, url) = post_join_relay::mock_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    home.create_account("sender").unwrap();
    let recipient = home.create_account("receiver").unwrap();
    let config = crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let app = crate::MarmotApp::with_relay_and_config(dir.path(), &url, config);
    remember_test_member_inbox(&app, &recipient.account_id_hex, &url);
    let mut receiver = client_on_app_relay_plane(&app, "receiver").await;
    receiver.publish_key_package().await.unwrap();
    receiver.prepare_transport().await.unwrap();
    let mut sender = client_on_app_relay_plane(&app, "sender").await;
    let group = sender
        .create_group("runner post-join history", &[&recipient.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    sender
        .send(&group, b"history before the join")
        .await
        .unwrap();
    timeout(Duration::from_secs(15), async {
        loop {
            receiver.sync().await.unwrap();
            if receiver
                .state
                .groups
                .get(&group)
                .is_some_and(|group| group.pending_confirmation)
            {
                receiver.accept_group_invite(&group).unwrap();
                receiver.sync_runtime_groups().await.unwrap();
            }
            receiver
                .advance_post_join_maintenance_subscriptions()
                .await
                .unwrap();
            if receiver
                .runtime
                .post_join_history_fetch(&group)
                .unwrap()
                .is_some_and(|fetch| fetch.completion.is_some())
            {
                break;
            }
        }
    })
    .await
    .expect("bounded new-owner collection finishes without a comparison grant");
    let fetch = receiver
        .runtime
        .post_join_history_fetch(&group)
        .unwrap()
        .unwrap();
    assert_eq!(
        fetch.completion.as_ref().map(|value| value.outcome),
        Some(cgka_traits::PostJoinHistoryFetchOutcome::Fetched)
    );
    assert!(
        app.messages("receiver")
            .unwrap()
            .iter()
            .any(|message| message.plaintext == "history before the join"),
        "fetched means the encrypted input was admitted and persisted"
    );
    let before = receiver
        .runtime
        .maintenance_obligations_for_group(&group)
        .unwrap()
        .into_iter()
        .find(|job| job.trigger == cgka_traits::MaintenanceTrigger::PostJoin)
        .unwrap();
    assert_eq!(before.phase, cgka_traits::MaintenancePhase::Grace);
    assert!(before.eose_deadline_at.is_some());
    let account = receiver.adapter.account_id().clone();
    drop(receiver);
    app.inner
        .relay_plane
        .deactivate_account_context(&account)
        .await
        .unwrap();
    let mut receiver = client_on_app_relay_plane(&app, "receiver").await;
    receiver.prepare_transport().await.unwrap();
    receiver
        .advance_post_join_maintenance_subscriptions()
        .await
        .unwrap();
    assert_eq!(
        receiver.runtime.post_join_history_fetch(&group).unwrap(),
        Some(fetch),
        "reopen retains this copy's completed fetch"
    );
    let after = receiver
        .runtime
        .maintenance_obligations_for_group(&group)
        .unwrap()
        .into_iter()
        .find(|job| job.trigger == cgka_traits::MaintenanceTrigger::PostJoin)
        .unwrap();
    assert_eq!(
        after.eose_deadline_at, before.eose_deadline_at,
        "reopen does not move the EOSE deadline"
    );
    assert_eq!(
        after.grace_until, before.grace_until,
        "reopen does not restart grace"
    );
    assert!(
        receiver
            .history_recovery
            .test_state()
            .runner_post_join
            .is_empty(),
        "a fetched copy in grace does not re-arm history on reopen"
    );
}

/// Retained-window coverage is valid evidence, but is not the whole range
/// requested by an older Welcome. A raw boundary may start grace without
/// turning that partial range into a fetched-history claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_post_join_retained_coverage_cannot_complete_an_older_welcome() {
    use cgka_traits::Timestamp;
    use cgka_traits::storage::{GroupStorage, MaintenanceStorage};
    use storage_sqlite::{
        RecoveryCoverageProof, RecoveryCoverageSlice, TransportReconciliationRoute,
    };
    let fixture = crypto_fixture().await;
    let app = fixture.receiver.app.clone();
    let storage = app.account_storage("receiver").unwrap();
    let now = unix_now_seconds();
    let retained = now.saturating_sub(storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS);
    let mut record = storage.get_group(&fixture.group).unwrap();
    record.local_copy_welcome_created_at = Some(Timestamp(retained.saturating_sub(600)));
    storage.put_group(&record).unwrap();
    drop(fixture.receiver);
    let mut receiver = client_on_app_relay_plane(&app, "receiver").await;
    receiver.prepare_transport().await.unwrap();
    receiver
        .advance_post_join_maintenance_subscriptions()
        .await
        .unwrap();
    receiver.sync().await.unwrap();
    receiver
        .advance_post_join_maintenance_subscriptions()
        .await
        .unwrap();
    let route = receiver
        .recovery_runner_routes()
        .into_iter()
        .find(|route| {
            route.group_id.as_deref() == Some(fixture.group.as_slice())
                && route.goal_until.is_none()
        })
        .unwrap();
    assert!(matches!(
        route.route,
        TransportReconciliationRoute::Group(_)
    ));
    // Input to the completion owner: a real ledger certificate for exactly
    // the retained range, with no certificate for the older requested prefix.
    storage
        .app_storage()
        .record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &route.route,
                relay: &route.required[0],
                since_seconds: retained,
                until_seconds: unix_now_seconds(),
                proof: RecoveryCoverageProof::SweepSlice,
            }],
            unix_now_seconds(),
        )
        .unwrap();
    receiver
        .advance_post_join_maintenance_subscriptions()
        .await
        .unwrap();
    assert!(
        receiver
            .runtime
            .post_join_history_fetch(&fixture.group)
            .unwrap()
            .unwrap()
            .completion
            .is_none(),
        "a retained-only proof must not certify the older Welcome's whole history"
    );
    let mut maintenance = storage.group_maintenance(&fixture.group).unwrap().unwrap();
    maintenance.post_join_history.as_mut().unwrap().deadline_at =
        Some(Timestamp(unix_now_seconds().saturating_sub(1)));
    storage.put_group_maintenance(&maintenance).unwrap();
    receiver
        .advance_post_join_maintenance_subscriptions()
        .await
        .unwrap();
    assert_eq!(
        receiver
            .runtime
            .post_join_history_fetch(&fixture.group)
            .unwrap()
            .unwrap()
            .completion
            .map(|value| value.outcome),
        Some(cgka_traits::PostJoinHistoryFetchOutcome::DeadlineExpired),
        "a raw partial boundary does not disable the unanswered whole-range deadline"
    );
}

/// Joining a group must not force an account-wide `require_fresh_activation()`
/// teardown of the inbox and unrelated healthy group subscriptions, while still
/// recovering the joined group's post-join history and keeping a healthy live
/// tail on the new group afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_join_does_not_force_account_wide_fresh_activation() {
    let (_inbox_relay, inbox_url) = post_join_relay::mock_relay().await;
    let (_existing_relay, existing_url) = post_join_relay::mock_relay().await;
    let (_new_relay, new_url) = post_join_relay::mock_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    home.create_account("sender").unwrap();
    let recipient = home.create_account("receiver").unwrap();
    let config = crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let app = crate::MarmotApp::with_relay_and_config(dir.path(), &inbox_url, config);
    remember_test_member_inbox(&app, &recipient.account_id_hex, &inbox_url);
    let mut receiver = client_on_app_relay_plane(&app, "receiver").await;
    receiver.publish_key_package().await.unwrap();
    receiver.prepare_transport().await.unwrap();
    let mut sender = client_on_app_relay_plane(&app, "sender").await;

    // Join an existing group on `existing_url` first and let its post-join finish.
    let existing_group = sender
        .create_group_with_options(
            "existing healthy group",
            &[&recipient.account_id_hex],
            crate::AppCreateGroupOptions {
                relays: Some(vec![existing_url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    timeout(Duration::from_secs(15), async {
        loop {
            receiver.sync().await.unwrap();
            if receiver
                .state
                .groups
                .get(&existing_group)
                .is_some_and(|group| group.pending_confirmation)
            {
                receiver.accept_group_invite(&existing_group).unwrap();
                receiver.sync_runtime_groups().await.unwrap();
            }
            receiver
                .advance_post_join_maintenance_subscriptions()
                .await
                .unwrap();
            if receiver
                .runtime
                .post_join_history_fetch(&existing_group)
                .unwrap()
                .is_some_and(|fetch| fetch.completion.is_some())
            {
                break;
            }
        }
    })
    .await
    .expect("existing group finishes post-join");

    let existing_route_id = *receiver
        .recovery_runner_routes()
        .iter()
        .find_map(|route| {
            (route.group_id.as_deref() == Some(existing_group.as_slice())
                && route.goal_until.is_none())
            .then_some(&route.route)
        })
        .and_then(|route| match route {
            storage_sqlite::TransportReconciliationRoute::Group(id) => Some(id),
            storage_sqlite::TransportReconciliationRoute::Inbox => None,
        })
        .expect("existing group route");

    // Capture the live inbox and existing-group subscription ids before
    // joining the second group (subscription ids are scoped to the activation
    // attempt, so an account-wide `require_fresh_activation()` replaces both).
    let (inbox_id_before, existing_id_before) = {
        let obs = receiver.adapter.replay_admission().await;
        let inbox_id = obs
            .sources()
            .find(|source| source.group_routes().next().is_none())
            .expect("active inbox source")
            .id()
            .to_owned();
        let existing_id = obs
            .sources()
            .find(|source| source.group_routes().any(|id| *id == existing_route_id))
            .expect("active existing group source")
            .id()
            .to_owned();
        (inbox_id, existing_id)
    };

    // Now create a second group on `new_url` with pre-join history and join it.
    let new_group = sender
        .create_group_with_options(
            "newly joined group",
            &[&recipient.account_id_hex],
            crate::AppCreateGroupOptions {
                relays: Some(vec![new_url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    sender
        .send(&new_group, b"post-join history without activation reset")
        .await
        .unwrap();

    timeout(Duration::from_secs(15), async {
        loop {
            receiver.sync().await.unwrap();
            if receiver
                .state
                .groups
                .get(&new_group)
                .is_some_and(|group| group.pending_confirmation)
            {
                receiver.accept_group_invite(&new_group).unwrap();
            }
            receiver
                .advance_post_join_maintenance_subscriptions()
                .await
                .unwrap();
            if receiver
                .runtime
                .post_join_history_fetch(&new_group)
                .unwrap()
                .is_some_and(|fetch| fetch.completion.is_some())
            {
                break;
            }
        }
    })
    .await
    .expect("new group finishes post-join without full activation reset");

    // Both the inbox and the unrelated existing group must have kept their
    // original live subscription ids (no account-wide teardown).
    let (inbox_id_after, existing_id_after) = {
        let obs = receiver.adapter.replay_admission().await;
        let inbox_id = obs
            .sources()
            .find(|source| source.group_routes().next().is_none())
            .expect("active inbox source")
            .id()
            .to_owned();
        let existing_id = obs
            .sources()
            .find(|source| source.group_routes().any(|id| *id == existing_route_id))
            .expect("active existing group source")
            .id()
            .to_owned();
        (inbox_id, existing_id)
    };
    assert_eq!(
        inbox_id_after, inbox_id_before,
        "post-join must not tear down and recreate the inbox subscription"
    );
    assert_eq!(
        existing_id_after, existing_id_before,
        "post-join must not tear down unrelated healthy group subscriptions"
    );

    // Pre-join history was recovered and the joined group retains a healthy
    // live tail afterwards.
    let fetch = receiver
        .runtime
        .post_join_history_fetch(&new_group)
        .unwrap()
        .unwrap();
    assert_eq!(
        fetch.completion.as_ref().map(|value| value.outcome),
        Some(cgka_traits::PostJoinHistoryFetchOutcome::Fetched)
    );
    assert!(
        app.messages("receiver")
            .unwrap()
            .iter()
            .any(|message| message.plaintext == "post-join history without activation reset"),
        "post-join history must still be recovered completely"
    );
    let new_route = receiver
        .recovery_runner_routes()
        .into_iter()
        .find(|route| {
            route.group_id.as_deref() == Some(new_group.as_slice()) && route.goal_until.is_none()
        })
        .expect("new group route");
    let storage = app.account_storage("receiver").unwrap().app_storage();
    let tails = receiver.live_tails(&storage, unix_now_seconds()).await;
    assert!(
        crate::client::history_recovery::recovery_runner::LiveTailRead::history_end(
            &tails,
            &new_route.route,
            &new_route.required[0],
        )
        .is_some(),
        "the newly joined group's live generation must keep a healthy live tail after post-join"
    );
}

/// Rejoining a group whose route already carries an open live REQ generation
/// from before the replacement Welcome must break that old generation for the
/// rejoined route and reissue ONLY that route's batch family (leaving the
/// inbox and unrelated healthy group subscriptions untouched), so post-join
/// history is recovered completely without being masked by the old copy's tail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_join_rejoin_reissues_only_rejoined_route_and_fetches_missed_history() {
    let (_inbox_relay, inbox_url) = post_join_relay::mock_relay().await;
    let (_unrelated_relay, unrelated_url) = post_join_relay::mock_relay().await;
    let (_rejoin_relay, rejoin_url) = post_join_relay::mock_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    let sender_account = home.create_account("sender").unwrap();
    let recipient = home.create_account("receiver").unwrap();
    let config = crate::MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_dev_settlement_quiescence_ms(0);
    let app = crate::MarmotApp::with_relay_and_config(dir.path(), &inbox_url, config);
    remember_test_member_inbox(&app, &sender_account.account_id_hex, &inbox_url);
    remember_test_member_inbox(&app, &recipient.account_id_hex, &inbox_url);
    let mut receiver = client_on_app_relay_plane(&app, "receiver").await;
    receiver.publish_key_package().await.unwrap();
    receiver.prepare_transport().await.unwrap();
    let mut sender = client_on_app_relay_plane(&app, "sender").await;

    let unrelated_group = sender
        .create_group_with_options(
            "unrelated healthy group",
            &[&recipient.account_id_hex],
            crate::AppCreateGroupOptions {
                relays: Some(vec![unrelated_url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let rejoin_group = sender
        .create_group_with_options(
            "rejoined group",
            &[&recipient.account_id_hex],
            crate::AppCreateGroupOptions {
                relays: Some(vec![rejoin_url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");

    timeout(Duration::from_secs(15), async {
        loop {
            receiver.sync().await.unwrap();
            for group in [&unrelated_group, &rejoin_group] {
                if receiver
                    .state
                    .groups
                    .get(group)
                    .is_some_and(|record| record.pending_confirmation)
                {
                    receiver.accept_group_invite(group).unwrap();
                    receiver.sync_runtime_groups().await.unwrap();
                }
            }
            receiver
                .advance_post_join_maintenance_subscriptions()
                .await
                .unwrap();
            let both_done = [&unrelated_group, &rejoin_group].into_iter().all(|group| {
                receiver
                    .runtime
                    .post_join_history_fetch(group)
                    .unwrap()
                    .is_some_and(|fetch| fetch.completion.is_some())
            });
            if both_done {
                break;
            }
        }
    })
    .await
    .expect("initial joins complete post-join");

    let route_id_for = |client: &crate::client::AppClient, group: &GroupId| {
        *client
            .recovery_runner_routes()
            .iter()
            .find_map(|route| {
                (route.group_id.as_deref() == Some(group.as_slice()) && route.goal_until.is_none())
                    .then_some(&route.route)
            })
            .and_then(|route| match route {
                storage_sqlite::TransportReconciliationRoute::Group(id) => Some(id),
                storage_sqlite::TransportReconciliationRoute::Inbox => None,
            })
            .expect("group route")
    };
    let unrelated_route_id = route_id_for(&receiver, &unrelated_group);
    let rejoin_route_id = route_id_for(&receiver, &rejoin_group);

    // Halt receiver's copy of `rejoin_group` while keeping a live REQ active on
    // its route from before the replacement Welcome.
    let storage = app.account_storage("receiver").unwrap();
    let mut halted = cgka_traits::GroupStorage::get_group(&storage, &rejoin_group).unwrap();
    halted.unrecoverable = true;
    let receiver_account = receiver.adapter.account_id().clone();
    drop(receiver);
    app.inner
        .relay_plane
        .deactivate_account_context(&receiver_account)
        .await
        .unwrap();
    storage.put_group(&halted).unwrap();
    let mut receiver = client_on_app_relay_plane(&app, "receiver").await;
    receiver.prepare_transport().await.unwrap();
    receiver.sync().await.unwrap();

    let sub_ids = |obs: &transport_nostr_adapter::ReplayAdmissionStatus| {
        let inbox = obs
            .sources()
            .find(|source| source.group_routes().next().is_none())
            .expect("active inbox source")
            .id()
            .to_owned();
        let unrelated = obs
            .sources()
            .find(|source| source.group_routes().any(|id| *id == unrelated_route_id))
            .expect("active unrelated group source")
            .id()
            .to_owned();
        let rejoined = obs
            .sources()
            .find(|source| source.group_routes().any(|id| *id == rejoin_route_id))
            .expect("active rejoined group source")
            .id()
            .to_owned();
        (inbox, unrelated, rejoined)
    };
    let (inbox_before, unrelated_before, rejoin_before) = {
        let obs = receiver.adapter.replay_admission().await;
        sub_ids(&obs)
    };

    // Drive automatic rejoin until sender issues the replacement Welcome (which
    // advances sender's epoch), then publish a message on the replacement epoch
    // BEFORE receiver installs the replacement copy so receiver's pre-rejoin
    // live REQ observes it while halted and only a broken old generation +
    // post-join recovery can deliver it.
    let sender_epoch_before = sender.group_mls_state(&rejoin_group).unwrap().epoch;
    let mut sent_before_rejoin_applied = false;
    timeout(Duration::from_secs(60), async {
        loop {
            receiver.run_due_maintenance().await.unwrap();
            sender.sync().await.unwrap();
            sender.run_due_maintenance().await.unwrap();
            if !sent_before_rejoin_applied
                && sender.group_mls_state(&rejoin_group).unwrap().epoch > sender_epoch_before
            {
                sender
                    .send(&rejoin_group, b"post-rejoin history after live REQ")
                    .await
                    .unwrap();
                sent_before_rejoin_applied = true;
            }
            receiver.sync().await.unwrap();
            let copy = cgka_traits::GroupStorage::get_group(&storage, &rejoin_group).unwrap();
            if !copy.unrecoverable
                && copy.local_copy_install_epoch > halted.local_copy_install_epoch
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("automatic rejoin replaces halted copy");
    assert!(
        sent_before_rejoin_applied,
        "test must publish the message after the replacement Welcome and before receiver installs it"
    );

    if receiver
        .state
        .groups
        .get(&rejoin_group)
        .is_some_and(|group| group.pending_confirmation)
    {
        receiver.accept_group_invite(&rejoin_group).unwrap();
    }
    timeout(Duration::from_secs(15), async {
        loop {
            receiver.sync().await.unwrap();
            receiver
                .advance_post_join_maintenance_subscriptions()
                .await
                .unwrap();
            if receiver
                .runtime
                .post_join_history_fetch(&rejoin_group)
                .unwrap()
                .is_some_and(|fetch| fetch.completion.is_some())
                && app
                    .messages("receiver")
                    .unwrap()
                    .iter()
                    .any(|m| m.plaintext == "post-rejoin history after live REQ")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("rejoined group finishes post-join and recovers missed message");

    let (inbox_after, unrelated_after, rejoin_after) = {
        let obs = receiver.adapter.replay_admission().await;
        sub_ids(&obs)
    };
    assert_eq!(
        inbox_after, inbox_before,
        "rejoin post-join must not tear down the inbox subscription"
    );
    assert_eq!(
        unrelated_after, unrelated_before,
        "rejoin post-join must not tear down unrelated healthy group subscriptions"
    );
    assert_ne!(
        rejoin_after, rejoin_before,
        "rejoin post-join must reissue ONLY the rejoined group's batch generation"
    );
    let fetch = receiver
        .runtime
        .post_join_history_fetch(&rejoin_group)
        .unwrap()
        .unwrap();
    assert_eq!(
        fetch.completion.as_ref().map(|value| value.outcome),
        Some(cgka_traits::PostJoinHistoryFetchOutcome::Fetched)
    );
}

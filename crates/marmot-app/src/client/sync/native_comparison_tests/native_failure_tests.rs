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

fn visible_messages(app: &crate::MarmotApp, group: &GroupId) -> Vec<crate::AppMessageRecord> {
    app.messages_with_query(
        "receiver",
        crate::AppMessageQuery {
            group_id_hex: Some(hex::encode(group.as_slice())),
            kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
            limit: None,
        },
    )
    .unwrap()
}

fn seed_cursor(receiver: &mut AppClient) -> (rusqlite::Connection, u64) {
    let baseline = unix_now_seconds().saturating_sub(600);
    let connection = fault_connection(receiver);
    connection
        .execute(
            "UPDATE account_state SET last_transport_timestamp=?1 WHERE label='receiver'",
            [baseline as i64],
        )
        .unwrap();
    receiver.state.last_transport_timestamp = Some(baseline);
    receiver.checkpointed_transport_timestamp = Some(baseline);
    (connection, baseline)
}

fn assert_no_pending_plaintext(receiver: &mut AppClient, reason: &str) {
    assert!(
        receiver
            .take_pending_applied_sync_summary()
            .messages
            .is_empty(),
        "{reason}"
    );
}

fn native_front(client: &AppClient) -> &cgka_traits::TransportDelivery {
    client
        .recovery_owner
        .native_batch
        .as_ref()
        .unwrap()
        .delivery()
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
        let (connection, baseline) = seed_cursor(&mut fixture.receiver);
        reject_cursor_save(&connection);
        lease_native(&mut fixture.receiver, &fixture.group, vec![event.clone()]).await;
        assert!(
            fixture.receiver.next_event().await.is_err(),
            "the cursor save error remains observable"
        );
        assert_eq!(
            visible_messages(&fixture.receiver.app, &fixture.group).len(),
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
        assert_eq!(
            visible_messages(&fixture.receiver.app, &fixture.group).len(),
            1
        );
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
        assert_no_pending_plaintext(
            &mut fixture.receiver,
            "cursor settlement must not publish duplicate plaintext",
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_native_restores_cursor() {
    let mut fixture = crypto_fixture().await;
    let (events, _) = encrypted_texts(&mut fixture.sender, &fixture.group).await;
    let event = events[0].clone();
    let (_connection, baseline) = seed_cursor(&mut fixture.receiver);
    lease_native(&mut fixture.receiver, &fixture.group, vec![event.clone()]).await;
    // Stop after durable message admission and ACK, before the automatic
    // cursor save. Reopen loses the process-local cursor save intent.
    fixture.receiver.admit_native_frame().await.unwrap();
    assert_eq!(
        visible_messages(&fixture.receiver.app, &fixture.group).len(),
        1
    );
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
    assert_eq!(
        visible_messages(&fixture.receiver.app, &fixture.group).len(),
        1
    );
    assert_no_pending_plaintext(
        &mut fixture.receiver,
        "an already-held replay repairs its floor without duplicate plaintext notifications",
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
        assert_eq!(native_front(&fixture.receiver).message.id, id);
        assert_eq!(
            visible_messages(&fixture.receiver.app, &fixture.group).len(),
            1
        );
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
    assert_no_pending_plaintext(
        &mut fixture.receiver,
        "an acknowledged spill must not publish duplicate plaintext",
    );
    assert_eq!(
        visible_messages(&fixture.receiver.app, &fixture.group).len(),
        1
    );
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
        native_front(&fixture.receiver).message.id,
        delivery.message.id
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
    assert_eq!(
        visible_messages(&fixture.receiver.app, &fixture.group).len(),
        1
    );
    assert!(matches!(
        fixture
            .receiver
            .take_native_batch(Some(&fixture.group))
            .await,
        NativeFrontier::Ready
    ));
    for (index, id) in ids.iter().enumerate() {
        let front = native_front(&fixture.receiver);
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

/// A catch-up cut off by its time limit hands over the native messages it had
/// already saved, so they are announced at once and never after the user has
/// deleted their chat.
// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn a_catch_up_cut_off_by_its_limit_hands_over_saved_native_messages() {
    let mut fixture = crypto_fixture().await;
    let (events, expected) = encrypted_text_prefix(&mut fixture.sender, &fixture.group, 3).await;
    lease_native(&mut fixture.receiver, &fixture.group, events).await;
    tokio::time::pause();

    let cut_off = fixture
        .receiver
        .sync_automatically_within(Duration::from_millis(50))
        .await;
    assert!(
        cut_off.is_err(),
        "the catch-up is still waiting for the relay"
    );
    assert_eq!(
        visible_messages(&fixture.receiver.app, &fixture.group).len(),
        expected.len(),
        "the native messages are saved"
    );
    let mut handed_over = fixture
        .receiver
        .take_pending_applied_sync_summary()
        .messages
        .into_iter()
        .map(|message| (message.message_id_hex, message.plaintext))
        .collect::<Vec<_>>();
    handed_over.sort();

    assert!(
        fixture
            .receiver
            .delete_group_local(&fixture.group)
            .await
            .unwrap()
    );
    let later = fixture.receiver.sync().await.unwrap();
    assert_eq!(
        (handed_over, later.messages),
        (Vec::from_iter(expected), Vec::new()),
        "saved messages go out with the cut-off, not after the deletion"
    );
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
        assert!(visible_messages(&fixture.receiver.app, &fixture.group).is_empty());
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
    assert_no_pending_plaintext(
        &mut fixture.receiver,
        "retrying a settled native input must not publish duplicate plaintext",
    );
    assert_eq!(
        visible_messages(&fixture.receiver.app, &fixture.group).len(),
        1
    );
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
            visible_messages(&fixture.receiver.app, &fixture.group).len(),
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
    assert_no_pending_plaintext(
        &mut fixture.receiver,
        "settled receipts must not publish duplicate plaintext",
    );
    assert_eq!(
        visible_messages(&fixture.receiver.app, &fixture.group).len(),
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
            let visible = visible_messages(&app, &healthy_group);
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
        visible_messages(&app, &group).is_empty(),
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
            let visible = visible_messages(&app, &group);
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

fn advance_post_join(receiver: &mut AppClient) -> impl Future<Output = ()> {
    crate::client::boxed(|| async move {
        receiver
            .advance_post_join_maintenance_subscriptions()
            .await
            .unwrap();
    })
}

fn post_join_job(receiver: &AppClient, group: &GroupId) -> cgka_traits::MaintenanceObligation {
    receiver
        .runtime
        .maintenance_obligations_for_group(group)
        .unwrap()
        .into_iter()
        .find(|job| job.trigger == cgka_traits::MaintenanceTrigger::PostJoin)
        .unwrap()
}

fn post_join_complete(receiver: &AppClient, group: &GroupId) -> bool {
    receiver
        .runtime
        .post_join_history_fetch(group)
        .unwrap()
        .is_some_and(|fetch| fetch.completion.is_some())
}

fn wait_for_post_join<'a>(
    receiver: &'a mut AppClient,
    groups: &'a [&'a GroupId],
    reason: &'a str,
) -> impl Future<Output = ()> + 'a {
    crate::client::boxed(|| async move {
        timeout(Duration::from_secs(15), async {
            loop {
                receiver.sync().await.unwrap();
                advance_post_join(receiver).await;
                if groups
                    .iter()
                    .all(|group| post_join_complete(receiver, group))
                {
                    break;
                }
            }
        })
        .await
        .expect(reason);
    })
}

fn assert_fetched(receiver: &AppClient, group: &GroupId) -> cgka_traits::PostJoinHistoryFetch {
    let fetch = receiver
        .runtime
        .post_join_history_fetch(group)
        .unwrap()
        .unwrap();
    assert_eq!(
        fetch.completion.as_ref().map(|value| value.outcome),
        Some(cgka_traits::PostJoinHistoryFetchOutcome::Fetched)
    );
    fetch
}

/// A real Welcome's post-join history prerequisite must progress under the
/// new owner once ordinary count/boundary evidence is settled. Cursor and
/// projection tests do not assert the engine maintenance/history-fetch handoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_owned_history_starts_grace_without_fabricating_coverage() {
    let mut fixture = crypto_fixture().await;
    advance_post_join(&mut fixture.receiver).await;
    fixture.receiver.sync().await.unwrap();
    advance_post_join(&mut fixture.receiver).await;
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
    advance_post_join(&mut receiver).await;
    let after = post_join_job(&receiver, &fixture.group);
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
    wait_for_post_join(
        &mut receiver,
        &[&group],
        "bounded new-owner collection finishes without a comparison grant",
    )
    .await;
    let fetch = assert_fetched(&receiver, &group);
    assert!(
        app.messages("receiver")
            .unwrap()
            .iter()
            .any(|message| message.plaintext == "history before the join"),
        "fetched means the encrypted input was admitted and persisted"
    );
    let before = post_join_job(&receiver, &group);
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
    advance_post_join(&mut receiver).await;
    assert_eq!(
        receiver.runtime.post_join_history_fetch(&group).unwrap(),
        Some(fetch),
        "reopen retains this copy's completed fetch"
    );
    let after = post_join_job(&receiver, &group);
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
    advance_post_join(&mut receiver).await;
    receiver.sync().await.unwrap();
    advance_post_join(&mut receiver).await;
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
    advance_post_join(&mut receiver).await;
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
    advance_post_join(&mut receiver).await;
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

fn route_id_for(client: &AppClient, group: &GroupId, reason: &str) -> [u8; 32] {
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
        .expect(reason)
}

async fn subscription_ids<const N: usize>(
    receiver: &AppClient,
    routes: [([u8; 32], &str); N],
) -> (String, [String; N]) {
    let obs = receiver.adapter.replay_admission().await;
    let inbox = obs
        .sources()
        .find(|source| source.group_routes().next().is_none())
        .expect("active inbox source")
        .id()
        .to_owned();
    let groups = routes.map(|(route, reason)| {
        obs.sources()
            .find(|source| source.group_routes().any(|id| *id == route))
            .expect(reason)
            .id()
            .to_owned()
    });
    (inbox, groups)
}

fn create_on_relay<'a>(
    sender: &'a mut AppClient,
    recipient: &'a str,
    name: &'a str,
    url: String,
) -> impl Future<Output = GroupId> + 'a {
    crate::client::boxed(|| async move {
        sender
            .create_group_with_options(
                name,
                &[recipient],
                crate::AppCreateGroupOptions {
                    relays: Some(vec![url]),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    })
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
    let existing_group = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "existing healthy group",
        existing_url,
    )
    .await;
    wait_for_post_join(
        &mut receiver,
        &[&existing_group],
        "existing group finishes post-join",
    )
    .await;

    let existing_route_id = route_id_for(&receiver, &existing_group, "existing group route");
    let routes = [(existing_route_id, "active existing group source")];

    // Capture the live inbox and existing-group subscription ids before
    // joining the second group (subscription ids are scoped to the activation
    // attempt, so an account-wide `require_fresh_activation()` replaces both).
    let (inbox_id_before, [existing_id_before]) = subscription_ids(&receiver, routes).await;

    // Now create a second group on `new_url` with pre-join history and join it.
    let new_group = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "newly joined group",
        new_url,
    )
    .await;
    sender
        .send(&new_group, b"post-join history without activation reset")
        .await
        .unwrap();

    wait_for_post_join(
        &mut receiver,
        &[&new_group],
        "new group finishes post-join without full activation reset",
    )
    .await;

    // Both the inbox and the unrelated existing group must have kept their
    // original live subscription ids (no account-wide teardown).
    let (inbox_id_after, [existing_id_after]) = subscription_ids(&receiver, routes).await;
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
    assert_fetched(&receiver, &new_group);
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

    let unrelated_group = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "unrelated healthy group",
        unrelated_url,
    )
    .await;
    let rejoin_group = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "rejoined group",
        rejoin_url,
    )
    .await;

    wait_for_post_join(
        &mut receiver,
        &[&unrelated_group, &rejoin_group],
        "initial joins complete post-join",
    )
    .await;

    let unrelated_route_id = route_id_for(&receiver, &unrelated_group, "group route");
    let rejoin_route_id = route_id_for(&receiver, &rejoin_group, "group route");
    let routes = [
        (unrelated_route_id, "active unrelated group source"),
        (rejoin_route_id, "active rejoined group source"),
    ];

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

    let (inbox_before, [unrelated_before, rejoin_before]) =
        subscription_ids(&receiver, routes).await;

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

    timeout(Duration::from_secs(15), async {
        loop {
            receiver.sync().await.unwrap();
            advance_post_join(&mut receiver).await;
            if post_join_complete(&receiver, &rejoin_group)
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

    let (inbox_after, [unrelated_after, rejoin_after]) = subscription_ids(&receiver, routes).await;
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
    assert_fetched(&receiver, &rejoin_group);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_join_skips_empty_transactions_and_terminal_rescans() {
    use cgka_traits::storage::{GroupStorage, MaintenanceStorage};
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::Mutex;

    static TRACE_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static TRACE_SQL: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn record_post_join_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(stmt, _) = event {
            TRACE_SQL
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(stmt.sql().to_ascii_lowercase());
        }
    }

    struct PostJoinTraceGuard {
        _serial: tokio::sync::MutexGuard<'static, ()>,
        storages: Vec<storage_sqlite::SqliteAccountStorage>,
    }

    impl PostJoinTraceGuard {
        async fn start(
            client: &AppClient,
            app_storage: &storage_sqlite::SqliteAccountStorage,
        ) -> Self {
            let serial = TRACE_SERIAL.lock().await;
            TRACE_SQL
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
            let mut storages = vec![client.engine_storage.clone()];
            if !client.engine_storage.shares_connection_with(app_storage) {
                storages.push(app_storage.clone());
            }
            for storage in &storages {
                storage
                    .trace_queries_for_test(
                        TraceEventCodes::SQLITE_TRACE_STMT,
                        Some(record_post_join_sql),
                    )
                    .unwrap();
            }
            Self {
                _serial: serial,
                storages,
            }
        }

        fn take(&self) -> Vec<String> {
            std::mem::take(
                &mut *TRACE_SQL
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            )
        }
    }

    impl Drop for PostJoinTraceGuard {
        fn drop(&mut self) {
            for storage in &self.storages {
                let _ = storage.trace_queries_for_test(TraceEventCodes::empty(), None);
            }
        }
    }

    let (_inbox_relay, inbox_url) = post_join_relay::mock_relay().await;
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

    let group_id = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "post-join-skip",
        inbox_url.clone(),
    )
    .await;
    wait_for_post_join(&mut receiver, &[&group_id], "group finishes post-join").await;

    // Steady-state pass with no owed post-join work: zero BEGIN transactions
    // and zero cgka_groups point reads.
    let storage = app.account_storage("receiver").unwrap();
    let trace = PostJoinTraceGuard::start(&receiver, &storage).await;
    advance_post_join(&mut receiver).await;
    let log = trace.take();
    assert_eq!(
        log.iter()
            .filter(|s| s.trim_start().starts_with("begin"))
            .count(),
        0,
        "idle post-join pass must open zero SQLite transactions"
    );
    assert_eq!(
        log.iter()
            .filter(|s| s.contains("from cgka_groups"))
            .count(),
        0,
        "idle post-join pass must read zero cgka_groups rows"
    );

    // Active post-join collection whose EOSE obligation updates are empty must
    // skip `storage.with_transaction` on steady passes.
    let retained =
        unix_now_seconds().saturating_sub(storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS);
    let mut group = storage.get_group(&group_id).unwrap();
    group.local_copy_welcome_created_at =
        Some(cgka_traits::Timestamp(retained.saturating_sub(600)));
    storage.put_group_keeping_roster(&group).unwrap();
    let mut state = storage.group_maintenance(&group_id).unwrap().unwrap();
    state.post_join_history = Some(cgka_traits::PostJoinHistoryFetch::new(
        cgka_traits::MessageId::new(vec![0x90; 32]),
    ));
    storage.put_group_maintenance(&state).unwrap();

    let group_route_id = route_id_for(&receiver, &group_id, "group route");
    advance_post_join(&mut receiver).await;
    timeout(Duration::from_secs(15), async {
        loop {
            receiver.sync().await.unwrap();
            advance_post_join(&mut receiver).await;
            let observation = receiver.adapter.replay_admission().await;
            let settled = observation.sources().any(|source| {
                source.group_routes().any(|id| *id == group_route_id)
                    && source
                        .endpoints()
                        .any(|endpoint| endpoint.live_count().is_some())
            });
            if settled {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reissued post-join group subscription reaches live boundary");
    advance_post_join(&mut receiver).await;
    assert!(
        receiver
            .history_recovery
            .test_state()
            .runner_post_join
            .contains_key(&group_id),
        "group must hold an active post-join collection"
    );
    assert!(
        receiver
            .runtime
            .post_join_eose_updates(&group_id)
            .unwrap()
            .is_empty(),
        "completed post-join obligation must yield empty EOSE updates"
    );

    let _ = trace.take();
    advance_post_join(&mut receiver).await;
    let log = trace.take();
    assert_eq!(
        log.iter()
            .filter(|s| s.trim_start().starts_with("begin immediate"))
            .count(),
        0,
        "active post-join collection with empty EOSE updates must open zero write transactions: {log:?}"
    );

    // Re-open an owed PostJoin fetch on a terminal group and verify only the
    // first pass probes `cgka_groups`; subsequent passes hit the cache.
    let mut state = storage.group_maintenance(&group_id).unwrap().unwrap();
    state.post_join_history = Some(cgka_traits::PostJoinHistoryFetch::new(
        cgka_traits::MessageId::new(vec![0x91; 32]),
    ));
    storage.put_group_maintenance(&state).unwrap();
    let mut group = storage.get_group(&group_id).unwrap();
    group.removed = true;
    storage.put_group_keeping_roster(&group).unwrap();

    let _ = trace.take();
    advance_post_join(&mut receiver).await;
    let first_pass_group_reads = trace
        .take()
        .iter()
        .filter(|s| s.contains("from cgka_groups"))
        .count();
    assert_eq!(first_pass_group_reads, 1);

    advance_post_join(&mut receiver).await;
    let log = trace.take();
    assert_eq!(
        log.iter()
            .filter(|s| s.trim_start().starts_with("begin"))
            .count(),
        0
    );
    assert_eq!(
        log.iter()
            .filter(|s| s.contains("from cgka_groups"))
            .count(),
        0,
        "unchanged terminal group must not be rescanned on subsequent passes"
    );
    assert!(
        !receiver.post_join_owed(),
        "worker post-join schedule must go idle once only unchanged terminal groups remain"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_join_healthy_fetch_ignores_unreadable_terminal_obligation_and_goes_idle() {
    use cgka_traits::storage::GroupStorage;

    let (_inbox_relay, inbox_url) = post_join_relay::mock_relay().await;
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

    // Join a group, mark it terminal, and plant an unreadable (non-JSON)
    // maintenance obligation row in it.
    let terminal_group = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "terminal-corrupt-obligation",
        inbox_url.clone(),
    )
    .await;
    wait_for_post_join(
        &mut receiver,
        &[&terminal_group],
        "terminal group joins before becoming terminal",
    )
    .await;
    let storage = app.account_storage("receiver").unwrap();
    let mut removed = storage.get_group(&terminal_group).unwrap();
    removed.removed = true;
    storage.put_group_keeping_roster(&removed).unwrap();
    storage
        .execute_batch_for_test(&format!(
            "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
             VALUES (
                 X'deadbeef0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c',
                 X'{}',
                 (SELECT COALESCE(MAX(insert_order), 0) + 1 FROM cgka_maintenance_obligations),
                 X'ff006e6f742d6a736f6e'
             );",
            hex::encode(terminal_group.as_slice()),
        ))
        .unwrap();

    // Create a second healthy group with post-join history and verify its
    // fetch completes cleanly without being blocked by the terminal group's
    // unreadable obligation row.
    let healthy_group = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "healthy-alongside-terminal-corrupt",
        inbox_url,
    )
    .await;
    sender
        .send(
            &healthy_group,
            b"healthy fetch survives terminal corrupt obligation",
        )
        .await
        .unwrap();

    wait_for_post_join(
        &mut receiver,
        &[&healthy_group],
        "healthy group completes post-join despite unreadable terminal obligation",
    )
    .await;
    assert_fetched(&receiver, &healthy_group);
    assert!(
        app.messages("receiver")
            .unwrap()
            .iter()
            .any(|m| m.plaintext == "healthy fetch survives terminal corrupt obligation"),
        "healthy group must recover its post-join message"
    );

    // Clear the completed collection on the next steady pass and confirm the
    // worker's post-join job goes idle even with the terminal corrupt row in
    // place.
    advance_post_join(&mut receiver).await;
    assert!(
        receiver
            .history_recovery
            .test_state()
            .runner_post_join
            .is_empty(),
        "completed post-join collection must clear"
    );
    assert!(
        receiver
            .history_recovery
            .test_state()
            .post_join_skipped_groups
            .lock()
            .unwrap()
            .contains_key(&terminal_group),
        "terminal group must be cached as skipped"
    );
    assert!(
        !receiver.post_join_owed(),
        "worker post-join schedule must go idle once the healthy fetch completes"
    );

    // An unrelated state write on `terminal_group` (advancing `generation.state`)
    // while it remains terminal must refresh its cached `ChangeStamp` in place
    // inside `post_join_owed()` rather than falsely reporting owed work.
    let current_terminal = storage.get_group(&terminal_group).unwrap();
    storage.put_group(&current_terminal).unwrap();
    assert!(
        !receiver.post_join_owed(),
        "unrelated state write on a still-terminal skipped group must keep post_join_owed false"
    );

    // Restoring `terminal_group` from terminal (`removed = false`) via
    // `LocalGroupCopyRestored` must clear its skipped entry and arm
    // `post_join_wake_owed` even though the group never left `state.groups`.
    let mut restored_record = storage.get_group(&terminal_group).unwrap();
    restored_record.removed = false;
    storage.put_group(&restored_record).unwrap();
    receiver.post_join_wake_owed = false;
    let mut summary = crate::SyncSummary::default();
    let _ = receiver
        .observe_event_projection_effects(
            &cgka_traits::engine::GroupEvent::LocalGroupCopyRestored {
                group_id: terminal_group.clone(),
            },
            &mut summary,
        )
        .unwrap();
    assert!(
        receiver.post_join_wake_owed,
        "LocalGroupCopyRestored on an already-projected group with owed post-join work must arm post_join_wake_owed"
    );
    assert!(
        receiver.post_join_owed(),
        "restored group must report post_join_owed true and drop from post_join_skipped_groups"
    );
    assert!(
        !receiver
            .history_recovery
            .test_state()
            .post_join_skipped_groups
            .lock()
            .unwrap()
            .contains_key(&terminal_group),
        "restored group must be removed from post_join_skipped_groups"
    );
    // Re-mark `terminal_group` terminal for the remainder of the test.
    restored_record.removed = true;
    storage.put_group(&restored_record).unwrap();
    assert!(
        !receiver.post_join_owed(),
        "re-terminated group must return to post_join_skipped_groups"
    );

    // A `post_join` obligation tagged `complete` but missing required fields
    // on a projected eligible group must still reach the decoder and surface
    // its decode error even when no other row selects the group.
    storage
        .execute_batch_for_test(&format!(
            "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
             VALUES (
                 X'feedface0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c',
                 X'{}',
                 (SELECT COALESCE(MAX(insert_order), 0) + 1 FROM cgka_maintenance_obligations),
                 CAST('{{\"trigger\":\"post_join\",\"phase\":\"complete\"}}' AS BLOB)
             );",
            hex::encode(healthy_group.as_slice()),
        ))
        .unwrap();
    assert!(
        receiver.post_join_owed(),
        "eligible group with incomplete complete-tagged post_join obligation must remain owed"
    );
    assert!(
        crate::client::boxed(|| receiver.advance_post_join_maintenance_subscriptions())
            .await
            .is_err(),
        "complete-tagged post_join obligation missing required fields must surface a decode error"
    );
    storage
        .execute_batch_for_test(
            "DELETE FROM cgka_maintenance_obligations
             WHERE id = X'feedface0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c';",
        )
        .unwrap();
    assert!(
        !receiver.post_join_owed(),
        "removing the malformed obligation returns post-join to idle"
    );

    // An unreadable non-JSON obligation on an eligible (non-terminal) group
    // must still keep post-join owed and surface its decode error.
    storage
        .execute_batch_for_test(&format!(
            "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
             VALUES (
                 X'cafebabe0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c',
                 X'{}',
                 (SELECT COALESCE(MAX(insert_order), 0) + 1 FROM cgka_maintenance_obligations),
                 X'ff006e6f742d6a736f6e'
             );",
            hex::encode(healthy_group.as_slice()),
        ))
        .unwrap();
    assert!(
        receiver.post_join_owed(),
        "eligible group with unreadable obligation must remain owed"
    );
    assert!(
        crate::client::boxed(|| receiver.advance_post_join_maintenance_subscriptions())
            .await
            .is_err(),
        "unreadable obligation in an eligible group must still surface a decode error"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_join_unprojected_terminal_idles_and_healthy_starts_after_projection() {
    use cgka_traits::storage::{GroupStorage, MaintenanceStorage};

    let (_inbox_relay, inbox_url) = post_join_relay::mock_relay().await;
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

    // Set up a terminal group that ended before its first projection, with
    // both an open post-join fetch and a JSON `null` obligation row in SQLite.
    let unprojected_terminal = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "terminal-before-projection",
        inbox_url.clone(),
    )
    .await;
    wait_for_post_join(
        &mut receiver,
        &[&unprojected_terminal],
        "terminal fixture group joins before unprojecting",
    )
    .await;
    let storage = app.account_storage("receiver").unwrap();
    let mut removed = storage.get_group(&unprojected_terminal).unwrap();
    removed.removed = true;
    storage.put_group_keeping_roster(&removed).unwrap();
    let mut terminal_state = storage
        .group_maintenance(&unprojected_terminal)
        .unwrap()
        .unwrap();
    terminal_state.post_join_history = Some(cgka_traits::PostJoinHistoryFetch::new(
        cgka_traits::MessageId::new(vec![0x92; 32]),
    ));
    storage.put_group_maintenance(&terminal_state).unwrap();
    storage
        .execute_batch_for_test(&format!(
            "INSERT INTO cgka_maintenance_obligations (id, group_id, insert_order, record)
             VALUES (
                 X'a1a2a3a40102030405060708090a0b0c0d0e0f101112131415161718191a1b1c',
                 X'{}',
                 (SELECT COALESCE(MAX(insert_order), 0) + 1 FROM cgka_maintenance_obligations),
                 CAST('null' AS BLOB)
             );",
            hex::encode(unprojected_terminal.as_slice()),
        ))
        .unwrap();
    let unprojected_terminal_hex = hex::encode(unprojected_terminal.as_slice());
    receiver
        .state
        .groups
        .retain(|group| group.group_id_hex != unprojected_terminal_hex);
    receiver.history_recovery.clear_post_join_collections();
    assert!(
        !receiver.state.groups.contains(&unprojected_terminal),
        "terminal candidate must not be projected"
    );
    assert!(
        receiver
            .runtime
            .owed_post_join_group_ids()
            .unwrap()
            .contains(&unprojected_terminal),
        "SQLite candidate query still sees the stored unprojected terminal group"
    );

    advance_post_join(&mut receiver).await;
    assert!(
        !receiver.post_join_owed(),
        "unprojected terminal group with owed fetch and null obligation must idle post-join"
    );

    // Set up a healthy group with an owed post-join fetch that has not been
    // projected yet, then project it and verify post-join wakes, runs, and
    // returns to idle afterward even with the unprojected terminal group left
    // in storage.
    let healthy_group = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "healthy-projected-later",
        inbox_url,
    )
    .await;
    wait_for_post_join(
        &mut receiver,
        &[&healthy_group],
        "healthy fixture group joins before deferred-projection check",
    )
    .await;
    advance_post_join(&mut receiver).await;

    let mut healthy_state = storage.group_maintenance(&healthy_group).unwrap().unwrap();
    healthy_state.post_join_history = Some(cgka_traits::PostJoinHistoryFetch::new(
        cgka_traits::MessageId::new(vec![0x93; 32]),
    ));
    storage.put_group_maintenance(&healthy_state).unwrap();
    let healthy_hex = hex::encode(healthy_group.as_slice());
    receiver
        .state
        .groups
        .retain(|group| group.group_id_hex != healthy_hex);
    receiver.post_join_wake_owed = false;
    assert!(!receiver.state.groups.contains(&healthy_group));
    assert!(
        !receiver.post_join_owed(),
        "unprojected healthy candidate does not spin post-join before projection"
    );

    crate::client::boxed(|| sender.send(&healthy_group, b"healthy starts after projection"))
        .await
        .unwrap();

    // Projecting the healthy group makes it eligible and wakes PostJoin.
    receiver.add_group(&healthy_group).unwrap();
    assert!(receiver.state.groups.contains(&healthy_group));
    assert!(
        receiver.post_join_owed(),
        "healthy candidate must become owed immediately after projection"
    );
    assert!(
        receiver.post_join_wake_owed,
        "projecting an owed healthy candidate must arm post_join_wake_owed"
    );

    wait_for_post_join(
        &mut receiver,
        &[&healthy_group],
        "healthy candidate starts and completes post-join after projection",
    )
    .await;
    assert_fetched(&receiver, &healthy_group);
    assert!(
        app.messages("receiver")
            .unwrap()
            .iter()
            .any(|m| m.plaintext == "healthy starts after projection"),
        "healthy group must recover its post-join message once projected"
    );

    advance_post_join(&mut receiver).await;
    assert!(
        receiver
            .history_recovery
            .test_state()
            .runner_post_join
            .is_empty(),
        "completed healthy collection must clear"
    );
    assert!(
        !receiver.post_join_owed(),
        "worker must return to idle after healthy fetch finishes despite unprojected terminal candidate"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_join_wakes_when_locally_deleted_chat_is_restored_by_message_event() {
    use cgka_traits::storage::MaintenanceStorage;

    let (_inbox_relay, inbox_url) = post_join_relay::mock_relay().await;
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

    let group = create_on_relay(
        &mut sender,
        &recipient.account_id_hex,
        "deleted-then-restored",
        inbox_url,
    )
    .await;
    wait_for_post_join(
        &mut receiver,
        &[&group],
        "group joins and finishes initial post-join",
    )
    .await;
    advance_post_join(&mut receiver).await;

    // Delete the active chat locally so it leaves `state.groups` and carries a
    // local deletion frontier, then arm an owed post-join fetch in storage.
    assert!(
        crate::client::boxed(|| receiver.delete_group_local(&group))
            .await
            .unwrap()
    );
    assert!(!receiver.state.groups.contains(&group));
    let storage = app.account_storage("receiver").unwrap();
    let mut state = storage.group_maintenance(&group).unwrap().unwrap();
    state.post_join_history = Some(cgka_traits::PostJoinHistoryFetch::new(
        cgka_traits::MessageId::new(vec![0x94; 32]),
    ));
    storage.put_group_maintenance(&state).unwrap();
    receiver.post_join_wake_owed = false;
    assert!(
        !receiver.post_join_owed(),
        "locally deleted chat must stay idle for post-join until restored"
    );

    // Send a newer message past the deletion frontier so `observe_event`
    // restores the chat without populating `summary.joined_groups`.
    crate::client::boxed(|| sender.send(&group, b"newer message restores chat"))
        .await
        .unwrap();
    let summary = crate::client::boxed(|| receiver.sync()).await.unwrap();
    assert!(
        summary.joined_groups.is_empty(),
        "restoration via MessageReceived must not populate joined_groups"
    );
    assert!(
        receiver.state.groups.contains(&group),
        "newer message must restore the locally deleted chat into state.groups"
    );
    assert!(
        receiver.post_join_owed(),
        "restored chat with owed post-join fetch must report post_join_owed"
    );
    assert!(
        receiver.post_join_wake_owed,
        "restoring a locally deleted chat via observe_event must arm post_join_wake_owed"
    );
}

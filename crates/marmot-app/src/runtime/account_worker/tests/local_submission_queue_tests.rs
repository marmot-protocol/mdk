//! The local send submission queue: cross-account storage isolation, committed-deletion timing
//! boundaries, and durable sends admitted before transport activation.

use super::secondary_retry_scheduler_tests::{hold_database, hold_reader};
use super::*;
use cgka_traits::storage::GroupStorage;
use marmot_account::AccountHomeError;

fn runtime_op_snapshot(
    runtime: &crate::MarmotAppRuntime,
    operation: RuntimeOp,
) -> crate::RuntimePerformanceSnapshot {
    runtime
        .app_performance_snapshot()
        .runtime_operations
        .into_iter()
        .find(|snapshot| snapshot.operation == operation)
        .unwrap()
}

fn queue_snapshot(runtime: &crate::MarmotAppRuntime) -> crate::RuntimePerformanceSnapshot {
    runtime_op_snapshot(runtime, RuntimeOp::SendQueue)
}

async fn wait_for_local_send_published_event(
    app: &MarmotApp,
    events: &mut crate::RuntimeEventsSubscription,
    account: &str,
    group: &GroupId,
    message_id_hex: &str,
) -> String {
    let group_hex = hex::encode(group.as_slice());
    loop {
        if let Some(source) = app
            .timeline_message(account, &group_hex, message_id_hex)
            .unwrap()
            .and_then(|row| row.source_message_id_hex)
        {
            return source;
        }
        events
            .recv()
            .await
            .expect("runtime event stream closed before local send published");
    }
}

async fn wait_for_local_send_completed(
    app: &MarmotApp,
    runtime: &crate::MarmotAppRuntime,
    events: &mut crate::RuntimeEventsSubscription,
    account: &str,
    group: &GroupId,
    token: &str,
    message_id_hex: &str,
) -> crate::SendSummary {
    let _source =
        wait_for_local_send_published_event(app, events, account, group, message_id_hex).await;
    crate::worker_fences::worker_round_trip(runtime, account)
        .await
        .unwrap();
    match runtime.local_send_status(account, group, token).unwrap() {
        Some(crate::LocalSendStatus::Completed(summary)) => summary,
        other => panic!("expected completed local send after publication fence, got {other:?}"),
    }
}

async fn solo_group_on_relays(
    app: &MarmotApp,
    label: &str,
    name: &str,
    relays: Option<Vec<String>>,
) -> GroupId {
    app.client(label)
        .await
        .unwrap()
        .create_group_with_options(
            name,
            &[],
            crate::AppCreateGroupOptions {
                relays,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
}

fn arm_pending_push_share_for_single_group(
    app: &MarmotApp,
    account: &str,
    already_shared_group: &GroupId,
) {
    use hpke_rs::Hpke;
    use hpke_rs::Mode;
    use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
    use hpke_rs_rust_crypto::HpkeRustCrypto;

    let hpke = Hpke::<HpkeRustCrypto>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();
    let (_sk, server_kem_pk) = hpke.derive_key_pair(&[0x11; 32]).unwrap().into_keys();
    let server_pubkey = "11".repeat(32);
    let raw_token = "ab".repeat(32);
    app.set_native_push_enabled(account, true).unwrap();
    let registration = app
        .upsert_push_registration_v2(
            account,
            crate::PushPlatform::Apns,
            &raw_token,
            &server_pubkey,
            Some(server_kem_pk.as_slice()),
            None,
        )
        .unwrap();
    let already_shared_hex = hex::encode(already_shared_group.as_slice());
    app.complete_push_registration_share(
        account,
        &already_shared_hex,
        &registration.token_fingerprint,
        registration.updated_at_ms,
    )
    .unwrap();
    assert!(
        app.has_pending_push_registration_work(account).unwrap(),
        "fixture must keep pending push-registration gossip for the push group"
    );
}

async fn solo_group(app: &MarmotApp, label: &str, name: &str) -> GroupId {
    app.client(label)
        .await
        .unwrap()
        .create_group(name, &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
}

/// The worker asks for the next send on its own thread, so a draft save that
/// holds the store does not hold the worker there (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_the_next_send_does_not_wait_for_a_busy_store() {
    let dir = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let group = solo_group(&app, &alice.label, "busy store").await;
    let (accepted, _) = app
        .admit_local_message_with_draft_policy_at(
            &alice.label,
            &group,
            "waiting-token".into(),
            crate::local_submissions::LocalMessageRequest {
                content: "waiting send".into(),
                ..Default::default()
            },
            None,
            None,
            crate::unix_now_seconds(),
        )
        .unwrap();
    let storage = app.account_storage(&alice.label).unwrap();
    let look = || {
        let (app, label) = (app.clone(), alice.label.clone());
        let looking = tokio::task::spawn_blocking(move || {
            next_local_submission_row(&app, &label, &tokio::sync::Mutex::new(()))
                .map(|row| row.map(|row| (row.group_id_hex, row.message_id_hex)))
        });
        async move {
            timeout(Duration::from_secs(5), looking)
                .await
                .expect("the worker waited for the store")
                .unwrap()
        }
    };
    let held = hold_database(storage.clone()).await;
    let row = (hex::encode(group.as_slice()), accepted.message_id_hex);
    assert_eq!(look().await, Ok(Some(row)));
    // With a search under way too, it looks again soon.
    let search = hold_reader(&storage.app_storage());
    assert_eq!(look().await, Err(Duration::from_millis(100)));
    drop((search, held));
}

/// A long search holds the store's reader. Another account's send wakes this
/// worker meanwhile; with a stop already requested before the worker looks at
/// its queue, it still runs the non-blocking look and exits without waiting for
/// the search (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sibling_send_during_a_long_search_does_not_hold_up_a_stop() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice = home.create_account("searching").unwrap();
    let bob = home.create_account("sending").unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    solo_group(&app, &alice.label, "searched group").await;
    let bob_group = solo_group(&app, &bob.label, "sending group").await;
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    for account in [&alice, &bob] {
        runtime
            .accounts()
            .wait_for_account_network_startup_to_settle(&account.label)
            .await
            .unwrap();
    }
    let worker = runtime
        .accounts()
        .worker_commands(&alice.label)
        .await
        .unwrap();

    // Hold alice's worker at the top of its loop before bob submits, so bob's
    // shared wake cannot be consumed at the loop top before the hold is hit
    // (mdk#5381).
    let (entered, release) =
        super::welcome_wave_tests::hold_after_notice_drain(&alice.account_id_hex);
    let (respond, _nudge) = oneshot::channel();
    worker
        .send(LifecycleCommand::Drain { respond }.into())
        .await
        .unwrap();
    timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("alice's worker reaches the top of its loop");

    runtime
        .submit_text(
            &bob.label,
            &bob_group,
            "from the sibling".into(),
            "sibling-token".into(),
        )
        .await
        .unwrap();
    let search = hold_reader(&app.account_storage(&alice.label).unwrap().app_storage());

    runtime.shared_services().lifecycle().begin_shutdown();
    release.notify_one();
    let stopped = timeout(Duration::from_secs(10), worker.closed()).await;
    drop(search);
    runtime.shutdown_and_close().await.unwrap();
    stopped.expect("the stop waited for the search");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_account_admission_does_not_delay_sibling_send_or_resurrect_deleted_timing() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice = home.create_account("blocked").unwrap();
    let bob = home.create_account("healthy").unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let alice_group = solo_group(&app, &alice.label, "blocked group").await;
    let bob_group = solo_group(&app, &bob.label, "healthy group").await;
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    for account in [&alice, &bob] {
        runtime
            .accounts()
            .wait_for_account_network_startup_to_settle(&account.label)
            .await
            .unwrap();
    }
    let storage = app.account_storage(&alice.label).unwrap();
    let held = hold_database(storage).await;
    let account_gate = runtime
        .shared_services()
        .local_submission_gate(&alice.account_id_hex);
    let admitting = {
        let runtime = runtime.clone();
        let alice = alice.clone();
        tokio::spawn(async move {
            runtime
                .submit_text(
                    &alice.label,
                    &alice_group,
                    "blocked admission".into(),
                    "blocked-token".into(),
                )
                .await
        })
    };
    timeout(Duration::from_secs(2), async {
        while account_gate.try_lock().is_ok() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the blocked account owns its admission/selection gate");
    let healthy = timeout(Duration::from_secs(1), async {
        let accepted = runtime
            .submit_text(
                &bob.label,
                &bob_group,
                "healthy sibling".into(),
                "healthy-token".into(),
            )
            .await?;
        loop {
            if let Some(crate::LocalSendStatus::Completed(summary)) =
                runtime.local_send_status(&bob.label, &bob_group, "healthy-token")?
            {
                break Ok::<_, AppError>((accepted, summary));
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    // Removal must wait for the owned admission before committing its wipe
    // and cancelling observations. Only UUID/temp fixture identities exist.
    let removing = {
        let runtime = runtime.clone();
        let alice = alice.clone();
        tokio::spawn(async move { runtime.accounts().remove_account(&alice.label).await })
    };
    drop(held);
    let admitted = timeout(Duration::from_secs(5), admitting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(admitted.client_token, "blocked-token");
    timeout(Duration::from_secs(5), removing)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (accepted, published) = healthy
        .expect("one account's database contention cannot postpone another account's durable send")
        .unwrap();
    assert_eq!(
        published.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    assert_eq!(published.published, 1);
    assert_eq!(published.message_ids, vec![accepted.message_id_hex]);
    assert!(matches!(
        home.account(&alice.label),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    let snapshot = queue_snapshot(&runtime);
    assert_eq!(
        snapshot.in_flight, 0,
        "an admission cannot register phantom timing after committed deletion"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_permanent_removal_preserves_live_row_timing_then_committed_removal_cancels_it() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_account("remove-held-send").unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let group = solo_group(&app, &account.label, "retained send").await;
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let hold = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(hold.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(5), hold.wait())
        .await
        .expect("startup sync is held before the durable send is admitted");
    let accepted = runtime
        .submit_text(
            &account.label,
            &group,
            "retain until removal commits".into(),
            "remove-token".into(),
        )
        .await
        .unwrap();
    assert!(matches!(
        runtime
            .local_send_status(&account.label, &group, "remove-token")
            .unwrap(),
        Some(crate::LocalSendStatus::Queued { .. })
    ));
    assert_eq!(queue_snapshot(&runtime).in_flight, 1);
    let obstruction = home.root().join(".wipe-tombstones");
    fs_private::write_private(&obstruction, b"synthetic pre-commit failure").unwrap();
    let failed = runtime.accounts().remove_account(&account.label).await;
    assert!(failed.is_err());
    assert!(home.account(&account.label).is_ok());
    assert_eq!(
        app.account_storage(&account.label)
            .unwrap()
            .app_storage()
            .local_submission(&hex::encode(&group), "remove-token")
            .unwrap()
            .unwrap()
            .message_id_hex,
        accepted.message_id_hex
    );
    let snapshot = queue_snapshot(&runtime);
    assert_eq!(
        snapshot.in_flight, 1,
        "a pre-commit removal failure keeps the live admission instant"
    );
    assert_eq!(snapshot.cancelled, 0);
    std::fs::remove_file(obstruction).unwrap();
    runtime
        .accounts()
        .remove_account(&account.label)
        .await
        .unwrap();
    let snapshot = queue_snapshot(&runtime);
    assert_eq!(snapshot.in_flight, 0);
    assert_eq!(snapshot.cancelled, 1);
    assert!(matches!(
        home.account(&account.label),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    runtime.shutdown_and_close().await.unwrap();
}

/// Admission before activation reaches no relay, survives terminal close,
/// and publishes exactly once when the account reopens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preactivation_durable_send_stays_local_and_survives_terminal_close() {
    use nostr_memory::MemoryDatabase;
    use nostr_sdk::prelude::{EventId, NostrDatabase};
    use std::num::NonZeroUsize;
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let database = Arc::new(MemoryDatabase::bounded(NonZeroUsize::new(64).unwrap()));
    let relay = crate::tests::limited_relay::app_relay_builder()
        .database(database.clone())
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("unhydrated")
        .unwrap();
    let normal = crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let group = {
        let fixture = MarmotApp::with_relay_and_config(dir.path(), url.clone(), normal.clone());
        solo_group(&fixture, &account.label, "only unhydrated group").await
    };
    let held = Arc::new(ScriptedPushRelayClient::default());
    held.block_next_subscribe();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        normal
            .clone()
            .with_dev_startup_hydration_batch_delay_ms(30_000),
    )
    .with_test_relay_client(held.clone());
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let attempted = held.attempted_event_ids();
    let token = "unhydrated-durable-token";
    let content = "send after hydration is safe";
    let accepted = runtime
        .submit_text(&account.label, &group, content.into(), token.into())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), held.wait_for_blocked_subscribe())
        .await
        .expect("startup reaches transport activation");
    assert!(matches!(
        runtime
            .local_send_status(&account.label, &group, token)
            .unwrap(),
        Some(crate::LocalSendStatus::Queued { .. })
    ));
    assert_eq!(
        app.account_storage(&account.label)
            .unwrap()
            .app_storage()
            .local_submission(&hex::encode(&group), token)
            .unwrap()
            .unwrap()
            .state,
        0
    );
    assert_eq!(held.attempted_event_ids(), attempted);
    assert_eq!(
        runtime
            .app_performance_snapshot()
            .outbound_message_queue_wait
            .attempts,
        0
    );
    let mut stopping = runtime.shared_services().lifecycle().subscribe_shutdown();
    timeout(Duration::from_secs(2), async {
        let (closed, ()) = tokio::join!(runtime.shutdown_and_close(), async {
            wait_for_runtime_shutdown(&mut stopping).await;
            held.release_subscribe();
        });
        closed.unwrap();
    })
    .await
    .expect("terminal close does not wait for the remaining hydration batch");
    assert_eq!(held.attempted_event_ids(), attempted);
    drop(runtime);
    drop(app);
    let restored = MarmotApp::with_relay_and_config(dir.path(), url, normal);
    let restarted = crate::MarmotAppRuntime::new(restored.clone());
    let mut events = restarted.subscribe_events();
    restarted.reconcile_accounts().await.unwrap();
    let repeated = restarted
        .submit_text(&account.label, &group, content.into(), token.into())
        .await
        .unwrap();
    assert_eq!(repeated.message_id_hex, accepted.message_id_hex);
    let published = timeout(
        Duration::from_secs(15),
        wait_for_local_send_completed(
            &restored,
            &restarted,
            &mut events,
            &account.label,
            &group,
            token,
            &accepted.message_id_hex,
        ),
    )
    .await
    .expect("one restored send publishes after real group hydration");
    assert_eq!(
        published.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    assert_eq!(published.published, 1);
    assert_eq!(published.message_ids, vec![accepted.message_id_hex.clone()]);
    let source = restored
        .account_storage(&account.label)
        .unwrap()
        .app_storage()
        .timeline_message(&hex::encode(&group), &accepted.message_id_hex)
        .unwrap()
        .unwrap()
        .source_message_id_hex
        .unwrap();
    assert!(
        database
            .event_by_id(&EventId::from_hex(&source).unwrap())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        restored
            .messages(&account.label)
            .unwrap()
            .iter()
            .filter(|message| message.plaintext == content)
            .count(),
        1
    );
    assert_eq!(
        restarted
            .app_performance_snapshot()
            .outbound_message_queue_wait
            .attempts,
        0
    );
    restarted.shutdown_and_close().await.unwrap();
    relay.shutdown();
}

/// Alice with a chat on one relay, and a group on another where she can owe a
/// share of her push token.
struct ChatBesidePushGroup {
    _dir: tempfile::TempDir,
    alice: marmot_account::AccountSummary,
    relay: Arc<ScriptedPushRelayClient>,
    app: MarmotApp,
    chat_group: GroupId,
}

impl ChatBesidePushGroup {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let alice = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        relay.connect_relays(&["wss://relay.example"]).await;
        let chat_group = solo_group(&app, &alice.label, "chat group").await;
        let _push_group = solo_group_on_relays(
            &app,
            &alice.label,
            "push gossip group",
            Some(vec!["wss://index.example".into()]),
        )
        .await;
        Self {
            _dir: dir,
            alice,
            relay,
            app,
            chat_group,
        }
    }

    /// Owe the push group a share, and leave its publishes unanswered.
    fn owe_unanswered_push_share(&self) {
        arm_pending_push_share_for_single_group(&self.app, &self.alice.label, &self.chat_group);
        self.relay
            .block_indexer_publish
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn answer_push_publishes(&self) {
        self.relay
            .block_indexer_publish
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.relay.indexer_publish_release.notify_waiters();
    }

    /// Answer the push publishes, and wait until the share is complete. The
    /// outbox first sends the copy it kept, once connectivity is back.
    async fn complete_push_share(&self, runtime: &crate::MarmotAppRuntime) {
        self.answer_push_publishes();
        runtime.notify_connectivity_restored().await.unwrap();
        timeout(Duration::from_secs(10), async {
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            while self
                .app
                .has_pending_push_registration_work(&self.alice.label)
                .unwrap()
            {
                tick.tick().await;
            }
        })
        .await
        .expect("pending push-registration gossip completes after release");
    }

    async fn submit(
        &self,
        runtime: &crate::MarmotAppRuntime,
        token: &str,
    ) -> crate::LocalSendAcceptance {
        runtime
            .submit_text(
                &self.alice.label,
                &self.chat_group,
                format!("text of {token}"),
                token.into(),
            )
            .await
            .unwrap()
    }

    /// Wait until a durable send is out, while the push publishes stay
    /// unanswered.
    async fn assert_published(
        &self,
        runtime: &crate::MarmotAppRuntime,
        updates: &mut crate::RuntimeEventsSubscription,
        accepted: &crate::LocalSendAcceptance,
    ) {
        let published = timeout(
            Duration::from_secs(5),
            wait_for_local_send_published_event(
                &self.app,
                updates,
                &self.alice.label,
                &self.chat_group,
                &accepted.message_id_hex,
            ),
        )
        .await;
        if published.is_err() {
            self.answer_push_publishes();
            runtime.shutdown_and_close().await.unwrap();
        }
        let source = published.expect("a durable send must not wait for push-registration gossip");
        assert!(self.relay.published_event_ids().contains(&source));
    }

    /// Wait until a push publish hangs, then send a durable message past it.
    async fn send_past_unanswered_push_publish(
        &self,
        runtime: &crate::MarmotAppRuntime,
        updates: &mut crate::RuntimeEventsSubscription,
    ) {
        timeout(
            Duration::from_secs(10),
            self.relay.wait_for_indexer_publish(),
        )
        .await
        .expect("the push retry publishes the owed share");
        let accepted = self.submit(runtime, "past-push-publish-token").await;
        self.assert_published(runtime, updates, &accepted).await;
    }

    fn assert_completed(
        &self,
        runtime: &crate::MarmotAppRuntime,
        token: &str,
        accepted: crate::LocalSendAcceptance,
    ) {
        let completed = runtime
            .local_send_status(&self.alice.label, &self.chat_group, token)
            .unwrap();
        let Some(crate::LocalSendStatus::Completed(summary)) = completed else {
            panic!("expected completed durable send, got {completed:?}");
        };
        assert_eq!(summary.published, 1);
        assert_eq!(summary.message_ids, vec![accepted.message_id_hex]);
    }
}

/// Push-registration gossip owed at startup waits until the startup drain has
/// settled, and holds back no durable send that waits there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_durable_send_does_not_wait_for_pending_push_registration_gossip() {
    let fixture = ChatBesidePushGroup::new().await;
    fixture.owe_unanswered_push_share();
    // With this reply held, the startup drain waits out its full 750 ms, and
    // the push retry is due after 25 ms.
    fixture.relay.hold_replies(Some(|subscription, _| {
        matches!(
            subscription,
            transport_nostr_adapter::NostrSubscription::AccountInbox { .. }
        )
    }));

    let runtime = crate::MarmotAppRuntime::new(fixture.app.clone());
    let mut updates = runtime.subscribe_events();
    let barrier = secondary_retry_scheduler_tests::hold_startup(&runtime).await;
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let (respond, mut network_settled) = oneshot::channel();
    commands
        .try_send(LifecycleCommand::NetworkStartupSettled { respond }.into())
        .unwrap();
    crate::worker_fences::startup_sync_took_queued_commands(&runtime, "alice")
        .await
        .unwrap();
    let token = "startup-push-gossip-token";
    let accepted = fixture.submit(&runtime, token).await;
    barrier.wait().await;

    fixture
        .assert_published(&runtime, &mut updates, &accepted)
        .await;
    timeout(
        Duration::from_secs(10),
        fixture.relay.wait_for_indexer_publish(),
    )
    .await
    .expect("parked push-registration retry runs after startup settles");
    // The worker answers this once startup has settled. A push publish that
    // began before would have held the answer back: it hangs, and no other
    // send comes in that it could give way to.
    let settled_first = network_settled.try_recv().is_ok();
    fixture.complete_push_share(&runtime).await;
    fixture.assert_completed(&runtime, token, accepted);
    runtime.shutdown_and_close().await.unwrap();
    assert!(
        settled_first,
        "push-registration gossip must stay deferred until startup drain settles"
    );
}

/// After startup, a push publish that a relay leaves unanswered gives way to
/// a durable send, and the share completes later (mdk#5091).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_send_does_not_wait_for_an_unanswered_push_publish() {
    let fixture = ChatBesidePushGroup::new().await;
    fixture.owe_unanswered_push_share();
    let runtime = crate::MarmotAppRuntime::new(fixture.app.clone());
    let mut updates = runtime.subscribe_events();
    runtime.reconcile_accounts().await.unwrap();

    fixture
        .send_past_unanswered_push_publish(&runtime, &mut updates)
        .await;
    fixture.complete_push_share(&runtime).await;
    runtime.shutdown_and_close().await.unwrap();
}

async fn assert_reconnect_durable_send_does_not_wait_for_push_gossip(
    interrupt_with_catch_up: bool,
) {
    let fixture = ChatBesidePushGroup::new().await;
    let alice = &fixture.alice;
    let runtime = crate::MarmotAppRuntime::new(fixture.app.clone());
    let mut updates = runtime.subscribe_events();
    runtime.reconcile_accounts().await.unwrap();
    runtime
        .accounts()
        .wait_for_account_network_startup_to_settle(&alice.label)
        .await
        .unwrap();

    let commands = runtime
        .accounts()
        .worker_commands(&alice.label)
        .await
        .unwrap();
    let mut reconnect_events = runtime.subscribe();
    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    timeout(Duration::from_secs(5), async {
        loop {
            match reconnect_events.recv().await {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.account_id_hex == alice.account_id_hex
                        && error.message.starts_with("runtime receive failed") =>
                {
                    break;
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before receive failure");
                }
            }
        }
    })
    .await
    .expect("consumer exit enters worker reconnect loop");

    // Arm pending push gossip and hold its publish while the worker is parked
    // in reconnect backoff so only the reopened client observes them.
    fixture.owe_unanswered_push_share();

    let token = if interrupt_with_catch_up {
        "reconnect-catchup-push-gossip-token"
    } else {
        "reconnect-push-gossip-token"
    };
    let accepted = fixture.submit(&runtime, token).await;
    let catch_up_reply = if interrupt_with_catch_up {
        let (respond, rx) = oneshot::channel();
        commands
            .try_send(LifecycleCommand::CatchUp { respond }.into())
            .unwrap();
        Some(rx)
    } else {
        let (respond, _rx) = oneshot::channel();
        commands
            .try_send(LifecycleCommand::ConnectivityRestored { respond }.into())
            .unwrap();
        None
    };

    fixture
        .assert_published(&runtime, &mut updates, &accepted)
        .await;
    if let Some(catch_up_reply) = catch_up_reply {
        timeout(Duration::from_secs(5), catch_up_reply)
            .await
            .expect("reconnect catch-up completes before durable send")
            .unwrap()
            .result
            .unwrap();
    }
    fixture
        .send_past_unanswered_push_publish(&runtime, &mut updates)
        .await;
    fixture.complete_push_share(&runtime).await;

    crate::worker_fences::worker_round_trip(&runtime, &alice.label)
        .await
        .unwrap();
    fixture.assert_completed(&runtime, token, accepted);
    runtime.shutdown_and_close().await.unwrap();
}

/// Worker reconnect interrupted by `ConnectivityRestored` must arm pending
/// push-registration gossip asynchronously instead of awaiting it inline ahead
/// of durable local sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_durable_send_does_not_wait_for_pending_push_registration_gossip() {
    assert_reconnect_durable_send_does_not_wait_for_push_gossip(false).await;
}

/// Worker reconnect interrupted by `CatchUp` must defer post-catch-up
/// push-registration gossip through the retry timer so quiet-relay catch-up
/// cannot stall an owed durable local send behind a blocked push publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_catch_up_durable_send_does_not_wait_for_pending_push_registration_gossip() {
    assert_reconnect_durable_send_does_not_wait_for_push_gossip(true).await;
}

/// Durable admission-to-execution wait is recorded separately from execution
/// time, includes an intentionally required FIFO/safety wait, and keeps all
/// private identifiers out of telemetry snapshots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_send_records_queue_wait_separately_from_execution() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("queue-wait-owner")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let group = solo_group(&app, &account.label, "queue wait group").await;
    let group_hex = hex::encode(group.as_slice());

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe_events();
    let hold = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(hold.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(5), hold.wait())
        .await
        .expect("startup sync reaches required safety barrier");

    let token = "measured-queue-wait-token";
    let body = "measured queue wait body";
    let accepted = runtime
        .submit_text(&account.label, &group, body.into(), token.into())
        .await
        .unwrap();

    let during_wait = runtime.app_performance_snapshot();
    assert_eq!(queue_snapshot(&runtime).in_flight, 1);
    assert_eq!(queue_snapshot(&runtime).successes, 0);
    assert_eq!(during_wait.outbound_message_queue_wait.attempts, 0);
    assert_eq!(
        runtime_op_snapshot(&runtime, RuntimeOp::SendExecution).started,
        0
    );
    assert_eq!(during_wait.outbound_message_send.attempts, 0);

    // Hold the required startup safety barrier for a measurable monotonic
    // interval so the queue-wait histogram captures it separately from send.
    sleep(Duration::from_millis(80)).await;
    hold.wait().await;

    let summary = timeout(
        Duration::from_secs(5),
        wait_for_local_send_completed(
            &app,
            &runtime,
            &mut events,
            &account.label,
            &group,
            token,
            &accepted.message_id_hex,
        ),
    )
    .await
    .expect("durable send completes once required barrier releases");
    assert_eq!(summary.published, 1);
    assert_eq!(summary.message_ids, vec![accepted.message_id_hex.clone()]);

    let snapshot = runtime.app_performance_snapshot();
    let send_queue = runtime_op_snapshot(&runtime, RuntimeOp::SendQueue);
    let send_exec = runtime_op_snapshot(&runtime, RuntimeOp::SendExecution);
    assert_eq!(send_queue.started, 1);
    assert_eq!(send_queue.successes, 1);
    assert_eq!(send_queue.in_flight, 0);
    assert_eq!(send_queue.cancelled, 0);
    assert_eq!(send_exec.started, 1);
    assert_eq!(send_exec.successes, 1);
    assert_eq!(send_exec.in_flight, 0);
    assert_eq!(snapshot.outbound_message_queue_wait.attempts, 1);
    assert_eq!(snapshot.outbound_message_queue_wait.successes, 1);
    assert!(
        snapshot.outbound_message_queue_wait.duration_ms.sum_ms >= 60,
        "queue wait must include the held required barrier: {:?}",
        snapshot.outbound_message_queue_wait.duration_ms
    );
    assert_eq!(snapshot.outbound_message_send.attempts, 1);
    assert_eq!(snapshot.outbound_message_send.successes, 1);

    let encoded = serde_json::to_string(&snapshot).unwrap();
    for secret in [
        account.label.as_str(),
        account.account_id_hex.as_str(),
        group_hex.as_str(),
        accepted.message_id_hex.as_str(),
        token,
        body,
    ] {
        assert!(
            !encoded.contains(secret),
            "telemetry snapshot must remain privacy-safe"
        );
    }
    runtime.shutdown_and_close().await.unwrap();
}

/// A durable send targeting a group that fails hydration and enters quarantine
/// during startup must never publish unsafely and must not stall a subsequent
/// durable send targeting a healthy group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quarantined_group_durable_send_does_not_publish_or_stall_healthy_group_during_startup() {
    let dir = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (damaged, healthy, _unrelated) = {
        let setup = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        let damaged = solo_group(&setup, &alice.label, "damaged").await;
        let healthy = solo_group(&setup, &alice.label, "healthy").await;
        let unrelated = solo_group(&setup, &alice.label, "unrelated").await;
        // Corrupt the stored protocol profile so on-demand hydration fails and
        // quarantines this group during startup.
        let storage = setup.account_storage(&alice.label).unwrap();
        let mut record = storage.get_group(&damaged).unwrap();
        assert_ne!(
            record.protocol_profile,
            cgka_traits::group::ProtocolProfile::Legacy
        );
        record.protocol_profile = cgka_traits::group::ProtocolProfile::Legacy;
        storage.put_group(&record).unwrap();
        (damaged, healthy, unrelated)
    };

    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise().with_dev_startup_hydration_batch_delay_ms(30_000),
    )
    .with_test_relay_client(relay.clone());
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe_events();
    runtime.reconcile_accounts().await.unwrap();

    let published_before = relay.published_event_ids();
    let damaged_accepted = runtime
        .submit_text(
            &alice.label,
            &damaged,
            "unsafe group send".into(),
            "damaged-startup-token".into(),
        )
        .await
        .unwrap();
    let healthy_accepted = runtime
        .submit_text(
            &alice.label,
            &healthy,
            "healthy group send".into(),
            "healthy-startup-token".into(),
        )
        .await
        .unwrap();

    let healthy_source = timeout(
        Duration::from_secs(5),
        wait_for_local_send_published_event(
            &app,
            &mut events,
            &alice.label,
            &healthy,
            &healthy_accepted.message_id_hex,
        ),
    )
    .await
    .expect("healthy group's durable send must publish without waiting for held hydration or being stalled by a quarantined predecessor");

    // Fence through the worker during held hydration (unhydrated_group_count
    // runs inline in the hydration loop behind the finished send turn).
    let still_unhydrated = timeout(
        Duration::from_secs(5),
        runtime.unhydrated_group_count_for_test(&alice.label),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        still_unhydrated, 1,
        "only the two targeted groups should have been attempted during held startup hydration"
    );

    let new_publishes: Vec<String> = relay
        .published_event_ids()
        .into_iter()
        .skip(published_before.len())
        .collect();
    assert_eq!(
        new_publishes,
        vec![healthy_source],
        "only the healthy group's durable send may reach the relay"
    );
    assert!(matches!(
        runtime
            .local_send_status(&alice.label, &damaged, "damaged-startup-token")
            .unwrap(),
        Some(crate::LocalSendStatus::Rejected)
    ));
    let damaged_row = app
        .timeline_message(
            &alice.label,
            &hex::encode(damaged.as_slice()),
            &damaged_accepted.message_id_hex,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        damaged_row.invalidation_status.as_deref(),
        Some(crate::LOCAL_PUBLISH_FAILED_REASON)
    );
    assert!(damaged_row.source_message_id_hex.is_none());
    assert_eq!(
        runtime
            .quarantined_groups(&alice.label)
            .await
            .unwrap()
            .into_iter()
            .map(|group| group.group_id_hex)
            .collect::<Vec<_>>(),
        vec![hex::encode(damaged.as_slice())]
    );
    let healthy_status = runtime
        .local_send_status(&alice.label, &healthy, "healthy-startup-token")
        .unwrap();
    let Some(crate::LocalSendStatus::Completed(summary)) = healthy_status else {
        panic!("expected healthy durable send to complete, got {healthy_status:?}");
    };
    assert_eq!(summary.published, 1);
    assert_eq!(summary.message_ids, vec![healthy_accepted.message_id_hex]);
    runtime.shutdown_and_close().await.unwrap();
}

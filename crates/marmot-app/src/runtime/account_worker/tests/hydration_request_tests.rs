//! The hydration request (mdk#3273 PR 4): a group read whose version of A
//! shows a named group awaiting hydration asks the worker to hydrate it and
//! answers from the version the worker acknowledges with. Groups await
//! hydration only while startup's hydration pipeline runs, so these tests
//! hold that pipeline with its batch-delay knob and read through the host
//! wrappers of a real account worker. The account reads that answer from A
//! answer as the hydrated groups would, in that window and in a reconnect's.
use super::*;
use cgka_traits::storage::GroupStorage;

/// Long enough that no hydration batch completes while a test runs.
const BATCH_HOLD_MS: u64 = 30_000;

fn held_app(dir: &tempfile::TempDir, relay: Arc<ScriptedPushRelayClient>) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise()
            .with_dev_startup_hydration_batch_delay_ms(BATCH_HOLD_MS),
    )
    .with_test_relay_client(relay)
}

/// How many hydration requests and fallback commands of class R3 the worker
/// has taken.
fn r3_worker_waits(runtime: &crate::MarmotAppRuntime) -> u64 {
    runtime
        .shared_services()
        .observer
        .performance()
        .snapshot()
        .runtime_operations
        .into_iter()
        .find(|sample| sample.operation == RuntimeOp::ReadQueueR3)
        .map_or(0, |sample| sample.successes)
}

fn is_unknown_group(result: &Result<impl std::fmt::Debug, AppError>) -> bool {
    matches!(result, Err(AppError::UnknownGroup(_)))
        || matches!(
            result.as_ref().err().and_then(AppError::as_engine_error),
            Some(cgka_traits::error::EngineError::UnknownGroup(_))
        )
}

async fn within_hold<T>(read: &str, call: impl std::future::Future<Output = T>) -> T {
    timeout(Duration::from_millis(BATCH_HOLD_MS / 2), call)
        .await
        .unwrap_or_else(|_| panic!("{read} must not wait out the held hydration pipeline"))
}

/// A read answers from the acknowledging version: live for a group that
/// hydrates, `UnknownGroup` for one its hydration quarantines. Each asks
/// the worker once, and a read of a group already hydrated asks nothing.
fn empty_group(client: &mut crate::AppClient, name: &'static str) -> impl Future<Output = GroupId> {
    crate::client::boxed(move || async move {
        client
            .create_group(name, &[])
            .await
            .unwrap()
            .operation
            .expect("a group with no other members")
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hydration_is_acknowledged_as_live_and_quarantined() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fixture = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let (live, damaged) = {
        let mut client = fixture.client("alice").await.unwrap();
        let live = empty_group(&mut client, "live").await;
        let damaged = empty_group(&mut client, "damaged").await;
        (live, damaged)
    };
    // A protocol profile the stored MLS group does not carry fails its
    // hydration, which quarantines it.
    let storage = fixture.account_storage("alice").unwrap();
    let mut record = storage.get_group(&damaged).unwrap();
    assert_ne!(
        record.protocol_profile,
        cgka_traits::group::ProtocolProfile::Legacy
    );
    record.protocol_profile = cgka_traits::group::ProtocolProfile::Legacy;
    storage.put_group(&record).unwrap();
    drop(storage);

    let runtime = crate::MarmotAppRuntime::new(held_app(&dir, relay));
    runtime.reconcile_accounts().await.unwrap();

    let before = r3_worker_waits(&runtime);
    let members = within_hold("a live group's read", runtime.group_members("alice", &live))
        .await
        .unwrap();
    assert_eq!(members.len(), 1, "the live group answers its roster");
    assert_eq!(
        r3_worker_waits(&runtime),
        before + 1,
        "the read asked the worker to hydrate its group"
    );

    let quarantined = within_hold(
        "a quarantined group's read",
        runtime.group_members("alice", &damaged),
    )
    .await;
    assert!(
        is_unknown_group(&quarantined),
        "a group its hydration quarantined answers UnknownGroup: {quarantined:?}"
    );
    assert_eq!(
        r3_worker_waits(&runtime),
        before + 2,
        "the quarantined group awaited hydration until the read asked"
    );
    assert_eq!(
        runtime
            .quarantined_groups("alice")
            .await
            .unwrap()
            .into_iter()
            .map(|group| group.group_id_hex)
            .collect::<Vec<_>>(),
        vec![hex::encode(damaged.as_slice())],
        "the acknowledged version holds the quarantine"
    );

    // Both groups are settled now: reads answer from A with no request.
    within_hold(
        "a hydrated group's read",
        runtime.group_members("alice", &live),
    )
    .await
    .unwrap();
    let page = within_hold(
        "a page naming a quarantined group",
        runtime.group_member_ids_page("alice", &[live.clone(), damaged.clone()]),
    )
    .await;
    assert!(
        is_unknown_group(&page),
        "the page is all-or-error: {page:?}"
    );
    assert_eq!(
        r3_worker_waits(&runtime),
        before + 2,
        "a group that no longer awaits hydration asks the worker nothing"
    );

    assert_eq!(
        runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot()
            .account_group_hydration
            .attempts,
        1,
        "the hydration pipeline is still held"
    );
    runtime.shutdown().await;
}

/// Paced so a command sent once the account is ready runs in the hold before
/// the first batch, and short enough for the pipeline to finish.
const BATCH_PACE_MS: u64 = 2_500;

fn paced_app(dir: &tempfile::TempDir, relay: Arc<ScriptedPushRelayClient>) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise()
            .with_dev_startup_hydration_batch_delay_ms(BATCH_PACE_MS),
    )
    .with_test_relay_client(relay)
}

/// `count` groups of alice's, each left with a staged commit and no record
/// of its publication, as a crash mid-publish leaves it. The group's
/// hydration clears the commit and reports `PendingCommitRecovered`.
async fn groups_with_stranded_commits(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    count: usize,
    first_chat_relays: Option<Vec<String>>,
) -> Vec<GroupId> {
    groups_with_stranded_commits_with_config(
        dir,
        relay,
        count,
        first_chat_relays,
        MarmotApp::with_relay(dir.path(), "wss://relay.example"),
    )
    .await
}

async fn groups_with_stranded_commits_with_config(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    count: usize,
    mut first_chat_relays: Option<Vec<String>>,
    app: MarmotApp,
) -> Vec<GroupId> {
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let fixture = app.with_test_relay_client(relay);
    let mut client = fixture.client("alice").await.unwrap();
    let mut groups = Vec::new();
    for index in 0..count {
        let group = client
            .create_group_with_options(
                &format!("group {index}"),
                &[],
                crate::AppCreateGroupOptions {
                    relays: first_chat_relays.take(),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("a group with no other members");
        // The session stages the commit without publishing it.
        client
            .runtime
            .session_mut()
            .send(cgka_traits::engine::SendIntent::SelfUpdate {
                group_id: group.clone(),
            })
            .await
            .unwrap();
        groups.push(group);
    }
    drop(client);
    // Without its durable evolution, hydration cannot resume the commit.
    fixture
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .execute_batch_for_test("DELETE FROM cgka_group_evolutions;")
        .unwrap();
    groups
}

async fn wait_for_publication(
    app: &MarmotApp,
    relay: &ScriptedPushRelayClient,
    events: &mut crate::RuntimeEventsSubscription,
    group: &str,
    message_id: &str,
) {
    loop {
        if let Some(source) = app
            .timeline_message("alice", group, message_id)
            .unwrap()
            .and_then(|row| row.source_message_id_hex)
        {
            assert!(relay.published_event_ids().contains(&source));
            break;
        }
        events.recv().await.expect("runtime event stream closed");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_publishes_while_another_chat_and_welcome_inventory_wait() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let groups = groups_with_stranded_commits(&dir, relay.clone(), 2, None).await;
    let app = held_app(&dir, relay.clone());
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe_events();
    runtime.reconcile_accounts().await.unwrap();
    let (respond, mut welcome_deliveries) = ReadReply::unobserved();
    let commands = runtime.accounts.worker_commands("alice").await.unwrap();
    let (catch_up, mut caught_up) = oneshot::channel();
    commands
        .send(AccountWorkerCommand::CatchUp { respond: catch_up })
        .await
        .unwrap();
    commands
        .send(AccountWorkerCommand::PendingWelcomeDeliveries { respond })
        .await
        .unwrap();

    let target = &groups[0];
    let delivered = timeout(Duration::from_secs(5), async {
        let accepted = runtime
            .submit_text("alice", target, "hello".into(), "startup-send".into())
            .await
            .unwrap();
        let group = hex::encode(target.as_slice());
        wait_for_publication(&app, &relay, &mut events, &group, &accepted.message_id_hex).await;
        runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap()
    })
    .await;
    let welcome_inventory_still_waiting = futures::poll!(&mut welcome_deliveries).is_pending();
    let catch_up_still_waiting = futures::poll!(&mut caught_up).is_pending();
    runtime.shutdown_and_close().await.unwrap();
    assert_eq!(
        delivered.expect("publication waited for the held hydration batch"),
        1,
        "only the target chat should have hydrated"
    );
    assert!(catch_up_still_waiting, "the initial drain has not settled");
    assert!(
        welcome_inventory_still_waiting,
        "the initial inventory has not settled"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn synchronous_sends_publish_during_hydration_without_waiting_for_secondary_ack() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let groups = groups_with_stranded_commits(
        &dir,
        relay.clone(),
        3,
        Some(vec![
            "wss://index.example".into(),
            "wss://relay.example".into(),
        ]),
    )
    .await;
    let app = held_app(&dir, relay.clone());
    let first = hex::encode(groups[0].as_slice());
    app.record_group_push_gossip_announce(
        "alice",
        &first,
        crate::notifications::unix_now_ms(),
        None,
    )
    .unwrap();
    let second = hex::encode(groups[1].as_slice());
    let draft = app.selected_message_draft("alice", &second).unwrap();
    let saved = app
        .save_message_draft_if_revision("alice", &draft.revision, "startup draft", None, vec![])
        .unwrap();
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe_events();
    runtime.reconcile_accounts().await.unwrap();
    relay
        .block_indexer_publish
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let published_source = |group: &str, summary: crate::SendSummary| {
        assert_eq!(
            summary.accept_disposition,
            cgka_traits::SendAcceptDisposition::Published
        );
        let [id] = summary.message_ids.as_slice() else {
            panic!("expected one published message: {summary:?}");
        };
        let source = app
            .timeline_message("alice", group, id)
            .unwrap()
            .unwrap()
            .source_message_id_hex
            .unwrap();
        assert!(relay.published_event_ids().contains(&source));
        source
    };

    let sent = timeout(Duration::from_secs(5), async {
        let (direct, ()) = tokio::join!(
            runtime.send_message("alice", &groups[0], b"send during hydration".to_vec()),
            relay.wait_for_indexer_publish(),
        );
        let direct_source = published_source(&first, direct.unwrap());
        assert_eq!(
            runtime
                .unhydrated_group_count_for_test("alice")
                .await
                .unwrap(),
            2,
            "the direct send must hydrate only its target"
        );
        assert!(
            relay
                .attempted_events()
                .iter()
                .filter(|event| event.id == direct_source)
                .count()
                >= 2,
            "the secondary relay must hold the same publication"
        );
        let draft = runtime
            .send_message_draft("alice", &groups[1], saved.revision, vec![])
            .await
            .unwrap();
        published_source(&second, draft);
        let tagged = runtime
            .send_tagged_text("alice", &groups[1], "startup tagged".into(), vec![])
            .await
            .unwrap();
        published_source(&second, tagged);

        let accepted = runtime
            .submit_text(
                "alice",
                &groups[1],
                "startup queued".into(),
                "after-direct".into(),
            )
            .await
            .unwrap();
        wait_for_publication(&app, &relay, &mut events, &second, &accepted.message_id_hex).await;
        runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap()
    })
    .await;
    relay.indexer_publish_release.notify_waiters();
    runtime.shutdown_and_close().await.unwrap();
    assert_eq!(
        sent.expect("foreground sends waited for unrelated hydration or a secondary ACK"),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn composer_upload_reaches_blossom_before_an_unrelated_chat_hydrates() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (url, puts, server) = crate::client::upload_cleanup_tests::upload_endpoint().await;
    let deployment = crate::MarmotDeployment {
        new_group_media_endpoints: vec![url.clone()],
        ..crate::MarmotDeployment::neutral()
    };
    let groups = groups_with_stranded_commits_with_config(
        &dir,
        relay.clone(),
        2,
        None,
        MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::default()
                .with_deployment(deployment.clone())
                .with_allow_loopback_relay_endpoints(true)
                .with_allow_loopback_blob_endpoints(true),
        ),
    )
    .await;
    let runtime = crate::MarmotAppRuntime::new(
        MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::default()
                .with_deployment(deployment)
                .with_dev_startup_hydration_batch_delay_ms(BATCH_HOLD_MS)
                .with_allow_loopback_blob_endpoints(true),
        )
        .with_test_relay_client(relay),
    );
    runtime.reconcile_accounts().await.unwrap();
    let request = crate::MediaUploadRequest {
        attachments: vec![crate::MediaUploadAttachmentRequest {
            file_name: "note.txt".into(),
            media_type: "text/plain".into(),
            plaintext: b"attachment sent during startup".to_vec(),
            dim: None,
            thumbhash: None,
        }],
        caption: None,
        send: true,
        blossom_server: Some(url),
        message_tags: Vec::new(),
    };
    let sent = timeout(Duration::from_secs(5), async {
        let (_, receipt) = runtime
            .upload_media_with_client_token("alice", &groups[0], request, "startup-media".into())
            .await
            .unwrap();
        assert!(receipt.is_some(), "the uploaded message was not admitted");
        runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap()
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
    server.abort();
    assert_eq!(sent.expect("upload waited for unrelated hydration"), 1);
    assert_eq!(puts.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepared_media_reaction_publishes_while_another_chat_awaits_hydration() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (url, _, server) = crate::client::upload_cleanup_tests::upload_endpoint().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::default()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec![url.clone()],
                ..crate::MarmotDeployment::neutral()
            })
            .with_dev_startup_hydration_batch_delay_ms(BATCH_HOLD_MS)
            .with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(relay.clone());
    let (group, target, reference) = {
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("emoji chat", &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        client
            .create_group("unrelated chat", &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        let target = client
            .send(&group, b"react to this")
            .await
            .unwrap()
            .message_ids
            .remove(0);
        let mut upload = client
            .upload_media(
                &group,
                crate::MediaUploadRequest {
                    attachments: vec![crate::MediaUploadAttachmentRequest {
                        file_name: "cat.png".into(),
                        media_type: "image/png".into(),
                        plaintext: b"custom emoji artwork".to_vec(),
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    send: false,
                    blossom_server: Some(url),
                    message_tags: Vec::new(),
                },
            )
            .await
            .unwrap();
        (group, target, upload.attachments.remove(0).reference)
    };
    server.abort();

    let runtime = crate::MarmotAppRuntime::new(app);
    runtime.reconcile_accounts().await.unwrap();
    let observed = within_hold("a media reaction to an unhydrated chat", async {
        assert_eq!(
            runtime
                .unhydrated_group_count_for_test("alice")
                .await
                .unwrap(),
            2
        );
        let tags = vec![vec![
            "emoji".into(),
            "cat".into(),
            reference.locators[0].value.clone(),
        ]];
        let digest = reference.ciphertext_sha256.clone();
        let sent = runtime
            .react_with_media("alice", &group, &target, ":cat:", tags, vec![reference])
            .await
            .expect("the prepared reaction must publish from a cold chat");
        assert_eq!(
            sent.accept_disposition,
            cgka_traits::SendAcceptDisposition::Published
        );
        let [reaction_id] = sent.message_ids.as_slice() else {
            panic!("expected one reaction: {sent:?}");
        };
        let artwork = runtime
            .reaction_attachment("alice", &group, reaction_id)
            .await
            .unwrap()
            .expect("the published reaction must carry its artwork");
        let crate::MediaAttachmentOutcome::Accepted { reference, .. } = artwork.attachment else {
            panic!(
                "the reaction artwork was rejected: {:?}",
                artwork.attachment
            );
        };
        assert_eq!(reference.ciphertext_sha256, digest);
        assert!(
            relay
                .published_event_ids()
                .contains(&artwork.source_message_id_hex)
        );
        runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap()
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
    assert_eq!(observed, 1, "only the reaction's chat should hydrate");
}

fn hydration_attempts(runtime: &crate::MarmotAppRuntime) -> u64 {
    runtime
        .shared_services()
        .app_performance_telemetry()
        .snapshot()
        .account_group_hydration
        .attempts
}

/// Adds the groups whose recovered pending commit has reached the host.
fn note_recovered(
    events: &mut broadcast::Receiver<crate::MarmotAppEvent>,
    recovered: &mut HashSet<GroupId>,
) {
    loop {
        match events.try_recv() {
            Ok(crate::MarmotAppEvent::GroupEvent(event)) => {
                if let cgka_traits::engine::GroupEvent::PendingCommitRecovered {
                    group_id, ..
                } = event.event
                {
                    recovered.insert(group_id);
                }
            }
            Ok(_) => {}
            Err(broadcast::error::TryRecvError::Empty) => return,
            Err(error) => panic!("the host event stream must not {error:?}"),
        }
    }
}

/// A receiver of every version of alice's read state the worker publishes.
async fn read_state_receiver(
    runtime: &crate::MarmotAppRuntime,
) -> watch::Receiver<Arc<crate::client::read_state::ReadState>> {
    let (respond, subscription) = oneshot::channel();
    runtime
        .accounts
        .worker_commands("alice")
        .await
        .unwrap()
        .send(AccountWorkerCommand::SubscribeReadStateForTest { respond })
        .await
        .unwrap();
    subscription.await.unwrap().expect("the worker publishes A")
}

/// The latest version of alice's read state the worker has published.
async fn published_read_state(
    runtime: &crate::MarmotAppRuntime,
) -> Arc<crate::client::read_state::ReadState> {
    read_state_receiver(runtime).await.borrow().clone()
}

/// Waits for the first batch to report a recovered commit.
async fn first_recovered(
    events: &mut broadcast::Receiver<crate::MarmotAppEvent>,
    recovered: &mut HashSet<GroupId>,
) -> GroupId {
    timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::GroupEvent(event)) => {
                    if let cgka_traits::engine::GroupEvent::PendingCommitRecovered {
                        group_id,
                        ..
                    } = event.event
                    {
                        recovered.insert(group_id.clone());
                        return group_id;
                    }
                }
                Ok(_) => {}
                Err(error) => panic!("the host event stream must not {error:?}"),
            }
        }
    })
    .await
    .expect("the first batch recovers its groups' pending commits")
}

/// Waits for the hydration phase to end, collecting the recovered commits.
/// A catch-up accepted during the phase is deferred until startup sync,
/// which runs after the last batch, so its answer marks the end.
async fn finish_hydration(
    runtime: &crate::MarmotAppRuntime,
    events: &mut broadcast::Receiver<crate::MarmotAppEvent>,
    recovered: &mut HashSet<GroupId>,
) {
    let (respond, caught_up) = oneshot::channel();
    runtime
        .accounts
        .worker_commands("alice")
        .await
        .unwrap()
        .send(AccountWorkerCommand::CatchUp { respond })
        .await
        .unwrap();
    let _ = timeout(Duration::from_secs(60), caught_up)
        .await
        .expect("the deferred catch-up answers once startup ends");
    assert_eq!(
        hydration_attempts(runtime),
        2,
        "the hydration pipeline completed"
    );
    note_recovered(events, recovered);
}

/// A forget that arrives while startup hydrates its groups runs at its
/// position (mdk#3273 PR 4). Run before its group's batch, it drops the
/// group before hydration recovers its pending commit, so the host never
/// sees that commit recovered, and the pipeline goes on to hydrate the rest.
/// Run after its group's batch, it answers as it does once startup ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forget_during_startup_hydration_runs_at_its_position() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // Seven groups take two batches of four, even after the first forget.
    let groups = groups_with_stranded_commits(&dir, relay.clone(), 7, None).await;
    let early = groups[0].clone();

    let runtime = crate::MarmotAppRuntime::new(paced_app(&dir, relay));
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    let mut recovered = HashSet::new();

    assert!(
        runtime.forget_group_local("alice", &early).await.unwrap(),
        "the forget drops its group"
    );
    note_recovered(&mut events, &mut recovered);
    assert!(
        recovered.is_empty() && hydration_attempts(&runtime) == 1,
        "the forget ran in the hold before the first batch"
    );
    assert!(is_unknown_group(
        &runtime.group_members("alice", &early).await
    ));

    // Forget a group the first batch hydrated, in the hold before the second.
    let hydrated = first_recovered(&mut events, &mut recovered).await;
    assert!(
        runtime
            .forget_group_local("alice", &hydrated)
            .await
            .unwrap(),
        "a hydrated group is forgotten as after startup"
    );
    assert_eq!(
        hydration_attempts(&runtime),
        1,
        "the forget ran before the second batch"
    );
    assert!(is_unknown_group(
        &runtime.group_members("alice", &hydrated).await
    ));

    finish_hydration(&runtime, &mut events, &mut recovered).await;
    assert_eq!(
        recovered,
        groups[1..].iter().cloned().collect::<HashSet<_>>(),
        "every group but the one forgotten before its batch had its commit recovered"
    );
    runtime.shutdown().await;
}

/// A forget whose storage write fails partway in the hydration phase leaves
/// its group whole: still awaiting its batch, hydrated there, its recovered
/// commit reported and its roster readable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forget_that_fails_during_startup_hydration_leaves_its_group_whole() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let groups = groups_with_stranded_commits(&dir, relay.clone(), 2, None).await;
    let kept = groups[0].clone();
    let app = paced_app(&dir, relay);
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .execute_batch_for_test(
            "CREATE TRIGGER fail_forget BEFORE INSERT ON locally_forgotten_groups
             BEGIN SELECT RAISE(ABORT, 'injected forget failure'); END;",
        )
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    let mut recovered = HashSet::new();

    let error = runtime
        .forget_group_local("alice", &kept)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.as_engine_error(),
            Some(cgka_traits::error::EngineError::Storage(cgka_traits::storage::StorageError::Backend(reason)))
                if reason == "injected forget failure"
        ),
        "unexpected forget failure: {error:?}"
    );
    note_recovered(&mut events, &mut recovered);
    assert!(
        recovered.is_empty() && hydration_attempts(&runtime) == 1,
        "the forget ran in the hold before the first batch"
    );
    assert_eq!(
        published_read_state(&runtime)
            .await
            .awaiting_hydration(std::slice::from_ref(&kept)),
        std::slice::from_ref(&kept),
        "the group still awaits its batch"
    );

    finish_hydration(&runtime, &mut events, &mut recovered).await;
    assert_eq!(
        recovered,
        groups.iter().cloned().collect::<HashSet<_>>(),
        "the pipeline hydrated the group the forget failed on"
    );
    assert_eq!(
        runtime.group_members("alice", &kept).await.unwrap().len(),
        1
    );
    runtime.shutdown().await;
}

/// A hydration request accepted behind a forget in the hydration phase runs
/// after it and acknowledges a version where the group is gone; a read of
/// another group waits only for that group, not for a deferred catch-up
/// accepted before both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hydration_request_behind_a_forget_answers_its_group_gone() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (forgotten, read) = {
        let fixture = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        let mut client = fixture.client("alice").await.unwrap();
        let forgotten = empty_group(&mut client, "forgotten").await;
        let read = empty_group(&mut client, "read").await;
        (forgotten, read)
    };
    let runtime = crate::MarmotAppRuntime::new(held_app(&dir, relay));
    runtime.reconcile_accounts().await.unwrap();

    let commands = runtime.accounts.worker_commands("alice").await.unwrap();
    let (respond, mut caught_up) = oneshot::channel();
    commands
        .try_send(AccountWorkerCommand::CatchUp { respond })
        .unwrap();
    let (respond, forget) = oneshot::channel();
    commands
        .try_send(AccountWorkerCommand::ForgetGroupLocal {
            group_id: forgotten.clone(),
            respond,
        })
        .unwrap();
    let (respond, ack) = ReadReply::unobserved();
    commands
        .try_send(AccountWorkerCommand::HydrateGroups {
            group_ids: vec![forgotten.clone()],
            respond,
        })
        .unwrap();

    let ack = within_hold("the hydration request", ack)
        .await
        .unwrap()
        .unwrap();
    assert!(ack.failure.is_none());
    assert!(
        !ack.state.groups.contains_key(&forgotten),
        "the forget ran first, so the request acknowledges the group gone"
    );
    assert!(ack.state.awaiting_hydration(&[forgotten]).is_empty());
    assert!(forget.await.unwrap().unwrap());

    let members = within_hold(
        "a read of another awaiting group",
        runtime.group_members("alice", &read),
    )
    .await
    .unwrap();
    assert_eq!(members.len(), 1);
    assert!(
        matches!(
            caught_up.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "the catch-up accepted first stays deferred"
    );
    runtime.shutdown().await;
}

/// A delete that arrives while startup hydrates its groups waits for the
/// phase to end, as before mdk#3273 PR 4. Its route changes need the account
/// active in the transport, which startup sync makes it only after the
/// pipeline. So the deleted group's recovered pending commit still reaches
/// the host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_during_startup_hydration_waits_for_the_phase_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let groups = groups_with_stranded_commits(&dir, relay.clone(), 1, None).await;
    let deleted = groups[0].clone();

    let runtime = crate::MarmotAppRuntime::new(paced_app(&dir, relay));
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    let result = timeout(
        Duration::from_secs(60),
        runtime.delete_group_local("alice", &deleted),
    )
    .await
    .expect("the delete answers once startup ends");
    assert_eq!(
        hydration_attempts(&runtime),
        2,
        "the delete waited for the hydration phase to end"
    );
    assert!(result.unwrap(), "the delete then drops its group");

    let mut recovered = HashSet::new();
    note_recovered(&mut events, &mut recovered);
    assert_eq!(
        recovered,
        HashSet::from([deleted.clone()]),
        "hydration ran first and reported the group's recovered commit"
    );
    runtime.shutdown().await;
}

/// `GroupCoMembers` sent to alice's worker, the fallback for a read A
/// can't answer.
async fn co_members_on_the_worker(runtime: &crate::MarmotAppRuntime) -> Vec<String> {
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let (respond, answer) = ReadReply::unobserved();
    commands
        .send(AccountWorkerCommand::GroupCoMembers { respond })
        .await
        .unwrap();
    within_hold("co-members on the worker", answer)
        .await
        .unwrap()
        .unwrap()
}

/// Co-members judge a group by its saved row alone, so they never count a
/// group a crash takes back (mdk#3273 PR 4). A create whose save of the
/// group's row fails still returns the group, and the account state holds
/// it. After a restart the state has no record of it until the reconcile
/// that follows startup hydration re-adds it from the engine. Before the
/// crash and in the restart's hold, the read through A and the worker's
/// fallback both leave its member out. The reconcile's save writes the row,
/// and the group counts from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn co_members_leave_out_a_group_whose_row_save_failed_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = || {
        MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone())
    };
    let fixture = app();
    // Each member has a home of their own, so the runtime runs only Alice's
    // worker.
    let mut members = Vec::new();
    for member in ["bob", "carol"] {
        let member_dir = tempfile::tempdir().unwrap();
        let member_id = AccountHome::open(member_dir.path())
            .create_account(member)
            .unwrap()
            .account_id_hex;
        crate::tests::remember_test_member_inbox(&fixture, &member_id, "wss://relay.example");
        MarmotApp::with_relay(member_dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone())
            .client(member)
            .await
            .unwrap()
            .publish_key_package()
            .await
            .unwrap();
        members.push(member_id);
    }
    let [bob, carol] = members.try_into().unwrap();
    fixture
        .client("alice")
        .await
        .unwrap()
        .create_group("saved", &[bob.as_str()])
        .await
        .unwrap()
        .operation
        .expect("an eligible fixture member");
    let faults = fixture.account_storage("alice").unwrap().app_storage();
    faults
        .execute_batch_for_test(
            "CREATE TRIGGER fail_new_group_row BEFORE INSERT ON account_groups
             WHEN NOT EXISTS (SELECT 1 FROM account_groups WHERE group_id_hex = NEW.group_id_hex)
             BEGIN SELECT RAISE(ABORT, 'injected group row failure'); END;",
        )
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app());
    runtime.reconcile_accounts().await.unwrap();
    let lost = runtime
        .create_group("alice", "lost", std::slice::from_ref(&carol), None)
        .await
        .expect("the engine's group is canonical when its row fails to save")
        .operation
        .expect("an eligible fixture member");
    assert!(
        published_read_state(&runtime)
            .await
            .groups
            .contains_key(&lost),
        "the account state holds the group whose row failed to save"
    );
    assert_eq!(
        runtime.group_co_members("alice").await.unwrap(),
        vec![bob.clone()],
        "the read through A leaves out the group with no saved row"
    );
    assert_eq!(
        co_members_on_the_worker(&runtime).await,
        vec![bob.clone()],
        "the worker's fallback leaves it out too"
    );
    runtime.shutdown().await;
    drop(runtime);

    let runtime = crate::MarmotAppRuntime::new(held_app(&dir, relay.clone()));
    runtime.reconcile_accounts().await.unwrap();
    assert_eq!(
        within_hold("co-members through A", runtime.group_co_members("alice"))
            .await
            .unwrap(),
        vec![bob.clone()],
        "after the restart the read through A answers as before it"
    );
    assert_eq!(
        co_members_on_the_worker(&runtime).await,
        vec![bob.clone()],
        "and so does the worker's fallback"
    );
    runtime.shutdown().await;
    drop(runtime);

    faults
        .execute_batch_for_test("DROP TRIGGER fail_new_group_row")
        .unwrap();
    let runtime = crate::MarmotAppRuntime::new(app());
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    // Co-members come back in account-id order, and each run creates fresh
    // ids, so carol's can sort before bob's.
    let mut both = vec![bob, carol];
    both.sort();
    assert_eq!(
        runtime.group_co_members("alice").await.unwrap(),
        both,
        "once the reconcile saves its row, the group counts"
    );
    runtime.shutdown().await;
}

const RELAY_A: &str = "wss://relay-a.example";
const RELAY_B: &str = "wss://relay-b.example";

/// alice's groups, as a hydrated account answers about them: relay B still
/// owes `owed`'s last own commit, `quiet` answers its maintenance status,
/// `damaged`'s hydration quarantines it, and `halted`'s copy is
/// Unrecoverable, which hides its re-join notice. Each read names its own
/// group, so no read hydrates the group another one reads.
struct HeldGroups {
    owed: GroupId,
    quiet: GroupId,
    damaged: GroupId,
}

async fn held_groups(dir: &tempfile::TempDir, relay: Arc<ScriptedPushRelayClient>) -> HeldGroups {
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let fixture = MarmotApp::with_relays(dir.path(), vec![RELAY_A.to_owned(), RELAY_B.to_owned()])
        .with_test_relay_client(relay.clone());
    let mut client = fixture.client("alice").await.unwrap();
    let owed = empty_group(&mut client, "owed").await;
    let quiet = empty_group(&mut client, "quiet").await;
    let damaged = empty_group(&mut client, "damaged").await;
    let halted = empty_group(&mut client, "halted").await;
    relay.make_endpoints_unavailable(&[RELAY_B]);
    client
        .update_group_profile(&owed, Some("owed"), None)
        .await
        .unwrap();
    assert!(
        client.group_commit_delivery(&owed).unwrap().is_some(),
        "relay B owes the commit"
    );
    let route = client
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(halted.as_slice()))
        .unwrap()
        .route;
    drop(client);
    let storage = fixture.account_storage("alice").unwrap();
    let now = crate::unix_now_seconds();
    assert!(
        storage
            .app_storage()
            .settle_recovery_rejoin(&storage_sqlite::RecoveryRejoin {
                group_id: halted.as_slice(),
                install_epoch: 99,
                routes: &[(route, vec![RELAY_A.to_owned()])],
                floor_seconds: now - 24 * 60 * 60,
                now_seconds: now,
            })
            .unwrap()
    );
    let mut record = storage.get_group(&halted).unwrap();
    record.unrecoverable = true;
    storage.put_group(&record).unwrap();
    // A protocol profile the stored MLS group does not carry fails its
    // hydration, which quarantines it.
    let mut record = storage.get_group(&damaged).unwrap();
    assert_ne!(
        record.protocol_profile,
        cgka_traits::group::ProtocolProfile::Legacy
    );
    record.protocol_profile = cgka_traits::group::ProtocolProfile::Legacy;
    storage.put_group(&record).unwrap();
    HeldGroups {
        owed,
        quiet,
        damaged,
    }
}

/// The account reads that answer from A about `owed`, `quiet` and the
/// account's groups. Read while the worker holds groups unhydrated, they must answer
/// as they do once those groups are hydrated, no earlier than the worker
/// queue answered before they moved to A. The oracle compares A with a live
/// read at the same moment, so it cannot see an answer given too early.
#[derive(Debug, PartialEq)]
struct AccountReads {
    delivery: Result<Option<crate::GroupCommitDelivery>, String>,
    maintenance: Result<cgka_traits::GroupMaintenanceStatus, String>,
    quarantined: Result<Vec<String>, String>,
    notices: Result<Vec<crate::HistoryNotice>, String>,
    /// The account recovery status's notices. Its catching-up groups move
    /// with the recovery runner's surveys, which land off the worker.
    recovery_notices: Result<Vec<crate::HistoryNotice>, String>,
}

impl AccountReads {
    async fn read(runtime: &crate::MarmotAppRuntime, groups: &HeldGroups) -> Self {
        fn shown<T>(result: Result<T, AppError>) -> Result<T, String> {
            result.map_err(|error| format!("{error:?}"))
        }
        within_hold("an account read", async {
            Self {
                delivery: shown(runtime.group_commit_delivery("alice", &groups.owed).await),
                maintenance: shown(runtime.maintenance_status("alice", &groups.quiet).await),
                quarantined: shown(
                    runtime
                        .quarantined_groups("alice")
                        .await
                        .map(|groups| groups.into_iter().map(|group| group.group_id_hex).collect()),
                ),
                notices: shown(runtime.history_notices("alice").await),
                recovery_notices: shown(
                    runtime
                        .account_recovery_status("alice")
                        .await
                        .map(|status| status.notices),
                ),
            }
        })
        .await
    }
}

/// While startup's hydration pipeline has not reached alice's groups, the
/// account reads answer as the hydrated groups do: commit delivery and
/// maintenance status hydrate the group they name, and the recovery
/// notices read an unhydrated group's Unrecoverable mark from its stored
/// record. The quarantine list grows as the pipeline goes, as it did before
/// these reads moved to A, so this window leaves it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_reads_during_startup_hydration_answer_as_hydrated_groups() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let groups = held_groups(&dir, relay.clone()).await;
    let runtime = crate::MarmotAppRuntime::new(
        MarmotApp::with_relays_and_config(
            dir.path(),
            vec![RELAY_A.to_owned(), RELAY_B.to_owned()],
            crate::MarmotAppConfig::white_noise()
                .with_dev_startup_hydration_batch_delay_ms(BATCH_HOLD_MS),
        )
        .with_test_relay_client(relay),
    );
    runtime.reconcile_accounts().await.unwrap();
    let opened = published_read_state(&runtime).await;
    let all = opened.groups.keys().cloned().collect::<Vec<_>>();
    assert_eq!(
        opened.awaiting_hydration(&all).len(),
        all.len(),
        "every group awaits hydration when read"
    );

    let mut held = AccountReads::read(&runtime, &groups).await;
    for group in &all {
        let _ = within_hold("a group read", runtime.group_members("alice", group)).await;
    }
    let mut hydrated = AccountReads::read(&runtime, &groups).await;
    assert_eq!(hydration_attempts(&runtime), 1, "the pipeline stayed held");
    runtime.shutdown().await;

    assert!(
        matches!(hydrated.delivery, Ok(Some(_))) && hydrated.maintenance.is_ok(),
        "the hydrated baseline: {hydrated:?}"
    );
    assert_eq!(
        hydrated.quarantined,
        Ok(vec![hex::encode(groups.damaged.as_slice())])
    );
    held.quarantined = Ok(Vec::new());
    hydrated.quarantined = Ok(Vec::new());
    assert_eq!(held, hydrated, "answered before the groups were hydrated");
}

/// A reconnect reopens the account's client with its groups seeded but not
/// hydrated, and drains their hydration before it serves anything. The
/// account reads answer from A meanwhile, so A shows the reopened client
/// only once it is drained (mdk#1161): held in the reopened client's
/// transport activation, after the drain, every read answers as it did
/// before the reconnect, once the worker's first maintenance pass has run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_reads_during_a_reconnect_answer_as_hydrated_groups() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let groups = held_groups(&dir, relay.clone()).await;
    let runtime = crate::MarmotAppRuntime::new(
        MarmotApp::with_relays(dir.path(), vec![RELAY_A.to_owned(), RELAY_B.to_owned()])
            .with_test_relay_client(relay.clone()),
    );
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    // After startup the worker runs each of its jobs once, and its first
    // session maintenance samples the quiet group's next periodic rotation.
    // Take the baseline after that pass: one that lands between the baseline
    // and the reconnect changes the answer by itself.
    let mut published = read_state_receiver(&runtime).await;
    timeout(
        Duration::from_secs(30),
        published.wait_for(|state| {
            state.maintenance_status(&groups.quiet).is_ok_and(|status| {
                status
                    .state
                    .is_some_and(|state| state.next_periodic_rotation_at.is_some())
            })
        }),
    )
    .await
    .expect("the worker's first maintenance pass samples the periodic rotation")
    .unwrap();
    let before = AccountReads::read(&runtime, &groups).await;

    // Hold the reopened client's inbox subscribe, which its transport
    // activation makes once the drain has run. Armed before the reconnect,
    // so the worker cannot get past it first.
    let alice = AccountHome::open(dir.path()).account("alice").unwrap();
    relay.block_account_inbox_subscribe(hex::decode(&alice.account_id_hex).unwrap());
    let mut events = runtime.subscribe();
    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::AccountError(error))
                    if error.message.starts_with("runtime receive failed") =>
                {
                    break;
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before the failed receive")
                }
            }
        }
    })
    .await
    .expect("the consumer exit fails the worker's receive");
    timeout(Duration::from_secs(30), relay.wait_for_blocked_subscribe())
        .await
        .expect("the reopened client's activation subscribes");
    let window = published.borrow().clone();
    let during = AccountReads::read(&runtime, &groups).await;
    relay.release_subscribe();
    timeout(
        Duration::from_secs(30),
        crate::worker_fences::worker_round_trip(&runtime, "alice"),
    )
    .await
    .expect("the worker answers once the reconnect completes")
    .unwrap();
    runtime.shutdown().await;

    assert!(
        matches!(before.delivery, Ok(Some(_)))
            && before.maintenance.is_ok()
            && before.quarantined == Ok(vec![hex::encode(groups.damaged.as_slice())]),
        "the hydrated baseline: {before:?}"
    );
    assert_eq!(during, before, "answered during the reconnect");
    let all = window.groups.keys().cloned().collect::<Vec<_>>();
    assert!(
        window.awaiting_hydration(&all).is_empty(),
        "A showed the reopened client before its drain"
    );
}

#[test]
fn startup_hydration_publish_cadence_publishes_eager_batches_then_throttles() {
    let start = TokioInstant::now();
    let mut cadence = StartupHydrationPublishCadence::new(start);

    // Before any batch, non-batch turns are never throttled.
    assert!(cadence.should_publish_now(start));

    // Eager prefix batches publish immediately without waiting for the interval.
    for batch in 1..=STARTUP_HYDRATION_EAGER_PUBLISH_BATCHES {
        let now = start + Duration::from_millis(batch as u64);
        cadence.note_batch_completed(false, now);
        assert!(
            cadence.should_publish_now(now),
            "eager batch {batch} must publish immediately"
        );
        cadence.note_published(now);
    }

    // Later batches inside the publish interval defer full rebuilds until the
    // interval elapses.
    let mid = start + Duration::from_millis(50);
    cadence.note_batch_completed(false, mid);
    assert!(
        !cadence.should_publish_now(mid),
        "post-eager batch within publish interval must defer"
    );
    let due = start
        + Duration::from_millis(STARTUP_HYDRATION_EAGER_PUBLISH_BATCHES as u64)
        + STARTUP_HYDRATION_PUBLISH_INTERVAL;
    assert!(
        cadence.should_publish_now(due),
        "batch must publish once the interval elapses"
    );
    cadence.note_published(due);

    // An event-triggered publish during a batch clears pending deferral and
    // starts a fresh interval; a command forces an immediate publish.
    let event_at = due + Duration::from_millis(10);
    cadence.note_batch_completed(true, event_at);
    assert!(!cadence.batch_only_dirty);
    let after_event = event_at + Duration::from_millis(10);
    cadence.note_batch_completed(false, after_event);
    assert!(
        !cadence.should_publish_now(after_event),
        "event-triggered publish must reset the throttle interval"
    );
    cadence.force_immediate();
    assert!(
        cadence.should_publish_now(after_event),
        "commands must force an immediate publish"
    );
}

/// Startup hydration publishes the first batches immediately so the top chats
/// become readable early, then throttles intermediate read-state rebuilds
/// rather than rebuilding the full map after every four-group batch, while
/// still publishing before any event emitted during a throttled batch and
/// reaching the full hydrated final state (mdk#4851).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_hydration_throttles_background_read_state_publishes() {
    const GROUP_COUNT: usize = STARTUP_HYDRATION_BATCH_SIZE_FOR_TEST * 8;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fixture = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let groups = {
        let mut client = fixture.client("alice").await.unwrap();
        let mut ids = Vec::with_capacity(GROUP_COUNT);
        for _ in 0..GROUP_COUNT {
            ids.push(empty_group(&mut client, "group").await);
        }
        ids
    };

    // 1. With no commands and N = 32 groups (8 batches of 4), full rebuilds
    // during loading must stay well below N / 4 while reaching the exact same
    // hydrated final state.
    let runtime = crate::MarmotAppRuntime::new(
        MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone()),
    );
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    let finished = published_read_state(&runtime).await;
    assert!(
        finished.awaiting_hydration(&groups).is_empty(),
        "every group must be hydrated when startup completes"
    );
    assert_eq!(finished.groups.len(), GROUP_COUNT);
    let batch_count = GROUP_COUNT / STARTUP_HYDRATION_BATCH_SIZE_FOR_TEST;
    // Initial publish (1) + eager batches (2) + final publish (1) = 4 under
    // fast local hydration, allowing headroom for a slow CI runner while still
    // strictly rejecting per-batch O(N/4) rebuilds (>= batch_count + 1).
    assert!(
        finished.version < batch_count as u64,
        "expected throttled read-state versions (< {batch_count}), got {}",
        finished.version
    );
    runtime.shutdown().await;

    // 2. First batch becomes readable immediately before later batches finish.
    let paced_runtime = crate::MarmotAppRuntime::new(
        MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::white_noise().with_dev_startup_hydration_batch_delay_ms(400),
        )
        .with_test_relay_client(relay.clone()),
    );
    paced_runtime.reconcile_accounts().await.unwrap();
    let mut published = read_state_receiver(&paced_runtime).await;
    let first_batch = timeout(
        Duration::from_secs(10),
        published.wait_for(|state| {
            let remaining = state.awaiting_hydration(&groups).len();
            remaining > 0 && remaining <= GROUP_COUNT - STARTUP_HYDRATION_BATCH_SIZE_FOR_TEST
        }),
    )
    .await
    .expect("first startup hydration batch must publish immediately before later batches finish")
    .unwrap()
    .clone();
    assert!(
        !first_batch.awaiting_hydration(&groups).is_empty(),
        "first batch published while later groups were still awaiting hydration"
    );
    paced_runtime.shutdown().await;

    // 3. An event emitted from a post-eager (throttled) batch still publishes
    // the hydrated group into ReadState before delivering the host event.
    let hydration_order: Vec<GroupId> = fixture
        .chat_list("alice", true)
        .unwrap()
        .into_iter()
        .map(|row| GroupId::new(hex::decode(row.group_id_hex).unwrap()))
        .collect();
    let throttled_target = hydration_order
        [STARTUP_HYDRATION_BATCH_SIZE_FOR_TEST * STARTUP_HYDRATION_EAGER_PUBLISH_BATCHES]
        .clone();
    {
        let mut client = fixture.client("alice").await.unwrap();
        client
            .runtime
            .session_mut()
            .send(cgka_traits::engine::SendIntent::SelfUpdate {
                group_id: throttled_target.clone(),
            })
            .await
            .unwrap();
    }
    fixture
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .execute_batch_for_test("DELETE FROM cgka_group_evolutions;")
        .unwrap();
    let event_runtime = crate::MarmotAppRuntime::new(
        MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::white_noise().with_dev_startup_hydration_batch_delay_ms(50),
        )
        .with_test_relay_client(relay),
    );
    let mut events = event_runtime.subscribe();
    event_runtime.reconcile_accounts().await.unwrap();
    let published = read_state_receiver(&event_runtime).await;
    let recovered_group = timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::GroupEvent(event)) => {
                    if let cgka_traits::engine::GroupEvent::PendingCommitRecovered {
                        group_id,
                        ..
                    } = event.event
                    {
                        break group_id;
                    }
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before PendingCommitRecovered")
                }
            }
        }
    })
    .await
    .expect("throttled batch must emit PendingCommitRecovered");
    assert_eq!(recovered_group, throttled_target);
    assert!(
        published
            .borrow()
            .awaiting_hydration(std::slice::from_ref(&recovered_group))
            .is_empty(),
        "ReadState must already show the recovered group hydrated when its event arrives"
    );
    event_runtime.shutdown().await;
}

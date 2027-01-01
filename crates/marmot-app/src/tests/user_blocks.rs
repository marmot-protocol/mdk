use super::*;

fn pending_publication(app: &MarmotApp) -> Option<storage_sqlite::PendingBlockPublication> {
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .pending_block_publication()
        .unwrap()
}

fn open_app(
    dir: &tempfile::TempDir,
    relay: &Arc<ScriptedPushRelayClient>,
    fetcher: Arc<MemberResolutionDirectoryFetcher>,
) -> MarmotApp {
    let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane =
        MarmotRelayPlane::new_with_directory_fetcher_for_test(None, relay.clone(), fetcher, false);
    app
}

fn fixture() -> (
    tempfile::TempDir,
    MarmotApp,
    Arc<ScriptedPushRelayClient>,
    Arc<MemberResolutionDirectoryFetcher>,
    String,
) {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let app = open_app(&dir, &relay, fetcher.clone());
    app.account_home().create_account("alice").unwrap();
    let target = Keys::generate().public_key().to_hex();
    (dir, app, relay, fetcher, target)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_blocks_publication_failure_and_byte_identical_retry() {
    let (_dir, app, relay, fetcher, target) = fixture();
    let runtime = app.runtime();
    *fetcher.incomplete_endpoint.lock().unwrap() = Some("wss://relay.example".into());
    assert!(matches!(
        runtime.block_user("alice", &target).await,
        Err(AppError::BlockListUnavailable)
    ));
    assert!(relay.attempted_events.lock().unwrap().is_empty());
    *fetcher.incomplete_endpoint.lock().unwrap() = None;
    relay
        .fail_publish_unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        runtime.block_user("alice", &target).await,
        Err(AppError::BlockListUnavailable)
    ));
    assert!(pending_publication(&app).is_none());
    assert!(!runtime.is_user_blocked("alice", &target).unwrap());
    relay
        .fail_publish_unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);
    relay.script([false, true]);
    assert!(matches!(
        runtime.block_user("alice", &target).await,
        Err(AppError::BlockPublicationUncertain)
    ));
    let intent = pending_publication(&app).unwrap().event_json;
    assert!(!runtime.is_user_blocked("alice", &target).unwrap());
    runtime.block_user("alice", &target).await.unwrap();
    assert_eq!(
        serde_json::to_string(relay.attempted_events.lock().unwrap().last().unwrap()).unwrap(),
        intent
    );
    assert!(runtime.is_user_blocked("alice", &target).unwrap());
    let count = relay.attempted_events.lock().unwrap().len();
    runtime.block_user("alice", &target).await.unwrap();
    assert_eq!(relay.attempted_events.lock().unwrap().len(), count);
    runtime.unblock_user("alice", &target).await.unwrap();
    assert!(runtime.get_blocked_users("alice").unwrap().is_empty());
    let event = relay
        .published_events
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert!(event.content.is_empty() && event.tags.is_empty());
    event.to_verified_nostr_event().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_blocks_remote_adoption_survives_failed_edit_and_supersedes_uncertain_intent() {
    let (_dir, app, relay, fetcher, target) = fixture();
    let runtime = app.runtime();
    relay.script([false]);
    assert!(matches!(
        runtime.block_user("alice", &target).await,
        Err(AppError::BlockPublicationUncertain)
    ));
    let old = relay
        .attempted_events
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let other = Keys::generate().public_key().to_hex();
    let remote = EventBuilder::new(Kind::MuteList, "")
        .tags([
            Tag::parse(["p", &other]).unwrap(),
            Tag::parse(["word", "preserve"]).unwrap(),
        ])
        .custom_created_at(NostrTimestamp::from_secs(old.created_at + 1))
        .finalize(&keys)
        .unwrap();
    fetcher
        .events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_nostr_event(&remote).unwrap());
    relay
        .fail_publish_unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        runtime.block_user("alice", &target).await,
        Err(AppError::BlockListUnavailable)
    ));
    assert!(runtime.is_user_blocked("alice", &other).unwrap());
    assert!(!runtime.is_user_blocked("alice", &target).unwrap());
    assert!(pending_publication(&app).is_none());
    assert_ne!(
        relay.attempted_events.lock().unwrap().last().unwrap().id,
        old.id
    );
    relay
        .fail_publish_unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);
    runtime.block_user("alice", &target).await.unwrap();
    let published = relay
        .published_events
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert!(
        published
            .tags
            .contains(&vec!["word".into(), "preserve".into()])
    );
    assert!(published.tags.contains(&vec!["p".into(), other]));
    assert!(!published.tags.iter().any(|t| t.get(1) == Some(&target)));
    assert!(!published.content.contains(&target));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_blocks_concurrent_local_edits_are_serialized() {
    let (_dir, app, relay, _fetcher, first) = fixture();
    let second = Keys::generate().public_key().to_hex();
    let runtime = app.runtime();
    relay.block_next_publish();
    let mut a = std::pin::pin!(runtime.block_user("alice", &first));
    tokio::select! {
        result = &mut a => panic!("first edit finished before ACK: {result:?}"),
        () = relay.wait_for_blocked_publish() => {}
    }
    let mut b = std::pin::pin!(runtime.block_user("alice", &second));
    assert!(futures::poll!(&mut b).is_pending());
    assert_eq!(pending_publication(&app).unwrap().target, first);
    assert_eq!(relay.attempted_events().len(), 1);
    relay.release_publish();
    a.await.unwrap();
    assert!(
        app.block_update_lock("alice").await.try_lock().is_err(),
        "second edit must already be queued"
    );
    b.await.unwrap();
    let users = runtime.get_blocked_users("alice").unwrap();
    assert_eq!(users.len(), 2);
    for target in [&first, &second] {
        assert!(
            users
                .iter()
                .any(|user| user.is_private && &user.public_key == target)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_blocks_unreadable_live_replacement_fences_later_empty_fetch() {
    let (_dir, app, relay, fetcher, target) = fixture();
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let at = crate::unix_now_seconds();
    let unreadable = EventBuilder::new(Kind::MuteList, "unreadable")
        .custom_created_at(NostrTimestamp::from_secs(at))
        .finalize(&keys)
        .unwrap();
    assert!(
        app.ingest_block_list_event(NostrTransportEvent::from_nostr_event(&unreadable).unwrap())
            .await
            .is_err()
    );
    let runtime = app.runtime();
    assert!(matches!(
        runtime.block_user("alice", &target).await,
        Err(AppError::BlockListUnavailable)
    ));
    assert!(relay.attempted_events.lock().unwrap().is_empty());
    let repaired = EventBuilder::new(Kind::MuteList, "")
        .custom_created_at(NostrTimestamp::from_secs(at + 1))
        .finalize(&keys)
        .unwrap();
    fetcher
        .events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_nostr_event(&repaired).unwrap());
    runtime.block_user("alice", &target).await.unwrap();
    assert!(runtime.is_user_blocked("alice", &target).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_blocks_restart_reconciles_each_publication_cut() {
    for phase in 0..3 {
        let (dir, app, relay, fetcher, target) = fixture();
        let runtime = app.runtime();
        relay.script([false]);
        assert!(matches!(
            runtime.block_user("alice", &target).await,
            Err(AppError::BlockPublicationUncertain)
        ));
        let pending = pending_publication(&app).unwrap();
        let event: NostrTransportEvent = serde_json::from_str(&pending.event_json).unwrap();
        if phase >= 1 {
            // Relay accepted the signed event, but the caller did not observe its ACK.
            fetcher.events.lock().unwrap().push(event.clone());
        }
        if phase == 2 {
            // Local state committed; cleanup of the signed intent had not completed.
            app.ingest_block_list_event(event.clone()).await.unwrap();
            app.account_storage("alice")
                .unwrap()
                .app_storage()
                .stage_block_publication(&pending)
                .unwrap();
        }
        let attempts = relay.attempted_events.lock().unwrap().len();
        drop(runtime);
        drop(app);
        let reopened = open_app(&dir, &relay, fetcher);
        let runtime = reopened.runtime();
        runtime.block_user("alice", &target).await.unwrap();
        assert!(runtime.is_user_blocked("alice", &target).unwrap());
        assert!(pending_publication(&reopened).is_none());
        let published = relay.attempted_events.lock().unwrap();
        assert_eq!(published.len(), attempts + usize::from(phase == 0));
        assert_eq!(
            published.last().unwrap().id,
            event.id,
            "retry must retain exact signed bytes"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_block_list_sync_skips_unfinished_setup_and_inactive_accounts() {
    let (_dir, app, _relay, fetcher, remote_target) = fixture();
    let live_target = Keys::generate().public_key().to_hex();
    let home = app.account_home();
    let alice = home.account("alice").unwrap();
    let alice_keys = home.load_signing_keys(&alice.label).unwrap();

    // Unfinished generated setup at LocalStateCreated.
    let unfinished_generated = home.create_nostr_account_for_setup().unwrap();
    let unfinished_generated_keys = home.load_signing_keys(&unfinished_generated.label).unwrap();

    // Unfinished interactive onboarding (AccountSetupKind::InteractiveIdentity).
    let interactive_keys = Keys::generate();
    let unfinished_interactive = home
        .import_nostr_account_for_onboarding(&interactive_keys.secret_key().to_secret_hex())
        .unwrap()
        .account()
        .clone();

    // Signed-out local account (never opened session storage).
    let signed_out = home.create_account("signed-out").unwrap();
    let signed_out_keys = home.load_signing_keys(&signed_out.label).unwrap();
    let signed_out = home
        .set_account_signed_out(&signed_out.label, true)
        .unwrap();

    // Non-signing public (watch-only) account.
    let public_keys = Keys::generate();
    let public = home
        .add_public_account(&public_keys.public_key().to_hex())
        .unwrap();

    let mute_event = |keys: &Keys, blocked: &str, created_at: u64| {
        let event = EventBuilder::new(Kind::MuteList, "")
            .tags([Tag::parse(["p", blocked]).unwrap()])
            .custom_created_at(NostrTimestamp::from_secs(created_at))
            .finalize(keys)
            .unwrap();
        NostrTransportEvent::from_nostr_event(&event).unwrap()
    };

    let now = crate::unix_now_seconds();
    {
        let mut events = fetcher.events.lock().unwrap();
        for keys in [
            &alice_keys,
            &unfinished_generated_keys,
            &interactive_keys,
            &signed_out_keys,
            &public_keys,
        ] {
            events.push(mute_event(keys, &remote_target, now));
        }
    }

    let ineligible = [
        (&unfinished_generated, &unfinished_generated_keys),
        (&unfinished_interactive, &interactive_keys),
        (&signed_out, &signed_out_keys),
        (&public, &public_keys),
    ];

    app.reconcile_block_lists().await;

    for (account, _) in &ineligible {
        assert!(
            !app.account_storage_path(&account.label).exists(),
            "reconcile_block_lists must not create session.sqlite for ineligible account {}",
            account.label
        );
    }
    {
        let queried_authors: Vec<String> = fetcher
            .requests
            .lock()
            .unwrap()
            .iter()
            .flat_map(|req| req.queries.iter())
            .flat_map(|query| query.authors.iter().cloned())
            .collect();
        assert_eq!(
            queried_authors,
            vec![alice.account_id_hex.clone()],
            "reconcile_block_lists must query only eligible active accounts"
        );
    }
    assert!(
        app.account_storage(&alice.label)
            .unwrap()
            .app_storage()
            .is_user_blocked(&remote_target)
            .unwrap(),
        "active account must still reconcile remote block list"
    );

    // Live mute-list ingestion must also skip every ineligible account without touching storage.
    for (account, keys) in &ineligible {
        app.ingest_block_list_event(mute_event(keys, &live_target, now + 1))
            .await
            .unwrap();
        assert!(
            !app.account_storage_path(&account.label).exists(),
            "ingest_block_list_event must not create session.sqlite for ineligible account {}",
            account.label
        );
    }

    // Active account still ingests live mute-list events.
    app.ingest_block_list_event(mute_event(&alice_keys, &live_target, now + 1))
        .await
        .unwrap();
    assert!(
        app.account_storage(&alice.label)
            .unwrap()
            .app_storage()
            .is_user_blocked(&live_target)
            .unwrap()
    );

    // Once generated setup reaches LocalReady, both reconcile and live ingest include it.
    home.set_account_setup_phase(
        &unfinished_generated.label,
        marmot_account::AccountSetupPhase::LocalReady,
    )
    .unwrap();
    fetcher.requests.lock().unwrap().clear();
    app.reconcile_block_lists().await;
    assert!(
        app.account_storage(&unfinished_generated.label)
            .unwrap()
            .app_storage()
            .is_user_blocked(&remote_target)
            .unwrap(),
        "LocalReady generated account must reconcile remote block list"
    );
    app.ingest_block_list_event(mute_event(
        &unfinished_generated_keys,
        &live_target,
        now + 2,
    ))
    .await
    .unwrap();
    assert!(
        app.account_storage(&unfinished_generated.label)
            .unwrap()
            .app_storage()
            .is_user_blocked(&live_target)
            .unwrap(),
        "LocalReady generated account must ingest live block-list events"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_in_after_startup_reconciles_previously_skipped_block_list() {
    let (_dir, app, _relay, fetcher, target) = fixture();
    let home = app.account_home();
    let alice = home.account("alice").unwrap();
    let keys = home.load_signing_keys(&alice.label).unwrap();
    let remote = EventBuilder::new(Kind::MuteList, "")
        .tags([Tag::parse(["p", &target]).unwrap()])
        .custom_created_at(NostrTimestamp::from_secs(crate::unix_now_seconds()))
        .finalize(&keys)
        .unwrap();
    fetcher
        .events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_nostr_event(&remote).unwrap());
    home.set_account_signed_out(&alice.label, true).unwrap();

    let runtime = app.runtime();
    runtime.start().await.unwrap();
    let _ = app
        .directory()
        .sync_worker()
        .request_rebuild_and_wait()
        .await;
    app.reconcile_block_lists().await;
    assert!(
        !app.account_storage_path(&alice.label).exists(),
        "startup sync must not create session.sqlite for signed-out account"
    );
    assert!(
        fetcher
            .requests
            .lock()
            .unwrap()
            .iter()
            .flat_map(|req| req.queries.iter())
            .all(|query| !query.authors.contains(&alice.account_id_hex)),
        "startup sync must not query signed-out account block list"
    );

    runtime.sign_in_account(&alice.label).await.unwrap();
    let mut subscription = runtime.subscribe_blocked_users(&alice.label).unwrap();
    if !subscription
        .snapshot
        .users
        .iter()
        .any(|user| user.public_key == target)
    {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(snapshot) = subscription.recv().await {
                if snapshot.users.iter().any(|user| user.public_key == target) {
                    return;
                }
            }
            panic!(
                "blocked-users subscription ended before reconciliation adopted remote mute list"
            );
        })
        .await
        .expect("signing in must trigger background block-list reconciliation");
    }
    assert!(runtime.is_user_blocked(&alice.label, &target).unwrap());
    drop(subscription);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_onboarding_completion_reconciles_remote_block_list() {
    use nostr::prelude::ToBech32;
    use transport_nostr::{
        DirectoryFetchOutcome, DirectoryFetchRequest, DirectoryInspectionError,
        DirectoryRelayEventRecord, DirectoryRelayFetcher,
    };
    use zeroize::Zeroizing;

    struct InspectableDirectoryFetcher(Arc<MemberResolutionDirectoryFetcher>);

    #[async_trait::async_trait]
    impl DirectoryRelayFetcher for InspectableDirectoryFetcher {
        async fn fetch_directory_events(
            &self,
            request: DirectoryFetchRequest,
        ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
            self.0.fetch_directory_events(request).await
        }

        async fn fetch_directory_events_with_completion(
            &self,
            request: DirectoryFetchRequest,
        ) -> Result<DirectoryFetchOutcome, String> {
            self.0.fetch_directory_events_with_completion(request).await
        }

        async fn inspect_directory_events(
            &self,
            request: DirectoryFetchRequest,
            _signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>>,
        ) -> Result<Vec<DirectoryRelayEventRecord>, DirectoryInspectionError> {
            self.0
                .fetch_directory_events(request)
                .await
                .map_err(|_| DirectoryInspectionError::TimedOut)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        None,
        relay.clone(),
        Arc::new(InspectableDirectoryFetcher(fetcher.clone())),
        false,
    );
    let keys = Keys::generate();
    let id = keys.public_key().to_hex();
    let target = Keys::generate().public_key().to_hex();
    let now = crate::unix_now_seconds();

    let signed = |kind: u16, tags: Vec<Vec<&str>>, content: &str| {
        let event = EventBuilder::new(Kind::from(kind), content)
            .tags(tags.into_iter().map(|tag| Tag::parse(tag).unwrap()))
            .custom_created_at(NostrTimestamp::from_secs(now))
            .finalize(&keys)
            .unwrap();
        NostrTransportEvent::from_nostr_event(&event).unwrap()
    };
    let remote_mute = signed(10000, vec![vec!["p", &target]], "");
    {
        let mut events = fetcher.events.lock().unwrap();
        events.push(signed(0, vec![], r#"{"name":"Onboarded"}"#));
        events.push(signed(3, vec![], ""));
        events.push(signed(10002, vec![vec!["r", "wss://relay.example"]], ""));
        events.push(signed(
            10050,
            vec![vec!["relay", "wss://relay.example"]],
            "",
        ));
        events.push(remote_mute.clone());
    }

    let runtime = app.runtime();
    runtime.start().await.unwrap();

    let options = crate::OnboardingOptions {
        default_relays: vec!["wss://relay.example".into()],
        inbox_relays: vec!["wss://relay.example".into()],
        discovery_relays: vec!["wss://relay.example".into()],
        pass_device_notice_when_none_found: true,
        selected_relays_only: true,
        ..Default::default()
    };
    let started = runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options,
        )
        .await
        .unwrap();
    assert!(!started.ready);
    assert!(!app.account_storage_path(&id).exists());

    // Even if directory sync rebuilds or delivers a live mute list while
    // onboarding is still incomplete, session.sqlite stays untouched.
    let _ = app
        .directory()
        .sync_worker()
        .request_rebuild_and_wait()
        .await;
    app.reconcile_block_lists().await;
    app.ingest_block_list_event(remote_mute).await.unwrap();
    assert!(!app.account_storage_path(&id).exists());

    let completed = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert!(
        completed.ready,
        "onboarding not ready: {:?}",
        completed.steps
    );

    let mut subscription = runtime.subscribe_blocked_users(&id).unwrap();
    if !subscription
        .snapshot
        .users
        .iter()
        .any(|user| user.public_key == target)
    {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(snapshot) = subscription.recv().await {
                if snapshot.users.iter().any(|user| user.public_key == target) {
                    return;
                }
            }
            panic!(
                "blocked-users subscription ended before reconciliation adopted remote mute list"
            );
        })
        .await
        .expect(
            "completing interactive onboarding must trigger background block-list reconciliation",
        );
    }
    assert!(runtime.is_user_blocked(&id, &target).unwrap());
    drop(subscription);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_list_fetch_paused_across_label_reuse_and_sign_out_protects_storage() {
    use tokio::sync::Notify;
    use transport_nostr::{
        DirectoryFetchOutcome, DirectoryFetchRequest, DirectoryRelayEventRecord,
        DirectoryRelayFetcher,
    };

    struct BlockingDirectoryFetcher {
        inner: Arc<MemberResolutionDirectoryFetcher>,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl DirectoryRelayFetcher for BlockingDirectoryFetcher {
        async fn fetch_directory_events(
            &self,
            request: DirectoryFetchRequest,
        ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
            self.inner.fetch_directory_events(request).await
        }

        async fn fetch_directory_events_with_completion(
            &self,
            request: DirectoryFetchRequest,
        ) -> Result<DirectoryFetchOutcome, String> {
            let released = self.release.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            self.entered.notify_one();
            released.await;
            self.inner
                .fetch_directory_events_with_completion(request)
                .await
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let inner_fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        None,
        relay,
        Arc::new(BlockingDirectoryFetcher {
            inner: inner_fetcher.clone(),
            entered: entered.clone(),
            release: release.clone(),
        }),
        false,
    );

    // 1. Foreground fetch paused while label is removed and reused for a new identity.
    let home = app.account_home();
    let original = home.create_account("alice").unwrap();
    let original_keys = home.load_signing_keys(&original.label).unwrap();
    let target = Keys::generate().public_key().to_hex();
    let remote = EventBuilder::new(Kind::MuteList, "")
        .tags([Tag::parse(["p", &target]).unwrap()])
        .custom_created_at(NostrTimestamp::from_secs(crate::unix_now_seconds()))
        .finalize(&original_keys)
        .unwrap();
    inner_fetcher
        .events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_nostr_event(&remote).unwrap());

    let app_for_fetch = app.clone();
    let original_account = original.clone();
    let fetch =
        tokio::spawn(async move { app_for_fetch.fetch_block_list(&original_account).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("foreground fetch should enter relay read");

    home.remove_account("alice").unwrap();
    let replacement = home.create_account("alice").unwrap();
    assert_ne!(replacement.account_id_hex, original.account_id_hex);
    release.notify_one();

    assert!(
        matches!(fetch.await.unwrap(), Err(AppError::BlockListUnavailable)),
        "foreground fetch must reject a label reused for another identity during the fetch"
    );
    assert!(
        !app.account_storage_path("alice").exists(),
        "rejected foreground fetch must not open or write the replacement account's storage"
    );
    assert!(
        !app.account_storage("alice")
            .unwrap()
            .app_storage()
            .is_user_blocked(&target)
            .unwrap(),
        "replacement account's block list must remain untouched"
    );
    home.remove_account("alice").unwrap();

    // 2. Background reconcile paused while account is signed out mid-fetch.
    let bob = home.create_account("bob").unwrap();
    let bob_keys = home.load_signing_keys(&bob.label).unwrap();
    let bob_remote = EventBuilder::new(Kind::MuteList, "")
        .tags([Tag::parse(["p", &target]).unwrap()])
        .custom_created_at(NostrTimestamp::from_secs(crate::unix_now_seconds()))
        .finalize(&bob_keys)
        .unwrap();
    inner_fetcher
        .events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_nostr_event(&bob_remote).unwrap());

    let app_for_reconcile = app.clone();
    let reconcile = tokio::spawn(async move { app_for_reconcile.reconcile_block_lists().await });
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("background reconcile should enter relay read");

    home.set_account_signed_out(&bob.label, true).unwrap();
    release.notify_one();
    reconcile.await.unwrap();
    assert!(
        !app.account_storage_path(&bob.label).exists(),
        "background reconcile must not create session.sqlite for an account signed out mid-fetch"
    );
}

//! Which relays setup and later account work contact when the account is
//! restricted to its selected relays (mdk#4671), observed at the relay
//! boundary: every directory read and publication records its destination.
use super::*;
use std::collections::BTreeSet;

fn public_indexers() -> Vec<TransportEndpoint> {
    crate::MarmotDeployment::white_noise().discovery_indexer_endpoints()
}

fn with_saved_indexers(mut options: OnboardingOptions) -> OnboardingOptions {
    options
        .discovery_relays
        .extend(public_indexers().into_iter().map(|e| e.0));
    options.discovery_relays.last_mut().unwrap().push('/');
    options
}

// Later account repairs include every cached bootstrap relay.
fn assert_bootstrap_relays(runtime: &MarmotAppRuntime, id: &str, expected: &[&str]) {
    let lists = runtime
        .accounts()
        .app
        .directory()
        .account_relay_list_status_for_account_id(id)
        .unwrap();
    let bootstrap: BTreeSet<_> = lists
        .bootstrap_relays
        .iter()
        .map(|r| canonical_relay(r))
        .collect();
    for relay in expected {
        assert!(bootstrap.contains(*relay));
    }
    assert!(
        public_indexers()
            .iter()
            .all(|indexer| !bootstrap.contains(&indexer.0))
    );
}

impl Network {
    fn contacted(&self) -> BTreeSet<String> {
        let published = self.published_endpoints.lock();
        self.read_endpoints
            .lock()
            .iter()
            .chain(published.iter().flatten())
            .cloned()
            .collect()
    }

    fn contacted_indexers(&self) -> Vec<String> {
        let contacted: BTreeSet<_> = self
            .contacted()
            .iter()
            .map(|r| canonical_relay(r))
            .collect();
        public_indexers()
            .into_iter()
            .map(|indexer| indexer.0)
            .filter(|indexer| contacted.contains(&canonical_relay(indexer)))
            .collect()
    }

    /// Kinds copied to public indexers, in order. A copy asks each indexer
    /// separately.
    fn indexer_publications(&self) -> Vec<u64> {
        let indexers = public_indexers();
        let mut copied = HashSet::new();
        self.attempts
            .lock()
            .iter()
            .zip(self.published_endpoints.lock().iter())
            .filter(|(_, route)| {
                route
                    .iter()
                    .any(|relay| indexers.iter().any(|indexer| indexer.0 == *relay))
            })
            .filter(|(event, _)| copied.insert(event.id.clone()))
            .map(|(event, _)| event.kind)
            .collect()
    }
}

/// Wait for every scheduled publication copy to finish.
async fn drain_copies(runtime: &MarmotAppRuntime) {
    let copies = std::mem::take(
        &mut runtime
            .accounts
            .app
            .inner
            .public_indexer_copy_tasks
            .lock()
            .unwrap()
            .by_account,
    );
    for copy in copies.into_values().flatten() {
        copy.await.unwrap();
    }
}

fn request(selected_relays_only: bool) -> AccountSetupRequest {
    AccountSetupRequest {
        discovery_relays: public_indexers(),
        selected_relays_only,
        ..generated_setup_request()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_contacts_public_indexers_only_when_unrestricted() {
    for restricted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let now = unix_now_seconds();
        // The account's inbox list exists only where a restricted lookup
        // does not ask.
        *network.events.lock() = auto_inbox_base_events(&keys, now);
        network.public_indexer_events.lock().push(signed(
            &keys,
            10050,
            vec![vec!["relay".into(), "wss://healthy.example".into()]],
            "",
            now,
        ));
        let first = runtime(dir.path(), network.clone());
        first
            .account_setup()
            .begin_with_keys(
                &keys,
                OnboardingOptions {
                    selected_relays_only: restricted,
                    ..auto_inbox_options()
                },
            )
            .await
            .unwrap();
        assert!(
            network.contacted_indexers().is_empty(),
            "nothing is asked before the host starts the checks"
        );
        first.shutdown_and_close().await.unwrap();

        // The checks run after a cold restart, from saved state alone.
        let reopened = runtime(dir.path(), network.clone());
        let setup = reopened.account_setup();
        let snapshot = setup.run_onboarding(&id).await.unwrap();
        let inbox = &snapshot.steps[OnboardingStep::InboxRelays.index()];
        let contacted = network.contacted();
        assert!(contacted.contains("wss://index.example"));
        assert!(contacted.contains("wss://declared.example"));
        if restricted {
            assert!(network.contacted_indexers().is_empty());
            // Absence on the selected relays never authorizes a publication,
            // though the host opted in to automatic creation.
            assert_eq!(inbox.status, OnboardingStatus::NeedsInput);
            assert!(network.attempts.lock().is_empty());

            setup
                .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
                .await
                .unwrap();
            // A new attempt that leaves the option at its default.
            setup.cancel_onboarding(&id).await.unwrap();
            setup
                .begin_with_keys(&keys, auto_inbox_options())
                .await
                .unwrap();
            setup.run_onboarding(&id).await.unwrap();
            assert!(network.contacted_indexers().is_empty());
            assert!(network.attempts.lock().is_empty());
        } else {
            assert_eq!(network.contacted_indexers().len(), public_indexers().len());
            assert_eq!(inbox.status, OnboardingStatus::Passed);
        }
        reopened.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricted_resume_filters_saved_indexers_from_lookups_and_repairs() {
    enum Restrict {
        OnResume,
        InSettings,
        AfterSignOut,
    }
    for when in [
        Restrict::OnResume,
        Restrict::InSettings,
        Restrict::AfterSignOut,
    ] {
        let (dir, first, network, keys, id) = fresh_identity();
        let setup = first.account_setup();
        let mut saved = auto_inbox_with_device_pass();
        // A list made up entirely of indexers must fall back to the saved defaults.
        let expected = if matches!(when, Restrict::InSettings) {
            saved.discovery_relays.clear();
            "wss://default.example"
        } else {
            "wss://index.example"
        };
        let saved = with_saved_indexers(saved);
        let original_discovery = saved.discovery_relays.clone();
        setup.begin_with_keys(&keys, saved).await.unwrap();
        if matches!(when, Restrict::AfterSignOut) {
            let now = unix_now_seconds();
            *network.events.lock() = auto_inbox_base_events(&keys, now);
            network.events.lock().push(signed(
                &keys,
                10050,
                vec![vec!["relay".into(), "wss://inbox.example".into()]],
                "",
                now,
            ));
            assert!(setup.run_onboarding(&id).await.unwrap().ready);
            first
                .accounts()
                .app
                .account_home()
                .set_account_signed_out(&id, true)
                .unwrap();
        }
        if matches!(when, Restrict::InSettings) {
            first
                .accounts()
                .app
                .set_account_selected_relays_only(&id, true)
                .unwrap();
        } else {
            setup
                .begin_with_keys(
                    &keys,
                    OnboardingOptions {
                        selected_relays_only: true,
                        ..options()
                    },
                )
                .await
                .unwrap();
        }
        first.shutdown_and_close().await.unwrap();

        let network = Arc::new(Network::default());
        *network.events.lock() = auto_inbox_base_events(&keys, unix_now_seconds());
        let reopened = runtime(dir.path(), network.clone());
        let setup = reopened.account_setup();
        let snapshot = setup.run_onboarding(&id).await.unwrap();
        assert_eq!(
            snapshot.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::NeedsInput
        );
        assert!(network.contacted().contains(expected));
        assert!(network.contacted().contains("wss://declared.example"));
        assert!(network.contacted_indexers().is_empty());
        assert_eq!(
            setup.persisted_checkpoint(&id).options.discovery_relays,
            original_discovery
        );
        assert_bootstrap_relays(&reopened, &id, &[expected]);
        let proposal = setup
            .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
            .await
            .unwrap();
        setup
            .approve_onboarding_repair(&id, proposal.revision)
            .await
            .unwrap();
        assert!(
            network
                .attempts
                .lock()
                .iter()
                .zip(network.published_endpoints.lock().iter())
                .any(|(event, route)| event.kind == 10050 && route.iter().any(|e| e == expected))
        );
        assert!(network.contacted_indexers().is_empty());
        let preview = reopened
            .accounts()
            .app
            .account_setup_destinations(Some(&id), vec![], vec![], false)
            .unwrap();
        assert!(preview.iter().all(|d| !d.public_indexer));
        reopened.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricted_resume_counts_fallback_relays_in_the_repair_preview() {
    let (_dir, runtime, network, keys, id) = fresh_identity();
    let setup = runtime.account_setup();
    let mut saved = options();
    saved.discovery_relays = public_indexers().into_iter().map(|e| e.0).collect();
    setup.begin_with_keys(&keys, saved).await.unwrap();
    // The declaration fills the dial cap. Indexers are exempt, but the
    // fallback default needs one more slot.
    let tags = (0..MAX_RELAYS)
        .map(|i| vec!["r".into(), format!("wss://relay-{i}.example")])
        .collect();
    let source = signed(&keys, 10002, tags, "", unix_now_seconds());
    seed_relay_repair(&runtime, &network, &id, &source);
    for restricted in [true, false] {
        runtime
            .accounts()
            .app
            .set_account_selected_relays_only(&id, restricted)
            .unwrap();
        let preview = setup
            .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
            .await
            .unwrap();
        assert_eq!(preview.proposal.unwrap().inconclusive, restricted);
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricted_resume_keeps_an_explicitly_chosen_indexer() {
    let (dir, first, _network, _keys, id) = fixture().await;
    let chosen = public_indexers().remove(0).0;
    first
        .account_setup()
        .set_onboarding_discovery_relays(&id, vec![chosen.clone()])
        .await
        .unwrap();
    first
        .accounts()
        .app
        .set_account_selected_relays_only(&id, true)
        .unwrap();
    first.shutdown_and_close().await.unwrap();

    let network = Arc::new(Network::default());
    let reopened = runtime(dir.path(), network.clone());
    let preview = reopened
        .accounts()
        .app
        .account_setup_destinations(Some(&id), vec![], vec![], false)
        .unwrap();
    assert!(
        preview
            .iter()
            .any(|d| d.endpoint == chosen && d.selected && d.public_indexer)
    );
    // Choosing the list already ran the first check. Ask again on restart.
    reopened
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Profile)
        .await
        .unwrap();
    assert_eq!(network.contacted_indexers(), [chosen]);
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricted_login_never_replaces_relay_lists_it_could_not_find() {
    for external in [false, true] {
        for (restricted, complete) in [(false, false), (true, false), (true, true)] {
            let dir = tempfile::tempdir().unwrap();
            let network = Arc::new(Network::default());
            network.complete_reads.store(complete, Ordering::SeqCst);
            let runtime = runtime(dir.path(), network.clone());
            let keys = nostr::prelude::Keys::generate();
            let now = unix_now_seconds();
            *network.public_indexer_events.lock() = vec![
                auto_inbox_relay_list(&keys, now),
                signed(
                    &keys,
                    10050,
                    vec![vec!["relay".into(), "wss://declared.example".into()]],
                    "",
                    now,
                ),
            ];
            let setup = request(restricted);
            let result = if external {
                let signer = BlockingSigner {
                    keys: keys.clone(),
                    block: Arc::new(AtomicBool::new(false)),
                    started: Arc::new(Notify::new()),
                };
                runtime
                    .login_external_signer(keys.public_key().to_hex(), signer, setup)
                    .await
            } else {
                runtime
                    .create_or_import_account(AccountSetupRequest {
                        import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
                        ..setup
                    })
                    .await
            };
            let relay_lists_published = network
                .attempts
                .lock()
                .iter()
                .any(|event| matches!(event.kind, 10002 | 10050));
            assert!(!relay_lists_published, "external {external}");
            if restricted {
                // Only a finished lookup may call the lists missing.
                let error = result.unwrap_err();
                assert_eq!(
                    matches!(error, AppError::MissingRelayLists(_)),
                    complete,
                    "external {external}: {error:?}"
                );
                assert!(network.contacted_indexers().is_empty());
                assert!(network.contacted().contains("wss://default.example"));
            } else {
                assert_eq!(
                    result.unwrap().relay_lists.nip65.relays,
                    vec!["wss://declared.example"]
                );
                assert!(!network.contacted_indexers().is_empty());
            }
            runtime.shutdown_and_close().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovering_an_incomplete_setup_keeps_the_restriction() {
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    network.complete_reads.store(true, Ordering::SeqCst);
    let runtime = runtime(dir.path(), network.clone());
    let nsec = nostr::prelude::Keys::generate()
        .secret_key()
        .to_bech32()
        .unwrap();
    let app = runtime.accounts().app.clone();
    let label = app
        .account_home()
        .import_nostr_account(&nsec)
        .unwrap()
        .label;
    crate::tests::account_database_from_an_older_build(&app, &label);
    app.ensure_strict_cutover_replacement_intent_before_session_open(&label)
        .unwrap();

    // Recovery deletes the account and imports it again. The restriction is
    // saved while recovery waits to do so.
    let transaction = app.onboarding_transaction(&label);
    let gate = transaction.lock().await;
    let recovery = runtime.recover_incomplete_account_setup(
        AccountSetupRequest {
            import_nsec: Some(Zeroizing::new(nsec)),
            ..request(false)
        },
        true,
    );
    tokio::pin!(recovery);
    assert!(futures::poll!(recovery.as_mut()).is_pending());
    app.set_account_selected_relays_only(&label, true).unwrap();
    drop(gate);
    let error = recovery.await.unwrap_err();
    assert!(matches!(error, AppError::MissingRelayLists(_)), "{error:?}");
    assert!(network.contacted().contains("wss://default.example"));
    assert!(network.contacted_indexers().is_empty());
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reactivation_by_public_key_keeps_published_relay_lists() {
    // Signing back in names relays to use when lists are missing. Existing
    // lists win, whether or not the account is restricted (mdk#4867).
    for restricted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = runtime(dir.path(), network.clone());
        let created = runtime.create_identity(request(restricted)).await.unwrap();
        let id = created.account.account_id_hex;
        let home = runtime.accounts().app.account_home();
        home.set_account_signed_out(&id, true).unwrap();
        drain_copies(&runtime).await;
        network.attempts.lock().clear();
        network.published_endpoints.lock().clear();

        let result = runtime
            .login(
                id,
                AccountSetupRequest {
                    default_relays: vec![TransportEndpoint("wss://other.example".into())],
                    bootstrap_relays: vec![TransportEndpoint("wss://other.example".into())],
                    publish_initial_key_package: false,
                    ..request(false)
                },
            )
            .await
            .unwrap();
        assert_eq!(
            result.relay_lists.nip65.relays,
            vec!["wss://default.example"]
        );
        assert!(!result.account.signed_out);
        assert!(
            network
                .attempts
                .lock()
                .iter()
                .all(|event| !matches!(event.kind, 10002 | 10050))
        );
        if restricted {
            assert!(network.contacted_indexers().is_empty());
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generated_identity_stays_off_indexers_until_the_host_widens_it() {
    let (dir, first, network, secrets) = generated_setup_fixture();
    let local = first
        .create_generated_account_local_ready(
            request(true),
            false,
            None,
            GeneratedIdentity::ResumeOrCreate,
        )
        .await
        .unwrap();
    let id = local.account.account_id_hex;
    first.shutdown_and_close().await.unwrap();

    // Setup publishes for the first time after a cold restart.
    let runtime = generated_setup_runtime(dir.path(), network.clone(), secrets);
    runtime.resume_generated_account_setup().await.unwrap();
    timeout(
        Duration::from_secs(30),
        runtime.setup.join_generated_setup_tasks_for_test(),
    )
    .await
    .unwrap();
    assert_eq!(
        runtime.account_setup_readiness(&id).unwrap(),
        AccountSetupReadiness::NetworkReady
    );
    let edit = || {
        runtime.publish_user_profile_using_account_relays_and_indexers(
            &id,
            UserProfileMetadata::default(),
            public_indexers(),
        )
    };
    edit().await.unwrap();
    drain_copies(&runtime).await;
    assert!(network.contacted().contains("wss://default.example"));
    assert!(network.contacted_indexers().is_empty());

    let app = &runtime.accounts().app;
    app.set_account_selected_relays_only(&id, false).unwrap();
    edit().await.unwrap();
    drain_copies(&runtime).await;
    assert_eq!(network.indexer_publications(), vec![0]);
    runtime.shutdown_and_close().await.unwrap();
}

// One thread, so the copy stays queued until this test awaits.
#[tokio::test(flavor = "current_thread")]
async fn restricting_an_account_stops_an_indexer_copy_still_queued() {
    for restricted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let app = &runtime.accounts().app;
        let account = app
            .account_home()
            .import_nostr_account_idempotent(&keys.secret_key().to_bech32().unwrap())
            .unwrap()
            .account()
            .clone();
        app.spawn_public_indexer_copy(
            crate::PublicIndexerCopy::new(
                network.clone(),
                MemberId::new(keys.public_key().to_bytes().to_vec()),
                vec![signed(&keys, 0, vec![], "{}", unix_now_seconds())],
                public_indexers(),
            )
            .unwrap(),
        );
        app.set_account_selected_relays_only(&account.label, restricted)
            .unwrap();
        drain_copies(&runtime).await;
        let expected: &[u64] = if restricted { &[] } else { &[0] };
        assert_eq!(network.indexer_publications(), expected);
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricting_an_account_during_the_inbox_lookup_prevents_automatic_creation() {
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, unix_now_seconds());
    let setup = runtime.account_setup();
    setup
        .begin_with_keys(&keys, auto_inbox_options())
        .await
        .unwrap();
    *network.during_inbox_lookup.lock() = Some(Box::new({
        let app = runtime.accounts().app.clone();
        let id = id.clone();
        move || app.set_account_selected_relays_only(&id, true).unwrap()
    }));
    let snapshot = setup.run_onboarding(&id).await.unwrap();
    assert!(network.during_inbox_lookup.lock().is_none());
    assert_eq!(
        snapshot.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricting_an_account_before_the_first_send_prevents_automatic_creation() {
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = Arc::new(runtime(dir.path(), network.clone()));
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, unix_now_seconds());
    let setup = runtime.account_setup();
    setup
        .begin_with_keys(&keys, auto_inbox_options())
        .await
        .unwrap();
    let hold = OnboardingTestHold::new();
    *setup
        .state
        .onboarding_test_holds
        .auto_inbox_send
        .lock()
        .unwrap() = Some(hold.clone());
    let task = spawn_onboarding(&runtime, &id);
    hold.wait_until_entered().await;
    runtime
        .accounts()
        .app
        .set_account_selected_relays_only(&id, true)
        .unwrap();
    hold.release.notify_one();
    let snapshot = task.await.unwrap().unwrap();
    assert_eq!(
        snapshot.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert!(network.attempts.lock().is_empty());
    assert!(setup.persisted_checkpoint(&id).auto_inbox.is_none());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_inbox_publications_keep_implicit_indexers_out_of_bootstrap_relays() {
    for automatic in [false, true] {
        let (_dir, runtime, network, keys, id) = fresh_identity();
        *network.events.lock() = auto_inbox_base_events(&keys, unix_now_seconds());
        let setup = runtime.account_setup();
        let mut saved = with_saved_indexers(options());
        saved.create_missing_inbox_list = automatic;
        setup.begin_with_keys(&keys, saved).await.unwrap();
        setup.run_onboarding(&id).await.unwrap();
        if !automatic {
            let proposal = setup
                .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
                .await
                .unwrap();
            setup
                .approve_onboarding_repair(&id, proposal.revision)
                .await
                .unwrap();
        }
        // All targets acknowledged the unrestricted publication, including
        // the indexers. Only the operational relays belong in later routes.
        assert_eq!(network.indexer_publications(), [10050]);
        runtime
            .accounts()
            .app
            .set_account_selected_relays_only(&id, true)
            .unwrap();
        assert_bootstrap_relays(
            &runtime,
            &id,
            &[
                "wss://index.example",
                "wss://default.example",
                "wss://declared.example",
            ],
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricted_resume_retries_the_same_inbox_event_only_on_permitted_targets() {
    let (dir, first, network, keys, id) = fresh_identity();
    *network.events.lock() = auto_inbox_base_events(&keys, unix_now_seconds());
    network.zero_acks.store(true, Ordering::SeqCst);
    let saved = with_saved_indexers(auto_inbox_options());
    let setup = first.account_setup();
    setup.begin_with_keys(&keys, saved).await.unwrap();
    setup.run_onboarding(&id).await.unwrap();
    assert_eq!(network.indexer_publications(), [10050]);
    let original = network.attempts.lock()[0].clone();
    first
        .accounts()
        .app
        .set_account_selected_relays_only(&id, true)
        .unwrap();
    first.shutdown_and_close().await.unwrap();

    let network = Arc::new(Network::default());
    let reopened = runtime(dir.path(), network.clone());
    let preview = reopened
        .accounts()
        .app
        .account_setup_destinations(Some(&id), vec![], vec![], false)
        .unwrap();
    assert!(preview.iter().all(|d| !d.public_indexer));
    reopened.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(network.attempts.lock().as_slice(), [original]);
    assert!(network.contacted_indexers().is_empty());
    let published = network.published_endpoints.lock()[0].clone();
    for relay in [
        "wss://index.example",
        "wss://declared.example",
        "wss://default.example",
    ] {
        assert!(published.iter().any(|target| target == relay));
    }
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restricting_an_account_retires_an_automatic_inbox_list_no_relay_received() {
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, unix_now_seconds());
    block_all_publications(&network, "wss://default.example", "blocked: policy");
    let setup = runtime.account_setup();
    setup
        .begin_with_keys(&keys, auto_inbox_options())
        .await
        .unwrap();
    setup.run_onboarding(&id).await.unwrap();
    let refused = network.attempts.lock().len();
    assert!(refused > 0, "the automatic list was tried and refused");

    let app = &runtime.accounts().app;
    app.set_account_selected_relays_only(&id, true).unwrap();
    network.publish_failures.lock().clear();
    let snapshot = setup
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        snapshot.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert_eq!(network.attempts.lock().len(), refused);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_destinations_include_the_choices_an_unfinished_setup_saved() {
    let (_dir, runtime, _network, _secrets) = generated_setup_fixture();
    let generated = runtime
        .create_generated_account_local_ready(
            request(true),
            false,
            None,
            GeneratedIdentity::ResumeOrCreate,
        )
        .await
        .unwrap()
        .account
        .account_id_hex;
    let keys = nostr::prelude::Keys::generate();
    let imported = keys.public_key().to_hex();
    runtime
        .account_setup()
        .begin_with_keys(
            &keys,
            OnboardingOptions {
                selected_relays_only: true,
                ..auto_inbox_options()
            },
        )
        .await
        .unwrap();
    let app = &runtime.accounts().app;
    let new = TransportEndpoint("wss://new.example".into());
    for (id, saved) in [
        (&generated, vec!["wss://default.example"]),
        (
            &imported,
            vec!["wss://default.example", "wss://index.example"],
        ),
    ] {
        let destinations = app
            .account_setup_destinations(Some(id), vec![new.clone()], vec![], false)
            .unwrap()
            .into_iter()
            .map(|destination| destination.endpoint)
            .collect::<Vec<_>>();
        assert_eq!(destinations, [vec!["wss://new.example"], saved].concat());
    }

    // Setup saved an indexer the deployment no longer lists. Only an
    // unrestricted resume would still publish there.
    let old = "wss://old-indexer.example";
    let mut context: serde_json::Value = serde_json::from_slice(
        &app.account_home()
            .account_setup_context(&generated)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    context["discovery_relays"] = serde_json::json!([old]);
    app.account_home()
        .set_account_setup_context(&generated, &serde_json::to_vec(&context).unwrap())
        .unwrap();
    for restricted in [true, false] {
        app.set_account_selected_relays_only(&generated, restricted)
            .unwrap();
        let previewed = app
            .account_setup_destinations(Some(&generated), vec![], vec![], false)
            .unwrap()
            .into_iter()
            .find(|destination| destination.endpoint == old);
        assert_eq!(
            previewed.map(|destination| destination.public_indexer),
            (!restricted).then_some(true)
        );
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_destinations_include_the_relays_of_a_pending_repair() {
    let (_directory, runtime, _network, _keys, id) = fixture().await;
    missing_relays(&runtime, &id).await;
    let repair = "wss://repair.example";
    runtime
        .account_setup()
        .propose_onboarding_relays(
            &id,
            OnboardingStep::Relays,
            Some((vec![repair.into()], vec![repair.into()])),
        )
        .await
        .unwrap();
    let destination = runtime
        .accounts()
        .app
        .account_setup_destinations(Some(&id), vec![], vec![], true)
        .unwrap()
        .into_iter()
        .find(|destination| destination.endpoint == repair);
    assert!(destination.is_some_and(|destination| destination.declared));
    runtime.shutdown_and_close().await.unwrap();
}

#[test]
fn setup_destinations_name_every_reason_to_contact_a_relay() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://default.example");
    let indexers = public_indexers();
    let endpoint = |url: &str| TransportEndpoint(url.into());
    let destinations = |selected_relays_only| {
        app.account_setup_destinations(
            None,
            vec![endpoint("wss://own.example"), indexers[0].clone()],
            vec![
                endpoint("wss://OWN.example/"),
                endpoint("wss://lookup.example"),
                TransportEndpoint(retired_relay_fixture_endpoint()),
            ],
            selected_relays_only,
        )
        .unwrap()
        .into_iter()
        .map(|d| (d.endpoint, d.declared, d.selected, d.public_indexer))
        .collect::<Vec<_>>()
    };
    let chosen = vec![
        ("wss://own.example".to_owned(), true, true, false),
        (indexers[0].0.clone(), true, false, true),
        ("wss://lookup.example".to_owned(), false, true, false),
    ];
    assert_eq!(destinations(true), chosen);
    let additional = indexers[1..]
        .iter()
        .map(|indexer| (indexer.0.clone(), false, false, true));
    assert_eq!(
        destinations(false),
        chosen.into_iter().chain(additional).collect::<Vec<_>>()
    );
}

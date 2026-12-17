#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use super::*;
use async_trait::async_trait;
use cgka_traits::{MemberId, TransportAdapterError};
use nostr::prelude::{FinalizeEvent, ToBech32};
use parking_lot::Mutex as FixtureMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use transport_nostr::{DirectoryFetchRequest, DirectoryRelayFetcher};
use transport_nostr_adapter::{NostrPublishOutcome, NostrRelayClient, NostrSubscription};

impl AccountSetup<'_> {
    async fn check_onboarding_step(
        &self,
        c: &OnboardingCheckpoint,
        step: OnboardingStep,
    ) -> (
        OnboardingStatus,
        Vec<OnboardingFinding>,
        Option<NostrTransportEvent>,
    ) {
        let mut checkpoint = c.clone();
        match self
            .check_onboarding_step_outcome(&mut checkpoint, step)
            .await
            .unwrap()
        {
            StepCheckOutcome::Checked {
                status,
                findings,
                event,
            } => (status, findings, event),
            StepCheckOutcome::CreateMissingInbox(_) => {
                panic!("check_onboarding_step test helper expects Checked")
            }
        }
    }
}

#[derive(Default)]
struct Network {
    events: FixtureMutex<Vec<NostrTransportEvent>>,
    index_events: FixtureMutex<Vec<NostrTransportEvent>>,
    public_indexer_events: FixtureMutex<Vec<NostrTransportEvent>>,
    endpoint_events: FixtureMutex<HashMap<String, Vec<NostrTransportEvent>>>,
    attempts: FixtureMutex<Vec<NostrTransportEvent>>,
    published_endpoints: FixtureMutex<Vec<Vec<String>>>,
    fail_reads: AtomicBool,
    return_off_filter_events: AtomicBool,
    fail_index_only: AtomicBool,
    inspection_errors: FixtureMutex<HashMap<String, transport_nostr::DirectoryInspectionError>>,
    scripted_inspection_errors:
        FixtureMutex<HashMap<String, Vec<Option<transport_nostr::DirectoryInspectionError>>>>,
    kind_inspection_errors:
        FixtureMutex<HashMap<(u64, String), transport_nostr::DirectoryInspectionError>>,
    inspected_endpoints: FixtureMutex<Vec<String>>,
    inspection_signers: FixtureMutex<Vec<(u64, bool)>>,
    inbox_authentication:
        FixtureMutex<HashMap<String, Result<(), transport_nostr::DirectoryInspectionError>>>,
    block_inbox_route_check: AtomicBool,
    inbox_route_checking: Notify,
    publish_failures: FixtureMutex<HashMap<String, cgka_traits::TransportEndpointFailure>>,
    zero_acks: AtomicBool,
    /// Refuse every KeyPackage publish while set.
    fail_key_package_publish: AtomicBool,
    block_publish: AtomicBool,
    publishing: Notify,
    release_publish: Notify,
    /// Publishes waiting on `release_publish` whose caller is still waiting
    /// for them. A cancelled caller drops its publish and leaves this count.
    held_publishes: Arc<std::sync::atomic::AtomicUsize>,
    /// What its relays send the plane: an EOSE for each accepted REQ on each
    /// relay.
    messages: Arc<transport_nostr::test_support::ScriptedRelayMessages>,
}
#[async_trait]
impl DirectoryRelayFetcher for Network {
    async fn fetch_directory_events(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        assert!(
            transport_nostr::RelaySafetyPolicy::default()
                .classify_endpoints(request.endpoints.iter().map(|e| e.0.clone()).collect())
                .iter()
                .all(|e| e.policy == RelayEndpointPolicy::Allowed)
        );
        if self.fail_reads.load(Ordering::SeqCst)
            || request
                .endpoints
                .iter()
                .any(|e| e.0.starts_with("wss://relay.customtld"))
            || (self.fail_index_only.load(Ordering::SeqCst)
                && request
                    .endpoints
                    .iter()
                    .any(|e| e.0.contains("index.example")))
        {
            return Err("timeout".into());
        }
        let mut events = self.events.lock().clone();
        if request
            .endpoints
            .iter()
            .any(|e| e.0.contains("index.example"))
        {
            events.extend(self.index_events.lock().iter().cloned());
        }
        if crate::MarmotDeployment::white_noise()
            .discovery_indexer_endpoints()
            .iter()
            .any(|indexer| request.endpoints.contains(indexer))
        {
            events.extend(self.public_indexer_events.lock().iter().cloned());
        }
        {
            let per_endpoint = self.endpoint_events.lock();
            for endpoint in &request.endpoints {
                for (needle, matched) in per_endpoint.iter() {
                    if endpoint.0.contains(needle) {
                        events.extend(matched.iter().cloned());
                    }
                }
            }
        }
        Ok(events
            .iter()
            .filter(|event| {
                if self.return_off_filter_events.load(Ordering::SeqCst) {
                    return true;
                }
                request
                    .queries
                    .iter()
                    .any(|q| q.kind == event.kind && q.authors.contains(&event.pubkey))
            })
            .cloned()
            .map(|event| DirectoryRelayEventRecord {
                endpoints: request.endpoints.clone(),
                event,
            })
            .collect())
    }
    async fn inspect_directory_events(
        &self,
        request: DirectoryFetchRequest,
        signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>>,
    ) -> Result<Vec<DirectoryRelayEventRecord>, transport_nostr::DirectoryInspectionError> {
        let kind = request.queries[0].kind;
        self.inspection_signers
            .lock()
            .push((kind, signer.is_some()));
        if kind == 1059 && self.block_inbox_route_check.load(Ordering::SeqCst) {
            self.inbox_route_checking.notify_waiters();
            std::future::pending::<()>().await;
        }
        self.inspected_endpoints
            .lock()
            .extend(request.endpoints.iter().map(|endpoint| endpoint.0.clone()));
        if let Some(next) = request.endpoints.iter().find_map(|endpoint| {
            let mut scripted = self.scripted_inspection_errors.lock();
            scripted.iter_mut().find_map(|(needle, queue)| {
                (endpoint.0.contains(needle) && !queue.is_empty()).then(|| queue.remove(0))
            })
        }) {
            if let Some(error) = next {
                return Err(error);
            }
            return self
                .fetch_directory_events(request)
                .await
                .map_err(|_| transport_nostr::DirectoryInspectionError::TimedOut);
        }
        if let Some(error) = request.endpoints.iter().find_map(|endpoint| {
            let by_kind =
                self.kind_inspection_errors
                    .lock()
                    .iter()
                    .find_map(|((kind, needle), error)| {
                        (request.queries.iter().any(|query| query.kind == *kind)
                            && endpoint.0.contains(needle))
                        .then(|| error.clone())
                    });
            by_kind.or_else(|| {
                self.inspection_errors
                    .lock()
                    .iter()
                    .find_map(|(needle, error)| endpoint.0.contains(needle).then(|| error.clone()))
            })
        }) {
            return Err(error);
        }
        if kind == 1059
            && let Some(authenticated) = self
                .inbox_authentication
                .lock()
                .get(&relay_key(&request.endpoints[0].0))
                .cloned()
        {
            return if signer.is_some() {
                authenticated.map(|()| Vec::new())
            } else {
                Err(transport_nostr::DirectoryInspectionError::AuthenticationRequired)
            };
        }
        self.fetch_directory_events(request)
            .await
            .map_err(|_| transport_nostr::DirectoryInspectionError::TimedOut)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_older_checkpoint_restores_retry_hints_and_conservative_package_validity() {
    let (directory, first, network, _keys, id) = fixture().await;
    let manager = first.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    let legacy_finding: OnboardingFinding = serde_json::from_value(serde_json::json!({
        "issue": "TimedOut", "endpoint": "wss://index.example"
    }))
    .unwrap();
    assert_eq!(legacy_finding.context, OnboardingFindingContext::Unknown);
    assert_eq!(legacy_finding.purpose, OnboardingCheckPurpose::Unknown);
    assert_eq!(legacy_finding.outcome, OnboardingCheckOutcome::Unknown);
    assert_eq!(
        legacy_finding.declared_capability,
        OnboardingRelayCapability::None
    );
    assert!(legacy_finding.actions.is_empty());
    assert_eq!(legacy_finding.observed_revision, None);
    c.set(
        OnboardingStep::Profile,
        OnboardingStatus::Passed,
        vec![legacy_finding],
    );
    c.set(OnboardingStep::Follows, OnboardingStatus::Skipped, vec![]);
    c.set(
        OnboardingStep::SingleDevice,
        OnboardingStatus::NeedsInput,
        vec![
            finding(OnboardingIssue::MultiDeviceUnsupported),
            finding(OnboardingIssue::OtherInstallationPossible),
        ],
    );
    c.snapshot.single_device_notice = Some(OnboardingSingleDeviceNotice {
        discovery: OnboardingDeviceDiscovery::OtherInstallationPossible,
        other_packages: vec![OnboardingDevicePackage {
            slot_id: "foreign".into(),
            key_package_ref_hex: Some("ref".into()),
            event_id_hex: "event".into(),
            published_at: 1,
            expires_at: Some(2),
            usable: true,
            client: Some("Example Chat".into()),
        }],
        discovery_complete: true,
        acknowledged_at: None,
    });
    let revision = c.snapshot.revision;
    let recovery_epoch = c.snapshot.recovery_epoch.clone();
    let mut old = serde_json::to_value(&c).unwrap();
    let legacy = old["snapshot"]["steps"][0]["findings"][0]
        .as_object_mut()
        .unwrap();
    for field in [
        "context",
        "purpose",
        "outcome",
        "declared_capability",
        "actions",
        "observed_revision",
    ] {
        legacy.remove(field);
    }
    for index in 0..2 {
        old["snapshot"]["steps"][index]["actions"] = serde_json::json!([]);
    }
    let legacy_package = old["snapshot"]["single_device_notice"]["other_packages"][0]
        .as_object_mut()
        .unwrap();
    legacy_package.remove("usable");
    legacy_package.remove("client");
    let retained_bytes = serde_json::to_vec(&old).unwrap();
    manager
        .app
        .account_home()
        .set_account_onboarding(&id, &retained_bytes)
        .unwrap();
    first.shutdown_and_close().await.unwrap();
    let reopened = runtime(directory.path(), network);
    let manager = reopened.accounts();
    let snapshot = manager
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(
        manager
            .app
            .account_home()
            .account_onboarding(&id)
            .unwrap()
            .unwrap(),
        retained_bytes,
        "projecting the old notice does not rewrite retained evidence"
    );
    assert_eq!(snapshot.revision, revision);
    assert_eq!(snapshot.recovery_epoch, recovery_epoch);
    assert!(!snapshot.ready);
    let device_step = &snapshot.steps[OnboardingStep::SingleDevice.index()];
    assert_eq!(device_step.status, OnboardingStatus::NeedsInput);
    assert!(
        device_step
            .actions
            .contains(&OnboardingAction::ContinueAnyway)
    );
    assert!(
        device_step
            .actions
            .contains(&OnboardingAction::CancelOnboarding)
    );
    assert_eq!(
        device_step
            .findings
            .iter()
            .map(|finding| finding.issue)
            .collect::<Vec<_>>(),
        vec![OnboardingIssue::OtherInstallationPossible],
        "legacy projection retires only the obsolete capability claim"
    );
    let notice = snapshot.single_device_notice.as_ref().unwrap();
    assert_eq!(
        notice.discovery,
        OnboardingDeviceDiscovery::OtherInstallationPossible
    );
    assert!(notice.discovery_complete);
    assert_eq!(notice.acknowledged_at, None);
    assert_eq!(notice.other_packages[0].slot_id, "foreign");
    let legacy = &snapshot.steps[0].findings[0];
    assert_eq!(legacy.issue, OnboardingIssue::TimedOut);
    assert_eq!(legacy.context, OnboardingFindingContext::Unknown);
    assert_eq!(legacy.purpose, OnboardingCheckPurpose::Unknown);
    assert_eq!(legacy.outcome, OnboardingCheckOutcome::Unknown);
    assert_eq!(legacy.declared_capability, OnboardingRelayCapability::None);
    assert!(legacy.actions.is_empty());
    assert_eq!(legacy.observed_revision, None);
    let legacy_package = &snapshot.single_device_notice.unwrap().other_packages[0];
    assert!(!legacy_package.usable);
    assert_eq!(legacy_package.client, None);
    for step in &snapshot.steps[..2] {
        assert!(step.actions.contains(&OnboardingAction::Retry));
    }
    let retried = manager
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Profile)
        .await
        .unwrap();
    assert_eq!(
        retried.steps[OnboardingStep::Follows.index()].status,
        OnboardingStatus::Skipped
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_device_ignores_unusable_owned_slots_but_preserves_foreign_evidence() {
    let (_directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    manager
        .app
        .account_storage(&id)
        .unwrap()
        .put_key_package_lifecycle(
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            &cgka_traits::KeyPackageLifecycleState::slot_only("owned-slot".into()),
        )
        .unwrap();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for published_at in [
        unix_now_seconds(),
        unix_now_seconds() + FUTURE_CLOCK_SKEW + 1,
    ] {
        *network.events.lock() = vec![signed(
            &keys,
            30443,
            vec![vec!["d".into(), "owned-slot".into()]],
            "malformed",
            published_at,
        )];
        manager
            .account_setup()
            .check_onboarding_single_device(&mut c)
            .await
            .unwrap();
        let notice = c.snapshot.single_device_notice.as_ref().unwrap();
        assert_eq!(notice.discovery, OnboardingDeviceDiscovery::NoneFound);
        assert!(notice.discovery_complete && notice.other_packages.is_empty());
        network.events.lock().push(signed(
            &keys,
            30443,
            vec![
                vec!["d".into(), "foreign-slot".into()],
                // NIP-89 shape: label, then handler address and relay hint.
                vec![
                    "client".into(),
                    " Example\u{202E}\n  Chat ".into(),
                    "31990:handler:example".into(),
                    "wss://relay.example".into(),
                ],
            ],
            "malformed",
            published_at,
        ));
        manager
            .account_setup()
            .check_onboarding_single_device(&mut c)
            .await
            .unwrap();
        let notice = c.snapshot.single_device_notice.as_ref().unwrap();
        assert_eq!(
            notice.discovery,
            OnboardingDeviceDiscovery::OtherInstallationPossible
        );
        assert_eq!(notice.other_packages.len(), 1);
        assert!(!notice.other_packages[0].usable);
        assert_eq!(
            notice.other_packages[0].client.as_deref(),
            Some("Example Chat"),
            "only the sanitized label, never the handler address"
        );
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_legacy_setup_admission_does_not_mutate_account() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(directory.path(), network);
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_bech32().unwrap();
    let account = runtime
        .accounts()
        .app
        .account_home()
        .import_nostr_account_idempotent(&secret)
        .unwrap()
        .account()
        .clone();
    assert!(
        runtime
            .account_setup()
            .begin_onboarding(Zeroizing::new(secret), options())
            .await
            .is_err()
    );
    assert_eq!(runtime.accounts().resolve(&account.label).unwrap(), account);
    assert!(
        runtime
            .account_setup()
            .onboarding_snapshot(&account.label)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime
            .accounts()
            .app
            .account_home()
            .account_setup_state(&account.label)
            .unwrap()
            .unwrap()
            .kind,
        AccountSetupKind::ImportedIdentity
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_legacy_import_rejects_before_reactivating_the_identity() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let home = runtime.accounts().app.account_home();
    let before = home.set_account_signed_out(&id, true).unwrap();
    let checkpoint = home.account_onboarding(&id).unwrap();
    let result = runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
            ..AccountSetupRequest::default()
        })
        .await;
    assert!(matches!(result, Err(AppError::OnboardingRequired)));
    assert_eq!(home.account(&id).unwrap(), before);
    assert_eq!(home.account_onboarding(&id).unwrap(), checkpoint);
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_external_signer_adoption_keeps_the_owner_account() {
    for tracked in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let runtime = runtime(dir.path(), Arc::new(Network::default()));
        let manager = runtime.accounts();
        let home = manager.app.account_home();
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let before = tracked.then(|| home.add_public_account(&id).unwrap());
        let signer = BlockingSigner {
            keys,
            block: Arc::new(AtomicBool::new(false)),
            started: Arc::new(Notify::new()),
        };

        // Without a competing writer, the failed login owns the rollback.
        assert!(matches!(
            runtime
                .login_external_signer(&id, signer.clone(), AccountSetupRequest::default())
                .await,
            Err(AppError::MissingDefaultRelays)
        ));
        assert_eq!(home.account(&id).ok(), before);

        // A separate account-home write wins after the next login's lookup.
        let writer = home.clone();
        let account_id = id.clone();
        *manager.shared.after_external_setup_lookup.lock().unwrap() = Some(Box::new(move || {
            let account = writer.add_external_signer_account(&account_id).unwrap();
            writer
                .begin_account_setup_with(
                    &account,
                    false,
                    AccountSetupKind::ExternalSigner,
                    AccountSetupPhase::LocalStateCreated,
                )
                .unwrap();
        }));

        assert!(matches!(
            runtime
                .login_external_signer(&id, signer, AccountSetupRequest::default())
                .await,
            Err(AppError::MissingDefaultRelays)
        ));
        runtime.shutdown_and_close().await.unwrap();

        let reopened = AccountHome::open(dir.path());
        assert!(reopened.account(&id).unwrap().external_signing);
        let setup = reopened.account_setup_state(&id).unwrap().unwrap();
        assert_eq!(setup.account_id_hex, id);
        assert_eq!(setup.kind, AccountSetupKind::ExternalSigner);
        assert_eq!(setup.phase, AccountSetupPhase::LocalStateCreated);
    }
}

/// An account its device group unlinked comes back only through a wipe and
/// a new link (D67). Importing its key, logging in, an external-signer login
/// and both onboarding starts refuse it as unlinked, before anything else:
/// before the logins' onboarding check, and before the onboarding starts
/// reset a finished checkpoint. Nothing is written or sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlinked_account_is_refused_every_way_back_in() {
    fn unlinked<T>(result: Result<T, AppError>) -> bool {
        matches!(
            result,
            Err(AppError::AccountHome(AccountHomeError::AccountUnlinked(_)))
        )
    }
    let (_dir, runtime, network, keys, id) = fixture().await;
    let home = runtime.accounts().app.account_home();
    let before = home.mark_account_unlinked(&id).unwrap();
    let setup = home.account_setup_state(&id).unwrap();
    let checkpoint = home.account_onboarding(&id).unwrap();
    let attempts = network.attempts.lock().len();
    let nsec = || Zeroizing::new(keys.secret_key().to_bech32().unwrap());
    let signer = || BlockingSigner {
        keys: keys.clone(),
        block: Arc::new(AtomicBool::new(false)),
        started: Arc::new(Notify::new()),
    };

    assert!(unlinked(
        runtime
            .create_or_import_account(AccountSetupRequest {
                import_nsec: Some(nsec()),
                ..AccountSetupRequest::default()
            })
            .await
    ));
    assert!(unlinked(
        runtime
            .login(
                keys.public_key().to_bech32().unwrap(),
                AccountSetupRequest::default()
            )
            .await
    ));
    assert!(unlinked(
        runtime
            .login_external_signer(id.clone(), signer(), AccountSetupRequest::default())
            .await
    ));
    assert_eq!(home.account_onboarding(&id).unwrap(), checkpoint);

    let manager = runtime.accounts();
    let mut finished = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    finished.snapshot.ready = true;
    manager
        .account_setup()
        .save_onboarding(&mut finished)
        .unwrap();
    let checkpoint = home.account_onboarding(&id).unwrap();
    assert!(unlinked(
        manager
            .account_setup()
            .begin_onboarding(nsec(), options())
            .await
    ));
    assert!(unlinked(
        manager
            .account_setup()
            .begin_external_signer_onboarding(id.clone(), signer(), options())
            .await
    ));

    assert_eq!(home.account(&id).unwrap(), before);
    assert_eq!(home.account_setup_state(&id).unwrap(), setup);
    assert_eq!(home.account_onboarding(&id).unwrap(), checkpoint);
    assert_eq!(network.attempts.lock().len(), attempts);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_retry_preserves_declined_steps_and_invalidates_device_evidence() {
    let (_directory, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let pending = manager
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    let now = tokio::time::Instant::now();
    manager
        .startup_retries
        .lock()
        .unwrap()
        .fail(id.clone(), now);
    assert!(
        manager
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::Follows)
            .await
            .is_err()
    );
    assert_eq!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .unwrap(),
        pending
    );
    assert!(!manager.startup_retries.lock().unwrap().allows(&id, now));
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(OnboardingStep::Profile, OnboardingStatus::Passed, vec![]);
    c.set(OnboardingStep::Follows, OnboardingStatus::Skipped, vec![]);
    c.set(
        OnboardingStep::SingleDevice,
        OnboardingStatus::Passed,
        vec![finding(OnboardingIssue::OtherInstallationPossible)],
    );
    c.single_device_acknowledged = true;
    c.snapshot.single_device_notice = Some(OnboardingSingleDeviceNotice {
        discovery: OnboardingDeviceDiscovery::OtherInstallationPossible,
        other_packages: vec![],
        discovery_complete: false,
        acknowledged_at: Some(1),
    });
    manager.account_setup().save_onboarding(&mut c).unwrap();
    let retried = manager
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Profile)
        .await
        .unwrap();
    assert!(manager.startup_retries.lock().unwrap().allows(&id, now));
    assert_eq!(
        retried.steps[OnboardingStep::Follows.index()].status,
        OnboardingStatus::Skipped
    );
    assert_eq!(
        retried.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::Pending
    );
    assert!(retried.single_device_notice.is_none());
    assert!(
        !manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .single_device_acknowledged
    );
    // Changing sources invalidates even an already acknowledged notice.
    manager.account_setup().save_onboarding(&mut c).unwrap();
    manager
        .startup_retries
        .lock()
        .unwrap()
        .fail(id.clone(), now);
    let changed = manager
        .account_setup()
        .set_onboarding_discovery_relays(&id, vec!["wss://alternate.example".into()])
        .await
        .unwrap();
    assert!(manager.startup_retries.lock().unwrap().allows(&id, now));
    assert!(changed.single_device_notice.is_none());
    assert_eq!(
        changed.steps[OnboardingStep::Follows.index()].status,
        OnboardingStatus::Skipped
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_partial_discovery_and_off_filter_noise_have_distinct_results() {
    let (_directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.options
        .discovery_relays
        .push("wss://healthy.example".into());
    network
        .events
        .lock()
        .push(signed(&keys, 0, vec![], "{}", unix_now_seconds()));
    network.fail_index_only.store(true, Ordering::SeqCst);
    let (status, findings, _) = manager
        .account_setup()
        .check_onboarding_step(&c, OnboardingStep::Profile)
        .await;
    assert_eq!(status, OnboardingStatus::Passed);
    assert!(
        findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::DiscoveryIncomplete)
    );
    network.fail_index_only.store(false, Ordering::SeqCst);
    network.events.lock().clear();
    network.events.lock().push(signed(
        &nostr::prelude::Keys::generate(),
        30443,
        vec![vec!["d".into(), "foreign-author".into()]],
        "noise",
        unix_now_seconds(),
    ));
    network
        .return_off_filter_events
        .store(true, Ordering::SeqCst);
    manager
        .account_setup()
        .check_onboarding_single_device(&mut c)
        .await
        .unwrap();
    assert_eq!(
        c.snapshot.single_device_notice.unwrap().discovery,
        OnboardingDeviceDiscovery::NoneFound
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_health_relay_declarations_pass_without_rewriting_signed_metadata() {
    let (_directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for (step, kind, tags, expected_issue) in [
        (
            OnboardingStep::Relays,
            10002,
            vec![
                vec!["r".into(), "wss://healthy.example".into()],
                vec!["r".into(), "wss://relay.nostr.band".into()],
            ],
            OnboardingIssue::RetiredRelay,
        ),
        (
            OnboardingStep::InboxRelays,
            10050,
            vec![
                vec!["relay".into(), "wss://healthy.example".into()],
                vec!["relay".into(), "wss://relay.nostr.band".into()],
            ],
            OnboardingIssue::RetiredRelay,
        ),
        (
            OnboardingStep::Relays,
            10002,
            vec![
                vec!["r".into(), "wss://healthy.example".into()],
                vec!["r".into(), "wss://127.0.0.1".into()],
            ],
            OnboardingIssue::UnsafeRelay,
        ),
    ] {
        let declaration = signed(&keys, kind, tags, "unchanged", unix_now_seconds());
        *network.events.lock() = vec![declaration.clone()];
        let (status, findings, observed) = manager
            .account_setup()
            .check_onboarding_step(&c, step)
            .await;
        assert_eq!(status, OnboardingStatus::Passed, "step {step:?}");
        assert!(findings.iter().any(|finding| {
            finding.issue == expected_issue
                && finding.context == OnboardingFindingContext::PublishedDeclaration
                && finding.purpose == OnboardingCheckPurpose::DeclarationValidation
                && finding.outcome == OnboardingCheckOutcome::Failure
        }));
        assert!(!findings.iter().any(|finding| {
            finding.issue == expected_issue
                && finding.context == OnboardingFindingContext::DeclaredRoute
        }));
        assert_eq!(observed, Some(declaration));
        assert!(network.attempts.lock().is_empty());
        assert!(
            network
                .inspected_endpoints
                .lock()
                .iter()
                .all(|endpoint| !endpoint.contains("relay.nostr.band")
                    && !endpoint.contains("127.0.0.1"))
        );
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_health_relay_steps_advance_the_checkpoint_without_publication() {
    let (_directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(OnboardingStep::Profile, OnboardingStatus::Passed, vec![]);
    c.set(OnboardingStep::Follows, OnboardingStatus::Passed, vec![]);
    manager.account_setup().save_onboarding(&mut c).unwrap();
    *network.events.lock() = vec![
        signed(
            &keys,
            10002,
            vec![
                vec!["r".into(), "wss://healthy.example".into()],
                vec!["r".into(), "wss://relay.nostr.band".into()],
            ],
            "",
            unix_now_seconds(),
        ),
        signed(
            &keys,
            10050,
            vec![
                vec!["relay".into(), "wss://healthy.example".into()],
                vec!["relay".into(), "wss://relay.nostr.band".into()],
            ],
            "",
            unix_now_seconds(),
        ),
    ];
    let snapshot = manager.account_setup().run_onboarding(&id).await.unwrap();
    for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
        let state = &snapshot.steps[step.index()];
        assert_eq!(state.status, OnboardingStatus::Passed);
        assert!(
            state
                .findings
                .iter()
                .any(|finding| finding.issue == OnboardingIssue::RetiredRelay)
        );
    }
    assert_eq!(
        snapshot.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert!(network.attempts.lock().is_empty());
    assert!(
        network
            .inspected_endpoints
            .lock()
            .iter()
            .all(|endpoint| !endpoint.contains("relay.nostr.band"))
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_endpoint_failures_are_warnings_when_another_declared_route_completes() {
    use transport_nostr::DirectoryInspectionError;

    let (_directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    *network.events.lock() = vec![signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://healthy.example".into()],
            vec!["r".into(), "wss://degraded.example".into()],
        ],
        "",
        unix_now_seconds(),
    )];
    for (error, issue) in [
        (
            DirectoryInspectionError::TimedOut,
            OnboardingIssue::TimedOut,
        ),
        (
            DirectoryInspectionError::AuthenticationRequired,
            OnboardingIssue::AuthenticationRequired,
        ),
        (
            DirectoryInspectionError::PaymentRequired,
            OnboardingIssue::PaymentRequired,
        ),
        (
            DirectoryInspectionError::Restricted,
            OnboardingIssue::AccessRestricted,
        ),
        (
            DirectoryInspectionError::Unreachable,
            OnboardingIssue::Unreachable,
        ),
    ] {
        network
            .inspection_errors
            .lock()
            .insert("degraded.example".into(), error.clone());
        let (status, findings, _) = manager
            .account_setup()
            .check_onboarding_step(&c, OnboardingStep::Relays)
            .await;
        assert_eq!(status, OnboardingStatus::Passed, "error {error:?}");
        assert!(findings.iter().any(|f| f.issue == issue));
        assert!(network.attempts.lock().is_empty());
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_completed_read_route_can_prove_inspection_when_the_declared_write_route_times_out() {
    use transport_nostr::DirectoryInspectionError;

    let (_directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    let declaration = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://read.example".into(), "read".into()],
            vec!["r".into(), "wss://write.example".into(), "write".into()],
        ],
        "unchanged",
        unix_now_seconds(),
    );
    *network.events.lock() = vec![declaration.clone()];
    network
        .inspection_errors
        .lock()
        .insert("write.example".into(), DirectoryInspectionError::TimedOut);

    let (status, findings, observed) = manager
        .account_setup()
        .check_onboarding_step(&c, OnboardingStep::Relays)
        .await;
    assert_eq!(status, OnboardingStatus::Passed);
    let timed_out = findings
        .iter()
        .find(|finding| finding.issue == OnboardingIssue::TimedOut)
        .unwrap();
    assert_eq!(timed_out.context, OnboardingFindingContext::DeclaredRoute);
    assert_eq!(timed_out.purpose, OnboardingCheckPurpose::DirectoryQuery);
    assert_eq!(timed_out.outcome, OnboardingCheckOutcome::Unknown);
    assert_eq!(
        timed_out.declared_capability,
        OnboardingRelayCapability::Write
    );
    let completed = findings
        .iter()
        .find(|finding| finding.issue == OnboardingIssue::InspectionCompleted)
        .unwrap();
    assert_eq!(completed.context, OnboardingFindingContext::DeclaredRoute);
    assert_eq!(completed.purpose, OnboardingCheckPurpose::DirectoryQuery);
    assert_eq!(completed.outcome, OnboardingCheckOutcome::Success);
    assert_eq!(
        completed.declared_capability,
        OnboardingRelayCapability::Read
    );
    assert_eq!(completed.endpoint.as_deref(), Some("wss://read.example"));
    assert!(completed.actions.is_empty());
    assert!(!findings.iter().any(|finding| {
        finding.purpose == OnboardingCheckPurpose::EventPublication
            && finding.outcome == OnboardingCheckOutcome::Success
    }));
    assert_eq!(observed, Some(declaration));
    assert!(network.attempts.lock().is_empty());
    network.inspection_errors.lock().remove("write.example");
    let (status, recovered, _) = manager
        .account_setup()
        .check_onboarding_step(&c, OnboardingStep::Relays)
        .await;
    assert_eq!(status, OnboardingStatus::Passed);
    assert!(recovered.iter().any(|finding| {
        finding.issue == OnboardingIssue::InspectionCompleted
            && finding.endpoint == timed_out.endpoint
            && finding.declared_capability == OnboardingRelayCapability::Write
    }));
    assert!(
        network
            .inspected_endpoints
            .lock()
            .iter()
            .any(|endpoint| endpoint.contains("read.example"))
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contextual_timeout_roles() {
    use transport_nostr::DirectoryInspectionError;

    for (declared, failed, discovery_timeout, route_timeout) in [
        ("wss://write.example", "index.example", true, false),
        ("wss://write.example", "write.example", false, true),
        ("wss://index.example", "index.example", true, true),
    ] {
        let (_directory, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let mut checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        checkpoint.set(OnboardingStep::Profile, OnboardingStatus::Skipped, vec![]);
        checkpoint.set(OnboardingStep::Follows, OnboardingStatus::Skipped, vec![]);
        manager
            .account_setup()
            .save_onboarding(&mut checkpoint)
            .unwrap();
        *network.events.lock() = vec![signed(
            &keys,
            10002,
            vec![
                vec!["r".into(), "wss://read.example".into(), "read".into()],
                vec!["r".into(), declared.into(), "write".into()],
            ],
            "unchanged",
            unix_now_seconds(),
        )];
        network
            .inspection_errors
            .lock()
            .insert(failed.into(), DirectoryInspectionError::TimedOut);
        let snapshot = manager.account_setup().run_onboarding(&id).await.unwrap();
        let state = &snapshot.steps[OnboardingStep::Relays.index()];
        assert_eq!(state.status, OnboardingStatus::Passed);
        assert!(!snapshot.ready);
        let timeouts: Vec<_> = state
            .findings
            .iter()
            .filter(|finding| finding.issue == OnboardingIssue::TimedOut)
            .collect();
        assert_eq!(
            timeouts.len(),
            usize::from(discovery_timeout) + usize::from(route_timeout)
        );
        assert_eq!(
            timeouts.iter().any(|finding| {
                finding.context == OnboardingFindingContext::RecordDiscovery
                    && finding.purpose == OnboardingCheckPurpose::RecordLookup
                    && finding.declared_capability == OnboardingRelayCapability::None
            }),
            discovery_timeout
        );
        assert_eq!(
            timeouts.iter().any(|finding| {
                finding.context == OnboardingFindingContext::DeclaredRoute
                    && finding.purpose == OnboardingCheckPurpose::DirectoryQuery
                    && finding.declared_capability == OnboardingRelayCapability::Write
            }),
            route_timeout
        );
        for finding in &timeouts {
            assert_eq!(finding.outcome, OnboardingCheckOutcome::Unknown);
            assert!(finding.endpoint.as_ref().unwrap().contains(failed));
        }
        assert!(state.findings.iter().any(|finding| {
            finding.issue == OnboardingIssue::InspectionCompleted
                && finding.context == OnboardingFindingContext::DeclaredRoute
                && finding.purpose == OnboardingCheckPurpose::DirectoryQuery
                && finding.outcome == OnboardingCheckOutcome::Success
                && finding.declared_capability == OnboardingRelayCapability::Read
        }));
        for step in &snapshot.steps {
            for finding in &step.findings {
                assert!(
                    finding
                        .actions
                        .iter()
                        .all(|action| step.actions.contains(action))
                );
            }
        }
        for finding in &state.findings {
            assert!(!finding.actions.contains(&OnboardingAction::ApproveRepair));
            assert!(!finding.actions.contains(&OnboardingAction::EditRelays));
            assert!(
                !finding
                    .actions
                    .contains(&OnboardingAction::UseRecommendedRelays)
            );
        }
        assert!(!state.findings.iter().any(|finding| {
            finding.purpose == OnboardingCheckPurpose::EventPublication
                && finding.outcome == OnboardingCheckOutcome::Success
        }));
        let retried = manager
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::Relays)
            .await
            .unwrap();
        assert_eq!(
            retried.steps[OnboardingStep::Relays.index()].status,
            OnboardingStatus::Passed
        );
        assert!(!retried.ready);
        assert!(network.attempts.lock().is_empty());
        assert!(network.published_endpoints.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observations_survive_resume() {
    let (directory, first, network, keys, id) = fixture().await;
    let manager = first.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(OnboardingStep::Profile, OnboardingStatus::Skipped, vec![]);
    checkpoint.set(OnboardingStep::Follows, OnboardingStatus::Skipped, vec![]);
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    *network.events.lock() = vec![signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://healthy.example".into()]],
        "",
        unix_now_seconds(),
    )];
    let initial = manager.account_setup().run_onboarding(&id).await.unwrap();
    let evidence = initial.steps[OnboardingStep::Relays.index()].clone();
    assert!(!evidence.findings.is_empty());
    for finding in &evidence.findings {
        assert!(
            finding
                .observed_revision
                .is_some_and(|revision| revision <= initial.revision)
        );
    }
    let retried = manager
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert!(retried.revision > initial.revision);
    assert_eq!(retried.steps[OnboardingStep::Relays.index()], evidence);
    assert!(!retried.ready);
    first.shutdown_and_close().await.unwrap();
    let reopened = runtime(directory.path(), network.clone());
    let manager = reopened.accounts();
    let restored = manager
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(restored.steps[OnboardingStep::Relays.index()], evidence);
    let rechecked = manager
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let new_evidence = &rechecked.steps[OnboardingStep::Relays.index()];
    assert_eq!(new_evidence.status, OnboardingStatus::Passed);
    for finding in &new_evidence.findings {
        assert!(finding.observed_revision.is_some_and(|revision| {
            revision > restored.revision && revision <= rechecked.revision
        }));
    }
    assert!(!rechecked.ready);
    assert!(network.attempts.lock().is_empty());
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_directionality_and_inconclusive_checks_never_produce_false_readiness() {
    use transport_nostr::DirectoryInspectionError;

    let (_directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for (step, kind, tags, expected) in [
        (
            OnboardingStep::Relays,
            10002,
            vec![],
            OnboardingStatus::NeedsInput,
        ),
        (
            OnboardingStep::InboxRelays,
            10050,
            vec![],
            OnboardingStatus::NeedsInput,
        ),
        (
            OnboardingStep::Relays,
            10002,
            vec![vec![
                "r".into(),
                "wss://healthy.example".into(),
                "read".into(),
            ]],
            OnboardingStatus::NeedsInput,
        ),
        (
            OnboardingStep::Relays,
            10002,
            vec![vec![
                "r".into(),
                "wss://healthy.example".into(),
                "write".into(),
            ]],
            OnboardingStatus::NeedsInput,
        ),
        (
            OnboardingStep::Relays,
            10002,
            vec![vec!["r".into(), "wss://relay.nostr.band".into()]],
            OnboardingStatus::NeedsInput,
        ),
        (
            OnboardingStep::InboxRelays,
            10050,
            vec![vec!["relay".into(), "wss://relay.nostr.band".into()]],
            OnboardingStatus::NeedsInput,
        ),
        (
            OnboardingStep::Relays,
            10002,
            vec![vec![
                "r".into(),
                "wss://healthy.example".into(),
                "invalid".into(),
            ]],
            OnboardingStatus::NeedsInput,
        ),
    ] {
        *network.events.lock() = vec![signed(&keys, kind, tags, "", unix_now_seconds())];
        let (status, _, _) = manager
            .account_setup()
            .check_onboarding_step(&c, step)
            .await;
        assert_eq!(status, expected);
    }
    *network.events.lock() = vec![signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://healthy.example".into()]],
        "",
        unix_now_seconds(),
    )];
    network.inspection_errors.lock().insert(
        "healthy.example".into(),
        DirectoryInspectionError::Unreachable,
    );
    let (status, findings, _) = manager
        .account_setup()
        .check_onboarding_step(&c, OnboardingStep::Relays)
        .await;
    assert_eq!(status, OnboardingStatus::RetryableFailure);
    assert!(
        findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::NoUsableRoute)
    );
    assert!(network.attempts.lock().is_empty());
    *network.events.lock() = vec![signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://healthy.example".into()]],
        "",
        unix_now_seconds(),
    )];
    let (status, _, _) = manager
        .account_setup()
        .check_onboarding_step(&c, OnboardingStep::InboxRelays)
        .await;
    assert_eq!(status, OnboardingStatus::RetryableFailure);
    runtime.shutdown_and_close().await.unwrap();
}

#[test]
fn relay_status_keeps_the_inspection_cap_advisory_only_after_a_completed_check() {
    assert_eq!(
        evaluated_onboarding_status(
            &[finding(OnboardingIssue::Interrupted)],
            Some(OnboardingStatus::Passed),
        ),
        OnboardingStatus::RetryableFailure
    );
    assert_eq!(
        evaluated_onboarding_status(
            &[finding(OnboardingIssue::TooManyRelays)],
            Some(OnboardingStatus::Passed),
        ),
        OnboardingStatus::Passed
    );
    assert_eq!(
        evaluated_onboarding_status(
            &[finding(OnboardingIssue::TooManyRelays)],
            Some(OnboardingStatus::RetryableFailure),
        ),
        OnboardingStatus::RetryableFailure
    );
    assert_eq!(
        evaluated_onboarding_status(
            &[finding(OnboardingIssue::Malformed)],
            Some(OnboardingStatus::Passed),
        ),
        OnboardingStatus::NeedsInput
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_cancellation_retries_local_intent_and_allows_explicit_restart() {
    let (directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    // Simulate interruption after the cancellation intent, before sign-out.
    c.snapshot.cancellation_pending = true;
    manager.account_setup().save_onboarding(&mut c).unwrap();
    assert!(manager.account_setup().run_onboarding(&id).await.is_err());
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(manager.resolve(&id).unwrap().signed_out);
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(
        manager
            .setup_records()
            .require_onboarding_complete(&id)
            .is_ok()
    );
    assert!(
        manager
            .app
            .account_home()
            .cancelled_account_onboarding(&id)
            .unwrap()
            .is_some()
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
    let reopened = super::tests::runtime(directory.path(), network);
    let resumed = reopened
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    assert!(!resumed.cancellation_pending && !resumed.ready);
    assert!(!reopened.accounts().managed_accounts().unwrap()[0].running);
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_completed_checkpoint_does_not_hide_or_clear_later_setup() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in c.snapshot.steps.clone() {
        c.set(step.step, OnboardingStatus::Passed, vec![]);
    }
    manager.account_setup().save_onboarding(&mut c).unwrap();
    let account = manager.resolve(&id).unwrap();
    manager
        .app
        .account_home()
        .begin_account_setup_with(
            &account,
            false,
            AccountSetupKind::ImportedIdentity,
            AccountSetupPhase::KeyPackagePublicationStarted,
        )
        .unwrap();
    assert_eq!(
        runtime.account_setup_readiness(&id).unwrap(),
        AccountSetupReadiness::Publishing
    );
    for cleanup_pending in [false, true] {
        c.setup_cleanup_pending = cleanup_pending;
        manager.account_setup().save_onboarding(&mut c).unwrap();
        assert!(
            manager
                .account_setup()
                .begin_onboarding(
                    Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                    options(),
                )
                .await
                .is_err()
        );
        assert!(
            manager
                .account_setup()
                .run_onboarding(&id)
                .await
                .unwrap()
                .ready
        );
        assert_eq!(
            runtime.account_setup_readiness(&id).unwrap(),
            AccountSetupReadiness::Publishing
        );
    }
    assert_eq!(
        manager
            .app
            .account_home()
            .account_setup_state(&id)
            .unwrap()
            .unwrap()
            .phase,
        AccountSetupPhase::KeyPackagePublicationStarted
    );
    manager
        .app
        .account_home()
        .complete_account_setup(&id)
        .unwrap();
    crate::tests::account_database_from_an_older_build(&manager.app, &id);
    assert_eq!(
        runtime.account_setup_readiness(&id).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    runtime.shutdown_and_close().await.unwrap();
}
#[async_trait]
impl NostrRelayClient for Network {
    fn relay_notification_source(
        &self,
    ) -> Option<Arc<dyn transport_nostr_adapter::NostrRelayNotificationSource>> {
        Some(self.messages.clone())
    }
    async fn reply_sent_nothing(
        &self,
        _: Option<&MemberId>,
        _: &TransportEndpoint,
        subscription_id: &str,
    ) -> bool {
        self.messages.reply_sent_nothing(subscription_id)
    }
    async fn subscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        let id = subscription.subscription_id();
        for endpoint in subscription.endpoints() {
            self.messages.eose(endpoint, &id);
        }
        Ok(())
    }
    async fn unsubscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
        Ok(())
    }
    async fn unsubscribe_account(
        &self,
        _: &MemberId,
        _: &[NostrSubscription],
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }
    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        _: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        assert!(
            transport_nostr::RelaySafetyPolicy::default()
                .classify_endpoints(endpoints.iter().map(|e| e.0.clone()).collect())
                .iter()
                .all(|e| e.policy == RelayEndpointPolicy::Allowed)
        );
        self.attempts.lock().push(event.clone());
        if event.kind == transport_nostr_adapter::KIND_MARMOT_KEY_PACKAGE
            && self.fail_key_package_publish.load(Ordering::SeqCst)
        {
            return Err(TransportAdapterError::PublishEndpoints(
                cgka_traits::TransportPublishFailure::with_endpoint_failures(
                    "publish refused",
                    endpoints
                        .iter()
                        .map(|endpoint| cgka_traits::TransportEndpointFailure {
                            endpoint: endpoint.clone(),
                            reason: "send event timed out".into(),
                            kind: cgka_traits::TransportEndpointFailureKind::PossiblyExposed,
                            rejection_category: None,
                            size_class: None,
                            required_pow_difficulty: None,
                            pre_send: false,
                        })
                        .collect(),
                ),
            ));
        }
        self.published_endpoints.lock().push(
            endpoints
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect(),
        );
        if self.block_publish.load(Ordering::SeqCst) {
            struct Held(Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for Held {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            // Wait for the release before announcing the hold, so
            // `notify_waiters` always reaches it.
            let release = self.release_publish.notified();
            tokio::pin!(release);
            release.as_mut().enable();
            self.held_publishes.fetch_add(1, Ordering::SeqCst);
            let _held = Held(self.held_publishes.clone());
            self.publishing.notify_one();
            release.await;
        } else {
            self.publishing.notify_one();
        }
        let scripted_failures = self.publish_failures.lock().clone();
        if !scripted_failures.is_empty() {
            let mut accepted = Vec::new();
            let mut failed = Vec::new();
            for endpoint in endpoints {
                if let Some(failure) = scripted_failures.iter().find_map(|(needle, failure)| {
                    endpoint.0.contains(needle).then(|| {
                        let mut failure = failure.clone();
                        failure.endpoint = endpoint.clone();
                        failure
                    })
                }) {
                    failed.push(failure);
                } else {
                    accepted.push(endpoint.clone());
                }
            }
            if accepted.is_empty() {
                return Err(TransportAdapterError::PublishEndpoints(
                    cgka_traits::TransportPublishFailure::with_endpoint_failures(
                        "publish refused",
                        failed,
                    ),
                ));
            }
            self.events.lock().push(event.clone());
            let mut outcome = NostrPublishOutcome::accepted(accepted);
            outcome.failed = failed;
            return Ok(outcome);
        }
        if self.zero_acks.load(Ordering::SeqCst) {
            return Ok(NostrPublishOutcome::default());
        }
        self.events.lock().push(event.clone());
        Ok(NostrPublishOutcome::accepted(endpoints.iter().cloned()))
    }

    async fn publish_event_for_account(
        &self,
        _account_id: &MemberId,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        self.publish_event(endpoints, event, required_acks).await
    }
}
fn options() -> OnboardingOptions {
    OnboardingOptions {
        default_relays: vec!["wss://default.example".into()],
        discovery_relays: vec!["wss://index.example".into()],
        inbox_relays: Vec::new(),
        create_missing_inbox_list: false,
        pass_device_notice_when_none_found: false,
    }
}
fn runtime(path: &std::path::Path, network: Arc<Network>) -> MarmotAppRuntime {
    let mut app = MarmotApp::with_relay(path, "wss://default.example")
        .with_test_relay_client(network.clone());
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        Some(Duration::from_secs(120)),
        network.clone(),
        network,
        false,
    );
    MarmotAppRuntime::new(app)
}
async fn fixture() -> (
    tempfile::TempDir,
    MarmotAppRuntime,
    Arc<Network>,
    nostr::prelude::Keys,
    String,
) {
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    (dir, runtime, network, keys, id)
}
fn signed(
    keys: &nostr::prelude::Keys,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: &str,
    at: u64,
) -> NostrTransportEvent {
    let event = EventBuilder::new(Kind::from(kind), content)
        .tags(tags.into_iter().map(|t| Tag::parse(t).unwrap()))
        .custom_created_at(Timestamp::from(at))
        .finalize(keys)
        .unwrap();
    NostrTransportEvent::from_nostr_event(&event).unwrap()
}

fn retired_relay_fixture_endpoint() -> String {
    format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired-route rejection fixtures require a configured retired host")
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_retains_a_currently_allowed_damus_declaration() {
    let (_dir, runtime, _network, keys, _id) = fixture().await;
    let tags = vec![vec!["r".into(), "wss://relay.damus.io".into()]];
    let event = signed(&keys, 10002, tags.clone(), "opaque", unix_now_seconds() - 1);
    let (repair, _, _) = runtime.accounts().account_setup().minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&event),
        &["wss://public.example".into()],
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.before_tags[0].fields, tags[0]);
    assert_eq!(repair.after_tags[0].fields, tags[0]);
    assert!(
        repair
            .changes
            .iter()
            .all(|change| change.disposition == OnboardingRelayTagDisposition::Retained)
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_preserves_exact_custom_tags_and_removes_only_policy_rejected() {
    let (_dir, runtime, _network, keys, _id) = fixture().await;
    let before = vec![
        vec!["client".into(), "keep".into()],
        vec!["r".into(), "wss://read.example".into(), "read".into()],
        vec!["r".into(), "wss://read.example".into(), "read".into()],
        vec!["r".into(), "wss://write.example".into(), "write".into()],
        vec!["r".into(), retired_relay_fixture_endpoint()],
        vec!["x".into(), "opaque".into()],
    ];
    let event = signed(
        &keys,
        10002,
        before.clone(),
        "opaque content",
        unix_now_seconds() - 1,
    );
    let (repair, read, write) = runtime.accounts().account_setup().minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&event),
        &["wss://default.example".into()],
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::RemovalOnly);
    assert_eq!(repair.original_event_id.as_deref(), Some(event.id.as_str()));
    assert_eq!(repair.original_content, "opaque content");
    assert_eq!(repair.proposed_content, "opaque content");
    assert_eq!(
        repair
            .before_tags
            .iter()
            .map(|tag| tag.fields.clone())
            .collect::<Vec<_>>(),
        before
    );
    assert_eq!(repair.after_tags.len(), before.len() - 1);
    assert_eq!(repair.after_tags[0].fields, before[0]);
    assert_eq!(repair.after_tags[1].fields, before[1]);
    assert_eq!(repair.after_tags[2].fields, before[2]);
    assert_eq!(repair.after_tags[3].fields, before[3]);
    assert_eq!(repair.after_tags[4].fields, before[5]);
    assert_eq!(
        repair.changes[4].disposition,
        OnboardingRelayTagDisposition::Removed
    );
    assert_eq!(repair.changes[4].before_index, Some(4));
    assert_eq!(repair.changes[4].after_index, None);
    assert_eq!(read, vec!["wss://read.example"]);
    assert_eq!(write, vec!["wss://write.example"]);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_retains_unsafe_routes_while_removing_retired_route() {
    let (_dir, runtime, _network, keys, _id) = fixture().await;
    let tags = vec![
        vec!["r".into(), "wss://hidden.onion".into(), "read".into()],
        vec!["r".into(), "ws://192.168.1.10".into(), "write".into()],
        vec!["r".into(), retired_relay_fixture_endpoint()],
    ];
    let event = signed(&keys, 10002, tags.clone(), "opaque", unix_now_seconds() - 1);
    let (repair, _, _) = runtime.accounts().account_setup().minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&event),
        &["wss://public.example".into()],
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::RemovalAndAdditive);
    assert_eq!(repair.after_tags[0].fields, tags[0]);
    assert_eq!(repair.after_tags[1].fields, tags[1]);
    assert_eq!(
        repair.changes[0].disposition,
        OnboardingRelayTagDisposition::Retained
    );
    assert_eq!(
        repair.changes[1].disposition,
        OnboardingRelayTagDisposition::Retained
    );
    assert_eq!(
        repair.changes[2].disposition,
        OnboardingRelayTagDisposition::Removed
    );
    assert_eq!(
        repair.after_tags[2].fields,
        vec!["r", "wss://public.example"]
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_matches_default_by_normalized_relay_key() {
    let (_dir, runtime, _network, keys, _id) = fixture().await;
    let event = signed(
        &keys,
        10002,
        vec![vec![
            "r".into(),
            "wss://custom.example/".into(),
            "read".into(),
        ]],
        "",
        unix_now_seconds() - 1,
    );
    let (repair, _, _) = runtime.accounts().account_setup().minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&event),
        &["wss://other.example".into(), "wss://custom.example".into()],
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::Additive);
    assert_eq!(
        repair.after_tags[1].fields,
        vec!["r", "wss://custom.example/", "write"]
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_adds_only_missing_role_and_preserves_unmarked_duplicates() {
    let (_dir, runtime, _network, keys, _id) = fixture().await;
    let read_only = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://custom.example".into(), "read".into()],
            vec!["client".into(), "v1".into()],
        ],
        "",
        unix_now_seconds() - 1,
    );
    let (repair, read, write) = runtime.accounts().account_setup().minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&read_only),
        &["wss://custom.example".into()],
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::Additive);
    assert_eq!(repair.after_tags[0].fields, read_only.tags[0]);
    assert_eq!(repair.after_tags[1].fields, read_only.tags[1]);
    assert_eq!(
        repair.after_tags[2].fields,
        vec!["r", "wss://custom.example", "write"]
    );
    assert_eq!(repair.changes[2].restores, OnboardingRelayCapability::Write);
    assert_eq!(read, vec!["wss://custom.example"]);
    assert_eq!(write, vec!["wss://custom.example"]);
    let unmarked = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://custom.example".into()],
            vec!["r".into(), "wss://custom.example".into()],
        ],
        "preserve",
        unix_now_seconds() - 1,
    );
    let (repair, _, _) = runtime.accounts().account_setup().minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&unmarked),
        &["wss://default.example".into()],
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::ManualReview);
    assert_eq!(repair.before_tags, repair.after_tags);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_falls_back_to_unapprovable_manual_review() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let future_dated = signed(
        &keys,
        10002,
        vec![vec![
            "r".into(),
            "wss://custom.example".into(),
            "read".into(),
        ]],
        "opaque",
        unix_now_seconds() + FUTURE_CLOCK_SKEW + 60,
    );
    let (repair, _, _) = runtime.accounts().account_setup().minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&future_dated),
        &["wss://default.example".into()],
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::ManualReview);
    assert_eq!(repair.before_tags, repair.after_tags);
    assert!(
        repair
            .changes
            .iter()
            .all(|change| change.disposition == OnboardingRelayTagDisposition::Retained)
    );
    let mut checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    checkpoint.records[OnboardingStep::Relays.index()] = Some(future_dated);
    checkpoint.append_relays = true;
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let snapshot = runtime
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    assert_eq!(
        snapshot
            .proposal
            .as_ref()
            .unwrap()
            .relay_repair
            .as_ref()
            .unwrap()
            .mode,
        OnboardingRelayRepairMode::ManualReview
    );
    assert!(
        !snapshot.steps[OnboardingStep::Relays.index()]
            .actions
            .contains(&OnboardingAction::ApproveRepair)
    );
    assert!(
        runtime
            .account_setup()
            .approve_onboarding_repair(&id, snapshot.revision)
            .await
            .is_err()
    );
    assert!(
        !runtime
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .approved
    );
    assert!(
        !runtime
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .append_relays
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inspection_failures_never_select_allowed_endpoints_for_removal() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://custom.example".into()]],
        "",
        unix_now_seconds() - 1,
    );
    let mut checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(
        OnboardingStep::Relays,
        OnboardingStatus::NeedsInput,
        vec![
            finding(OnboardingIssue::TimedOut),
            finding(OnboardingIssue::AuthenticationRequired),
            finding(OnboardingIssue::PaymentRequired),
            finding(OnboardingIssue::AccessRestricted),
            finding(OnboardingIssue::Unreachable),
        ],
    );
    checkpoint.records[OnboardingStep::Relays.index()] = Some(source.clone());
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let snapshot = runtime
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let repair = snapshot.proposal.unwrap().relay_repair.unwrap();
    assert_eq!(repair.mode, OnboardingRelayRepairMode::ManualReview);
    assert_eq!(repair.before_tags, repair.after_tags);
    assert_eq!(repair.after_tags[0].fields, source.tags[0]);
    assert!(
        repair
            .changes
            .iter()
            .all(|change| change.disposition != OnboardingRelayTagDisposition::Removed)
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_case_additive_repair() {
    for marker in ["READ", "rEaD"] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let source = signed(
            &keys,
            10002,
            vec![
                vec![
                    "r".into(),
                    "wss://custom.example".into(),
                    marker.into(),
                    "extension".into(),
                ],
                vec!["client".into(), "keep".into()],
            ],
            "opaque content",
            unix_now_seconds() - 1,
        );
        *network.events.lock() = vec![source.clone()];
        let mut checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        let (status, findings, record) = manager
            .account_setup()
            .check_onboarding_step(&checkpoint, OnboardingStep::Relays)
            .await;
        assert_eq!(status, OnboardingStatus::NeedsInput);
        checkpoint.set(OnboardingStep::Relays, status, findings);
        checkpoint.records[OnboardingStep::Relays.index()] = record;
        manager
            .account_setup()
            .save_onboarding(&mut checkpoint)
            .unwrap();

        let preview = manager
            .account_setup()
            .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
            .await
            .unwrap();
        let repair = preview
            .proposal
            .as_ref()
            .unwrap()
            .relay_repair
            .as_ref()
            .unwrap();
        assert_eq!(repair.mode, OnboardingRelayRepairMode::Additive);
        assert_eq!(repair.before_tags[0].role, OnboardingRelayTagRole::Read);
        let mut expected = source.tags.clone();
        expected.push(vec![
            "r".into(),
            checkpoint.options.defaults_for(OnboardingStep::Relays)[0].clone(),
            "write".into(),
        ]);
        assert_eq!(
            repair
                .after_tags
                .iter()
                .map(|tag| tag.fields.clone())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            repair.changes.last().unwrap().restores,
            OnboardingRelayCapability::Write
        );
        assert_eq!(repair.proposed_content, source.content);
        assert!(network.attempts.lock().is_empty());

        network.zero_acks.store(true, Ordering::SeqCst);
        manager
            .account_setup()
            .approve_onboarding_repair(&id, preview.revision)
            .await
            .unwrap();
        let published = network.attempts.lock()[0].clone();
        assert_eq!(published.tags, expected);
        assert_eq!(published.content, source.content);
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passed_relay_step_with_retired_finding_offers_consent_gated_removal_only_repair() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let source = signed(
        &keys,
        10002,
        vec![
            vec!["client".into(), "keep".into()],
            vec!["r".into(), "wss://custom.example".into(), "READ".into()],
            vec!["r".into(), "wss://custom.example".into(), "WrItE".into()],
            vec!["r".into(), retired_relay_fixture_endpoint()],
        ],
        "opaque content",
        unix_now_seconds() - 1,
    );
    *network.events.lock() = vec![source.clone()];
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    let (status, findings, record) = manager
        .account_setup()
        .check_onboarding_step(&checkpoint, OnboardingStep::Relays)
        .await;
    assert_eq!(status, OnboardingStatus::Passed);
    assert!(
        findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::RetiredRelay)
    );
    checkpoint.set(OnboardingStep::Relays, status, findings);
    checkpoint.records[OnboardingStep::Relays.index()] = record;
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let saved = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(!saved.approved);
    assert_eq!(
        saved.snapshot.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::Passed
    );
    assert!(
        saved.snapshot.steps[OnboardingStep::Relays.index()]
            .findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::RetiredRelay)
    );

    let preview = manager
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let repair = preview
        .proposal
        .as_ref()
        .unwrap()
        .relay_repair
        .as_ref()
        .unwrap();
    assert_eq!(repair.mode, OnboardingRelayRepairMode::RemovalOnly);
    assert_eq!(repair.before_tags[1].role, OnboardingRelayTagRole::Read);
    assert_eq!(repair.before_tags[2].role, OnboardingRelayTagRole::Write);
    assert_eq!(
        repair.original_event_id.as_deref(),
        Some(source.id.as_str())
    );
    assert_eq!(repair.proposed_content, source.content);
    assert_eq!(
        repair
            .after_tags
            .iter()
            .map(|t| &t.fields)
            .collect::<Vec<_>>(),
        vec![&source.tags[0], &source.tags[1], &source.tags[2]]
    );
    assert_eq!(
        repair.changes[3].removal_reason,
        OnboardingRelayRemovalReason::Retired
    );
    // A preview saved before removal reasons existed still approves after
    // an upgrade (mdk#3449).
    let mut legacy = serde_json::to_value(
        manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    for change in legacy["snapshot"]["proposal"]["relay_repair"]["changes"]
        .as_array_mut()
        .unwrap()
    {
        assert!(
            change
                .as_object_mut()
                .unwrap()
                .remove("removal_reason")
                .is_some()
        );
    }
    manager
        .app
        .account_home()
        .set_account_onboarding(&id, &serde_json::to_vec(&legacy).unwrap())
        .unwrap();
    assert!(
        preview.steps[OnboardingStep::Relays.index()]
            .actions
            .contains(&OnboardingAction::ApproveRepair)
    );
    assert!(network.attempts.lock().is_empty());
    assert!(
        manager
            .account_setup()
            .approve_onboarding_repair(&id, preview.revision - 1)
            .await
            .is_err()
    );
    assert!(network.attempts.lock().is_empty());
    network.zero_acks.store(true, Ordering::SeqCst);
    let failed_publication = manager
        .account_setup()
        .approve_onboarding_repair(&id, preview.revision)
        .await
        .unwrap();
    // Approved cleanup with zero ACKs is pending, never a ready checkpoint
    // subject to the unsigned completed-account reset path.
    assert!(!failed_publication.ready);
    let published = network.attempts.lock()[0].clone();
    assert_eq!(
        published.tags,
        vec![
            source.tags[0].clone(),
            source.tags[1].clone(),
            source.tags[2].clone()
        ]
    );
    assert_eq!(published.content, source.content);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_removal_only_cleanup_preserves_readiness() {
    cancel_removal_only_cleanup(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_relay_preview_preserves_another_steps_pending_proposal() {
    let (_directory, runtime, network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(
        OnboardingStep::Follows,
        OnboardingStatus::NeedsInput,
        vec![],
    );
    checkpoint.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let original = manager
        .account_setup()
        .propose_onboarding_follows(&id, vec![])
        .await
        .unwrap();
    assert!(
        manager
            .account_setup()
            .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
            .await
            .is_err()
    );
    let after = manager
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(after.proposal, original.proposal);
    assert_eq!(after.revision, original.revision);
    assert_eq!(after.steps, original.steps);
    assert!(network.attempts.lock().is_empty());
    let canceled = manager
        .account_setup()
        .cancel_onboarding_repair(&id)
        .await
        .unwrap();
    assert_eq!(
        canceled.steps[OnboardingStep::Follows.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert!(canceled.proposal.is_none());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_required_relay_repair_remains_pending() {
    let (_directory, runtime, network, _keys, id) = fixture().await;
    missing_relays(&runtime, &id).await;
    let manager = runtime.accounts();
    let before = manager
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(
        before.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::NeedsInput
    );
    manager
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    let canceled = manager
        .account_setup()
        .cancel_onboarding_repair(&id)
        .await
        .unwrap();
    assert!(canceled.proposal.is_none());
    assert!(!canceled.ready);
    let step = &canceled.steps[OnboardingStep::Relays.index()];
    let original = &before.steps[OnboardingStep::Relays.index()];
    assert_eq!(step.status, OnboardingStatus::NeedsInput);
    assert_eq!(step.findings, original.findings);
    assert_eq!(step.actions, original.actions);
    assert!(
        manager
            .setup_records()
            .require_onboarding_complete(&id)
            .is_err()
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsigned_cleanup_is_cleared_on_signed_out_reimport() {
    for restart in [false, true] {
        let (directory, first, network, keys, id) = fixture().await;
        let source = signed(
            &keys,
            10002,
            vec![
                vec!["r".into(), "wss://custom.example".into()],
                vec!["r".into(), retired_relay_fixture_endpoint()],
            ],
            "opaque content",
            unix_now_seconds() - 1,
        );
        *network.events.lock() = vec![source.clone()];
        let manager = first.accounts();
        let mut checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        for step in &mut checkpoint.snapshot.steps {
            step.status = OnboardingStatus::Passed;
        }
        checkpoint.set(
            OnboardingStep::Relays,
            OnboardingStatus::Passed,
            vec![finding(OnboardingIssue::RetiredRelay)],
        );
        checkpoint.records[OnboardingStep::Relays.index()] = Some(source);
        manager
            .account_setup()
            .save_onboarding(&mut checkpoint)
            .unwrap();
        let preview = manager
            .account_setup()
            .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
            .await
            .unwrap();
        assert!(preview.ready);
        assert!(preview.proposal.is_some());
        manager
            .app
            .account_home()
            .set_account_signed_out(&id, true)
            .unwrap();
        let active = if restart {
            first.shutdown_and_close().await.unwrap();
            runtime(directory.path(), network.clone())
        } else {
            first
        };
        let reset = active
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .unwrap();
        assert!(reset.proposal.is_none());
        assert!(!reset.ready);
        assert!(reset.revision > preview.revision);
        assert!(
            reset
                .steps
                .iter()
                .all(|step| step.status == OnboardingStatus::Pending)
        );
        let checked = active.account_setup().run_onboarding(&id).await.unwrap();
        assert!(checked.proposal.is_none());
        assert!(
            checked.steps[OnboardingStep::Profile.index()]
                .checked_at
                .is_some()
        );
        assert!(network.attempts.lock().is_empty());
        active.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_removal_only_cleanup_after_restart_preserves_readiness() {
    cancel_removal_only_cleanup(true).await;
}

async fn cancel_removal_only_cleanup(restart: bool) {
    let (directory, first, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://custom.example".into()],
            vec!["r".into(), retired_relay_fixture_endpoint()],
        ],
        "opaque content",
        unix_now_seconds() - 1,
    );
    *network.events.lock() = vec![source.clone()];
    let manager = first.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    let (status, findings, record) = manager
        .account_setup()
        .check_onboarding_step(&checkpoint, OnboardingStep::Relays)
        .await;
    assert_eq!(status, OnboardingStatus::Passed);
    assert!(
        findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::RetiredRelay)
    );
    for step in &mut checkpoint.snapshot.steps {
        step.status = OnboardingStatus::Passed;
    }
    checkpoint.set(OnboardingStep::Relays, status, findings);
    checkpoint.records[OnboardingStep::Relays.index()] = record;
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let evidence = checkpoint.snapshot.steps[OnboardingStep::Relays.index()].clone();
    let preview = manager
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    assert!(preview.ready);
    assert_eq!(
        preview
            .proposal
            .as_ref()
            .unwrap()
            .relay_repair
            .as_ref()
            .unwrap()
            .mode,
        OnboardingRelayRepairMode::RemovalOnly
    );
    let active = if restart {
        first.shutdown_and_close().await.unwrap();
        runtime(directory.path(), network.clone())
    } else {
        first
    };
    let restored = active
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(restored.proposal, preview.proposal);
    let canceled = active
        .account_setup()
        .cancel_onboarding_repair(&id)
        .await
        .unwrap();
    assert!(canceled.proposal.is_none());
    assert!(canceled.ready);
    let step = &canceled.steps[OnboardingStep::Relays.index()];
    assert_eq!(step.status, OnboardingStatus::Passed);
    assert_eq!(step.findings, evidence.findings);
    assert_eq!(step.checked_at, evidence.checked_at);
    assert!(!step.actions.contains(&OnboardingAction::ApproveRepair));
    assert!(network.attempts.lock().is_empty());
    assert!(
        active
            .accounts()
            .setup_records()
            .require_onboarding_complete(&id)
            .is_ok()
    );
    assert_eq!(
        active
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .records[OnboardingStep::Relays.index()]
        .as_ref()
        .unwrap()
        .id,
        source.id
    );
    active.shutdown_and_close().await.unwrap();
    let reopened = runtime(directory.path(), network.clone());
    assert!(
        reopened
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .unwrap()
            .ready
    );
    assert!(network.attempts.lock().is_empty());
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removal_only_preview_is_unapprovable_when_no_route_completed_inspection() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://custom.example".into()],
            vec!["r".into(), retired_relay_fixture_endpoint()],
        ],
        "",
        unix_now_seconds() - 1,
    );
    let mut checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(
        OnboardingStep::Relays,
        OnboardingStatus::NeedsInput,
        vec![
            finding(OnboardingIssue::TimedOut),
            finding(OnboardingIssue::NoUsableRoute),
        ],
    );
    checkpoint.records[OnboardingStep::Relays.index()] = Some(source.clone());
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();

    let snapshot = runtime
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let revision = snapshot.revision;
    let repair = snapshot.proposal.unwrap().relay_repair.unwrap();
    assert_eq!(repair.mode, OnboardingRelayRepairMode::ManualReview);
    assert_eq!(repair.before_tags, repair.after_tags);
    assert_eq!(repair.after_tags[0].fields, source.tags[0]);
    assert_eq!(repair.after_tags[1].fields, source.tags[1]);
    assert_eq!(
        snapshot.steps[OnboardingStep::Relays.index()].actions,
        vec![
            OnboardingAction::EditRelays,
            OnboardingAction::CancelRepair,
            OnboardingAction::CancelOnboarding,
        ]
    );
    assert!(
        runtime
            .account_setup()
            .approve_onboarding_repair(&id, revision)
            .await
            .is_err()
    );
    // A removal-only preview saved by an older build must not bypass the
    // no-usable-route gate when the account resumes on this build.
    let (old_repair, read_relays, write_relays) =
        runtime.accounts().account_setup().minimal_relay_repair(
            OnboardingStep::Relays,
            Some(&source),
            &checkpoint.options.default_relays,
            &BTreeMap::new(),
            false,
        );
    assert_eq!(old_repair.mode, OnboardingRelayRepairMode::RemovalOnly);
    let mut stale = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    let proposal = stale.snapshot.proposal.as_mut().unwrap();
    proposal.relay_repair = Some(old_repair);
    proposal.read_relays = read_relays;
    proposal.write_relays = write_relays;
    proposal.revision = stale.snapshot.revision + 1;
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut stale)
        .unwrap();
    assert!(
        runtime
            .account_setup()
            .approve_onboarding_repair(&id, stale.snapshot.revision)
            .await
            .is_err()
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_relay_repair_checkpoint_fences_pre_preview_readers() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.records[OnboardingStep::Relays.index()] = Some(signed(
        &keys,
        10002,
        vec![vec!["r".into(), retired_relay_fixture_endpoint()]],
        "",
        unix_now_seconds() - 1,
    ));
    checkpoint.set(
        OnboardingStep::Relays,
        OnboardingStatus::NeedsInput,
        Vec::new(),
    );
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    manager
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let bytes = manager
        .app
        .account_home()
        .account_onboarding(&id)
        .unwrap()
        .unwrap();
    let saved: OnboardingCheckpoint = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(saved.version, 6);
    assert!(saved.snapshot.proposal.unwrap().relay_repair.is_some());
    assert_eq!(
        decode_onboarding_checkpoint(&bytes, &id).unwrap().version,
        6
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[test]
fn older_repair_proposal_without_typed_preview_remains_readable() {
    let proposal = OnboardingRepairProposal {
        step: OnboardingStep::Relays,
        revision: 4,
        previous_event_id: None,
        read_relays: vec!["wss://example.com".into()],
        write_relays: vec!["wss://example.com".into()],
        profile: None,
        follows: None,
        relay_repair: None,
        inconclusive: false,
        unusable_routes: BTreeMap::new(),
    };
    let mut serialized = serde_json::to_value(&proposal).unwrap();
    serialized.as_object_mut().unwrap().remove("relay_repair");
    serialized.as_object_mut().unwrap().remove("inconclusive");
    let restored: OnboardingRepairProposal = serde_json::from_value(serialized).unwrap();
    assert_eq!(restored, proposal);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_restart_preserves_preview_and_retries_exact_signed_event() {
    let (directory, first, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10002,
        vec![
            vec!["client".into(), "keep".into()],
            vec!["r".into(), "wss://custom.example".into()],
            vec!["r".into(), retired_relay_fixture_endpoint()],
        ],
        "opaque content",
        unix_now_seconds() - 1,
    );
    *network.events.lock() = vec![source.clone()];
    let mut checkpoint = first
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    checkpoint.records[OnboardingStep::Relays.index()] = Some(source.clone());
    first
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let preview = first
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let repair = preview
        .proposal
        .as_ref()
        .unwrap()
        .relay_repair
        .as_ref()
        .unwrap();
    assert_eq!(repair.mode, OnboardingRelayRepairMode::RemovalOnly);
    assert!(network.attempts.lock().is_empty());
    first.shutdown_and_close().await.unwrap();

    let second = runtime(directory.path(), network.clone());
    let restored = second
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(restored.proposal, preview.proposal);
    assert!(
        second
            .account_setup()
            .approve_onboarding_repair(&id, preview.revision - 1)
            .await
            .is_err()
    );
    assert!(network.attempts.lock().is_empty());
    network.zero_acks.store(true, Ordering::SeqCst);
    second
        .account_setup()
        .approve_onboarding_repair(&id, preview.revision)
        .await
        .unwrap();
    let published = network.attempts.lock()[0].clone();
    assert_eq!(published.content, source.content);
    assert_eq!(
        published.tags,
        vec![source.tags[0].clone(), source.tags[1].clone()]
    );
    second.shutdown_and_close().await.unwrap();

    let third = runtime(directory.path(), network.clone());
    third
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    {
        let attempts = network.attempts.lock();
        assert!(attempts.len() >= 2 && attempts.iter().all(|event| event == &published));
    }
    third.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_rejects_modified_preview_without_publication() {
    let (_directory, runtime, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://custom.example".into()],
            vec!["r".into(), retired_relay_fixture_endpoint()],
        ],
        "opaque content",
        unix_now_seconds() - 1,
    );
    *network.events.lock() = vec![source.clone()];
    let mut checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    checkpoint.records[OnboardingStep::Relays.index()] = Some(source);
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let preview = runtime
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let original = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();

    for variant in 0..3 {
        let mut changed = original.clone();
        let proposal = changed.snapshot.proposal.as_mut().unwrap();
        match variant {
            0 => proposal
                .relay_repair
                .as_mut()
                .unwrap()
                .proposed_content
                .push_str(" modified"),
            1 => proposal.relay_repair.as_mut().unwrap().after_tags[0].fields[1]
                .push_str(".attacker"),
            _ => proposal.read_relays.push("wss://attacker.example".into()),
        }
        runtime
            .accounts()
            .app
            .account_home()
            .set_account_onboarding(&id, &serde_json::to_vec(&changed).unwrap())
            .unwrap();
        assert!(
            runtime
                .account_setup()
                .approve_onboarding_repair(&id, preview.revision)
                .await
                .is_err()
        );
        assert!(network.attempts.lock().is_empty());
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_unsigned_relay_repair_rejects_modified_checkpoint_before_signing() {
    let (_directory, runtime, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://custom.example".into()],
            vec!["r".into(), retired_relay_fixture_endpoint()],
        ],
        "opaque content",
        unix_now_seconds() - 1,
    );
    *network.events.lock() = vec![source.clone()];
    let mut checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    checkpoint.records[OnboardingStep::Relays.index()] = Some(source);
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    runtime
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let original = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();

    for variant in 0..4 {
        let mut changed = original.clone();
        changed.approved = true;
        let proposal = changed.snapshot.proposal.as_mut().unwrap();
        match variant {
            0 => proposal
                .relay_repair
                .as_mut()
                .unwrap()
                .proposed_content
                .push_str(" modified"),
            1 => proposal.relay_repair.as_mut().unwrap().after_tags[0].fields[1]
                .push_str(".attacker"),
            2 => proposal.read_relays.push("wss://attacker.example".into()),
            _ => {
                proposal.relay_repair.as_mut().unwrap().mode =
                    OnboardingRelayRepairMode::ManualReview;
            }
        }
        runtime
            .accounts()
            .app
            .account_home()
            .set_account_onboarding(&id, &serde_json::to_vec(&changed).unwrap())
            .unwrap();
        let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert!(network.attempts.lock().is_empty());
        let rejected = runtime
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        assert_eq!(snapshot, rejected.snapshot);
        assert!(rejected.signed_repair.is_none());
        assert!(!rejected.approved);
        assert!(rejected.snapshot.proposal.is_none());
        assert_eq!(
            rejected.snapshot.steps[OnboardingStep::Relays.index()].status,
            OnboardingStatus::RetryableFailure
        );
        let finding = &rejected.snapshot.steps[OnboardingStep::Relays.index()].findings[0];
        assert_eq!(finding.issue, OnboardingIssue::RecordChanged);
        assert_eq!(finding.context, OnboardingFindingContext::RepairApproval);
        assert_eq!(
            finding.purpose,
            OnboardingCheckPurpose::DeclarationValidation
        );
        assert_eq!(finding.outcome, OnboardingCheckOutcome::Failure);
        assert_eq!(
            finding.actions,
            [
                OnboardingAction::Retry,
                OnboardingAction::EditDiscoveryRelays
            ]
        );
        assert_eq!(finding.observed_revision, Some(rejected.snapshot.revision));
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_inbox_relay_repair_uses_separate_defaults_through_approval_and_restart() {
    for inbox_relays in [vec!["wss://inbox-default.example".into()], Vec::new()] {
        let directory = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let first = runtime(directory.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let expected_relay = inbox_relays
            .first()
            .cloned()
            .unwrap_or_else(|| "wss://default.example".into());
        first
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    inbox_relays,
                    ..options()
                },
            )
            .await
            .unwrap();
        let source = signed(
            &keys,
            10050,
            vec![
                vec!["client".into(), "keep".into()],
                vec!["relay".into(), retired_relay_fixture_endpoint()],
            ],
            "opaque inbox content",
            unix_now_seconds() - 1,
        );
        *network.events.lock() = vec![source.clone()];
        let manager = first.accounts();
        let mut checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        checkpoint.set(OnboardingStep::Relays, OnboardingStatus::Passed, vec![]);
        checkpoint.set(
            OnboardingStep::InboxRelays,
            OnboardingStatus::NeedsInput,
            vec![],
        );
        checkpoint.records[OnboardingStep::InboxRelays.index()] = Some(source.clone());
        manager
            .account_setup()
            .save_onboarding(&mut checkpoint)
            .unwrap();
        let preview = manager
            .account_setup()
            .propose_onboarding_relay_repair(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        let repair = preview
            .proposal
            .as_ref()
            .unwrap()
            .relay_repair
            .as_ref()
            .unwrap();
        assert_eq!(repair.mode, OnboardingRelayRepairMode::RemovalAndAdditive);
        let expected_tags = vec![
            source.tags[0].clone(),
            vec!["relay".into(), expected_relay.clone()],
        ];
        assert_eq!(
            repair
                .after_tags
                .iter()
                .map(|tag| tag.fields.clone())
                .collect::<Vec<_>>(),
            expected_tags
        );
        assert_eq!(
            preview.proposal.as_ref().unwrap().read_relays,
            [expected_relay]
        );
        assert!(network.attempts.lock().is_empty());
        network.zero_acks.store(true, Ordering::SeqCst);
        manager
            .account_setup()
            .approve_onboarding_repair(&id, preview.revision)
            .await
            .unwrap();
        let published = network.attempts.lock()[0].clone();
        assert_eq!(published.tags, expected_tags);
        assert_eq!(published.content, source.content);
        assert_eq!(
            manager
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap()
                .version,
            LOSSLESS_RELAY_REPAIR_ONBOARDING_VERSION
        );
        first.shutdown_and_close().await.unwrap();

        let second = runtime(directory.path(), network.clone());
        second
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        {
            let attempts = network.attempts.lock();
            assert!(attempts.len() >= 2 && attempts.iter().all(|event| event == &published));
        }
        assert_eq!(
            second
                .accounts()
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap()
                .version,
            LOSSLESS_RELAY_REPAIR_ONBOARDING_VERSION
        );
        second.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_rejects_changed_source_without_publication() {
    let (_directory, runtime, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10050,
        vec![vec!["relay".into(), retired_relay_fixture_endpoint()]],
        "",
        unix_now_seconds() - 2,
    );
    let newer = signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://other.example".into()]],
        "",
        unix_now_seconds() - 1,
    );
    *network.events.lock() = vec![source.clone()];
    let mut checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(
        OnboardingStep::InboxRelays,
        OnboardingStatus::NeedsInput,
        vec![],
    );
    checkpoint.records[OnboardingStep::InboxRelays.index()] = Some(source);
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let preview = runtime
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        preview
            .proposal
            .as_ref()
            .unwrap()
            .relay_repair
            .as_ref()
            .unwrap()
            .mode,
        OnboardingRelayRepairMode::RemovalAndAdditive
    );
    *network.events.lock() = vec![newer];
    let result = runtime
        .account_setup()
        .approve_onboarding_repair(&id, preview.revision)
        .await
        .unwrap();
    assert!(result.proposal.is_none());
    let state = &result.steps[OnboardingStep::InboxRelays.index()];
    let changed = state
        .findings
        .iter()
        .find(|finding| finding.issue == OnboardingIssue::RecordChanged)
        .unwrap();
    assert_eq!(changed.context, OnboardingFindingContext::RepairApproval);
    assert_eq!(changed.purpose, OnboardingCheckPurpose::SourceFreshness);
    assert_eq!(changed.outcome, OnboardingCheckOutcome::Failure);
    assert_eq!(changed.declared_capability, OnboardingRelayCapability::None);
    assert!(
        changed
            .actions
            .iter()
            .all(|action| state.actions.contains(action))
    );
    assert!(!changed.actions.contains(&OnboardingAction::ApproveRepair));
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}
async fn missing_relays(runtime: &MarmotAppRuntime, id: &str) {
    let manager = runtime.accounts();
    manager.account_setup().run_onboarding(id).await.unwrap();
    manager
        .account_setup()
        .continue_onboarding_without(id, OnboardingStep::Profile)
        .await
        .unwrap();
    let snapshot = manager
        .account_setup()
        .continue_onboarding_without(id, OnboardingStep::Follows)
        .await
        .unwrap();
    assert_eq!(snapshot.steps[2].status, OnboardingStatus::NeedsInput);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn defaults_append_relay_roles() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
        let tags = if step == OnboardingStep::Relays {
            vec![
                vec!["r".into(), "wss://read.example".into(), "read".into()],
                vec!["r".into(), "wss://write.example".into(), "write".into()],
                vec!["r".into(), "wss://both.example".into(), "read".into()],
                vec!["r".into(), "wss://both.example/".into(), "write".into()],
                vec!["r".into(), "wss://read.example/".into(), "read".into()],
                vec!["r".into(), "wss://default.example/".into(), "read".into()],
                vec![
                    "r".into(),
                    "wss://future.example/".into(),
                    "future-role".into(),
                ],
            ]
        } else {
            vec![
                vec!["relay".into(), "wss://inbox.example".into()],
                vec!["relay".into(), "wss://inbox.example/".into()],
            ]
        };
        let event = signed(&keys, step.kind() as u16, tags, "", unix_now_seconds());
        let manager = runtime.accounts();
        let mut checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        checkpoint.snapshot.proposal = None;
        checkpoint.records[step.index()] = Some(event.clone());
        if step == OnboardingStep::Relays {
            checkpoint
                .options
                .default_relays
                .push("wss://future.example".into());
        }
        checkpoint
            .options
            .default_relays
            .push("wss://new.example".into());
        checkpoint.set(step, OnboardingStatus::NeedsInput, Vec::new());
        manager
            .account_setup()
            .save_onboarding(&mut checkpoint)
            .unwrap();
        let snapshot = manager
            .account_setup()
            .propose_onboarding_relays(&id, step, None)
            .await
            .unwrap();
        let proposal = snapshot.proposal.unwrap();
        assert_eq!(proposal.previous_event_id, Some(event.id.clone()));
        if step == OnboardingStep::Relays {
            assert_eq!(
                proposal.read_relays,
                [
                    "wss://read.example",
                    "wss://both.example",
                    "wss://default.example/",
                    "wss://new.example"
                ]
            );
            assert_eq!(
                proposal.write_relays,
                [
                    "wss://write.example",
                    "wss://both.example",
                    "wss://new.example"
                ]
            );
        } else {
            assert_eq!(
                proposal.read_relays,
                [
                    "wss://inbox.example",
                    "wss://default.example",
                    "wss://future.example",
                    "wss://new.example"
                ]
            );
            assert!(proposal.write_relays.is_empty());
        }
        let checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        let (tags, _, _) = relay_repair_event(&checkpoint, &proposal);
        assert!(tags.starts_with(&event.tags));
        assert_eq!(
            tags.len(),
            if step == OnboardingStep::Relays { 8 } else { 5 }
        );
        // Explicit edits replace known endpoint roles but retain opaque tags.
        let replaced = manager
            .account_setup()
            .propose_onboarding_relays(
                &id,
                step,
                Some((
                    vec!["wss://edit.example".into()],
                    if step == OnboardingStep::Relays {
                        vec!["wss://edit.example".into()]
                    } else {
                        Vec::new()
                    },
                )),
            )
            .await
            .unwrap();
        assert_eq!(
            replaced.proposal.unwrap().read_relays,
            ["wss://edit.example"]
        );
        let checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        let (tags, _, _) =
            relay_repair_event(&checkpoint, checkpoint.snapshot.proposal.as_ref().unwrap());
        let mut expected = if step == OnboardingStep::Relays {
            vec![event.tags[6].clone()]
        } else {
            Vec::new()
        };
        expected.push(vec![
            if step == OnboardingStep::Relays {
                "r"
            } else {
                "relay"
            }
            .into(),
            "wss://edit.example".into(),
        ]);
        assert_eq!(tags, expected);
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recommended_inbox_relays_use_the_separate_inbox_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let manager = runtime.accounts();
    manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                inbox_relays: vec!["wss://inbox-default.example".into()],
                ..options()
            },
        )
        .await
        .unwrap();
    missing_relays(&runtime, &id).await;
    let nip65 = manager
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap()
        .proposal
        .unwrap();
    assert_eq!(nip65.read_relays, ["wss://default.example"]);
    assert_eq!(nip65.write_relays, ["wss://default.example"]);
    manager
        .account_setup()
        .cancel_onboarding_repair(&id)
        .await
        .unwrap();

    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(OnboardingStep::Relays, OnboardingStatus::Passed, vec![]);
    c.set(
        OnboardingStep::InboxRelays,
        OnboardingStatus::NeedsInput,
        vec![finding(OnboardingIssue::Missing)],
    );
    manager.account_setup().save_onboarding(&mut c).unwrap();
    let inbox = manager
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
        .await
        .unwrap()
        .proposal
        .unwrap();
    assert_eq!(inbox.read_relays, ["wss://inbox-default.example"]);
    assert!(inbox.write_relays.is_empty());
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_rejects_unsafe_inbox_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime(dir.path(), Arc::new(Network::default()));
    let keys = nostr::prelude::Keys::generate();
    let result = runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                inbox_relays: vec!["wss://relay.nostr.band".into()],
                ..options()
            },
        )
        .await;
    assert!(result.is_err());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn defaults_preserve_relay_tags() {
    for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
        let (dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let mut tags = if step == OnboardingStep::Relays {
            vec![
                vec!["r".into(), "ws://read.onion".into(), "read".into()],
                vec!["r".into(), "ws://write.onion".into(), "write".into()],
                vec!["r".into(), "wss://secure.onion".into(), "write".into()],
            ]
        } else {
            vec![
                vec!["relay".into(), "ws://inbox.onion".into()],
                vec!["relay".into(), "wss://inbox.onion".into()],
            ]
        };
        let tag_name = if step == OnboardingStep::Relays {
            "r"
        } else {
            "relay"
        };
        for relay in [
            "wss://100.64.0.2",
            "ws://100.64.0.3",
            "wss://relay.customtld",
            "wss://relay.nostr.band",
        ] {
            tags.push(vec![tag_name.into(), relay.into()]);
        }
        // Preserve even entries that cannot be interpreted, including beyond the dial cap.
        for index in 0..MAX_RELAYS {
            tags.push(vec![tag_name.into(), format!("not a relay {index}")]);
            tags.push(vec![
                tag_name.into(),
                format!("wss://relay.customtld/{index}"),
            ]);
        }
        tags.push(vec![tag_name.into()]);
        tags.push(vec![
            tag_name.into(),
            "ws://extension.onion".into(),
            "unknown-role".into(),
        ]);
        let event = signed(
            &keys,
            step.kind() as u16,
            tags.clone(),
            "",
            unix_now_seconds(),
        );
        network.events.lock().push(event.clone());
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        c.records[step.index()] = Some(event);
        c.set(step, OnboardingStatus::NeedsInput, Vec::new());
        manager.account_setup().save_onboarding(&mut c).unwrap();
        let (status, findings, _) = manager
            .account_setup()
            .check_onboarding_step(&c, step)
            .await;
        assert_eq!(status, OnboardingStatus::RetryableFailure);
        assert!(
            findings
                .iter()
                .any(|f| f.issue == OnboardingIssue::NoUsableRoute)
        );

        manager
            .account_setup()
            .propose_onboarding_relays(&id, step, None)
            .await
            .unwrap();
        let revision = manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .unwrap()
            .revision;
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
        let runtime = super::tests::runtime(dir.path(), network.clone());
        let manager = runtime.accounts();
        let result = manager
            .account_setup()
            .approve_onboarding_repair(&id, revision)
            .await
            .unwrap();
        if step == OnboardingStep::Relays {
            // Unreachable and capped declared sources cannot authorize replacement
            // without confirming the renewed inconclusive warning (mdk#3722).
            assert_eq!(
                result.steps[step.index()].status,
                OnboardingStatus::RetryableFailure
            );
            let renewed = result
                .proposal
                .as_ref()
                .expect("capped approval preserves proposal as inconclusive");
            assert!(renewed.inconclusive);
            assert!(renewed.revision > revision);
            assert!(network.attempts.lock().is_empty());
            let c = manager
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap();
            assert_eq!(c.records[step.index()].as_ref().unwrap().tags, tags);
            runtime.shutdown_and_close().await.unwrap();
            continue;
        }
        let published = network.attempts.lock().last().unwrap().clone();
        assert!(published.tags.starts_with(&tags));
        assert_eq!(published.tags.len(), tags.len() + 1);
        let c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        let (status, findings, _) = manager
            .account_setup()
            .check_onboarding_step(&c, step)
            .await;
        // A completed recommended route permits continuation without rewriting
        // the existing declaration; the local dial cap remains visible.
        assert_eq!(status, OnboardingStatus::Passed, "{findings:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.issue == OnboardingIssue::TooManyRelays)
        );
        assert!(
            !findings.is_empty(),
            "unsupported routes remain visible in findings"
        );
        assert!(
            findings
                .iter()
                .all(|f| f.issue != OnboardingIssue::Malformed)
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_checkpoint_fences_old() {
    for epoch in [None, Some("ab".repeat(32))] {
        let (dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let tags = vec![vec![
            "r".into(),
            "ws://private.onion".into(),
            "future-role".into(),
        ]];
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        c.version = if epoch.is_some() {
            RECOVERED_ONBOARDING_VERSION
        } else {
            ONBOARDING_VERSION
        };
        c.snapshot.recovery_epoch = epoch.clone();
        c.records[OnboardingStep::Relays.index()] =
            Some(signed(&keys, 10002, tags.clone(), "", unix_now_seconds()));
        c.set(
            OnboardingStep::Relays,
            OnboardingStatus::NeedsInput,
            Vec::new(),
        );
        manager
            .app
            .account_home()
            .set_account_onboarding(&id, &serde_json::to_vec(&c).unwrap())
            .unwrap();
        manager
            .account_setup()
            .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
            .await
            .unwrap();
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        // The crash boundary after approval but before signing must also be fenced.
        c.approved = true;
        manager.account_setup().save_onboarding(&mut c).unwrap();
        let bytes = manager
            .app
            .account_home()
            .account_onboarding(&id)
            .unwrap()
            .unwrap();
        let saved: OnboardingCheckpoint = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved.version, APPEND_ONBOARDING_VERSION);
        assert!(saved.approved && saved.signed_repair.is_none());
        // Freeze the pre-append reader's version/epoch gate.
        assert!(!matches!(
            (saved.version, saved.snapshot.recovery_epoch.as_deref()),
            (3, None) | (4, Some(_))
        ));
        assert_eq!(
            decode_onboarding_checkpoint(&bytes, &id)
                .unwrap()
                .snapshot
                .recovery_epoch,
            epoch
        );
        runtime.shutdown_and_close().await.unwrap();
        let reopened = super::tests::runtime(dir.path(), network.clone());
        reopened.account_setup().run_onboarding(&id).await.unwrap();
        assert!(
            network
                .attempts
                .lock()
                .last()
                .unwrap()
                .tags
                .starts_with(&tags)
        );
        reopened.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inherited_roles_offer_edit() {
    for role in ["read", "future-role"] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        network.events.lock().push(signed(
            &keys,
            10002,
            vec![
                vec!["r".into(), "wss://default.example/".into(), role.into()],
                vec!["r".into(), "ws://private.onion".into(), "write".into()],
            ],
            "",
            unix_now_seconds(),
        ));
        missing_relays(&runtime, &id).await;
        let manager = runtime.accounts();
        let snapshot = manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .unwrap();
        let step = &snapshot.steps[OnboardingStep::Relays.index()];
        assert!(
            step.findings
                .iter()
                .any(|f| f.issue == OnboardingIssue::NoUsableRoute)
        );
        assert!(
            !step
                .actions
                .contains(&OnboardingAction::UseRecommendedRelays)
        );
        assert!(step.actions.contains(&OnboardingAction::EditRelays));
        assert!(
            manager
                .account_setup()
                .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
                .await
                .is_err()
        );
        // Older checkpoints may still advertise the impossible append action.
        let mut checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        checkpoint.snapshot.steps[OnboardingStep::Relays.index()]
            .actions
            .push(OnboardingAction::UseRecommendedRelays);
        manager
            .account_setup()
            .save_onboarding(&mut checkpoint)
            .unwrap();
        let restored = manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .unwrap();
        assert!(
            !restored.steps[OnboardingStep::Relays.index()]
                .actions
                .contains(&OnboardingAction::UseRecommendedRelays)
        );
        manager
            .account_setup()
            .propose_onboarding_relays(
                &id,
                OnboardingStep::Relays,
                Some((
                    vec!["wss://default.example".into()],
                    vec!["wss://default.example".into()],
                )),
            )
            .await
            .unwrap();
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proposal_requires_route() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    network.events.lock().push(signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://read.example".into(), "read".into()],
            vec!["r".into(), "ws://write.onion".into(), "write".into()],
        ],
        "",
        unix_now_seconds(),
    ));
    let c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    let (status, findings, _) = manager
        .account_setup()
        .check_onboarding_step(&c, OnboardingStep::Relays)
        .await;
    assert_eq!(status, OnboardingStatus::NeedsInput);
    assert!(
        findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::NoUsableRoute)
    );
    for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        c.set(step, OnboardingStatus::NeedsInput, Vec::new());
        manager.account_setup().save_onboarding(&mut c).unwrap();
        for unsupported in [
            "ws://relay.onion",
            "wss://relay.onion",
            "wss://100.64.0.2",
            "wss://relay.nostr.band",
        ] {
            let (reads, writes) = if step == OnboardingStep::Relays {
                (vec!["wss://read.example".into()], vec![unsupported.into()])
            } else {
                (vec![unsupported.into()], Vec::new())
            };
            assert!(
                manager
                    .account_setup()
                    .propose_onboarding_relays(&id, step, Some((reads, writes)))
                    .await
                    .is_err()
            );
            // A usable route must not bypass explicit-editor policy for other entries.
            for (reads, writes) in if step == OnboardingStep::Relays {
                vec![
                    (vec![unsupported.into()], vec!["wss://write.example".into()]),
                    (
                        vec![],
                        vec![unsupported.into(), "wss://write.example".into()],
                    ),
                ]
            } else {
                vec![(
                    vec![unsupported.into(), "wss://inbox.example".into()],
                    vec![],
                )]
            } {
                assert!(
                    manager
                        .account_setup()
                        .propose_onboarding_relays(&id, step, Some((reads, writes)))
                        .await
                        .is_err()
                );
            }
            assert!(
                manager
                    .account_setup()
                    .onboarding_snapshot(&id)
                    .unwrap()
                    .unwrap()
                    .proposal
                    .is_none()
            );
        }
    }
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_lookup_is_not_fresh() {
    for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let old = signed(&keys, step.kind() as u16, vec![], "", unix_now_seconds());
        let newer = signed(
            &keys,
            step.kind() as u16,
            vec![],
            "newer",
            old.created_at + 1,
        );
        network.events.lock().push(old.clone());
        network.index_events.lock().push(newer.clone());
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        c.options
            .discovery_relays
            .push("wss://healthy.example".into());
        c.records[step.index()] = Some(old);
        for fail_index in [true, false] {
            c.set(step, OnboardingStatus::NeedsInput, vec![]);
            manager.account_setup().save_onboarding(&mut c).unwrap();
            let proposal = manager
                .account_setup()
                .propose_onboarding_relays(&id, step, None)
                .await
                .unwrap();
            network.fail_index_only.store(fail_index, Ordering::SeqCst);
            let result = manager
                .account_setup()
                .approve_onboarding_repair(&id, proposal.revision)
                .await
                .unwrap();
            let state = &result.steps[step.index()];
            assert_eq!(state.status, OnboardingStatus::RetryableFailure);
            if fail_index {
                let renewed = result
                    .proposal
                    .as_ref()
                    .expect("partial Save failure renews the proposal as inconclusive");
                assert!(renewed.inconclusive);
                assert!(renewed.revision > proposal.revision);
                assert_eq!(renewed.revision, result.revision);
                assert!(state.actions.contains(&OnboardingAction::ApproveRepair));
                assert!(state.actions.contains(&OnboardingAction::CancelRepair));
            } else {
                assert!(result.proposal.is_none());
            }
            assert!(network.attempts.lock().is_empty());
            let issue = if fail_index {
                OnboardingIssue::TimedOut
            } else {
                OnboardingIssue::RecordChanged
            };
            assert!(state.findings.iter().any(|f| f.issue == issue));
            let diagnostic = state
                .findings
                .iter()
                .find(|finding| finding.issue == issue)
                .unwrap();
            assert_eq!(diagnostic.context, OnboardingFindingContext::RepairApproval);
            assert_eq!(diagnostic.purpose, OnboardingCheckPurpose::SourceFreshness);
            assert_eq!(
                diagnostic.outcome,
                if fail_index {
                    OnboardingCheckOutcome::Unknown
                } else {
                    OnboardingCheckOutcome::Failure
                }
            );
            assert_eq!(
                diagnostic.declared_capability,
                OnboardingRelayCapability::None
            );
            assert!(
                diagnostic
                    .actions
                    .iter()
                    .all(|action| state.actions.contains(action))
            );
            assert!(
                !diagnostic
                    .actions
                    .contains(&OnboardingAction::ApproveRepair)
            );
            if !fail_index {
                let current = manager
                    .setup_records()
                    .onboarding_checkpoint(&id)
                    .unwrap()
                    .unwrap();
                assert_eq!(current.records[step.index()].as_ref().unwrap().id, newer.id);
            }
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declared_lookup_is_not_fresh() {
    for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let declaration = signed(
            &keys,
            10002,
            vec![vec!["r".into(), "wss://index.example".into()]],
            "",
            unix_now_seconds(),
        );
        let old = if step == OnboardingStep::Relays {
            declaration.clone()
        } else {
            signed(
                &keys,
                step.kind() as u16,
                vec![],
                "",
                declaration.created_at,
            )
        };
        let newer = signed(
            &keys,
            step.kind() as u16,
            vec![],
            "newer",
            old.created_at + 1,
        );
        network.events.lock().push(old.clone());
        network.index_events.lock().push(newer.clone());
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        c.options.discovery_relays = vec!["wss://healthy.example".into()];
        c.records[OnboardingStep::Relays.index()] = Some(declaration);
        c.records[step.index()] = Some(old);
        for fail_index in [true, false] {
            c.set(step, OnboardingStatus::NeedsInput, vec![]);
            manager.account_setup().save_onboarding(&mut c).unwrap();
            let writes = if step == OnboardingStep::Relays {
                vec!["wss://default.example".into()]
            } else {
                Vec::new()
            };
            let proposal = manager
                .account_setup()
                .propose_onboarding_relays(
                    &id,
                    step,
                    Some((vec!["wss://default.example".into()], writes)),
                )
                .await
                .unwrap();
            network.fail_index_only.store(fail_index, Ordering::SeqCst);
            let result = manager
                .account_setup()
                .approve_onboarding_repair(&id, proposal.revision)
                .await
                .unwrap();
            let state = &result.steps[step.index()];
            assert_eq!(state.status, OnboardingStatus::RetryableFailure);
            if fail_index {
                let renewed = result
                    .proposal
                    .as_ref()
                    .expect("partial Save failure renews the proposal as inconclusive");
                assert!(renewed.inconclusive);
                assert!(renewed.revision > proposal.revision);
                assert_eq!(renewed.revision, result.revision);
                assert!(state.actions.contains(&OnboardingAction::ApproveRepair));
                assert!(state.actions.contains(&OnboardingAction::CancelRepair));
            } else {
                assert!(result.proposal.is_none());
            }
            assert!(network.attempts.lock().is_empty());
            let issue = if fail_index {
                OnboardingIssue::TimedOut
            } else {
                OnboardingIssue::RecordChanged
            };
            assert!(state.findings.iter().any(|f| f.issue == issue));
            let current = manager
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap();
            let diagnostic = state
                .findings
                .iter()
                .find(|finding| finding.issue == issue)
                .unwrap();
            assert_eq!(diagnostic.context, OnboardingFindingContext::RepairApproval);
            assert_eq!(diagnostic.purpose, OnboardingCheckPurpose::SourceFreshness);
            assert_eq!(
                diagnostic.outcome,
                if fail_index {
                    OnboardingCheckOutcome::Unknown
                } else {
                    OnboardingCheckOutcome::Failure
                }
            );
            assert_eq!(
                diagnostic.declared_capability,
                OnboardingRelayCapability::None
            );
            assert!(
                diagnostic
                    .actions
                    .iter()
                    .all(|action| state.actions.contains(action))
            );
            assert!(
                !diagnostic
                    .actions
                    .contains(&OnboardingAction::ApproveRepair)
            );
            assert!(!current.approved);
            assert!(current.signed_repair.is_none());
            if !fail_index {
                assert_eq!(current.records[step.index()].as_ref().unwrap().id, newer.id);
            }
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_lookup_is_not_absence() {
    let (_dir, runtime, network, _keys, id) = fixture().await;
    missing_relays(&runtime, &id).await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.options
        .discovery_relays
        .push("wss://healthy.example".into());
    manager.account_setup().save_onboarding(&mut c).unwrap();
    let proposal = manager
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    network.fail_index_only.store(true, Ordering::SeqCst);
    let result = manager
        .account_setup()
        .approve_onboarding_repair(&id, proposal.revision)
        .await
        .unwrap();
    assert_eq!(
        result.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::RetryableFailure
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_lists_published_only_on_public_indexers_are_not_missing() {
    // Imported identities usually publish to general-purpose relays. Absence
    // on the host's own relays must not read as "missing" and invite a
    // defaults-only replacement of the user's real relay lists.
    let (_dir, runtime, network, keys, id) = fixture().await;
    let nip65 = signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://healthy.example".into()]],
        "",
        unix_now_seconds(),
    );
    let inbox = signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://healthy.example".into()]],
        "",
        unix_now_seconds(),
    );
    *network.public_indexer_events.lock() = vec![nip65.clone(), inbox.clone()];
    let manager = runtime.accounts();
    manager.account_setup().run_onboarding(&id).await.unwrap();
    manager
        .account_setup()
        .continue_onboarding_without(&id, OnboardingStep::Profile)
        .await
        .unwrap();
    let snapshot = manager
        .account_setup()
        .continue_onboarding_without(&id, OnboardingStep::Follows)
        .await
        .unwrap();
    for (step, declaration) in [
        (OnboardingStep::Relays, nip65),
        (OnboardingStep::InboxRelays, inbox),
    ] {
        let state = &snapshot.steps[step.index()];
        assert_eq!(state.status, OnboardingStatus::Passed, "step {step:?}");
        assert!(
            !state
                .findings
                .iter()
                .any(|finding| finding.issue == OnboardingIssue::Missing)
        );
        let checkpoint = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.records[step.index()], Some(declaration));
    }
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

fn fail_public_indexers(network: &Network) {
    let mut errors = network.inspection_errors.lock();
    for indexer in crate::MarmotDeployment::white_noise().discovery_indexer_endpoints() {
        errors.insert(
            indexer.0,
            transport_nostr::DirectoryInspectionError::TimedOut,
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_indexers_are_dialed_outside_the_inspection_cap() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let indexers = crate::MarmotDeployment::white_noise().discovery_indexer_endpoints();
    // The profile exists only on the indexers.
    network
        .public_indexer_events
        .lock()
        .push(signed(&keys, 0, vec![], "{}", unix_now_seconds()));
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for (host, declared) in [(15, 1), (2, 10), (16, 1)] {
        c.options.discovery_relays = (0..host)
            .map(|n| format!("wss://host{n}.example"))
            .collect();
        let declared_relays = (0..declared)
            .map(|n| format!("wss://declared{n}.example"))
            .collect::<Vec<_>>();
        c.records[OnboardingStep::Relays.index()] = Some(signed(
            &keys,
            10002,
            declared_relays
                .iter()
                .map(|relay| vec!["r".into(), relay.clone()])
                .collect(),
            "",
            unix_now_seconds(),
        ));
        let sources = manager
            .account_setup()
            .onboarding_sources(&c, OnboardingStep::Profile)
            .await;
        assert_eq!(sources[..host], c.options.discovery_relays[..]);
        assert_eq!(sources[host..host + declared], declared_relays[..]);
        assert!(
            sources[host + declared..]
                .iter()
                .map(|relay| relay.as_str())
                .eq(indexers.iter().map(|indexer| indexer.0.as_str()))
        );
        network.inspected_endpoints.lock().clear();
        let (status, findings, observed) = manager
            .account_setup()
            .check_onboarding_step(&c, OnboardingStep::Profile)
            .await;
        assert_eq!(status, OnboardingStatus::Passed, "{host}+{declared}");
        assert!(observed.is_some());
        let inspected = network.inspected_endpoints.lock().clone();
        assert!(
            indexers
                .iter()
                .all(|indexer| inspected.contains(&indexer.0))
        );
        // Only host and declared relays count against the cap.
        assert_eq!(
            findings
                .iter()
                .any(|f| f.issue == OnboardingIssue::TooManyRelays),
            host + declared > MAX_RELAYS
        );
        assert_eq!(
            inspected.len(),
            (host + declared).min(MAX_RELAYS) + indexers.len()
        );
    }
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unanswered_public_indexer_blocks_repair_approval() {
    for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let old = signed(&keys, step.kind() as u16, vec![], "", unix_now_seconds());
        let newer = signed(
            &keys,
            step.kind() as u16,
            vec![],
            "newer",
            old.created_at + 1,
        );
        network.events.lock().push(old.clone());
        network.public_indexer_events.lock().push(newer);
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        c.records[step.index()] = Some(old);
        c.set(step, OnboardingStatus::NeedsInput, vec![]);
        manager.account_setup().save_onboarding(&mut c).unwrap();
        let proposal = manager
            .account_setup()
            .propose_onboarding_relays(&id, step, None)
            .await
            .unwrap();
        // The host's relays answer with the proposal's record while every
        // indexer, which holds a newer one, times out.
        fail_public_indexers(&network);
        let result = manager
            .account_setup()
            .approve_onboarding_repair(&id, proposal.revision)
            .await
            .unwrap();
        let state = &result.steps[step.index()];
        assert_eq!(state.status, OnboardingStatus::RetryableFailure, "{step:?}");
        assert!(
            state
                .findings
                .iter()
                .any(|f| f.issue == OnboardingIssue::TimedOut)
        );
        assert!(result.proposal.is_none());
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_discovery_relays_bypass_unreachable_public_indexers() {
    let (_dir, runtime, network, _keys, id) = fixture().await;
    fail_public_indexers(&network);
    let manager = runtime.accounts();
    manager.account_setup().run_onboarding(&id).await.unwrap();
    manager
        .account_setup()
        .continue_onboarding_without(&id, OnboardingStep::Profile)
        .await
        .unwrap();
    let blocked = manager
        .account_setup()
        .continue_onboarding_without(&id, OnboardingStep::Follows)
        .await
        .unwrap();
    assert_eq!(
        blocked.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::RetryableFailure
    );
    let snapshot = manager
        .account_setup()
        .set_onboarding_discovery_relays(&id, vec!["wss://index.example".into()])
        .await
        .unwrap();
    let state = &snapshot.steps[OnboardingStep::Relays.index()];
    assert_eq!(state.status, OnboardingStatus::NeedsInput);
    assert!(
        state
            .findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::Missing)
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_interactive_onboarding_defers_startup_and_worker_key_package_maintenance() {
    let (dir, publisher, network, keys, id) = fixture().await;
    let preflight = inbox_step(
        &publisher,
        &network,
        &keys,
        &id,
        vec![vec!["r".into(), "wss://declared.example".into()]],
        Some(vec![vec!["relay".into(), "wss://default.example".into()]]),
    )
    .await;
    let hold = publisher
        .account_setup()
        .install_onboarding_activation_hold();
    let task = tokio::spawn({
        let manager = publisher.accounts().clone();
        let id = id.clone();
        async move {
            manager
                .account_setup()
                .acknowledge_onboarding_single_device(&id, preflight.revision)
                .await
        }
    });
    hold.wait_until_entered().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    // Provision a stable slot and mark a strict cutover replacement pending
    // before restart so both startup open-time maintenance and worker
    // maintenance would publish unless onboarding defers them.
    let account = publisher
        .accounts()
        .app
        .account_home()
        .account(&id)
        .unwrap();
    publisher
        .accounts()
        .app
        .account_storage(&account.label)
        .unwrap()
        .put_key_package_lifecycle(
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            &cgka_traits::KeyPackageLifecycleState::slot_only("onboarding-slot".into()),
        )
        .unwrap();
    assert!(
        publisher
            .accounts()
            .app
            .mark_key_package_cutover_replacement_pending(&account.label)
    );
    publisher.shutdown_and_close().await.unwrap();

    let restarted = runtime(dir.path(), network.clone());
    restarted.start().await.unwrap();
    let snapshot = restarted
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(
        snapshot.steps[OnboardingStep::KeyPackage.index()].status,
        OnboardingStatus::Checking,
    );
    let lane = restarted
        .accounts()
        .existing_worker_commands(&id)
        .await
        .unwrap()
        .expect("the persisted publication step admits a worker");
    // Run the same maintenance pass as the scheduler and await its completion.
    let (respond, response) = tokio::sync::oneshot::channel();
    lane.commands
        .send(crate::runtime::account_worker::AccountWorkerCommand::RunDueMaintenance { respond })
        .await
        .unwrap();
    crate::runtime::account_worker_response(response)
        .await
        .unwrap();
    let key_package_writes = || {
        network
            .attempts
            .lock()
            .iter()
            .filter(|event| event.kind == transport_nostr_adapter::KIND_MARMOT_KEY_PACKAGE)
            .count()
    };
    assert_eq!(key_package_writes(), 0);
    assert!(
        restarted
            .accounts()
            .app
            .key_package_cutover_replacement_pending(&account.label)
    );

    let completed = restarted.account_setup().run_onboarding(&id).await.unwrap();
    assert!(completed.ready);
    assert_eq!(key_package_writes(), 1);
    restarted.shutdown_and_close().await.unwrap();
}

/// Drive onboarding to the inbox step over the account's published lists.
async fn inbox_step(
    runtime: &MarmotAppRuntime,
    network: &Network,
    keys: &nostr::prelude::Keys,
    id: &str,
    nip65: Vec<Vec<String>>,
    inbox: Option<Vec<Vec<String>>>,
) -> OnboardingSnapshot {
    let mut events = vec![signed(keys, 10002, nip65, "", unix_now_seconds() - 10)];
    events.extend(inbox.map(|tags| signed(keys, 10050, tags, "opaque", unix_now_seconds() - 10)));
    *network.events.lock() = events;
    let setup = runtime.account_setup();
    setup.run_onboarding(id).await.unwrap();
    setup
        .continue_onboarding_without(id, OnboardingStep::Profile)
        .await
        .unwrap();
    let snapshot = setup
        .continue_onboarding_without(id, OnboardingStep::Follows)
        .await
        .unwrap();
    assert_eq!(
        snapshot.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::Passed
    );
    snapshot
}

fn offers_relay_edits(state: &OnboardingStepState) -> bool {
    state.actions.contains(&OnboardingAction::EditRelays)
        && state
            .actions
            .contains(&OnboardingAction::UseRecommendedRelays)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inbox_list_no_declared_route_answers_can_be_extended_with_consent() {
    use transport_nostr::DirectoryInspectionError;

    let (_dir, runtime, network, keys, id) = fixture().await;
    // A members-only relay refuses the declared-route probe.
    network.inspection_errors.lock().insert(
        "gated.example".into(),
        DirectoryInspectionError::AuthenticationRequired,
    );
    let inbox = vec![
        vec!["client".into(), "keep".into()],
        vec!["relay".into(), "wss://gated.example".into()],
    ];
    let snapshot = inbox_step(
        &runtime,
        &network,
        &keys,
        &id,
        vec![vec!["r".into(), "wss://healthy.example".into()]],
        Some(inbox.clone()),
    )
    .await;
    let state = &snapshot.steps[OnboardingStep::InboxRelays.index()];
    assert_eq!(state.status, OnboardingStatus::RetryableFailure);
    assert!(offers_relay_edits(state), "{:?}", state.actions);
    let no_route = state
        .findings
        .iter()
        .find(|f| f.issue == OnboardingIssue::NoUsableRoute)
        .unwrap();
    assert_eq!(no_route.context, OnboardingFindingContext::DeclaredRoute);
    assert!(no_route.actions.contains(&OnboardingAction::EditRelays));
    // The refusal itself offers no finding-level edit.
    let refused = state
        .findings
        .iter()
        .find(|f| f.issue == OnboardingIssue::AuthenticationRequired)
        .unwrap();
    assert!(!refused.actions.contains(&OnboardingAction::EditRelays));

    // mdk#3449: the relay refused the account's own key, so Suggest a Fix
    // offers replacing it with a recommended default, keeping other tags.
    assert!(
        state
            .actions
            .contains(&OnboardingAction::RemoveUnusableRelays)
    );
    let setup = runtime.account_setup();
    let preview = setup
        .propose_onboarding_relay_repair(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    let proposal = preview.proposal.as_ref().unwrap();
    assert!(proposal.inconclusive);
    let repair = proposal.relay_repair.as_ref().unwrap();
    assert_eq!(repair.mode, OnboardingRelayRepairMode::RemovalAndAdditive);
    assert_eq!(
        repair
            .after_tags
            .iter()
            .map(|t| t.fields.clone())
            .collect::<Vec<_>>(),
        vec![
            inbox[0].clone(),
            vec!["relay".into(), "wss://default.example".into()]
        ]
    );
    assert_eq!(
        repair.changes[1].removal_reason,
        OnboardingRelayRemovalReason::AuthenticationRequired
    );
    let cancelled = setup.cancel_onboarding_repair(&id).await.unwrap();
    let state = &cancelled.steps[OnboardingStep::InboxRelays.index()];
    assert_eq!(state.status, OnboardingStatus::RetryableFailure);
    assert!(offers_relay_edits(state));
    assert!(
        state
            .actions
            .contains(&OnboardingAction::RemoveUnusableRelays)
    );

    let proposed = setup
        .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
        .await
        .unwrap();
    let proposal = proposed.proposal.as_ref().unwrap();
    assert!(proposal.inconclusive);
    assert_eq!(
        proposal.read_relays,
        ["wss://gated.example", "wss://default.example"]
    );
    assert!(network.attempts.lock().is_empty());
    let approved = setup
        .approve_onboarding_repair(&id, proposed.revision)
        .await
        .unwrap();
    let published = network.attempts.lock()[0].clone();
    assert_eq!(published.kind, 10050);
    let mut expected = inbox;
    expected.push(vec!["relay".into(), "wss://default.example".into()]);
    assert_eq!(published.tags, expected);
    assert_eq!(published.content, "opaque");
    assert_eq!(
        approved.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::Passed
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inconclusive_inbox_lookup_offers_an_edit_whose_approval_tolerates_the_failed_source() {
    use transport_nostr::DirectoryInspectionError;

    #[derive(Debug, PartialEq)]
    enum AtApproval {
        Unchanged,
        NewerRecord,
        OnlyHostAnswers,
    }
    for at_approval in [
        AtApproval::Unchanged,
        AtApproval::NewerRecord,
        AtApproval::OnlyHostAnswers,
    ] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        // One declared relay is dead, so no lookup of the missing inbox list completes.
        network
            .inspection_errors
            .lock()
            .insert("dead.example".into(), DirectoryInspectionError::Unreachable);
        let snapshot = inbox_step(
            &runtime,
            &network,
            &keys,
            &id,
            vec![
                vec!["r".into(), "wss://healthy.example".into()],
                vec!["r".into(), "wss://dead.example".into()],
            ],
            None,
        )
        .await;
        let state = &snapshot.steps[OnboardingStep::InboxRelays.index()];
        assert_eq!(state.status, OnboardingStatus::RetryableFailure);
        assert!(offers_relay_edits(state), "{:?}", state.actions);
        let incomplete = state
            .findings
            .iter()
            .find(|f| f.issue == OnboardingIssue::DiscoveryIncomplete)
            .unwrap();
        assert_eq!(
            incomplete.context,
            OnboardingFindingContext::RecordDiscovery
        );
        assert!(incomplete.actions.contains(&OnboardingAction::EditRelays));
        assert!(state.findings.iter().any(|f| {
            f.issue == OnboardingIssue::Unreachable
                && f.endpoint.as_deref() == Some("wss://dead.example")
        }));

        let setup = runtime.account_setup();
        let proposed = setup
            .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
            .await
            .unwrap();
        let proposal = proposed.proposal.as_ref().unwrap();
        assert!(proposal.inconclusive);
        assert_eq!(proposal.previous_event_id, None);
        assert_eq!(proposal.read_relays, ["wss://default.example"]);
        match at_approval {
            AtApproval::Unchanged => {}
            AtApproval::NewerRecord => network.events.lock().push(signed(
                &keys,
                10050,
                vec![vec!["relay".into(), "wss://elsewhere.example".into()]],
                "",
                unix_now_seconds(),
            )),
            AtApproval::OnlyHostAnswers => {
                fail_public_indexers(&network);
                network
                    .inspection_errors
                    .lock()
                    .insert("healthy.example".into(), DirectoryInspectionError::TimedOut);
            }
        }
        let result = setup
            .approve_onboarding_repair(&id, proposed.revision)
            .await
            .unwrap();
        let state = &result.steps[OnboardingStep::InboxRelays.index()];
        if at_approval == AtApproval::Unchanged {
            let published = network.attempts.lock()[0].clone();
            assert_eq!(published.kind, 10050);
            assert_eq!(
                published.tags,
                vec![vec!["relay".to_owned(), "wss://default.example".to_owned()]]
            );
            // The dead relay stays visible after the recheck.
            assert_eq!(state.status, OnboardingStatus::Passed);
            assert!(state.findings.iter().any(|f| {
                f.issue == OnboardingIssue::Unreachable
                    && f.endpoint.as_deref() == Some("wss://dead.example")
            }));
        } else {
            assert!(network.attempts.lock().is_empty(), "{at_approval:?}");
            assert!(result.proposal.is_none());
            assert_eq!(state.status, OnboardingStatus::RetryableFailure);
            let issue = if at_approval == AtApproval::NewerRecord {
                OnboardingIssue::RecordChanged
            } else {
                OnboardingIssue::TimedOut
            };
            let refusal = state.findings.iter().find(|f| f.issue == issue).unwrap();
            assert_eq!(refusal.context, OnboardingFindingContext::RepairApproval);
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_copy_never_displaces_an_inconclusive_proposals_record() {
    use transport_nostr::DirectoryInspectionError;

    let (_dir, runtime, network, keys, id) = fixture().await;
    network.inspection_errors.lock().insert(
        "gated.example".into(),
        DirectoryInspectionError::AuthenticationRequired,
    );
    inbox_step(
        &runtime,
        &network,
        &keys,
        &id,
        vec![vec!["r".into(), "wss://healthy.example".into()]],
        Some(vec![vec!["relay".into(), "wss://gated.example".into()]]),
    )
    .await;
    let setup = runtime.account_setup();
    let proposed = setup
        .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
        .await
        .unwrap();
    let basis = proposed
        .proposal
        .as_ref()
        .unwrap()
        .previous_event_id
        .clone();
    assert!(basis.is_some());
    // At approval the relay holding the proposal's record times out, and an
    // indexer that answers holds only an older copy.
    network.events.lock().retain(|event| event.kind != 10050);
    network.public_indexer_events.lock().push(signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://older.example".into()]],
        "",
        unix_now_seconds() - 100,
    ));
    network
        .inspection_errors
        .lock()
        .insert("healthy.example".into(), DirectoryInspectionError::TimedOut);
    let result = setup
        .approve_onboarding_repair(&id, proposed.revision)
        .await
        .unwrap();
    assert!(network.attempts.lock().is_empty());
    let state = &result.steps[OnboardingStep::InboxRelays.index()];
    assert_eq!(state.status, OnboardingStatus::RetryableFailure);
    assert!(state.findings.iter().any(|f| {
        f.issue == OnboardingIssue::TimedOut
            && f.context == OnboardingFindingContext::RepairApproval
    }));
    assert!(
        !state
            .findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::RecordChanged)
    );
    let checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_eq!(
        checkpoint.records[OnboardingStep::InboxRelays.index()]
            .as_ref()
            .map(|event| event.id.clone()),
        basis
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_relay_the_account_declares_vouches_while_public_indexers_fail() {
    use transport_nostr::DirectoryInspectionError;

    let (_dir, runtime, network, keys, id) = fixture().await;
    fail_public_indexers(&network);
    network
        .inspection_errors
        .lock()
        .insert("dead.example".into(), DirectoryInspectionError::Unreachable);
    // The account declares the host's discovery relay, so its empty answer
    // counts in the lookup and again at approval.
    let snapshot = inbox_step(
        &runtime,
        &network,
        &keys,
        &id,
        vec![
            vec!["r".into(), "wss://index.example".into()],
            vec!["r".into(), "wss://dead.example".into()],
        ],
        None,
    )
    .await;
    let state = &snapshot.steps[OnboardingStep::InboxRelays.index()];
    assert_eq!(state.status, OnboardingStatus::RetryableFailure);
    assert!(offers_relay_edits(state), "{:?}", state.actions);
    let setup = runtime.account_setup();
    let proposed = setup
        .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
        .await
        .unwrap();
    assert!(proposed.proposal.as_ref().unwrap().inconclusive);
    setup
        .approve_onboarding_repair(&id, proposed.revision)
        .await
        .unwrap();
    let published = network.attempts.lock()[0].clone();
    assert_eq!(published.kind, 10050);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_lookup_offers_no_relay_edit() {
    // Nothing answers, or only the host's own relays answer while every
    // public indexer fails: nothing vouches that the lists are absent.
    for only_host_answers in [false, true] {
        let (_dir, runtime, network, _keys, id) = fixture().await;
        if only_host_answers {
            fail_public_indexers(&network);
        } else {
            network.fail_reads.store(true, Ordering::SeqCst);
        }
        let setup = runtime.account_setup();
        setup.run_onboarding(&id).await.unwrap();
        setup
            .continue_onboarding_without(&id, OnboardingStep::Profile)
            .await
            .unwrap();
        let snapshot = setup
            .continue_onboarding_without(&id, OnboardingStep::Follows)
            .await
            .unwrap();
        let state = &snapshot.steps[OnboardingStep::Relays.index()];
        assert_eq!(state.status, OnboardingStatus::RetryableFailure);
        assert!(
            !state.actions.contains(&OnboardingAction::EditRelays)
                && !state
                    .actions
                    .contains(&OnboardingAction::UseRecommendedRelays),
            "{:?}",
            state.actions
        );
        assert!(
            setup
                .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
                .await
                .is_err()
        );
        assert!(
            setup
                .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
                .await
                .is_err()
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repairs_publish_to_host_and_declared_relays_never_to_indexers() {
    let (dir, first, network, _keys, id) = fixture().await;
    missing_relays(&first, &id).await;
    let proposal = first
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    // The approval searches the indexers; the repair is not sent to them.
    network.zero_acks.store(true, Ordering::SeqCst);
    first
        .account_setup()
        .approve_onboarding_repair(&id, proposal.revision)
        .await
        .unwrap();
    first.shutdown_and_close().await.unwrap();
    // A retry of the signed repair after restart publishes the same way.
    let second = runtime(dir.path(), network.clone());
    let mut c = second
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    network.zero_acks.store(false, Ordering::SeqCst);
    assert!(
        second
            .accounts()
            .account_setup()
            .publish_onboarding_repair(&mut c)
            .await
            .unwrap()
    );
    let indexers = crate::MarmotDeployment::white_noise().discovery_indexer_endpoints();
    let published = network.published_endpoints.lock().clone();
    assert_eq!(published.len(), 2);
    for endpoints in published {
        assert!(endpoints.iter().any(|e| e.contains("index.example")));
        assert!(endpoints.iter().all(|endpoint| {
            !indexers
                .iter()
                .any(|indexer| relay_key(&indexer.0) == relay_key(endpoint))
        }));
    }
    second.shutdown_and_close().await.unwrap();
}

#[test]
fn public_indexers_join_discovery_except_on_loopback_routes() {
    let indexers = crate::MarmotDeployment::white_noise().discovery_indexer_endpoints();
    let mut sources = vec![
        "wss://index.example".to_owned(),
        format!("{}/", indexers[0].0),
    ];
    append_public_indexers(&mut sources, &options(), &indexers);
    assert_eq!(sources.len(), 1 + indexers.len());
    assert!(indexers.iter().all(|indexer| {
        sources
            .iter()
            .filter(|source| relay_key(source) == relay_key(&indexer.0))
            .count()
            == 1
    }));

    let mut full = (0..MAX_RELAYS)
        .map(|n| format!("wss://relay{n}.example"))
        .collect::<Vec<_>>();
    append_public_indexers(&mut full, &options(), &indexers);
    // Indexers are never trimmed to fit; inspection reports the overflow.
    assert_eq!(full.len(), MAX_RELAYS + indexers.len());

    for loopback in [
        "ws://127.0.0.1:7777",
        "ws://localhost:7777",
        "ws://[::1]:7777",
    ] {
        let local = OnboardingOptions {
            default_relays: vec![loopback.into()],
            discovery_relays: vec![loopback.into()],
            ..OnboardingOptions::default()
        };
        let mut sources = local.discovery_relays.clone();
        append_public_indexers(&mut sources, &local, &indexers);
        assert_eq!(sources, [loopback]);
        // A loopback inbox route alone also marks a development setup.
        let local_inbox = OnboardingOptions {
            inbox_relays: vec![loopback.into()],
            ..options()
        };
        let mut sources = local_inbox.discovery_relays.clone();
        append_public_indexers(&mut sources, &local_inbox, &indexers);
        assert_eq!(sources, local_inbox.discovery_relays);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_discovery_never_authorizes_default_replacement() {
    let (_dir, runtime, network, _keys, id) = fixture().await;
    network.fail_reads.store(true, Ordering::SeqCst);
    let result = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(result.steps[0].status, OnboardingStatus::RetryableFailure);
    runtime
        .account_setup()
        .continue_onboarding_without(&id, OnboardingStep::Profile)
        .await
        .unwrap();
    let result = runtime
        .account_setup()
        .continue_onboarding_without(&id, OnboardingStep::Follows)
        .await
        .unwrap();
    assert_eq!(result.steps[2].status, OnboardingStatus::RetryableFailure);
    assert!(
        runtime
            .account_setup()
            .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
            .await
            .is_err()
    );
    assert!(network.attempts.lock().is_empty());
    network.fail_reads.store(false, Ordering::SeqCst);
    let missing = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let finding = missing.steps[OnboardingStep::Relays.index()]
        .findings
        .iter()
        .find(|finding| finding.issue == OnboardingIssue::Missing)
        .unwrap();
    assert_eq!(finding.context, OnboardingFindingContext::RecordDiscovery);
    assert!(finding.actions.contains(&OnboardingAction::EditRelays));
    assert!(
        finding
            .actions
            .contains(&OnboardingAction::UseRecommendedRelays)
    );
    assert!(!finding.actions.contains(&OnboardingAction::ApproveRepair));
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newest_malformed_profile_is_not_hidden_by_older_valid_metadata() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    network.events.lock().extend([
        signed(
            &keys,
            0,
            vec![],
            "{\"name\":\"older\"}",
            unix_now_seconds() - 2,
        ),
        signed(&keys, 0, vec![], "[]", unix_now_seconds() - 1),
    ]);
    let result = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        result.steps[0].findings[0].issue,
        OnboardingIssue::Malformed
    );
    assert_eq!(result.steps[0].status, OnboardingStatus::NeedsInput);
    runtime.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn future_dated_record_is_inconclusive_and_cannot_be_repaired_automatically() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    network
        .events
        .lock()
        .push(signed(&keys, 0, vec![], "{}", unix_now_seconds() + 3600));
    let result = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        result.steps[0].findings[0].issue,
        OnboardingIssue::FutureDated
    );
    assert_eq!(result.steps[0].status, OnboardingStatus::RetryableFailure);
    assert!(
        !result.steps[0]
            .actions
            .contains(&OnboardingAction::EditProfile)
    );
    runtime.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_ack_repair_survives_restart_and_retries_exact_signed_bytes() {
    let (dir, first, network, _keys, id) = fixture().await;
    missing_relays(&first, &id).await;
    let proposal = first
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    network.zero_acks.store(true, Ordering::SeqCst);
    let result = first
        .account_setup()
        .approve_onboarding_repair(&id, proposal.revision)
        .await
        .unwrap();
    assert_eq!(result.steps[2].status, OnboardingStatus::RetryableFailure);
    let finding = &result.steps[OnboardingStep::Relays.index()].findings[0];
    assert_eq!(finding.issue, OnboardingIssue::PublicationFailed);
    assert_eq!(finding.context, OnboardingFindingContext::RepairPublication);
    assert_eq!(finding.purpose, OnboardingCheckPurpose::EventPublication);
    assert_eq!(finding.outcome, OnboardingCheckOutcome::Unknown);
    assert_eq!(finding.actions, [OnboardingAction::Retry]);
    assert_eq!(finding.observed_revision, Some(result.revision));
    let expected = network.attempts.lock()[0].clone();
    assert!(expected.sig.is_some());
    first.shutdown_and_close().await.unwrap();
    let second = runtime(dir.path(), network.clone());
    let mut c = second
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(c.approved);
    assert_eq!(c.signed_repair, Some(expected.clone()));
    network.zero_acks.store(false, Ordering::SeqCst);
    assert!(
        second
            .accounts()
            .account_setup()
            .publish_onboarding_repair(&mut c)
            .await
            .unwrap()
    );
    assert_eq!(network.attempts.lock()[1], expected);
    assert!(
        c.snapshot.steps[OnboardingStep::KeyPackage.index()].status == OnboardingStatus::Pending
            && !c.snapshot.ready
    );
    second.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_publication_retains_approval_and_signed_bytes() {
    let (_dir, runtime, network, _keys, id) = fixture().await;
    missing_relays(&runtime, &id).await;
    let proposal = runtime
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    network.block_publish.store(true, Ordering::SeqCst);
    let manager = runtime.accounts();
    let account = id.clone();
    let task = tokio::spawn(async move {
        manager
            .account_setup()
            .approve_onboarding_repair(&account, proposal.revision)
            .await
    });
    network.publishing.notified().await;
    task.abort();
    let _ = task.await;
    let c = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(c.approved);
    assert_eq!(c.signed_repair, Some(network.attempts.lock()[0].clone()));
    assert!(
        runtime
            .account_setup()
            .cancel_onboarding_repair(&id)
            .await
            .is_err()
    );
    runtime.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optional_repairs_preserve_unknown_profile_fields_and_follow_tag_metadata() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let mut c = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.records[0] = Some(signed(
        &keys,
        0,
        vec![vec!["client".into(), "keep".into()]],
        "{\"name\":7,\"custom\":{\"keep\":true},\"website\":\"https://example.com\"}",
        unix_now_seconds() - 1,
    ));
    let mut proposal = OnboardingRepairProposal {
        step: OnboardingStep::Profile,
        revision: 1,
        previous_event_id: None,
        read_relays: vec![],
        write_relays: vec![],
        profile: Some(UserProfileMetadata {
            name: Some("fixed".into()),
            ..Default::default()
        }),
        follows: None,
        relay_repair: None,
        inconclusive: false,
        unusable_routes: BTreeMap::new(),
    };
    let (tags, content, _) = relay_repair_event(&c, &proposal);
    let json: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert_eq!(json["custom"]["keep"], true);
    assert_eq!(json["name"], "fixed");
    assert_eq!(json["website"], "https://example.com");
    assert_eq!(tags[0][1], "keep");
    let retained = nostr::prelude::Keys::generate().public_key().to_hex();
    c.records[1] = Some(signed(
        &keys,
        3,
        vec![
            vec![
                "p".into(),
                retained.clone(),
                "wss://hint.example".into(),
                "petname".into(),
            ],
            vec!["p".into(), "bad".into()],
            vec!["client".into(), "keep".into()],
        ],
        "opaque legacy content",
        unix_now_seconds() - 1,
    ));
    proposal.step = OnboardingStep::Follows;
    proposal.profile = None;
    proposal.follows = Some(vec![retained]);
    let (tags, content, _) = relay_repair_event(&c, &proposal);
    assert_eq!(tags[0][3], "petname");
    assert_eq!(tags.len(), 2);
    assert_eq!(content, "opaque legacy content");
    runtime.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_or_future_checkpoint_fails_closed() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.version += 1;
    manager
        .app
        .account_home()
        .set_account_onboarding(&id, &serde_json::to_vec(&c).unwrap())
        .unwrap();
    assert!(manager.account_setup().onboarding_snapshot(&id).is_err());
    assert!(manager.reconcile().await.is_ok());
    assert!(!manager.managed_accounts().unwrap()[0].running);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_import_without_detailed_checkpoint_remains_gated() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(directory.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_bech32().unwrap();
    let id = keys.public_key().to_hex();
    let manager = runtime.accounts();
    manager
        .app
        .account_home()
        .import_nostr_account_for_onboarding(&secret)
        .unwrap();
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(
        !manager
            .setup_records()
            .onboarding_worker_allowed(&id)
            .unwrap()
    );
    assert!(matches!(
        manager.setup_records().require_onboarding_complete(&id),
        Err(AppError::OnboardingRequired)
    ));
    let resumed = manager
        .account_setup()
        .begin_onboarding(Zeroizing::new(secret), options())
        .await
        .unwrap();
    assert_eq!(resumed.account_id_hex, id);
    assert!(!resumed.ready);
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_checkpoint_resumes_interrupted_journal_cleanup() {
    let (_directory, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in [
        OnboardingStep::Profile,
        OnboardingStep::Follows,
        OnboardingStep::Relays,
        OnboardingStep::InboxRelays,
        OnboardingStep::SingleDevice,
        OnboardingStep::KeyPackage,
    ] {
        c.set(step, OnboardingStatus::Passed, Vec::new());
    }
    c.setup_cleanup_pending = true;
    manager
        .app
        .account_home()
        .set_account_setup_phase(&id, AccountSetupPhase::KeyPackagePublicationConfirmed)
        .unwrap();
    manager.account_setup().save_onboarding(&mut c).unwrap();
    assert!(
        manager
            .app
            .account_home()
            .account_setup_state(&id)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        runtime.account_setup_readiness(&id).unwrap(),
        AccountSetupReadiness::Publishing
    );
    assert!(
        manager
            .account_setup()
            .run_onboarding(&id)
            .await
            .unwrap()
            .ready
    );
    assert!(
        manager
            .app
            .account_home()
            .account_setup_state(&id)
            .unwrap()
            .is_none()
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_url_validation_and_explicit_clear_preserve_unrelated_fields() {
    let (_directory, runtime, _network, keys, id) = fixture().await;
    let mut c = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    let record = signed(
        &keys,
        0,
        vec![],
        "{\"picture\":\"file:///private/avatar\",\"custom\":true}",
        unix_now_seconds(),
    );
    assert_eq!(
        validate_onboarding_record(&record),
        vec![finding(OnboardingIssue::Malformed)]
    );
    for unsafe_link in [
        "mailto:me@example.com",
        "javascript:alert(1)",
        "javascript:1",
        "javascript:/alert(1)",
        "file:/etc/passwd",
        "localhost:3000",
        "https://example.com:bad",
        "//file:/etc/passwd",
        "//javascript:1",
        "\\\\javascript:1",
        "\u{00a0}javascript:1",
        "example.com:/x",
        "https://user:secret@example.com",
    ] {
        let content = serde_json::json!({ "website": unsafe_link }).to_string();
        assert_eq!(
            validate_onboarding_record(&signed(&keys, 0, vec![], &content, unix_now_seconds())),
            vec![finding(OnboardingIssue::Malformed)],
            "{unsafe_link}"
        );
    }
    // A bare host, as other clients publish it, reads as https.
    let schemeless = signed(
        &keys,
        0,
        vec![],
        "{\"website\":\"www.example.com\",\"banner\":\"cdn.example.com:8443/b.png\",\"picture\":\"file:///private/avatar\",\"custom\":true}",
        unix_now_seconds(),
    );
    assert_eq!(
        validate_onboarding_record(&signed(
            &keys,
            0,
            vec![],
            "{\"website\":\"www.example.com\",\"banner\":\"cdn.example.com:8443/b.png\"}",
            unix_now_seconds(),
        )),
        Vec::new()
    );
    c.records[0] = Some(schemeless);
    let proposal = OnboardingRepairProposal {
        step: OnboardingStep::Profile,
        revision: 1,
        previous_event_id: None,
        read_relays: vec![],
        write_relays: vec![],
        profile: Some(UserProfileMetadata {
            picture: Some(String::new()),
            ..Default::default()
        }),
        follows: None,
        relay_repair: None,
        inconclusive: false,
        unusable_routes: BTreeMap::new(),
    };
    let (_, content, _) = relay_repair_event(&c, &proposal);
    let json: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert!(json.get("picture").is_none());
    assert_eq!(json["custom"], true);
    assert_eq!(json["website"], "https://www.example.com");
    assert_eq!(json["banner"], "https://cdn.example.com:8443/b.png");
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_device_notice_distinguishes_empty_failed_and_invalid_discovery_without_publishing()
{
    let (_directory, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    let assert_no_capability_claim = |checkpoint: &OnboardingCheckpoint| {
        assert!(
            checkpoint.snapshot.steps[OnboardingStep::SingleDevice.index()]
                .findings
                .iter()
                .all(|finding| finding.issue != OnboardingIssue::MultiDeviceUnsupported)
        );
    };
    manager
        .account_setup()
        .check_onboarding_single_device(&mut c)
        .await
        .unwrap();
    let notice = c.snapshot.single_device_notice.as_ref().unwrap();
    assert_eq!(notice.discovery, OnboardingDeviceDiscovery::NoneFound);
    assert!(notice.discovery_complete);
    assert_no_capability_claim(&c);
    assert_eq!(
        c.snapshot.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert!(
        c.snapshot.steps[OnboardingStep::SingleDevice.index()]
            .actions
            .contains(&OnboardingAction::CancelOnboarding)
    );
    network.fail_reads.store(true, Ordering::SeqCst);
    manager
        .account_setup()
        .check_onboarding_single_device(&mut c)
        .await
        .unwrap();
    let notice = c.snapshot.single_device_notice.as_ref().unwrap();
    assert_eq!(notice.discovery, OnboardingDeviceDiscovery::Unknown);
    assert!(!notice.discovery_complete);
    assert_no_capability_claim(&c);
    network.fail_reads.store(false, Ordering::SeqCst);
    network.events.lock().push(signed(
        &keys,
        30443,
        vec![vec!["d".into(), "foreign".into()]],
        "malformed",
        unix_now_seconds(),
    ));
    manager
        .account_setup()
        .check_onboarding_single_device(&mut c)
        .await
        .unwrap();
    assert_eq!(
        c.snapshot.single_device_notice.as_ref().unwrap().discovery,
        OnboardingDeviceDiscovery::OtherInstallationPossible
    );
    assert!(
        c.snapshot.steps[OnboardingStep::SingleDevice.index()]
            .findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::Malformed)
    );
    assert_no_capability_claim(&c);
    manager.account_setup().save_onboarding(&mut c).unwrap();
    for finding in &c.snapshot.steps[OnboardingStep::SingleDevice.index()].findings {
        assert_eq!(finding.observed_revision, Some(c.snapshot.revision));
    }
    network.events.lock().clear();
    network.events.lock().push(signed(
        &keys,
        30443,
        vec![vec!["d".into(), "future".into()]],
        "ignored",
        unix_now_seconds() + 600,
    ));
    manager
        .account_setup()
        .check_onboarding_single_device(&mut c)
        .await
        .unwrap();
    assert_eq!(
        c.snapshot.single_device_notice.as_ref().unwrap().discovery,
        OnboardingDeviceDiscovery::OtherInstallationPossible
    );
    assert!(
        c.snapshot.steps[OnboardingStep::SingleDevice.index()]
            .findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::FutureDated)
    );
    assert_no_capability_claim(&c);
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_notice_checkpoint_upgrade_gates_incomplete_publication_and_preserves_completed_accounts()
 {
    let (_directory, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.version = 1;
    c.snapshot.steps.remove(4);
    c.records.remove(4);
    for step in &mut c.snapshot.steps {
        step.status = OnboardingStatus::Passed;
    }
    c.snapshot.steps[4].status = OnboardingStatus::Checking;
    manager
        .app
        .account_home()
        .set_account_onboarding(&id, &serde_json::to_vec(&c).unwrap())
        .unwrap();
    let upgraded = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_eq!(upgraded.version, ONBOARDING_VERSION);
    assert_eq!(
        upgraded.snapshot.steps[4].step,
        OnboardingStep::SingleDevice
    );
    assert_eq!(upgraded.snapshot.steps[5].status, OnboardingStatus::Pending);
    assert!(
        !manager
            .setup_records()
            .onboarding_worker_allowed(&id)
            .unwrap()
    );
    c.snapshot.ready = true;
    c.snapshot.steps[4].status = OnboardingStatus::Passed;
    manager
        .app
        .account_home()
        .set_account_onboarding(&id, &serde_json::to_vec(&c).unwrap())
        .unwrap();
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .unwrap()
            .ready
    );
    assert!(
        manager
            .setup_records()
            .onboarding_worker_allowed(&id)
            .unwrap()
    );
    runtime.shutdown_and_close().await.unwrap();
}

fn repair_archive_bytes(root: &std::path::Path, id: &str) -> Vec<Vec<u8>> {
    std::fs::read(
        root.join("accounts")
            .join(id)
            .join("onboarding-cancelled.json"),
    )
    .into_iter()
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_repair_cancellation_preserves_evidence_and_requires_fresh_approval() {
    let (dir, first, network, keys, id) = fixture().await;
    missing_relays(&first, &id).await;
    let proposal = first
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    network.zero_acks.store(true, Ordering::SeqCst);
    first
        .account_setup()
        .approve_onboarding_repair(&id, proposal.revision)
        .await
        .unwrap();
    let signed = network.attempts.lock()[0].clone();
    let mut subscription = first.account_setup().subscribe_onboarding(&id).unwrap();
    first.account_setup().cancel_onboarding(&id).await.unwrap();
    let terminal = subscription.recv().await.unwrap();
    assert!(terminal.cancellation_pending && !terminal.ready);
    assert!(subscription.recv().await.is_none());
    assert!(first.accounts().resolve(&id).unwrap().signed_out);
    assert!(
        first
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(!first.accounts().managed_accounts().unwrap()[0].running);
    let archives = repair_archive_bytes(dir.path(), &id);
    assert_eq!(archives.len(), 1);
    let archived: OnboardingCheckpoint = serde_json::from_slice(&archives[0]).unwrap();
    assert!(archived.approved);
    assert_eq!(archived.signed_repair, Some(signed.clone()));
    first.shutdown_and_close().await.unwrap();
    let reopened = runtime(dir.path(), network.clone());
    let resumed = reopened
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    assert!(!resumed.ready && !resumed.cancellation_pending);
    assert!(resumed.proposal.is_none());
    assert!(resumed.revision > archived.snapshot.revision);
    reopened.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(network.attempts.lock().len(), 1);
    assert!(
        reopened
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .signed_repair
            .is_none()
    );
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_onboarding_can_be_cancelled_before_open_chats() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in c.snapshot.steps.clone() {
        c.set(step.step, OnboardingStatus::Passed, vec![]);
    }
    manager.account_setup().save_onboarding(&mut c).unwrap();
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .unwrap()
            .ready
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(manager.resolve(&id).unwrap().signed_out);
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(!manager.managed_accounts().unwrap()[0].running);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_removal_drops_the_update_channel_and_a_failed_one_keeps_it() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut subscription = manager.account_setup().subscribe_onboarding(&id).unwrap();
    let has_channel = || {
        manager
            .setup
            .onboarding_updates
            .lock()
            .unwrap()
            .contains_key(&id)
    };
    assert!(has_channel());
    // The tombstone namespace is a file, so the account directory cannot move
    // into it: the removal fails before its commit point.
    let obstruction = manager
        .app_for_test()
        .account_home()
        .root()
        .join(".wipe-tombstones");
    fs_private::write_private(&obstruction, b"synthetic pre-commit failure").unwrap();
    assert!(manager.remove_account(&id).await.is_err());
    assert!(manager.resolve(&id).is_ok());
    assert!(has_channel());
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    manager.account_setup().save_onboarding(&mut c).unwrap();
    assert_eq!(
        subscription.recv().await.unwrap().revision,
        c.snapshot.revision
    );
    std::fs::remove_file(&obstruction).unwrap();
    manager.remove_account(&id).await.unwrap();
    assert!(!has_channel());
    assert!(subscription.recv().await.is_none());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successive_cancellations_replace_latest_even_if_publication_is_uncertain() {
    let (dir, runtime, network, keys, id) = fixture().await;
    missing_relays(&runtime, &id).await;
    let first = runtime
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    network.zero_acks.store(true, Ordering::SeqCst);
    runtime
        .account_setup()
        .approve_onboarding_repair(&id, first.revision)
        .await
        .unwrap();
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    let after_first = repair_archive_bytes(dir.path(), &id);
    assert_eq!(after_first.len(), 1);
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    missing_relays(&runtime, &id).await;
    let second = runtime
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    runtime
        .account_setup()
        .approve_onboarding_repair(&id, second.revision)
        .await
        .unwrap();
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    let latest = repair_archive_bytes(dir.path(), &id);
    assert_eq!(latest.len(), 1);
    assert_ne!(latest, after_first);
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    let latest = repair_archive_bytes(dir.path(), &id);
    assert_eq!(latest.len(), 1);
    assert_ne!(latest, after_first);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_during_blocked_publish_does_not_start_another_send() {
    let (_dir, runtime, network, _keys, id) = fixture().await;
    missing_relays(&runtime, &id).await;
    let proposal = runtime
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    network.block_publish.store(true, Ordering::SeqCst);
    let manager = runtime.accounts();
    let account = id.clone();
    let revision = proposal.revision;
    let task = tokio::spawn({
        let manager = manager.clone();
        async move {
            manager
                .account_setup()
                .approve_onboarding_repair(&account, revision)
                .await
        }
    });
    network.publishing.notified().await;
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    task.abort();
    let _ = task.await;
    assert_eq!(network.attempts.lock().len(), 1);
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(manager.resolve(&id).unwrap().signed_out);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_cancellation_blocks_begin_until_cleanup_finishes() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.snapshot.cancellation_pending = true;
    manager.account_setup().save_onboarding(&mut c).unwrap();
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .is_err()
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .is_ok()
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_account_is_not_auto_signed_in_on_reopen() {
    let (dir, first, network, _keys, id) = fixture().await;
    first.account_setup().cancel_onboarding(&id).await.unwrap();
    first.shutdown_and_close().await.unwrap();
    let reopened = runtime(dir.path(), network);
    reopened.reconcile_accounts().await.unwrap();
    let account = reopened.accounts().resolve(&id).unwrap();
    assert!(account.signed_out);
    assert!(!reopened.accounts().managed_accounts().unwrap()[0].running);
    reopened.shutdown_and_close().await.unwrap();
}

async fn approve_blocked_repair(
    runtime: &MarmotAppRuntime,
    network: &Network,
    id: &str,
    step: OnboardingStep,
) -> (
    OnboardingSnapshot,
    tokio::task::JoinHandle<Result<OnboardingSnapshot, AppError>>,
) {
    let manager = runtime.accounts();
    let proposal = match step {
        OnboardingStep::Profile => {
            manager.account_setup().run_onboarding(id).await.unwrap();
            manager
                .account_setup()
                .propose_onboarding_profile(
                    id,
                    UserProfileMetadata {
                        name: Some("repair".into()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
        }
        OnboardingStep::Follows => {
            manager.account_setup().run_onboarding(id).await.unwrap();
            manager
                .account_setup()
                .continue_onboarding_without(id, OnboardingStep::Profile)
                .await
                .unwrap();
            manager
                .account_setup()
                .propose_onboarding_follows(
                    id,
                    vec![nostr::prelude::Keys::generate().public_key().to_hex()],
                )
                .await
                .unwrap()
        }
        OnboardingStep::Relays => {
            missing_relays(runtime, id).await;
            manager
                .account_setup()
                .propose_onboarding_relays(id, OnboardingStep::Relays, None)
                .await
                .unwrap()
        }
        OnboardingStep::InboxRelays => {
            missing_relays(runtime, id).await;
            let mut checkpoint = manager
                .setup_records()
                .onboarding_checkpoint(id)
                .unwrap()
                .unwrap();
            checkpoint.set(OnboardingStep::Relays, OnboardingStatus::Passed, vec![]);
            checkpoint.set(
                OnboardingStep::InboxRelays,
                OnboardingStatus::NeedsInput,
                vec![finding(OnboardingIssue::Missing)],
            );
            manager
                .account_setup()
                .save_onboarding(&mut checkpoint)
                .unwrap();
            manager
                .account_setup()
                .propose_onboarding_relays(id, OnboardingStep::InboxRelays, None)
                .await
                .unwrap()
        }
        _ => panic!("unsupported repair step"),
    };
    network.block_publish.store(true, Ordering::SeqCst);
    let account = id.to_owned();
    let revision = proposal.revision;
    let task = tokio::spawn({
        let manager = manager.clone();
        async move {
            manager
                .account_setup()
                .approve_onboarding_repair(&account, revision)
                .await
        }
    });
    network.publishing.notified().await;
    (proposal, task)
}

async fn assert_cancelled_and_fresh(
    runtime: &MarmotAppRuntime,
    network: &Network,
    keys: &nostr::prelude::Keys,
    id: &str,
    previous_sends: usize,
) {
    let manager = runtime.accounts();
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(id)
            .unwrap()
            .is_none()
    );
    assert!(manager.resolve(id).unwrap().signed_out);
    assert!(!manager.managed_accounts().unwrap()[0].running);
    assert_eq!(network.attempts.lock().len(), previous_sends);
    let resumed = manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    assert!(!resumed.ready && !resumed.cancellation_pending && resumed.proposal.is_none());
    manager.account_setup().run_onboarding(id).await.unwrap();
    assert_eq!(network.attempts.lock().len(), previous_sends);
}

#[tokio::test(flavor = "multi_thread")]
async fn late_publish_responses_do_not_resurrect_cancelled_repairs() {
    for (step, zero_acks) in [
        (OnboardingStep::Profile, false),
        (OnboardingStep::Follows, true),
        (OnboardingStep::Relays, false),
        (OnboardingStep::InboxRelays, true),
    ] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        network.zero_acks.store(zero_acks, Ordering::SeqCst);
        let (_proposal, task) = approve_blocked_repair(&runtime, &network, &id, step).await;
        runtime
            .account_setup()
            .cancel_onboarding(&id)
            .await
            .unwrap();
        network.block_publish.store(false, Ordering::SeqCst);
        network.release_publish.notify_waiters();
        let _ = task.await.unwrap();
        let sends = network.attempts.lock().len();
        assert_cancelled_and_fresh(&runtime, &network, &keys, &id, sends).await;
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn late_publish_does_not_overwrite_a_newer_attempt() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let (_proposal, task) =
        approve_blocked_repair(&runtime, &network, &id, OnboardingStep::Relays).await;
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    let first_attempt = runtime
        .accounts()
        .app
        .account_home()
        .cancelled_account_onboarding(&id)
        .unwrap()
        .unwrap();
    let first: OnboardingCheckpoint = serde_json::from_slice(&first_attempt).unwrap();
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    let newer = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_ne!(newer.attempt_start_revision, first.attempt_start_revision);
    network.block_publish.store(false, Ordering::SeqCst);
    network.release_publish.notify_waiters();
    let _ = task.await.unwrap();
    let after = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_eq!(after.attempt_start_revision, newer.attempt_start_revision);
    assert!(!after.approved && after.signed_repair.is_none());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_during_blocked_publish_releases_begin_without_aborting_caller() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let (_proposal, task) =
        approve_blocked_repair(&runtime, &network, &id, OnboardingStep::Relays).await;
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    let signed = network.attempts.lock()[0].clone();
    tokio::time::timeout(
        Duration::from_secs(2),
        runtime.account_setup().begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let queued = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Profile)
        .await;
    assert!(queued.is_err());
    let archives = {
        let cancelled = runtime
            .accounts()
            .app
            .account_home()
            .cancelled_account_onboarding(&id)
            .unwrap()
            .unwrap();
        let archived: OnboardingCheckpoint = serde_json::from_slice(&cancelled).unwrap();
        archived
    };
    assert!(archives.approved);
    assert_eq!(archives.signed_repair, Some(signed));
    let _ = task.await;
    runtime.shutdown_and_close().await.unwrap();
}

#[derive(Clone)]
struct BlockingSigner {
    keys: nostr::prelude::Keys,
    block: Arc<AtomicBool>,
    started: Arc<Notify>,
}

impl std::fmt::Debug for BlockingSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingSigner").finish_non_exhaustive()
    }
}

impl transport_nostr_peeler::MarmotNostrSigner for BlockingSigner {
    fn get_public_key(
        &self,
    ) -> transport_nostr_peeler::SignerFuture<
        '_,
        Result<nostr::prelude::PublicKey, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::get_public_key(&self.keys)
    }
    fn sign_event(
        &self,
        unsigned: nostr::prelude::UnsignedEvent,
    ) -> transport_nostr_peeler::SignerFuture<
        '_,
        Result<nostr::prelude::Event, transport_nostr_peeler::MarmotSignerError>,
    > {
        let keys = self.keys.clone();
        let block = self.block.clone();
        let started = self.started.clone();
        Box::pin(async move {
            started.notify_one();
            if block.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            transport_nostr_peeler::MarmotNostrSigner::sign_event(&keys, unsigned).await
        })
    }
    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip04_encrypt(&self.keys, public_key, content)
    }
    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip04_decrypt(&self.keys, public_key, payload)
    }
    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip44_encrypt(&self.keys, public_key, content)
    }
    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip44_decrypt(&self.keys, public_key, payload)
    }
}

impl cgka_engine::account_identity_proof::AccountIdentityProofSigner for BlockingSigner {
    fn sign_account_identity_proof(
        &self,
        request: &cgka_engine::account_identity_proof::AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match test signer".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

impl cgka_engine::account_identity_proof::AccountIdentityProofV3ClassicalSigner for BlockingSigner {
    fn sign_account_identity_proof_v3(
        &self,
        request: &cgka_engine::account_identity_proof::AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match test signer".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

#[tokio::test(start_paused = true)]
async fn repair_signature_timeout_preserves_approval_for_retry_after_reconnect() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(directory.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let block = Arc::new(AtomicBool::new(true));
    let signer = BlockingSigner {
        keys,
        block: block.clone(),
        started: Arc::new(Notify::new()),
    };
    let setup = runtime.account_setup();
    setup
        .begin_external_signer_onboarding(id.clone(), signer.clone(), options())
        .await
        .unwrap();
    missing_relays(&runtime, &id).await;
    let preview = setup
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    let snapshot = timeout(
        REPAIR_SIGN_WAIT + Duration::from_secs(1),
        setup.approve_onboarding_repair(&id, preview.revision),
    )
    .await
    .expect("repair signing is bounded")
    .unwrap();
    let state = &snapshot.steps[OnboardingStep::Relays.index()];
    assert_eq!(state.status, OnboardingStatus::WaitingForSigner);
    let finding = &state.findings[0];
    assert_eq!(finding.issue, OnboardingIssue::SignerUnavailable);
    assert_eq!(finding.context, OnboardingFindingContext::RepairPublication);
    assert_eq!(finding.purpose, OnboardingCheckPurpose::EventPublication);
    assert_eq!(finding.outcome, OnboardingCheckOutcome::Unknown);
    assert!(finding.actions.contains(&OnboardingAction::ReconnectSigner));
    assert!(finding.actions.contains(&OnboardingAction::Retry));
    assert_eq!(finding.observed_revision, Some(snapshot.revision));
    let checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(checkpoint.approved);
    assert!(checkpoint.signed_repair.is_none());
    assert!(network.attempts.lock().is_empty());
    block.store(false, Ordering::SeqCst);
    runtime.register_external_signer(&id, signer).await.unwrap();
    setup
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let attempts = network.attempts.lock().clone();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].kind, 10002);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_inbox_lookup_precedes_signer_availability_and_auth_probe() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let first = runtime(directory.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let signer = BlockingSigner {
        keys: keys.clone(),
        block: Arc::new(AtomicBool::new(false)),
        started: Arc::new(Notify::new()),
    };
    first
        .account_setup()
        .begin_external_signer_onboarding(id.clone(), signer.clone(), options())
        .await
        .unwrap();
    let now = unix_now_seconds();
    network.events.lock().extend([
        signed(&keys, 0, vec![], "{}", now),
        signed(&keys, 3, vec![], "", now),
        signed(
            &keys,
            10002,
            vec![vec!["r".into(), "wss://healthy.example".into()]],
            "",
            now,
        ),
    ]);
    first.shutdown_and_close().await.unwrap();
    let reopened = runtime(directory.path(), network.clone());
    let setup = reopened.account_setup();
    let inbox = OnboardingStep::InboxRelays;
    let snapshot = setup.run_onboarding(&id).await.unwrap();
    let state = &snapshot.steps[inbox.index()];
    assert_eq!(state.status, OnboardingStatus::NeedsInput);
    assert_eq!(state.findings[0].issue, OnboardingIssue::Missing);
    network.events.lock().push(signed(
        &keys,
        10050,
        vec![
            vec!["relay".into(), "wss://inbox-one.example".into()],
            vec!["relay".into(), "wss://inbox-two.example".into()],
        ],
        "",
        now,
    ));
    for relay in ["wss://inbox-one.example", "wss://inbox-two.example"] {
        network.inbox_authentication.lock().insert(
            relay_key(relay),
            Err(transport_nostr::DirectoryInspectionError::AuthenticationTimedOut),
        );
    }
    let check_waiting = |snapshot: OnboardingSnapshot| {
        let state = &snapshot.steps[inbox.index()];
        assert_eq!(state.status, OnboardingStatus::WaitingForSigner);
        assert!(state.actions.contains(&OnboardingAction::ReconnectSigner));
        assert!(state.actions.contains(&OnboardingAction::Retry));
        assert!(!state.actions.contains(&OnboardingAction::EditRelays));
        assert!(
            !state
                .actions
                .contains(&OnboardingAction::UseRecommendedRelays)
        );
        assert!(state.findings.iter().any(|finding| {
            finding.issue == OnboardingIssue::SignerUnavailable
                && finding.context == OnboardingFindingContext::DeclaredRoute
                && finding.actions.contains(&OnboardingAction::ReconnectSigner)
        }));
    };
    check_waiting(setup.retry_onboarding_step(&id, inbox).await.unwrap());
    reopened
        .register_external_signer(&id, signer)
        .await
        .unwrap();
    check_waiting(setup.retry_onboarding_step(&id, inbox).await.unwrap());
    let signers = network.inspection_signers.lock().clone();
    assert!(
        signers
            .iter()
            .any(|&(kind, signed)| kind == 10050 && !signed)
    );
    assert_eq!(
        signers
            .into_iter()
            .filter(|&(_, signed)| signed)
            .collect::<Vec<_>>(),
        vec![(1059, true)]
    );
    assert!(network.attempts.lock().is_empty());
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbox_retry_rotates_after_a_definite_authenticated_refusal() {
    assert_inbox_retry_fails_over_after_reopen(
        Some((
            transport_nostr::DirectoryInspectionError::AuthenticationRejected,
            OnboardingIssue::AccessRestricted,
        )),
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbox_retry_fails_over_when_the_preferred_relay_stops_answering() {
    assert_inbox_retry_fails_over_after_reopen(None, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbox_retry_rotates_when_the_relay_still_requires_authentication() {
    assert_inbox_retry_fails_over_after_reopen(
        Some((
            transport_nostr::DirectoryInspectionError::AuthenticationRequired,
            OnboardingIssue::AuthenticationRequired,
        )),
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbox_retry_keeps_its_place_when_discovery_catches_up_to_the_cache() {
    assert_inbox_retry_fails_over_after_reopen(
        Some((
            transport_nostr::DirectoryInspectionError::AuthenticationRejected,
            OnboardingIssue::AccessRestricted,
        )),
        true,
    )
    .await;
}

async fn assert_inbox_retry_fails_over_after_reopen(
    signed_failure: Option<(transport_nostr::DirectoryInspectionError, OnboardingIssue)>,
    start_with_cached_declaration: bool,
) {
    use transport_nostr::DirectoryInspectionError::{AuthenticationSignerFailed, TimedOut};

    let expected_signed_attempts = if signed_failure.is_some() { 4 } else { 3 };

    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let first = runtime(directory.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let signer = BlockingSigner {
        keys: keys.clone(),
        block: Arc::new(AtomicBool::new(false)),
        started: Arc::new(Notify::new()),
    };
    let inbox = OnboardingStep::InboxRelays;
    let relay_a = relay_key("wss://inbox-a.example");
    let relay_b = relay_key("wss://inbox-b.example");
    let now = unix_now_seconds();
    let inbox_tags = vec![
        vec!["relay".into(), relay_a.clone()],
        vec!["relay".into(), relay_b.clone()],
    ];
    if start_with_cached_declaration {
        let cached_event = signed(&keys, 10050, inbox_tags.clone(), "", now);
        let mut cached = crate::AccountRelayListStatus::empty();
        cached.inbox = crate::relay_list_state_from_event(&cached_event).unwrap();
        cached.refresh();
        first
            .accounts()
            .app
            .directory()
            .remember_directory_relay_lists(&id, &cached)
            .unwrap();
    }
    network.events.lock().extend([
        signed(&keys, 0, vec![], "{}", now),
        signed(&keys, 3, vec![], "", now),
        signed(
            &keys,
            10002,
            vec![vec!["r".into(), "wss://healthy.example".into()]],
            "",
            now,
        ),
        signed(
            &keys,
            10050,
            inbox_tags.clone(),
            "",
            if start_with_cached_declaration {
                now - 1
            } else {
                now
            },
        ),
    ]);
    network.inbox_authentication.lock().extend([
        (relay_a.clone(), Err(AuthenticationSignerFailed)),
        (relay_b.clone(), Ok(())),
    ]);

    let setup = first.account_setup();
    setup
        .begin_external_signer_onboarding(id.clone(), signer.clone(), options())
        .await
        .unwrap();
    for snapshot in [
        setup.run_onboarding(&id).await.unwrap(),
        setup.retry_onboarding_step(&id, inbox).await.unwrap(),
    ] {
        assert_eq!(
            snapshot.steps[inbox.index()].status,
            OnboardingStatus::WaitingForSigner
        );
        assert!(
            snapshot.steps[inbox.index()]
                .findings
                .iter()
                .any(|finding| {
                    finding.issue == OnboardingIssue::SignerUnavailable
                        && finding.endpoint.as_deref() == Some(relay_a.as_str())
                })
        );
    }
    if let Some((error, issue)) = signed_failure {
        network
            .inbox_authentication
            .lock()
            .insert(relay_a.clone(), Err(error));
        let refused = setup.retry_onboarding_step(&id, inbox).await.unwrap();
        let state = &refused.steps[inbox.index()];
        assert_eq!(state.status, OnboardingStatus::RetryableFailure);
        assert!(state.findings.iter().any(|finding| {
            finding.issue == issue && finding.endpoint.as_deref() == Some(relay_a.as_str())
        }));
    } else {
        network
            .inspection_errors
            .lock()
            .insert(relay_a.clone(), TimedOut);
    }
    first.shutdown_and_close().await.unwrap();
    if start_with_cached_declaration {
        network
            .events
            .lock()
            .push(signed(&keys, 10050, inbox_tags, "", now));
    }

    let reopened = runtime(directory.path(), network.clone());
    let setup = reopened.account_setup();
    let waiting = setup.retry_onboarding_step(&id, inbox).await.unwrap();
    assert!(waiting.steps[inbox.index()].findings.iter().any(|finding| {
        finding.issue == OnboardingIssue::SignerUnavailable
            && finding.endpoint.as_deref() == Some(relay_b.as_str())
    }));
    reopened
        .register_external_signer(&id, signer.clone())
        .await
        .unwrap();
    let recovered = setup.retry_onboarding_step(&id, inbox).await.unwrap();
    assert_eq!(
        recovered.steps[inbox.index()].status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        network
            .inspection_signers
            .lock()
            .iter()
            .filter(|(_, signed)| *signed)
            .count(),
        expected_signed_attempts,
    );
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_during_blocked_signer_allows_fresh_external_begin() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(directory.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let block = Arc::new(AtomicBool::new(false));
    let started = Arc::new(Notify::new());
    runtime
        .account_setup()
        .begin_external_signer_onboarding(
            id.clone(),
            BlockingSigner {
                keys: keys.clone(),
                block: block.clone(),
                started: started.clone(),
            },
            options(),
        )
        .await
        .unwrap();
    missing_relays(&runtime, &id).await;
    let proposal = runtime
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    block.store(true, Ordering::SeqCst);
    let task = tokio::spawn({
        let manager = runtime.accounts();
        let account = id.clone();
        let revision = proposal.revision;
        async move {
            manager
                .account_setup()
                .approve_onboarding_repair(&account, revision)
                .await
        }
    });
    started.notified().await;
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        runtime.account_setup().begin_external_signer_onboarding(
            id.clone(),
            BlockingSigner {
                keys: keys.clone(),
                block: Arc::new(AtomicBool::new(false)),
                started: Arc::new(Notify::new()),
            },
            options(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = task.await;
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_between_liveness_and_activation_keeps_account_signed_out() {
    let (_dir, runtime, network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in [
        OnboardingStep::Profile,
        OnboardingStep::Follows,
        OnboardingStep::Relays,
        OnboardingStep::InboxRelays,
        OnboardingStep::SingleDevice,
    ] {
        c.set(step, OnboardingStatus::Passed, vec![]);
    }
    manager.account_setup().save_onboarding(&mut c).unwrap();
    let hold = manager.account_setup().install_onboarding_activation_hold();
    let task = tokio::spawn({
        let manager = manager.clone();
        let account = id.clone();
        async move { manager.account_setup().run_onboarding(&account).await }
    });
    hold.wait_until_entered().await;
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    hold.release.notify_one();
    let _ = timeout(Duration::from_secs(2), task)
        .await
        .expect("retired onboarding operation did not stop")
        .unwrap();
    assert!(manager.resolve(&id).unwrap().signed_out);
    assert!(
        manager
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_between_liveness_and_publish_admission_does_not_send() {
    let (_dir, runtime, network, _keys, id) = fixture().await;
    missing_relays(&runtime, &id).await;
    let proposal = runtime
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    let hold = runtime
        .accounts()
        .account_setup()
        .install_onboarding_publication_hold();
    let task = tokio::spawn({
        let manager = runtime.accounts();
        let account = id.clone();
        let revision = proposal.revision;
        async move {
            manager
                .account_setup()
                .approve_onboarding_repair(&account, revision)
                .await
        }
    });
    hold.wait_until_entered().await;
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    hold.release.notify_one();
    let _ = timeout(Duration::from_secs(2), task)
        .await
        .expect("retired onboarding operation did not stop")
        .unwrap();
    assert!(network.attempts.lock().is_empty());
    assert!(
        runtime
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(runtime.accounts().resolve(&id).unwrap().signed_out);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_reconcile_during_worker_reap_still_reaps() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    manager
        .app
        .account_home()
        .set_account_signed_out(&id, false)
        .unwrap();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager.account_setup().save_onboarding(&mut c).unwrap();
    manager.reconcile().await.unwrap();
    assert!(manager.onboarding_worker_tracked(&id).await);
    let mut pending = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    pending.snapshot.cancellation_pending = true;
    manager
        .account_setup()
        .save_onboarding(&mut pending)
        .unwrap();
    let hold = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let reconcile = tokio::spawn({
        let manager = manager.clone();
        async move { manager.reconcile().await }
    });
    hold.wait_until_entered().await;
    reconcile.abort();
    let _ = reconcile.await;
    assert!(!manager.onboarding_worker_tracked(&id).await);
    assert!(
        manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );
    let cancel = tokio::spawn({
        let manager = manager.clone();
        let account = id.clone();
        async move { manager.account_setup().cancel_onboarding(&account).await }
    });
    hold.release.notify_one();
    timeout(Duration::from_secs(2), cancel)
        .await
        .expect("cancellation did not finish reaping")
        .unwrap()
        .unwrap();
    assert!(!manager.onboarding_worker_tracked(&id).await);
    assert!(
        !manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );
    assert!(manager.resolve(&id).unwrap().signed_out);
    runtime.shutdown_and_close().await.unwrap();
}

fn write_active_checkpoint(dir: &std::path::Path, id: &str, value: serde_json::Value) {
    let path = dir.join("accounts").join(id).join("onboarding.json");
    std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
}

fn omit_attempt_generation(mut value: serde_json::Value) -> serde_json::Value {
    value
        .as_object_mut()
        .expect("checkpoint object")
        .remove("attempt_start_revision");
    value
}

fn mark_ready(c: &mut OnboardingCheckpoint) {
    for step in c.snapshot.steps.clone() {
        c.set(step.step, OnboardingStatus::Passed, vec![]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_ready_cleanup_after_cancel_retains_setup_journal() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    mark_ready(&mut c);
    c.setup_cleanup_pending = true;
    manager
        .app
        .account_home()
        .set_account_setup_phase(&id, AccountSetupPhase::KeyPackagePublicationConfirmed)
        .unwrap();
    manager
        .app
        .account_home()
        .set_account_setup_context(&id, b"retained-setup")
        .unwrap();
    manager.account_setup().save_onboarding(&mut c).unwrap();
    let stale = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(
        manager
            .account_setup()
            .run_captured_onboarding(&mut stale.clone())
            .await
            .is_err()
    );
    assert_eq!(
        manager
            .app
            .account_home()
            .account_setup_context(&id)
            .unwrap()
            .as_deref(),
        Some(b"retained-setup".as_slice())
    );
    assert!(
        manager
            .app
            .account_home()
            .account_setup_state(&id)
            .unwrap()
            .is_some()
    );
    let account = manager.resolve(&id).unwrap();
    manager
        .app
        .account_home()
        .begin_account_setup_with(
            &account,
            false,
            AccountSetupKind::ImportedIdentity,
            AccountSetupPhase::KeyPackagePublicationStarted,
        )
        .unwrap();
    manager
        .app
        .account_home()
        .set_account_setup_context(&id, b"later-legacy")
        .unwrap();
    assert!(
        manager
            .account_setup()
            .run_captured_onboarding(&mut stale.clone())
            .await
            .is_err()
    );
    assert_eq!(
        manager
            .app
            .account_home()
            .account_setup_state(&id)
            .unwrap()
            .unwrap()
            .kind,
        AccountSetupKind::ImportedIdentity
    );
    assert_eq!(
        manager
            .app
            .account_home()
            .account_setup_context(&id)
            .unwrap()
            .as_deref(),
        Some(b"later-legacy".as_slice())
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_during_ready_cleanup_hold_retains_setup() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    mark_ready(&mut c);
    c.setup_cleanup_pending = true;
    manager
        .app
        .account_home()
        .set_account_setup_phase(&id, AccountSetupPhase::KeyPackagePublicationConfirmed)
        .unwrap();
    manager
        .app
        .account_home()
        .set_account_setup_context(&id, b"cleanup-hold")
        .unwrap();
    manager.account_setup().save_onboarding(&mut c).unwrap();
    let hold = manager
        .account_setup()
        .install_onboarding_setup_cleanup_hold();
    let running = tokio::spawn({
        let manager = manager.clone();
        let account = id.clone();
        async move { manager.account_setup().run_onboarding(&account).await }
    });
    hold.wait_until_entered().await;
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    hold.release.notify_one();
    assert!(
        timeout(Duration::from_secs(2), running)
            .await
            .expect("retired setup cleanup did not stop")
            .unwrap()
            .is_err()
    );
    assert_eq!(
        manager
            .app
            .account_home()
            .account_setup_context(&id)
            .unwrap()
            .as_deref(),
        Some(b"cleanup-hold".as_slice())
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_key_package_setup_after_cancel_does_not_mutate_setup() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let before = manager
        .app
        .account_home()
        .account_setup_state(&id)
        .unwrap()
        .unwrap();
    let mut stale = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in [
        OnboardingStep::Profile,
        OnboardingStep::Follows,
        OnboardingStep::Relays,
        OnboardingStep::InboxRelays,
        OnboardingStep::SingleDevice,
    ] {
        stale.set(step, OnboardingStatus::Passed, vec![]);
    }
    manager.account_setup().save_onboarding(&mut stale).unwrap();
    let mut stale = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(
        manager
            .account_setup()
            .run_captured_onboarding(&mut stale)
            .await
            .is_err()
    );
    let after = manager
        .app
        .account_home()
        .account_setup_state(&id)
        .unwrap()
        .unwrap();
    assert_eq!(after.phase, before.phase);
    assert_ne!(after.kind, AccountSetupKind::InteractiveIdentity);
    runtime.shutdown_and_close().await.unwrap();
}

fn write_legacy_checkpoint(
    dir: &std::path::Path,
    id: &str,
    mut value: serde_json::Value,
    version: u32,
) {
    value["version"] = serde_json::json!(version);
    if version == 1 {
        value["snapshot"]["steps"].as_array_mut().unwrap().remove(4);
        value["records"].as_array_mut().unwrap().remove(4);
    }
    write_active_checkpoint(dir, id, omit_attempt_generation(value));
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_generation_checkpoints_resume_retry_and_cancel_without_replay() {
    let (dir, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let pending = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    write_legacy_checkpoint(dir.path(), &id, serde_json::to_value(&pending).unwrap(), 2);
    let discovered = manager.account_setup().run_onboarding(&id).await.unwrap();
    assert_ne!(
        discovered.steps[OnboardingStep::Profile.index()].status,
        OnboardingStatus::Pending
    );
    write_legacy_checkpoint(dir.path(), &id, serde_json::to_value(&pending).unwrap(), 1);
    assert_ne!(
        manager
            .account_setup()
            .run_onboarding(&id)
            .await
            .unwrap()
            .steps[0]
            .status,
        OnboardingStatus::Pending
    );
    missing_relays(&runtime, &id).await;
    let proposal = manager
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    network.zero_acks.store(true, Ordering::SeqCst);
    manager
        .account_setup()
        .approve_onboarding_repair(&id, proposal.revision)
        .await
        .unwrap();
    let signed = network.attempts.lock()[0].clone();
    let approved = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(approved.approved && approved.signed_repair == Some(signed.clone()));
    for version in [2_u32, 1] {
        write_legacy_checkpoint(
            dir.path(),
            &id,
            serde_json::to_value(&approved).unwrap(),
            version,
        );
        let loaded = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.attempt_start_revision, 0);
        let retried = manager
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::Relays)
            .await
            .unwrap();
        assert!(
            retried.steps[OnboardingStep::Relays.index()]
                .actions
                .contains(&OnboardingAction::Retry)
        );
        let attempts = network.attempts.lock().clone();
        assert!(!attempts.is_empty() && attempts.iter().all(|event| event == &signed));
    }
    write_legacy_checkpoint(dir.path(), &id, serde_json::to_value(&approved).unwrap(), 2);
    assert_eq!(
        manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .attempt_start_revision,
        0
    );
    network.zero_acks.store(false, Ordering::SeqCst);
    network.block_publish.store(true, Ordering::SeqCst);
    let blocked = tokio::spawn({
        let manager = manager.clone();
        let account = id.clone();
        async move {
            manager
                .account_setup()
                .retry_onboarding_step(&account, OnboardingStep::Relays)
                .await
        }
    });
    network.publishing.notified().await;
    tokio::time::timeout(
        Duration::from_secs(2),
        manager.account_setup().cancel_onboarding(&id),
    )
    .await
    .expect("cancellation must wake a migrated generation-zero publish wait")
    .unwrap();
    let restarted = manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    let fresh = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_ne!(fresh.attempt_start_revision, 0);
    assert_ne!(
        fresh.attempt_start_revision,
        approved.attempt_start_revision
    );
    assert!(!restarted.ready && restarted.proposal.is_none());
    assert!(fresh.signed_repair.is_none() && !fresh.approved);
    network.release_publish.notify_waiters();
    let _ = blocked.await;
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_cancel_after_reaper_finishes_still_cleans_up_and_restarts() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    manager
        .app
        .account_home()
        .set_account_signed_out(&id, false)
        .unwrap();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager.account_setup().save_onboarding(&mut c).unwrap();
    manager.reconcile().await.unwrap();
    assert!(manager.onboarding_worker_tracked(&id).await);
    let hold = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let first = tokio::spawn({
        let manager = manager.clone();
        let account = id.clone();
        async move { manager.account_setup().cancel_onboarding(&account).await }
    });
    hold.wait_until_entered().await;
    first.abort();
    let _ = first.await;
    assert!(
        manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );
    let mut completed = manager
        .setup
        .onboarding_cancellations
        .lock()
        .unwrap()
        .reaping
        .get(&id)
        .unwrap()
        .subscribe();
    hold.release.notify_one();
    // Let cancellation consume and remove the map entry before observing the
    // retained receiver, reproducing the ordering that broke the old poller.
    manager
        .account_setup()
        .await_onboarding_owned_handles_finished()
        .await;
    assert!(
        manager
            .account_setup()
            .onboarding_worker_reap_watch_state(&id)
            .is_none()
    );
    timeout(Duration::from_secs(2), completed.wait_for(|done| *done))
        .await
        .expect("worker reap did not complete")
        .expect("worker reap dropped without completion");
    assert!(
        !manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(!manager.onboarding_worker_tracked(&id).await);
    assert!(manager.resolve(&id).unwrap().signed_out);
    let restarted = manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    assert!(!restarted.ready && !restarted.cancellation_pending);
    runtime.shutdown_and_close().await.unwrap();
}

/// mdk#3318: a cancellation dropped while onboarding reaps its worker leaves
/// that worker retiring outside `worker_reapers`, with the account signed
/// out. A direct group write for the account refuses, with nothing written,
/// until that reap finishes, so it never lands beside a worker that may
/// still save the group's record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_group_write_refuses_while_onboarding_reaps_the_worker() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    manager
        .app
        .account_home()
        .set_account_signed_out(&id, false)
        .unwrap();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager.account_setup().save_onboarding(&mut c).unwrap();
    manager.reconcile().await.unwrap();
    assert!(manager.onboarding_worker_tracked(&id).await);
    let hold = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let cancel = tokio::spawn({
        let manager = manager.clone();
        let account = id.clone();
        async move { manager.account_setup().cancel_onboarding(&account).await }
    });
    hold.wait_until_entered().await;
    cancel.abort();
    let _ = cancel.await;
    assert!(manager.resolve(&id).unwrap().signed_out);
    assert!(
        manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );

    // Archiving a group the account does not hold fails in storage, so the
    // error says whether the write ran.
    let group = cgka_traits::GroupId::new(vec![7; 16]);
    let refused = manager.set_group_archived(&id, &group, true).await;
    assert!(
        matches!(&refused, Err(AppError::BlockingTask(reason))
            if reason == "account worker cleanup still in progress"),
        "the write must not run beside the retiring worker: {refused:?}"
    );

    hold.release.notify_one();
    manager
        .account_setup()
        .await_onboarding_owned_handles_finished()
        .await;
    let written = manager.set_group_archived(&id, &group, true).await;
    assert!(
        matches!(&written, Err(AppError::UnknownGroup(hex)) if *hex == "07".repeat(16)),
        "once the reap finishes the write runs: {written:?}"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_reconcile_reap_completes_with_zero_receivers_then_restarts() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    manager
        .app
        .account_home()
        .set_account_signed_out(&id, false)
        .unwrap();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager.account_setup().save_onboarding(&mut c).unwrap();
    manager.reconcile().await.unwrap();
    assert!(manager.onboarding_worker_tracked(&id).await);
    let mut pending = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    pending.snapshot.cancellation_pending = true;
    manager
        .account_setup()
        .save_onboarding(&mut pending)
        .unwrap();
    let hold = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let reconcile = tokio::spawn({
        let manager = manager.clone();
        async move { manager.reconcile().await }
    });
    hold.wait_until_entered().await;
    reconcile.abort();
    let _ = reconcile.await;
    assert!(!manager.onboarding_worker_tracked(&id).await);
    assert!(
        manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );
    assert_eq!(
        manager
            .account_setup()
            .onboarding_worker_reap_watch_state(&id),
        Some((false, 0))
    );
    hold.release.notify_one();
    manager
        .account_setup()
        .await_onboarding_owned_handles_finished()
        .await;
    assert_eq!(
        manager
            .account_setup()
            .onboarding_worker_reap_watch_state(&id),
        Some((true, 0))
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(!manager.onboarding_worker_tracked(&id).await);
    assert!(
        !manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );
    assert!(manager.resolve(&id).unwrap().signed_out);
    let restarted = manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    assert!(!restarted.ready && !restarted.cancellation_pending);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn timed_out_reap_waiter_retains_completion_through_shutdown() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    manager
        .app
        .account_home()
        .set_account_signed_out(&id, false)
        .unwrap();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager.account_setup().save_onboarding(&mut c).unwrap();
    manager.reconcile().await.unwrap();
    let mut pending = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    pending.snapshot.cancellation_pending = true;
    manager
        .account_setup()
        .save_onboarding(&mut pending)
        .unwrap();
    let hold = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let reconcile = tokio::spawn({
        let manager = manager.clone();
        async move { manager.reconcile().await }
    });
    hold.wait_until_entered().await;
    reconcile.abort();
    let _ = reconcile.await;
    let timed_out = manager
        .account_setup()
        .await_onboarding_worker_reap_with_budget(&id, Duration::from_millis(20))
        .await;
    assert!(matches!(
        timed_out,
        Err(AppError::AccountWorkerResponseTimedOut)
    ));
    assert!(
        manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );
    hold.release.notify_one();
    manager
        .account_setup()
        .await_onboarding_owned_handles_finished()
        .await;
    assert_eq!(
        manager
            .account_setup()
            .onboarding_worker_reap_watch_state(&id),
        Some((true, 0))
    );
    assert!(!manager.onboarding_worker_tracked(&id).await);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_reaps_late_onboarding_worker_after_reconcile_is_dropped() {
    let (_dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    manager.reconcile().await.unwrap();
    assert!(manager.onboarding_worker_tracked(&id).await);
    checkpoint.snapshot.cancellation_pending = true;
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();

    let recovery = OnboardingTestHold::new();
    *manager
        .setup
        .onboarding_test_holds
        .cancellation_recovery
        .lock()
        .unwrap() = Some(recovery.clone());
    let reap = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let reconcile = tokio::spawn({
        let manager = manager.clone();
        async move { manager.reconcile().await }
    });
    recovery.wait_until_entered().await;

    // Poll shutdown through its initial handle snapshot. Reconcile still owns
    // worker_transactions, so shutdown must wait before draining the workers.
    let shutdown = manager.shutdown();
    tokio::pin!(shutdown);
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert!(
        !manager
            .setup
            .onboarding_cancellations
            .lock()
            .unwrap()
            .accepting
    );
    recovery.release.notify_one();
    reap.wait_until_entered().await;
    assert!(!manager.onboarding_worker_tracked(&id).await);
    reconcile.abort();
    timeout(Duration::from_secs(2), reconcile)
        .await
        .expect("reconcile did not stop")
        .unwrap_err();

    // The only worker is now owned by a reaper added AFTER that snapshot.
    // Shutdown must await it even though the worker map is already empty.
    assert!(
        manager
            .account_setup()
            .onboarding_worker_reap_in_flight(&id)
    );
    assert!(futures::poll!(&mut shutdown).is_pending());
    reap.release.notify_one();
    timeout(Duration::from_secs(2), &mut shutdown)
        .await
        .expect("shutdown did not reap the late worker");
    assert_eq!(
        manager
            .account_setup()
            .onboarding_worker_reap_watch_state(&id),
        Some((true, 0))
    );
    assert!(
        manager
            .setup
            .onboarding_cancellations
            .lock()
            .unwrap()
            .handles
            .is_empty()
    );
    runtime.shutdown_and_close().await.unwrap();
}

fn write_cancelled_checkpoint(dir: &std::path::Path, id: &str, value: serde_json::Value) {
    let path = dir
        .join("accounts")
        .join(id)
        .join("onboarding-cancelled.json");
    std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_checkpoint_validation_rejects_malformed_archives() {
    let (dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.snapshot.cancellation_pending = true;
    manager.account_setup().save_onboarding(&mut c).unwrap();
    manager
        .app
        .account_home()
        .set_account_signed_out(&id, true)
        .unwrap();
    manager
        .app
        .account_home()
        .archive_account_onboarding(&id)
        .unwrap();
    let mut unsupported = serde_json::to_value(&c).unwrap();
    unsupported["version"] = serde_json::json!(999);
    write_cancelled_checkpoint(dir.path(), &id, unsupported);
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .is_err()
    );
    assert!(manager.resolve(&id).unwrap().signed_out);
    let mut empty = serde_json::to_value(&c).unwrap();
    empty["snapshot"]["steps"] = serde_json::json!([]);
    empty["records"] = serde_json::json!([]);
    write_cancelled_checkpoint(dir.path(), &id, empty);
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .is_err()
    );
    let mut order = serde_json::to_value(&c).unwrap();
    order["snapshot"]["steps"][0]["step"] = serde_json::json!("Follows");
    write_cancelled_checkpoint(dir.path(), &id, order);
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .is_err()
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_v1_and_v2_archives_migrate_and_overflow_fails_closed() {
    let (dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.snapshot.cancellation_pending = true;
    manager.account_setup().save_onboarding(&mut c).unwrap();
    manager
        .app
        .account_home()
        .set_account_signed_out(&id, true)
        .unwrap();
    manager
        .app
        .account_home()
        .archive_account_onboarding(&id)
        .unwrap();
    let mut v2 = serde_json::to_value(&c).unwrap();
    v2["version"] = serde_json::json!(2);
    write_cancelled_checkpoint(dir.path(), &id, v2);
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .is_ok()
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    let mut v1 = serde_json::to_value(&c).unwrap();
    v1["version"] = serde_json::json!(1);
    v1["snapshot"]["steps"].as_array_mut().unwrap().remove(4);
    v1["records"].as_array_mut().unwrap().remove(4);
    write_cancelled_checkpoint(dir.path(), &id, v1);
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .is_ok()
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    let mut overflow = serde_json::to_value(&c).unwrap();
    overflow["snapshot"]["revision"] = serde_json::json!(u64::MAX);
    overflow["attempt_start_revision"] = serde_json::json!(u64::MAX);
    overflow["snapshot"]["cancellation_pending"] = serde_json::json!(true);
    write_cancelled_checkpoint(dir.path(), &id, overflow);
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .is_err()
    );
    assert!(manager.resolve(&id).unwrap().signed_out);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_checkpoint_updates_fail_without_replacing_input_or_stored_bytes() {
    let (_dir, runtime, _, _, id) = fixture().await;
    let manager = runtime.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.snapshot.cancellation_pending = true;
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let bytes = manager
        .app
        .account_home()
        .account_onboarding(&id)
        .unwrap()
        .unwrap();
    for pending in [true, false] {
        let mut stale = checkpoint.clone();
        stale.snapshot.cancellation_pending = pending;
        stale.snapshot.revision += 100;
        let input = serde_json::to_vec(&stale).unwrap();
        assert!(manager.account_setup().save_onboarding(&mut stale).is_err());
        assert_eq!(serde_json::to_vec(&stale).unwrap(), input);
        assert_eq!(
            manager
                .app
                .account_home()
                .account_onboarding(&id)
                .unwrap()
                .unwrap(),
            bytes
        );
    }
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_hold_retains_release_before_the_wait_is_registered() {
    let (_dir, runtime, _, _, _) = fixture().await;
    let hold = runtime
        .accounts()
        .account_setup()
        .install_onboarding_activation_hold();
    hold.release.notify_one();
    timeout(
        Duration::from_secs(2),
        runtime
            .accounts()
            .account_setup()
            .await_onboarding_test_hold(&runtime.accounts().setup.onboarding_test_holds.activation),
    )
    .await
    .unwrap();
    hold.wait_until_entered().await;
    runtime.shutdown_and_close().await.unwrap();
}

struct WorkerDropProbe(Arc<std::sync::atomic::AtomicBool>);
impl Drop for WorkerDropProbe {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn controlled_reap_worker() -> (
    ManagedAccountWorker,
    tokio::sync::oneshot::Sender<()>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let (release, exit) = tokio::sync::oneshot::channel();
    let (commands, _) = crate::runtime::test_worker_channel(1);
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let guard = WorkerDropProbe(dropped.clone());
    let handle = tokio::spawn(async move {
        let _guard = guard;
        let _ = shutdown_rx.await;
        let _ = exit.await;
    });
    (
        ManagedAccountWorker {
            ready: true,
            media_admission: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::runtime::MEDIA_COMMAND_QUEUE_LIMIT,
            )),
            handle,
            shutdown,
            commands,
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
        },
        release,
        dropped,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_reapers_own_pending_and_completed_workers_until_destruction() {
    for previous_complete in [false, true] {
        let (_dir, runtime, _, _, id) = fixture().await;
        let manager = runtime.accounts();
        let (first, first_exit, first_dropped) = controlled_reap_worker();
        let mut first_exit = Some(first_exit);
        manager
            .account_setup()
            .start_tracked_worker_reap(&id, first, Duration::from_secs(2));
        let mut old_completion = manager
            .setup
            .onboarding_cancellations
            .lock()
            .unwrap()
            .reaping[&id]
            .subscribe();
        if previous_complete {
            first_exit.take().unwrap().send(()).unwrap();
            timeout(
                Duration::from_secs(2),
                old_completion.wait_for(|done| *done),
            )
            .await
            .unwrap()
            .unwrap();
        }
        // Exercise a timeout retaining the previous entry before duplication.
        if !previous_complete {
            assert!(
                manager
                    .account_setup()
                    .await_tracked_worker_reap(&id, Duration::ZERO)
                    .await
                    .is_err()
            );
        }
        let (second, second_exit, second_dropped) = controlled_reap_worker();
        manager
            .account_setup()
            .start_tracked_worker_reap(&id, second, Duration::from_secs(2));
        assert!(
            manager
                .account_setup()
                .await_tracked_worker_reap(&id, Duration::ZERO)
                .await
                .is_err()
        );
        assert!(!second_dropped.load(Ordering::SeqCst));
        second_exit.send(()).unwrap();
        if !previous_complete {
            // Even destruction of the new worker cannot stand in for the old.
            assert!(
                manager
                    .account_setup()
                    .await_tracked_worker_reap(&id, Duration::ZERO)
                    .await
                    .is_err()
            );
            first_exit.take().unwrap().send(()).unwrap();
        }
        drop(old_completion);
        timeout(Duration::from_secs(3), manager.shutdown())
            .await
            .unwrap();
        assert!(first_dropped.load(Ordering::SeqCst));
        assert!(second_dropped.load(Ordering::SeqCst));
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_joins_late_reaper_after_owned_cancellation_times_out() {
    let (_dir, runtime, _, _, id) = fixture().await;
    let manager = runtime.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    manager.reconcile().await.unwrap();
    let hold = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let workers = manager.worker_transactions.lock().await;
    let setup = manager.account_setup();
    let cancel = setup.cancel_onboarding(&id);
    tokio::pin!(cancel);
    assert!(futures::poll!(&mut cancel).is_pending());
    let shutdown = manager.shutdown();
    tokio::pin!(shutdown);
    assert!(futures::poll!(&mut shutdown).is_pending());
    drop(workers);
    hold.wait_until_entered().await;
    tokio::time::advance(ONBOARDING_CANCELLATION_WAIT + Duration::from_secs(1)).await;
    assert!(matches!(
        cancel.await,
        Err(AppError::AccountWorkerResponseTimedOut)
    ));
    assert!(futures::poll!(&mut shutdown).is_pending());
    hold.release.notify_one();
    timeout(Duration::from_secs(2), shutdown).await.unwrap();
    assert_eq!(
        manager
            .account_setup()
            .onboarding_worker_reap_watch_state(&id),
        Some((true, 0))
    );
    assert!(
        manager
            .setup
            .onboarding_cancellations
            .lock()
            .unwrap()
            .handles
            .is_empty()
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_recovery_preserves_opaque_evidence_and_rejects_stale_approval_epochs() {
    for fault in ["malformed", "future", "exhausted"] {
        let (dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let home = manager.app.account_home();
        missing_relays(&runtime, &id).await;
        let old_proposal = manager
            .account_setup()
            .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
            .await
            .unwrap();
        network.zero_acks.store(true, Ordering::SeqCst);
        manager
            .account_setup()
            .approve_onboarding_repair(&id, old_proposal.revision)
            .await
            .unwrap();
        let signed_active = home.account_onboarding(&id).unwrap().unwrap();
        let mut old = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        old.snapshot.cancellation_pending = true;
        old.approved = true;
        let bytes = match fault {
            "malformed" => b"opaque: not JSON".to_vec(),
            "future" => {
                old.version = 999;
                serde_json::to_vec(&old).unwrap()
            }
            _ => {
                old.snapshot.revision = u64::MAX;
                serde_json::to_vec(&old).unwrap()
            }
        };
        std::fs::write(
            dir.path()
                .join("accounts")
                .join(&id)
                .join("onboarding-cancelled.json"),
            &bytes,
        )
        .unwrap();
        let setup = home.account_setup_state(&id).unwrap();
        let context = home.account_setup_context(&id).unwrap();
        assert!(
            manager
                .account_setup()
                .onboarding_recovery_required(&id)
                .unwrap()
        );
        assert!(
            manager
                .account_setup()
                .recover_onboarding(&id, false)
                .await
                .is_err()
        );
        assert!(home.account_onboarding_recovery(&id).unwrap().is_none());
        let epoch = manager
            .account_setup()
            .recover_onboarding(&id, true)
            .await
            .unwrap();
        assert_eq!(
            manager
                .account_setup()
                .recover_onboarding(&id, true)
                .await
                .unwrap(),
            epoch
        );
        assert_eq!(home.account_setup_state(&id).unwrap(), setup);
        assert_eq!(home.account_setup_context(&id).unwrap(), context);
        assert!(manager.resolve(&id).unwrap().signed_out);
        let retained: super::recovery::OnboardingRecovery =
            serde_json::from_slice(&home.account_onboarding_recovery(&id).unwrap().unwrap())
                .unwrap();
        // Inspect the opaque bytes without teaching recovery their schema.
        let journal: serde_json::Value =
            serde_json::from_slice(&home.account_onboarding_recovery(&id).unwrap().unwrap())
                .unwrap();
        assert_eq!(journal["cancelled"], serde_json::json!(bytes));
        assert_eq!(journal["active"], serde_json::json!(signed_active));
        assert_eq!(retained.epoch, epoch);
        let tombstone = home.cancelled_account_onboarding(&id).unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&tombstone).unwrap()["version"],
            4
        );
        let fresh = manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .unwrap();
        assert_eq!(fresh.recovery_epoch.as_deref(), Some(epoch.as_str()));
        assert!(fresh.proposal.is_none() && !fresh.ready);
        // A stale captured checkpoint cannot write even if its number matches.
        old.version = ONBOARDING_VERSION;
        old.attempt_start_revision = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .attempt_start_revision;
        assert!(manager.account_setup().save_onboarding(&mut old).is_err());
        manager.account_setup().run_onboarding(&id).await.unwrap();
        missing_relays(&runtime, &id).await;
        let proposal = manager
            .account_setup()
            .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
            .await
            .unwrap();
        assert!(
            manager
                .account_setup()
                .approve_onboarding_repair(&id, proposal.revision)
                .await
                .is_err()
        );
        assert!(
            manager
                .account_setup()
                .approve_onboarding_repair_in_epoch(&id, proposal.revision, &"f".repeat(64))
                .await
                .is_err()
        );
        network.zero_acks.store(true, Ordering::SeqCst);
        manager
            .account_setup()
            .approve_onboarding_repair_in_epoch(&id, proposal.revision, &epoch)
            .await
            .unwrap();
        assert_eq!(network.attempts.lock().len(), 2);
        manager
            .account_setup()
            .cancel_onboarding(&id)
            .await
            .unwrap();
        runtime.shutdown_and_close().await.unwrap();
        let reopened = super::tests::runtime(dir.path(), network.clone());
        let restarted = reopened
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .unwrap();
        assert_eq!(restarted.recovery_epoch.as_deref(), Some(epoch.as_str()));
        assert!(restarted.proposal.is_none());
        reopened.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(network.attempts.lock().len(), 2);
        reopened
            .account_setup()
            .cancel_onboarding(&id)
            .await
            .unwrap();
        reopened.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_cancelled_evidence_does_not_block_live_cancellation_intent() {
    let (dir, runtime, _, _, id) = fixture().await;
    let path = dir
        .path()
        .join("accounts")
        .join(&id)
        .join("onboarding-cancelled.json");
    std::fs::write(&path, b"unreadable older cancellation").unwrap();
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    let latest: OnboardingCheckpoint =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(latest.snapshot.cancellation_pending);
    assert!(runtime.accounts().resolve(&id).unwrap().signed_out);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_recovery_resumes_after_intent_or_tombstone_write_on_reopen() {
    for tombstone_written in [false, true] {
        let (dir, first, network, keys, id) = fixture().await;
        let manager = first.accounts();
        let home = manager.app.account_home();
        let active = home.account_onboarding(&id).unwrap().unwrap();
        let cancelled = b"unknown archived schema";
        std::fs::write(
            dir.path()
                .join("accounts")
                .join(&id)
                .join("onboarding-cancelled.json"),
            cancelled,
        )
        .unwrap();
        let epoch = manager
            .account_setup()
            .recover_onboarding(&id, true)
            .await
            .unwrap();
        let mut intent: serde_json::Value =
            serde_json::from_slice(&home.account_onboarding_recovery(&id).unwrap().unwrap())
                .unwrap();
        intent["completed"] = serde_json::json!(false);
        // Reconstruct each durable crash boundary, then reopen the real root.
        if !tombstone_written {
            home.set_account_onboarding(&id, &active).unwrap();
            std::fs::write(
                dir.path()
                    .join("accounts")
                    .join(&id)
                    .join("onboarding-cancelled.json"),
                cancelled,
            )
            .unwrap();
        }
        home.set_account_onboarding_recovery(&id, &serde_json::to_vec(&intent).unwrap())
            .unwrap();
        first.shutdown_and_close().await.unwrap();
        let second = runtime(dir.path(), network);
        assert!(
            second
                .account_setup()
                .onboarding_recovery_required(&id)
                .unwrap()
        );
        assert!(
            second
                .account_setup()
                .begin_onboarding(
                    Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                    options()
                )
                .await
                .is_err()
        );
        second.accounts().reconcile().await.unwrap();
        assert!(
            !second
                .account_setup()
                .onboarding_recovery_required(&id)
                .unwrap()
        );
        let fresh = second
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .unwrap();
        assert_eq!(fresh.recovery_epoch.as_deref(), Some(epoch.as_str()));
        second.account_setup().run_onboarding(&id).await.unwrap();
        second.account_setup().cancel_onboarding(&id).await.unwrap();
        second.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_of_unreadable_recovery_journal_preserves_its_bytes() {
    let (_dir, runtime, _, keys, id) = fixture().await;
    let manager = runtime.accounts();
    manager
        .app
        .account_home()
        .set_account_onboarding_recovery(&id, b"unknown recovery journal")
        .unwrap();
    assert!(
        manager
            .account_setup()
            .onboarding_recovery_required(&id)
            .unwrap()
    );
    let epoch = manager
        .account_setup()
        .recover_onboarding(&id, true)
        .await
        .unwrap();
    let retained: serde_json::Value = serde_json::from_slice(
        &manager
            .app
            .account_home()
            .account_onboarding_recovery(&id)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        retained["previous_recovery"],
        serde_json::json!(b"unknown recovery journal".to_vec())
    );
    let fresh = manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    assert_eq!(fresh.recovery_epoch.as_deref(), Some(epoch.as_str()));
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_retires_blocked_external_signer_and_survives_dropped_caller() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(directory.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let signer = BlockingSigner {
        keys,
        block: Arc::new(AtomicBool::new(false)),
        started: Arc::new(Notify::new()),
    };
    let manager = runtime.accounts();
    manager
        .account_setup()
        .begin_external_signer_onboarding(id.clone(), signer.clone(), options())
        .await
        .unwrap();
    missing_relays(&runtime, &id).await;
    let proposal = manager
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    signer.block.store(true, Ordering::SeqCst);
    let approval = tokio::spawn({
        let manager = manager.clone();
        let id = id.clone();
        async move {
            manager
                .account_setup()
                .approve_onboarding_repair(&id, proposal.revision)
                .await
        }
    });
    timeout(Duration::from_secs(2), signer.started.notified())
        .await
        .unwrap();
    // A historical failure must not make the new API depend on this signer.
    std::fs::write(
        directory
            .path()
            .join("accounts")
            .join(&id)
            .join("onboarding-cancelled.json"),
        b"malformed archive",
    )
    .unwrap();
    let workers = manager.worker_transactions.lock().await;
    let setup = manager.account_setup();
    let mut recovery = Box::pin(setup.recover_onboarding(&id, true));
    assert!(futures::poll!(&mut recovery).is_pending());
    // Drop the public waiter; the registered task still owns completion.
    drop(recovery);
    drop(workers);
    manager
        .account_setup()
        .await_onboarding_owned_handles_finished()
        .await;
    timeout(Duration::from_secs(2), approval)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    signer.block.store(false, Ordering::SeqCst);
    let fresh = timeout(
        Duration::from_secs(2),
        manager
            .account_setup()
            .begin_external_signer_onboarding(id.clone(), signer, options()),
    )
    .await
    .unwrap()
    .unwrap();
    let epoch = fresh.recovery_epoch.unwrap();
    manager.account_setup().run_onboarding(&id).await.unwrap();
    missing_relays(&runtime, &id).await;
    let proposal = manager
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    network.zero_acks.store(true, Ordering::SeqCst);
    manager
        .account_setup()
        .approve_onboarding_repair_in_epoch(&id, proposal.revision, &epoch)
        .await
        .unwrap();
    assert_eq!(network.attempts.lock().len(), 1);
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reap_waiter_captured_before_duplicate_registration_waits_for_both_workers() {
    let (_dir, runtime, _, _, id) = fixture().await;
    let manager = runtime.accounts();
    let (first, first_exit, first_dropped) = controlled_reap_worker();
    manager
        .account_setup()
        .start_tracked_worker_reap(&id, first, Duration::from_secs(2));
    let setup = manager.account_setup();
    let waiting = setup.await_tracked_worker_reap(&id, Duration::from_secs(2));
    tokio::pin!(waiting);
    assert!(futures::poll!(&mut waiting).is_pending());
    let (second, second_exit, second_dropped) = controlled_reap_worker();
    manager
        .account_setup()
        .start_tracked_worker_reap(&id, second, Duration::from_secs(2));
    first_exit.send(()).unwrap();
    // Deterministically wait for first completion while holding the new worker.
    timeout(Duration::from_secs(2), async {
        while !first_dropped.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(futures::poll!(&mut waiting).is_pending());
    assert!(!second_dropped.load(Ordering::SeqCst));
    second_exit.send(()).unwrap();
    waiting.await.unwrap();
    assert!(second_dropped.load(Ordering::SeqCst));
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_device_acknowledgment_requires_the_displayed_epoch() {
    let (dir, runtime, _, keys, id) = fixture().await;
    let manager = runtime.accounts();
    std::fs::write(
        dir.path()
            .join("accounts")
            .join(&id)
            .join("onboarding-cancelled.json"),
        b"unreadable",
    )
    .unwrap();
    let epoch = manager
        .account_setup()
        .recover_onboarding(&id, true)
        .await
        .unwrap();
    manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in [
        OnboardingStep::Profile,
        OnboardingStep::Follows,
        OnboardingStep::Relays,
        OnboardingStep::InboxRelays,
    ] {
        checkpoint.set(step, OnboardingStatus::Passed, vec![]);
    }
    manager
        .account_setup()
        .check_onboarding_single_device(&mut checkpoint)
        .await
        .unwrap();
    // Keep managed KeyPackage work out of this acknowledgment-boundary test.
    checkpoint.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::RetryableFailure,
        vec![],
    );
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let revision = checkpoint.snapshot.revision;
    assert!(
        manager
            .account_setup()
            .acknowledge_onboarding_single_device(&id, revision)
            .await
            .is_err()
    );
    assert!(
        manager
            .account_setup()
            .acknowledge_onboarding_single_device_in_epoch(&id, revision, "stale")
            .await
            .is_err()
    );
    assert!(
        !manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .single_device_acknowledged
    );
    manager
        .account_setup()
        .acknowledge_onboarding_single_device_in_epoch(&id, revision, &epoch)
        .await
        .unwrap();
    assert!(
        manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap()
            .single_device_acknowledged
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    runtime.shutdown_and_close().await.unwrap();
}

/// Continue after a long pause rechecks the stale prerequisite and reruns
/// discovery, but asks again only when that discovery shows something the
/// user has not acknowledged: another slot, a slot newly carrying a usable
/// package, or a weaker result. A same-slot refresh is not new.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_acknowledgment_survives_a_staleness_recheck_that_finds_nothing_new() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let setup = manager.account_setup();
    let account = manager.app.account_home().account(&id).unwrap();
    // Another installation's packages: real, usable, and not owned here.
    let (app, account, keys) = (&manager.app, &account, &keys);
    let usable = |slot: &'static str, at: u64| async move {
        let package = crate::tests::fresh_key_package_for_account(app, account, false).await;
        let unsigned =
            crate::tests::key_package_inventory::key_package_event(account, package, slot, at);
        signed(keys, 30443, unsigned.tags, &unsigned.content, at)
    };
    let now = unix_now_seconds();
    *network.events.lock() = vec![
        signed(keys, 0, vec![], "{}", now),
        usable("other-installation", now).await,
    ];
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in [
        OnboardingStep::Profile,
        OnboardingStep::Relays,
        OnboardingStep::InboxRelays,
    ] {
        c.set(step, OnboardingStatus::Passed, vec![]);
    }
    c.set(OnboardingStep::Follows, OnboardingStatus::Skipped, vec![]);
    // Discovery also reads the account's declared relay.
    c.records[OnboardingStep::Relays.index()] = Some(signed(
        keys,
        10002,
        vec![vec!["r".into(), "wss://declared.example".into()]],
        "",
        now,
    ));
    setup.check_onboarding_single_device(&mut c).await.unwrap();
    setup.save_onboarding(&mut c).unwrap();
    let notice = c.snapshot.single_device_notice.as_ref().unwrap();
    assert!(notice.discovery_complete && notice.other_packages[0].usable);
    // Age only the profile check past CHECK_MAX_AGE, as a backgrounded app
    // would, then press Continue on the displayed notice.
    let continue_after_pause = || async {
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        let stale = unix_now_seconds() - CHECK_MAX_AGE - 1;
        c.snapshot.steps[OnboardingStep::Profile.index()].checked_at = Some(stale);
        setup.save_onboarding(&mut c).unwrap();
        let snapshot = setup
            .acknowledge_onboarding_single_device(&id, c.snapshot.revision)
            .await
            .unwrap();
        assert!(snapshot.steps[OnboardingStep::Profile.index()].checked_at > Some(stale));
        let device = snapshot.steps[OnboardingStep::SingleDevice.index()].clone();
        (device, snapshot.single_device_notice.unwrap())
    };
    let asked_again = |(device, notice): (OnboardingStepState, OnboardingSingleDeviceNotice)| {
        assert_eq!(device.status, OnboardingStatus::NeedsInput);
        assert_eq!(notice.acknowledged_at, None);
        notice
    };

    // A relay that no longer answers leaves discovery weaker than acknowledged.
    network.inspection_errors.lock().insert(
        "declared.example".into(),
        transport_nostr::DirectoryInspectionError::TimedOut,
    );
    let (device, notice) = continue_after_pause().await;
    assert!(device.findings.iter().any(|finding| {
        finding.issue == OnboardingIssue::TimedOut
            && finding.endpoint.as_deref() == Some("wss://declared.example")
    }));
    assert!(!asked_again((device, notice)).discovery_complete);
    network.inspection_errors.lock().clear();

    // Another slot appeared while the notice was displayed.
    network.events.lock().push(signed(
        keys,
        30443,
        vec![vec!["d".into(), "newer-installation".into()]],
        "malformed",
        now,
    ));
    assert_eq!(
        asked_again(continue_after_pause().await)
            .other_packages
            .len(),
        2
    );

    // That slot now carries a usable package.
    let package = usable("newer-installation", now + 1).await;
    network.events.lock().push(package);
    let notice = asked_again(continue_after_pause().await);
    assert!(notice.discovery_complete);
    assert!(notice.other_packages.iter().all(|package| package.usable));

    // Nothing new; the first installation refreshing its slot is not new.
    let package = usable("other-installation", now + 2).await;
    network.events.lock().push(package);
    let (device, notice) = continue_after_pause().await;
    assert_eq!(device.status, OnboardingStatus::Passed, "{device:?}");
    assert!(notice.acknowledged_at.is_some());
    assert_eq!(notice.other_packages.len(), 2);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_recovery_changes_epoch_even_when_attempt_numbers_repeat() {
    let (dir, runtime, _, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let cancelled_path = dir
        .path()
        .join("accounts")
        .join(&id)
        .join("onboarding-cancelled.json");
    std::fs::write(&cancelled_path, b"broken").unwrap();
    let first_epoch = manager
        .account_setup()
        .recover_onboarding(&id, true)
        .await
        .unwrap();
    manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    let mut old = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    // Losing the tombstone must not silently restart this epoch at one.
    std::fs::remove_file(&cancelled_path).unwrap();
    assert!(
        manager
            .account_setup()
            .onboarding_recovery_required(&id)
            .unwrap()
    );
    assert!(
        manager
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options()
            )
            .await
            .is_err()
    );
    let second_epoch = manager
        .account_setup()
        .recover_onboarding(&id, true)
        .await
        .unwrap();
    assert_ne!(first_epoch, second_epoch);
    manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    let fresh = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_eq!(fresh.attempt_start_revision, old.attempt_start_revision);
    assert!(manager.account_setup().save_onboarding(&mut old).is_err());
    assert!(
        manager
            .account_setup()
            .require_captured_attempt(&fresh, old.attempt())
            .is_err()
    );
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exhausted_active_proposals_fail_closed_and_can_be_explicitly_recovered() {
    let (dir, runtime, _, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    checkpoint.set(
        OnboardingStep::Follows,
        OnboardingStatus::NeedsInput,
        vec![],
    );
    checkpoint.snapshot.revision = u64::MAX;
    write_active_checkpoint(dir.path(), &id, serde_json::to_value(&checkpoint).unwrap());
    let bytes = manager
        .app
        .account_home()
        .account_onboarding(&id)
        .unwrap()
        .unwrap();
    assert!(
        manager
            .account_setup()
            .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
            .await
            .is_err()
    );
    assert!(
        manager
            .account_setup()
            .propose_onboarding_follows(&id, vec![])
            .await
            .is_err()
    );
    assert_eq!(
        manager
            .app
            .account_home()
            .account_onboarding(&id)
            .unwrap()
            .unwrap(),
        bytes
    );
    assert!(
        manager
            .account_setup()
            .onboarding_recovery_required(&id)
            .unwrap()
    );
    let epoch = manager
        .account_setup()
        .recover_onboarding(&id, true)
        .await
        .unwrap();
    let fresh = manager
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    assert_eq!(fresh.recovery_epoch.as_deref(), Some(epoch.as_str()));
    manager.account_setup().run_onboarding(&id).await.unwrap();
    manager
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_during_recovery_reap_leaves_intent_for_the_next_runtime() {
    let (dir, first, network, keys, id) = fixture().await;
    let manager = first.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    manager.reconcile().await.unwrap();
    assert!(manager.onboarding_worker_tracked(&id).await);
    std::fs::write(
        dir.path()
            .join("accounts")
            .join(&id)
            .join("onboarding-cancelled.json"),
        b"unsupported evidence",
    )
    .unwrap();
    let hold = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let setup = manager.account_setup();
    let mut recovery = Box::pin(setup.recover_onboarding(&id, true));
    assert!(futures::poll!(&mut recovery).is_pending());
    hold.wait_until_entered().await;
    let mut shutdown = Box::pin(manager.shutdown());
    assert!(futures::poll!(&mut shutdown).is_pending());
    hold.release.notify_one();
    assert!(
        timeout(Duration::from_secs(2), recovery)
            .await
            .unwrap()
            .is_err()
    );
    timeout(Duration::from_secs(2), shutdown).await.unwrap();
    assert!(
        manager
            .setup_records()
            .onboarding_recovery_pending(&id)
            .unwrap()
    );
    first.shutdown_and_close().await.unwrap();
    let second = runtime(dir.path(), network);
    second.accounts().reconcile().await.unwrap();
    let fresh = second
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    assert!(fresh.recovery_epoch.is_some());
    second.account_setup().run_onboarding(&id).await.unwrap();
    second.account_setup().cancel_onboarding(&id).await.unwrap();
    second.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_sign_out_refreshes_attention_before_worker_reap_finishes() {
    let (dir, runtime, _network, _keys, id) = fixture().await;
    let manager = runtime.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(
        OnboardingStep::KeyPackage,
        OnboardingStatus::Checking,
        vec![],
    );
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    manager.reconcile().await.unwrap();
    assert!(manager.onboarding_worker_tracked(&id).await);
    let mut attention = runtime.subscribe_account_attention().await.unwrap();
    assert_eq!(attention.snapshot.accounts.len(), 1);
    std::fs::write(
        dir.path()
            .join("accounts")
            .join(&id)
            .join("onboarding-cancelled.json"),
        b"unsupported evidence",
    )
    .unwrap();
    let hold = manager
        .account_setup()
        .install_onboarding_worker_reap_hold();
    let setup = manager.account_setup();
    let mut recovery = Box::pin(setup.recover_onboarding(&id, true));
    assert!(futures::poll!(&mut recovery).is_pending());
    hold.wait_until_entered().await;
    assert!(manager.resolve(&id).unwrap().signed_out);
    // Cache-drop emits an account reset only AFTER reaping. Sign-out must
    // invalidate the catalog now, even if that later cleanup fails or stalls.
    let removed = timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = attention.recv().await.unwrap().unwrap();
            if snapshot.accounts.is_empty() {
                break;
            }
        }
    })
    .await;
    hold.release.notify_one();
    recovery.await.unwrap();
    runtime.shutdown_and_close().await.unwrap();
    removed.expect("signed-out account must disappear before worker cleanup finishes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_relay_edit_restart_preserves_preview_and_retries_exact_signed_event() {
    let (directory, first, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10002,
        vec![
            vec!["client".into(), "keep".into()],
            vec![
                "r".into(),
                "wss://read.example".into(),
                "READ".into(),
                "extension".into(),
            ],
            vec!["r".into(), "wss://write.example".into(), "write".into()],
            vec!["r".into(), "wss://read.example".into(), "read".into()],
            vec!["r".into(), retired_relay_fixture_endpoint()],
        ],
        "opaque content",
        unix_now_seconds() - 1,
    );
    *network.events.lock() = vec![source.clone()];
    let mut checkpoint = first
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    checkpoint.records[OnboardingStep::Relays.index()] = Some(source.clone());
    first
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let preview = first
        .account_setup()
        .propose_onboarding_relays(
            &id,
            OnboardingStep::Relays,
            Some((
                vec!["wss://read.example".into()],
                vec!["wss://write.example".into()],
            )),
        )
        .await
        .unwrap();
    let repair = preview
        .proposal
        .as_ref()
        .unwrap()
        .relay_repair
        .as_ref()
        .unwrap();
    assert_eq!(repair.mode, OnboardingRelayRepairMode::RemovalOnly);
    assert!(network.attempts.lock().is_empty());
    let checkpoint = first
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_eq!(checkpoint.version, 7);
    let mut old_version = checkpoint.clone();
    old_version.version = 6;
    assert!(decode_onboarding_checkpoint(&serde_json::to_vec(&old_version).unwrap(), &id).is_err());
    first.shutdown_and_close().await.unwrap();

    let second = runtime(directory.path(), network.clone());
    let restored = second
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(restored.proposal, preview.proposal);
    assert!(
        second
            .account_setup()
            .approve_onboarding_repair(&id, preview.revision - 1)
            .await
            .is_err()
    );
    assert!(network.attempts.lock().is_empty());
    network.zero_acks.store(true, Ordering::SeqCst);
    second
        .account_setup()
        .approve_onboarding_repair(&id, preview.revision)
        .await
        .unwrap();
    let published = network.attempts.lock()[0].clone();
    assert_eq!(published.content, source.content);
    assert_eq!(published.tags, source.tags[..4].to_vec());
    second.shutdown_and_close().await.unwrap();

    let third = runtime(directory.path(), network.clone());
    third
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    {
        let attempts = network.attempts.lock();
        assert!(attempts.len() >= 2 && attempts.iter().all(|event| event == &published));
    }
    third.shutdown_and_close().await.unwrap();
}

#[test]
fn manual_relay_edit_preserves_untouched_tags_and_narrows_only_selected_roles() {
    let keys = nostr::prelude::Keys::generate();
    let source = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://both.example".into()],
            vec!["client".into(), "keep".into()],
            vec![
                "r".into(),
                "wss://write.example".into(),
                "WRITE".into(),
                "extra".into(),
            ],
            vec!["r".into(), "wss://write.example".into(), "write".into()],
            vec![
                "r".into(),
                "wss://future.example".into(),
                "future-role".into(),
                "opaque".into(),
            ],
        ],
        "opaque",
        10,
    );
    let preview = relay_edits::manual_relay_edit(
        OnboardingStep::Relays,
        Some(&source),
        &["wss://both.example".into(), "wss://new.example".into()],
        &["wss://write.example".into(), "wss://new.example".into()],
    );
    assert_eq!(preview.mode, OnboardingRelayRepairMode::RemovalAndAdditive);
    assert_eq!(preview.proposed_content, "opaque");
    let mut expected = source.tags.clone();
    expected[0].push("read".into());
    expected.push(vec!["r".into(), "wss://new.example".into()]);
    assert_eq!(
        preview
            .after_tags
            .iter()
            .map(|tag| tag.fields.clone())
            .collect::<Vec<_>>(),
        expected
    );
    let unchanged = relay_edits::manual_relay_edit(
        OnboardingStep::Relays,
        Some(&source),
        &["wss://both.example".into()],
        &["wss://both.example".into(), "wss://write.example".into()],
    );
    assert_eq!(unchanged.mode, OnboardingRelayRepairMode::ManualReview);
}

#[test]
fn manual_relay_edit_matches_equivalent_urls_without_rewriting_signed_tags() {
    let keys = nostr::prelude::Keys::generate();
    for (step, kind, name, role) in [
        (OnboardingStep::Relays, 10002, "r", Some("read")),
        (OnboardingStep::InboxRelays, 10050, "relay", None),
    ] {
        let mut tag = vec![name.into(), "wss://KEEP.example:443/".into()];
        if let Some(role) = role {
            tag.push(role.into());
        }
        tag.push("extension".into());
        let source = signed(&keys, kind, vec![tag.clone(), tag], "opaque", 10);
        let preview = relay_edits::manual_relay_edit(
            step,
            Some(&source),
            &["wss://keep.example".into()],
            &[],
        );
        assert_eq!(preview.mode, OnboardingRelayRepairMode::ManualReview);
        assert_eq!(
            preview
                .after_tags
                .iter()
                .map(|tag| tag.fields.clone())
                .collect::<Vec<_>>(),
            source.tags,
        );
    }
    let added = relay_edits::manual_relay_edit(
        OnboardingStep::Relays,
        None,
        &[
            "wss://KEEP.example:443/".into(),
            "wss://keep.example".into(),
        ],
        &["wss://keep.example/".into()],
    );
    assert_eq!(added.after_tags.len(), 1);
    assert_eq!(added.after_tags[0].role, OnboardingRelayTagRole::Unmarked);
    assert_eq!(
        added.after_tags[0].endpoint.as_deref(),
        Some("wss://KEEP.example:443/")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_relay_edit_inbox_preview_preserves_extensions_and_rejects_tampering() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10050,
        vec![
            vec!["relay".into(), "wss://keep.example".into(), "extra".into()],
            vec!["client".into(), "keep".into()],
            vec!["relay".into(), "wss://keep.example".into()],
            vec!["relay".into(), retired_relay_fixture_endpoint()],
        ],
        "opaque inbox",
        unix_now_seconds() - 1,
    );
    *network.events.lock() = vec![source.clone()];
    let mut checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.records[OnboardingStep::InboxRelays.index()] = Some(source.clone());
    checkpoint.set(
        OnboardingStep::InboxRelays,
        OnboardingStatus::NeedsInput,
        vec![],
    );
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let preview = runtime
        .account_setup()
        .propose_onboarding_relays(
            &id,
            OnboardingStep::InboxRelays,
            Some((vec!["wss://keep.example".into()], vec![])),
        )
        .await
        .unwrap();
    let repair = preview
        .proposal
        .as_ref()
        .unwrap()
        .relay_repair
        .as_ref()
        .unwrap();
    assert_eq!(
        repair
            .after_tags
            .iter()
            .map(|tag| tag.fields.clone())
            .collect::<Vec<_>>(),
        source.tags[..3]
    );
    let original = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for variant in 0..4 {
        let mut changed = original.clone();
        let proposal = changed.snapshot.proposal.as_mut().unwrap();
        match variant {
            0 => proposal
                .relay_repair
                .as_mut()
                .unwrap()
                .proposed_content
                .push_str("changed"),
            1 => proposal.relay_repair = None,
            2 => proposal.read_relays.clear(),
            _ => {
                proposal.read_relays = vec![retired_relay_fixture_endpoint()];
                proposal.relay_repair = Some(relay_edits::manual_relay_edit(
                    OnboardingStep::InboxRelays,
                    Some(&source),
                    &proposal.read_relays,
                    &[],
                ));
            }
        }
        runtime
            .accounts()
            .app
            .account_home()
            .set_account_onboarding(&id, &serde_json::to_vec(&changed).unwrap())
            .unwrap();
        assert!(
            runtime
                .account_setup()
                .approve_onboarding_repair(&id, preview.revision)
                .await
                .is_err()
        );
        assert!(network.attempts.lock().is_empty());
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_relay_edit_unchanged_selection_cannot_publish() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let source = signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://keep.example".into()]],
        "",
        unix_now_seconds() - 1,
    );
    let mut checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    checkpoint.records[OnboardingStep::Relays.index()] = Some(source);
    checkpoint.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    let preview = runtime
        .account_setup()
        .propose_onboarding_relays(
            &id,
            OnboardingStep::Relays,
            Some((
                vec!["wss://keep.example".into()],
                vec!["wss://keep.example".into()],
            )),
        )
        .await
        .unwrap();
    assert!(
        !preview.steps[OnboardingStep::Relays.index()]
            .actions
            .contains(&OnboardingAction::ApproveRepair)
    );
    assert!(
        runtime
            .account_setup()
            .approve_onboarding_repair(&id, preview.revision)
            .await
            .is_err()
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

/// What a test does to a just-created generated identity while its
/// background publication is in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GeneratedSetupRemoval {
    /// `sign_out_and_wipe`, as a host does (whitenoise-ios#1302).
    Wipe,
    /// The non-destructive `sign_out`.
    SignOut,
    /// `sign_out`, then `sign_in_account` once it has returned.
    SignOutThenSignIn,
    /// `sign_out`, cancelled by the host after it fenced generated setup.
    CancelledSignOut,
    /// The account directory removed without any runtime call, so nothing
    /// can stop the background task first.
    Directory,
}

/// A local file secret store that records every account it writes a secret
/// for, so a test sees an identity even if setup rolls it back at once.
struct RecordingSecretStore {
    inner: marmot_account::LocalFileSecretStore,
    written: FixtureMutex<Vec<String>>,
}

fn generated_setup_runtime(
    path: &std::path::Path,
    network: Arc<Network>,
    secrets: Arc<RecordingSecretStore>,
) -> MarmotAppRuntime {
    let mut app = MarmotApp::with_relays_and_account_home(
        path,
        vec!["wss://default.example".into()],
        AccountHome::open_with_secret_store(path, secrets),
    )
    .with_test_relay_client(network.clone());
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        Some(Duration::from_secs(120)),
        network.clone(),
        network,
        false,
    );
    MarmotAppRuntime::new(app)
}

fn generated_setup_fixture() -> (
    tempfile::TempDir,
    MarmotAppRuntime,
    Arc<Network>,
    Arc<RecordingSecretStore>,
) {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(RecordingSecretStore {
        inner: marmot_account::LocalFileSecretStore::new(dir.path()),
        written: FixtureMutex::new(Vec::new()),
    });
    let network = Arc::new(Network::default());
    let runtime = generated_setup_runtime(dir.path(), network.clone(), secrets.clone());
    (dir, runtime, network, secrets)
}

fn generated_setup_request() -> AccountSetupRequest {
    AccountSetupRequest {
        default_relays: vec![TransportEndpoint("wss://default.example".into())],
        bootstrap_relays: vec![TransportEndpoint("wss://default.example".into())],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    }
}

impl marmot_account::AccountSecretStore for RecordingSecretStore {
    fn has_secret_for_label(&self, label: &str) -> marmot_account::AccountHomeResult<bool> {
        self.inner.has_secret_for_label(label)
    }
    fn write_secret(
        &self,
        account: &AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> marmot_account::AccountHomeResult<()> {
        self.written.lock().push(account.account_id_hex.clone());
        self.inner.write_secret(account, keys)
    }
    fn load_secret(
        &self,
        account: &AccountSummary,
    ) -> marmot_account::AccountHomeResult<nostr::prelude::Keys> {
        self.inner.load_secret(account)
    }
    fn remove_secret(&self, account: &AccountSummary) -> marmot_account::AccountHomeResult<()> {
        self.inner.remove_secret(account)
    }
    // The account's PQ identity seed is not an identity: record only nsecs.
    fn write_raw_secret(
        &self,
        account: &AccountSummary,
        secret: &[u8; 32],
    ) -> marmot_account::AccountHomeResult<()> {
        self.inner.write_raw_secret(account, secret)
    }
    fn load_raw_secret(
        &self,
        account: &AccountSummary,
    ) -> marmot_account::AccountHomeResult<zeroize::Zeroizing<[u8; 32]>> {
        self.inner.load_raw_secret(account)
    }
}

fn assert_setup_stayed_removed(
    runtime: &MarmotAppRuntime,
    secrets: &RecordingSecretStore,
    original: &AccountSummary,
    other: Option<&AccountSetupResult>,
) {
    let home = runtime.accounts.app.account_home();
    let expected = other
        .iter()
        .map(|result| result.account.clone())
        .collect::<Vec<_>>();
    assert_eq!(home.accounts().unwrap(), expected);
    let expected_writes = std::iter::once(original.account_id_hex.clone())
        .chain(
            other
                .iter()
                .map(|result| result.account.account_id_hex.clone()),
        )
        .collect::<Vec<_>>();
    assert_eq!(
        *secrets.written.lock(),
        expected_writes,
        "stale setup must not write a replacement secret, even if it later rolls back"
    );
    assert!(!home.account_dir(&original.label).exists());
    assert!(matches!(
        home.account(&original.account_id_hex),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    assert!(
        !marmot_account::AccountSecretStore::has_secret_for_label(secrets, &original.label)
            .unwrap()
    );
    if let Some(other) = other {
        assert_eq!(
            runtime
                .account_setup_readiness(&other.account.label)
                .unwrap(),
            AccountSetupReadiness::LocalReady,
            "the unrelated account must not become network-ready"
        );
        assert_eq!(
            home.load_signing_keys(&other.account.label)
                .unwrap()
                .public_key()
                .to_hex(),
            other.account.account_id_hex
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_startup_stays_gone() {
    for keep_other in [false, true] {
        let (dir, runtime, network, secrets) = generated_setup_fixture();
        let mut events = runtime.subscribe();
        let original = runtime
            .create_generated_account_local_ready(
                generated_setup_request(),
                false,
                None,
                GeneratedIdentity::ResumeOrCreate,
            )
            .await
            .unwrap();
        assert_eq!(original.readiness, AccountSetupReadiness::LocalReady);
        assert_eq!(
            runtime
                .accounts
                .app
                .account_home()
                .load_signing_keys(&original.account.label)
                .unwrap()
                .public_key()
                .to_hex(),
            original.account.account_id_hex
        );

        let admission = runtime.setup.generated_setup_local_transaction.lock().await;
        let manager = runtime.accounts();
        let removal = manager.remove_account(&original.account.account_id_hex);
        tokio::pin!(removal);
        let other = async {
            if keep_other {
                Some(
                    runtime
                        .create_generated_account_local_ready(
                            generated_setup_request(),
                            false,
                            None,
                            GeneratedIdentity::ResumeOrCreate,
                        )
                        .await
                        .unwrap(),
                )
            } else {
                None
            }
        };
        tokio::pin!(other);
        let startup = runtime.resume_generated_account_setup();
        tokio::pin!(startup);
        // FIFO admission queues removal, a fresh setup, then startup after it
        // captured the original identity and its valid persisted context.
        assert!(futures::poll!(removal.as_mut()).is_pending());
        if keep_other {
            assert!(futures::poll!(other.as_mut()).is_pending());
        }
        assert!(futures::poll!(startup.as_mut()).is_pending());
        drop(admission);

        // Drive removal to completion before polling either continuation, even
        // when testing the old removal path that did not take local admission.
        timeout(Duration::from_secs(30), removal)
            .await
            .unwrap()
            .unwrap();
        let other = timeout(Duration::from_secs(30), other).await.unwrap();
        timeout(Duration::from_secs(30), startup)
            .await
            .unwrap()
            .unwrap();
        timeout(
            Duration::from_secs(30),
            runtime.setup.join_generated_setup_tasks_for_test(),
        )
        .await
        .expect("startup's admitted generated setup must finish before observing its effects");

        assert_setup_stayed_removed(&runtime, &secrets, &original.account, other.as_ref());
        while let Ok(event) = events.try_recv() {
            assert!(
                !matches!(event, MarmotAppEvent::AccountError(error)
                    if error.account_id_hex == original.account.account_id_hex),
                "removed setup is a clean stop, not an account failure"
            );
        }
        assert!(
            network.attempts.lock().is_empty(),
            "stale startup must not publish"
        );
        runtime.shutdown_and_close().await.unwrap();
        if !keep_other {
            let restarted = generated_setup_runtime(dir.path(), network.clone(), secrets.clone());
            restarted.start().await.unwrap();
            timeout(
                Duration::from_secs(30),
                restarted.setup.join_generated_setup_tasks_for_test(),
            )
            .await
            .expect("restarted generated setup must finish before observing its effects");
            assert_setup_stayed_removed(&restarted, &secrets, &original.account, None);
            assert!(restarted.accounts().managed_accounts().unwrap().is_empty());
            restarted.shutdown_and_close().await.unwrap();
        }
    }
}

struct GeneratedSetupRemovalRun {
    account_id_hex: String,
    /// Every account a secret was ever written for, in order.
    secrets_written: Vec<String>,
    /// Every event publication attempted, in order.
    published: Vec<NostrTransportEvent>,
    /// The background task's reports of failed attempts, in order.
    publication_failures: Vec<String>,
    /// The account list once the background task has ended.
    accounts: Vec<ManagedAccount>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_creates_coalesce() {
    let (_dir, runtime, network, secrets) = generated_setup_fixture();
    network.block_publish.store(true, Ordering::SeqCst);
    let first = runtime.create_identity(generated_setup_request());
    tokio::pin!(first);
    timeout(Duration::from_secs(30), async {
        tokio::select! {
            _ = network.publishing.notified() => {}
            result = first.as_mut() => panic!("first create returned before its held publication: {result:?}"),
        }
    }).await.unwrap();
    assert_eq!(network.held_publishes.load(Ordering::SeqCst), 1);
    let original = runtime.accounts.app.account_home().accounts().unwrap();
    assert_eq!(original.len(), 1);

    let second = runtime.create_identity(generated_setup_request());
    tokio::pin!(second);
    assert!(futures::poll!(second.as_mut()).is_pending());
    assert_eq!(
        *secrets.written.lock(),
        vec![original[0].account_id_hex.clone()]
    );
    network.block_publish.store(false, Ordering::SeqCst);
    network.release_publish.notify_waiters();
    let (first, second) = timeout(Duration::from_secs(30), async {
        tokio::join!(first, second)
    })
    .await
    .unwrap();
    let first = first.unwrap();
    let second = second.unwrap();
    assert_eq!(first.account, original[0]);
    assert_eq!(second.account, original[0]);
    assert_network_setup(&runtime, &network, &first);
    assert_network_setup(&runtime, &network, &second);
    assert_eq!(first.relay_lists, second.relay_lists);
    assert_eq!(first.key_package_bytes, second.key_package_bytes);
    assert_eq!(
        runtime.accounts.app.account_home().accounts().unwrap(),
        original
    );
    assert_eq!(*secrets.written.lock(), vec![first.account.account_id_hex]);
    runtime.shutdown_and_close().await.unwrap();
}

/// An event's `d` tag value, or empty.
fn d_tag(tags: &[Vec<String>]) -> String {
    tags.iter()
        .find(|tag| tag.first().is_some_and(|name| name == "d"))
        .and_then(|tag| tag.get(1).cloned())
        .unwrap_or_default()
}

fn assert_network_setup(
    runtime: &MarmotAppRuntime,
    network: &Network,
    result: &AccountSetupResult,
) {
    const NIP65_KIND: u64 = 10002;
    const INBOX_KIND: u64 = 10050;
    const KEY_PACKAGE_KIND: u64 = 30443;

    assert_eq!(result.readiness, AccountSetupReadiness::NetworkReady);
    assert!(result.relay_lists.complete);
    assert!(result.relay_lists.missing.is_empty());
    assert_eq!(
        result.relay_lists.nip65.relays,
        vec!["wss://default.example"]
    );
    assert_eq!(
        result.relay_lists.inbox.relays,
        vec!["wss://default.example"]
    );
    let bytes = {
        let accepted = network.events.lock();
        let relay_list = accepted
            .iter()
            .rfind(|event| {
                event.kind == NIP65_KIND && event.pubkey == result.account.account_id_hex
            })
            .expect("network-ready setup must have an accepted relay list");
        let inbox = accepted
            .iter()
            .rfind(|event| {
                event.kind == INBOX_KIND && event.pubkey == result.account.account_id_hex
            })
            .expect("network-ready setup must have an accepted inbox list");
        assert_eq!(result.relay_lists.nip65.created_at, relay_list.created_at);
        assert_eq!(result.relay_lists.inbox.created_at, inbox.created_at);
        // The setup reports the primary (`0x0001`) KeyPackage; the
        // post-quantum one goes to its derived slot.
        let primary_slot = runtime
            .accounts
            .app
            .account_storage(&result.account.label)
            .unwrap()
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .stable_slot_id;
        let published = accepted
            .iter()
            .rfind(|event| {
                event.kind == KEY_PACKAGE_KIND
                    && event.pubkey == result.account.account_id_hex
                    && d_tag(&event.tags) == primary_slot
            })
            .expect("network-ready setup must have an accepted KeyPackage");
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &published.content,
        )
        .unwrap()
    };
    assert_eq!(result.key_package_bytes, Some(bytes.len()));
    let lifecycle = runtime
        .accounts
        .app
        .account_storage(&result.account.label)
        .unwrap()
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    assert_eq!(lifecycle.current_key_package.unwrap().bytes(), bytes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_wins_handoff() {
    let (_dir, runtime, network, secrets) = generated_setup_fixture();
    let local = runtime
        .create_generated_account_local_ready(
            generated_setup_request(),
            false,
            None,
            GeneratedIdentity::ResumeOrCreate,
        )
        .await
        .unwrap();
    assert_eq!(local.readiness, AccountSetupReadiness::LocalReady);
    let original = local.account.clone();
    let context: GeneratedAccountSetupContext = serde_json::from_slice(
        &runtime
            .accounts
            .app
            .account_home()
            .account_setup_context(&original.label)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    runtime.start().await.unwrap();
    timeout(
        Duration::from_secs(30),
        runtime.setup.join_generated_setup_tasks_for_test(),
    )
    .await
    .expect("startup background setup must finish");
    assert_eq!(
        runtime
            .account_setup_readiness(&original.account_id_hex)
            .unwrap(),
        AccountSetupReadiness::NetworkReady
    );
    let completed = timeout(
        Duration::from_secs(30),
        runtime.finish_generated_setup(local, context),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(completed.account, original);
    assert_network_setup(&runtime, &network, &completed);
    assert_eq!(
        runtime.accounts.app.account_home().accounts().unwrap(),
        vec![original.clone()]
    );
    assert_eq!(*secrets.written.lock(), vec![original.account_id_hex]);
    runtime.shutdown_and_close().await.unwrap();
}

#[derive(Clone, Copy, Debug)]
enum AccountTeardown {
    Remove,
    SignOut,
    Wipe,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn label_reuse_keeps_replacement() {
    for teardown in [
        AccountTeardown::Remove,
        AccountTeardown::SignOut,
        AccountTeardown::Wipe,
    ] {
        let (_dir, runtime, network, secrets) = generated_setup_fixture();
        let home = runtime.accounts.app.account_home();
        let original = home.create_account("reused-label").unwrap();
        let transaction = runtime
            .account_setup()
            .app()
            .onboarding_transaction(&original.account_id_hex);
        let gate = transaction.lock().await;
        let manager = runtime.accounts();
        let removal = async {
            match teardown {
                AccountTeardown::Remove => manager.remove_account(&original.label).await,
                AccountTeardown::SignOut => runtime
                    .sign_out(&original.label, SignOutOptions::default())
                    .await
                    .map(|_| ()),
                AccountTeardown::Wipe => {
                    runtime.sign_out_and_wipe(&original.label).await.map(|_| ())
                }
            }
        };
        tokio::pin!(removal);
        assert!(futures::poll!(removal.as_mut()).is_pending());
        assert!(
            runtime
                .setup
                .generated_setup_fenced_for_test(&original.account_id_hex)
        );
        home.remove_account(&original.label).unwrap();
        let replacement = home.create_account(&original.label).unwrap();
        assert_ne!(replacement.account_id_hex, original.account_id_hex);
        drop(gate);
        let removed = timeout(Duration::from_secs(30), removal).await.unwrap();
        assert!(
            matches!(removed,
            Err(AppError::AccountHome(AccountHomeError::UnknownAccount(id)))
                if id == original.account_id_hex),
            "{teardown:?} must reject the removed original"
        );
        assert_eq!(home.accounts().unwrap(), vec![replacement.clone()]);
        assert!(
            marmot_account::AccountSecretStore::has_secret_for_label(
                secrets.as_ref(),
                &replacement.label,
            )
            .unwrap()
        );
        assert_eq!(
            home.load_signing_keys(&replacement.label)
                .unwrap()
                .public_key()
                .to_hex(),
            replacement.account_id_hex
        );
        assert_eq!(
            *secrets.written.lock(),
            vec![original.account_id_hex, replacement.account_id_hex]
        );
        assert!(
            network.attempts.lock().is_empty(),
            "{teardown:?} must not publish for the replacement"
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_foreground_stays_gone() {
    for keep_other in [false, true] {
        let (_dir, runtime, network, secrets) = generated_setup_fixture();
        let local = runtime
            .create_generated_account_local_ready(
                generated_setup_request(),
                false,
                None,
                GeneratedIdentity::ResumeOrCreate,
            )
            .await
            .unwrap();
        assert_eq!(local.readiness, AccountSetupReadiness::LocalReady);
        let home = runtime.accounts.app.account_home();
        let context: GeneratedAccountSetupContext = serde_json::from_slice(
            &home
                .account_setup_context(&local.account.label)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            home.load_signing_keys(&local.account.label)
                .unwrap()
                .public_key()
                .to_hex(),
            local.account.account_id_hex
        );
        let original = local.account.clone();
        runtime
            .accounts()
            .remove_account(&original.account_id_hex)
            .await
            .unwrap();
        let other = if keep_other {
            Some(
                runtime
                    .create_generated_account_local_ready(
                        generated_setup_request(),
                        false,
                        None,
                        GeneratedIdentity::ResumeOrCreate,
                    )
                    .await
                    .unwrap(),
            )
        } else {
            None
        };

        // The foreground caller still owns its real local-ready result and
        // persisted request after removal, just before network continuation.
        let continued = timeout(
            Duration::from_secs(30),
            runtime.finish_generated_setup(local, context),
        )
        .await
        .expect("a stale foreground handoff must settle");
        assert_setup_stayed_removed(&runtime, &secrets, &original, other.as_ref());
        assert!(
            network.attempts.lock().is_empty(),
            "stale foreground setup must not publish"
        );
        assert!(
            matches!(continued,
                Err(AppError::AccountHome(AccountHomeError::UnknownAccount(id)))
                    if id == original.account_id_hex),
            "foreground continuation must reject the removed original identity"
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_blocks_removal() {
    let (_dir, runtime, network, secrets) = generated_setup_fixture();
    let local = runtime
        .create_generated_account_local_ready(
            generated_setup_request(),
            false,
            None,
            GeneratedIdentity::ResumeOrCreate,
        )
        .await
        .unwrap();
    assert_eq!(local.readiness, AccountSetupReadiness::LocalReady);
    let original = local.account.clone();
    let context: GeneratedAccountSetupContext = serde_json::from_slice(
        &runtime
            .accounts
            .app
            .account_home()
            .account_setup_context(&original.label)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    network.block_publish.store(true, Ordering::SeqCst);
    let foreground = runtime.finish_generated_setup(local, context);
    tokio::pin!(foreground);
    assert!(futures::poll!(foreground.as_mut()).is_pending());
    timeout(Duration::from_secs(30), async {
        tokio::select! {
            _ = network.publishing.notified() => {}
            result = foreground.as_mut() => panic!("foreground setup returned before its held publication: {result:?}"),
        }
    }).await.expect("foreground setup must reach its bootstrap publication");
    assert_eq!(network.held_publishes.load(Ordering::SeqCst), 1);
    network.block_publish.store(false, Ordering::SeqCst);

    let manager = runtime.accounts();
    let removal = manager.remove_account(&original.account_id_hex);
    tokio::pin!(removal);
    assert!(futures::poll!(removal.as_mut()).is_pending());
    assert!(
        runtime
            .setup
            .generated_setup_fenced_for_test(&original.account_id_hex)
    );

    // Reconciliation must get through while removal waits for the foreground
    // publication. An unfenced removal instead deletes the account first.
    timeout(Duration::from_secs(30), async {
        tokio::select! {
            result = removal.as_mut() => panic!("removal overtook held foreground setup: {result:?}"),
            result = runtime.reconcile_accounts() => result.unwrap(),
        }
    }).await.expect("reconciliation must not wait for the held foreground publication");
    assert_eq!(
        runtime
            .accounts
            .app
            .account_home()
            .account(&original.account_id_hex)
            .unwrap(),
        original
    );
    assert_eq!(network.held_publishes.load(Ordering::SeqCst), 1);

    // Local preparation still makes progress while removal waits on network
    // publication. The pending identity is reused, not replaced.
    let refreshed = timeout(
        Duration::from_secs(30),
        runtime.create_identity_local_ready(generated_setup_request()),
    )
    .await
    .expect("waiting removal must not hold global local-setup admission")
    .unwrap();
    assert_eq!(refreshed.account.account_id_hex, original.account_id_hex);

    network.release_publish.notify_waiters();
    let finished = timeout(Duration::from_secs(30), async {
        tokio::select! {
            result = removal.as_mut() => panic!("removal completed before foreground setup: {result:?}"),
            result = foreground.as_mut() => result.unwrap(),
        }
    }).await.expect("admitted foreground setup must finish before removal");
    assert_eq!(finished.account.account_id_hex, original.account_id_hex);
    assert_eq!(finished.readiness, AccountSetupReadiness::NetworkReady);
    timeout(Duration::from_secs(30), removal)
        .await
        .unwrap()
        .unwrap();
    timeout(
        Duration::from_secs(30),
        runtime.setup.join_generated_setup_tasks_for_test(),
    )
    .await
    .expect("the held background task must stop after removal");
    assert_setup_stayed_removed(&runtime, &secrets, &original, None);
    assert!(
        network
            .attempts
            .lock()
            .iter()
            .all(|event| event.pubkey == original.account_id_hex)
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_before_withdrawal() {
    for removal in [GeneratedSetupRemoval::Wipe, GeneratedSetupRemoval::SignOut] {
        let (_dir, runtime, network, secrets) = generated_setup_fixture();
        let local = runtime
            .create_generated_account_local_ready(
                generated_setup_request(),
                false,
                None,
                GeneratedIdentity::ResumeOrCreate,
            )
            .await
            .unwrap();
        let original = local.account.clone();
        let context = serde_json::from_slice(
            &runtime
                .accounts
                .app
                .account_home()
                .account_setup_context(&original.label)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        network.block_publish.store(true, Ordering::SeqCst);
        let foreground = runtime.finish_generated_setup(local, context);
        tokio::pin!(foreground);
        assert!(futures::poll!(foreground.as_mut()).is_pending());
        timeout(Duration::from_secs(30), async {
            tokio::select! {
                _ = network.publishing.notified() => {}
                result = foreground.as_mut() => panic!("foreground ended before its held publication: {result:?}"),
            }
        }).await.unwrap();
        network.block_publish.store(false, Ordering::SeqCst);

        let teardown = async {
            match removal {
                GeneratedSetupRemoval::Wipe => runtime
                    .sign_out_and_wipe(&original.account_id_hex)
                    .await
                    .map(|outcome| outcome.local_cleanup.completed),
                _ => runtime
                    .sign_out(&original.account_id_hex, SignOutOptions::default())
                    .await
                    .map(|outcome| outcome.local_cleanup.completed),
            }
        };
        tokio::pin!(teardown);
        assert!(futures::poll!(teardown.as_mut()).is_pending());
        assert!(
            runtime
                .setup
                .generated_setup_fenced_for_test(&original.account_id_hex)
        );
        assert!(
            !network.events.lock().iter().any(|event| event.kind == 5),
            "{removal:?} withdrew the slot before foreground setup completed"
        );

        network.release_publish.notify_waiters();
        let finished = timeout(Duration::from_secs(30), foreground)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(finished.readiness, AccountSetupReadiness::NetworkReady);
        let manager = runtime.accounts();
        let contender = manager.remove_account(&original.account_id_hex);
        tokio::pin!(contender);
        timeout(Duration::from_secs(30), async {
            tokio::select! {
                biased;
                result = contender.as_mut() => panic!("competing removal overtook queued {removal:?}: {result:?}"),
                result = teardown.as_mut() => assert!(result.unwrap()),
            }
        }).await.expect("the queued teardown must finish before competing removal");
        let published = network.events.lock().clone();
        let withdrawal = published
            .iter()
            .rposition(|event| event.kind == 5)
            .expect("sign-out withdraws the device's KeyPackage slot");
        assert!(
            published[..withdrawal]
                .iter()
                .any(|event| event.kind == 30443)
        );
        assert!(
            !published[withdrawal..]
                .iter()
                .any(|event| event.kind == 30443),
            "{removal:?} must not leave a newly published KeyPackage after withdrawal: {:?}",
            published.iter().map(|event| event.kind).collect::<Vec<_>>()
        );
        if removal == GeneratedSetupRemoval::Wipe {
            assert_setup_stayed_removed(&runtime, &secrets, &original, None);
        } else {
            assert!(
                runtime
                    .accounts
                    .resolve(&original.account_id_hex)
                    .unwrap()
                    .signed_out
            );
            assert_eq!(
                *secrets.written.lock(),
                vec![original.account_id_hex.clone()]
            );
        }
        let removed = timeout(Duration::from_secs(30), contender).await.unwrap();
        if removal == GeneratedSetupRemoval::Wipe {
            assert!(matches!(removed,
                Err(AppError::AccountHome(AccountHomeError::UnknownAccount(id)))
                    if id == original.account_id_hex));
        } else {
            removed.unwrap();
            assert_setup_stayed_removed(&runtime, &secrets, &original, None);
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_signed_out_stays_quiet() {
    let (_dir, runtime, _network, secrets) = generated_setup_fixture();
    let local = runtime
        .create_generated_account_local_ready(
            generated_setup_request(),
            false,
            None,
            GeneratedIdentity::ResumeOrCreate,
        )
        .await
        .unwrap();
    runtime
        .sign_out(&local.account.account_id_hex, SignOutOptions::default())
        .await
        .unwrap();
    let mut events = runtime.subscribe();
    runtime.start().await.unwrap();
    while let Ok(event) = events.try_recv() {
        assert!(
            !matches!(event, MarmotAppEvent::AccountError(error)
                if error.account_id_hex == local.account.account_id_hex),
            "startup must not report the signed-out setup as a failure"
        );
    }
    assert!(
        runtime
            .accounts
            .resolve(&local.account.account_id_hex)
            .unwrap()
            .signed_out
    );
    assert_eq!(*secrets.written.lock(), vec![local.account.account_id_hex]);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_out_allows_new_setup() {
    for unlinked in [false, true] {
        let (_dir, runtime, network, secrets) = generated_setup_fixture();
        let original = runtime
            .create_generated_account_local_ready(
                generated_setup_request(),
                false,
                None,
                GeneratedIdentity::ResumeOrCreate,
            )
            .await
            .unwrap();
        runtime
            .sign_out(&original.account.account_id_hex, SignOutOptions::default())
            .await
            .unwrap();
        let home = runtime.accounts.app.account_home();
        if unlinked {
            home.mark_account_unlinked(&original.account.label).unwrap();
        }
        let inactive = home.account(&original.account.label).unwrap();
        let journal = home.account_setup_state(&inactive.label).unwrap().unwrap();
        let context = home.account_setup_context(&inactive.label).unwrap();

        let foreground = timeout(
            Duration::from_secs(30),
            runtime.create_identity(generated_setup_request()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_ne!(foreground.account.account_id_hex, inactive.account_id_hex);
        assert_network_setup(&runtime, &network, &foreground);

        let local = timeout(
            Duration::from_secs(30),
            runtime.create_identity_local_ready(generated_setup_request()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_ne!(local.account.account_id_hex, inactive.account_id_hex);
        assert_ne!(
            local.account.account_id_hex,
            foreground.account.account_id_hex
        );
        timeout(
            Duration::from_secs(30),
            runtime.setup.join_generated_setup_tasks_for_test(),
        )
        .await
        .unwrap();
        assert_eq!(home.account(&inactive.label).unwrap(), inactive);
        assert_eq!(
            home.account_setup_state(&inactive.label).unwrap(),
            Some(journal)
        );
        assert_eq!(
            home.account_setup_context(&inactive.label).unwrap(),
            context
        );
        let mut expected = vec![
            inactive.clone(),
            foreground.account.clone(),
            local.account.clone(),
        ];
        expected.sort_by(|a, b| a.account_id_hex.cmp(&b.account_id_hex));
        assert_eq!(home.accounts().unwrap(), expected);
        assert_eq!(
            *secrets.written.lock(),
            vec![
                inactive.account_id_hex,
                foreground.account.account_id_hex,
                local.account.account_id_hex
            ]
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

impl GeneratedSetupRemovalRun {
    /// Whether a KeyPackage was published after the teardown withdrew the
    /// slot (its kind-5 deletion), which must be the last word on it.
    fn key_package_after_withdrawal(&self) -> bool {
        let withdrawal = self
            .published
            .iter()
            .rposition(|event| event.kind == 5)
            .expect("the teardown withdraws the KeyPackage slot");
        self.published[withdrawal..]
            .iter()
            .any(|event| event.kind == 30443)
    }

    /// Whether the background task ran its attempts out after `removal`.
    fn setup_carried_on(&self) -> bool {
        self.publication_failures
            .last()
            .is_some_and(|message| message.starts_with("generated account publication deferred"))
    }
}

/// Create a generated identity at local readiness against relays that never
/// acknowledge, and hold the account's first publications: its relay-list
/// bootstrap and its initial KeyPackage, which go out independently. Apply
/// `removal` while they are pending, release them, and let the background
/// task run every attempt it has left.
async fn remove_generated_identity_while_publishing(
    removal: GeneratedSetupRemoval,
) -> GeneratedSetupRemovalRun {
    let (_dir, runtime, network, secrets) = generated_setup_fixture();
    network.zero_acks.store(true, Ordering::SeqCst);
    network.block_publish.store(true, Ordering::SeqCst);
    let mut events = runtime.subscribe();
    let created = timeout(
        Duration::from_secs(30),
        runtime.create_identity_local_ready(generated_setup_request()),
    )
    .await
    .expect("local readiness publishes nothing")
    .unwrap();
    assert_eq!(created.readiness, AccountSetupReadiness::LocalReady);
    let id = created.account.account_id_hex.clone();

    // Wait for both holds: a release must reach every held publication, and
    // one that is still on its way when the release fires would miss it.
    timeout(Duration::from_secs(30), async {
        while network.held_publishes.load(Ordering::SeqCst) < 2 {
            network.publishing.notified().await;
        }
    })
    .await
    .expect("generated setup publishes in the background");
    let mut held = network
        .attempts
        .lock()
        .iter()
        .map(|event| event.kind)
        .collect::<Vec<_>>();
    held.sort_unstable();
    assert_eq!(held, [10002, 30443]);
    // Later publishes, the removal's own included, answer at once.
    network.block_publish.store(false, Ordering::SeqCst);

    let teardown = match removal {
        GeneratedSetupRemoval::Directory => {
            runtime
                .accounts()
                .app
                .account_home()
                .remove_account(&id)
                .unwrap();
            None
        }
        _ => {
            let (teardown, account) = (runtime.clone(), id.clone());
            let task = tokio::spawn(async move {
                match removal {
                    GeneratedSetupRemoval::Wipe => teardown
                        .sign_out_and_wipe(&account)
                        .await
                        .map(|outcome| outcome.local_cleanup.completed),
                    _ => teardown
                        .sign_out(&account, SignOutOptions::default())
                        .await
                        .map(|outcome| outcome.local_cleanup.completed),
                }
            });
            // The teardown queues behind the worker's held publication, so
            // wait for it to take the account's setup fence first.
            timeout(Duration::from_secs(30), async {
                while !runtime.setup.generated_setup_fenced_for_test(&id) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the teardown fences generated setup first");
            if removal == GeneratedSetupRemoval::CancelledSignOut {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
                None
            } else {
                Some(task)
            }
        }
    };
    network.release_publish.notify_waiters();
    if let Some(task) = teardown {
        let completed = timeout(Duration::from_secs(30), task)
            .await
            .expect("the teardown ends once the publication answers")
            .unwrap()
            .unwrap();
        assert!(completed, "{removal:?} completes its local cleanup");
    }
    if removal == GeneratedSetupRemoval::SignOutThenSignIn {
        // The sign-out ended the task; only the sign-in can start another.
        timeout(
            Duration::from_secs(30),
            runtime.setup.join_generated_setup_tasks_for_test(),
        )
        .await
        .expect("the sign-out ends generated setup");
        runtime.sign_in_account(&id).await.unwrap();
    }
    timeout(
        Duration::from_secs(30),
        runtime.setup.join_generated_setup_tasks_for_test(),
    )
    .await
    .expect("generated setup ends");
    let published = network.attempts.lock().clone();
    let accounts = runtime.accounts().managed_accounts().unwrap();
    runtime.shutdown_and_close().await.unwrap();
    let mut publication_failures = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let MarmotAppEvent::AccountError(error) = event
            && error.message.starts_with("generated account publication")
        {
            assert_eq!(error.account_id_hex, id);
            publication_failures.push(error.message);
        }
    }
    let secrets_written = secrets.written.lock().clone();
    GeneratedSetupRemovalRun {
        account_id_hex: id,
        secrets_written,
        published,
        publication_failures,
        accounts,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wiping_a_publishing_generated_identity_mints_no_other_account() {
    let run = remove_generated_identity_while_publishing(GeneratedSetupRemoval::Wipe).await;
    assert_eq!(
        run.secrets_written,
        vec![run.account_id_hex.clone()],
        "only the created identity ever gets a secret"
    );
    assert!(
        run.published
            .iter()
            .all(|event| event.pubkey == run.account_id_hex)
    );
    assert!(
        !run.setup_carried_on(),
        "setup stops with the wipe: {:?}",
        run.publication_failures
    );
    assert!(!run.key_package_after_withdrawal());
    assert!(run.accounts.is_empty(), "the wipe leaves no account behind");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_out_a_publishing_generated_identity_stops_its_setup() {
    let run = remove_generated_identity_while_publishing(GeneratedSetupRemoval::SignOut).await;
    assert_eq!(run.secrets_written, vec![run.account_id_hex.clone()]);
    assert!(
        !run.setup_carried_on(),
        "setup stops with the sign-out: {:?}",
        run.publication_failures
    );
    assert!(
        !run.key_package_after_withdrawal(),
        "no KeyPackage is published after the sign-out withdraws the slot"
    );
    assert_eq!(run.accounts.len(), 1);
    assert_eq!(run.accounts[0].account_id_hex, run.account_id_hex);
    assert!(run.accounts[0].signed_out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_a_generated_identity_back_in_resumes_its_setup() {
    let run =
        remove_generated_identity_while_publishing(GeneratedSetupRemoval::SignOutThenSignIn).await;
    assert_eq!(run.secrets_written, vec![run.account_id_hex.clone()]);
    assert!(
        run.setup_carried_on(),
        "setup publishes again after sign-in: {:?}",
        run.publication_failures
    );
    assert_eq!(run.accounts.len(), 1);
    assert!(!run.accounts[0].signed_out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_sign_out_leaves_generated_setup_publishing() {
    let run =
        remove_generated_identity_while_publishing(GeneratedSetupRemoval::CancelledSignOut).await;
    assert_eq!(run.secrets_written, vec![run.account_id_hex.clone()]);
    assert!(
        run.setup_carried_on(),
        "setup keeps publishing the account the sign-out left: {:?}",
        run.publication_failures
    );
    assert_eq!(run.accounts.len(), 1);
    assert!(!run.accounts[0].signed_out);
}

/// Removal the runtime never hears of: the background task alone must
/// notice that its account is gone and stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generated_setup_never_continues_another_account_than_its_own() {
    let run = remove_generated_identity_while_publishing(GeneratedSetupRemoval::Directory).await;
    assert_eq!(
        run.secrets_written,
        vec![run.account_id_hex.clone()],
        "a background attempt minted another identity"
    );
    assert!(
        run.published
            .iter()
            .all(|event| event.pubkey == run.account_id_hex)
    );
    assert!(run.accounts.is_empty());
}

/// Start a generated setup task whose first attempt is stuck in synchronous
/// code, as one doing account I/O is: a fence reaches it only once that code
/// returns. Its second attempt runs once no fence is held. It returns once
/// the first attempt runs, with the sender that lets it return and a
/// receiver for whether each attempt ran to completion.
async fn spawn_blocked_generated_setup(
    state: &SetupState,
    account_id: &str,
) -> (
    std::sync::mpsc::Sender<()>,
    tokio::sync::oneshot::Receiver<(bool, bool)>,
) {
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (started, running) = tokio::sync::oneshot::channel();
    let (finished, attempts) = tokio::sync::oneshot::channel();
    assert!(
        state
            .generated_setup_tasks
            .spawn(account_id, move |gate| async move {
                let first = gate
                    .attempt(async move {
                        let _ = started.send(());
                        let _ = released.recv();
                    })
                    .await;
                gate.wait_unfenced().await;
                let second = gate.attempt(async {}).await;
                let _ = finished.send((first.is_some(), second.is_some()));
            })
    );
    running.await.unwrap();
    (release, attempts)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_teardowns_all_wait_for_the_generated_setup_attempt_to_stop() {
    let state = SetupState::new();
    let (release, attempts) = spawn_blocked_generated_setup(&state, "account").await;
    let mut first = Box::pin(state.fence_generated_setup("account"));
    let mut second = Box::pin(state.fence_generated_setup("account"));
    assert!(futures::poll!(first.as_mut()).is_pending());
    assert!(
        futures::poll!(second.as_mut()).is_pending(),
        "a second teardown waits for the attempt the first one stops"
    );
    release.send(()).unwrap();
    let first = first.await;
    let second = second.await;
    drop(first);
    // One teardown still holds the fence, so the next attempt waits.
    assert!(state.generated_setup_fenced_for_test("account"));
    drop(second);
    assert_eq!(attempts.await.unwrap(), (true, true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_teardown_releases_the_generated_setup_fence() {
    let state = SetupState::new();
    let (release, attempts) = spawn_blocked_generated_setup(&state, "account").await;
    let mut teardown = Box::pin(state.fence_generated_setup("account"));
    assert!(futures::poll!(teardown.as_mut()).is_pending());
    // The host cancels the teardown while it waits for the attempt.
    drop(teardown);
    release.send(()).unwrap();
    assert_eq!(
        timeout(Duration::from_secs(30), attempts)
            .await
            .expect("a cancelled teardown leaves no fence behind")
            .unwrap(),
        (true, true)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fence_cancels_the_attempt_in_flight_and_holds_the_next_one() {
    let state = SetupState::new();
    let (started, running) = tokio::sync::oneshot::channel();
    let (finished, mut attempts) = tokio::sync::oneshot::channel();
    assert!(
        state
            .generated_setup_tasks
            .spawn("account", move |gate| async move {
                let first = gate
                    .attempt(async move {
                        let _ = started.send(());
                        std::future::pending::<()>().await;
                    })
                    .await;
                gate.wait_unfenced().await;
                let second = gate.attempt(async {}).await;
                let _ = finished.send((first.is_some(), second.is_some()));
            })
    );
    running.await.unwrap();
    let fence = timeout(
        Duration::from_secs(30),
        state.fence_generated_setup("account"),
    )
    .await
    .expect("the fence cancels a pending attempt");
    assert!(
        attempts.try_recv().is_err(),
        "no attempt runs while the fence is held"
    );
    assert!(
        !state.generated_setup_tasks.spawn("account", |_| async {}),
        "an account whose task is held gets no second one"
    );
    drop(fence);
    assert_eq!(attempts.await.unwrap(), (false, true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_scheduled_under_a_fence_waits_for_it_to_drop() {
    let state = SetupState::new();
    // A teardown fences the account before its setup task exists, as when
    // it lands between local readiness and the task's start.
    let fence = state.fence_generated_setup("account").await;
    let (finished, mut attempted) = tokio::sync::oneshot::channel();
    assert!(
        state
            .generated_setup_tasks
            .spawn("account", move |gate| async move {
                gate.wait_unfenced().await;
                let ran = gate.attempt(async {}).await;
                let _ = finished.send(ran.is_some());
            }),
        "a fenced account still gets its task"
    );
    tokio::task::yield_now().await;
    assert!(
        attempted.try_recv().is_err(),
        "no attempt runs while the fence is held"
    );
    // The teardown is cancelled or fails: the account stays published.
    drop(fence);
    assert!(
        timeout(Duration::from_secs(30), attempted)
            .await
            .expect("the task runs once the fence drops")
            .unwrap()
    );
}

/// Usage diagnostics see where an attempt stops (mdk#3440). The module name
/// puts it under CI's `product_analytics::` diagnostics run.
#[cfg(feature = "product-analytics-export")]
mod product_analytics {
    use super::*;

    /// Once per distinct pause, and only while the collector is collecting.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn onboarding_pauses_are_counted_once_per_attempt_under_consent() {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let (collector, _) = marmot_observability::configured();
        let mut app = MarmotApp::with_relay(dir.path(), "wss://default.example")
            .with_test_relay_client(network.clone());
        app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
            Some(Duration::from_secs(120)),
            network.clone(),
            network.clone(),
            false,
        );
        app.inner_mut().product_analytics = collector.clone().into();
        let runtime = MarmotAppRuntime::new(app);
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let setup = runtime.account_setup();
        setup
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                options(),
            )
            .await
            .unwrap();
        let pauses = || {
            collector
                .test_payloads()
                .into_iter()
                .filter(|row| row["eventName"] == "mdk_onboarding_summary")
                .collect::<Vec<_>>()
        };

        // Without consent the pause is neither counted nor marked reported.
        let paused = setup.run_onboarding(&id).await.unwrap();
        let profile = &paused.steps[OnboardingStep::Profile.index()];
        assert_eq!(profile.status, OnboardingStatus::NeedsInput);
        assert!(pauses().is_empty());

        // Granted without a complete configuration, nothing is collected, so the
        // pause stays unreported.
        marmot_observability::grant(&collector);
        let config = collector.config_for_test();
        let scope = "http://127.0.0.1:9876".to_owned();
        marmot_observability::wiring::configure(
            &collector,
            crate::ProductAnalyticsRuntimeConfig {
                app_key: None,
                ..config.clone()
            },
            scope.clone(),
        )
        .unwrap();
        setup
            .retry_onboarding_step(&id, OnboardingStep::Profile)
            .await
            .unwrap();
        assert!(pauses().is_empty());

        // Collecting, the same pause is counted once however often it recurs.
        marmot_observability::wiring::configure(&collector, config.clone(), scope.clone()).unwrap();
        for _ in 0..2 {
            setup
                .retry_onboarding_step(&id, OnboardingStep::Profile)
                .await
                .unwrap();
        }
        let rows = pauses();
        assert_eq!(rows.len(), 1);
        let props = &rows[0]["props"];
        for (key, value) in [
            ("operation", "profile"),
            ("outcome", "pending"),
            ("unit", "transition"),
            ("status", "needs_input"),
            ("issue", "missing"),
            ("source_issue", "none"),
            ("context", "record_discovery"),
            ("failing_sources", "0"),
            ("count_bucket", "1"),
        ] {
            assert_eq!(props[key], value, "{key}");
        }

        // A different reason at the same step is a new pause; its sources leave
        // only as a count.
        network.fail_reads.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            let failed = setup
                .retry_onboarding_step(&id, OnboardingStep::Profile)
                .await
                .unwrap();
            assert_eq!(
                failed.steps[OnboardingStep::Profile.index()].status,
                OnboardingStatus::RetryableFailure
            );
        }
        let rows = pauses();
        assert_eq!(rows.len(), 2);
        let failure = rows
            .iter()
            .find(|row| row["props"]["status"] == "retryable_failure")
            .unwrap();
        assert_eq!(failure["props"]["issue"], "timed_out");
        assert_eq!(failure["props"]["source_issue"], "timed_out");
        assert_ne!(failure["props"]["failing_sources"], "0");
        assert!(rows.iter().all(|row| collector.valid_payload_for_test(row)));
        let serialized = serde_json::to_string(&rows).unwrap();
        assert!(!serialized.contains("example") && !serialized.contains(&id));

        // A pause reached while nothing is collected is counted by a later
        // save, even one that clears it: a retry with another outcome, or the
        // save that cancels the attempt. Reconfiguring drops queued rows.
        network.fail_reads.store(false, Ordering::SeqCst);
        for (error, expected) in [
            (
                transport_nostr::DirectoryInspectionError::AuthenticationRequired,
                "authentication_required",
            ),
            (
                transport_nostr::DirectoryInspectionError::Unreachable,
                "unreachable",
            ),
        ] {
            marmot_observability::wiring::configure(
                &collector,
                crate::ProductAnalyticsRuntimeConfig {
                    app_key: None,
                    ..config.clone()
                },
                scope.clone(),
            )
            .unwrap();
            network
                .inspection_errors
                .lock()
                .insert("wss://".into(), error);
            setup
                .retry_onboarding_step(&id, OnboardingStep::Profile)
                .await
                .unwrap();
            marmot_observability::wiring::configure(&collector, config.clone(), scope.clone())
                .unwrap();
            network.inspection_errors.lock().clear();
            if expected == "unreachable" {
                setup.cancel_onboarding(&id).await.unwrap();
            } else {
                // The recheck finds the reported missing profile again.
                setup
                    .retry_onboarding_step(&id, OnboardingStep::Profile)
                    .await
                    .unwrap();
            }
            let rows = pauses();
            assert_eq!(rows.len(), 1, "{expected}");
            assert_eq!(rows[0]["props"]["issue"], expected);
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

/// Check `step` against the fixture network and keep the result as the
/// step's evidence, with every other step passed, the way a run leaves it.
async fn checked_relay_step(
    runtime: &MarmotAppRuntime,
    id: &str,
    step: OnboardingStep,
) -> OnboardingSnapshot {
    let manager = runtime.accounts();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(id)
        .unwrap()
        .unwrap();
    for state in &mut checkpoint.snapshot.steps {
        state.status = OnboardingStatus::Passed;
    }
    let (status, findings, record) = manager
        .account_setup()
        .check_onboarding_step(&checkpoint, step)
        .await;
    checkpoint.set(step, status, findings);
    checkpoint.records[step.index()] = record;
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    manager
        .account_setup()
        .onboarding_snapshot(id)
        .unwrap()
        .unwrap()
}

fn offers_cleanup(snapshot: &OnboardingSnapshot, step: OnboardingStep) -> bool {
    snapshot.steps[step.index()]
        .actions
        .contains(&OnboardingAction::RemoveUnusableRelays)
}

// mdk#3449: a members-only or paid inbox relay refusing the account's own
// authenticated gift-wrap read loses every gift wrap sent to it. The passed
// step offers its removal as advice the user may take or decline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_passed_step_offers_removing_a_relay_that_refused_the_local_key() {
    use transport_nostr::DirectoryInspectionError;

    for (error, reason) in [
        (
            DirectoryInspectionError::AuthenticationRequired,
            OnboardingRelayRemovalReason::AuthenticationRequired,
        ),
        (
            DirectoryInspectionError::PaymentRequired,
            OnboardingRelayRemovalReason::PaymentRequired,
        ),
    ] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let source = signed(
            &keys,
            10050,
            vec![
                vec!["relay".into(), "wss://healthy.example".into()],
                vec!["client".into(), "keep".into()],
                vec!["relay".into(), "wss://members.example".into()],
            ],
            "opaque content",
            unix_now_seconds() - 1,
        );
        *network.events.lock() = vec![source.clone()];
        network
            .inspection_errors
            .lock()
            .insert("members.example".into(), error.clone());
        let checked = checked_relay_step(&runtime, &id, OnboardingStep::InboxRelays).await;
        assert_eq!(
            checked.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::Passed
        );
        assert!(checked.ready, "{error:?}");
        assert!(offers_cleanup(&checked, OnboardingStep::InboxRelays));
        // Step-level advice: no finding carries it.
        assert!(checked.steps.iter().all(|step| {
            step.findings
                .iter()
                .all(|f| !f.actions.contains(&OnboardingAction::RemoveUnusableRelays))
        }));

        let preview = manager
            .account_setup()
            .propose_onboarding_relay_repair(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        assert!(preview.ready);
        assert!(!offers_cleanup(&preview, OnboardingStep::InboxRelays));
        let repair = preview
            .proposal
            .as_ref()
            .unwrap()
            .relay_repair
            .as_ref()
            .unwrap();
        assert_eq!(repair.mode, OnboardingRelayRepairMode::RemovalOnly);
        assert_eq!(repair.proposed_content, source.content);
        let removed: Vec<_> = repair
            .changes
            .iter()
            .filter(|c| c.disposition == OnboardingRelayTagDisposition::Removed)
            .map(|c| (c.endpoint.as_deref(), c.before_index, c.removal_reason))
            .collect();
        assert_eq!(
            removed,
            vec![(Some("wss://members.example"), Some(2), reason)]
        );
        assert!(repair.changes.iter().all(|c| {
            (c.disposition == OnboardingRelayTagDisposition::Removed)
                == (c.removal_reason != OnboardingRelayRemovalReason::None)
        }));
        let retained = vec![source.tags[0].clone(), source.tags[1].clone()];
        assert_eq!(
            repair
                .after_tags
                .iter()
                .map(|t| t.fields.clone())
                .collect::<Vec<_>>(),
            retained
        );

        // Declining costs nothing: the step keeps its status and readiness,
        // and the advice stays on offer.
        let declined = manager
            .account_setup()
            .cancel_onboarding_repair(&id)
            .await
            .unwrap();
        assert!(declined.ready);
        assert_eq!(
            declined.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::Passed
        );
        assert!(offers_cleanup(&declined, OnboardingStep::InboxRelays));

        // Approval replaces the step's findings before publication validates
        // the preview again; the proposal's own evidence rebuilds it, and
        // exactly the retained tags are published.
        let preview = manager
            .account_setup()
            .propose_onboarding_relay_repair(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        network.zero_acks.store(true, Ordering::SeqCst);
        manager
            .account_setup()
            .approve_onboarding_repair(&id, preview.revision)
            .await
            .unwrap();
        let published = network.attempts.lock()[0].clone();
        assert_eq!(published.kind, 10050);
        assert_eq!(published.tags, retained);
        assert_eq!(published.content, source.content);
        runtime.shutdown_and_close().await.unwrap();
    }
}

// mdk#3449: a timeout, an unreachable relay or a catch-all refusal can be an
// outage that passes, and a refusal without the local key may be the signer's
// fault. None of them nominates a declared route for removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_policy_refusal_of_the_local_key_nominates_a_route_for_removal() {
    use transport_nostr::DirectoryInspectionError;

    let inbox = |keys: &nostr::prelude::Keys| {
        signed(
            keys,
            10050,
            vec![
                vec!["relay".into(), "wss://healthy.example".into()],
                vec!["relay".into(), "wss://flaky.example".into()],
            ],
            "",
            unix_now_seconds() - 1,
        )
    };
    let (_dir, runtime, network, keys, id) = fixture().await;
    *network.events.lock() = vec![inbox(&keys)];
    for error in [
        DirectoryInspectionError::TimedOut,
        DirectoryInspectionError::Unreachable,
        DirectoryInspectionError::Restricted,
    ] {
        network
            .inspection_errors
            .lock()
            .insert("flaky.example".into(), error.clone());
        let checked = checked_relay_step(&runtime, &id, OnboardingStep::InboxRelays).await;
        assert_eq!(
            checked.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::Passed,
            "{error:?}"
        );
        assert!(!offers_cleanup(&checked, OnboardingStep::InboxRelays));
        assert!(
            runtime
                .account_setup()
                .propose_onboarding_relay_repair(&id, OnboardingStep::InboxRelays)
                .await
                .is_err()
        );
    }
    runtime.shutdown_and_close().await.unwrap();

    // The same refusal through a host signer is not evidence.
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(directory.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    runtime
        .account_setup()
        .begin_external_signer_onboarding(
            id.clone(),
            BlockingSigner {
                keys: keys.clone(),
                block: Arc::new(AtomicBool::new(false)),
                started: Arc::new(Notify::new()),
            },
            options(),
        )
        .await
        .unwrap();
    *network.events.lock() = vec![inbox(&keys)];
    network.inspection_errors.lock().insert(
        "flaky.example".into(),
        DirectoryInspectionError::AuthenticationRequired,
    );
    let checked = checked_relay_step(&runtime, &id, OnboardingStep::InboxRelays).await;
    let step = &checked.steps[OnboardingStep::InboxRelays.index()];
    assert_eq!(step.status, OnboardingStatus::Passed);
    assert!(
        step.findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::AuthenticationRequired)
    );
    assert!(!offers_cleanup(&checked, OnboardingStep::InboxRelays));
    runtime.shutdown_and_close().await.unwrap();
}

// A removal-only cleanup never empties a role: an unusable entry that is the
// list's last allowed route for its role stays. A repair that may add routes
// replaces it with a default instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_only_cleanup_keeps_the_last_route_of_each_role() {
    let (_dir, runtime, _network, keys, _id) = fixture().await;
    let manager = runtime.accounts();
    let setup = manager.account_setup();
    let unusable = BTreeMap::from([(
        relay_key("wss://members.example"),
        OnboardingRelayRemovalReason::AuthenticationRequired,
    )]);
    let removed = |repair: &OnboardingRelayRepair| {
        repair
            .changes
            .iter()
            .filter(|c| c.disposition == OnboardingRelayTagDisposition::Removed)
            .map(|c| c.endpoint.clone().unwrap())
            .collect::<Vec<_>>()
    };
    let only_read = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://write.example".into(), "write".into()],
            vec!["r".into(), "wss://members.example".into(), "read".into()],
        ],
        "",
        unix_now_seconds(),
    );
    let defaults = ["wss://default.example".to_owned()];
    let (kept, _, _) = setup.minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&only_read),
        &defaults,
        &unusable,
        true,
    );
    assert_eq!(kept.mode, OnboardingRelayRepairMode::ManualReview);
    assert!(removed(&kept).is_empty());
    let (replaced, read, write) = setup.minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&only_read),
        &defaults,
        &unusable,
        false,
    );
    assert_eq!(replaced.mode, OnboardingRelayRepairMode::RemovalAndAdditive);
    assert_eq!(removed(&replaced), vec!["wss://members.example"]);
    assert_eq!(read, vec!["wss://default.example"]);
    assert_eq!(write, vec!["wss://write.example"]);
    // A default the preview treats as unusable is never put back: the next
    // eligible default replaces it, and with none left the list needs review.
    let unusable_first = [
        "wss://members.example".to_owned(),
        "wss://default.example".to_owned(),
    ];
    let (replaced, read, _) = setup.minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&only_read),
        &unusable_first,
        &unusable,
        false,
    );
    assert_eq!(replaced.mode, OnboardingRelayRepairMode::RemovalAndAdditive);
    assert_eq!(read, vec!["wss://default.example"]);
    let (stuck, _, _) = setup.minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&only_read),
        &unusable_first[..1],
        &unusable,
        false,
    );
    assert_eq!(stuck.mode, OnboardingRelayRepairMode::ManualReview);

    // Of two refused write routes, the first stays to keep the role and the
    // second is removed.
    let two_paid_writes = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://read.example".into(), "read".into()],
            vec!["r".into(), "wss://members.example".into(), "write".into()],
            vec!["r".into(), "wss://paid.example".into(), "write".into()],
        ],
        "",
        unix_now_seconds(),
    );
    let mut both_refused = unusable.clone();
    both_refused.insert(
        relay_key("wss://paid.example"),
        OnboardingRelayRemovalReason::PaymentRequired,
    );
    let (one_kept, _, write) = setup.minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&two_paid_writes),
        &defaults,
        &both_refused,
        true,
    );
    assert_eq!(one_kept.mode, OnboardingRelayRepairMode::RemovalOnly);
    assert_eq!(removed(&one_kept), vec!["wss://paid.example"]);
    assert_eq!(write, vec!["wss://members.example"]);

    let spare_read = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://write.example".into(), "write".into()],
            vec!["r".into(), "wss://members.example".into(), "read".into()],
            vec!["r".into(), "wss://read.example".into(), "READ".into()],
        ],
        "",
        unix_now_seconds(),
    );
    let (cleanup, _, _) = setup.minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&spare_read),
        &defaults,
        &unusable,
        true,
    );
    assert_eq!(cleanup.mode, OnboardingRelayRepairMode::RemovalOnly);
    assert_eq!(removed(&cleanup), vec!["wss://members.example"]);
    assert_eq!(
        cleanup
            .after_tags
            .iter()
            .map(|t| &t.fields)
            .collect::<Vec<_>>(),
        vec![&spare_read.tags[0], &spare_read.tags[2]]
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_relay_repair_preserves_invalid_unknown_long_nip65_and_r_tag_inbox() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let setup = manager.account_setup();
    let defaults = vec!["wss://default.example".to_owned()];

    // 1. Unknown marker on kind 10002 with write-only relays: Additive, preserves unknown tag.
    let unknown_marker = signed(
        &keys,
        10002,
        vec![
            vec!["r".into(), "wss://ok.example".into(), "unsupported".into()],
            vec!["r".into(), "wss://write.example".into(), "write".into()],
        ],
        "opaque",
        unix_now_seconds() - 1,
    );
    let (repair, read, write) = setup.minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&unknown_marker),
        &defaults,
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::Additive);
    assert_eq!(repair.after_tags[0].fields, unknown_marker.tags[0]);
    assert_eq!(repair.after_tags[1].fields, unknown_marker.tags[1]);
    assert_eq!(
        repair.after_tags[2].fields,
        vec!["r", "wss://default.example", "read"]
    );
    assert_eq!(read, vec!["wss://default.example"]);
    assert_eq!(write, vec!["wss://write.example"]);

    // 2. Kind 10050 whose only tag is an invalid URL: Additive, preserves invalid tag.
    let invalid_inbox = signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "not a url".into()]],
        "",
        unix_now_seconds() - 1,
    );
    let (repair, read, _) = setup.minimal_relay_repair(
        OnboardingStep::InboxRelays,
        Some(&invalid_inbox),
        &defaults,
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::Additive);
    assert_eq!(repair.after_tags[0].fields, invalid_inbox.tags[0]);
    assert_eq!(
        repair.after_tags[1].fields,
        vec!["relay", "wss://default.example"]
    );
    assert_eq!(read, vec!["wss://default.example"]);

    // 3. Kind 10050 written with `r` tags instead of `relay` tags: copies allowed URLs into `relay`.
    let r_tag_inbox = signed(
        &keys,
        10050,
        vec![
            vec!["r".into(), "wss://inbox-a.example".into()],
            vec!["r".into(), "not a url".into()],
            vec!["r".into(), "wss://inbox-b.example".into(), "read".into()],
        ],
        "",
        unix_now_seconds() - 1,
    );
    let (repair, read, _) = setup.minimal_relay_repair(
        OnboardingStep::InboxRelays,
        Some(&r_tag_inbox),
        &defaults,
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::Additive);
    assert_eq!(repair.after_tags[..3].len(), 3);
    assert_eq!(
        repair.after_tags[3].fields,
        vec!["relay", "wss://inbox-a.example"]
    );
    assert_eq!(
        repair.after_tags[4].fields,
        vec!["relay", "wss://inbox-b.example"]
    );
    assert_eq!(read, vec!["wss://inbox-a.example", "wss://inbox-b.example"]);

    // 4. Kind 10002 with 20 read-only safe relays: Additive, and preview marked inconclusive.
    let long_nip65 = signed(
        &keys,
        10002,
        (0..20)
            .map(|n| vec!["r".into(), format!("wss://read{n}.example"), "read".into()])
            .collect(),
        "",
        unix_now_seconds() - 1,
    );
    let (repair, _, write) = setup.minimal_relay_repair(
        OnboardingStep::Relays,
        Some(&long_nip65),
        &defaults,
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::Additive);
    assert_eq!(repair.after_tags.len(), 21);
    assert_eq!(write, vec!["wss://default.example"]);

    let mut c = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(OnboardingStep::Relays, OnboardingStatus::NeedsInput, vec![]);
    c.records[OnboardingStep::Relays.index()] = Some(long_nip65);
    setup.save_onboarding(&mut c).unwrap();
    let proposed = setup
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    assert!(proposed.proposal.as_ref().unwrap().inconclusive);

    // 5. Kind 10050 with 17 allowed relays: still ManualReview.
    let long_inbox = signed(
        &keys,
        10050,
        (0..17)
            .map(|n| vec!["relay".into(), format!("wss://inbox{n}.example")])
            .collect(),
        "",
        unix_now_seconds() - 1,
    );
    let (repair, _, _) = setup.minimal_relay_repair(
        OnboardingStep::InboxRelays,
        Some(&long_inbox),
        &defaults,
        &BTreeMap::new(),
        false,
    );
    assert_eq!(repair.mode, OnboardingRelayRepairMode::ManualReview);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_preserves_proposal_as_inconclusive_when_one_source_fails() {
    use transport_nostr::DirectoryInspectionError;

    let (_dir, runtime, network, keys, id) = fixture().await;
    // Healthy check finds no kind 10050: NeedsInput [Missing], proposal is NOT inconclusive.
    let snapshot = inbox_step(
        &runtime,
        &network,
        &keys,
        &id,
        vec![
            vec!["r".into(), "wss://healthy.example".into()],
            vec!["r".into(), "wss://flaky.example".into()],
        ],
        None,
    )
    .await;
    assert_eq!(
        snapshot.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::NeedsInput
    );
    let setup = runtime.account_setup();
    let proposed = setup
        .propose_onboarding_relay_repair(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert!(!proposed.proposal.as_ref().unwrap().inconclusive);

    // During Save, one declared relay fails while authoritative sources still confirm absence.
    network.inspection_errors.lock().insert(
        "flaky.example".into(),
        DirectoryInspectionError::Unreachable,
    );
    let renewed = setup
        .approve_onboarding_repair(&id, proposed.revision)
        .await
        .unwrap();
    assert!(network.attempts.lock().is_empty(), "nothing signed yet");
    let kept = renewed
        .proposal
        .as_ref()
        .expect("proposal must be preserved on partial Save failure");
    assert!(kept.inconclusive);
    assert!(kept.revision > proposed.revision);
    assert_eq!(kept.revision, renewed.revision);
    let state = &renewed.steps[OnboardingStep::InboxRelays.index()];
    assert!(state.actions.contains(&OnboardingAction::ApproveRepair));
    assert!(state.actions.contains(&OnboardingAction::CancelRepair));
    assert!(state.findings.iter().any(|f| {
        f.issue == OnboardingIssue::Unreachable
            && f.context == OnboardingFindingContext::RepairApproval
            && f.endpoint.as_deref() == Some("wss://flaky.example")
    }));

    // Second explicit approval of the now-inconclusive proposal publishes.
    let approved = setup
        .approve_onboarding_repair(&id, kept.revision)
        .await
        .unwrap();
    assert_eq!(network.attempts.lock().len(), 1);
    assert_eq!(
        approved.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::Passed
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_step_reuses_discovery_eose_without_redialing() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let declaration = signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://index.example".into()]],
        "",
        unix_now_seconds(),
    );
    network.events.lock().push(declaration);
    let c = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    network.inspected_endpoints.lock().clear();
    let (status, findings, _) = runtime
        .accounts()
        .account_setup()
        .check_onboarding_step(&c, OnboardingStep::Relays)
        .await;
    assert_eq!(status, OnboardingStatus::Passed);
    assert!(findings.iter().any(|f| {
        f.issue == OnboardingIssue::InspectionCompleted
            && f.context == OnboardingFindingContext::DeclaredRoute
            && f.endpoint.as_deref() == Some("wss://index.example")
    }));
    let index_dials = network
        .inspected_endpoints
        .lock()
        .iter()
        .filter(|ep| ep.contains("index.example"))
        .count();
    assert_eq!(
        index_dials, 1,
        "declared relay that answered EOSE in discovery must not be redialed"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_lookup_preserves_newer_checkpointed_relay_list() {
    use transport_nostr::DirectoryInspectionError;

    let (_dir, runtime, network, keys, id) = fixture().await;
    let older = signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://older.example".into()]],
        "",
        unix_now_seconds() - 60,
    );
    let newer = signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://index.example".into()]],
        "",
        unix_now_seconds() - 10,
    );
    let mut c = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    c.set(OnboardingStep::Profile, OnboardingStatus::Passed, vec![]);
    c.set(OnboardingStep::Follows, OnboardingStatus::Passed, vec![]);
    c.records[OnboardingStep::Relays.index()] = Some(newer.clone());
    runtime
        .accounts()
        .account_setup()
        .save_onboarding(&mut c)
        .unwrap();

    // Source holding `newer` fails; indexer only holds `older`.
    network.public_indexer_events.lock().push(older);
    network.inspection_errors.lock().insert(
        "index.example".into(),
        DirectoryInspectionError::Unreachable,
    );
    let _ = runtime.account_setup().run_onboarding(&id).await.unwrap();
    let after = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_eq!(
        after.records[OnboardingStep::Relays.index()]
            .as_ref()
            .map(|e| &e.id),
        Some(&newer.id),
        "incomplete lookup must not overwrite newer checkpointed relay list with an older copy"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_relay_list_lookup_failure_retries_once_and_preserves_partial_records() {
    use transport_nostr::DirectoryInspectionError;

    let (_dir, runtime, network, keys, id) = fixture().await;
    // Settle earlier steps first so the scripted failure targets kind-10050 itself.
    let _ = inbox_step(
        &runtime,
        &network,
        &keys,
        &id,
        vec![vec!["r".into(), "wss://index.example".into()]],
        None,
    )
    .await;
    // 1. Transient failure on first attempt succeeds on the 500ms retry -> clean Missing.
    network.inspected_endpoints.lock().clear();
    network.scripted_inspection_errors.lock().insert(
        "index.example".into(),
        vec![Some(DirectoryInspectionError::Unreachable), None],
    );
    let snapshot = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        network
            .inspected_endpoints
            .lock()
            .iter()
            .filter(|endpoint| endpoint.contains("index.example"))
            .count(),
        2,
        "kind-10050 transient failure must retry once on the same relay"
    );
    let state = &snapshot.steps[OnboardingStep::InboxRelays.index()];
    assert_eq!(state.status, OnboardingStatus::NeedsInput);
    assert!(
        state
            .findings
            .iter()
            .all(|f| f.issue == OnboardingIssue::Missing),
        "{:?}",
        state.findings
    );

    // 2. Persistent `RateLimited` maps to `OnboardingIssue::RateLimited`, and
    //    `Partial { records, cause }` preserves verified records returned before failure.
    let inbox_event = signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://healthy.example".into()]],
        "",
        unix_now_seconds(),
    );
    network.inspection_errors.lock().insert(
        "index.example".into(),
        DirectoryInspectionError::Partial {
            records: vec![DirectoryRelayEventRecord {
                endpoints: vec![TransportEndpoint("wss://index.example".into())],
                event: inbox_event.clone(),
            }],
            cause: Box::new(DirectoryInspectionError::RateLimited),
        },
    );
    let retried = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    let state = &retried.steps[OnboardingStep::InboxRelays.index()];
    assert_eq!(state.status, OnboardingStatus::Passed);
    assert!(state.findings.iter().any(|f| {
        f.issue == OnboardingIssue::RateLimited
            && f.context == OnboardingFindingContext::RecordDiscovery
            && f.endpoint.as_deref() == Some("wss://index.example")
    }));
    let checkpoint = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert_eq!(
        checkpoint.records[OnboardingStep::InboxRelays.index()]
            .as_ref()
            .map(|e| &e.id),
        Some(&inbox_event.id)
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn definitive_repair_refusal_surfaces_findings_and_offers_escape_hatch() {
    use cgka_traits::{
        TransportEndpointFailure, TransportEndpointFailureKind as Kind,
        TransportEndpointRejectionCategory as Cat,
    };

    let (_dir, runtime, network, _keys, id) = fixture().await;
    missing_relays(&runtime, &id).await;
    let setup = runtime.account_setup();
    let proposed = setup
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();

    // Every targeted relay definitively refuses (blocked + rate-limited).
    network.publish_failures.lock().insert(
        "index.example".into(),
        TransportEndpointFailure {
            endpoint: TransportEndpoint("wss://index.example".into()),
            reason: "relay rejected event (blocked)".into(),
            kind: Kind::TerminalRejected,
            rejection_category: Some(Cat::Blocked),
            size_class: None,
            required_pow_difficulty: None,
            pre_send: false,
        },
    );
    network.publish_failures.lock().insert(
        "default.example".into(),
        TransportEndpointFailure {
            endpoint: TransportEndpoint("wss://default.example".into()),
            reason: "relay rejected event (rate-limited)".into(),
            kind: Kind::RetryableUnavailable,
            rejection_category: Some(Cat::RateLimited),
            size_class: None,
            required_pow_difficulty: None,
            pre_send: false,
        },
    );
    let refused = setup
        .approve_onboarding_repair(&id, proposed.revision)
        .await
        .unwrap();
    let state = &refused.steps[OnboardingStep::Relays.index()];
    assert_eq!(state.status, OnboardingStatus::RetryableFailure);
    assert!(state.actions.contains(&OnboardingAction::Retry));
    assert!(state.actions.contains(&OnboardingAction::CancelRepair));
    assert!(state.actions.contains(&OnboardingAction::EditRelays));
    assert!(state.findings.iter().any(|f| {
        f.issue == OnboardingIssue::AccessRestricted
            && f.context == OnboardingFindingContext::RepairPublication
            && f.endpoint.as_deref() == Some("wss://index.example")
    }));
    assert!(state.findings.iter().any(|f| {
        f.issue == OnboardingIssue::RateLimited
            && f.context == OnboardingFindingContext::RepairPublication
            && f.endpoint.as_deref() == Some("wss://default.example")
    }));

    // Direct EditRelays from the definitively refused repair clears approval
    // without signing until the user approves the replacement proposal.
    let edited = setup
        .propose_onboarding_relays(
            &id,
            OnboardingStep::Relays,
            Some((
                vec!["wss://writable.example".into()],
                vec!["wss://writable.example".into()],
            )),
        )
        .await
        .unwrap();
    assert_eq!(network.attempts.lock().len(), 1);
    assert!(edited.proposal.is_some());
    assert!(
        edited.steps[OnboardingStep::Relays.index()]
            .actions
            .contains(&OnboardingAction::ApproveRepair)
    );

    // An ambiguous timeout keeps `repair_may_have_published = Some(true)` and
    // never offers CancelRepair or EditRelays, even if a later retry gets
    // definitive rejections.
    network.publish_failures.lock().clear();
    network.publish_failures.lock().insert(
        "index.example".into(),
        TransportEndpointFailure {
            endpoint: TransportEndpoint("wss://index.example".into()),
            reason: "send event timed out".into(),
            kind: Kind::PossiblyExposed,
            rejection_category: None,
            size_class: None,
            required_pow_difficulty: None,
            pre_send: false,
        },
    );
    network.publish_failures.lock().insert(
        "writable.example".into(),
        TransportEndpointFailure {
            endpoint: TransportEndpoint("wss://writable.example".into()),
            reason: "send event timed out".into(),
            kind: Kind::PossiblyExposed,
            rejection_category: None,
            size_class: None,
            required_pow_difficulty: None,
            pre_send: false,
        },
    );
    let timed_out = setup
        .approve_onboarding_repair(&id, edited.revision)
        .await
        .unwrap();
    let state = &timed_out.steps[OnboardingStep::Relays.index()];
    assert_eq!(state.status, OnboardingStatus::RetryableFailure);
    assert!(!state.actions.contains(&OnboardingAction::CancelRepair));
    assert!(!state.actions.contains(&OnboardingAction::EditRelays));
    assert!(state.findings.iter().any(|f| {
        f.issue == OnboardingIssue::TimedOut
            && f.context == OnboardingFindingContext::RepairPublication
            && f.endpoint.as_deref() == Some("wss://writable.example")
    }));
    assert!(setup.cancel_onboarding_repair(&id).await.is_err());

    // Even if a later retry gets all-definitive rejections, prior possible exposure sticks.
    for target in ["index.example", "writable.example"] {
        network.publish_failures.lock().insert(
            target.into(),
            TransportEndpointFailure {
                endpoint: TransportEndpoint(format!("wss://{target}")),
                reason: "relay rejected event (blocked)".into(),
                kind: Kind::TerminalRejected,
                rejection_category: Some(Cat::Blocked),
                size_class: None,
                required_pow_difficulty: None,
                pre_send: false,
            },
        );
    }
    let retried = setup
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let state = &retried.steps[OnboardingStep::Relays.index()];
    assert!(!state.actions.contains(&OnboardingAction::CancelRepair));
    assert!(!state.actions.contains(&OnboardingAction::EditRelays));
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_refused_key_package_surfaces_findings_and_recovers_after_relay_edit() {
    use cgka_traits::{
        TransportEndpointFailure, TransportEndpointFailureKind as Kind,
        TransportEndpointRejectionCategory as Cat,
    };

    let (_dir, runtime, network, keys, id) = fixture().await;
    let now = unix_now_seconds();
    *network.events.lock() = vec![
        signed(&keys, 0, vec![], r#"{"name":"Alice"}"#, now),
        signed(&keys, 3, vec![], "", now),
        signed(
            &keys,
            10002,
            vec![vec!["r".into(), "wss://readonly.example".into()]],
            "",
            now,
        ),
        signed(
            &keys,
            10050,
            vec![vec!["relay".into(), "wss://index.example".into()]],
            "",
            now,
        ),
    ];
    network.publish_failures.lock().insert(
        "readonly.example".into(),
        TransportEndpointFailure {
            endpoint: TransportEndpoint("wss://readonly.example".into()),
            reason: "relay rejected event (blocked)".into(),
            kind: Kind::TerminalRejected,
            rejection_category: Some(Cat::Blocked),
            size_class: None,
            required_pow_difficulty: None,
            pre_send: false,
        },
    );

    let setup = runtime.account_setup();
    let noticed = setup.run_onboarding(&id).await.unwrap();
    assert_eq!(
        noticed.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        noticed.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput
    );

    // Acknowledge single-device notice -> initial KeyPackage publish hits the refusing write relay.
    let refused = setup
        .acknowledge_onboarding_single_device(&id, noticed.revision)
        .await
        .unwrap();
    assert!(!refused.ready);
    let kp_state = &refused.steps[OnboardingStep::KeyPackage.index()];
    assert_eq!(kp_state.status, OnboardingStatus::RetryableFailure);
    assert!(kp_state.actions.contains(&OnboardingAction::EditRelays));
    let refusal = kp_state
        .findings
        .iter()
        .find(|f| {
            f.issue == OnboardingIssue::AccessRestricted
                && f.endpoint.as_deref() == Some("wss://readonly.example")
        })
        .expect("typed per-relay refusal finding on KeyPackage");
    assert_eq!(refusal.context, OnboardingFindingContext::DeclaredRoute);
    assert_eq!(refusal.purpose, OnboardingCheckPurpose::EventPublication);
    assert_eq!(
        refusal.declared_capability,
        OnboardingRelayCapability::ReadAndWrite
    );
    assert!(refusal.actions.contains(&OnboardingAction::EditRelays));
    assert!(
        refused.steps[OnboardingStep::Relays.index()]
            .actions
            .contains(&OnboardingAction::EditRelays)
    );
    let (first_kp_event_id, primary_slot) = {
        let attempts = network.attempts.lock();
        let first = attempts
            .iter()
            .find(|event| event.kind == 30443)
            .expect("initial KeyPackage attempt recorded");
        (first.id.clone(), d_tag(&first.tags))
    };

    // User edits their NIP-65 write relays to a writable relay and approves.
    let proposed = setup
        .propose_onboarding_relays(
            &id,
            OnboardingStep::Relays,
            Some((
                vec!["wss://writable.example".into()],
                vec!["wss://writable.example".into()],
            )),
        )
        .await
        .unwrap();
    assert_eq!(
        proposed.proposal.as_ref().unwrap().step,
        OnboardingStep::Relays
    );
    let after_edit = setup
        .approve_onboarding_repair(&id, proposed.revision)
        .await
        .unwrap();
    assert_eq!(
        after_edit.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        after_edit.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput
    );

    // Re-acknowledge single-device notice -> retries the EXACT durable signed KeyPackage on the new write relay.
    let ready = setup
        .acknowledge_onboarding_single_device(&id, after_edit.revision)
        .await
        .unwrap();
    assert!(ready.ready);
    let kp_attempts: Vec<_> = network
        .attempts
        .lock()
        .iter()
        // The primary slot's; the post-quantum slot has KeyPackages of its own.
        .filter(|event| event.kind == 30443 && d_tag(&event.tags) == primary_slot)
        .cloned()
        .collect();
    assert!(kp_attempts.len() >= 2);
    assert!(
        kp_attempts
            .iter()
            .all(|event| event.id == first_kp_event_id),
        "recovery after write-relay edit must reuse the exact durable signed KeyPackage"
    );
    assert!(
        network
            .events
            .lock()
            .iter()
            .any(|event| event.id == first_kp_event_id),
        "KeyPackage event must be accepted on the edited writable relay"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_repair_publish_stays_exposed_even_if_retry_is_blocked() {
    use cgka_traits::{
        TransportEndpointFailure, TransportEndpointFailureKind as Kind,
        TransportEndpointRejectionCategory as Cat,
    };

    let (dir, runtime, network, keys, id) = fixture().await;
    let relays = signed(
        &keys,
        10002,
        vec![vec![
            "r".into(),
            "wss://read-only.example".into(),
            "read".into(),
        ]],
        "",
        unix_now_seconds() - 10,
    );
    *network.events.lock() = vec![
        signed(
            &keys,
            0,
            Vec::new(),
            r#"{"name":"alice"}"#,
            unix_now_seconds() - 10,
        ),
        signed(&keys, 3, Vec::new(), "", unix_now_seconds() - 10),
        relays,
    ];

    let paused = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        paused.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::NeedsInput
    );
    let proposed = runtime
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    let hold = runtime
        .accounts()
        .account_setup()
        .install_onboarding_publication_hold();
    let approve_runtime = runtime.clone();
    let approve_id = id.clone();
    let approve_rev = proposed.revision;
    let approve_task = tokio::spawn(async move {
        approve_runtime
            .account_setup()
            .approve_onboarding_repair(&approve_id, approve_rev)
            .await
    });
    hold.entered.notified().await;
    // Crash/interrupt before the publish settles: `repair_may_have_published`
    // is already persisted as `Some(true)` before the send begins.
    approve_task.abort();
    let _ = approve_task.await;
    runtime.shutdown_and_close().await.unwrap();

    // Restart: every target now definitively blocks the retry.
    network.publish_failures.lock().insert(
        "wss://".into(),
        TransportEndpointFailure {
            endpoint: TransportEndpoint("wss://blocked.example".into()),
            kind: Kind::TerminalRejected,
            rejection_category: Some(Cat::Blocked),
            reason: "blocked: no".into(),
            size_class: None,
            required_pow_difficulty: None,
            pre_send: false,
        },
    );
    let runtime = super::tests::runtime(dir.path(), network.clone());
    let resumed = runtime.account_setup().run_onboarding(&id).await.unwrap();
    let step = &resumed.steps[OnboardingStep::Relays.index()];
    assert_eq!(step.status, OnboardingStatus::RetryableFailure);
    assert!(step.actions.contains(&OnboardingAction::Retry));
    assert!(
        !step.actions.contains(&OnboardingAction::CancelRepair),
        "interrupted prior publish must stay conservative and block CancelRepair"
    );
    assert!(!step.actions.contains(&OnboardingAction::EditRelays));
    assert!(
        runtime
            .account_setup()
            .cancel_onboarding_repair(&id)
            .await
            .is_err()
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_does_not_combine_partial_basis_with_empty_authoritative_eose() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    // Declare `partial.example` as write-only so it is included in approval's
    // `onboarding_sources` while the declaration still needs a read relay.
    let basis = signed(
        &keys,
        10002,
        vec![vec![
            "r".into(),
            "wss://partial.example".into(),
            "write".into(),
        ]],
        "",
        unix_now_seconds() - 10,
    );
    *network.events.lock() = vec![
        signed(
            &keys,
            0,
            Vec::new(),
            r#"{"name":"alice"}"#,
            unix_now_seconds() - 10,
        ),
        signed(&keys, 3, Vec::new(), "", unix_now_seconds() - 10),
        basis.clone(),
    ];
    let setup = runtime.account_setup();
    let paused = setup.run_onboarding(&id).await.unwrap();
    assert_eq!(
        paused.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::NeedsInput
    );
    let proposed = setup
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    assert!(!proposed.proposal.as_ref().unwrap().inconclusive);

    // 1. Cross-source split: `index.example` completes EOSE with NO events,
    //    while `partial.example` returns `basis` before failing. Neither
    //    completed authoritative source corroborated `basis`, so approval must
    //    neither renew nor publish.
    network.events.lock().clear();
    network.inspection_errors.lock().insert(
        "partial.example".into(),
        transport_nostr::DirectoryInspectionError::partial(
            vec![DirectoryRelayEventRecord {
                endpoints: vec![TransportEndpoint("wss://partial.example".into())],
                event: basis.clone(),
            }],
            transport_nostr::DirectoryInspectionError::Unreachable,
        ),
    );
    let after = setup
        .approve_onboarding_repair(&id, proposed.revision)
        .await
        .unwrap();
    let step = &after.steps[OnboardingStep::Relays.index()];
    assert_eq!(step.status, OnboardingStatus::RetryableFailure);
    assert!(
        step.findings.iter().any(|f| {
            f.endpoint.as_deref() == Some("wss://partial.example")
                && f.issue == OnboardingIssue::Unreachable
        }),
        "approval must actually query partial.example: {:?}",
        step.findings
    );
    assert!(
        after.proposal.is_none(),
        "empty authoritative EOSE + partial basis must not renew the proposal"
    );
    assert!(network.attempts.lock().is_empty());

    // 2. Within-relay retry split: `partial.example` returns `basis` before
    //    `RateLimited`, then answers an empty EOSE on retry (so every source
    //    completes empty). The failed attempt's partial record must not pass as
    //    completed corroboration on either the complete or inconclusive path.
    network.inspection_errors.lock().clear();
    network.events.lock().push(basis.clone());
    let checked = setup
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    assert_eq!(
        checked.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::NeedsInput
    );
    let re_proposed = setup
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    network.events.lock().clear();
    network.inspected_endpoints.lock().clear();
    network.scripted_inspection_errors.lock().insert(
        "partial.example".into(),
        vec![
            Some(transport_nostr::DirectoryInspectionError::partial(
                vec![DirectoryRelayEventRecord {
                    endpoints: vec![TransportEndpoint("wss://partial.example".into())],
                    event: basis.clone(),
                }],
                transport_nostr::DirectoryInspectionError::RateLimited,
            )),
            None,
        ],
    );
    let after_retry = setup
        .approve_onboarding_repair(&id, re_proposed.revision)
        .await
        .unwrap();
    assert_eq!(
        network
            .inspected_endpoints
            .lock()
            .iter()
            .filter(|endpoint| endpoint.contains("partial.example"))
            .count(),
        2,
        "partial.example must be inspected twice (initial partial + empty EOSE retry)"
    );
    let retry_step = &after_retry.steps[OnboardingStep::Relays.index()];
    assert_eq!(retry_step.status, OnboardingStatus::RetryableFailure);
    assert!(
        retry_step
            .findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::DiscoveryIncomplete),
        "retained partial basis without completed corroboration must report DiscoveryIncomplete (not RecordChanged): {:?}",
        retry_step.findings
    );
    assert!(
        after_retry.proposal.is_none(),
        "partial first attempt + empty EOSE retry must not satisfy approval"
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_signed_checking_repair_stays_exposed_on_blocked_retry() {
    use cgka_traits::{
        TransportEndpointFailure, TransportEndpointFailureKind as Kind,
        TransportEndpointRejectionCategory as Cat,
    };

    let (dir, runtime, network, keys, id) = fixture().await;
    let relays = signed(
        &keys,
        10002,
        vec![vec![
            "r".into(),
            "wss://read-only.example".into(),
            "read".into(),
        ]],
        "",
        unix_now_seconds() - 10,
    );
    *network.events.lock() = vec![
        signed(
            &keys,
            0,
            Vec::new(),
            r#"{"name":"alice"}"#,
            unix_now_seconds() - 10,
        ),
        signed(&keys, 3, Vec::new(), "", unix_now_seconds() - 10),
        relays,
    ];

    let paused = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        paused.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::NeedsInput
    );
    let _proposed = runtime
        .account_setup()
        .propose_onboarding_relay_repair(&id, OnboardingStep::Relays)
        .await
        .unwrap();

    // Simulate a legacy pre-upgrade checkpoint saved after signing and before
    // publish settled: `approved = true`, `signed_repair = Some(...)`,
    // `status = Checking`, and `repair_may_have_published = None` (absent field).
    {
        let manager = runtime.accounts();
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        let signed_repair = signed(
            &keys,
            10002,
            vec![
                vec!["r".into(), "wss://read-only.example".into(), "read".into()],
                vec!["r".into(), "wss://default.example".into(), "write".into()],
            ],
            "",
            unix_now_seconds(),
        );
        c.approved = true;
        c.signed_repair = Some(signed_repair);
        c.repair_may_have_published = None;
        c.set(
            OnboardingStep::Relays,
            OnboardingStatus::Checking,
            Vec::new(),
        );
        manager.account_setup().save_onboarding(&mut c).unwrap();
    }
    runtime.shutdown_and_close().await.unwrap();

    // Restart on the upgraded build while every target definitively blocks writes.
    network.publish_failures.lock().insert(
        "wss://".into(),
        TransportEndpointFailure {
            endpoint: TransportEndpoint("wss://blocked.example".into()),
            kind: Kind::TerminalRejected,
            rejection_category: Some(Cat::Blocked),
            reason: "blocked: no".into(),
            size_class: None,
            required_pow_difficulty: None,
            pre_send: false,
        },
    );
    let runtime = super::tests::runtime(dir.path(), network.clone());
    let resumed = runtime.account_setup().run_onboarding(&id).await.unwrap();
    let step = &resumed.steps[OnboardingStep::Relays.index()];
    assert_eq!(step.status, OnboardingStatus::RetryableFailure);
    assert!(step.actions.contains(&OnboardingAction::Retry));
    assert!(
        !step.actions.contains(&OnboardingAction::CancelRepair),
        "legacy signed Checking checkpoint must stay conservatively exposed"
    );
    assert!(!step.actions.contains(&OnboardingAction::EditRelays));
    assert!(
        runtime
            .account_setup()
            .cancel_onboarding_repair(&id)
            .await
            .is_err()
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pass_device_notice_when_none_found_passes_only_complete_empty_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let now = unix_now_seconds();
    *network.events.lock() = vec![
        signed(&keys, 0, vec![], "{}", now),
        signed(&keys, 3, vec![], "", now),
        signed(
            &keys,
            10002,
            vec![vec!["r".into(), "wss://default.example".into()]],
            "",
            now,
        ),
        signed(
            &keys,
            10050,
            vec![vec!["relay".into(), "wss://default.example".into()]],
            "",
            now,
        ),
    ];
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                pass_device_notice_when_none_found: true,
                ..options()
            },
        )
        .await
        .unwrap();

    // Complete empty discovery passes SingleDevice and reaches ready in one run_onboarding call.
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert!(snapshot.ready);
    let device_step = &snapshot.steps[OnboardingStep::SingleDevice.index()];
    assert_eq!(device_step.status, OnboardingStatus::Passed);
    let notice = snapshot
        .single_device_notice
        .as_ref()
        .expect("single_device_notice stays populated");
    assert_eq!(notice.discovery, OnboardingDeviceDiscovery::NoneFound);
    assert!(notice.discovery_complete);
    assert_eq!(notice.acknowledged_at, None);

    // Incomplete discovery, malformed packages (with or without d tag), and foreign slots still pause.
    let manager = runtime.accounts();
    let mut c = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    network.fail_reads.store(true, Ordering::SeqCst);
    manager
        .account_setup()
        .check_onboarding_single_device(&mut c)
        .await
        .unwrap();
    assert_eq!(
        c.snapshot.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert_eq!(
        c.snapshot.single_device_notice.as_ref().unwrap().discovery,
        OnboardingDeviceDiscovery::Unknown
    );
    network.fail_reads.store(false, Ordering::SeqCst);

    // Malformed kind-30443 without a `d` tag: findings non-empty -> Unknown -> NeedsInput.
    network
        .events
        .lock()
        .push(signed(&keys, 30443, vec![], "missing-d", now));
    manager
        .account_setup()
        .check_onboarding_single_device(&mut c)
        .await
        .unwrap();
    assert_eq!(
        c.snapshot.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert_eq!(
        c.snapshot.single_device_notice.as_ref().unwrap().discovery,
        OnboardingDeviceDiscovery::Unknown
    );
    network.events.lock().pop();

    // Foreign installation slot -> OtherInstallationPossible -> NeedsInput.
    network.events.lock().push(signed(
        &keys,
        30443,
        vec![vec!["d".into(), "other-device".into()]],
        "malformed",
        now,
    ));
    manager
        .account_setup()
        .check_onboarding_single_device(&mut c)
        .await
        .unwrap();
    assert_eq!(
        c.snapshot.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert_eq!(
        c.snapshot.single_device_notice.as_ref().unwrap().discovery,
        OnboardingDeviceDiscovery::OtherInstallationPossible
    );

    // set_onboarding_discovery_relays preserves both opt-in flags.
    let updated = runtime
        .account_setup()
        .set_onboarding_discovery_relays(&id, vec!["wss://custom-discovery.example".into()])
        .await
        .unwrap();
    let _ = updated;
    let reloaded = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(reloaded.options.pass_device_notice_when_none_found);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_create_missing_inbox_list_publishes_once_and_advances_smoothly() {
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let now = unix_now_seconds();
    *network.events.lock() = vec![
        signed(&keys, 0, vec![], "{}", now),
        signed(&keys, 3, vec![], "", now),
        signed(
            &keys,
            10002,
            vec![vec!["r".into(), "wss://declared.example".into()]],
            "",
            now,
        ),
    ];
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                default_relays: vec!["wss://default.example".into()],
                discovery_relays: vec!["wss://index.example".into()],
                inbox_relays: vec![
                    "wss://inbox-primary.example".into(),
                    "wss://inbox-secondary.example".into(),
                ],
                create_missing_inbox_list: true,
                pass_device_notice_when_none_found: true,
            },
        )
        .await
        .unwrap();

    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert!(snapshot.ready);
    assert_eq!(
        snapshot.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        snapshot.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::Passed
    );
    let created = snapshot
        .created_inbox_list
        .as_ref()
        .expect("created_inbox_list reported on snapshot");
    assert_eq!(created.relays, vec!["wss://inbox-primary.example"]);

    // Exactly one kind-10050 event published, carrying only the first allowed inbox default.
    let inbox_attempts: Vec<_> = network
        .attempts
        .lock()
        .iter()
        .filter(|event| event.kind == 10050)
        .cloned()
        .collect();
    assert_eq!(inbox_attempts.len(), 1);
    assert_eq!(inbox_attempts[0].id, created.event_id);
    assert_eq!(inbox_attempts[0].created_at, created.published_at);
    assert_eq!(
        inbox_attempts[0].tags,
        vec![vec![
            "relay".to_string(),
            "wss://inbox-primary.example".to_string()
        ]]
    );

    // Every publish target was checked during complete discovery; secondary/unchecked relays and public indexers were not published to.
    let inspected: HashSet<String> = network
        .inspected_endpoints
        .lock()
        .iter()
        .map(|e| relay_key(e))
        .collect();
    assert!(inspected.contains(&relay_key("wss://inbox-primary.example")));
    let inbox_target_idx = network
        .attempts
        .lock()
        .iter()
        .position(|e| e.kind == 10050)
        .unwrap();
    let targets = network.published_endpoints.lock()[inbox_target_idx].clone();
    assert!(!targets.is_empty());
    for target in &targets {
        assert!(
            inspected.contains(&relay_key(target)),
            "published to unchecked target {target}"
        );
        assert!(
            !target.contains("inbox-secondary.example"),
            "must not publish to unchecked fallback {target}"
        );
    }
    assert!(
        targets
            .iter()
            .any(|t| relay_key(t) == relay_key("wss://inbox-primary.example"))
    );

    // Directory cache was updated immediately with the created inbox list.
    assert_eq!(
        runtime.account_inbox_relays(&id).unwrap(),
        vec!["wss://inbox-primary.example"]
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_create_missing_inbox_list_respects_existing_incomplete_and_future_records() {
    let now = unix_now_seconds();
    let base_events = |keys: &nostr::prelude::Keys| {
        vec![
            signed(keys, 0, vec![], "{}", now),
            signed(keys, 3, vec![], "", now),
            signed(
                keys,
                10002,
                vec![vec!["r".into(), "wss://declared.example".into()]],
                "",
                now,
            ),
        ]
    };

    // 1. Existing kind-10050 sitting ONLY on the recommended inbox relay is discovered and never overwritten.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = base_events(&keys);
        network.endpoint_events.lock().insert(
            "inbox-primary.example".into(),
            vec![signed(
                &keys,
                10050,
                vec![vec!["relay".into(), "wss://existing-inbox.example".into()]],
                "",
                now,
            )],
        );
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    default_relays: vec!["wss://default.example".into()],
                    discovery_relays: vec!["wss://index.example".into()],
                    inbox_relays: vec!["wss://inbox-primary.example".into()],
                    create_missing_inbox_list: true,
                    pass_device_notice_when_none_found: false,
                },
            )
            .await
            .unwrap();
        let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            snapshot.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::Passed
        );
        assert_eq!(snapshot.created_inbox_list, None);
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }

    // 2. Existing kind-10050 with no usable route (empty tags) pauses at NeedsInput and publishes nothing.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let mut events = base_events(&keys);
        events.push(signed(&keys, 10050, vec![], "", now));
        *network.events.lock() = events;
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            snapshot.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::NeedsInput
        );
        assert_eq!(snapshot.created_inbox_list, None);
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }

    // 3. Future-dated kind-10050 pauses at RetryableFailure and publishes nothing.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let mut events = base_events(&keys);
        events.push(signed(
            &keys,
            10050,
            vec![vec!["relay".into(), "wss://future.example".into()]],
            "",
            now + FUTURE_CLOCK_SKEW + 120,
        ));
        *network.events.lock() = events;
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            snapshot.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::RetryableFailure
        );
        assert_eq!(snapshot.created_inbox_list, None);
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }

    // 4. Recommended inbox relay fails during discovery -> incomplete -> never auto-creates.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = base_events(&keys);
        network.inspection_errors.lock().insert(
            "inbox-primary.example".into(),
            transport_nostr::DirectoryInspectionError::TimedOut,
        );
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    default_relays: vec!["wss://default.example".into()],
                    discovery_relays: vec!["wss://index.example".into()],
                    inbox_relays: vec!["wss://inbox-primary.example".into()],
                    create_missing_inbox_list: true,
                    pass_device_notice_when_none_found: false,
                },
            )
            .await
            .unwrap();
        let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            snapshot.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::RetryableFailure
        );
        assert_eq!(snapshot.created_inbox_list, None);
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_create_missing_inbox_list_rechecks_after_delayed_external_signer_and_keeps_signed_bytes_on_retry()
 {
    let now = unix_now_seconds();

    // Part A: Delayed external signer — a signed kind-10050 appears while waiting for signature.
    // Freshness check before send detects it and aborts auto-creation without publishing.
    {
        #[derive(Clone)]
        struct DelayedSigner {
            keys: nostr::prelude::Keys,
            started: Arc<Notify>,
            release: Arc<Notify>,
        }
        impl std::fmt::Debug for DelayedSigner {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("DelayedSigner").finish_non_exhaustive()
            }
        }
        impl transport_nostr_peeler::MarmotNostrSigner for DelayedSigner {
            fn get_public_key(
                &self,
            ) -> transport_nostr_peeler::SignerFuture<
                '_,
                Result<nostr::prelude::PublicKey, transport_nostr_peeler::MarmotSignerError>,
            > {
                transport_nostr_peeler::MarmotNostrSigner::get_public_key(&self.keys)
            }
            fn sign_event(
                &self,
                unsigned: nostr::prelude::UnsignedEvent,
            ) -> transport_nostr_peeler::SignerFuture<
                '_,
                Result<nostr::prelude::Event, transport_nostr_peeler::MarmotSignerError>,
            > {
                let keys = self.keys.clone();
                let started = self.started.clone();
                let release = self.release.clone();
                Box::pin(async move {
                    started.notify_one();
                    release.notified().await;
                    transport_nostr_peeler::MarmotNostrSigner::sign_event(&keys, unsigned).await
                })
            }
            fn nip04_encrypt<'a>(
                &'a self,
                public_key: &'a nostr::prelude::PublicKey,
                content: &'a str,
            ) -> transport_nostr_peeler::SignerFuture<
                'a,
                Result<String, transport_nostr_peeler::MarmotSignerError>,
            > {
                transport_nostr_peeler::MarmotNostrSigner::nip04_encrypt(
                    &self.keys, public_key, content,
                )
            }
            fn nip04_decrypt<'a>(
                &'a self,
                public_key: &'a nostr::prelude::PublicKey,
                payload: &'a str,
            ) -> transport_nostr_peeler::SignerFuture<
                'a,
                Result<String, transport_nostr_peeler::MarmotSignerError>,
            > {
                transport_nostr_peeler::MarmotNostrSigner::nip04_decrypt(
                    &self.keys, public_key, payload,
                )
            }
            fn nip44_encrypt<'a>(
                &'a self,
                public_key: &'a nostr::prelude::PublicKey,
                content: &'a str,
            ) -> transport_nostr_peeler::SignerFuture<
                'a,
                Result<String, transport_nostr_peeler::MarmotSignerError>,
            > {
                transport_nostr_peeler::MarmotNostrSigner::nip44_encrypt(
                    &self.keys, public_key, content,
                )
            }
            fn nip44_decrypt<'a>(
                &'a self,
                public_key: &'a nostr::prelude::PublicKey,
                payload: &'a str,
            ) -> transport_nostr_peeler::SignerFuture<
                'a,
                Result<String, transport_nostr_peeler::MarmotSignerError>,
            > {
                transport_nostr_peeler::MarmotNostrSigner::nip44_decrypt(
                    &self.keys, public_key, payload,
                )
            }
        }
        impl cgka_engine::account_identity_proof::AccountIdentityProofSigner for DelayedSigner {
            fn sign_account_identity_proof(
                &self,
                request: &cgka_engine::account_identity_proof::AccountIdentityProofRequest,
            ) -> Result<[u8; 64], String> {
                let event = request
                    .proof_event()
                    .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
                request.signature_from_signed_event(event)
            }
        }
        impl cgka_engine::account_identity_proof::AccountIdentityProofV3ClassicalSigner for DelayedSigner {
            fn sign_account_identity_proof_v3(
                &self,
                request: &cgka_engine::account_identity_proof::AccountIdentityProofV3Request,
            ) -> Result<[u8; 64], String> {
                let event = request
                    .proof_event()
                    .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
                request.signature_from_signed_event(event)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = vec![
            signed(&keys, 0, vec![], "{}", now),
            signed(&keys, 3, vec![], "", now),
            signed(
                &keys,
                10002,
                vec![vec!["r".into(), "wss://declared.example".into()]],
                "",
                now,
            ),
        ];
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        runtime
            .account_setup()
            .begin_external_signer_onboarding(
                id.clone(),
                DelayedSigner {
                    keys: keys.clone(),
                    started: started.clone(),
                    release: release.clone(),
                },
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        let run_rt = runtime.clone();
        let run_id = id.clone();
        let mut task =
            tokio::spawn(async move { run_rt.account_setup().run_onboarding(&run_id).await });
        // Wait for the signer however long onboarding's lookups take on a
        // loaded machine, but fail at once if the run ends without it (mdk#3991).
        tokio::select! {
            () = started.notified() => {}
            result = &mut task => {
                panic!("onboarding returned before calling the external signer: {result:?}")
            }
        }
        // Another device publishes an inbox list while signing is in flight.
        let concurrent = signed(
            &keys,
            10050,
            vec![vec![
                "relay".into(),
                "wss://concurrent-inbox.example".into(),
            ]],
            "",
            now,
        );
        network.events.lock().push(concurrent.clone());
        release.notify_one();
        let snapshot = task.await.unwrap().unwrap();
        assert_eq!(
            snapshot.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::Passed
        );
        assert_eq!(snapshot.created_inbox_list, None);
        assert!(
            network.attempts.lock().is_empty(),
            "existing 10050 found on pre-send freshness check must not be overwritten"
        );
        assert_eq!(
            runtime.account_inbox_relays(&id).unwrap(),
            vec!["wss://concurrent-inbox.example"]
        );
        runtime.shutdown_and_close().await.unwrap();
    }

    // Part B: Publish fails (zero acks), process restarts, retry republishes the EXACT signed event bytes.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let first = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = vec![
            signed(&keys, 0, vec![], "{}", now),
            signed(&keys, 3, vec![], "", now),
            signed(
                &keys,
                10002,
                vec![vec!["r".into(), "wss://declared.example".into()]],
                "",
                now,
            ),
        ];
        network.zero_acks.store(true, Ordering::SeqCst);
        first
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        let failed = first.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            failed.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::RetryableFailure
        );
        assert_eq!(failed.created_inbox_list, None);
        let first_attempt = network
            .attempts
            .lock()
            .iter()
            .find(|e| e.kind == 10050)
            .cloned()
            .expect("first publish attempt recorded");
        first.shutdown_and_close().await.unwrap();

        // Restart runtime, allow relay ack, and retry.
        network.zero_acks.store(false, Ordering::SeqCst);
        let reopened = self::runtime(dir.path(), network.clone());
        let retried = reopened
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        assert_eq!(
            retried.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::Passed
        );
        let created = retried
            .created_inbox_list
            .as_ref()
            .expect("created_inbox_list set after accepted retry");
        assert_eq!(created.event_id, first_attempt.id);
        assert_eq!(created.published_at, first_attempt.created_at);
        let inbox_attempts: Vec<_> = network
            .attempts
            .lock()
            .iter()
            .filter(|e| e.kind == 10050)
            .cloned()
            .collect();
        assert_eq!(inbox_attempts.len(), 2);
        assert_eq!(
            inbox_attempts[0], inbox_attempts[1],
            "retry after restart must republish the exact checkpointed signed bytes"
        );
        reopened.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_create_missing_inbox_list_restart_before_send_and_previously_seen_guards() {
    let now = unix_now_seconds();
    let base_events = |keys: &nostr::prelude::Keys| {
        vec![
            signed(keys, 0, vec![], "{}", now),
            signed(keys, 3, vec![], "", now),
            signed(
                keys,
                10002,
                vec![vec!["r".into(), "wss://declared.example".into()]],
                "",
                now,
            ),
        ]
    };

    // 1. Resuming from a checkpointed `Signed` phase (crash before send started) runs a
    //    freshness check: if a future-dated 10050 appeared while offline, it aborts without
    //    sending; if empty and complete, it publishes the exact pre-signed bytes.
    for future_appeared in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let first = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = base_events(&keys);
        first
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        let presigned = signed(
            &keys,
            10050,
            vec![vec!["relay".into(), "wss://default.example".into()]],
            "",
            now,
        );
        {
            let manager = first.accounts();
            let mut c = manager
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap();
            for step in [
                OnboardingStep::Profile,
                OnboardingStep::Follows,
                OnboardingStep::Relays,
            ] {
                c.set(step, OnboardingStatus::Passed, Vec::new());
            }
            c.records[OnboardingStep::Relays.index()] = Some(base_events(&keys)[2].clone());
            c.auto_inbox = Some(auto_inbox::PendingAutoInbox {
                relays: vec!["wss://default.example".into()],
                targets: vec![
                    "wss://index.example".into(),
                    "wss://declared.example".into(),
                    "wss://default.example".into(),
                ],
                phase: auto_inbox::PendingAutoInboxPhase::Signed {
                    event: presigned.clone(),
                },
                may_have_published: Some(false),
            });
            c.set(
                OnboardingStep::InboxRelays,
                OnboardingStatus::Checking,
                Vec::new(),
            );
            manager.account_setup().save_onboarding(&mut c).unwrap();
            assert_eq!(c.version, AUTO_INBOX_ONBOARDING_VERSION);
        }
        first.shutdown_and_close().await.unwrap();

        if future_appeared {
            network.events.lock().push(signed(
                &keys,
                10050,
                vec![vec!["relay".into(), "wss://future.example".into()]],
                "",
                now + FUTURE_CLOCK_SKEW + 120,
            ));
        }

        let reopened = self::runtime(dir.path(), network.clone());
        let snapshot = reopened.account_setup().run_onboarding(&id).await.unwrap();
        if future_appeared {
            assert_eq!(
                snapshot.steps[OnboardingStep::InboxRelays.index()].status,
                OnboardingStatus::RetryableFailure
            );
            assert_eq!(snapshot.created_inbox_list, None);
            assert!(network.attempts.lock().is_empty());
        } else {
            assert_eq!(
                snapshot.steps[OnboardingStep::InboxRelays.index()].status,
                OnboardingStatus::Passed
            );
            let created = snapshot.created_inbox_list.as_ref().unwrap();
            assert_eq!(created.event_id, presigned.id);
            assert_eq!(created.published_at, presigned.created_at);
            let inbox_attempts: Vec<_> = network
                .attempts
                .lock()
                .iter()
                .filter(|e| e.kind == 10050)
                .cloned()
                .collect();
            assert_eq!(inbox_attempts, vec![presigned]);
        }
        reopened.shutdown_and_close().await.unwrap();
    }

    // 2. Previously seen kind-10050 in checkpoint/directory is never overwritten even if a later
    //    complete discovery returns empty.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let mut events = base_events(&keys);
        events.push(signed(&keys, 10050, vec![], "", now));
        *network.events.lock() = events;
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        let first_run = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            first_run.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::NeedsInput
        );
        assert!(network.attempts.lock().is_empty());

        // Now remove the kind-10050 from relays and retry InboxRelays: must NOT overwrite!
        network.events.lock().retain(|e| e.kind != 10050);
        let retried = runtime
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        assert_eq!(
            retried.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::NeedsInput
        );
        assert_eq!(retried.created_inbox_list, None);
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }

    // 3. set_onboarding_discovery_relays preserves create_missing_inbox_list and triggers
    //    automatic creation when the new discovery relays confirm absence.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = base_events(&keys);
        network.inspection_errors.lock().insert(
            "index.example".into(),
            transport_nostr::DirectoryInspectionError::TimedOut,
        );
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    pass_device_notice_when_none_found: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        let paused = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert!(!paused.ready);
        assert!(network.attempts.lock().is_empty());

        let switched = runtime
            .account_setup()
            .set_onboarding_discovery_relays(&id, vec!["wss://healthy-discovery.example".into()])
            .await
            .unwrap();
        assert!(switched.ready);
        assert!(switched.created_inbox_list.is_some());
        let reloaded = runtime
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        assert!(reloaded.options.create_missing_inbox_list);
        assert!(reloaded.options.pass_device_notice_when_none_found);
        runtime.shutdown_and_close().await.unwrap();
    }
}

fn auto_inbox_base_events(keys: &nostr::prelude::Keys, now: u64) -> Vec<NostrTransportEvent> {
    vec![
        signed(keys, 0, vec![], "{}", now),
        signed(keys, 3, vec![], "", now),
        signed(
            keys,
            10002,
            vec![vec!["r".into(), "wss://declared.example".into()]],
            "",
            now,
        ),
    ]
}

#[derive(Clone)]
struct CountingAutoInboxSigner {
    keys: nostr::prelude::Keys,
    reject: Arc<AtomicBool>,
    sign_calls: Arc<std::sync::atomic::AtomicUsize>,
    fail_discovery_on_sign: Option<Arc<Network>>,
}

impl std::fmt::Debug for CountingAutoInboxSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CountingAutoInboxSigner")
            .finish_non_exhaustive()
    }
}

impl transport_nostr_peeler::MarmotNostrSigner for CountingAutoInboxSigner {
    fn get_public_key(
        &self,
    ) -> transport_nostr_peeler::SignerFuture<
        '_,
        Result<nostr::prelude::PublicKey, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::get_public_key(&self.keys)
    }
    fn sign_event(
        &self,
        unsigned: nostr::prelude::UnsignedEvent,
    ) -> transport_nostr_peeler::SignerFuture<
        '_,
        Result<nostr::prelude::Event, transport_nostr_peeler::MarmotSignerError>,
    > {
        let keys = self.keys.clone();
        let reject = self.reject.clone();
        let calls = self.sign_calls.clone();
        let net = self.fail_discovery_on_sign.clone();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            if reject.load(Ordering::SeqCst) {
                return Err(transport_nostr_peeler::MarmotSignerError::new(
                    crate::EXTERNAL_SIGNER_REJECTED,
                ));
            }
            if let Some(net) = net {
                net.inspection_errors.lock().insert(
                    "declared.example".into(),
                    transport_nostr::DirectoryInspectionError::TimedOut,
                );
            }
            transport_nostr_peeler::MarmotNostrSigner::sign_event(&keys, unsigned).await
        })
    }
    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip04_encrypt(&self.keys, public_key, content)
    }
    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip04_decrypt(&self.keys, public_key, payload)
    }
    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip44_encrypt(&self.keys, public_key, content)
    }
    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip44_decrypt(&self.keys, public_key, payload)
    }
}

impl cgka_engine::account_identity_proof::AccountIdentityProofSigner for CountingAutoInboxSigner {
    fn sign_account_identity_proof(
        &self,
        request: &cgka_engine::account_identity_proof::AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

impl cgka_engine::account_identity_proof::AccountIdentityProofV3ClassicalSigner
    for CountingAutoInboxSigner
{
    fn sign_account_identity_proof_v3(
        &self,
        request: &cgka_engine::account_identity_proof::AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_unusable_newly_created_inbox_pauses_instead_of_passing() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, now);
    network.kind_inspection_errors.lock().insert(
        (1059, "inbox-primary.example".into()),
        transport_nostr::DirectoryInspectionError::PaymentRequired,
    );
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                default_relays: vec!["wss://default.example".into()],
                discovery_relays: vec!["wss://index.example".into()],
                inbox_relays: vec!["wss://inbox-primary.example".into()],
                create_missing_inbox_list: true,
                pass_device_notice_when_none_found: true,
            },
        )
        .await
        .unwrap();
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert!(!snapshot.ready);
    assert_eq!(
        snapshot.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::RetryableFailure
    );
    assert!(
        snapshot.steps[OnboardingStep::InboxRelays.index()]
            .findings
            .iter()
            .any(|f| f.issue == OnboardingIssue::NoUsableRoute)
    );
    assert_eq!(
        snapshot.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::Pending
    );
    assert!(snapshot.created_inbox_list.is_some());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_signed_resume_without_signer_keeps_freshness_check() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let first = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, now);
    first
        .account_setup()
        .begin_external_signer_onboarding(
            id.clone(),
            BlockingSigner {
                keys: keys.clone(),
                block: Arc::new(AtomicBool::new(false)),
                started: Arc::new(Notify::new()),
            },
            OnboardingOptions {
                create_missing_inbox_list: true,
                ..options()
            },
        )
        .await
        .unwrap();
    let presigned = signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://default.example".into()]],
        "",
        now,
    );
    {
        let manager = first.accounts();
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        for step in [
            OnboardingStep::Profile,
            OnboardingStep::Follows,
            OnboardingStep::Relays,
        ] {
            c.set(step, OnboardingStatus::Passed, Vec::new());
        }
        c.records[OnboardingStep::Relays.index()] =
            Some(auto_inbox_base_events(&keys, now)[2].clone());
        c.auto_inbox = Some(auto_inbox::PendingAutoInbox {
            relays: vec!["wss://default.example".into()],
            targets: vec!["wss://default.example".into()],
            phase: auto_inbox::PendingAutoInboxPhase::Signed { event: presigned },
            may_have_published: Some(false),
        });
        c.set(
            OnboardingStep::InboxRelays,
            OnboardingStatus::Checking,
            Vec::new(),
        );
        manager.account_setup().save_onboarding(&mut c).unwrap();
    }
    first.shutdown_and_close().await.unwrap();

    // Restart without registering the external signer yet.
    let reopened = self::runtime(dir.path(), network.clone());
    let waiting = reopened.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        waiting.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::WaitingForSigner
    );
    let reloaded = reopened
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            reloaded.auto_inbox.as_ref().map(|p| &p.phase),
            Some(auto_inbox::PendingAutoInboxPhase::Signed { .. })
        ),
        "missing signer must not promote Signed to Sending"
    );

    // An existing kind-10050 appears before reconnect; reconnecting and running adopts it.
    network.events.lock().push(signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://appeared.example".into()]],
        "",
        now,
    ));
    reopened
        .register_external_signer(
            &id,
            BlockingSigner {
                keys: keys.clone(),
                block: Arc::new(AtomicBool::new(false)),
                started: Arc::new(Notify::new()),
            },
        )
        .await
        .unwrap();
    let after = reopened.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        after.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::Passed
    );
    assert_eq!(after.created_inbox_list, None);
    assert!(network.attempts.lock().is_empty());
    assert_eq!(
        reopened.account_inbox_relays(&id).unwrap(),
        vec!["wss://appeared.example"]
    );
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_future_dated_record_survives_two_empty_retries() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let mut events = auto_inbox_base_events(&keys, now);
    events.push(signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://future.example".into()]],
        "",
        now + FUTURE_CLOCK_SKEW + 120,
    ));
    *network.events.lock() = events;
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                create_missing_inbox_list: true,
                ..options()
            },
        )
        .await
        .unwrap();
    let first_run = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        first_run.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::RetryableFailure
    );
    network.events.lock().retain(|e| e.kind != 10050);
    for _ in 0..2 {
        let retried = runtime
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        assert_eq!(
            retried.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::NeedsInput
        );
        assert_eq!(retried.created_inbox_list, None);
        assert!(network.attempts.lock().is_empty());
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_refreshes_stale_prerequisites_and_locks_actions_while_sending() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, now);
    network.zero_acks.store(true, Ordering::SeqCst);
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                create_missing_inbox_list: true,
                pass_device_notice_when_none_found: true,
                ..options()
            },
        )
        .await
        .unwrap();
    let paused = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        paused.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::RetryableFailure
    );
    // While Sending is persisted, earlier passed steps must not advertise Retry
    // on either the returned snapshot or a freshly reloaded public snapshot.
    let reloaded_snapshot = runtime
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    for step in [
        OnboardingStep::Profile,
        OnboardingStep::Follows,
        OnboardingStep::Relays,
    ] {
        assert!(
            !paused.steps[step.index()]
                .actions
                .contains(&OnboardingAction::Retry),
            "{step:?} must not advertise Retry while auto-inbox Sending is pending"
        );
        assert!(
            !reloaded_snapshot.steps[step.index()]
                .actions
                .contains(&OnboardingAction::Retry),
            "reloaded {step:?} must not advertise Retry while auto-inbox Sending is pending"
        );
        assert!(
            runtime
                .account_setup()
                .retry_onboarding_step(&id, step)
                .await
                .is_err()
        );
    }
    assert!(
        paused.steps[OnboardingStep::InboxRelays.index()]
            .actions
            .contains(&OnboardingAction::Retry)
    );
    // Once Sending started, changing discovery relays or opening manual proposals is refused.
    assert!(
        runtime
            .account_setup()
            .set_onboarding_discovery_relays(&id, vec!["wss://other.example".into()])
            .await
            .is_err()
    );
    assert!(
        runtime
            .account_setup()
            .propose_onboarding_relays(
                &id,
                OnboardingStep::InboxRelays,
                Some((vec!["wss://other.example".into()], vec![]))
            )
            .await
            .is_err()
    );
    assert!(
        runtime
            .account_setup()
            .propose_onboarding_relay_repair(&id, OnboardingStep::InboxRelays)
            .await
            .is_err()
    );
    // Age Relays past CHECK_MAX_AGE and change kind-10002 on relays before retrying.
    let stale = unix_now_seconds() - CHECK_MAX_AGE - 10;
    {
        let manager = runtime.accounts();
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        c.snapshot.steps[OnboardingStep::Relays.index()].checked_at = Some(stale);
        manager.account_setup().save_onboarding(&mut c).unwrap();
    }
    network.events.lock().push(signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://fresh-declared.example".into()]],
        "",
        now + 5,
    ));
    network.zero_acks.store(false, Ordering::SeqCst);
    let done = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert!(done.ready);
    assert!(done.steps[OnboardingStep::Relays.index()].checked_at > Some(stale));
    for step in [
        OnboardingStep::Profile,
        OnboardingStep::Follows,
        OnboardingStep::Relays,
    ] {
        assert!(
            done.steps[step.index()]
                .actions
                .contains(&OnboardingAction::Retry),
            "{step:?} should advertise Retry again after Sending finishes"
        );
    }
    assert!(
        network
            .inspected_endpoints
            .lock()
            .iter()
            .any(|e| e.contains("fresh-declared.example")),
        "stale Relays must refresh before SingleDevice runs"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_external_signer_rejection_falls_back_to_manual_selection() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, now);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    runtime
        .account_setup()
        .begin_external_signer_onboarding(
            id.clone(),
            CountingAutoInboxSigner {
                keys: keys.clone(),
                reject: Arc::new(AtomicBool::new(true)),
                sign_calls: calls.clone(),
                fail_discovery_on_sign: None,
            },
            OnboardingOptions {
                create_missing_inbox_list: true,
                ..options()
            },
        )
        .await
        .unwrap();
    let declined = runtime.account_setup().run_onboarding(&id).await.unwrap();
    let inbox = &declined.steps[OnboardingStep::InboxRelays.index()];
    assert_eq!(inbox.status, OnboardingStatus::NeedsInput);
    assert!(inbox.actions.contains(&OnboardingAction::EditRelays));
    assert!(
        inbox
            .actions
            .contains(&OnboardingAction::UseRecommendedRelays)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Retrying InboxRelays does NOT re-prompt the external signer automatically.
    let retried = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        retried.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let proposed = runtime
        .account_setup()
        .propose_onboarding_relays(
            &id,
            OnboardingStep::InboxRelays,
            Some((vec!["wss://manual.example".into()], vec![])),
        )
        .await
        .unwrap();
    assert!(proposed.proposal.is_some());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_external_signer_incomplete_freshness_retries_exact_bytes() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, now);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    runtime
        .account_setup()
        .begin_external_signer_onboarding(
            id.clone(),
            CountingAutoInboxSigner {
                keys: keys.clone(),
                reject: Arc::new(AtomicBool::new(false)),
                sign_calls: calls.clone(),
                fail_discovery_on_sign: Some(network.clone()),
            },
            OnboardingOptions {
                create_missing_inbox_list: true,
                ..options()
            },
        )
        .await
        .unwrap();
    let incomplete = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        incomplete.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::RetryableFailure
    );
    assert!(network.attempts.lock().is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    network.inspection_errors.lock().clear();
    let recovered = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        recovered.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::Passed
    );
    assert!(recovered.created_inbox_list.is_some());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "retry after incomplete freshness must reuse pre-signed bytes without re-signing"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_interrupted_route_check_persists_seen_list_and_retires_signed_candidate() {
    let now = unix_now_seconds();
    for with_signed_candidate in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let first = Arc::new(self::runtime(dir.path(), network.clone()));
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let mut events = auto_inbox_base_events(&keys, now);
        events.push(signed(
            &keys,
            10050,
            vec![vec!["relay".into(), "wss://existing.example".into()]],
            "",
            now,
        ));
        *network.events.lock() = events;
        first
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        if with_signed_candidate {
            let presigned = signed(
                &keys,
                10050,
                vec![vec!["relay".into(), "wss://default.example".into()]],
                "",
                now - 1,
            );
            let manager = first.accounts();
            let mut c = manager
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap();
            for step in [
                OnboardingStep::Profile,
                OnboardingStep::Follows,
                OnboardingStep::Relays,
            ] {
                c.set(step, OnboardingStatus::Passed, Vec::new());
            }
            c.records[OnboardingStep::Relays.index()] =
                Some(auto_inbox_base_events(&keys, now)[2].clone());
            c.auto_inbox = Some(auto_inbox::PendingAutoInbox {
                relays: vec!["wss://default.example".into()],
                targets: vec!["wss://default.example".into()],
                phase: auto_inbox::PendingAutoInboxPhase::Signed { event: presigned },
                may_have_published: Some(false),
            });
            c.set(
                OnboardingStep::InboxRelays,
                OnboardingStatus::Checking,
                Vec::new(),
            );
            manager.account_setup().save_onboarding(&mut c).unwrap();
        }
        network
            .block_inbox_route_check
            .store(true, Ordering::SeqCst);
        let entered = network.inbox_route_checking.notified();
        let run_first = first.clone();
        let run_id = id.clone();
        let task =
            tokio::spawn(async move { run_first.account_setup().run_onboarding(&run_id).await });
        entered.await;
        // Interrupt onboarding while awaiting the kind-1059 route check.
        task.abort();
        let _ = task.await;
        let first = Arc::try_unwrap(first)
            .ok()
            .expect("only test holds runtime");
        first.shutdown_and_close().await.unwrap();

        // Resume after restart with complete empty kind-10050 discovery.
        network
            .block_inbox_route_check
            .store(false, Ordering::SeqCst);
        network.events.lock().retain(|e| e.kind != 10050);
        let reopened = self::runtime(dir.path(), network.clone());
        let checkpoint_before = reopened
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        assert!(checkpoint_before.seen_signed_inbox_list);
        assert!(checkpoint_before.auto_inbox.is_none());

        let resumed = reopened.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            resumed.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::NeedsInput
        );
        assert_eq!(resumed.created_inbox_list, None);
        assert!(
            network.attempts.lock().is_empty(),
            "interrupted kind-1059 route check must prevent auto-creating a replacement list"
        );
        reopened.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_out_reimport_applies_incoming_opt_in_flags_and_unfinished_preserves_them() {
    let now = unix_now_seconds();
    // 1. Completed signed-out re-import honors BOTH directions of flag changes
    //    (true -> false, then false -> true).
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let nsec = Zeroizing::new(keys.secret_key().to_bech32().unwrap());
    let mut events = auto_inbox_base_events(&keys, now);
    events.push(signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://inbox.example".into()]],
        "",
        now,
    ));
    *network.events.lock() = events;

    // First sign-in with BOTH opt-in flags enabled -> passes SingleDevice automatically.
    runtime
        .account_setup()
        .begin_onboarding(
            nsec.clone(),
            OnboardingOptions {
                create_missing_inbox_list: true,
                pass_device_notice_when_none_found: true,
                ..options()
            },
        )
        .await
        .unwrap();
    let initial = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert!(initial.ready);

    // Sign out and re-import with flags = false (like legacy marmot_begin_onboarding).
    runtime
        .accounts()
        .app
        .account_home()
        .set_account_signed_out(&id, true)
        .unwrap();
    network.events.lock().retain(|e| e.kind != 10050);
    network.attempts.lock().clear();
    let reset_off = runtime
        .account_setup()
        .begin_onboarding(
            nsec.clone(),
            OnboardingOptions {
                create_missing_inbox_list: false,
                pass_device_notice_when_none_found: false,
                ..options()
            },
        )
        .await
        .unwrap();
    assert!(!reset_off.ready);
    let checkpoint_off = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(!checkpoint_off.options.create_missing_inbox_list);
    assert!(!checkpoint_off.options.pass_device_notice_when_none_found);

    // Re-importing while still unfinished must preserve persisted flags (false), even if
    // the caller passes true.
    runtime
        .account_setup()
        .begin_onboarding(
            nsec.clone(),
            OnboardingOptions {
                create_missing_inbox_list: true,
                pass_device_notice_when_none_found: true,
                ..options()
            },
        )
        .await
        .unwrap();
    let checkpoint_unfinished = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(!checkpoint_unfinished.options.create_missing_inbox_list);
    assert!(
        !checkpoint_unfinished
            .options
            .pass_device_notice_when_none_found
    );
    let paused_inbox = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        paused_inbox.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::NeedsInput,
        "flags=false on fresh sign-in must NOT auto-create missing inbox list"
    );
    assert!(network.attempts.lock().is_empty());

    // Restore kind-10050 so InboxRelays passes and verify SingleDevice also pauses (false).
    network.events.lock().push(signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://inbox.example".into()]],
        "",
        now + 1,
    ));
    let paused_device = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        paused_device.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput,
        "flags=false on fresh sign-in must NOT auto-pass SingleDevice"
    );
    assert!(!paused_device.ready);

    // Finish onboarding manually, sign out again, and re-import with flags = true (false -> true).
    let finished = runtime
        .account_setup()
        .acknowledge_onboarding_single_device(&id, paused_device.revision)
        .await
        .unwrap();
    assert!(finished.ready);
    runtime
        .accounts()
        .app
        .account_home()
        .set_account_signed_out(&id, true)
        .unwrap();
    network.attempts.lock().clear();
    runtime
        .account_setup()
        .begin_onboarding(
            nsec,
            OnboardingOptions {
                create_missing_inbox_list: true,
                pass_device_notice_when_none_found: true,
                ..options()
            },
        )
        .await
        .unwrap();
    let checkpoint_on = runtime
        .accounts()
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    assert!(checkpoint_on.options.create_missing_inbox_list);
    assert!(checkpoint_on.options.pass_device_notice_when_none_found);
    let auto_done = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert!(
        auto_done.ready,
        "flags=true on fresh sign-in must re-enable auto-pass SingleDevice"
    );
    assert_eq!(
        auto_done.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::Passed
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_resumes_route_check_from_accepted_event_without_republishing() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let first = Arc::new(self::runtime(dir.path(), network.clone()));
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, now);
    first
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                create_missing_inbox_list: true,
                pass_device_notice_when_none_found: true,
                ..options()
            },
        )
        .await
        .unwrap();

    // Pause right when the post-acceptance kind-1059 route check begins.
    network
        .block_inbox_route_check
        .store(true, Ordering::SeqCst);
    let entered = network.inbox_route_checking.notified();
    let run_first = first.clone();
    let run_id = id.clone();
    let task = tokio::spawn(async move { run_first.account_setup().run_onboarding(&run_id).await });
    entered.await;
    task.abort();
    let _ = task.await;

    assert_eq!(
        network.attempts.lock().len(),
        1,
        "auto-inbox kind-10050 should have been published once before route check"
    );
    let published_id = network.attempts.lock()[0].id.clone();
    let first = Arc::try_unwrap(first)
        .ok()
        .expect("only test holds runtime");
    first.shutdown_and_close().await.unwrap();

    // Reopen with kind-10050 discovery still returning empty, and unblock kind-1059.
    network
        .block_inbox_route_check
        .store(false, Ordering::SeqCst);
    network.events.lock().retain(|e| e.kind != 10050);
    let reopened = self::runtime(dir.path(), network.clone());
    let done = reopened.account_setup().run_onboarding(&id).await.unwrap();
    assert!(done.ready);
    assert_eq!(
        done.created_inbox_list
            .as_ref()
            .map(|c| c.event_id.as_str()),
        Some(published_id.as_str())
    );
    assert_eq!(
        network
            .attempts
            .lock()
            .iter()
            .filter(|e| e.kind == 10050)
            .count(),
        1,
        "resuming post-acceptance route check must not republish kind-10050"
    );

    // An empty retry keeps the receipt; discovering a newer verified kind-10050 clears it.
    let after_empty_retry = reopened
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        after_empty_retry
            .created_inbox_list
            .as_ref()
            .map(|c| c.event_id.as_str()),
        Some(published_id.as_str()),
        "empty lookup must keep the created_inbox_list receipt"
    );
    network.events.lock().push(signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://newer-inbox.example".into()]],
        "",
        now + 10,
    ));
    let after_newer = reopened
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        after_newer.created_inbox_list, None,
        "a newer verified kind-10050 must clear created_inbox_list"
    );
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_does_not_overwrite_legacy_cached_inbox_routes() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, now);
    runtime
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                create_missing_inbox_list: true,
                ..options()
            },
        )
        .await
        .unwrap();

    // Seed a legacy directory inbox cache entry with created_at == 0 and populated routes.
    let mut legacy = crate::AccountRelayListStatus::empty();
    legacy.inbox = crate::AccountRelayListState {
        kind: crate::KIND_MARMOT_INBOX_RELAY_LIST,
        created_at: 0,
        relays: vec!["wss://legacy-inbox.example".into()],
        read_relays: Vec::new(),
        write_relays: Vec::new(),
    };
    legacy.refresh();
    runtime
        .accounts()
        .app
        .directory()
        .remember_directory_relay_lists(&id, &legacy)
        .unwrap();

    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        snapshot.steps[OnboardingStep::InboxRelays.index()].status,
        OnboardingStatus::NeedsInput
    );
    assert_eq!(snapshot.created_inbox_list, None);
    assert!(
        network.attempts.lock().is_empty(),
        "legacy cached inbox routes must suppress automatic kind-10050 publication"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_definitive_publish_refusal_unlocks_relay_edit_while_uncertain_send_keeps_sending()
 {
    use cgka_traits::{
        TransportEndpointFailure, TransportEndpointFailureKind as Kind,
        TransportEndpointRejectionCategory as Cat,
    };
    let now = unix_now_seconds();

    // 1. Definitive refusal on every target with no prior exposure retains the
    //    original signed bytes in `auto_inbox` (`may_have_published == Some(false)`),
    //    advertises Retry + EditRelays + CancelRepair + EditDiscoveryRelays, and
    //    Retry after restart republishes the exact original bytes without
    //    re-invoking the external signer.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let first = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = auto_inbox_base_events(&keys, now);
        network.publish_failures.lock().insert(
            "wss://".into(),
            TransportEndpointFailure {
                endpoint: TransportEndpoint("wss://default.example".into()),
                kind: Kind::TerminalRejected,
                rejection_category: Some(Cat::Blocked),
                reason: "blocked: policy".into(),
                size_class: None,
                required_pow_difficulty: None,
                pre_send: false,
            },
        );
        let sign_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        first
            .account_setup()
            .begin_external_signer_onboarding(
                id.clone(),
                CountingAutoInboxSigner {
                    keys: keys.clone(),
                    reject: Arc::new(AtomicBool::new(false)),
                    sign_calls: sign_calls.clone(),
                    fail_discovery_on_sign: None,
                },
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();

        let refused = first.account_setup().run_onboarding(&id).await.unwrap();
        let step = &refused.steps[OnboardingStep::InboxRelays.index()];
        assert_eq!(step.status, OnboardingStatus::RetryableFailure);
        assert!(
            step.findings
                .iter()
                .any(|f| f.issue == OnboardingIssue::AccessRestricted),
            "expected typed per-relay refusal finding: {:?}",
            step.findings
        );
        assert!(step.actions.contains(&OnboardingAction::Retry));
        assert!(step.actions.contains(&OnboardingAction::EditRelays));
        assert!(step.actions.contains(&OnboardingAction::CancelRepair));
        assert!(
            step.actions
                .contains(&OnboardingAction::EditDiscoveryRelays)
        );
        assert_eq!(sign_calls.load(Ordering::SeqCst), 1);

        let checkpoint = first
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        let original_event = match checkpoint.auto_inbox.as_ref() {
            Some(auto_inbox::PendingAutoInbox {
                phase: auto_inbox::PendingAutoInboxPhase::Sending { event },
                may_have_published: Some(false),
                ..
            }) => event.clone(),
            other => panic!("expected unexposed Sending auto_inbox, got {other:?}"),
        };

        // Immediate in-process Retry while targets still definitively refuse:
        // resends the exact original signed bytes without calling the external
        // signer again and keeps `may_have_published == Some(false)` + edit actions.
        let retried_in_process = first
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        let step_after_retry = &retried_in_process.steps[OnboardingStep::InboxRelays.index()];
        assert_eq!(step_after_retry.status, OnboardingStatus::RetryableFailure);
        assert!(step_after_retry.actions.contains(&OnboardingAction::Retry));
        assert!(
            step_after_retry
                .actions
                .contains(&OnboardingAction::EditRelays)
        );
        assert!(
            step_after_retry
                .actions
                .contains(&OnboardingAction::CancelRepair)
        );
        assert!(
            step_after_retry
                .actions
                .contains(&OnboardingAction::EditDiscoveryRelays)
        );
        assert_eq!(
            sign_calls.load(Ordering::SeqCst),
            1,
            "immediate in-process Retry must not re-invoke the external signer"
        );
        {
            let published_so_far: Vec<_> = network
                .attempts
                .lock()
                .iter()
                .filter(|e| e.kind == 10050)
                .cloned()
                .collect();
            assert_eq!(published_so_far.len(), 2);
            assert_eq!(published_so_far[0], original_event);
            assert_eq!(published_so_far[1], original_event);
        }
        first.shutdown_and_close().await.unwrap();

        // Restart, unblock the relay, and Retry: must republish the exact
        // original signed bytes without calling the external signer again.
        network.publish_failures.lock().clear();
        let reopened = self::runtime(dir.path(), network.clone());
        reopened
            .register_external_signer(
                &id,
                CountingAutoInboxSigner {
                    keys: keys.clone(),
                    reject: Arc::new(AtomicBool::new(false)),
                    sign_calls: sign_calls.clone(),
                    fail_discovery_on_sign: None,
                },
            )
            .await
            .unwrap();
        let retried = reopened
            .account_setup()
            .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
            .await
            .unwrap();
        assert_eq!(
            retried.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::Passed
        );
        assert_eq!(
            sign_calls.load(Ordering::SeqCst),
            1,
            "Retry after restart on a definitively refused auto-inbox must not re-invoke the external signer"
        );
        let published_inbox: Vec<_> = network
            .attempts
            .lock()
            .iter()
            .filter(|e| e.kind == 10050)
            .cloned()
            .collect();
        assert_eq!(published_inbox.len(), 3);
        assert_eq!(published_inbox[0], original_event);
        assert_eq!(published_inbox[1], original_event);
        assert_eq!(published_inbox[2], original_event);
        reopened.shutdown_and_close().await.unwrap();
    }

    // 2. Choosing EditRelays or CancelRepair after definitive refusal clears
    //    the unexposed signed event so the user can proceed with updated relays.
    for cancel_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = auto_inbox_base_events(&keys, now);
        network.publish_failures.lock().insert(
            "wss://".into(),
            TransportEndpointFailure {
                endpoint: TransportEndpoint("wss://default.example".into()),
                kind: Kind::TerminalRejected,
                rejection_category: Some(Cat::Blocked),
                reason: "blocked: policy".into(),
                size_class: None,
                required_pow_difficulty: None,
                pre_send: false,
            },
        );
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();

        let refused = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            refused.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::RetryableFailure
        );
        if cancel_first {
            let cancelled = runtime
                .account_setup()
                .cancel_onboarding_repair(&id)
                .await
                .unwrap();
            assert!(
                cancelled.steps[OnboardingStep::InboxRelays.index()]
                    .actions
                    .contains(&OnboardingAction::EditRelays)
            );
            let checkpoint = runtime
                .accounts()
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap();
            assert!(checkpoint.auto_inbox.is_none());
            assert!(checkpoint.auto_inbox_declined);
        }
        let proposed = runtime
            .account_setup()
            .propose_onboarding_relays(
                &id,
                OnboardingStep::InboxRelays,
                Some((vec!["wss://writable-inbox.example".into()], vec![])),
            )
            .await
            .unwrap();
        assert!(proposed.proposal.is_some());
        let checkpoint = runtime
            .accounts()
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        assert!(checkpoint.auto_inbox.is_none());
        assert!(checkpoint.auto_inbox_declined);
        runtime.shutdown_and_close().await.unwrap();
    }

    // 3. An interrupted prior publish attempt stays conservatively exposed:
    //    even if a restart sees only definitive refusals, `Sending` stays active
    //    and EditRelays + CancelRepair remain blocked so Retry republishes exact signed bytes.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let first = Arc::new(self::runtime(dir.path(), network.clone()));
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = auto_inbox_base_events(&keys, now);
        first
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();

        let hold = first
            .accounts()
            .account_setup()
            .install_onboarding_publication_hold();
        let run_first = first.clone();
        let run_id = id.clone();
        let task =
            tokio::spawn(async move { run_first.account_setup().run_onboarding(&run_id).await });
        hold.entered.notified().await;
        task.abort();
        let _ = task.await;
        let first = Arc::try_unwrap(first)
            .ok()
            .expect("only test holds runtime");
        first.shutdown_and_close().await.unwrap();

        network.publish_failures.lock().insert(
            "wss://".into(),
            TransportEndpointFailure {
                endpoint: TransportEndpoint("wss://default.example".into()),
                kind: Kind::TerminalRejected,
                rejection_category: Some(Cat::Blocked),
                reason: "blocked: policy".into(),
                size_class: None,
                required_pow_difficulty: None,
                pre_send: false,
            },
        );
        let reopened = self::runtime(dir.path(), network.clone());
        let resumed = reopened.account_setup().run_onboarding(&id).await.unwrap();
        let step = &resumed.steps[OnboardingStep::InboxRelays.index()];
        assert_eq!(step.status, OnboardingStatus::RetryableFailure);
        assert!(step.actions.contains(&OnboardingAction::Retry));
        assert!(
            !step.actions.contains(&OnboardingAction::EditRelays),
            "interrupted prior publish must stay conservatively exposed and block EditRelays"
        );
        assert!(
            !step.actions.contains(&OnboardingAction::CancelRepair),
            "interrupted prior publish must stay conservatively exposed and block CancelRepair"
        );
        assert!(
            reopened
                .account_setup()
                .propose_onboarding_relays(
                    &id,
                    OnboardingStep::InboxRelays,
                    Some((vec!["wss://writable-inbox.example".into()], vec![])),
                )
                .await
                .is_err()
        );
        assert!(
            reopened
                .account_setup()
                .cancel_onboarding_repair(&id)
                .await
                .is_err()
        );
        assert!(
            reopened
                .account_setup()
                .set_onboarding_discovery_relays(&id, vec!["wss://other-discovery.example".into()])
                .await
                .is_err()
        );
        reopened.shutdown_and_close().await.unwrap();
    }

    // 4. Editing discovery relays on a definitively refused auto-inbox is
    //    allowed and clears the unexposed signed event.
    {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        *network.events.lock() = auto_inbox_base_events(&keys, now);
        network.publish_failures.lock().insert(
            "wss://".into(),
            TransportEndpointFailure {
                endpoint: TransportEndpoint("wss://default.example".into()),
                kind: Kind::TerminalRejected,
                rejection_category: Some(Cat::Blocked),
                reason: "blocked: policy".into(),
                size_class: None,
                required_pow_difficulty: None,
                pre_send: false,
            },
        );
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    ..options()
                },
            )
            .await
            .unwrap();
        let refused = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(
            refused.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::RetryableFailure
        );
        // Switching discovery relays clears the unexposed signed event and
        // allows discovery to find a list on the new source set.
        network.publish_failures.lock().clear();
        network.events.lock().push(signed(
            &keys,
            10050,
            vec![vec![
                "relay".into(),
                "wss://discovered-inbox.example".into(),
            ]],
            "",
            now + 5,
        ));
        let updated = runtime
            .account_setup()
            .set_onboarding_discovery_relays(&id, vec!["wss://other-discovery.example".into()])
            .await
            .unwrap();
        assert_eq!(
            updated.steps[OnboardingStep::InboxRelays.index()].status,
            OnboardingStatus::Passed
        );
        assert_eq!(updated.created_inbox_list, None);
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_verifying_resume_ingests_into_directory_without_republishing() {
    let now = unix_now_seconds();
    let dir = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let first = self::runtime(dir.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    *network.events.lock() = auto_inbox_base_events(&keys, now);
    first
        .account_setup()
        .begin_onboarding(
            Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                create_missing_inbox_list: true,
                pass_device_notice_when_none_found: true,
                ..options()
            },
        )
        .await
        .unwrap();

    // Simulate a crash right after `Verifying` was persisted and BEFORE
    // `ingest_directory_relay_event` ran (directory cache has no inbox list yet).
    let accepted_event = signed(
        &keys,
        10050,
        vec![vec!["relay".into(), "wss://default.example".into()]],
        "",
        now,
    );
    {
        let manager = first.accounts();
        let mut c = manager
            .setup_records()
            .onboarding_checkpoint(&id)
            .unwrap()
            .unwrap();
        for step in [
            OnboardingStep::Profile,
            OnboardingStep::Follows,
            OnboardingStep::Relays,
        ] {
            c.set(step, OnboardingStatus::Passed, Vec::new());
        }
        c.records[OnboardingStep::Relays.index()] =
            Some(auto_inbox_base_events(&keys, now)[2].clone());
        c.records[OnboardingStep::InboxRelays.index()] = Some(accepted_event.clone());
        c.seen_signed_inbox_list = true;
        c.snapshot.created_inbox_list = Some(OnboardingCreatedInboxList {
            relays: vec!["wss://default.example".into()],
            event_id: accepted_event.id.clone(),
            published_at: accepted_event.created_at,
        });
        c.auto_inbox = Some(auto_inbox::PendingAutoInbox {
            relays: vec!["wss://default.example".into()],
            targets: vec!["wss://default.example".into()],
            phase: auto_inbox::PendingAutoInboxPhase::Verifying {
                event: accepted_event.clone(),
                accepted_endpoints: vec!["wss://default.example".into()],
            },
            may_have_published: Some(true),
        });
        c.set(
            OnboardingStep::InboxRelays,
            OnboardingStatus::Checking,
            Vec::new(),
        );
        manager.account_setup().save_onboarding(&mut c).unwrap();
    }
    assert!(first.account_inbox_relays(&id).unwrap().is_empty());
    first.shutdown_and_close().await.unwrap();

    let reopened = self::runtime(dir.path(), network.clone());
    let done = reopened.account_setup().run_onboarding(&id).await.unwrap();
    assert!(done.ready);
    assert_eq!(
        done.created_inbox_list
            .as_ref()
            .map(|c| c.event_id.as_str()),
        Some(accepted_event.id.as_str())
    );
    assert_eq!(
        reopened.account_inbox_relays(&id).unwrap(),
        vec!["wss://default.example"]
    );
    assert_eq!(
        network
            .attempts
            .lock()
            .iter()
            .filter(|e| e.kind == 10050)
            .count(),
        0,
        "resuming Verifying must ingest and verify without republishing kind-10050"
    );
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_inbox_superseded_by_newer_directory_declaration_verifies_effective_route() {
    let now = unix_now_seconds();
    // Cover both cases:
    // - newer_on_network = true: newer list is present in both cache and network.
    // - newer_on_network = false: newer list is ONLY in the local directory cache
    //   while the lagging relay serves ONLY the older accepted event (whose
    //   route `wss://default.example` would pass if mistakenly verified).
    for newer_on_network in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        let runtime = self::runtime(dir.path(), network.clone());
        let keys = nostr::prelude::Keys::generate();
        let id = keys.public_key().to_hex();
        let newer_inbox = signed(
            &keys,
            10050,
            vec![vec!["relay".into(), "wss://newer-unusable.example".into()]],
            "",
            now + 10,
        );
        let older_accepted = signed(
            &keys,
            10050,
            vec![vec!["relay".into(), "wss://default.example".into()]],
            "",
            now,
        );
        let mut events = auto_inbox_base_events(&keys, now);
        if newer_on_network {
            events.push(newer_inbox.clone());
        } else {
            events.push(older_accepted.clone());
        }
        *network.events.lock() = events;
        // The newer effective inbox relay refuses kind-1059 reads while the
        // older auto-created relay (`wss://default.example`) answers cleanly.
        network.kind_inspection_errors.lock().insert(
            (1059, "newer-unusable.example".into()),
            transport_nostr::DirectoryInspectionError::PaymentRequired,
        );
        runtime
            .account_setup()
            .begin_onboarding(
                Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                OnboardingOptions {
                    create_missing_inbox_list: true,
                    pass_device_notice_when_none_found: true,
                    ..options()
                },
            )
            .await
            .unwrap();

        // Directory already learned of the newer kind-10050 while an older
        // auto-created event was accepted by a lagging relay (`Verifying`).
        runtime
            .accounts()
            .app
            .directory()
            .ingest_directory_relay_event(DirectoryRelayEventRecord {
                endpoints: vec![TransportEndpoint("wss://index.example".into())],
                event: newer_inbox.clone(),
            })
            .unwrap();
        {
            let manager = runtime.accounts();
            let mut c = manager
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap();
            for step in [
                OnboardingStep::Profile,
                OnboardingStep::Follows,
                OnboardingStep::Relays,
            ] {
                c.set(step, OnboardingStatus::Passed, Vec::new());
            }
            c.records[OnboardingStep::Relays.index()] =
                Some(auto_inbox_base_events(&keys, now)[2].clone());
            c.records[OnboardingStep::InboxRelays.index()] = Some(older_accepted.clone());
            c.seen_signed_inbox_list = true;
            c.snapshot.created_inbox_list = Some(OnboardingCreatedInboxList {
                relays: vec!["wss://default.example".into()],
                event_id: older_accepted.id.clone(),
                published_at: older_accepted.created_at,
            });
            c.auto_inbox = Some(auto_inbox::PendingAutoInbox {
                relays: vec!["wss://default.example".into()],
                targets: vec!["wss://default.example".into()],
                phase: auto_inbox::PendingAutoInboxPhase::Verifying {
                    event: older_accepted,
                    accepted_endpoints: vec!["wss://default.example".into()],
                },
                may_have_published: Some(true),
            });
            c.set(
                OnboardingStep::InboxRelays,
                OnboardingStatus::Checking,
                Vec::new(),
            );
            manager.account_setup().save_onboarding(&mut c).unwrap();
        }

        let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert!(
            !snapshot.ready,
            "newer_on_network={newer_on_network}: must not pass InboxRelays or publish KeyPackage when the effective newer inbox is unusable"
        );
        let inbox = &snapshot.steps[OnboardingStep::InboxRelays.index()];
        assert_eq!(inbox.status, OnboardingStatus::RetryableFailure);
        assert!(
            inbox
                .findings
                .iter()
                .any(|f| f.issue == OnboardingIssue::NoUsableRoute),
            "expected NoUsableRoute finding: {:?}",
            inbox.findings
        );
        assert!(
            inbox.findings.iter().any(|f| {
                f.issue == OnboardingIssue::PaymentRequired
                    && f.endpoint
                        .as_deref()
                        .is_some_and(|e| e.contains("newer-unusable.example"))
            }),
            "must verify the newer effective route rather than the lagging old route: {:?}",
            inbox.findings
        );
        assert_eq!(snapshot.created_inbox_list, None);
        assert!(
            network
                .attempts
                .lock()
                .iter()
                .all(|e| e.kind != 443 && e.kind != 10051),
            "must not publish KeyPackage while the effective inbox is unusable"
        );

        // Retrying while the lagging relay still serves only the older record
        // must continue verifying the newer effective cached route, never the old one.
        if !newer_on_network {
            let retried = runtime
                .account_setup()
                .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
                .await
                .unwrap();
            assert!(!retried.ready);
            assert_eq!(
                retried.steps[OnboardingStep::InboxRelays.index()].status,
                OnboardingStatus::RetryableFailure
            );
            assert!(
                network
                    .attempts
                    .lock()
                    .iter()
                    .all(|e| e.kind != 443 && e.kind != 10051)
            );
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[test]
fn nip46_error_variants_map_to_expected_onboarding_states() {
    use crate::Nip46Error;

    let keys = nostr::prelude::Keys::generate();
    let id = keys.public_key().to_hex();
    let account = AccountSummary {
        label: id.clone(),
        account_id_hex: id.clone(),
        local_signing: false,
        external_signing: true,
        signed_out: false,
        unlinked: false,
    };

    for (nip46_error, expected_status, expected_issue) in [
        (
            Nip46Error::Rejected,
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerRejected,
        ),
        (
            Nip46Error::Cancelled,
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerRejected,
        ),
        (
            Nip46Error::Timeout,
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerUnavailable,
        ),
        (
            Nip46Error::Unavailable,
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerUnavailable,
        ),
        (
            Nip46Error::Disconnected,
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerUnavailable,
        ),
        (
            Nip46Error::PermissionApprovalRequired,
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerUnavailable,
        ),
        (
            Nip46Error::LoggedOut,
            OnboardingStatus::WaitingForSigner,
            OnboardingIssue::SignerUnavailable,
        ),
        (
            Nip46Error::RelayPublish,
            OnboardingStatus::RetryableFailure,
            OnboardingIssue::PublicationFailed,
        ),
    ] {
        // 1. Repair / profile signing path (`onboarding_external_signer_error` -> `set_operation_error`).
        let mut checkpoint = OnboardingCheckpoint::new(&account, options());
        checkpoint.approved = true;
        let mapped = onboarding_external_signer_error(
            &account,
            nip46_error.clone().signer_error(),
            "repair",
        );
        set_operation_error(&mut checkpoint, OnboardingStep::Relays, &mapped);
        let relays_state = &checkpoint.snapshot.steps[OnboardingStep::Relays.index()];
        assert_eq!(
            relays_state.status, expected_status,
            "repair status for {nip46_error:?}"
        );
        assert_eq!(
            relays_state.findings[0].issue, expected_issue,
            "repair issue for {nip46_error:?}"
        );
        if expected_status == OnboardingStatus::WaitingForSigner {
            assert!(
                relays_state
                    .actions
                    .contains(&OnboardingAction::ReconnectSigner),
                "repair actions should include ReconnectSigner for {nip46_error:?}"
            );
            assert!(relays_state.actions.contains(&OnboardingAction::Retry));
        }

        // 2. KeyPackage signing path (`AccountError::KeyPackage` without endpoint failures).
        let mut kp_checkpoint = OnboardingCheckpoint::new(&account, options());
        let kp_error = AppError::from(marmot_session::AccountError::KeyPackage(
            marmot_session::KeyPackagePublishError::unexposed(
                nip46_error.clone().signer_error().to_string(),
            ),
        ));
        set_key_package_operation_error(&mut kp_checkpoint, account.external_signing, &kp_error);
        let kp_state = &kp_checkpoint.snapshot.steps[OnboardingStep::KeyPackage.index()];
        assert_eq!(
            kp_state.status, expected_status,
            "KeyPackage status for {nip46_error:?}"
        );
        assert_eq!(
            kp_state.findings[0].issue, expected_issue,
            "KeyPackage issue for {nip46_error:?}"
        );
        if expected_status == OnboardingStatus::WaitingForSigner {
            assert!(
                kp_state
                    .actions
                    .contains(&OnboardingAction::ReconnectSigner),
                "KeyPackage actions should include ReconnectSigner for {nip46_error:?}"
            );
            assert!(kp_state.actions.contains(&OnboardingAction::Retry));
        }

        // 3. Transport NIP-42 AUTH signing path (`onboarding_transport_signer_error`).
        let transport_error = onboarding_transport_signer_error(
            &account,
            TransportAdapterError::Publish(nip46_error.clone().signer_error().to_string()),
        );
        let mut transport_checkpoint = OnboardingCheckpoint::new(&account, options());
        set_operation_error(
            &mut transport_checkpoint,
            OnboardingStep::InboxRelays,
            &transport_error,
        );
        let inbox_state = &transport_checkpoint.snapshot.steps[OnboardingStep::InboxRelays.index()];
        assert_eq!(
            inbox_state.status, expected_status,
            "transport status for {nip46_error:?}"
        );
        assert_eq!(
            inbox_state.findings[0].issue, expected_issue,
            "transport issue for {nip46_error:?}"
        );
    }
}

/// A NIP-49 backup at a cheap scrypt cost.
fn test_ncryptsec(
    keys: &nostr::prelude::Keys,
    passphrase: &str,
    security: nostr::nips::nip49::KeySecurity,
) -> Zeroizing<String> {
    Zeroizing::new(
        nostr::nips::nip49::EncryptedSecretKey::new(keys.secret_key(), passphrase, 4, security)
            .unwrap()
            .to_bech32()
            .unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_onboarding_matches_nsec_onboarding_without_publication() {
    let (_plain_dir, plain, _plain_network, keys, id) = fixture().await;
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let encrypted = runtime(directory.path(), network.clone());

    let snapshot = encrypted
        .account_setup()
        .begin_encrypted_onboarding(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Unknown),
            Zeroizing::new("test123".into()),
            options(),
        )
        .await
        .unwrap();

    let expected = plain
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.account_id_hex, id);
    assert!(!snapshot.ready);
    assert_eq!(snapshot.ready, expected.ready);
    assert_eq!(snapshot.revision, expected.revision);
    assert!(snapshot.proposal.is_none());
    let progress = |s: &OnboardingSnapshot| {
        s.steps
            .iter()
            .map(|step| (step.step, step.status))
            .collect::<Vec<_>>()
    };
    assert_eq!(progress(&snapshot), progress(&expected));

    let home = encrypted.accounts().app.account_home();
    let plain_home = plain.accounts().app.account_home();
    assert_eq!(home.account(&id).unwrap(), plain_home.account(&id).unwrap());
    assert_eq!(
        home.account_setup_state(&id).unwrap(),
        plain_home.account_setup_state(&id).unwrap()
    );
    assert!(network.attempts.lock().is_empty());
    plain.shutdown_and_close().await.unwrap();
    encrypted.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_onboarding_wrong_passphrase_creates_no_account() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let runtime = runtime(directory.path(), network.clone());
    let keys = nostr::prelude::Keys::generate();

    let result = runtime
        .account_setup()
        .begin_encrypted_onboarding(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("not-test123".into()),
            options(),
        )
        .await;

    assert!(matches!(
        result,
        Err(AppError::AccountHome(AccountHomeError::WrongPassphrase))
    ));
    assert!(
        runtime
            .accounts()
            .app
            .account_home()
            .accounts()
            .unwrap()
            .is_empty()
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_onboarding_marks_new_account_weak_for_weak_backup() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = runtime(directory.path(), Arc::new(Network::default()));
    let keys = nostr::prelude::Keys::generate();

    let snapshot = runtime
        .account_setup()
        .begin_encrypted_onboarding(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            options(),
        )
        .await
        .unwrap();

    assert_eq!(
        runtime
            .accounts()
            .app
            .account_home()
            .key_security_byte(&snapshot.account_id_hex)
            .unwrap(),
        0x00
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Covers both ways back into an existing identity: onboarding still pending,
/// and a signed-out account whose onboarding had finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_onboarding_existing_account_keeps_weakest_key_security() {
    use nostr::nips::nip49::KeySecurity;

    for signed_out in [false, true] {
        let (_dir, runtime, network, keys, id) = fixture().await;
        let manager = runtime.accounts();
        let home = manager.app.account_home();
        if signed_out {
            let mut checkpoint = manager
                .setup_records()
                .onboarding_checkpoint(&id)
                .unwrap()
                .unwrap();
            for step in &mut checkpoint.snapshot.steps {
                step.status = OnboardingStatus::Passed;
            }
            checkpoint.snapshot.ready = true;
            manager
                .account_setup()
                .save_onboarding(&mut checkpoint)
                .unwrap();
            home.set_account_signed_out(&id, true).unwrap();
        }
        assert_ne!(home.key_security_byte(&id).unwrap(), 0x00);

        // The weak backup lowers the byte; later non-weak ones leave it there.
        for security in [KeySecurity::Weak, KeySecurity::Medium, KeySecurity::Unknown] {
            let snapshot = runtime
                .account_setup()
                .begin_encrypted_onboarding(
                    test_ncryptsec(&keys, "test123", security),
                    Zeroizing::new("test123".into()),
                    options(),
                )
                .await
                .unwrap();
            assert_eq!(snapshot.account_id_hex, id);
            assert_eq!(
                home.key_security_byte(&id).unwrap(),
                0x00,
                "after a backup marked {security:?}"
            );
        }
        assert!(!home.account(&id).unwrap().signed_out);
        assert!(network.attempts.lock().is_empty());
        runtime.shutdown_and_close().await.unwrap();
    }
}

/// An account whose setup an older build left ambiguous, so only
/// consent-gated recovery can finish it.
fn legacy_incomplete_account(
    path: &std::path::Path,
    network: Arc<Network>,
    keys: &nostr::prelude::Keys,
) -> (MarmotAppRuntime, String) {
    // Recovery re-imports the identity, which refuses to continue when it
    // cannot find the account's relay lists, so serve both.
    *network.events.lock() = [(10002, "r"), (10050, "relay")]
        .map(|(kind, tag)| {
            signed(
                keys,
                kind,
                vec![vec![tag.into(), "wss://default.example".into()]],
                "",
                unix_now_seconds() - 1,
            )
        })
        .to_vec();
    let runtime = runtime(path, network);
    let app = runtime.accounts().app.clone();
    let label = app
        .account_home()
        .import_nostr_account(&keys.secret_key().to_secret_hex())
        .unwrap()
        .label;
    crate::tests::account_database_from_an_older_build(&app, &label);
    app.ensure_strict_cutover_replacement_intent_before_session_open(&label)
        .unwrap();
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    (runtime, label)
}

fn recovery_request() -> AccountSetupRequest {
    AccountSetupRequest {
        default_relays: vec![TransportEndpoint("wss://default.example".into())],
        bootstrap_relays: vec![TransportEndpoint("wss://default.example".into())],
        discovery_relays: vec![TransportEndpoint("wss://index.example".into())],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    }
}

/// Control for the encrypted recovery test: the same setup must let the
/// plain-nsec recovery finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_setup_recovery_succeeds_on_legacy_incomplete_account() {
    let directory = tempfile::tempdir().unwrap();
    let keys = nostr::prelude::Keys::generate();
    let (runtime, label) =
        legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);

    runtime
        .recover_incomplete_account_setup(
            AccountSetupRequest {
                import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
                ..recovery_request()
            },
            true,
        )
        .await
        .unwrap();

    assert_ne!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_leaves_weak_backup_account_weak() {
    let directory = tempfile::tempdir().unwrap();
    let keys = nostr::prelude::Keys::generate();
    let (runtime, label) =
        legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);
    let home = runtime.accounts().app.account_home();
    assert_ne!(home.key_security_byte(&label).unwrap(), 0x00);

    runtime
        .recover_incomplete_account_setup_encrypted(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            recovery_request(),
            true,
        )
        .await
        .unwrap();

    assert_eq!(home.key_security_byte(&label).unwrap(), 0x00);
    assert_ne!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_wrong_passphrase_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let keys = nostr::prelude::Keys::generate();
    let (runtime, label) = legacy_incomplete_account(directory.path(), network.clone(), &keys);
    let home = runtime.accounts().app.account_home();
    let account = home.account(&label).unwrap();
    let security = home.key_security_byte(&label).unwrap();

    let result = runtime
        .recover_incomplete_account_setup_encrypted(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("not-test123".into()),
            recovery_request(),
            true,
        )
        .await;

    assert!(matches!(
        result,
        Err(AppError::AccountHome(AccountHomeError::WrongPassphrase))
    ));
    assert_eq!(home.account(&label).unwrap(), account);
    assert_eq!(home.key_security_byte(&label).unwrap(), security);
    assert!(home.account_setup_state(&label).unwrap().is_none());
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_is_retryable_after_key_package_publication_fails() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let keys = nostr::prelude::Keys::generate();
    let (runtime, label) = legacy_incomplete_account(directory.path(), network.clone(), &keys);
    let home = runtime.accounts().app.account_home();
    let ncryptsec = test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak);
    let recover = || {
        runtime.recover_incomplete_account_setup_encrypted(
            ncryptsec.clone(),
            Zeroizing::new("test123".into()),
            recovery_request(),
            true,
        )
    };

    network
        .fail_key_package_publish
        .store(true, Ordering::SeqCst);
    assert!(recover().await.is_err());
    assert!(
        network
            .attempts
            .lock()
            .iter()
            .any(|event| event.kind == transport_nostr_adapter::KIND_MARMOT_KEY_PACKAGE),
        "the failure must come from the KeyPackage publish"
    );
    assert!(home.account_setup_state(&label).unwrap().is_some());

    network
        .fail_key_package_publish
        .store(false, Ordering::SeqCst);
    recover().await.unwrap();

    assert_eq!(home.key_security_byte(&label).unwrap(), 0x00);
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::NetworkReady
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// A recovery that stopped after a KeyPackage publication failure, then a
/// sign-out, must still record a weak backup's marker when it is recovered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_of_signed_out_account_records_weak_backup() {
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let keys = nostr::prelude::Keys::generate();
    let (runtime, label) = legacy_incomplete_account(directory.path(), network.clone(), &keys);
    let home = runtime.accounts().app.account_home();

    // The first attempt uses a non-weak backup, so the byte stays non-weak.
    network
        .fail_key_package_publish
        .store(true, Ordering::SeqCst);
    assert!(
        runtime
            .recover_incomplete_account_setup_encrypted(
                test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Medium),
                Zeroizing::new("test123".into()),
                recovery_request(),
                true,
            )
            .await
            .is_err()
    );
    assert!(home.account_setup_state(&label).unwrap().is_some());
    assert_ne!(home.key_security_byte(&label).unwrap(), 0x00);

    runtime
        .sign_out(&label, SignOutOptions::default())
        .await
        .unwrap();
    assert!(home.account(&label).unwrap().signed_out);

    network
        .fail_key_package_publish
        .store(false, Ordering::SeqCst);
    runtime
        .recover_incomplete_account_setup_encrypted(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            recovery_request(),
            true,
        )
        .await
        .unwrap();

    assert_eq!(home.key_security_byte(&label).unwrap(), 0x00);
    assert!(!home.account(&label).unwrap().signed_out);
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::NetworkReady
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Serves the account's relay lists, which an import needs to find.
fn serve_relay_lists(network: &Network, keys: &nostr::prelude::Keys) {
    *network.events.lock() = [(10002, "r"), (10050, "relay")]
        .map(|(kind, tag)| {
            signed(
                keys,
                kind,
                vec![vec![tag.into(), "wss://default.example".into()]],
                "",
                unix_now_seconds() - 1,
            )
        })
        .to_vec();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_encrypted_creates_the_same_account_as_nsec_login() {
    let keys = nostr::prelude::Keys::generate();
    let plain_dir = tempfile::tempdir().unwrap();
    let plain_network = Arc::new(Network::default());
    serve_relay_lists(&plain_network, &keys);
    let plain = runtime(plain_dir.path(), plain_network);
    let expected = plain
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
            ..recovery_request()
        })
        .await
        .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    serve_relay_lists(&network, &keys);
    let encrypted = runtime(directory.path(), network);
    let result = encrypted
        .login_encrypted(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Unknown),
            Zeroizing::new("test123".into()),
            recovery_request(),
        )
        .await
        .unwrap();

    assert_eq!(
        result.account.account_id_hex,
        expected.account.account_id_hex
    );
    assert_eq!(result.account, expected.account);
    assert_eq!(result.readiness, expected.readiness);
    plain.shutdown_and_close().await.unwrap();
    encrypted.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_encrypted_marks_only_weak_backups() {
    use nostr::nips::nip49::KeySecurity;

    for (security, weak) in [
        (KeySecurity::Weak, true),
        (KeySecurity::Medium, false),
        (KeySecurity::Unknown, false),
    ] {
        let keys = nostr::prelude::Keys::generate();
        let directory = tempfile::tempdir().unwrap();
        let network = Arc::new(Network::default());
        serve_relay_lists(&network, &keys);
        let runtime = runtime(directory.path(), network);

        let result = runtime
            .login_encrypted(
                test_ncryptsec(&keys, "test123", security),
                Zeroizing::new("test123".into()),
                recovery_request(),
            )
            .await
            .unwrap();

        let byte = runtime
            .accounts()
            .app
            .account_home()
            .key_security_byte(&result.account.label)
            .unwrap();
        assert_eq!(byte == 0x00, weak, "backup marked {security:?}");
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_encrypted_wrong_passphrase_leaves_no_account_journal_or_marker() {
    let keys = nostr::prelude::Keys::generate();
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    serve_relay_lists(&network, &keys);
    let runtime = runtime(directory.path(), network.clone());

    let result = runtime
        .login_encrypted(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("not-test123".into()),
            recovery_request(),
        )
        .await;

    assert!(matches!(
        result,
        Err(AppError::AccountHome(AccountHomeError::WrongPassphrase))
    ));
    let home = runtime.accounts().app.account_home();
    assert!(home.accounts().unwrap().is_empty());
    let id = AccountHome::account_id_for_secret(&keys.secret_key().to_secret_hex()).unwrap();
    assert!(matches!(
        home.account_setup_state(&id),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    assert!(matches!(
        home.key_security_byte(&id),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    assert!(
        !home.account_dir(&id).join("key-security.json").exists(),
        "no key-security marker may be written"
    );
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_encrypted_on_legacy_incomplete_account_requires_recovery_like_nsec_login() {
    let keys = nostr::prelude::Keys::generate();
    let directory = tempfile::tempdir().unwrap();
    let (runtime, label) =
        legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);
    let home = runtime.accounts().app.account_home();
    let account = home.account(&label).unwrap();
    let security = home.key_security_byte(&label).unwrap();

    let plain = runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
            ..recovery_request()
        })
        .await;
    assert!(matches!(plain, Err(AppError::AccountSetupRecoveryRequired)));

    let encrypted = runtime
        .login_encrypted(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            recovery_request(),
        )
        .await;

    assert!(matches!(
        encrypted,
        Err(AppError::AccountSetupRecoveryRequired)
    ));
    assert_eq!(home.account(&label).unwrap(), account);
    assert_eq!(home.key_security_byte(&label).unwrap(), security);
    assert!(home.account_setup_state(&label).unwrap().is_none());
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_encrypted_resumes_a_setup_interrupted_after_reset() {
    let keys = nostr::prelude::Keys::generate();
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let (runtime, label) = legacy_incomplete_account(directory.path(), network.clone(), &keys);
    let home = runtime.accounts().app.account_home();
    let ncryptsec = test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak);

    // Recovery resets the account, then stops at the KeyPackage publication.
    network
        .fail_key_package_publish
        .store(true, Ordering::SeqCst);
    assert!(
        runtime
            .recover_incomplete_account_setup_encrypted(
                ncryptsec.clone(),
                Zeroizing::new("test123".into()),
                recovery_request(),
                true,
            )
            .await
            .is_err()
    );
    assert!(home.account_setup_state(&label).unwrap().is_some());

    network
        .fail_key_package_publish
        .store(false, Ordering::SeqCst);
    let result = runtime
        .login_encrypted(
            ncryptsec,
            Zeroizing::new("test123".into()),
            recovery_request(),
        )
        .await
        .unwrap();

    assert_eq!(result.account.label, label);
    assert_eq!(result.readiness, AccountSetupReadiness::NetworkReady);
    assert!(result.key_package_bytes.is_some());
    assert_eq!(home.key_security_byte(&label).unwrap(), 0x00);
    runtime.shutdown_and_close().await.unwrap();
}

/// An account whose setup stopped at a failed KeyPackage publication and then
/// lost its journal, as a pre-journal build left it: a durable pending
/// KeyPackage, no journal. Returns the runtime, label and the pending event.
async fn account_with_pending_key_package_and_no_journal_inner(
    path: &std::path::Path,
    network: Arc<Network>,
    keys: &nostr::prelude::Keys,
) -> (MarmotAppRuntime, String, nostr::prelude::Event) {
    serve_relay_lists(&network, keys);
    let runtime = runtime(path, network.clone());
    network
        .fail_key_package_publish
        .store(true, Ordering::SeqCst);
    assert!(
        runtime
            .create_or_import_account(AccountSetupRequest {
                import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
                ..recovery_request()
            })
            .await
            .is_err()
    );
    network
        .fail_key_package_publish
        .store(false, Ordering::SeqCst);
    let app = runtime.accounts().app.clone();
    let home = app.account_home();
    let label = home.accounts().unwrap().remove(0).label;
    let pending = app
        .account_storage(&label)
        .unwrap()
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap()
        .pending_replacement
        .expect("the failed publication leaves its KeyPackage pending")
        .signed_event
        .unwrap();
    home.complete_account_setup(&label).unwrap();
    assert!(home.account_setup_state(&label).unwrap().is_none());
    let event = nostr::prelude::Event::from_json(&pending.bytes).unwrap();
    (runtime, label, event)
}

/// Boxed, so the shared fixture's frame stays out of every test's future.
fn account_with_pending_key_package_and_no_journal<'a>(
    path: &'a std::path::Path,
    network: Arc<Network>,
    keys: &'a nostr::prelude::Keys,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = (MarmotAppRuntime, String, nostr::prelude::Event)> + 'a>,
> {
    crate::client::boxed(move || {
        account_with_pending_key_package_and_no_journal_inner(path, network, keys)
    })
}

/// The encrypted recovery must publish exactly what the plaintext import
/// publishes for the same state, whatever else an import publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_adopts_a_pending_key_package_like_nsec_import() {
    let keys = nostr::prelude::Keys::generate();
    let published_key_packages = |network: &Network| -> Vec<String> {
        network
            .attempts
            .lock()
            .iter()
            .filter(|event| event.kind == transport_nostr_adapter::KIND_MARMOT_KEY_PACKAGE)
            .map(|event| event.id.clone())
            .collect()
    };

    // The plaintext import is the reference for the same state.
    let plain_directory = tempfile::tempdir().unwrap();
    let plain_network = Arc::new(Network::default());
    let (plain, plain_label, plain_original) = account_with_pending_key_package_and_no_journal(
        plain_directory.path(),
        plain_network.clone(),
        &keys,
    )
    .await;
    plain_network.attempts.lock().clear();
    plain
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
            ..recovery_request()
        })
        .await
        .unwrap();
    let plain_published = published_key_packages(&plain_network);
    let plain_original_id = plain_original.id.to_hex();
    assert!(plain_published.contains(&plain_original_id));
    assert_eq!(
        plain.account_setup_readiness(&plain_label).unwrap(),
        AccountSetupReadiness::NetworkReady
    );
    plain.shutdown_and_close().await.unwrap();

    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let (runtime, label, original) =
        account_with_pending_key_package_and_no_journal(directory.path(), network.clone(), &keys)
            .await;
    let home = runtime.accounts().app.account_home();
    let account = home.account(&label).unwrap();
    let sentinel = home.account_dir(&label).join("not-reset.marker");
    std::fs::write(&sentinel, b"x").unwrap();
    network.attempts.lock().clear();

    // Reset refuses this state, so the recovery must not run it.
    let result = runtime
        .recover_incomplete_account_setup_encrypted(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            recovery_request(),
            true,
        )
        .await;

    assert!(
        !matches!(
            result,
            Err(AppError::AccountSetupKeyPackageRecoveryAvailable)
        ),
        "{result:?}"
    );
    result.unwrap();
    assert_eq!(home.account(&label).unwrap(), account);
    assert!(sentinel.exists(), "the account directory must not be reset");
    assert_eq!(home.key_security_byte(&label).unwrap(), 0x00);
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::NetworkReady
    );
    let original_id = original.id.to_hex();
    let published = published_key_packages(&network);
    assert!(
        published.contains(&original_id),
        "the original pending KeyPackage must have been published"
    );
    let extra = |published: &[String], original: &str| {
        published.iter().filter(|id| *id != original).count()
    };
    assert_eq!(
        extra(&published, &original_id),
        extra(&plain_published, &plain_original_id),
        "encrypted published {} KeyPackage(s), plaintext {}; any extra publication must be the same",
        published.len(),
        plain_published.len()
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_is_retryable_after_discovery_failure_rolled_the_account_back() {
    let keys = nostr::prelude::Keys::generate();
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let (runtime, _label) = legacy_incomplete_account(directory.path(), network.clone(), &keys);
    let home = runtime.accounts().app.account_home();
    let ncryptsec = test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak);
    let recover = |consent: bool| {
        runtime.recover_incomplete_account_setup_encrypted(
            ncryptsec.clone(),
            Zeroizing::new("test123".into()),
            recovery_request(),
            consent,
        )
    };

    // Discovery fails after the reset, so setup rolls the account back.
    network.events.lock().clear();
    assert!(recover(true).await.is_err());
    assert!(
        home.accounts().unwrap().is_empty(),
        "premise: the failed setup left no account"
    );

    // A rollback removes the account directory and its marker; the retry re-marks it.
    assert!(
        !home.account_dir(&keys.public_key().to_hex()).exists(),
        "the rolled-back import must leave no account directory or marker"
    );

    // Consent is still required when there is no account to reset.
    assert!(matches!(
        recover(false).await,
        Err(AppError::AccountSetupRecoveryRequired)
    ));

    serve_relay_lists(&network, &keys);
    let result = recover(true).await.unwrap();
    assert_eq!(result.account.account_id_hex, keys.public_key().to_hex());
    assert_eq!(home.key_security_byte(&result.account.label).unwrap(), 0x00);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_checks_identity_before_resetting() {
    let keys = nostr::prelude::Keys::generate();
    let other = nostr::prelude::Keys::generate();
    let backup = |keys: &nostr::prelude::Keys| {
        test_ncryptsec(keys, "test123", nostr::nips::nip49::KeySecurity::Weak)
    };

    // A mismatched identity is refused with nothing reset.
    let directory = tempfile::tempdir().unwrap();
    let (runtime, label) =
        legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);
    let home = runtime.accounts().app.account_home();
    let account = home.account(&label).unwrap();
    let sentinel = home.account_dir(&label).join("not-reset.marker");
    std::fs::write(&sentinel, b"x").unwrap();
    let result = runtime
        .recover_incomplete_account_setup_encrypted(
            backup(&keys),
            Zeroizing::new("test123".into()),
            AccountSetupRequest {
                identity: Some(other.public_key().to_bech32().unwrap()),
                ..recovery_request()
            },
            true,
        )
        .await;
    assert!(
        matches!(result, Err(AppError::IdentityKeyMismatch)),
        "{result:?}"
    );
    assert_eq!(home.account(&label).unwrap(), account);
    assert!(sentinel.exists());
    assert_eq!(
        home.load_signing_keys(&label).unwrap().public_key(),
        keys.public_key()
    );
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    runtime.shutdown_and_close().await.unwrap();

    // The matching identity, and no identity, keep working.
    for identity in [Some(keys.public_key().to_bech32().unwrap()), None] {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, label) =
            legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);
        runtime
            .recover_incomplete_account_setup_encrypted(
                backup(&keys),
                Zeroizing::new("test123".into()),
                AccountSetupRequest {
                    identity: identity.clone(),
                    ..recovery_request()
                },
                true,
            )
            .await
            .unwrap_or_else(|error| panic!("identity {identity:?}: {error:?}"));
        assert_ne!(
            runtime.account_setup_readiness(&label).unwrap(),
            AccountSetupReadiness::RecoveryRequired
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

/// An import with neither relay list can only end in `MissingDefaultRelays`.
/// The recovery must refuse that input before the reset removes the account
/// directory, so an input error does not cost the caller the original setup.
/// A bootstrap list alone is enough for the import and must keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_checks_relay_lists_before_resetting() {
    let keys = nostr::prelude::Keys::generate();
    let backup = || test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak);

    // Neither list: refused with nothing reset.
    let directory = tempfile::tempdir().unwrap();
    let (runtime, label) =
        legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);
    let home = runtime.accounts().app.account_home();
    let account = home.account(&label).unwrap();
    let sentinel = home.account_dir(&label).join("not-reset.marker");
    std::fs::write(&sentinel, b"x").unwrap();
    let result = runtime
        .recover_incomplete_account_setup_encrypted(
            backup(),
            Zeroizing::new("test123".into()),
            AccountSetupRequest {
                default_relays: Vec::new(),
                bootstrap_relays: Vec::new(),
                ..recovery_request()
            },
            true,
        )
        .await;
    assert!(
        matches!(result, Err(AppError::MissingDefaultRelays)),
        "{result:?}"
    );
    assert_eq!(home.account(&label).unwrap(), account);
    assert!(sentinel.exists(), "the account directory must not be reset");
    assert_eq!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    runtime.shutdown_and_close().await.unwrap();

    // A bootstrap list alone still recovers.
    let directory = tempfile::tempdir().unwrap();
    let (runtime, label) =
        legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);
    runtime
        .recover_incomplete_account_setup_encrypted(
            backup(),
            Zeroizing::new("test123".into()),
            AccountSetupRequest {
                default_relays: Vec::new(),
                ..recovery_request()
            },
            true,
        )
        .await
        .unwrap_or_else(|error| panic!("bootstrap relays alone: {error:?}"));
    assert_ne!(
        runtime.account_setup_readiness(&label).unwrap(),
        AccountSetupReadiness::RecoveryRequired
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// The import an encrypted recovery ends in must not reopen account storage
/// while a removal holds `worker_transactions` after it evicted the caches: the
/// deleted database handle would be cached again under its label and the next
/// sign-in would reuse it (mdk#3801). The first pending-KeyPackage check takes
/// the lock itself; this covers the second lookup inside the import, with a
/// pending replacement and no journal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_recovery_import_does_not_repopulate_evicted_cache_during_removal() {
    let keys = nostr::prelude::Keys::generate();
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    let (fixture, label, _original) =
        account_with_pending_key_package_and_no_journal(directory.path(), network.clone(), &keys)
            .await;
    // The fixture's runtime keeps a worker that reopens the account storage on
    // its own. Continue with a runtime that has none, so only the import can.
    fixture.shutdown_and_close().await.unwrap();
    let app = MarmotApp::with_relay(directory.path(), "wss://relay.example");
    let runtime = MarmotAppRuntime::new(app.clone());
    let cached = || {
        app.inner
            .account_storages
            .lock()
            .unwrap()
            .contains_key(&label)
    };

    // Simulate `remove_account` holding `worker_transactions` right after
    // `drop_account_caches` and before the account directory is renamed.
    let manager = runtime.accounts().clone();
    let tx_guard = manager.worker_transactions.lock().await;
    app.drop_account_caches(&label);
    assert!(!cached());

    let backup = decrypt_account_backup(
        test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
        Zeroizing::new("test123".into()),
    )
    .await
    .unwrap();
    let request = AccountSetupRequest {
        import_nsec: Some(backup.secret_nsec()),
        ..recovery_request()
    };
    let import = tokio::spawn({
        let manager = manager.clone();
        async move {
            manager
                .create_or_import_account_as(
                    request,
                    GeneratedIdentity::ResumeOrCreate,
                    Some(&backup),
                )
                .await
        }
    });
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(
            !cached(),
            "the import must not reopen account_storage before acquiring worker_transactions"
        );
        assert!(
            !import.is_finished(),
            "the import must be parked on worker_transactions while removal holds it"
        );
    }

    app.account_home().remove_account(&label).unwrap();
    drop(tx_guard);
    // Only the parked window above is asserted. The removal finished first, so
    // the import has no account to resume; stop it instead of waiting for a
    // fresh import against an unreachable relay.
    import.abort();
    let _ = import.await;
    runtime.shutdown_and_close().await.unwrap();
}

/// Older accounts without a journal or pending replacement whose KeyPackage
/// data still blocks the reset: the encrypted recovery must refuse exactly as
/// the plaintext one does, and change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_refuses_key_package_data_without_pending_replacement_like_nsec() {
    #[derive(Clone, Copy, Debug)]
    enum Leftover {
        RecordFile,
        Lifecycle,
    }
    for leftover in [Leftover::RecordFile, Leftover::Lifecycle] {
        let keys = nostr::prelude::Keys::generate();
        let directory = tempfile::tempdir().unwrap();
        let (runtime, label) =
            legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);
        let app = runtime.accounts().app.clone();
        let home = app.account_home();
        let record = app.key_package_record_path(&label);
        match leftover {
            Leftover::RecordFile => {
                std::fs::create_dir_all(record.parent().unwrap()).unwrap();
                std::fs::write(&record, b"{}").unwrap();
            }
            Leftover::Lifecycle => {
                app.account_storage(&label)
                    .unwrap()
                    .put_key_package_lifecycle(
                        cgka_traits::DEFAULT_CIPHERSUITE_ID,
                        &cgka_traits::KeyPackageLifecycleState::slot_only("test-slot".into()),
                    )
                    .unwrap();
            }
        }
        let snapshot = || {
            let lifecycle = app
                .account_storage(&label)
                .unwrap()
                .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
                .unwrap()
                .map(|lifecycle| {
                    assert!(lifecycle.pending_replacement.is_none());
                    lifecycle.stable_slot_id
                });
            (
                home.account(&label).unwrap(),
                home.load_signing_keys(&label).unwrap().secret_key().clone(),
                std::fs::read(&record).ok(),
                lifecycle,
                home.account_dir(&label).exists(),
            )
        };
        let before = snapshot();

        let plain = runtime
            .recover_incomplete_account_setup(
                AccountSetupRequest {
                    import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
                    ..recovery_request()
                },
                true,
            )
            .await;
        let encrypted = runtime
            .recover_incomplete_account_setup_encrypted(
                test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
                Zeroizing::new("test123".into()),
                recovery_request(),
                true,
            )
            .await;

        assert!(
            matches!(
                plain,
                Err(AppError::AccountSetupKeyPackageRecoveryAvailable)
            ),
            "{leftover:?}: reference plaintext result {plain:?}"
        );
        assert!(
            matches!(
                encrypted,
                Err(AppError::AccountSetupKeyPackageRecoveryAvailable)
            ),
            "{leftover:?}: {encrypted:?}"
        );
        assert!(before == snapshot(), "{leftover:?}: state changed");
        runtime.shutdown_and_close().await.unwrap();
    }
}

async fn login_weak_encrypted_inner(
    runtime: &MarmotAppRuntime,
    keys: &nostr::prelude::Keys,
    identity: Option<String>,
) -> Result<AccountSetupResult, AppError> {
    runtime
        .login_encrypted(
            test_ncryptsec(keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            AccountSetupRequest {
                identity,
                ..recovery_request()
            },
        )
        .await
}

/// Boxed, so the shared fixture's frame stays out of every test's future.
fn login_weak_encrypted<'a>(
    runtime: &'a MarmotAppRuntime,
    keys: &'a nostr::prelude::Keys,
    identity: Option<String>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<AccountSetupResult, AppError>> + 'a>>
{
    crate::client::boxed(move || login_weak_encrypted_inner(runtime, keys, identity))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_encrypted_checks_identity_and_creates_nothing_on_mismatch() {
    let keys = nostr::prelude::Keys::generate();
    let other = nostr::prelude::Keys::generate();
    let setup = |dir: &std::path::Path| {
        let network = Arc::new(Network::default());
        serve_relay_lists(&network, &keys);
        (runtime(dir, network.clone()), network)
    };

    let directory = tempfile::tempdir().unwrap();
    let (runtime, network) = setup(directory.path());
    let result = login_weak_encrypted(
        &runtime,
        &keys,
        Some(other.public_key().to_bech32().unwrap()),
    )
    .await;
    assert!(
        matches!(result, Err(AppError::IdentityKeyMismatch)),
        "{result:?}"
    );
    let home = runtime.accounts().app.account_home();
    let id = keys.public_key().to_hex();
    assert!(home.accounts().unwrap().is_empty());
    assert!(!home.account_dir(&id).exists(), "no journal or marker");
    assert!(network.attempts.lock().is_empty());
    runtime.shutdown_and_close().await.unwrap();

    for identity in [Some(keys.public_key().to_bech32().unwrap()), None] {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, _network) = setup(directory.path());
        login_weak_encrypted(&runtime, &keys, identity.clone())
            .await
            .unwrap_or_else(|error| panic!("identity {identity:?}: {error:?}"));
        runtime.shutdown_and_close().await.unwrap();
    }
}

/// A signed-out legacy account whose KeyPackage data is a slot-only lifecycle
/// (nothing adoptable): the encrypted recovery must refuse as the plaintext one
/// does, and write no marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_setup_recovery_of_signed_out_account_without_adoptable_key_package_refuses_like_nsec()
 {
    let keys = nostr::prelude::Keys::generate();
    let directory = tempfile::tempdir().unwrap();
    let (runtime, label) =
        legacy_incomplete_account(directory.path(), Arc::new(Network::default()), &keys);
    let app = runtime.accounts().app.clone();
    let home = app.account_home();
    app.account_storage(&label)
        .unwrap()
        .put_key_package_lifecycle(
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            &cgka_traits::KeyPackageLifecycleState::slot_only("test-slot".into()),
        )
        .unwrap();
    home.set_account_signed_out(&label, true).unwrap();
    assert!(app.key_package_cutover_replacement_pending(&label));
    let marker = home.account_dir(&label).join("key-security.json");
    assert!(!marker.exists());
    let account = home.account(&label).unwrap();
    let secret = home.load_signing_keys(&label).unwrap().secret_key().clone();

    let plain = runtime
        .recover_incomplete_account_setup(
            AccountSetupRequest {
                import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
                ..recovery_request()
            },
            true,
        )
        .await;
    let encrypted = runtime
        .recover_incomplete_account_setup_encrypted(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            recovery_request(),
            true,
        )
        .await;

    assert!(
        matches!(
            plain,
            Err(AppError::AccountSetupKeyPackageRecoveryAvailable)
        ),
        "reference plaintext result {plain:?}"
    );
    assert!(
        matches!(
            encrypted,
            Err(AppError::AccountSetupKeyPackageRecoveryAvailable)
        ),
        "{encrypted:?}"
    );
    assert_eq!(home.account(&label).unwrap(), account);
    assert!(home.account(&label).unwrap().signed_out);
    assert!(!marker.exists(), "no key-security marker may be written");
    assert!(home.account_dir(&label).exists());
    assert!(home.load_signing_keys(&label).unwrap().secret_key() == &secret);
    runtime.shutdown_and_close().await.unwrap();
}

/// Account B stored under a custom label equal to key A's public-key hex must
/// not be reactivated or marked by a login with A's backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_encrypted_does_not_reactivate_a_different_signed_out_account_with_a_colliding_label()
{
    let key_a = nostr::prelude::Keys::generate();
    let key_b = nostr::prelude::Keys::generate();
    let id_a = key_a.public_key().to_hex();
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    serve_relay_lists(&network, &key_a);
    let first = runtime(directory.path(), network.clone());
    let home = first.accounts().app.account_home();
    home.import_account_idempotent(&id_a, &key_b.secret_key().to_secret_hex())
        .unwrap();
    home.set_account_signed_out(&id_a, true).unwrap();
    let before = home.account(&id_a).unwrap();
    assert_eq!(before.account_id_hex, key_b.public_key().to_hex());
    let security = home.key_security_byte(&id_a).unwrap();
    let marker = home.account_dir(&id_a).join("key-security.json");
    let marker_before = std::fs::read(&marker).ok();

    let result = login_weak_encrypted(&first, &key_a, None).await;

    assert!(result.is_err(), "{result:?}");
    assert_eq!(home.account(&id_a).unwrap(), before);
    assert!(home.account(&id_a).unwrap().signed_out);
    assert_eq!(home.key_security_byte(&id_a).unwrap(), security);
    assert_eq!(std::fs::read(&marker).ok(), marker_before);
    first.shutdown_and_close().await.unwrap();

    // The exact match still reactivates and marks.
    let directory = tempfile::tempdir().unwrap();
    let network = Arc::new(Network::default());
    serve_relay_lists(&network, &key_a);
    let runtime = runtime(directory.path(), network);
    let home = runtime.accounts().app.account_home();
    home.import_nostr_account(&key_a.secret_key().to_secret_hex())
        .unwrap();
    home.set_account_signed_out(&id_a, true).unwrap();
    let result = login_weak_encrypted(&runtime, &key_a, None).await.unwrap();
    assert_eq!(result.account.account_id_hex, id_a);
    assert!(!home.account(&id_a).unwrap().signed_out);
    assert_eq!(home.key_security_byte(&id_a).unwrap(), 0x00);
    runtime.shutdown_and_close().await.unwrap();
}

/// Account B stored under a custom label equal to key A's public-key hex must
/// not receive A's weak marker, and A's backup creates no account for A.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn begin_encrypted_onboarding_does_not_mark_a_different_account_with_a_colliding_label() {
    let key_a = nostr::prelude::Keys::generate();
    let key_b = nostr::prelude::Keys::generate();
    let id_a = key_a.public_key().to_hex();
    let weak_backup = || test_ncryptsec(&key_a, "test123", nostr::nips::nip49::KeySecurity::Weak);

    let directory = tempfile::tempdir().unwrap();
    let first = runtime(directory.path(), Arc::new(Network::default()));
    let home = first.accounts().app.account_home();
    home.import_account_idempotent(&id_a, &key_b.secret_key().to_secret_hex())
        .unwrap();
    home.set_account_signed_out(&id_a, true).unwrap();
    let before = home.account(&id_a).unwrap();
    assert_eq!(before.account_id_hex, key_b.public_key().to_hex());
    let security = home.key_security_byte(&id_a).unwrap();
    let marker = home.account_dir(&id_a).join("key-security.json");
    let marker_before = std::fs::read(&marker).ok();
    let checkpoint = home.account_onboarding(&id_a).ok();

    let result = first
        .accounts()
        .account_setup()
        .begin_encrypted_onboarding(weak_backup(), Zeroizing::new("test123".into()), options())
        .await;

    assert!(result.is_err(), "{result:?}");
    assert_eq!(home.account(&id_a).unwrap(), before);
    assert!(home.account(&id_a).unwrap().signed_out);
    assert_eq!(home.key_security_byte(&id_a).unwrap(), security);
    assert_eq!(std::fs::read(&marker).ok(), marker_before);
    assert_eq!(home.account_onboarding(&id_a).ok(), checkpoint);
    assert_eq!(home.accounts().unwrap().len(), 1, "no account for A");
    first.shutdown_and_close().await.unwrap();

    // Control: A's own account (label = A's hex) with a ready onboarding
    // checkpoint, signed out, is marked by the same call.
    let (_dir, second, _network, keys_a, id) = fixture().await;
    let manager = second.accounts();
    let home = manager.app.account_home();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in &mut checkpoint.snapshot.steps {
        step.status = OnboardingStatus::Passed;
    }
    checkpoint.snapshot.ready = true;
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    home.set_account_signed_out(&id, true).unwrap();
    assert_ne!(home.key_security_byte(&id).unwrap(), 0x00);
    let snapshot = manager
        .account_setup()
        .begin_encrypted_onboarding(
            test_ncryptsec(&keys_a, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            options(),
        )
        .await
        .unwrap();
    assert_eq!(snapshot.account_id_hex, id);
    assert_eq!(home.key_security_byte(&id).unwrap(), 0x00);
    second.shutdown_and_close().await.unwrap();
}

/// When the weak marker cannot be written for an existing signed-out account,
/// the failed restart must leave no resumable checkpoint that could reactivate
/// the account without the marker.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_onboarding_marker_failure_leaves_no_restarted_checkpoint_or_active_account() {
    let (_dir, runtime, _network, keys, id) = fixture().await;
    let manager = runtime.accounts();
    let home = manager.app.account_home();
    let mut checkpoint = manager
        .setup_records()
        .onboarding_checkpoint(&id)
        .unwrap()
        .unwrap();
    for step in &mut checkpoint.snapshot.steps {
        step.status = OnboardingStatus::Passed;
    }
    checkpoint.snapshot.ready = true;
    manager
        .account_setup()
        .save_onboarding(&mut checkpoint)
        .unwrap();
    home.set_account_signed_out(&id, true).unwrap();
    let account = home.account(&id).unwrap();
    let checkpoint = home.account_onboarding(&id).unwrap();
    // A non-empty directory where the marker file belongs: Unix cannot rename
    // a file onto it. Windows renames an existing path aside, so the write can
    // succeed there; hence this test is Unix-only.
    let obstacle = home.account_dir(&id).join("key-security.json");
    std::fs::create_dir_all(&obstacle).unwrap();
    std::fs::write(obstacle.join("keep"), b"x").unwrap();

    let result = manager
        .account_setup()
        .begin_encrypted_onboarding(
            test_ncryptsec(&keys, "test123", nostr::nips::nip49::KeySecurity::Weak),
            Zeroizing::new("test123".into()),
            options(),
        )
        .await;

    assert!(result.is_err(), "{result:?}");
    // Stricter form: the failed attempt changed neither the checkpoint nor
    // the sign-out, so no later run can activate the account unmarked.
    assert_eq!(home.account_onboarding(&id).unwrap(), checkpoint);
    assert_eq!(home.account(&id).unwrap(), account);
    assert!(home.account(&id).unwrap().signed_out);
    runtime.shutdown_and_close().await.unwrap();
}

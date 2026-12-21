use super::*;
use tokio::time::{sleep, timeout};

const DISCOVERY: &str = "wss://directory.example";
const OUTBOX: &str = "wss://outbox.example";

pub(crate) async fn discovery_fixture(
    count: usize,
) -> (
    tempfile::TempDir,
    MarmotApp,
    Vec<AccountSummary>,
    Arc<MemberResolutionDirectoryFetcher>,
) {
    let fixture = member_resolution_fixture(count, false).await;
    let events = fixture.3.events.lock().unwrap().clone();
    let mut discovery = events
        .iter()
        .filter(|event| event.kind != KIND_NIP65_RELAY_LIST)
        .cloned()
        .collect::<Vec<_>>();
    for account in &fixture.2 {
        discovery.push(NostrTransportEvent::new_unsigned(
            account.account_id_hex.clone(),
            KIND_NIP65_RELAY_LIST,
            vec![vec!["r".into(), OUTBOX.into(), "write".into()]],
            String::new(),
            &cgka_traits::SystemWallClock,
        ));
    }
    let outbox = discovery
        .iter()
        .filter(|event| event.kind != KIND_MARMOT_KEY_PACKAGE)
        .cloned()
        .collect::<Vec<_>>();
    fixture
        .3
        .events_by_endpoint
        .lock()
        .unwrap()
        .extend([(DISCOVERY.into(), discovery), (OUTBOX.into(), outbox)]);
    fixture
}

fn package(
    fetcher: &MemberResolutionDirectoryFetcher,
    account: &AccountSummary,
) -> NostrTransportEvent {
    fetcher.events_by_endpoint.lock().unwrap()[DISCOVERY]
        .iter()
        .find(|event| {
            event.kind == KIND_MARMOT_KEY_PACKAGE && event.pubkey == account.account_id_hex
        })
        .unwrap()
        .clone()
}

fn signed_deletion(
    app: &MarmotApp,
    account: &AccountSummary,
    name: &str,
    value: String,
    created_at: u64,
) -> NostrTransportEvent {
    let event = EventBuilder::new(Kind::from(5), "")
        .tags([Tag::custom(name, [value])])
        .custom_created_at(NostrTimestamp::from_secs(created_at))
        .finalize(
            &app.account_home()
                .load_signing_keys(&account.label)
                .unwrap(),
        )
        .unwrap();
    NostrTransportEvent::from_nostr_event(&event).unwrap()
}

fn assert_discovery_proofs(
    fetcher: &MemberResolutionDirectoryFetcher,
    accounts: &[AccountSummary],
) {
    let requests = std::mem::take(&mut *fetcher.requests.lock().unwrap());
    let mut proven = std::collections::BTreeSet::new();
    for request in &requests {
        assert!(!request.queries.is_empty());
        if !request.queries.iter().all(|q| q.kind == 5) {
            continue;
        }
        for endpoint in [OUTBOX, DISCOVERY] {
            assert!(request.endpoints.iter().any(|e| e.0 == endpoint));
        }
        assert_eq!(request.queries.len(), 2);
        let author = &request.queries[0].authors[0];
        let account = accounts
            .iter()
            .find(|a| a.account_id_hex == *author)
            .unwrap();
        let published = package(fetcher, account);
        let coordinate = format!("30443:{author}:{}", published.tag_value("d").unwrap());
        for reference in [('e', published.id), ('a', coordinate)] {
            assert!(request.queries.iter().any(|q| q.limit == 1
                && q.authors == std::slice::from_ref(author)
                && q.reference.as_ref() == Some(&reference)));
        }
        proven.insert(author);
    }
    for account in accounts {
        assert!(proven.contains(&account.account_id_hex));
        assert!(requests.iter().any(|request| {
            matches!(request.endpoints.as_slice(), [endpoint] if endpoint.0 == DISCOVERY)
                && request.queries.iter().any(|q| {
                    q.kind == KIND_MARMOT_KEY_PACKAGE && q.authors.contains(&account.account_id_hex)
                })
        }));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_supports_prewarm_and_multi_member_lookup() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(2).await;
    let refs = accounts
        .iter()
        .map(|account| account.account_id_hex.as_str())
        .collect::<Vec<_>>();
    let prewarm = app
        .directory()
        .prewarm_group_member_key_packages(&refs)
        .await
        .unwrap();
    assert_eq!(prewarm.requested_members, 2);
    assert_eq!(prewarm.unique_members, 2);
    assert_eq!(prewarm.network_resolved_members, 2);
    assert_eq!(prewarm.reused_members, 0);
    assert_discovery_proofs(&fetcher, &accounts);
    let packages = crate::tests::test_resolve_member_key_packages(&app.directory(), &refs)
        .await
        .unwrap();
    assert_eq!(packages.len(), 2);
    for account in &accounts {
        let published = package(&fetcher, account);
        assert!(packages.iter().any(|kp| hex::encode(
            kp.source.as_ref().unwrap().event_id.as_slice()
        ) == published.id));
    }
    assert_discovery_proofs(&fetcher, &accounts);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_keeps_advertised_success_free_of_supplementary_reads() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let published = package(&fetcher, &accounts[0]);
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .get_mut(OUTBOX)
        .unwrap()
        .push(published);
    crate::tests::test_resolve_member_key_packages(
        &app.directory(),
        &[&accounts[0].account_id_hex],
    )
    .await
    .unwrap();
    {
        let requests = fetcher.requests.lock().unwrap();
        assert!(
            !requests
                .iter()
                .any(|r| r.queries.iter().all(|q| q.kind == 5))
        );
        assert!(!requests.iter().any(
            |r| r.endpoints.contains(&TransportEndpoint(DISCOVERY.into()))
                && r.queries.iter().any(|q| q.kind == KIND_MARMOT_KEY_PACKAGE)
        ));
    }
    // The direct diagnostic normal path also avoids supplementary package and
    // deletion reads once the advertised package succeeds.
    fetcher.requests.lock().unwrap().clear();
    app.directory()
        .fetch_latest_key_package_for_account_id(&accounts[0].account_id_hex, vec![])
        .await
        .unwrap();
    let requests = fetcher.requests.lock().unwrap();
    assert!(
        !requests
            .iter()
            .any(|request| request.queries.iter().all(|query| query.kind == 5))
    );
    assert!(!requests.iter().any(|request| {
        request
            .endpoints
            .contains(&TransportEndpoint(DISCOVERY.into()))
            && request
                .queries
                .iter()
                .any(|query| query.kind == KIND_MARMOT_KEY_PACKAGE)
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_honors_signed_event_and_coordinate_deletions() {
    for name in ["e", "a"] {
        let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
        let account = &accounts[0];
        let published = package(&fetcher, account);
        let value = if name == "e" {
            published.id.clone()
        } else {
            format!(
                "30443:{}:{}",
                account.account_id_hex,
                published.tag_value("d").unwrap()
            )
        };
        let deletion = signed_deletion(&app, account, name, value, published.created_at);
        fetcher
            .events_by_endpoint
            .lock()
            .unwrap()
            .get_mut(OUTBOX)
            .unwrap()
            .push(deletion);
        assert!(matches!(
            crate::tests::test_resolve_member_key_packages(
                &app.directory(),
                &[&account.account_id_hex]
            )
            .await,
            Err(DirectoryError::MissingKeyPackage { .. })
        ));
        assert!(matches!(
            app.directory()
                .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
                .await,
            Err(DirectoryError::MissingKeyPackage { .. })
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_keeps_a_newer_package_after_coordinate_deletion() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let published = package(&fetcher, account);
    let deletion = signed_deletion(
        &app,
        account,
        "a",
        format!(
            "30443:{}:{}",
            account.account_id_hex,
            published.tag_value("d").unwrap()
        ),
        published.created_at - 1,
    );
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .get_mut(OUTBOX)
        .unwrap()
        .push(deletion);
    crate::tests::test_resolve_member_key_packages(&app.directory(), &[&account.account_id_hex])
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_does_not_revive_a_newer_malformed_or_deleted_slot() {
    for delete_newest in [false, true] {
        let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
        let account = &accounts[0];
        let mut newest = package(&fetcher, account);
        newest.created_at += 1;
        newest.id = "f1".repeat(32);
        if !delete_newest {
            newest.content = "not a KeyPackage".into();
        }
        fetcher
            .events_by_endpoint
            .lock()
            .unwrap()
            .get_mut(OUTBOX)
            .unwrap()
            .push(newest.clone());
        // A valid advertised winner is intentionally not subject to the new
        // recovery path. Force it to be rejected by the existing selector so
        // the discovery stage must retain its same-slot barrier.
        if delete_newest {
            newest.content = "not a KeyPackage".into();
            let mut endpoints = fetcher.events_by_endpoint.lock().unwrap();
            *endpoints.get_mut(OUTBOX).unwrap().last_mut().unwrap() = newest.clone();
            drop(endpoints);
            let deletion =
                signed_deletion(&app, account, "e", newest.id.clone(), newest.created_at);
            fetcher
                .events_by_endpoint
                .lock()
                .unwrap()
                .get_mut(OUTBOX)
                .unwrap()
                .push(deletion);
        }
        assert!(matches!(
            crate::tests::test_resolve_member_key_packages(
                &app.directory(),
                &[&account.account_id_hex]
            )
            .await,
            Err(DirectoryError::InvalidKeyPackageEvent(_))
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_unknown_coverage_is_retryable_and_can_recover_after_route_repair() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    *fetcher.incomplete_endpoint.lock().unwrap() = Some(OUTBOX.into());
    *fetcher.incomplete_query_kind.lock().unwrap() = Some(5);
    assert!(matches!(
        crate::tests::test_resolve_member_key_packages(
            &app.directory(),
            &[&accounts[0].account_id_hex]
        )
        .await,
        Err(DirectoryError::DirectoryLookupIncomplete(_))
    ));
    *fetcher.incomplete_endpoint.lock().unwrap() = None;
    crate::tests::test_resolve_member_key_packages(
        &app.directory(),
        &[&accounts[0].account_id_hex],
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_direct_lookup_uses_explicit_bootstrap_discovery() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let events = fetcher.events_by_endpoint.lock().unwrap()[DISCOVERY].clone();
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .insert("wss://explicit.example".into(), events);
    let fetched = app
        .directory()
        .fetch_latest_key_package_for_account_id(
            &npub_for_account_id_lossy(&accounts[0].account_id_hex),
            vec![TransportEndpoint("wss://explicit.example".into())],
        )
        .await
        .unwrap();
    assert_eq!(fetched.account_id_hex, accounts[0].account_id_hex);
    let requests = fetcher.requests.lock().unwrap();
    assert!(requests.iter().any(|request| {
        request.endpoints == vec![TransportEndpoint("wss://explicit.example".into())]
            && request
                .queries
                .iter()
                .any(|query| query.kind == KIND_MARMOT_KEY_PACKAGE)
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_ignores_many_unrelated_deletions() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let published = package(&fetcher, account);
    let created_at = published.created_at;
    let deletions = (0..64)
        .map(|index| signed_deletion(&app, account, "e", format!("{index:064x}"), created_at))
        .collect::<Vec<_>>();
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .get_mut(OUTBOX)
        .unwrap()
        .extend(deletions);
    let packages = crate::tests::test_resolve_member_key_packages(
        &app.directory(),
        &[&account.account_id_hex],
    )
    .await
    .unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(
        hex::encode(packages[0].source.as_ref().unwrap().event_id.as_slice()),
        published.id
    );
    assert_discovery_proofs(&fetcher, &accounts);
}

/// A deletion request read with the KeyPackages counts even when the scoped
/// deletion reads that follow come back empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_keeps_deletions_read_with_the_key_packages() {
    for membership in [true, false] {
        let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
        let account = &accounts[0];
        let published = package(&fetcher, account);
        let deletion = signed_by_account(
            &app,
            account,
            NostrTransportEvent::new_unsigned_at(
                account.account_id_hex.clone(),
                5,
                vec![
                    vec!["e".into(), published.id.clone()],
                    vec!["k".into(), KIND_MARMOT_KEY_PACKAGE.to_string()],
                ],
                String::new(),
                published.created_at,
            ),
        );
        fetcher
            .events_by_endpoint
            .lock()
            .unwrap()
            .get_mut(DISCOVERY)
            .unwrap()
            .push(deletion);
        fetcher
            .empty_deletion_proofs
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let missing = if membership {
            matches!(
                crate::tests::test_resolve_member_key_packages(
                    &app.directory(),
                    &[&account.account_id_hex]
                )
                .await,
                Err(DirectoryError::MissingKeyPackage { .. })
            )
        } else {
            matches!(
                app.directory()
                    .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
                    .await,
                Err(DirectoryError::MissingKeyPackage { .. })
            )
        };
        assert!(missing, "membership: {membership}");
    }
}

/// Recovery proves every device it selects, more than its revocation budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_proves_every_device_found_only_in_discovery() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let now = unix_now_seconds();
    let devices = (0..15)
        .map(|index| {
            let mut event = member_resolution_key_package_event(
                account,
                package_expiring_at(&app, account, now + 3_000, true),
            );
            event.tags.iter_mut().find(|tag| tag[0] == "d").unwrap()[1] = format!("device-{index}");
            event.created_at = now - index;
            signed_by_account(&app, account, event)
        })
        .collect::<Vec<_>>();
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        let discovery = routes.get_mut(DISCOVERY).unwrap();
        discovery.retain(|event| event.kind != KIND_MARMOT_KEY_PACKAGE);
        discovery.extend(devices.iter().cloned());
    }
    let packages = crate::tests::test_resolve_member_key_packages(
        &app.directory(),
        &[&account.account_id_hex],
    )
    .await
    .unwrap();
    assert_eq!(
        packages
            .iter()
            .map(|package| hex::encode(package.source.as_ref().unwrap().event_id.as_slice()))
            .collect::<Vec<_>>(),
        devices
            .iter()
            .map(|event| event.id.clone())
            .collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_ignores_wrong_author_and_unsigned_deletions() {
    let (_directory, mut app, accounts, fetcher) = discovery_fixture(2).await;
    let account = &accounts[0];
    let published = package(&fetcher, account);
    let wrong_author = signed_deletion(
        &app,
        &accounts[1],
        "e",
        published.id.clone(),
        published.created_at,
    );
    let unsigned = NostrTransportEvent::new_unsigned_at(
        account.account_id_hex.clone(),
        5,
        vec![vec!["e".into(), published.id.clone()]],
        String::new(),
        published.created_at,
    );
    struct UnfilteredProofs {
        directory: Arc<MemberResolutionDirectoryFetcher>,
        pending: std::sync::Mutex<Vec<NostrTransportEvent>>,
    }

    #[async_trait]
    impl transport_nostr::DirectoryRelayFetcher for UnfilteredProofs {
        async fn fetch_directory_events(
            &self,
            request: transport_nostr::DirectoryFetchRequest,
        ) -> Result<Vec<transport_nostr::DirectoryRelayEventRecord>, String> {
            self.directory.fetch_directory_events(request).await
        }

        async fn fetch_directory_events_with_completion(
            &self,
            request: transport_nostr::DirectoryFetchRequest,
        ) -> Result<transport_nostr::DirectoryFetchOutcome, String> {
            let proof = request
                .queries
                .iter()
                .any(|q| matches!(q.reference, Some(('e', _))) && q.kind == 5);
            let mut outcome = self
                .directory
                .fetch_directory_events_with_completion(request)
                .await?;
            if proof {
                outcome
                    .records
                    .extend(self.pending.lock().unwrap().drain(..).map(|event| {
                        transport_nostr::DirectoryRelayEventRecord {
                            endpoints: vec![TransportEndpoint(OUTBOX.into())],
                            event,
                        }
                    }));
            }
            Ok(outcome)
        }
    }

    let proofs = Arc::new(UnfilteredProofs {
        directory: fetcher,
        pending: std::sync::Mutex::new(vec![wrong_author, unsigned]),
    });
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        Some(Duration::from_secs(120)),
        Arc::new(ScriptedPushRelayClient::default()),
        proofs.clone(),
        false,
    );
    let ids = [account.account_id_hex.as_str()];
    let packages = crate::tests::test_resolve_member_key_packages(&app.directory(), &ids)
        .await
        .unwrap();
    assert!(proofs.pending.lock().unwrap().is_empty());
    assert_eq!(packages.len(), 1);
    assert_eq!(
        hex::encode(packages[0].source.as_ref().unwrap().event_id.as_slice()),
        published.id
    );
    let valid = signed_deletion(&app, account, "e", published.id, published.created_at);
    proofs.pending.lock().unwrap().push(valid);
    assert!(matches!(
        crate::tests::test_resolve_member_key_packages(&app.directory(), &ids).await,
        Err(DirectoryError::MissingKeyPackage { .. })
    ));
    assert!(proofs.pending.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_does_not_resurrect_an_older_slot_after_revoking_its_winner() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let old = package(&fetcher, account);
    let mut malformed = old.clone();
    malformed.created_at += 1;
    malformed.id = "f1".repeat(32);
    malformed.content = "invalid".into();
    let mut winner = old.clone();
    winner.created_at += 2;
    winner.id = "f2".repeat(32);
    let deletion = signed_deletion(&app, account, "e", winner.id.clone(), winner.created_at);
    {
        let mut endpoints = fetcher.events_by_endpoint.lock().unwrap();
        endpoints
            .get_mut(OUTBOX)
            .unwrap()
            .extend([malformed, deletion]);
        endpoints.get_mut(DISCOVERY).unwrap().push(winner);
    }
    assert!(matches!(
        crate::tests::test_resolve_member_key_packages(
            &app.directory(),
            &[&account.account_id_hex]
        )
        .await,
        Err(DirectoryError::MissingKeyPackage { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_mixed_batch_preserves_first_failed_recipient() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(3).await;
    {
        let mut endpoints = fetcher.events_by_endpoint.lock().unwrap();
        endpoints.get_mut(DISCOVERY).unwrap().retain(|event| {
            event.kind != KIND_MARMOT_KEY_PACKAGE || event.pubkey == accounts[0].account_id_hex
        });
    }
    let result = crate::tests::test_resolve_member_key_packages(
        &app.directory(),
        &[
            &accounts[0].account_id_hex,
            &accounts[2].account_id_hex,
            &accounts[1].account_id_hex,
        ],
    )
    .await;
    assert!(
        matches!(result, Err(DirectoryError::MissingKeyPackage { account, reason: crate::MissingKeyPackageReason::NotFound }) if account == accounts[2].account_id_hex)
    );
}

// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn invite_recovery_direct_lookup_and_membership_share_bounded_waits() {
    for (direct, kind) in [
        (true, KIND_MARMOT_KEY_PACKAGE),
        (false, KIND_MARMOT_KEY_PACKAGE),
        (true, 5),
        (false, 5),
    ] {
        let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
        let (entered, release) = fetcher.hold_fetches_for_kind(kind);
        tokio::time::pause();
        let target = accounts[0].account_id_hex.clone();
        let task = tokio::spawn(async move {
            if direct {
                app.directory()
                    .fetch_latest_key_package_for_account_id(&target, vec![])
                    .await
                    .map(|_| ())
            } else {
                crate::tests::test_resolve_member_key_packages(&app.directory(), &[&target])
                    .await
                    .map(|_| ())
            }
        });
        entered.notified().await;
        tokio::time::advance(Duration::from_secs(51)).await;
        assert!(matches!(
            task.await.unwrap(),
            Err(DirectoryError::DirectoryLookupIncomplete(_))
        ));
        release.notify_one();
        tokio::time::resume();
    }
}

// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn resolution_deadline_names_the_member_whose_lookup_did_not_finish() {
    let (_directory, app, accounts, fetcher) = member_resolution_fixture(2, true).await;
    // Only the first KeyPackage fetch holds; split relays order accounts[0]'s
    // relay first, so the member listed first finishes and the second stalls.
    let (entered, release) = fetcher.hold_fetches_for_kind(KIND_MARMOT_KEY_PACKAGE);
    tokio::time::pause();
    let members = [
        accounts[1].account_id_hex.clone(),
        accounts[0].account_id_hex.clone(),
    ];
    let task = tokio::spawn(async move {
        crate::tests::test_resolve_member_key_packages(
            &app.directory(),
            &[&members[0], &members[1]],
        )
        .await
        .map(|_| ())
    });
    entered.notified().await;
    // Let the paused clock reach the deadline on its own, so the finished
    // member's pending journal work completes first.
    tokio::time::sleep(Duration::from_secs(51)).await;
    let error = task.await.unwrap().unwrap_err();
    assert!(
        matches!(&error, DirectoryError::DirectoryLookupIncomplete(id) if *id == accounts[0].account_id_hex),
        "the finished member must not be blamed: {error:?}"
    );
    assert!(!error.to_string().contains(&accounts[0].account_id_hex));
    release.notify_one();
    tokio::time::resume();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_cancellation_does_not_admit_an_unverified_package() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let id = accounts[0].account_id_hex.clone();
    let (entered, release) = fetcher.hold_fetches_for_kind(5);
    let copy = app.clone();
    let target = id.clone();
    let task = tokio::spawn(async move {
        crate::tests::test_resolve_member_key_packages(&copy.directory(), &[&target]).await
    });
    entered.notified().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(
        app.directory()
            .directory_entry_for_account_id(&id)
            .unwrap()
            .and_then(|entry| entry.key_package)
            .is_none()
    );
    release.notify_one();
    crate::tests::test_resolve_member_key_packages(&app.directory(), &[&id])
        .await
        .unwrap();
    assert!(
        app.directory()
            .directory_entry_for_account_id(&id)
            .unwrap()
            .unwrap()
            .key_package
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_limits_safe_canonical_supplementary_endpoints() {
    let (_directory, mut app, accounts, fetcher) = discovery_fixture(1).await;
    let id = &accounts[0].account_id_hex;
    app.directory()
        .fetch_account_relay_list_status_for_account_id(
            id,
            vec![TransportEndpoint(DISCOVERY.into())],
        )
        .await
        .unwrap();
    app.inner_mut().config.directory_relay_urls = vec![
        format!("{OUTBOX}/"),
        "ws://127.0.0.1:9876".into(),
        "not a relay".into(),
        DISCOVERY.into(),
        format!("{DISCOVERY}/"),
    ];
    app.inner_mut()
        .config
        .directory_relay_urls
        .extend((0..20).map(|i| format!("wss://extra-{i}.example")));
    fetcher.requests.lock().unwrap().clear();
    app.directory()
        .fetch_latest_key_package_for_account_id(id, vec![])
        .await
        .unwrap();
    let requests = fetcher.requests.lock().unwrap();
    let supplementary = requests
        .iter()
        .find(|request| {
            request
                .queries
                .iter()
                .any(|query| query.kind == KIND_MARMOT_KEY_PACKAGE)
                && request
                    .endpoints
                    .iter()
                    .any(|endpoint| endpoint.0 == DISCOVERY)
        })
        .unwrap();
    assert_eq!(supplementary.endpoints.len(), 8);
    assert_eq!(
        supplementary
            .endpoints
            .iter()
            .map(|endpoint| nostr_sdk::prelude::RelayUrl::parse(&endpoint.0).unwrap())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        8
    );
    assert!(
        !supplementary
            .endpoints
            .iter()
            .any(|endpoint| endpoint.0.contains("127.0.0.1")
                || nostr_sdk::prelude::RelayUrl::parse(&endpoint.0).ok()
                    == nostr_sdk::prelude::RelayUrl::parse(OUTBOX).ok()
                || endpoint.0 == "not a relay")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_preserves_only_unrevoked_future_record_cache_fallback() {
    for revoke_cached in [false, true] {
        let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
        let account = &accounts[0];
        let cached = app
            .directory()
            .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
            .await
            .unwrap();
        let published = package(&fetcher, account);
        let mut future = published.clone();
        future.created_at = u64::MAX;
        future.id = "f3".repeat(32);
        let mut revoked = published.clone();
        if !revoke_cached {
            revoked
                .tags
                .iter_mut()
                .find(|tag| tag.first().is_some_and(|key| key == "d"))
                .unwrap()[1] = "independent-slot".into();
            revoked.id = "f4".repeat(32);
        }
        let deletion = signed_deletion(
            &app,
            account,
            "a",
            format!(
                "30443:{}:{}",
                account.account_id_hex,
                revoked.tag_value("d").unwrap()
            ),
            revoked.created_at,
        );
        {
            let mut endpoints = fetcher.events_by_endpoint.lock().unwrap();
            endpoints
                .get_mut(DISCOVERY)
                .unwrap()
                .retain(|event| event.kind != KIND_MARMOT_KEY_PACKAGE);
            endpoints
                .get_mut(DISCOVERY)
                .unwrap()
                .extend([future, revoked, deletion]);
        }
        let result = app
            .directory()
            .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
            .await;
        if revoke_cached {
            assert!(matches!(
                result,
                Err(DirectoryError::MissingKeyPackage { .. })
            ));
        } else {
            assert_eq!(
                result.unwrap().key_package_event_id,
                cached.key_package_event_id
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_group_preflight_keeps_failed_roster_unchanged_and_allows_retry() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let member = &accounts[0];
    let published = package(&fetcher, member);
    let deletion = signed_deletion(
        &app,
        member,
        "e",
        published.id.clone(),
        published.created_at,
    );
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .get_mut(OUTBOX)
        .unwrap()
        .push(deletion);
    let inviter = app.account_home().create_account("creator").unwrap();
    let mut client = app.client(&inviter.label).await.unwrap();
    let group = client
        .create_group("Recovery preflight", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let before = client.group_mls_state(&group).unwrap();
    let result = client
        .invite_members(&group, &[&member.account_id_hex])
        .await
        .unwrap();
    assert_eq!(result.operation, None);
    assert_eq!(
        result.member_outcomes,
        vec![MemberResolutionOutcome {
            account_id_hex: member.account_id_hex.clone(),
            status: MemberResolutionStatus::MissingKeyPackage,
            selected_device_count: 0,
        }]
    );
    let after = client.group_mls_state(&group).unwrap();
    assert_eq!(after.member_count, before.member_count);
    assert_eq!(after.epoch, before.epoch);
    // A known deletion stays a deletion even if a relay stops serving it, so
    // the retry needs a package the member publishes again.
    let republished = member_resolution_key_package_event(
        member,
        fresh_key_package_for_account_in_suite(
            &app,
            member,
            client.runtime.group_ciphersuite_id(&group).unwrap(),
        ),
    );
    let mut tags = republished.tags;
    tags.iter_mut().find(|tag| tag[0] == "d").unwrap()[1] = "republished".into();
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .get_mut(OUTBOX)
        .unwrap()
        .push(NostrTransportEvent::new_unsigned_at(
            republished.pubkey,
            republished.kind,
            tags,
            republished.content,
            republished.created_at,
        ));
    client
        .invite_members(&group, &[&member.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert_eq!(client.group_mls_state(&group).unwrap().member_count, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_runtime_ready_account_group_creation_uses_discovery_only_packages() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    app.account_home().create_account("creator").unwrap();
    // This regression starts with ready local accounts; the separate cold-start
    // runtime test retains the production account-opening deadline.
    for label in [accounts[0].label.as_str(), "creator"] {
        drop(
            app.local_client_with_relay_plane(label, &app.inner.relay_plane, None)
                .await
                .unwrap(),
        );
    }
    assert!(fetcher.requests.lock().unwrap().iter().all(|request| {
        request
            .queries
            .iter()
            .all(|query| query.kind != 5 && query.kind != KIND_MARMOT_KEY_PACKAGE)
    }));
    fetcher.requests.lock().unwrap().clear();
    let runtime = MarmotAppRuntime::new(app.clone());
    let group = runtime
        .create_group_with_options(
            "creator",
            "Discovery invitation",
            &[npub_for_account_id_lossy(&accounts[0].account_id_hex)],
            AppCreateGroupOptions::default(),
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let roster = runtime.group_members("creator", &group).await.unwrap();
    assert_eq!(roster.len(), 2);
    assert!(
        roster
            .iter()
            .any(|entry| entry.member_id_hex == accounts[0].account_id_hex)
    );
    {
        let requests = fetcher.requests.lock().unwrap();
        for endpoint in [OUTBOX, DISCOVERY] {
            assert!(requests.iter().any(|request| {
                request.endpoints.iter().any(|route| route.0 == endpoint)
                    && request.queries.iter().any(|query| {
                        query.kind == KIND_MARMOT_KEY_PACKAGE
                            && query.authors.contains(&accounts[0].account_id_hex)
                    })
            }));
        }
        assert!(requests.iter().any(|request| {
            request
                .queries
                .iter()
                .any(|query| query.kind == 5 && query.reference.is_some())
        }));
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_preserves_known_malformed_error_on_incomplete_primary_empty_supplement() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let mut malformed = package(&fetcher, account);
    malformed.content = "invalid KeyPackage".into();
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .retain(|e| e.kind != KIND_MARMOT_KEY_PACKAGE);
        routes.get_mut(OUTBOX).unwrap().push(malformed);
    }
    *fetcher.incomplete_endpoint.lock().unwrap() = Some(OUTBOX.into());
    *fetcher.incomplete_query_kind.lock().unwrap() = Some(KIND_MARMOT_KEY_PACKAGE);
    assert!(matches!(
        crate::tests::test_resolve_member_key_packages(
            &app.directory(),
            &[&account.account_id_hex]
        )
        .await,
        Err(DirectoryError::InvalidKeyPackageEvent(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_incomplete_supplement_cannot_authorize_a_usable_copy() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    *fetcher.incomplete_endpoint.lock().unwrap() = Some(DISCOVERY.into());
    *fetcher.incomplete_query_kind.lock().unwrap() = Some(KIND_MARMOT_KEY_PACKAGE);
    assert!(matches!(
        crate::tests::test_resolve_member_key_packages(
            &app.directory(),
            &[&accounts[0].account_id_hex]
        )
        .await,
        Err(DirectoryError::DirectoryLookupIncomplete(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_verified_deletion_rejects_despite_other_incomplete_routes() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let published = package(&fetcher, account);
    let deletion = signed_deletion(&app, account, "e", published.id, published.created_at);
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .get_mut(OUTBOX)
        .unwrap()
        .push(deletion);
    *fetcher.incomplete_endpoint.lock().unwrap() = Some(DISCOVERY.into());
    *fetcher.incomplete_query_kind.lock().unwrap() = Some(5);
    assert!(matches!(
        crate::tests::test_resolve_member_key_packages(
            &app.directory(),
            &[&account.account_id_hex]
        )
        .await,
        Err(DirectoryError::MissingKeyPackage { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_revoked_preferred_slot_allows_an_independent_survivor() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let preferred = package(&fetcher, account);
    let mut alternate = preferred.clone();
    alternate.id = "a5".repeat(32);
    alternate.created_at -= 1;
    alternate
        .tags
        .iter_mut()
        .find(|t| t.first().is_some_and(|name| name == "d"))
        .unwrap()[1] = "alternative-slot".into();
    let deletion = signed_deletion(&app, account, "e", preferred.id, preferred.created_at);
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        routes.get_mut(DISCOVERY).unwrap().push(alternate.clone());
        routes.get_mut(OUTBOX).unwrap().push(deletion);
    }
    let recovered = app
        .directory()
        .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
        .await
        .unwrap();
    assert_eq!(recovered.key_package_event_id, alternate.id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_future_only_cache_requires_its_own_completed_deletion_proof() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let cached = app
        .directory()
        .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
        .await
        .unwrap();
    let mut future = package(&fetcher, account);
    future.created_at = u64::MAX;
    future.id = "a6".repeat(32);
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .retain(|e| e.kind != KIND_MARMOT_KEY_PACKAGE);
        routes.get_mut(OUTBOX).unwrap().push(future);
    }
    *fetcher.incomplete_endpoint.lock().unwrap() = Some(DISCOVERY.into());
    *fetcher.incomplete_query_kind.lock().unwrap() = Some(5);
    assert!(matches!(
        app.directory()
            .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
            .await,
        Err(DirectoryError::DirectoryLookupIncomplete(_))
    ));
    *fetcher.incomplete_endpoint.lock().unwrap() = None;
    assert_eq!(
        app.directory()
            .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
            .await
            .unwrap()
            .key_package_event_id,
        cached.key_package_event_id
    );
    let deletion = signed_deletion(
        &app,
        account,
        "e",
        cached.key_package_event_id,
        cached.created_at,
    );
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .get_mut(DISCOVERY)
        .unwrap()
        .push(deletion);
    assert!(matches!(
        app.directory()
            .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
            .await,
        Err(DirectoryError::MissingKeyPackage { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_incomplete_negative_without_new_routes_is_unknown() {
    let (_directory, mut app, accounts, fetcher) = discovery_fixture(1).await;
    let id = &accounts[0].account_id_hex;
    app.directory()
        .fetch_account_relay_list_status_for_account_id(
            id,
            vec![TransportEndpoint(DISCOVERY.into())],
        )
        .await
        .unwrap();
    app.inner_mut().config.directory_relay_urls = vec![OUTBOX.into()];
    for events in fetcher.events_by_endpoint.lock().unwrap().values_mut() {
        events.retain(|e| e.kind != KIND_MARMOT_KEY_PACKAGE);
    }
    *fetcher.incomplete_endpoint.lock().unwrap() = Some(OUTBOX.into());
    *fetcher.incomplete_query_kind.lock().unwrap() = Some(KIND_MARMOT_KEY_PACKAGE);
    assert!(matches!(
        app.directory()
            .fetch_latest_key_package_for_account_id(id, vec![])
            .await,
        Err(DirectoryError::DirectoryLookupIncomplete(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_candidate_budget_does_not_accept_an_unchecked_survivor() {
    let (_directory, mut app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let published = package(&fetcher, account);
    let mut copies = Vec::new();
    let mut deletions = Vec::new();
    for index in 0..14 {
        let mut event = published.clone();
        event.id = format!("{:064x}", 1000 + index);
        event.created_at -= index;
        event
            .tags
            .iter_mut()
            .find(|t| t.first().is_some_and(|name| name == "d"))
            .unwrap()[1] = format!("slot-{index}");
        if index < 13 {
            deletions.push(signed_deletion(
                &app,
                account,
                "e",
                event.id.clone(),
                event.created_at,
            ));
        }
        copies.push(event);
    }
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .retain(|e| e.kind != KIND_MARMOT_KEY_PACKAGE);
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .extend(copies[..7].iter().cloned());
        routes.insert(
            "wss://second-discovery.example".into(),
            copies[7..].to_vec(),
        );
        routes.get_mut(OUTBOX).unwrap().extend(deletions);
    }
    app.inner_mut().config.directory_relay_urls =
        vec![DISCOVERY.into(), "wss://second-discovery.example".into()];
    assert!(matches!(
        crate::tests::test_resolve_member_key_packages(
            &app.directory(),
            &[&account.account_id_hex]
        )
        .await,
        Err(DirectoryError::DirectoryLookupIncomplete(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_requires_complete_coverage_for_an_incompatibility_verdict() {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    app.account_home()
        .create_account("requirements-owner")
        .unwrap();
    let mut client = client_on_app_relay_plane(&app, "requirements-owner").await;
    let group = client
        .create_group("Compatibility diagnostics", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let requirements = client
        .runtime
        .session()
        .invite_key_package_requirements(&group)
        .unwrap();
    let package = fresh_key_package_with_components(
        &app,
        account,
        false,
        app.supported_app_component_ids()
            .into_iter()
            .filter(|id| *id != GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID)
            .collect(),
    )
    .await;
    let incompatible = member_resolution_key_package_event(account, package);
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .retain(|e| e.kind != KIND_MARMOT_KEY_PACKAGE);
        routes.get_mut(OUTBOX).unwrap().push(incompatible);
    }
    for supplement_error in [false, true] {
        *fetcher.incomplete_endpoint.lock().unwrap() = (!supplement_error).then(|| OUTBOX.into());
        *fetcher.incomplete_query_kind.lock().unwrap() = Some(KIND_MARMOT_KEY_PACKAGE);
        *fetcher.failing_endpoint.lock().unwrap() = supplement_error.then(|| DISCOVERY.into());
        *fetcher.failing_endpoint_kind.lock().unwrap() = Some(KIND_MARMOT_KEY_PACKAGE);
        let result = app
            .directory()
            .resolve_compatible_member_key_packages(
                vec![account.account_id_hex.clone()],
                &requirements,
                nostr_directory::MemberResolutionPurpose::CommitFresh,
                nostr_directory::MemberResolutionPolicy::Atomic,
            )
            .await;
        assert!(matches!(
            result,
            Err(DirectoryError::DirectoryLookupIncomplete(id)) if id == account.account_id_hex
        ));
    }
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        routes
            .get_mut(OUTBOX)
            .unwrap()
            .iter_mut()
            .find(|e| e.kind == KIND_MARMOT_KEY_PACKAGE)
            .unwrap()
            .content = "not base64".into();
    }
    assert!(matches!(
        crate::tests::test_resolve_member_key_packages(
            &app.directory(),
            &[&account.account_id_hex]
        )
        .await,
        Err(DirectoryError::InvalidKeyPackageEvent(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_diagnostic_cache_event_ids_are_canonical_or_ineligible() {
    for empty in [false, true] {
        let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
        let account = &accounts[0];
        let mut cached = app
            .directory()
            .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
            .await
            .unwrap();
        let mut future = package(&fetcher, account);
        future.created_at = u64::MAX;
        future.id = "a7".repeat(32);
        {
            let mut routes = fetcher.events_by_endpoint.lock().unwrap();
            routes
                .get_mut(DISCOVERY)
                .unwrap()
                .retain(|e| e.kind != KIND_MARMOT_KEY_PACKAGE);
            routes.get_mut(OUTBOX).unwrap().push(future);
        }
        // A newer cache record makes the fixture's proposed cache metadata
        // win the existing merge policy without changing protocol bytes.
        cached.created_at += 1;
        let canonical_id = cached.key_package_event_id.clone();
        cached.key_package_event_id = if empty {
            String::new()
        } else {
            canonical_id.to_ascii_uppercase()
        };
        app.directory()
            .remember_directory_key_package(&cached)
            .unwrap();
        let result = app
            .directory()
            .fetch_latest_key_package_for_account_id(&account.account_id_hex, vec![])
            .await;
        if empty {
            assert!(matches!(
                result,
                Err(DirectoryError::MissingKeyPackage { .. })
            ));
        } else {
            assert_eq!(result.unwrap().key_package_event_id, canonical_id);
        }
    }
}

async fn assert_recovery_keeps_checked_candidate_across_clock_boundary(membership: bool) {
    let (_directory, mut app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let published = package(&fetcher, account);
    let now = published.created_at;
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(now));
    app.inner_mut().directory_test_clock = Some(clock.clone());
    let future_at = now + app.inner.config.directory_max_future_skew.as_secs() + 1;
    let sign_candidate = |slot: &str, created_at: u64| {
        let mut tags = published.tags.clone();
        tags.iter_mut().find(|tag| tag[0] == "d").unwrap()[1] = slot.into();
        let event = EventBuilder::new(
            Kind::from(KIND_MARMOT_KEY_PACKAGE as u16),
            &published.content,
        )
        .tags(tags.into_iter().map(|tag| Tag::parse(tag).unwrap()))
        .custom_created_at(NostrTimestamp::from_secs(created_at))
        .finalize(
            &app.account_home()
                .load_signing_keys(&account.label)
                .unwrap(),
        )
        .unwrap();
        NostrTransportEvent::from_nostr_event(&event).unwrap()
    };
    let checked = sign_candidate("checked-slot", now);
    let future = sign_candidate("future-slot", future_at);
    let deletion = signed_deletion(&app, account, "e", future.id.clone(), future_at);
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .retain(|event| event.kind != KIND_MARMOT_KEY_PACKAGE);
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .extend([checked.clone(), future.clone()]);
        routes.get_mut(OUTBOX).unwrap().push(deletion);
    }
    let (entered, release) = fetcher.hold_fetches_for_kind(5);
    let lookup = {
        let app = app.clone();
        let account_id = account.account_id_hex.clone();
        tokio::spawn(async move {
            if membership {
                let packages = crate::tests::test_resolve_member_key_packages(
                    &app.directory(),
                    &[&account_id],
                )
                .await
                .unwrap();
                hex::encode(packages[0].source.as_ref().unwrap().event_id.as_slice())
            } else {
                app.directory()
                    .fetch_latest_key_package_for_account_id(&account_id, vec![])
                    .await
                    .unwrap()
                    .key_package_event_id
            }
        })
    };
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    // This advances the actual selection clock, not just Tokio's timeout clock.
    clock.store(now + 2, std::sync::atomic::Ordering::SeqCst);
    let records = [checked.clone(), future.clone()]
        .into_iter()
        .map(|event| RelayEventRecord {
            event,
            endpoints: vec![TransportEndpoint(DISCOVERY.into())],
        })
        .collect::<Vec<_>>();
    assert_eq!(
        crate::key_package_records::select_key_packages_from_records(
            &account.account_id_hex,
            &records,
            app.directory().directory_freshness_for_test(),
            None,
        )
        .unwrap()
        .value[0]
            .key_package_event_id,
        future.id
    );
    release.notify_one();
    let returned = tokio::time::timeout(Duration::from_secs(5), lookup)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        returned, checked.id,
        "must return the deletion-checked identity"
    );
    let requests = fetcher.requests.lock().unwrap();
    let proof_queries = requests
        .iter()
        .flat_map(|request| &request.queries)
        .filter(|query| query.kind == 5)
        .collect::<Vec<_>>();
    assert!(proof_queries.iter().any(|query| {
        query
            .reference
            .as_ref()
            .is_some_and(|(name, value)| *name == 'e' && value == &checked.id)
    }));
    assert!(!proof_queries.iter().any(|query| {
        query
            .reference
            .as_ref()
            .is_some_and(|(name, value)| *name == 'e' && value == &future.id)
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_membership_keeps_checked_candidate_across_clock_boundary() {
    assert_recovery_keeps_checked_candidate_across_clock_boundary(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_direct_lookup_keeps_checked_candidate_across_clock_boundary() {
    assert_recovery_keeps_checked_candidate_across_clock_boundary(false).await;
}

/// A KeyPackage for a new device of `account`, valid until `expires`.
pub(super) fn package_expiring_at(
    app: &MarmotApp,
    account: &AccountSummary,
    expires: u64,
    last_resort: bool,
) -> cgka_traits::engine::KeyPackage {
    use cgka_engine::account_identity_proof::account_identity_proof_component;
    use cgka_traits::app_components::{
        ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID, default_group_components,
        encode_components_list,
    };
    use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension};
    use openmls::prelude::{
        BasicCredential, Capabilities, Ciphersuite, CredentialType, CredentialWithKey,
        ExtensionType, Extensions, KeyPackage as MlsKeyPackage, Lifetime, MlsMessageOut,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use tls_codec::Serialize;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
    let identity = hex::decode(&account.account_id_hex).unwrap();
    let proof_signer = app
        .account_signer_for_summary(account)
        .unwrap()
        .as_proof_signer();
    let proof = account_identity_proof_component(
        &identity,
        &signer.to_public_vec(),
        ciphersuite,
        ciphersuite.signature_algorithm(),
        now,
        proof_signer.as_ref(),
    )
    .unwrap();
    let mut components = default_group_components();
    components.insert(APP_COMPONENTS_COMPONENT_ID);
    components.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    let mut dictionary = AppDataDictionary::new();
    dictionary.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&components),
    );
    dictionary.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, proof);
    let proof = Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary));
    let mut builder = MlsKeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[ciphersuite]),
            Some(&[ExtensionType::AppDataDictionary]),
            Some(&[openmls::prelude::ProposalType::AppDataUpdate]),
            Some(&[CredentialType::Basic]),
        ))
        .leaf_node_extensions(Extensions::single(proof).unwrap())
        .key_package_lifetime(Lifetime::init(now.saturating_sub(3600), expires));
    if last_resort {
        builder = builder.mark_as_last_resort();
    }
    let bundle = builder
        .build(
            ciphersuite,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(identity).into(),
                signature_key: signer.public().into(),
            },
        )
        .unwrap();
    let message: MlsMessageOut = bundle.key_package().clone().into();
    cgka_traits::engine::KeyPackage::new(message.tls_serialize_detached().unwrap())
        .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current)
}

async fn assert_recovery_does_not_switch_after_mls_expiry(membership: bool) {
    let (_directory, app, accounts, fetcher) = discovery_fixture(1).await;
    let account = &accounts[0];
    let mut alternative = package(&fetcher, account);
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 10;
    let mut checked = member_resolution_key_package_event(
        account,
        package_expiring_at(&app, account, expires, true),
    );
    checked.tags.iter_mut().find(|tag| tag[0] == "d").unwrap()[1] = "expiring-checked-slot".into();
    // The newer publication ranks first, so it is the one proven first.
    checked.created_at = alternative.created_at + 1;
    alternative
        .tags
        .iter_mut()
        .find(|tag| tag[0] == "d")
        .unwrap()[1] = "unchecked-revoked-slot".into();
    let sign = |event: NostrTransportEvent| {
        let signed = EventBuilder::new(Kind::from(KIND_MARMOT_KEY_PACKAGE as u16), event.content)
            .tags(event.tags.into_iter().map(|tag| Tag::parse(tag).unwrap()))
            .custom_created_at(NostrTimestamp::from_secs(event.created_at))
            .finalize(
                &app.account_home()
                    .load_signing_keys(&account.label)
                    .unwrap(),
            )
            .unwrap();
        NostrTransportEvent::from_nostr_event(&signed).unwrap()
    };
    let checked = sign(checked);
    let alternative = sign(alternative);
    let deleted = signed_deletion(
        &app,
        account,
        "e",
        alternative.id.clone(),
        alternative.created_at,
    );
    {
        let mut routes = fetcher.events_by_endpoint.lock().unwrap();
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .retain(|event| event.kind != KIND_MARMOT_KEY_PACKAGE);
        routes
            .get_mut(DISCOVERY)
            .unwrap()
            .extend([checked.clone(), alternative.clone()]);
        routes.get_mut(OUTBOX).unwrap().push(deleted);
    }
    let records = [checked.clone(), alternative.clone()]
        .into_iter()
        .map(|event| RelayEventRecord {
            event,
            endpoints: vec![TransportEndpoint(DISCOVERY.into())],
        })
        .collect::<Vec<_>>();
    assert_eq!(
        crate::key_package_records::select_key_packages_from_records(
            &account.account_id_hex,
            &records,
            app.directory().directory_freshness_for_test(),
            None,
        )
        .unwrap()
        .value[0]
            .key_package_event_id,
        checked.id
    );
    let (entered, release) = fetcher.hold_fetches_for_kind(5);
    let lookup = {
        let app = app.clone();
        let account_id = account.account_id_hex.clone();
        tokio::spawn(async move {
            if membership {
                crate::tests::test_resolve_member_key_packages(&app.directory(), &[&account_id])
                    .await
                    .map(|_| ())
            } else {
                app.directory()
                    .fetch_latest_key_package_for_account_id(&account_id, vec![])
                    .await
                    .map(|_| ())
            }
        })
    };
    timeout(Duration::from_secs(8), entered.notified())
        .await
        .unwrap();
    // Advance the actual MLS lifetime boundary; the event timestamp clock is
    // deliberately unchanged. Tokio's paused clock cannot exercise this check.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    sleep(Duration::from_secs(expires.saturating_sub(now) + 1)).await;
    assert_eq!(
        crate::key_package_records::select_key_packages_from_records(
            &account.account_id_hex,
            &records,
            app.directory().directory_freshness_for_test(),
            None,
        )
        .unwrap()
        .value[0]
            .key_package_event_id,
        alternative.id
    );
    release.notify_one();
    // A successful baseline also persists directory metadata through SQLCipher;
    // leave its bounded blocking work time to finish on shared CI hosts.
    let result = timeout(Duration::from_secs(30), lookup)
        .await
        .unwrap()
        .unwrap();
    assert!(
        result.is_err(),
        "expiry must fail closed rather than return an unchecked, revoked slot"
    );
    let requests = fetcher.requests.lock().unwrap();
    let alternative_proven = requests
        .iter()
        .flat_map(|request| &request.queries)
        .any(|query| {
            query.kind == 5
                && query
                    .reference
                    .as_ref()
                    .is_some_and(|(name, value)| *name == 'e' && value == &alternative.id)
        });
    // An invite proves every selected device's package, so it finds the
    // alternative revoked; the direct lookup wants one and never checks it.
    assert_eq!(alternative_proven, membership);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_direct_lookup_does_not_switch_after_mls_expiry() {
    assert_recovery_does_not_switch_after_mls_expiry(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_recovery_membership_does_not_switch_after_mls_expiry() {
    assert_recovery_does_not_switch_after_mls_expiry(true).await;
}

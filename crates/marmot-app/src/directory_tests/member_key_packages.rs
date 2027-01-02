//! Whole-roster KeyPackage resolution over a real `MarmotApp` and its relay
//! fixtures. The directory's own resolution tests stay with the directory.

use std::time::{Duration, Instant};

use marmot_account::AccountSummary;
use nostr_directory::MEMBER_PREWARM_CACHE_TTL;
use nostr_directory::MemberResolutionPurpose;
use nostr_directory::MemberResolutionStatus::{
    Incomplete, InvalidKeyPackage, MissingInboxRoute, MissingKeyPackage, Selected,
};
use nostr_directory::error::DirectoryError;
use nostr_directory::{
    MemberKeyPackageReadCoverage, MemberResolutionOutcome, MemberResolutionPolicy,
    MemberResolutionStatus,
};
use nostr_sdk::prelude::FinalizeEvent;

fn group_request(name: &str) -> cgka_traits::engine::CreateGroupRequest {
    cgka_traits::engine::CreateGroupRequest {
        name: name.into(),
        description: String::new(),
        members: Vec::new(),
        required_features: Vec::new(),
        app_components: Vec::new(),
        initial_admins: Vec::new(),
    }
}

fn resolve(
    app: &crate::MarmotApp,
    members: Vec<String>,
    requirements: &cgka_engine::key_package::KeyPackageRequirements,
    policy: MemberResolutionPolicy,
) -> impl Future<Output = Result<nostr_directory::ResolvedMemberKeyPackages, DirectoryError>> {
    crate::client::boxed(|| async move {
        app.directory()
            .resolve_compatible_member_key_packages(
                members,
                requirements,
                MemberResolutionPurpose::Commit,
                policy,
            )
            .await
    })
}

fn member_ids(accounts: &[AccountSummary]) -> Vec<String> {
    accounts
        .iter()
        .map(|account| account.account_id_hex.clone())
        .collect()
}

fn expected_outcomes<const N: usize>(
    accounts: &[AccountSummary],
    order: [usize; N],
    statuses: [MemberResolutionStatus; N],
) -> [MemberResolutionOutcome; N] {
    std::array::from_fn(|i| outcome(&accounts[order[i]].account_id_hex, statuses[i]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_batch_settles_with_a_stalled_handshake() {
    resolve_with_stalled_relay(2, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_outbox_stall_does_not_hold_a_fresh_inbox() {
    resolve_with_stalled_relay(1, false).await;
}

fn resolve_with_stalled_relay(
    member_count: usize,
    stall_handshake: bool,
) -> impl Future<Output = ()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use futures::StreamExt;
    use nostr_sdk::local_relay::MockRelay;
    use nostr_sdk::prelude::{Client, EventBuilder, Kind, Tag};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};
    use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST};

    crate::client::boxed(move || async move {
        let (home, fixture, accounts, fetcher) =
            crate::tests::member_resolution_fixture(member_count, false).await;
        let healthy = MockRelay::run().await.unwrap();
        let healthy_url = healthy.url().await.to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_url = format!("ws://{}", listener.local_addr().unwrap());
        let events = {
            let records = fetcher.events.lock().unwrap();
            records
                .iter()
                .map(|record| {
                    let account = accounts
                        .iter()
                        .find(|a| a.account_id_hex == record.pubkey)
                        .unwrap();
                    let keys = fixture
                        .account_home()
                        .load_signing_keys(&account.label)
                        .unwrap();
                    let mut tags = match record.kind {
                        KIND_NIP65_RELAY_LIST => vec![Tag::parse(["r", &healthy_url]).unwrap()],
                        KIND_MARMOT_INBOX_RELAY_LIST => {
                            vec![Tag::parse(["relay", &healthy_url]).unwrap()]
                        }
                        _ => record
                            .tags
                            .iter()
                            .map(|tag| Tag::parse(tag.clone()).unwrap())
                            .collect(),
                    };
                    if record.kind == KIND_NIP65_RELAY_LIST && !stall_handshake {
                        tags.push(Tag::parse(["r", &stalled_url]).unwrap());
                    }
                    EventBuilder::new(Kind::from(record.kind as u16), &record.content)
                        .tags(tags)
                        .finalize(&keys)
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        fixture.close_storage().unwrap();
        drop(fixture);
        let publisher = Client::default();
        publisher.add_relay(healthy_url.as_str()).await.unwrap();
        publisher.connect_relay(healthy_url.as_str()).await.unwrap();
        for event in &events {
            publisher.send_event(event).await.unwrap();
        }
        publisher.shutdown().await;

        let attempted = Arc::new(AtomicBool::new(false));
        let server = tokio::spawn({
            let attempted = attempted.clone();
            async move {
                let mut sockets = tokio::task::JoinSet::new();
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let attempted = attempted.clone();
                    sockets.spawn(async move {
                        if stall_handshake {
                            attempted.store(true, Ordering::Relaxed);
                            std::future::pending::<()>().await;
                            drop(stream);
                        } else if let Ok(mut socket) = accept_async(stream).await {
                            while let Some(Ok(message)) = socket.next().await {
                                let Message::Text(text) = message else {
                                    continue;
                                };
                                let request: serde_json::Value =
                                    serde_json::from_str(&text).unwrap();
                                if request[0] == "REQ"
                                    && request.as_array().unwrap()[2..].iter().any(|filter| {
                                        filter["kinds"].as_array().is_some_and(|kinds| {
                                            kinds.iter().any(|kind| kind == KIND_NIP65_RELAY_LIST)
                                        })
                                    })
                                {
                                    attempted.store(true, Ordering::Relaxed);
                                }
                            }
                        }
                    });
                }
            }
        });
        let mut discovery = vec![healthy_url];
        if stall_handshake {
            discovery.push(stalled_url);
        }
        let app = crate::MarmotApp::with_relays_and_config(
            home.path(),
            discovery,
            crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        let member_refs = accounts
            .iter()
            .map(|account| account.account_id_hex.as_str())
            .collect::<Vec<_>>();
        let directory = app.directory();
        let started = Instant::now();
        let packages =
            crate::tests::test_resolve_member_key_packages(&directory, &member_refs).await;
        let elapsed = started.elapsed();
        server.abort();
        let _ = server.await;
        app.close_storage().unwrap();

        assert!(
            attempted.load(Ordering::Relaxed),
            "the lookup never reached the stalled relay"
        );
        let packages = packages.unwrap();
        let selected = packages
            .iter()
            .map(|package| {
                cgka_engine::key_package::key_package_metadata(package)
                    .unwrap()
                    .credential_identity_hex
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            selected,
            member_refs.into_iter().map(str::to_owned).collect()
        );
        assert!(
            elapsed < Duration::from_millis(3500),
            "lookup waited out the stalled relay: {elapsed:?}"
        );
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_members_stay_fresh() {
    use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_MARMOT_KEY_PACKAGE};

    let (_directory, app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(5, false).await;
    let client = crate::tests::client_on_app_relay_plane(&app, &accounts[0].label).await;
    let requirements = client
        .runtime
        .create_key_package_requirements(&group_request("partial resolution"))
        .unwrap();
    let ordered = [2, 4, 1, 0, 3];
    let mut members = ordered
        .iter()
        .map(|index| accounts[*index].label.clone())
        .collect::<Vec<_>>();
    members.push(nostr_directory::npub_for_account_id(&accounts[2].account_id_hex).unwrap());
    members.push(accounts[4].account_id_hex.clone());

    fetcher.requests.lock().unwrap().clear();
    let invalid_request = resolve(
        &app,
        vec![
            accounts[0].account_id_hex.clone(),
            "not-a-public-key-or-label".into(),
        ],
        &requirements,
        MemberResolutionPolicy::Partial,
    )
    .await;
    assert!(matches!(
        invalid_request,
        Err(DirectoryError::InvalidPublicKey)
    ));
    assert!(fetcher.requests.lock().unwrap().is_empty());

    {
        let mut events = fetcher.events.lock().unwrap();
        events.retain(|event| {
            !(event.kind == KIND_MARMOT_KEY_PACKAGE && event.pubkey == accounts[1].account_id_hex
                || event.kind == KIND_MARMOT_INBOX_RELAY_LIST
                    && event.pubkey == accounts[3].account_id_hex)
        });
        events
            .iter_mut()
            .find(|event| {
                event.kind == KIND_MARMOT_KEY_PACKAGE && event.pubkey == accounts[2].account_id_hex
            })
            .unwrap()
            .content = "not-base64".into();
    }
    let partial = resolve(
        &app,
        members.clone(),
        &requirements,
        MemberResolutionPolicy::Partial,
    )
    .await
    .unwrap();
    assert_eq!(partial.stats.unique_members, 5);
    assert_eq!(
        partial.member_outcomes,
        expected_outcomes(
            &accounts,
            ordered,
            [
                InvalidKeyPackage,
                Selected,
                MissingKeyPackage,
                Selected,
                MissingInboxRoute
            ]
        )
    );
    assert_eq!(
        partial
            .key_packages
            .iter()
            .map(|package| {
                cgka_engine::key_package::key_package_metadata(package)
                    .unwrap()
                    .credential_identity_hex
            })
            .collect::<Vec<_>>(),
        vec![
            accounts[4].account_id_hex.clone(),
            accounts[0].account_id_hex.clone()
        ]
    );

    let atomic = resolve(
        &app,
        members.clone(),
        &requirements,
        MemberResolutionPolicy::Atomic,
    )
    .await;
    assert!(matches!(
        atomic,
        Err(DirectoryError::InvalidKeyPackageEvent(_))
    ));

    fetcher
        .events
        .lock()
        .unwrap()
        .retain(|event| event.kind != KIND_MARMOT_KEY_PACKAGE);
    let absent = resolve(
        &app,
        members.clone(),
        &requirements,
        MemberResolutionPolicy::Partial,
    )
    .await
    .unwrap();
    assert!(
        absent.key_packages.is_empty(),
        "cached selections cannot authorize another invitation"
    );
    // The journal still knows the packages the earlier lookup read, and no
    // deletion request covers them, so their absence decides nothing. The
    // members it never read a valid package for have none.
    assert_eq!(
        absent.member_outcomes,
        expected_outcomes(
            &accounts,
            ordered,
            [
                MissingKeyPackage,
                Incomplete,
                MissingKeyPackage,
                Incomplete,
                Incomplete
            ]
        )
    );

    *fetcher.failing_single_author.lock().unwrap() = Some(accounts[4].account_id_hex.clone());
    let incomplete = resolve(
        &app,
        vec![accounts[4].account_id_hex.clone()],
        &requirements,
        MemberResolutionPolicy::Partial,
    )
    .await
    .unwrap();
    assert!(incomplete.key_packages.is_empty());
    assert_eq!(
        incomplete.member_outcomes,
        [outcome(&accounts[4].account_id_hex, Incomplete)]
    );
    *fetcher.failing_single_author.lock().unwrap() = None;

    let (entered, release) = fetcher.hold_fetches();
    let lookup_app = app.clone();
    let lookup = tokio::spawn(async move {
        resolve(
            &lookup_app,
            members,
            &requirements,
            MemberResolutionPolicy::Partial,
        )
        .await
    });
    entered.notified().await;
    app.close_storage().unwrap();
    release.notify_one();
    let error = match lookup.await.unwrap() {
        Err(DirectoryError::Resource(error)) => {
            error.into_inner().downcast::<crate::AppError>().unwrap()
        }
        Err(error) => panic!("expected carried storage failure, got {error:?}"),
        Ok(_) => panic!("closed storage cannot become a recipient outcome"),
    };
    assert!(matches!(
        *error,
        crate::AppError::Storage(cgka_traits::StorageError::Closed(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_recovery_refreshes_routes_for_fresh_commit_resolution() {
    let (_directory, app, accounts, fetcher) =
        crate::tests::invite_recovery::discovery_fixture(1).await;
    app.directory()
        .prewarm_group_member_key_packages(&[&accounts[0].account_id_hex])
        .await
        .unwrap();
    fetcher.requests.lock().unwrap().clear();
    let result = app
        .directory()
        .resolve_member_key_packages_for_purpose_for_test(
            vec![accounts[0].account_id_hex.clone()],
            MemberResolutionPurpose::CommitFresh,
            None,
        )
        .await
        .unwrap();
    assert_eq!(result.key_packages.len(), 1);
    assert!(fetcher.requests.lock().unwrap().iter().any(|r| {
        r.queries
            .iter()
            .any(|q| q.kind == transport_nostr_adapter::KIND_NIP65_RELAY_LIST)
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_recovery_journals_malformed_replacement() {
    let (_directory, app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    let owner = super::following_owner(&app, &accounts);
    app.directory()
        .prewarm_group_member_key_packages(&[accounts[0].account_id_hex.as_str()])
        .await
        .unwrap();

    let replacement = super::malformed_replacement(&app, &accounts[0], &fetcher);
    fetcher.events.lock().unwrap().push(replacement.clone());
    let _ = app
        .directory()
        .resolve_member_key_packages_for_purpose_for_test(
            vec![accounts[0].account_id_hex.clone()],
            MemberResolutionPurpose::CommitFresh,
            None,
        )
        .await;
    fetcher
        .events
        .lock()
        .unwrap()
        .retain(|event| event.id != replacement.id);
    app.drop_account_caches(&owner.label);

    // The journal remembers the newer malformed publication, so the older
    // package it superseded is no longer offered either. No read returned
    // that publication again, so the lookup is incomplete.
    assert!(matches!(
        app.directory()
            .prewarm_group_member_key_packages(&[accounts[0].account_id_hex.as_str()])
            .await,
        Err(DirectoryError::DirectoryLookupIncomplete(_))
    ));
    let page = app
        .directory()
        .follow_availability_page(
            &crate::directory_resources::directory_account(&owner),
            None,
            100,
        )
        .unwrap();
    assert_eq!(
        page.rows[0].state,
        nostr_directory::FollowAvailabilityState::Unknown,
        "supplementary recovery must retain malformed replacement evidence"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn composition_prewarm_route_reuse_preserves_original_freshness_deadline() {
    let (_directory, app, accounts, _fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    let id = &accounts[0].account_id_hex;
    app.directory()
        .prewarm_group_member_key_packages(&[id.as_str()])
        .await
        .unwrap();
    let original = Instant::now() - Duration::from_secs(240);
    app.inner
        .directory_state
        .member_key_package_prewarm_cache_for_test()
        .lock()
        .unwrap()
        .set_inserted_at(id, original);
    for _ in 0..3 {
        app.directory()
            .prewarm_group_member_key_packages(&[id.as_str()])
            .await
            .unwrap();
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[id.as_str()])
            .await
            .unwrap();
    }
    let mut cache = app
        .inner
        .directory_state
        .member_key_package_prewarm_cache_for_test()
        .lock()
        .unwrap();
    assert_eq!(cache.inserted_at(id), Some(original));
    cache.set_inserted_at(
        id,
        Instant::now() - MEMBER_PREWARM_CACHE_TTL - Duration::from_secs(1),
    );
    assert!(cache.get(id).is_none());
}

/// The whole resolution budget, as callers see it.
const RESOLUTION_BUDGET: Duration = Duration::from_secs(50);
/// Under Partial, when each step that waits for the whole set stops waiting.
/// Each cut-off leaves every later step one worst-case wave of 8 s reads.
const FIRST_HOP_CUT_OFF: Duration = Duration::from_secs(18);
const OUTBOX_HOP_CUT_OFF: Duration = Duration::from_secs(34);
const KEY_PACKAGE_BATCH_CUT_OFF: Duration = Duration::from_secs(42);

/// On the paused clock, with every other read answered at once, a resolution
/// held at one step ends at that step's cut-off. Tokio rounds a deadline up
/// to its next millisecond.
fn assert_ends_at(elapsed: Duration, cut_off: Duration) {
    assert!(
        (cut_off..cut_off + Duration::from_millis(10)).contains(&elapsed),
        "ended at {elapsed:?}, cut-off {cut_off:?}"
    );
}

/// Resolves `members` for a commit while every fetch `held` matches goes
/// unanswered: first under Partial, then the same set under Atomic. Atomic
/// must wait out the whole budget and fail incomplete. Returns Partial's
/// outcomes and how long it took.
async fn resolve_past_held_fetch(
    app: &crate::MarmotApp,
    fetcher: &crate::tests::MemberResolutionDirectoryFetcher,
    requester: &str,
    members: Vec<String>,
    held: impl Fn(&transport_nostr::DirectoryFetchRequest) -> bool + Send + Sync + 'static,
) -> (Vec<MemberResolutionOutcome>, Duration) {
    let requirements = crate::tests::client_on_app_relay_plane(app, requester)
        .await
        .runtime
        .create_key_package_requirements(&group_request("held fetch"))
        .unwrap();
    tokio::time::pause();
    fetcher.never_answer(held);

    let started = tokio::time::Instant::now();
    let partial = resolve(
        app,
        members.clone(),
        &requirements,
        MemberResolutionPolicy::Partial,
    )
    .await
    .unwrap();
    let partial_elapsed = started.elapsed();

    let started = tokio::time::Instant::now();
    let atomic = resolve(app, members, &requirements, MemberResolutionPolicy::Atomic).await;
    assert!(
        matches!(atomic, Err(DirectoryError::DirectoryLookupIncomplete(_))),
        "Atomic resolution must fail incomplete"
    );
    assert!(started.elapsed() >= RESOLUTION_BUDGET);
    (partial.member_outcomes, partial_elapsed)
}

fn outcome(account_id_hex: &str, status: MemberResolutionStatus) -> MemberResolutionOutcome {
    MemberResolutionOutcome {
        account_id_hex: account_id_hex.to_owned(),
        status,
        selected_device_count: u32::from(status == MemberResolutionStatus::Selected),
    }
}

fn asks_for(request: &transport_nostr::DirectoryFetchRequest, kind: u64, endpoint: &str) -> bool {
    request.endpoints.iter().any(|e| e.0 == endpoint)
        && request.queries.iter().any(|query| query.kind == kind)
}

/// A first-hop discovery batch that never answers holds only its own
/// members: another member clears both discovery hops and its single-author
/// read and is selected, and a prewarmed member goes straight to its
/// KeyPackage read.
#[test]
fn partial_resolution_passes_a_held_first_hop_batch() {
    // Pauses the clock, which Tokio allows only on one thread.
    crate::tests::run_composed_app_runtime_test_on_one_thread("held-first-hop", || async {
        let (_directory, app, accounts, fetcher) =
            crate::tests::member_resolution_fixture(2, false).await;
        let prewarmed = accounts[1].account_id_hex.clone();
        app.directory()
            .prewarm_group_member_key_packages(&[prewarmed.as_str()])
            .await
            .unwrap();
        // Thirty-two unknown accounts fill the first batch; the member that
        // must get through is alone in the second.
        let unknown = (0..32)
            .map(|_| nostr::prelude::Keys::generate().public_key().to_hex())
            .collect::<Vec<_>>();
        let held_author = unknown[0].clone();
        let mut members = unknown.clone();
        members.push(accounts[0].account_id_hex.clone());
        members.push(prewarmed.clone());

        let (outcomes, elapsed) = resolve_past_held_fetch(
            &app,
            &fetcher,
            &accounts[0].label,
            members,
            move |request| {
                asks_for(
                    request,
                    transport_nostr_adapter::KIND_NIP65_RELAY_LIST,
                    "wss://directory.example",
                ) && request.queries[0].authors.contains(&held_author)
            },
        )
        .await;

        let mut expected = unknown
            .iter()
            .map(|account| outcome(account, MemberResolutionStatus::Incomplete))
            .collect::<Vec<_>>();
        expected.push(outcome(
            &accounts[0].account_id_hex,
            MemberResolutionStatus::Selected,
        ));
        expected.push(outcome(&prewarmed, MemberResolutionStatus::Selected));
        assert_eq!(outcomes, expected);
        assert_ends_at(elapsed, FIRST_HOP_CUT_OFF);
    });
}

/// A first-hop batch that comes back incomplete falls back to one read per
/// author, and each member goes on when its own read answers: a member whose
/// retry answered is selected while its batch-mate's retry is still held.
#[test]
fn partial_resolution_keeps_a_finished_retry_beside_a_held_one() {
    // Pauses the clock, which Tokio allows only on one thread.
    crate::tests::run_composed_app_runtime_test_on_one_thread("held-retry", || async {
        let (_directory, app, accounts, fetcher) =
            crate::tests::member_resolution_fixture(3, false).await;
        // Every multi-author query fails, so the first hop's one batch is
        // incomplete and each of its authors gets a single-author retry.
        fetcher
            .reject_multi_author
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let held_author = accounts[1].account_id_hex.clone();
        let members = member_ids(&accounts);

        let (outcomes, elapsed) = resolve_past_held_fetch(
            &app,
            &fetcher,
            &accounts[0].label,
            members,
            move |request| {
                asks_for(
                    request,
                    transport_nostr_adapter::KIND_NIP65_RELAY_LIST,
                    "wss://directory.example",
                ) && request.queries[0].authors == [held_author.clone()]
            },
        )
        .await;

        assert_eq!(
            outcomes,
            expected_outcomes(&accounts, [0, 1, 2], [Selected, Incomplete, Selected])
        );
        assert_ends_at(elapsed, FIRST_HOP_CUT_OFF);
    });
}

/// A metadata hop judges its relay lists when it ends, as it did before cut-offs:
/// a list that arrives a little past the allowed clock skew still counts if
/// the clock has caught up by the time the hop's slowest reply lands.
#[test]
fn a_hop_judges_relay_list_freshness_when_it_ends() {
    // Pauses the clock, which Tokio allows only on one thread.
    crate::tests::run_composed_app_runtime_test_on_one_thread("hop-freshness", || async {
        // Member 0 publishes on split-a, member 1 on split-b.
        let (_directory, mut app, accounts, fetcher) =
            crate::tests::member_resolution_fixture(2, true).await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(now));
        app.inner_mut().directory_test_clock = Some(clock.clone());
        // Member 0 has no inbox list, so whether its lookup finished decides
        // its verdict. Its outbox serves a newer relay list dated five
        // seconds past the five-minute skew.
        let member = accounts[0].account_id_hex.clone();
        let mut events = fetcher.events.lock().unwrap().clone();
        events.retain(|event| {
            !(event.pubkey == member
                && event.kind == transport_nostr_adapter::KIND_MARMOT_INBOX_RELAY_LIST)
        });
        let mut ahead = events
            .iter()
            .find(|event| {
                event.pubkey == member
                    && event.kind == transport_nostr_adapter::KIND_NIP65_RELAY_LIST
            })
            .unwrap()
            .clone();
        ahead.created_at = now + 5 * 60 + 5;
        let mut split_a = events.clone();
        split_a.push(ahead);
        fetcher.events_by_endpoint.lock().unwrap().extend([
            ("wss://directory.example".to_owned(), events.clone()),
            ("wss://split-a.example".to_owned(), split_a),
            ("wss://split-b.example".to_owned(), events),
        ]);
        // Member 1's outbox answers 100 ms late, and the clock moves ten
        // seconds before it does.
        *fetcher.stalled_endpoint.lock().unwrap() = Some("wss://split-b.example".to_owned());
        let requirements = crate::tests::client_on_app_relay_plane(&app, &accounts[0].label)
            .await
            .runtime
            .create_key_package_requirements(&group_request("hop freshness"))
            .unwrap();
        tokio::time::pause();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            clock.fetch_add(10, std::sync::atomic::Ordering::SeqCst);
        });

        let atomic = resolve(
            &app,
            member_ids(&accounts),
            &requirements,
            MemberResolutionPolicy::Atomic,
        )
        .await;

        // The finished lookup gives a verdict: member 0 has no inbox route.
        assert!(
            matches!(
                atomic,
                Err(DirectoryError::MissingMemberInboxRoute(ref account))
                    if *account == member
            ),
            "{:?}",
            atomic.as_ref().err()
        );
    });
}

/// An outbox hop that never answers holds only the members routed there.
/// A member whose discovery finished has its relay lists remembered even
/// though it has no KeyPackage; the held member's discovery-only snapshot is
/// not remembered.
#[test]
fn partial_resolution_passes_a_held_outbox_hop() {
    // Pauses the clock, which Tokio allows only on one thread.
    crate::tests::run_composed_app_runtime_test_on_one_thread("held-outbox-hop", || async {
        // Members 0 and 2 publish on split-a, member 1 on split-b.
        let (_directory, app, accounts, fetcher) =
            crate::tests::member_resolution_fixture(3, true).await;
        let without_package = accounts[2].account_id_hex.clone();
        fetcher.events.lock().unwrap().retain(|event| {
            !(event.kind == transport_nostr_adapter::KIND_MARMOT_KEY_PACKAGE
                && event.pubkey == without_package)
        });
        let members = member_ids(&accounts);

        let (outcomes, elapsed) =
            resolve_past_held_fetch(&app, &fetcher, &accounts[0].label, members, |request| {
                asks_for(
                    request,
                    transport_nostr_adapter::KIND_NIP65_RELAY_LIST,
                    "wss://split-b.example",
                )
            })
            .await;

        assert_eq!(
            outcomes,
            expected_outcomes(
                &accounts,
                [0, 1, 2],
                [Selected, Incomplete, MissingKeyPackage]
            )
        );
        assert_ends_at(elapsed, OUTBOX_HOP_CUT_OFF);
        let remembered_inbox = |account: &str| {
            app.directory()
                .directory_entry_for_account_id(account)
                .unwrap()
                .map(|entry| entry.relay_lists.inbox.relays)
                .unwrap_or_default()
        };
        assert_eq!(
            remembered_inbox(&without_package),
            vec!["wss://split-a.example".to_owned()]
        );
        assert!(remembered_inbox(&accounts[1].account_id_hex).is_empty());
    });
}

/// A KeyPackage batch that never answers holds only its own members: the
/// members of a batch that answered go on to their single-author reads and
/// are selected.
#[test]
fn partial_resolution_passes_a_held_key_package_batch() {
    // Pauses the clock, which Tokio allows only on one thread.
    crate::tests::run_composed_app_runtime_test_on_one_thread("held-package-batch", || async {
        // Members 0 and 2 share a batch on split-a; member 1 is alone on
        // split-b.
        let (_directory, app, accounts, fetcher) =
            crate::tests::member_resolution_fixture(3, true).await;
        let members = member_ids(&accounts);

        let (outcomes, elapsed) =
            resolve_past_held_fetch(&app, &fetcher, &accounts[0].label, members, |request| {
                asks_for(
                    request,
                    transport_nostr_adapter::KIND_MARMOT_KEY_PACKAGE,
                    "wss://split-b.example",
                )
            })
            .await;

        assert_eq!(
            outcomes,
            expected_outcomes(&accounts, [0, 1, 2], [Selected, Incomplete, Selected])
        );
        assert_ends_at(elapsed, KEY_PACKAGE_BATCH_CUT_OFF);
    });
}

/// A member's KeyPackage read that one of its two relays leaves unfinished
/// still selects the package the other relay returned (D12), and counts as
/// incomplete, one relay of two answered. A read every relay answers counts
/// as complete. Create and invite both count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_a_relay_left_unfinished_still_selects_and_counts_incomplete() {
    use crate::RuntimePerformanceOperation as Op;

    let (_directory, app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(3, false).await;
    fetcher
        .events
        .lock()
        .unwrap()
        .iter_mut()
        .find(|event| {
            event.kind == transport_nostr_adapter::KIND_NIP65_RELAY_LIST
                && event.pubkey == accounts[1].account_id_hex
        })
        .unwrap()
        .tags
        .push(vec!["r".into(), "wss://unanswered.example".into()]);
    fetcher.leave_unanswered("wss://unanswered.example");
    let mut client = crate::tests::client_on_app_relay_plane(&app, &accounts[0].label).await;
    let telemetry = marmot_observability::PerformanceRecorder::default();
    client.runtime_telemetry = Some(telemetry.clone());
    let counts = |operation: Op| {
        let snapshot = telemetry
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|snapshot| snapshot.operation == operation)
            .unwrap();
        (snapshot.successes, snapshot.failures)
    };

    let created = client
        .create_group("coverage", &[accounts[1].account_id_hex.as_str()])
        .await
        .unwrap();
    assert_eq!(
        created.member_outcomes,
        vec![outcome(
            &accounts[1].account_id_hex,
            MemberResolutionStatus::Selected
        )]
    );
    let group = created.operation.expect("the answering relay's package");
    assert_eq!(counts(Op::MemberKeyPackageRead), (0, 1));
    assert_eq!(counts(Op::MemberKeyPackageRelayRead), (1, 1));

    let invited = client
        .invite_members(&group, &[accounts[2].account_id_hex.as_str()])
        .await
        .unwrap();
    assert_eq!(
        invited.member_outcomes,
        vec![outcome(
            &accounts[2].account_id_hex,
            MemberResolutionStatus::Selected
        )]
    );
    assert!(invited.operation.is_some());
    assert_eq!(counts(Op::MemberKeyPackageRead), (1, 1));
    assert_eq!(counts(Op::MemberKeyPackageRelayRead), (2, 1));
}

/// The member fixture with `wss://indexer.example` as the deployment's only
/// discovery indexer: the runtime relays and the member's KeyPackage relay
/// serve only its KeyPackage, and the indexer serves only its relay lists.
async fn member_with_relay_lists_only_on_indexer() -> (
    tempfile::TempDir,
    crate::MarmotApp,
    String,
    std::sync::Arc<crate::tests::MemberResolutionDirectoryFetcher>,
) {
    use transport_nostr_adapter::KIND_MARMOT_KEY_PACKAGE;

    let (directory, mut app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    app.inner_mut().config.deployment.discovery_indexer_relays =
        vec!["wss://indexer.example".into()];
    let (packages, relay_lists) = fetcher
        .events
        .lock()
        .unwrap()
        .iter()
        .cloned()
        .partition::<Vec<_>, _>(|event| event.kind == KIND_MARMOT_KEY_PACKAGE);
    fetcher.events_by_endpoint.lock().unwrap().extend([
        ("wss://directory.example".to_owned(), packages.clone()),
        ("wss://shared.example".to_owned(), packages),
        ("wss://indexer.example".to_owned(), relay_lists),
    ]);
    (directory, app, accounts[0].account_id_hex.clone(), fetcher)
}

fn asked_indexer_for_relay_lists(fetcher: &crate::tests::MemberResolutionDirectoryFetcher) -> bool {
    use transport_nostr_adapter::KIND_MARMOT_INBOX_RELAY_LIST;

    fetcher.requests.lock().unwrap().iter().any(|request| {
        request
            .endpoints
            .iter()
            .any(|endpoint| endpoint.0 == "wss://indexer.example")
            && request
                .queries
                .iter()
                .any(|query| query.kind == KIND_MARMOT_INBOX_RELAY_LIST)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// When the runtime relays serve a member's KeyPackage but neither relay
/// list, resolution reads the deployment's discovery indexers before calling
/// the member's inbox route missing (mdk#4201).
async fn member_relay_lists_are_resolved_on_discovery_indexers() {
    let (_directory, app, account_id, fetcher) = member_with_relay_lists_only_on_indexer().await;

    let prewarm = app
        .directory()
        .prewarm_group_member_key_packages(&[account_id.as_str()])
        .await;
    assert!(
        prewarm.is_ok(),
        "prewarm must read the indexer: {prewarm:?}"
    );
    let resolved =
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[account_id.as_str()])
            .await
            .expect("invite resolution must read the indexer");
    assert_eq!(resolved.len(), 1);
    assert!(asked_indexer_for_relay_lists(&fetcher));
    // Indexers do not copy each other: one indexer's NIP-65 list must not
    // end the wait for another's inbox list.
    for request in fetcher.requests.lock().unwrap().iter().filter(|request| {
        request
            .endpoints
            .iter()
            .any(|endpoint| endpoint.0 == "wss://indexer.example")
    }) {
        assert_ne!(request, &request.clone().settling(), "{request:?}");
    }
    assert!(
        app.directory()
            .directory_entry_for_account_id(&account_id)
            .unwrap()
            .is_some_and(|entry| entry
                .relay_lists
                .inbox
                .relays
                .iter()
                .any(|relay| relay == "wss://shared.example")),
        "commit-purpose resolution remembers the indexer's inbox list"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// A member whose runtime relays serve its inbox list costs no indexer read.
async fn discovery_indexers_are_not_read_when_runtime_relays_serve_the_inbox() {
    let (_directory, mut app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    app.inner_mut().config.deployment.discovery_indexer_relays =
        vec!["wss://indexer.example".into()];
    let account_id = accounts[0].account_id_hex.clone();

    let resolved =
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[account_id.as_str()])
            .await
            .expect("the runtime relays serve the member's lists");
    assert_eq!(resolved.len(), 1);
    assert!(!fetcher.requests.lock().unwrap().iter().any(|request| {
        request
            .endpoints
            .iter()
            .any(|endpoint| endpoint.0 == "wss://indexer.example")
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// The indexers only add routes: when they do not answer, the member's
/// verdict is the one the relays that answered support, not a lookup to
/// retry forever.
async fn unanswered_indexers_leave_the_answered_relays_verdict() {
    let (_directory, app, account_id, fetcher) = member_with_relay_lists_only_on_indexer().await;
    fetcher.leave_unanswered("wss://indexer.example");

    let error =
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[account_id.as_str()])
            .await
            .expect_err("no relay that answered serves an inbox list");
    assert!(
        matches!(
            &error,
            DirectoryError::MissingMemberInboxRoute(recipient) if recipient == &account_id
        ),
        "{error:?}"
    );
    assert!(asked_indexer_for_relay_lists(&fetcher));
}

/// A member whose write-relay list names `outboxes` relays. The runtime relay
/// serves only that list; the last relay in read order is the only one that
/// serves the member's inbox list and KeyPackage.
async fn member_with_useful_relay_last_of(
    outboxes: usize,
) -> (
    tempfile::TempDir,
    crate::MarmotApp,
    String,
    std::sync::Arc<crate::tests::MemberResolutionDirectoryFetcher>,
) {
    use transport_nostr_adapter::KIND_NIP65_RELAY_LIST;

    let (directory, app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    let relays = (0..outboxes)
        .map(|index| format!("wss://outbox-{index:02}.example"))
        .collect::<Vec<_>>();
    let (mut relay_list, served) = fetcher
        .events
        .lock()
        .unwrap()
        .iter()
        .cloned()
        .partition::<Vec<_>, _>(|event| event.kind == KIND_NIP65_RELAY_LIST);
    relay_list[0].tags = relays
        .iter()
        .map(|relay| vec!["r".into(), relay.clone(), "write".into()])
        .collect();
    fetcher.events_by_endpoint.lock().unwrap().extend([
        ("wss://directory.example".to_owned(), relay_list),
        (relays.last().unwrap().clone(), served),
    ]);
    (directory, app, accounts[0].account_id_hex.clone(), fetcher)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// A write-relay list longer than one route is read in several, so a member
/// whose only useful relay is past the first route can be invited (mdk#3907).
async fn member_outboxes_past_one_route_are_read() {
    let (_directory, app, account_id, fetcher) = member_with_useful_relay_last_of(24).await;

    let resolved = app
        .directory()
        .resolve_member_key_packages_for_purpose_for_test(
            vec![account_id],
            MemberResolutionPurpose::Commit,
            None,
        )
        .await
        .expect("the last listed relay serves the member's records");
    assert_eq!(resolved.key_packages.len(), 1);
    assert_eq!(
        resolved.stats.key_package_reads,
        MemberKeyPackageReadCoverage {
            complete_reads: 1,
            incomplete_reads: 0,
            relays_asked: 24,
            relays_answered: 24,
        }
    );
    for request in fetcher.requests.lock().unwrap().iter() {
        assert!(request.endpoints.len() <= 32, "{request:?}");
    }
    assert!(
        fetcher
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request.endpoints.len() == 24),
        "expected a single listed-relay read covering all 24 outboxes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// One lookup reads a bounded number of listed relays, and the ones it leaves
/// unread keep the member's verdict open.
async fn member_outboxes_past_the_read_limit_leave_the_lookup_incomplete() {
    let (_directory, app, account_id, fetcher) = member_with_useful_relay_last_of(40).await;

    let error =
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[account_id.as_str()])
            .await
            .expect_err("the only useful relay is past the read limit");
    assert!(
        matches!(
            &error,
            DirectoryError::DirectoryLookupIncomplete(recipient) if recipient == &account_id
        ),
        "{error:?}"
    );
    let asked = fetcher
        .requests
        .lock()
        .unwrap()
        .iter()
        .flat_map(|request| request.endpoints.clone())
        .filter(|endpoint| endpoint.0.starts_with("wss://outbox-"))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(asked.len(), 32);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// Past the read limit the relays a member lists first are the ones read, for
/// its relay lists as for its KeyPackage, whatever their names sort to.
async fn member_outboxes_past_the_read_limit_are_read_in_listed_order() {
    let (_directory, app, account_id, fetcher) = member_with_useful_relay_last_of(40).await;
    fetcher
        .events_by_endpoint
        .lock()
        .unwrap()
        .get_mut("wss://directory.example")
        .unwrap()[0]
        .tags
        .reverse();

    let resolved = app
        .directory()
        .resolve_member_key_packages_for_purpose_for_test(
            vec![account_id],
            MemberResolutionPurpose::Commit,
            None,
        )
        .await
        .expect("the first listed relay serves the member's records");
    assert_eq!(resolved.key_packages.len(), 1);
    assert_eq!(
        resolved.stats.key_package_reads,
        MemberKeyPackageReadCoverage {
            complete_reads: 0,
            incomplete_reads: 1,
            relays_asked: 32,
            relays_answered: 32,
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// The per-member fallback read also counts only the bounded endpoints it
/// actually asked when a shared write-relay list exceeds the read limit.
async fn member_fallback_past_the_read_limit_counts_only_asked_relays() {
    use transport_nostr_adapter::KIND_NIP65_RELAY_LIST;

    let (_directory, app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(2, false).await;
    let relays = (0..40)
        .rev()
        .map(|index| format!("wss://outbox-{index:02}.example"))
        .collect::<Vec<_>>();
    let (mut relay_lists, served) = fetcher
        .events
        .lock()
        .unwrap()
        .iter()
        .cloned()
        .partition::<Vec<_>, _>(|event| event.kind == KIND_NIP65_RELAY_LIST);
    for relay_list in &mut relay_lists {
        relay_list.tags = relays
            .iter()
            .map(|relay| vec!["r".into(), relay.clone(), "write".into()])
            .collect();
    }
    fetcher.events_by_endpoint.lock().unwrap().extend([
        ("wss://directory.example".to_owned(), relay_lists),
        (relays[0].clone(), served),
    ]);

    let resolved = app
        .directory()
        .resolve_member_key_packages_for_purpose_for_test(
            member_ids(&accounts),
            MemberResolutionPurpose::Commit,
            None,
        )
        .await
        .expect("the first listed relay serves both members' records");
    assert_eq!(resolved.key_packages.len(), 2);
    assert_eq!(
        resolved.stats.key_package_reads,
        MemberKeyPackageReadCoverage {
            complete_reads: 0,
            incomplete_reads: 2,
            relays_asked: 64,
            relays_answered: 64,
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// A member whose runtime relays serve its inbox list but no write-relay list
/// has that list read from the discovery indexers, and its KeyPackage from the
/// relays the list names.
async fn member_write_relays_are_resolved_on_discovery_indexers() {
    use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST};

    let (_directory, mut app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    app.inner_mut().config.deployment.discovery_indexer_relays =
        vec!["wss://indexer.example".into()];
    let account_id = accounts[0].account_id_hex.clone();
    let events = fetcher.events.lock().unwrap().clone();
    let of_kind = |kind: Option<u64>| {
        events
            .iter()
            .filter(|event| match kind {
                Some(kind) => event.kind == kind,
                None => {
                    ![KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST].contains(&event.kind)
                }
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    fetcher.events_by_endpoint.lock().unwrap().extend([
        (
            "wss://directory.example".to_owned(),
            of_kind(Some(KIND_MARMOT_INBOX_RELAY_LIST)),
        ),
        (
            "wss://indexer.example".to_owned(),
            of_kind(Some(KIND_NIP65_RELAY_LIST)),
        ),
        ("wss://shared.example".to_owned(), of_kind(None)),
    ]);

    let resolved =
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[account_id.as_str()])
            .await
            .expect("the indexer names the relay that serves the KeyPackage");
    assert_eq!(resolved.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// A member with a usable inbox and KeyPackage on the directory relays keeps
/// its selection even when one discovery indexer serves a newer empty inbox
/// list and another indexer stalls (mdk#4921).
async fn stalled_indexer_with_empty_inbox_preserves_usable_directory_inbox() {
    use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST};

    let (_directory, mut app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    app.inner_mut().config.deployment.discovery_indexer_relays = vec![
        "wss://indexer-a.example".into(),
        "wss://indexer-b.example".into(),
    ];
    let account_id = accounts[0].account_id_hex.clone();
    let events = fetcher.events.lock().unwrap().clone();
    let directory_events = events
        .iter()
        .filter(|event| event.kind != KIND_NIP65_RELAY_LIST)
        .cloned()
        .collect::<Vec<_>>();
    let mut newer_empty_inbox = directory_events
        .iter()
        .find(|event| event.kind == KIND_MARMOT_INBOX_RELAY_LIST)
        .cloned()
        .expect("fixture seeds a member inbox list");
    newer_empty_inbox.id = format!("{:064x}", 0x10050_u64);
    newer_empty_inbox.created_at += 60;
    newer_empty_inbox.tags.clear();
    newer_empty_inbox.content.clear();
    fetcher.events_by_endpoint.lock().unwrap().extend([
        ("wss://directory.example".to_owned(), directory_events),
        (
            "wss://indexer-a.example".to_owned(),
            vec![newer_empty_inbox],
        ),
    ]);
    fetcher.leave_unanswered("wss://indexer-b.example");

    let resolved =
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[account_id.as_str()])
            .await
            .expect("a stalled indexer serving an empty inbox must not erase a usable inbox");
    assert_eq!(resolved.len(), 1);
    let requests = fetcher.requests.lock().unwrap();
    let indexer_requests = requests
        .iter()
        .filter(|request| {
            request
                .endpoints
                .iter()
                .any(|endpoint| endpoint.0 == "wss://indexer-a.example")
        })
        .collect::<Vec<_>>();
    assert!(
        !indexer_requests.is_empty(),
        "indexers must still be queried for missing NIP-65 write relays"
    );
    for request in indexer_requests {
        assert!(
            request
                .queries
                .iter()
                .all(|query| query.kind == KIND_NIP65_RELAY_LIST),
            "members with a usable inbox must ask indexers only for kind 10002: {request:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// When directory relays only have an older empty inbox list, a completed
/// indexer read supplies the newer usable inbox list and write relays so the
/// invite succeeds.
async fn completed_indexer_read_supplies_newer_inbox_when_directory_lacks_one() {
    use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST};

    let (_directory, mut app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    app.inner_mut().config.deployment.discovery_indexer_relays =
        vec!["wss://indexer.example".into()];
    let account_id = accounts[0].account_id_hex.clone();
    let events = fetcher.events.lock().unwrap().clone();
    let (lists, packages): (Vec<_>, Vec<_>) = events.into_iter().partition(|event| {
        [KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST].contains(&event.kind)
    });
    let mut older_empty_inbox = lists
        .iter()
        .find(|event| event.kind == KIND_MARMOT_INBOX_RELAY_LIST)
        .cloned()
        .expect("fixture seeds a member inbox list");
    older_empty_inbox.id = format!("{:064x}", 0x10049_u64);
    older_empty_inbox.created_at = older_empty_inbox.created_at.saturating_sub(60);
    older_empty_inbox.tags.clear();
    older_empty_inbox.content.clear();
    fetcher.events_by_endpoint.lock().unwrap().extend([
        (
            "wss://directory.example".to_owned(),
            vec![older_empty_inbox],
        ),
        ("wss://indexer.example".to_owned(), lists),
        ("wss://shared.example".to_owned(), packages),
    ]);

    let resolved =
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[account_id.as_str()])
            .await
            .expect("completed indexer metadata must resolve the member");
    assert_eq!(resolved.len(), 1);
    assert!(asked_indexer_for_relay_lists(&fetcher));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// When directory relays already serve a member's usable inbox and KeyPackage
/// without a NIP-65 list, an indexer supplying an offline outbox alongside a
/// live outbox serving only that NIP-65 list must not break repeated lookups,
/// `CommitFresh`, or single-account KeyPackage reads (mdk#4921).
async fn offline_indexer_outbox_still_selects_directory_key_package() {
    use transport_nostr_adapter::KIND_NIP65_RELAY_LIST;

    let (_directory, mut app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    app.inner_mut().config.deployment.discovery_indexer_relays =
        vec!["wss://indexer.example".into()];
    let account_id = accounts[0].account_id_hex.clone();
    let events = fetcher.events.lock().unwrap().clone();
    let directory_events = events
        .iter()
        .filter(|event| event.kind != KIND_NIP65_RELAY_LIST)
        .cloned()
        .collect::<Vec<_>>();
    let mut indexer_nip65 = events
        .iter()
        .find(|event| event.kind == KIND_NIP65_RELAY_LIST)
        .cloned()
        .expect("fixture seeds a NIP-65 list");
    indexer_nip65.id = format!("{:064x}", 0x10002_u64);
    indexer_nip65.tags = vec![
        vec![
            "r".into(),
            "wss://offline-outbox.example".into(),
            "write".into(),
        ],
        vec![
            "r".into(),
            "wss://live-outbox.example".into(),
            "write".into(),
        ],
    ];
    fetcher.events_by_endpoint.lock().unwrap().extend([
        ("wss://directory.example".to_owned(), directory_events),
        (
            "wss://indexer.example".to_owned(),
            vec![indexer_nip65.clone()],
        ),
        ("wss://live-outbox.example".to_owned(), vec![indexer_nip65]),
    ]);
    fetcher.leave_unanswered("wss://offline-outbox.example");

    for purpose in [
        MemberResolutionPurpose::Commit,
        MemberResolutionPurpose::Commit,
        MemberResolutionPurpose::CommitFresh,
    ] {
        let resolved = app
            .directory()
            .resolve_member_key_packages_for_purpose_for_test(
                vec![account_id.clone()],
                purpose,
                None,
            )
            .await
            .expect("directory KeyPackage must stay selectable across repeated lookups");
        assert_eq!(resolved.key_packages.len(), 1);
    }

    let cached = app
        .directory()
        .directory_entry_for_account_id(&account_id)
        .unwrap()
        .expect("commit lookup persists directory entry");
    assert!(
        cached.relay_lists.nip65.relays.is_empty(),
        "indexer-only outboxes must not be persisted when the member already has a usable inbox: {:?}",
        cached.relay_lists.nip65.relays
    );

    let single = app
        .directory()
        .fetch_latest_key_package_for_account_id(&account_id, Vec::new())
        .await
        .expect("single-account lookup must still read the directory relay's KeyPackage");
    assert_eq!(single.account_id_hex, account_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// When an indexer supplies 32 outboxes for a member whose inbox and
/// KeyPackage live on the directory relay, the directory relay stays ahead of
/// the 32-relay cut and the KeyPackage is selected (mdk#4921, mdk#3907).
async fn indexer_32_outboxes_still_select_directory_key_package() {
    use transport_nostr_adapter::KIND_NIP65_RELAY_LIST;

    let (_directory, mut app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    app.inner_mut().config.deployment.discovery_indexer_relays =
        vec!["wss://indexer.example".into()];
    let account_id = accounts[0].account_id_hex.clone();
    let events = fetcher.events.lock().unwrap().clone();
    let directory_events = events
        .iter()
        .filter(|event| event.kind != KIND_NIP65_RELAY_LIST)
        .cloned()
        .collect::<Vec<_>>();
    let mut indexer_32 = events
        .iter()
        .find(|event| event.kind == KIND_NIP65_RELAY_LIST)
        .cloned()
        .expect("fixture seeds a NIP-65 list");
    indexer_32.id = format!("{:064x}", 0x10032_u64);
    indexer_32.tags = (0..32)
        .map(|index| {
            vec![
                "r".into(),
                format!("wss://indexer-outbox-{index}.example"),
                "write".into(),
            ]
        })
        .collect();
    fetcher.events_by_endpoint.lock().unwrap().extend([
        ("wss://directory.example".to_owned(), directory_events),
        ("wss://indexer.example".to_owned(), vec![indexer_32]),
    ]);

    let resolved = app
        .directory()
        .resolve_member_key_packages_for_purpose_for_test(
            vec![account_id],
            MemberResolutionPurpose::Commit,
            None,
        )
        .await
        .expect("directory KeyPackage must stay ahead of 32 indexer-supplied outboxes");
    assert_eq!(resolved.key_packages.len(), 1);
    assert_eq!(resolved.stats.key_package_reads.relays_asked, 32);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// Configured directory relays retain the ordinary 16-endpoint route limit on
/// both member resolution and single-account KeyPackage lookups, while
/// published NIP-65 write lists past 16 relays succeed up to 32 (mdk#3907).
async fn configured_directory_relays_keep_the_16_endpoint_limit() {
    use transport_nostr_adapter::{KIND_MARMOT_KEY_PACKAGE, KIND_NIP65_RELAY_LIST};

    let (_directory, mut app, accounts, fetcher) =
        crate::tests::member_resolution_fixture(1, false).await;
    let account_id = accounts[0].account_id_hex.clone();
    let seventeen_configured = (0..17)
        .map(|index| format!("wss://configured-{index}.example"))
        .collect::<Vec<_>>();
    app.inner_mut().relay_urls = seventeen_configured.clone();
    // Member resolution must reject 17 configured directory relays.
    let member_err =
        crate::tests::test_resolve_member_key_packages(&app.directory(), &[account_id.as_str()])
            .await
            .expect_err("17 configured directory relays must exceed the ordinary 16-relay limit");
    assert!(
        member_err.to_string().contains("exceeds limit 16"),
        "unexpected error: {member_err:?}"
    );
    // Single-account KeyPackage lookup with 1 bootstrap relay serving no
    // NIP-65 list falls back to the 17 configured relays for the KeyPackage
    // read itself and must reject them with the ordinary 16-relay limit.
    let events = fetcher.events.lock().unwrap().clone();
    let no_nip65 = events
        .iter()
        .filter(|event| event.kind != KIND_NIP65_RELAY_LIST)
        .cloned()
        .collect::<Vec<_>>();
    *fetcher.events.lock().unwrap() = no_nip65;
    let single_err = app
        .directory()
        .fetch_latest_key_package_for_account_id(
            &account_id,
            vec![cgka_traits::TransportEndpoint(
                "wss://directory.example".into(),
            )],
        )
        .await
        .expect_err("single-account KeyPackage fallback must reject 17 configured relays");
    assert!(
        matches!(
            single_err,
            DirectoryError::RelayDirectory(ref message)
                if message.starts_with("fetch key packages:")
                    && message.contains("exceeds limit 16")
        ),
        "unexpected error: {single_err:?}"
    );

    // With 1 configured directory relay, a published 17-relay NIP-65 list
    // succeeds on single-account KeyPackage lookup too.
    app.inner_mut().relay_urls = vec!["wss://directory.example".into()];
    let mut published_17 = events
        .iter()
        .find(|event| event.kind == KIND_NIP65_RELAY_LIST)
        .cloned()
        .expect("fixture seeds a NIP-65 list");
    published_17.tags = (0..17)
        .map(|index| {
            vec![
                "r".into(),
                format!("wss://outbox-{index}.example"),
                "write".into(),
            ]
        })
        .collect();
    let package = events
        .iter()
        .find(|event| event.kind == KIND_MARMOT_KEY_PACKAGE)
        .cloned()
        .expect("fixture seeds a KeyPackage");
    fetcher.events_by_endpoint.lock().unwrap().extend([
        ("wss://directory.example".to_owned(), vec![published_17]),
        ("wss://outbox-16.example".to_owned(), vec![package]),
    ]);
    let fetched = app
        .directory()
        .fetch_latest_key_package_for_account_id(&account_id, Vec::new())
        .await
        .expect("17 published write relays must succeed on single-account KeyPackage lookup");
    assert_eq!(fetched.account_id_hex, account_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
/// Inviting a member whose write-relay list has 26 relays — with the KeyPackage
/// on relay 1 and a stalled relay at position 26 past the 16-relay boundary —
/// shares one 1s settling grace across all 26 relays and lands in one commit
/// (mdk#3907).
async fn member_invite_with_over_16_outboxes_settles_with_stalled_relay_in_one_commit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use nostr_sdk::local_relay::MockRelay;
    use nostr_sdk::prelude::{Client, EventBuilder, Kind, Tag};
    use tokio::net::TcpListener;
    use transport_nostr_adapter::{KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST};

    let (home, fixture, accounts, fetcher) =
        crate::tests::member_resolution_fixture(2, false).await;
    let alice = accounts[0].clone();
    let bob = accounts[1].clone();

    let directory_relay = MockRelay::run().await.unwrap();
    let directory_url = directory_relay.url().await.to_string();
    let outbox_first = MockRelay::run().await.unwrap();
    let outbox_first_url = outbox_first.url().await.to_string();
    let mut extra_relays = Vec::new();
    let mut outbox_urls = vec![outbox_first_url.clone()];
    for _ in 0..24 {
        let relay = MockRelay::run().await.unwrap();
        outbox_urls.push(relay.url().await.to_string());
        extra_relays.push(relay);
    }
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_url = format!("ws://{}", stalled_listener.local_addr().unwrap());
    outbox_urls.push(stalled_url.clone());
    assert_eq!(outbox_urls.len(), 26);

    let bob_keys = fixture
        .account_home()
        .load_signing_keys(&bob.label)
        .unwrap();
    let bob_records = fetcher
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|record| record.pubkey == bob.account_id_hex)
        .cloned()
        .collect::<Vec<_>>();
    let mut directory_events = Vec::new();
    let mut outbox_events = Vec::new();
    for record in bob_records {
        let tags = match record.kind {
            KIND_NIP65_RELAY_LIST => outbox_urls
                .iter()
                .map(|url| Tag::parse(["r", url.as_str(), "write"]).unwrap())
                .collect(),
            KIND_MARMOT_INBOX_RELAY_LIST => {
                vec![Tag::parse(["relay", directory_url.as_str()]).unwrap()]
            }
            _ => record
                .tags
                .iter()
                .map(|tag| Tag::parse(tag.clone()).unwrap())
                .collect(),
        };
        let signed = EventBuilder::new(Kind::from(record.kind as u16), &record.content)
            .tags(tags)
            .finalize(&bob_keys)
            .unwrap();
        if [KIND_NIP65_RELAY_LIST, KIND_MARMOT_INBOX_RELAY_LIST].contains(&record.kind) {
            directory_events.push(signed);
        } else {
            outbox_events.push(signed);
        }
    }
    fixture.close_storage().unwrap();
    drop(fixture);

    let publisher = Client::default();
    publisher.add_relay(directory_url.as_str()).await.unwrap();
    publisher
        .add_relay(outbox_first_url.as_str())
        .await
        .unwrap();
    publisher
        .connect_relay(directory_url.as_str())
        .await
        .unwrap();
    publisher
        .connect_relay(outbox_first_url.as_str())
        .await
        .unwrap();
    for event in &directory_events {
        let sent_directory = publisher
            .send_event(event)
            .to([directory_url.as_str()])
            .await
            .unwrap();
        assert_eq!(sent_directory.success.len(), 1);
        let sent_outbox = publisher
            .send_event(event)
            .to([outbox_first_url.as_str()])
            .await
            .unwrap();
        assert_eq!(sent_outbox.success.len(), 1);
    }
    for event in &outbox_events {
        let sent = publisher
            .send_event(event)
            .to([outbox_first_url.as_str()])
            .await
            .unwrap();
        assert_eq!(sent.success.len(), 1);
    }
    publisher.shutdown().await;

    let attempted = Arc::new(AtomicBool::new(false));
    let stalled_server = tokio::spawn({
        let attempted = attempted.clone();
        async move {
            let mut sockets = tokio::task::JoinSet::new();
            loop {
                let Ok((stream, _)) = stalled_listener.accept().await else {
                    break;
                };
                let attempted = attempted.clone();
                sockets.spawn(async move {
                    attempted.store(true, Ordering::Relaxed);
                    std::future::pending::<()>().await;
                    drop(stream);
                });
            }
        }
    });

    let app = crate::MarmotApp::with_relays_and_config(
        home.path(),
        vec![directory_url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]),
    );
    let mut alice_client = app.client(&alice.label).await.unwrap();
    let group = alice_client
        .create_group("oversized-outboxes", &[])
        .await
        .unwrap()
        .operation
        .expect("founding group");

    let started = Instant::now();
    let invited = alice_client
        .invite_members(&group, &[bob.account_id_hex.as_str()])
        .await
        .unwrap();
    let elapsed = started.elapsed();
    let mls_state = alice_client.group_mls_state(&group).unwrap();

    stalled_server.abort();
    let _ = stalled_server.await;
    app.close_storage().unwrap();
    drop(extra_relays);
    drop(outbox_first);
    drop(directory_relay);

    assert!(
        attempted.load(Ordering::Relaxed),
        "the 26-relay read never dialed the stalled 26th relay"
    );
    assert_eq!(
        invited.member_outcomes,
        vec![MemberResolutionOutcome {
            account_id_hex: bob.account_id_hex,
            status: Selected,
            selected_device_count: 1,
        }]
    );
    assert!(invited.operation.is_some());
    assert_eq!(mls_state.epoch, 1);
    assert_eq!(mls_state.member_count, 2);
    assert!(
        elapsed < Duration::from_millis(4500),
        "26-relay invite waited out the stalled 26th relay instead of sharing the 1s grace: {elapsed:?}"
    );
}

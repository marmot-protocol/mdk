//! How often one setup call asks each relay, and what a relay that never
//! connects costs it (mdk#4836).
use super::*;

const INDEX: &str = "wss://index.example";
const DECLARED: &str = "wss://declared.example";
const DEAD: &str = "wss://dead.example";

fn indexers() -> Vec<String> {
    crate::MarmotDeployment::white_noise()
        .discovery_indexer_endpoints()
        .into_iter()
        .map(|indexer| indexer.0)
        .collect()
}

fn with_dead_discovery() -> OnboardingOptions {
    OnboardingOptions {
        discovery_relays: vec![INDEX.into(), DEAD.into()],
        ..options()
    }
}

/// Everything a healthy setup finds, with `relays` as both relay lists.
fn published(keys: &nostr::prelude::Keys, relays: &[&str], at: u64) -> Vec<NostrTransportEvent> {
    let tags = |name: &str| {
        relays
            .iter()
            .map(|relay| vec![name.to_owned(), (*relay).to_owned()])
            .collect::<Vec<_>>()
    };
    vec![
        signed(keys, 0, vec![], "{}", at),
        signed(keys, 3, vec![], "", at),
        signed(keys, 10002, tags("r"), "", at),
        signed(keys, 10050, tags("relay"), "", at),
    ]
}

impl Network {
    /// How many times each relay was asked for `kind`.
    fn asked_for(&self, kind: u64) -> HashMap<String, usize> {
        let mut asked = HashMap::new();
        for (_, relay) in self.inspections.lock().iter().filter(|(k, _)| *k == kind) {
            *asked.entry(relay.clone()).or_default() += 1;
        }
        asked
    }

    /// The kinds one relay was asked for, in order.
    fn kinds_asked_of(&self, relay: &str) -> Vec<u64> {
        self.inspections
            .lock()
            .iter()
            .filter(|(_, asked)| asked == relay)
            .map(|(kind, _)| *kind)
            .collect()
    }
}

/// Start setup with a local key or an external signer. The returned count is
/// how often the external signer was asked to sign.
async fn begin(
    runtime: &MarmotAppRuntime,
    keys: &nostr::prelude::Keys,
    external: bool,
    options: OnboardingOptions,
) -> Arc<std::sync::atomic::AtomicUsize> {
    let sign_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let setup = runtime.account_setup();
    if external {
        let signer = CountingAutoInboxSigner {
            keys: keys.clone(),
            reject: Arc::new(AtomicBool::new(false)),
            sign_calls: sign_calls.clone(),
            fail_discovery_on_sign: None,
        };
        setup
            .begin_external_signer_onboarding(keys.public_key().to_hex(), signer, options)
            .await
            .unwrap();
    } else {
        setup.begin_with_keys(keys, options).await.unwrap();
    }
    sign_calls
}

/// Every check before the device notice passed, and the notice waits.
fn assert_checked_up_to_device_notice(snapshot: &OnboardingSnapshot) {
    for state in &snapshot.steps[..OnboardingStep::SingleDevice.index()] {
        assert_eq!(state.status, OnboardingStatus::Passed, "{:?}", state.step);
    }
    assert_eq!(
        snapshot.steps[OnboardingStep::SingleDevice.index()].status,
        OnboardingStatus::NeedsInput
    );
}

async fn check(setup: &AccountSetup<'_>, c: &mut OnboardingCheckpoint, step: OnboardingStep) {
    let outcome = setup.check_onboarding_step_outcome(c, step).await.unwrap();
    let StepCheckOutcome::Checked {
        status,
        findings,
        event,
    } = outcome
    else {
        panic!("setup must not create a list here");
    };
    setup
        .apply_checked_step(c, step, status, findings, event)
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_run_asks_each_relay_once_for_the_relay_list() {
    for (external, restricted) in [(false, false), (true, false), (false, true), (true, true)] {
        let (_dir, runtime, network, keys, id) = fresh_identity();
        *network.events.lock() = published(&keys, &[DECLARED], unix_now_seconds());
        let options = OnboardingOptions {
            selected_relays_only: restricted,
            ..options()
        };
        let sign_calls = begin(&runtime, &keys, external, options).await;
        let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_checked_up_to_device_notice(&snapshot);

        let mut expected = vec![INDEX.to_owned(), DECLARED.to_owned()];
        if !restricted {
            expected.extend(indexers());
        }
        let expected: HashMap<_, _> = expected.into_iter().map(|relay| (relay, 1)).collect();
        for kind in [10002, 0, 3, 10050] {
            assert_eq!(network.asked_for(kind), expected, "kind {kind}");
        }
        if external {
            assert_eq!(sign_calls.load(Ordering::SeqCst), 0);
            assert!(network.inspection_signers.lock().iter().all(|(_, s)| !s));
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn dead_discovery_relay_does_not_delay_profile_and_follows() {
    for (external, restricted) in [(false, false), (true, false), (false, true)] {
        let (_dir, runtime, network, keys, id) = fresh_identity();
        *network.events.lock() = published(&keys, &[DECLARED], unix_now_seconds());
        network.never_connects.lock().push(DEAD.into());
        let options = OnboardingOptions {
            selected_relays_only: restricted,
            ..with_dead_discovery()
        };
        let sign_calls = begin(&runtime, &keys, external, options).await;
        let started = tokio::time::Instant::now();
        let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
        assert_eq!(started.elapsed().as_secs(), 26);
        // Relay and inbox list lookups retry once, after 500 ms.
        assert_eq!(
            network.kinds_asked_of(DEAD),
            [10002, 10002, 10050, 10050, 30443]
        );
        assert_checked_up_to_device_notice(&snapshot);
        // The skipped relay is still reported as one that did not answer.
        for step in [OnboardingStep::Profile, OnboardingStep::Follows] {
            assert!(snapshot.steps[step.index()].findings.iter().any(|f| {
                f.issue == OnboardingIssue::TimedOut && f.endpoint.as_deref() == Some(DEAD)
            }));
        }
        assert_eq!(sign_calls.load(Ordering::SeqCst), 0);
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn skipped_relay_never_makes_a_record_missing() {
    let (_dir, runtime, network, keys, id) = fresh_identity();
    // No reachable relay has a profile.
    let mut events = published(&keys, &[DECLARED], unix_now_seconds());
    events.remove(0);
    *network.events.lock() = events;
    network.never_connects.lock().push(DEAD.into());
    begin(&runtime, &keys, false, with_dead_discovery()).await;
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert!(!network.asked_for(0).contains_key(DEAD));
    let profile = &snapshot.steps[OnboardingStep::Profile.index()];
    assert_eq!(profile.status, OnboardingStatus::RetryableFailure);
    assert!(
        profile
            .findings
            .iter()
            .all(|f| f.issue != OnboardingIssue::Missing)
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn relay_that_failed_the_profile_check_is_still_tested_when_declared() {
    let (_dir, runtime, network, keys, id) = fresh_identity();
    *network.events.lock() = published(&keys, &[DECLARED, DEAD], unix_now_seconds());
    network.never_connects.lock().push(DEAD.into());
    begin(&runtime, &keys, false, options()).await;
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_checked_up_to_device_notice(&snapshot);
    // The follows check skips it. The relay list and inbox checks do not.
    assert_eq!(
        network.kinds_asked_of(DEAD),
        [0, 10002, 10002, 10050, 10050, 1059, 30443]
    );
    for step in [OnboardingStep::Relays, OnboardingStep::InboxRelays] {
        assert!(snapshot.steps[step.index()].findings.iter().any(|f| {
            f.issue == OnboardingIssue::TimedOut
                && f.context == OnboardingFindingContext::DeclaredRoute
                && f.endpoint.as_deref() == Some(DEAD)
        }));
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn relay_that_accepted_a_repair_is_asked_for_it() {
    for (step, restored) in [
        (OnboardingStep::Profile, false),
        (OnboardingStep::Follows, false),
        (OnboardingStep::Profile, true),
    ] {
        let (_dir, runtime, network, keys, id) = fresh_identity();
        let mut events = published(&keys, &[DECLARED], unix_now_seconds());
        events.retain(|event| event.kind != step.kind());
        *network.events.lock() = events;
        begin(&runtime, &keys, false, options()).await;
        let setup = runtime.account_setup();
        setup.run_onboarding(&id).await.unwrap();
        let proposal = if step == OnboardingStep::Profile {
            let profile = UserProfileMetadata {
                name: Some("repair".into()),
                ..Default::default()
            };
            setup.propose_onboarding_profile(&id, profile).await
        } else {
            let follow = nostr::prelude::Keys::generate().public_key().to_hex();
            setup.propose_onboarding_follows(&id, vec![follow]).await
        }
        .unwrap();

        // The relay fails relay list lookups but answers for this record.
        network.kind_inspection_errors.lock().insert(
            (10002, "index.example".into()),
            transport_nostr::DirectoryInspectionError::TimedOut,
        );
        let before = network.asked_for(step.kind())[INDEX];
        let (snapshot, asked) = if restored {
            // A crash right after the relay accepted the record.
            let event = signed(&keys, 0, vec![], "{}", unix_now_seconds());
            network.events.lock().push(event.clone());
            let mut c = setup.persisted_checkpoint(&id);
            c.approved = true;
            c.signed_repair = Some(event);
            c.repair_may_have_published = Some(true);
            c.repair_accepted_endpoints = Some(vec![INDEX.into()]);
            setup.save_onboarding(&mut c).unwrap();
            (setup.run_onboarding(&id).await.unwrap(), 1)
        } else {
            let approved = setup.approve_onboarding_repair(&id, proposal.revision);
            let snapshot = approved.await.unwrap();
            let published_to = network.published_endpoints.lock().concat();
            assert!(published_to.iter().any(|relay| relay == INDEX), "{step:?}");
            // Once before the write and once after it.
            (snapshot, 2)
        };
        assert_eq!(
            network.asked_for(step.kind())[INDEX],
            before + asked,
            "{step:?}, restored: {restored}"
        );
        let checked = &snapshot.steps[step.index()];
        assert_eq!(checked.status, OnboardingStatus::Passed, "{step:?}");
        assert!(checked.findings.is_empty(), "{:?}", checked.findings);
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn retry_and_restart_ask_relays_again() {
    let (dir, first, network, keys, id) = fresh_identity();
    *network.events.lock() = published(&keys, &[DECLARED], unix_now_seconds());
    network.never_connects.lock().push(DEAD.into());
    begin(&first, &keys, false, with_dead_discovery()).await;
    let setup = first.account_setup();
    // Cut the call off in the inbox check, after both optional checks skipped
    // the relay.
    let cut_off = timeout(Duration::from_secs(12), setup.run_onboarding(&id));
    assert!(cut_off.await.is_err());
    assert_eq!(network.asked_for(10050)[INDEX], 1);
    assert_eq!(network.kinds_asked_of(DEAD), [10002, 10002, 10050]);
    // Retry asks it for the profile, and is cut off while it waits.
    network.inspections.lock().clear();
    let retry = setup.retry_onboarding_step(&id, OnboardingStep::Profile);
    assert!(timeout(Duration::from_secs(3), retry).await.is_err());
    assert_eq!(network.kinds_asked_of(DEAD), [0]);
    first.shutdown_and_close().await.unwrap();

    // Now the relay is back. A restart asks it again.
    network.never_connects.lock().clear();
    network.inspections.lock().clear();
    let reopened = runtime(dir.path(), network.clone());
    let setup = reopened.account_setup();
    let snapshot = setup.run_onboarding(&id).await.unwrap();
    assert_checked_up_to_device_notice(&snapshot);
    assert_eq!(network.kinds_asked_of(DEAD), [0, 3, 10002, 10050, 30443]);

    // So does Retry of one step, which reruns the ones after it.
    network.inspections.lock().clear();
    setup
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    assert_eq!(network.kinds_asked_of(DEAD), [10002, 10050, 30443]);
    assert_eq!(network.asked_for(10002)[INDEX], 1);
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_are_not_reused_after_the_account_is_restricted() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let now = unix_now_seconds();
    let own = published(&keys, &[DECLARED], now - 60);
    network
        .index_events
        .lock()
        .extend(own.iter().take(3).cloned());
    // Only the public indexers have the newer list.
    let newer = signed(
        &keys,
        10002,
        vec![vec!["r".into(), "wss://healthy.example".into()]],
        "",
        now,
    );
    network.public_indexer_events.lock().push(newer);
    let setup = runtime.account_setup();
    let mut c = setup.persisted_checkpoint(&id);
    check(&setup, &mut c, OnboardingStep::Profile).await;
    assert_eq!(network.asked_for(10002).len(), 1 + indexers().len());

    runtime
        .accounts()
        .app
        .set_account_selected_relays_only(&id, true)
        .unwrap();
    network.inspections.lock().clear();
    check(&setup, &mut c, OnboardingStep::Follows).await;
    check(&setup, &mut c, OnboardingStep::Relays).await;
    assert_eq!(
        c.records[OnboardingStep::Relays.index()].as_ref(),
        Some(&own[2])
    );
    assert_eq!(network.asked_for(10002)[INDEX], 1);
    let asked = network.inspections.lock().clone();
    assert!(asked.iter().all(|(_, relay)| !indexers().contains(relay)));
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn lookup_without_a_list_gives_failed_relays_another_chance() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let setup = runtime.account_setup();
    let mut c = setup.persisted_checkpoint(&id);
    network.never_connects.lock().push(INDEX.into());
    check(&setup, &mut c, OnboardingStep::Profile).await;

    // The relay comes back with the only list. The others keep their answer.
    network.never_connects.lock().clear();
    network.inspections.lock().clear();
    let list = auto_inbox_relay_list(&keys, unix_now_seconds());
    network.index_events.lock().push(list.clone());
    check(&setup, &mut c, OnboardingStep::Relays).await;
    assert_eq!(c.records[OnboardingStep::Relays.index()], Some(list));
    let asked = [INDEX, DECLARED].map(|relay| (relay.to_owned(), 1));
    assert_eq!(network.asked_for(10002), HashMap::from(asked));
    assert_eq!(
        c.snapshot.steps[OnboardingStep::Relays.index()].status,
        OnboardingStatus::Passed
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn asking_only_failed_relays_finds_the_same_as_asking_all() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let setup = runtime.account_setup();
    let mut c = setup.persisted_checkpoint(&id);
    // One relay too many, and the only list is dated in the future.
    c.options.discovery_relays = (0..MAX_RELAYS)
        .map(|n| format!("wss://host{n}.example"))
        .collect();
    c.options.discovery_relays.insert(0, DEAD.into());
    let list = auto_inbox_relay_list(&keys, unix_now_seconds() + 2 * FUTURE_CLOCK_SKEW);
    network.events.lock().push(list);
    network.never_connects.lock().push(DEAD.into());
    let mut all = c.clone();
    check(&setup, &mut all, OnboardingStep::Relays).await;
    check(&setup, &mut c, OnboardingStep::Profile).await;
    network.inspections.lock().clear();
    check(&setup, &mut c, OnboardingStep::Relays).await;

    assert_eq!(
        network.asked_for(10002),
        HashMap::from([(DEAD.to_owned(), 2)])
    );
    let found = |c: &OnboardingCheckpoint| {
        let state = &c.snapshot.steps[OnboardingStep::Relays.index()];
        let mut findings: Vec<_> = state
            .findings
            .iter()
            .map(|f| (format!("{:?}", f.issue), f.endpoint.clone()))
            .collect();
        findings.sort();
        (state.status, findings)
    };
    assert_eq!(found(&c), found(&all));
    let (_, findings) = found(&c);
    assert!(findings.contains(&("TooManyRelays".into(), None)));
    assert!(findings.iter().any(|(issue, _)| issue == "FutureDated"));
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn relays_are_not_skipped_when_none_of_them_answered() {
    let (_dir, runtime, network, _keys, id) = fixture().await;
    let setup = runtime.account_setup();
    let mut c = setup.persisted_checkpoint(&id);
    network.never_connects.lock().push(INDEX.into());
    network.never_connects.lock().extend(indexers());
    check(&setup, &mut c, OnboardingStep::Profile).await;
    assert_eq!(network.asked_for(0).len(), 1 + indexers().len());
    // Our connection is back: the next check asks everyone.
    network.never_connects.lock().clear();
    network.inspections.lock().clear();
    check(&setup, &mut c, OnboardingStep::Follows).await;
    for kind in [10002, 3] {
        assert_eq!(network.asked_for(kind).len(), 1 + indexers().len());
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn kept_answers_expire_five_minutes_after_the_lookup() {
    let (_dir, runtime, network, keys, id) = fresh_identity();
    *network.events.lock() = published(&keys, &[DECLARED], unix_now_seconds());
    network.never_connects.lock().push(DEAD.into());
    begin(&runtime, &keys, false, with_dead_discovery()).await;
    let setup = runtime.account_setup();
    let mut c = setup.persisted_checkpoint(&id);
    check(&setup, &mut c, OnboardingStep::Profile).await;

    // A reused list keeps the time of its lookup.
    c.relay_answers.since -= 100;
    let looked_up_at = c.relay_answers.since;
    let mut reused = c.clone();
    check(&setup, &mut reused, OnboardingStep::Relays).await;
    assert_eq!(network.asked_for(10002)[INDEX], 1);
    assert_eq!(
        reused.snapshot.steps[OnboardingStep::Relays.index()].checked_at,
        Some(looked_up_at)
    );

    c.relay_answers.since -= CHECK_MAX_AGE;
    check(&setup, &mut c, OnboardingStep::Relays).await;
    assert_eq!(network.asked_for(10002)[INDEX], 2);
    assert!(c.snapshot.steps[OnboardingStep::Relays.index()].checked_at > Some(looked_up_at));
    runtime.shutdown_and_close().await.unwrap();
}

/// The discovery relay sends `event` and never finishes its answer.
fn cut_off_after(network: &Network, event: NostrTransportEvent) {
    network.kind_inspection_errors.lock().insert(
        (event.kind, "index.example".into()),
        transport_nostr::DirectoryInspectionError::Partial {
            records: vec![DirectoryRelayEventRecord {
                endpoints: vec![TransportEndpoint(INDEX.into())],
                event,
            }],
            cause: Box::new(transport_nostr::DirectoryInspectionError::TimedOut),
        },
    );
}

#[tokio::test(start_paused = true)]
async fn list_from_a_relay_that_was_cut_off_still_shows_where_to_search() {
    let (_dir, runtime, network, keys, id) = fresh_identity();
    let options = OnboardingOptions {
        selected_relays_only: true,
        ..options()
    };
    begin(&runtime, &keys, false, options).await;
    // Only the declared relay has the profile and follows. The discovery relay
    // answers that it has neither.
    let mut own = published(&keys, &[DECLARED], unix_now_seconds());
    cut_off_after(&network, own.remove(2));
    network
        .endpoint_events
        .lock()
        .insert("declared.example".into(), own);
    let setup = runtime.account_setup();
    let mut c = setup.persisted_checkpoint(&id);
    for step in [OnboardingStep::Profile, OnboardingStep::Follows] {
        check(&setup, &mut c, step).await;
        assert_eq!(
            c.snapshot.steps[step.index()].status,
            OnboardingStatus::Passed
        );
        let asked = [INDEX, DECLARED].map(|relay| (relay.to_owned(), 1));
        assert_eq!(network.asked_for(step.kind()), HashMap::from(asked));
    }

    // No relay finished its answer, so the relay list check asks again. A
    // complete answer without the list doesn't undo the one we saw.
    assert_eq!(network.asked_for(10002)[INDEX], 2);
    network.kind_inspection_errors.lock().clear();
    check(&setup, &mut c, OnboardingStep::Relays).await;
    assert_eq!(network.asked_for(10002)[INDEX], 3);
    assert!(c.records[OnboardingStep::Relays.index()].is_some());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn relay_cut_off_after_an_answer_is_not_skipped() {
    let (_dir, runtime, network, keys, id) = fixture().await;
    let setup = runtime.account_setup();
    let mut c = setup.persisted_checkpoint(&id);
    let list = auto_inbox_relay_list(&keys, unix_now_seconds());
    cut_off_after(&network, list);
    check(&setup, &mut c, OnboardingStep::Profile).await;
    assert_eq!(network.kinds_asked_of(INDEX), [10002, 10002, 0]);
    runtime.shutdown_and_close().await.unwrap();
}

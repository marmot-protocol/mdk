// This device's KeyPackage slot (mdk#2628 item 1.2): a 30-day lifetime, a
// refresh at least weekly and on its other triggers, the replacement grace
// period for a superseded KeyPackage, and re-signing a signed KeyPackage the
// publisher can no longer send (D8). `foundation/key-packages.md`, "Refreshing
// a slot".

const DAY: u64 = 24 * 60 * 60;
const KEY_ENDPOINT: &str = "wss://keys.example";

/// A runtime over `session` whose maintenance clock is `wall`. `random` is
/// the first sampled value: 0 schedules the first refresh 6 days after
/// publication, `DAY` schedules it 7 days after.
fn slot_runtime<K: KeyPackagePublisher>(
    session: AccountDeviceSession,
    publisher: K,
    wall: &Arc<TestWallClock>,
    random: u64,
    endpoints: &[&str],
) -> AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, K> {
    AccountDeviceRuntime::new(
        session,
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]).key_package_endpoints(
            endpoints
                .iter()
                .map(|endpoint| TransportEndpoint((*endpoint).into()))
                .collect(),
        ),
        publisher,
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(random)),
    )
}

fn slot_lifecycle<A, R, K>(
    runtime: &AccountDeviceRuntime<A, R, K>,
) -> cgka_traits::KeyPackageLifecycleState
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    runtime.key_package_maintenance_status().unwrap().unwrap()
}

fn advertised_components(key_package: &cgka_traits::engine::KeyPackage) -> Vec<u16> {
    cgka_engine::key_package::key_package_metadata(key_package)
        .unwrap()
        .app_components
}

#[tokio::test]
async fn the_slot_is_republished_weekly_with_a_thirty_day_lifetime() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot weekly refresh").unwrap();
    // KeyPackage lifetimes come from the system clock.
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RecordingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        DAY,
        &[KEY_ENDPOINT],
    );

    let first = runtime.publish_fresh_key_package().await.unwrap();
    let metadata = cgka_engine::key_package::key_package_metadata(&first).unwrap();
    assert_eq!(metadata.not_after - metadata.not_before, 2_595_600);
    let published = slot_lifecycle(&runtime);
    let published_at = published.authored_event_created_at.unwrap().0;
    assert_eq!(
        published.refresh_at,
        Some(Timestamp(published_at + 7 * DAY))
    );
    assert!(published.refresh_at < published.current_not_after);

    // Nothing is republished until the week is up.
    wall.set(published_at + 7 * DAY - 1);
    assert!(!runtime.key_package_network_maintenance_due().unwrap());
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.publications().len(), 1);

    wall.set(published_at + 7 * DAY);
    assert!(runtime.key_package_network_maintenance_due().unwrap());
    runtime.run_due_maintenance().await.unwrap();
    let refreshed = slot_lifecycle(&runtime);
    assert_ne!(
        refreshed.current_key_package_ref,
        published.current_key_package_ref
    );
    assert_eq!(
        refreshed.authored_event_created_at,
        Some(Timestamp(published_at + 7 * DAY))
    );
    let publications = publisher.publications();
    assert_eq!(publications.len(), 2);
    assert!(
        publications
            .iter()
            .all(|publication| publication.slot_id == published.stable_slot_id),
        "every refresh replaces the one slot"
    );
    // The next refresh is scheduled from the new publication.
    assert!(
        refreshed.refresh_at.unwrap().0 <= published_at + 14 * DAY,
        "refreshed at least weekly"
    );

    // An inviter may still hold the superseded KeyPackage, so it stays held
    // for the grace period after the confirmed replacement.
    let retained = retained_entry(&refreshed, &first);
    assert!(!retained.consumed);
    assert_eq!(retained.authored_event_id, published.authored_event_id);
    assert_eq!(
        retained.delete_at(),
        Timestamp(published_at + 7 * DAY + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS)
    );
}

#[tokio::test]
async fn a_refresh_scheduled_under_the_old_lifetime_is_due_a_week_after_publication() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot legacy refresh schedule").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingKeyPackages::default(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    runtime.publish_fresh_key_package().await.unwrap();
    // Before 30-day lifetimes, a refresh fell due 63 to 70 days after
    // publication.
    let mut lifecycle = slot_lifecycle(&runtime);
    let published_at = lifecycle.authored_event_created_at.unwrap().0;
    lifecycle.refresh_at = Some(Timestamp(published_at + 63 * DAY));
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();

    wall.set(published_at + 7 * DAY - 1);
    assert!(!runtime.key_package_network_maintenance_due().unwrap());
    assert!(!runtime.key_package_maintenance_requires_catch_up().unwrap());
    wall.set(published_at + 7 * DAY);
    assert!(runtime.key_package_network_maintenance_due().unwrap());
    assert!(runtime.key_package_maintenance_requires_catch_up().unwrap());
}

#[tokio::test]
async fn a_change_in_supported_components_republishes_the_slot() {
    use cgka_traits::app_components::GROUP_AVATAR_URL_COMPONENT_ID;
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("kp slot capability change").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RecordingKeyPackages::default();
    let open = |upgraded| {
        slot_runtime(
            component_migration_session(&database, &key, b"alice", upgraded),
            publisher.clone(),
            &wall,
            0,
            &[KEY_ENDPOINT],
        )
    };

    let mut runtime = open(false);
    let before = runtime.publish_fresh_key_package().await.unwrap();
    assert!(!advertised_components(&before).contains(&GROUP_AVATAR_URL_COMPONENT_ID));
    drop(runtime);

    // A build that supports the same components owes nothing.
    let runtime = open(false);
    assert!(!runtime.key_package_network_maintenance_due().unwrap());
    drop(runtime);

    // A build that supports one more replaces the KeyPackage rather than
    // republishing the old advertisement.
    let mut runtime = open(true);
    assert!(runtime.key_package_network_maintenance_due().unwrap());
    let upgraded = runtime.republish_key_package().await.unwrap();
    assert_ne!(upgraded, before);
    assert!(advertised_components(&upgraded).contains(&GROUP_AVATAR_URL_COMPONENT_ID));
    assert!(!runtime.key_package_network_maintenance_due().unwrap());
    drop(runtime);

    // A build that drops it replaces it again, through maintenance.
    let mut runtime = open(false);
    assert!(runtime.key_package_network_maintenance_due().unwrap());
    runtime.run_due_maintenance().await.unwrap();
    let downgraded = slot_lifecycle(&runtime).current_key_package.unwrap();
    assert!(!advertised_components(&downgraded).contains(&GROUP_AVATAR_URL_COMPONENT_ID));
    assert_eq!(publisher.publications().len(), 3);
}

#[tokio::test]
async fn a_consumed_key_package_waits_for_its_randomized_jitter_before_republishing() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot consumed jitter").unwrap();
    let start = unix_now();

    let run_with_seed = |name: &'static str, seed: u64| {
        let alice_path = dir.path().join(format!("{name}.sqlite"));
        let bob_path = dir.path().join(format!("bob-{name}.sqlite"));
        let key = SqlCipherKey::new(key.as_secret_str()).unwrap();
        async move {
            let wall = Arc::new(TestWallClock::new(start));
            let publisher = RecordingKeyPackages::default();
            let mut alice = slot_runtime(
                session(alice_path, &key, name.as_bytes()),
                publisher.clone(),
                &wall,
                seed,
                &[KEY_ENDPOINT],
            );
            let consumed = alice.publish_fresh_key_package().await.unwrap();
            let mut bob = session(bob_path, &key, format!("bob-{name}").as_bytes());
            let alice_id = alice.session().self_id();
            let welcome =
                welcome_for_key_package(&mut bob, &alice_id, consumed.clone(), "invite").await;
            let joined = alice.session_mut().ingest(welcome).await.unwrap();
            assert_eq!(joined.outcome, cgka_traits::IngestOutcome::Processed);

            // At 0 s after consumption, default timing must defer replacement
            // into [5, 25] s instead of echoing kind:30443 immediately.
            assert!(
                !alice.key_package_network_maintenance_due().unwrap(),
                "consumed KeyPackage must not replace at 0 s under default timing"
            );
            let due = alice.maintenance_due(&[]).unwrap();
            let due_at = due
                .at
                .expect("maintenance_due must expose the jittered replacement timestamp");
            let delay = due_at.0.saturating_sub(start);
            assert!(
                (5..=25).contains(&delay),
                "expected consumed KeyPackage jitter in 5..=25 s, got {delay} s"
            );
            alice.run_due_maintenance().await.unwrap();
            assert_eq!(publisher.publications().len(), 1);

            // One second before the sampled deadline, replacement still waits.
            wall.set(due_at.0 - 1);
            assert!(!alice.key_package_network_maintenance_due().unwrap());
            alice.run_due_maintenance().await.unwrap();
            assert_eq!(publisher.publications().len(), 1);

            // At the sampled deadline, maintenance republishes the slot.
            wall.set(due_at.0);
            assert!(alice.key_package_network_maintenance_due().unwrap());
            alice.run_due_maintenance().await.unwrap();
            let lifecycle = slot_lifecycle(&alice);
            assert_ne!(lifecycle.current_key_package, Some(consumed));
            assert_eq!(publisher.publications().len(), 2);
            delay
        }
    };

    let delay_low = run_with_seed("alice-low", 0).await;
    let delay_high = run_with_seed("alice-high", 73).await;
    assert_ne!(
        delay_low, delay_high,
        "distinct entropy draws must spread post-Welcome KeyPackage replacements"
    );

    // Urgent replacement triggers (e.g. expiry) still fire immediately without
    // waiting for post-Welcome jitter, and immediate timing zeroes the window.
    let wall = Arc::new(TestWallClock::new(start));
    let publisher = RecordingKeyPackages::default();
    let mut immediate = slot_runtime(
        session(dir.path().join("alice-imm.sqlite"), &key, b"alice-imm"),
        publisher.clone(),
        &wall,
        73,
        &[KEY_ENDPOINT],
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    let consumed = immediate.publish_fresh_key_package().await.unwrap();
    let mut bob = session(dir.path().join("bob-imm.sqlite"), &key, b"bob-imm");
    let welcome =
        welcome_for_key_package(&mut bob, &immediate.session().self_id(), consumed, "imm").await;
    immediate.session_mut().ingest(welcome).await.unwrap();
    assert!(
        immediate.key_package_network_maintenance_due().unwrap(),
        "MaintenanceTiming::immediate() must keep consumed KeyPackage replacement immediate"
    );
}

#[tokio::test]
async fn a_welcome_that_consumes_the_current_key_package_republishes_the_slot() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot consumed welcome").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RecordingKeyPackages::default();
    let mut alice = slot_runtime(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    let consumed = alice.publish_fresh_key_package().await.unwrap();
    assert!(!alice.key_package_network_maintenance_due().unwrap());

    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let alice_id = alice.session().self_id();
    let welcome = welcome_for_key_package(&mut bob, &alice_id, consumed.clone(), "invite").await;
    let joined = alice.session_mut().ingest(welcome).await.unwrap();
    assert_eq!(joined.outcome, cgka_traits::IngestOutcome::Processed);

    // Consumed replacement waits for its randomized post-Welcome jitter window.
    assert!(!alice.key_package_network_maintenance_due().unwrap());
    let due_at = alice
        .maintenance_due(&[])
        .unwrap()
        .at
        .expect("consumed KeyPackage replacement must be scheduled");
    wall.set(due_at.0);
    assert!(alice.key_package_network_maintenance_due().unwrap());
    alice.run_due_maintenance().await.unwrap();
    let lifecycle = slot_lifecycle(&alice);
    assert_ne!(lifecycle.current_key_package, Some(consumed.clone()));
    assert!(retained_entry(&lifecycle, &consumed).consumed);
    assert_eq!(publisher.publications().len(), 2);
    assert!(!alice.key_package_network_maintenance_due().unwrap());
}

#[tokio::test]
async fn a_welcome_built_before_a_refresh_opens_for_a_day_after_the_replacement_is_confirmed() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot superseded welcome").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let mut alice = slot_runtime(
        nostr_device_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingKeyPackages::default(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    let superseded = alice.publish_fresh_key_package().await.unwrap();
    let published = slot_lifecycle(&alice);
    // The KeyPackage as inviters fetch it, carrying its publication's id for
    // the rumor to name.
    let fetched = cgka_traits::engine::KeyPackage {
        source: Some(cgka_traits::engine::KeyPackageSource {
            event_id: published.authored_event_id.clone().unwrap(),
        }),
        ..superseded.clone()
    };

    // Two inviters fetch it just before the weekly refresh.
    let mut bob = nostr_device_session(dir.path().join("bob.sqlite"), &key, b"bob");
    let (early_group, early) = create_group(&mut bob, &[&fetched], "early").await;
    let (_, late) = create_group(&mut bob, &[&fetched], "late").await;

    let confirmed_at = published.refresh_at.unwrap().0;
    wall.set(confirmed_at);
    alice.run_due_maintenance().await.unwrap();
    assert_ne!(
        slot_lifecycle(&alice).current_key_package,
        Some(superseded.clone())
    );

    // Inside the grace period the superseded KeyPackage still opens a Welcome
    // whose rumor names its publication.
    wall.set(confirmed_at + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS - 1);
    alice.run_due_maintenance().await.unwrap();
    let opened = alice.session_mut().ingest(early[0].clone()).await.unwrap();
    assert_eq!(opened.outcome, cgka_traits::IngestOutcome::Processed);
    assert_eq!(
        joins(std::slice::from_ref(&opened)),
        vec![(early_group, early[0].id.clone())]
    );

    // Once it ends the private key is deleted, and a Welcome for it no longer
    // opens.
    wall.set(confirmed_at + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS);
    alice.run_due_maintenance().await.unwrap();
    assert!(
        !alice
            .durably_owned_key_packages()
            .unwrap()
            .contains(&superseded)
    );
    let refused = alice.session_mut().ingest(late[0].clone()).await.unwrap();
    assert!(
        matches!(refused.outcome, cgka_traits::IngestOutcome::Ignored { .. }),
        "{:?}",
        refused.outcome
    );
    assert!(joins(std::slice::from_ref(&refused)).is_empty());
}

#[tokio::test]
async fn a_consumed_replacement_superseded_before_confirmation_keeps_its_day() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot consumed superseded").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RefusingKeyPackages::default();
    let mut alice = slot_runtime(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    let consumed = alice
        .prepare_fresh_key_package(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .await
        .unwrap();

    // An inviter used the replacement before any relay acknowledged it.
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let alice_id = alice.session().self_id();
    let welcome = welcome_for_key_package(&mut bob, &alice_id, consumed.clone(), "invite").await;
    let joined = alice.session_mut().ingest(welcome).await.unwrap();
    assert_eq!(joined.outcome, cgka_traits::IngestOutcome::Processed);

    // It is superseded, and no replacement is ever confirmed.
    publisher.refuse_all.store(true, Ordering::Relaxed);
    alice.publish_fresh_key_package().await.unwrap_err();
    let retained = retained_entry(&slot_lifecycle(&alice), &consumed);
    assert!(retained.consumed && !retained.awaiting_confirmed_replacement);
    // Staging time: the replacement's created_at, a second past the
    // superseded one's.
    let superseded_at = retained.replaced_at.0;
    assert!(superseded_at - wall.now().0 <= 1);

    // It keeps the consumed rule: deleted a day after it was superseded.
    wall.set(superseded_at + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS - 1);
    alice.run_due_maintenance().await.unwrap();
    assert!(
        alice
            .durably_owned_key_packages()
            .unwrap()
            .contains(&consumed)
    );
    wall.set(superseded_at + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS);
    alice.run_due_maintenance().await.unwrap();
    assert!(
        !alice
            .durably_owned_key_packages()
            .unwrap()
            .contains(&consumed)
    );
    assert!(slot_lifecycle(&alice).pending_replacement.is_some());
}

#[tokio::test]
async fn a_restart_during_a_refresh_keeps_one_slot_and_every_key() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("kp slot restart refresh").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let mut runtime = slot_runtime(
        current_session(&database, &key, b"alice"),
        RecordingKeyPackages::default(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    let old = runtime.publish_fresh_key_package().await.unwrap();
    let before = slot_lifecycle(&runtime);
    drop(runtime);

    // The refresh is staged, signed and sent, and the process stops before an
    // acknowledgement is recorded.
    wall.set(before.refresh_at.unwrap().0);
    let interrupted_publisher = ExposedThenFailsKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(&database, &key, b"alice"),
        interrupted_publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    runtime.run_due_maintenance().await.unwrap();
    let interrupted = slot_lifecycle(&runtime);
    let pending = interrupted
        .pending_replacement
        .clone()
        .expect("the refresh is still owed");
    let sent = pending.signed_event.clone().unwrap();
    assert_eq!(interrupted.current_key_package, Some(old.clone()));
    drop(runtime);

    // After the restart the same signed refresh completes: no second
    // KeyPackage, no second slot.
    wall.set(before.refresh_at.unwrap().0 + 60 * 60);
    let publisher = PartialFanoutKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(&database, &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    runtime.run_due_maintenance().await.unwrap();
    let after = slot_lifecycle(&runtime);
    assert!(after.pending_replacement.is_none());
    assert_eq!(after.current_key_package, Some(pending.key_package.clone()));
    assert_eq!(after.authored_event_id, Some(sent.id.clone()));
    let publications = publisher.publications();
    assert_eq!(publications.len(), 1);
    assert_eq!(publications[0].1, sent);
    assert_eq!(after.stable_slot_id, before.stable_slot_id);
    assert!(
        interrupted_publisher
            .publications()
            .iter()
            .chain(publications.iter().map(|(publication, _)| publication))
            .all(|publication| publication.slot_id == before.stable_slot_id)
    );

    // No key is lost: the superseded KeyPackage is retained under its
    // publication's id, and both private bundles are still held. Its grace
    // period runs from the confirmed replacement, not from the interrupted
    // attempt.
    let retained = retained_entry(&after, &old);
    assert_eq!(retained.authored_event_id, before.authored_event_id);
    assert_eq!(
        retained.replaced_at,
        Timestamp(before.refresh_at.unwrap().0 + 60 * 60)
    );
    let owned = runtime.durably_owned_key_packages().unwrap();
    assert!(owned.contains(&old));
    assert!(owned.contains(&pending.key_package));
}

/// Publisher that refuses chosen signed artifacts as unusable, as the Nostr
/// publisher refuses one an earlier build signed under rules this one no
/// longer accepts. Records each attempt as `(artifact id, sent)`.
#[derive(Clone, Default)]
struct RefusingKeyPackages {
    refused: Arc<Mutex<Vec<MessageId>>>,
    refuse_all: Arc<std::sync::atomic::AtomicBool>,
    /// Accept only the first endpoint of each publication.
    partial: Arc<std::sync::atomic::AtomicBool>,
    /// Never answer for an artifact it does not refuse, as if the process
    /// stopped while sending it.
    hang: Arc<std::sync::atomic::AtomicBool>,
    attempts: Arc<Mutex<Vec<(MessageId, bool)>>>,
}

impl RefusingKeyPackages {
    fn refuse(&self, id: &MessageId) {
        self.refused.lock().unwrap().push(id.clone());
    }

    fn attempts(&self) -> Vec<(MessageId, bool)> {
        self.attempts.lock().unwrap().clone()
    }
}

#[async_trait]
impl KeyPackagePublisher for RefusingKeyPackages {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        Ok(Some(test_key_package_slot(account_id)))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        Ok(test_key_package_artifact(&publication))
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        let refused = self.refuse_all.load(Ordering::Relaxed)
            || self.refused.lock().unwrap().contains(&artifact.id);
        self.attempts
            .lock()
            .unwrap()
            .push((artifact.id.clone(), !refused));
        if refused {
            return Err(KeyPackagePublishError::unusable_artifact(
                "injected unusable artifact",
            ));
        }
        if self.hang.load(Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }
        let accepted = if self.partial.load(Ordering::Relaxed) {
            1
        } else {
            publication.endpoints.len()
        };
        Ok(KeyPackagePublishReceipt {
            accepted: publication.endpoints[..accepted].to_vec(),
            failed: publication.endpoints[accepted..].to_vec(),
        })
    }
}

#[tokio::test]
async fn a_replacement_the_publisher_can_no_longer_send_is_resigned() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot unusable pending").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RefusingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    // A replacement signed by an earlier build, which this one refuses to send.
    let stale = runtime
        .prepare_fresh_key_package(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .await
        .unwrap();
    let stale_event = slot_lifecycle(&runtime)
        .pending_replacement
        .unwrap()
        .signed_event
        .unwrap();
    publisher.refuse(&stale_event.id);

    let published = runtime.publish_fresh_key_package().await.unwrap();
    assert_ne!(published, stale);
    let lifecycle = slot_lifecycle(&runtime);
    let resigned = lifecycle.authored_event_id.clone().unwrap();
    assert_eq!(
        publisher.attempts(),
        vec![(stale_event.id.clone(), false), (resigned, true)]
    );
    assert!(lifecycle.authored_event_created_at.unwrap() > stale_event.created_at);

    // The refused replacement stays held under its own publication id, since
    // an earlier build may have sent it, and its grace period started with
    // the confirmed replacement.
    let retained = retained_entry(&lifecycle, &stale);
    assert_eq!(retained.authored_event_id, Some(stale_event.id.clone()));
    assert!(!retained.awaiting_confirmed_replacement);
    assert_eq!(retained.replaced_at, wall.now());
    assert!(
        lifecycle
            .held_publications()
            .any(|(id, _)| id == &stale_event.id)
    );
    assert!(
        runtime
            .durably_owned_key_packages()
            .unwrap()
            .contains(&stale)
    );
}

#[tokio::test]
async fn a_publisher_that_refuses_its_own_artifacts_gets_one_resigned_replacement() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot refusing publisher").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RefusingKeyPackages::default();
    publisher.refuse_all.store(true, Ordering::Relaxed);
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );

    let error = runtime.publish_fresh_key_package().await.unwrap_err();
    assert!(matches!(&error, AccountError::KeyPackage(error) if error.artifact_unusable));
    assert_eq!(
        publisher.attempts().len(),
        2,
        "the original and one re-signed"
    );
    let lifecycle = slot_lifecycle(&runtime);
    let pending = lifecycle.pending_replacement.as_ref().unwrap();
    assert_eq!(
        pending.last_failure_code.as_deref(),
        Some("artifact_unusable")
    );
    assert_eq!(runtime.durably_owned_key_packages().unwrap().len(), 2);

    // The re-signed bytes are not superseded again, so later attempts mint no
    // further private bundles.
    for _ in 0..3 {
        runtime.publish_fresh_key_package().await.unwrap_err();
        wall.set(wall.now().0 + 60 * 60);
        runtime.run_due_maintenance().await.unwrap();
    }
    assert_eq!(runtime.durably_owned_key_packages().unwrap().len(), 2);
    assert_eq!(
        slot_lifecycle(&runtime)
            .pending_replacement
            .unwrap()
            .key_package,
        pending.key_package
    );
}

#[tokio::test]
async fn paused_maintenance_leaves_an_unusable_replacement_for_resume() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot unusable while paused").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RefusingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    let stale = runtime
        .prepare_fresh_key_package(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .await
        .unwrap();
    let stale_event = slot_lifecycle(&runtime)
        .pending_replacement
        .unwrap()
        .signed_event
        .unwrap();
    publisher.refuse(&stale_event.id);

    // Paused maintenance may retry the prepared replacement but generates no
    // new key, and the build keeps its one replacement.
    runtime.pause_maintenance();
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.attempts(), vec![(stale_event.id.clone(), false)]);
    let paused = slot_lifecycle(&runtime);
    assert_eq!(paused.pending_replacement.unwrap().key_package, stale);
    assert!(paused.unusable_artifact_replaced_by.is_none());
    assert_eq!(runtime.durably_owned_key_packages().unwrap().len(), 1);

    runtime.resume_maintenance();
    wall.set(wall.now().0 + 60 * 60);
    runtime.run_due_maintenance().await.unwrap();
    let resumed = slot_lifecycle(&runtime);
    assert!(resumed.pending_replacement.is_none());
    assert_ne!(resumed.current_key_package, Some(stale));
    assert_eq!(runtime.durably_owned_key_packages().unwrap().len(), 2);
}

#[tokio::test]
async fn a_restart_while_sending_the_resigned_replacement_does_not_resign_again() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("kp slot resign restart").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RefusingKeyPackages::default();
    let open = || {
        slot_runtime(
            current_session(&database, &key, b"alice"),
            publisher.clone(),
            &wall,
            0,
            &[KEY_ENDPOINT],
        )
    };
    let mut runtime = open();
    runtime
        .prepare_fresh_key_package(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .await
        .unwrap();
    let stale_event = slot_lifecycle(&runtime)
        .pending_replacement
        .unwrap()
        .signed_event
        .unwrap();
    publisher.refuse(&stale_event.id);

    // The process stops while sending the re-signed replacement, before any
    // refusal of it is recorded.
    publisher.hang.store(true, Ordering::Relaxed);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            runtime.publish_fresh_key_package()
        )
        .await
        .is_err()
    );
    drop(runtime);

    // After the restart this build's publisher refuses everything, and the
    // build has spent its one replacement.
    publisher.hang.store(false, Ordering::Relaxed);
    publisher.refuse_all.store(true, Ordering::Relaxed);
    let mut runtime = open();
    assert_eq!(runtime.durably_owned_key_packages().unwrap().len(), 2);
    for _ in 0..3 {
        runtime.publish_fresh_key_package().await.unwrap_err();
    }
    assert_eq!(runtime.durably_owned_key_packages().unwrap().len(), 2);
}

#[tokio::test]
async fn a_later_build_replaces_an_artifact_an_earlier_build_could_not_send() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot later build").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RefusingKeyPackages::default();
    publisher.refuse_all.store(true, Ordering::Relaxed);
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    runtime.publish_fresh_key_package().await.unwrap_err();
    let refused = slot_lifecycle(&runtime).pending_replacement.unwrap();
    let refused_event = refused.signed_event.clone().unwrap();

    // An earlier build used its one replacement; this build's publisher still
    // refuses the bytes that build signed, but sends what this build signs.
    let mut lifecycle = slot_lifecycle(&runtime);
    lifecycle.unusable_artifact_replaced_by = Some("0.0.0-earlier".into());
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();
    publisher.refuse_all.store(false, Ordering::Relaxed);
    publisher.refuse(&refused_event.id);

    let published = runtime.publish_fresh_key_package().await.unwrap();
    assert_ne!(published, refused.key_package);
    let lifecycle = slot_lifecycle(&runtime);
    assert!(lifecycle.pending_replacement.is_none());
    assert_eq!(
        retained_entry(&lifecycle, &refused.key_package).authored_event_id,
        Some(refused_event.id)
    );
    assert_eq!(
        lifecycle.unusable_artifact_replaced_by.as_deref(),
        Some(env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test]
async fn a_superseded_replacement_recorded_by_an_earlier_build_waits_for_a_confirmed_one() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot legacy superseded").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RefusingKeyPackages::default();
    publisher.refuse_all.store(true, Ordering::Relaxed);
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    // A replacement superseded by another that no relay has acknowledged.
    runtime.publish_fresh_key_package().await.unwrap_err();
    let lifecycle = slot_lifecycle(&runtime);
    let superseded = lifecycle.retained_private_material[0].key_package.clone();

    // Rewrite the record as a build before the confirmation flag stored it.
    let mut value = serde_json::to_value(&lifecycle).unwrap();
    value["retained_private_material"][0]
        .as_object_mut()
        .unwrap()
        .remove("awaiting_confirmed_replacement");
    runtime
        .session()
        .put_key_package_lifecycle(&serde_json::from_value(value).unwrap())
        .unwrap();

    // Days pass without a confirmed replacement, and the key is kept.
    wall.set(wall.now().0 + 3 * DAY);
    runtime.run_due_maintenance().await.unwrap();
    assert!(
        runtime
            .durably_owned_key_packages()
            .unwrap()
            .contains(&superseded)
    );

    // Its grace period starts at the confirmed replacement.
    publisher.refuse_all.store(false, Ordering::Relaxed);
    wall.set(wall.now().0 + 60 * 60);
    runtime.run_due_maintenance().await.unwrap();
    let confirmed_at = wall.now().0;
    assert!(slot_lifecycle(&runtime).pending_replacement.is_none());
    wall.set(confirmed_at + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS - 1);
    runtime.run_due_maintenance().await.unwrap();
    assert!(
        runtime
            .durably_owned_key_packages()
            .unwrap()
            .contains(&superseded)
    );
    wall.set(confirmed_at + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS);
    runtime.run_due_maintenance().await.unwrap();
    assert!(
        !runtime
            .durably_owned_key_packages()
            .unwrap()
            .contains(&superseded)
    );
}

#[tokio::test]
async fn a_current_key_package_the_publisher_can_no_longer_send_is_replaced() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot unusable current").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RefusingKeyPackages::default();
    publisher.partial.store(true, Ordering::Relaxed);
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT, "wss://keys-2.example"],
    );
    let first = runtime.publish_fresh_key_package().await.unwrap();
    let published = slot_lifecycle(&runtime);
    let first_event = published.authored_event_id.clone().unwrap();
    assert!(runtime.key_package_has_pending_fanout().unwrap());

    // Resending it to the relay that missed it is refused, so it is replaced
    // by a freshly signed KeyPackage in the same slot.
    publisher.partial.store(false, Ordering::Relaxed);
    publisher.refuse(&first_event);
    wall.set(wall.now().0 + 60 * 60);
    runtime.run_due_maintenance().await.unwrap();
    let replaced = slot_lifecycle(&runtime);
    let replacement_event = replaced.authored_event_id.clone().unwrap();
    assert_ne!(replacement_event, first_event);
    assert_eq!(replaced.stable_slot_id, published.stable_slot_id);
    assert_eq!(
        publisher.attempts(),
        vec![
            (first_event.clone(), true),
            (first_event.clone(), false),
            (replacement_event, true),
        ]
    );
    assert!(!runtime.key_package_has_pending_fanout().unwrap());
    assert_eq!(
        retained_entry(&replaced, &first).authored_event_id,
        Some(first_event)
    );
}

#[tokio::test]
async fn an_expired_pending_replacement_is_not_published_and_is_replaced_on_next_publish() {
    #[derive(Clone)]
    struct ClockSteppingPublisher {
        inner: RecordingKeyPackages,
        wall: Arc<TestWallClock>,
        advance_on_prepare: Arc<std::sync::atomic::AtomicU64>,
    }

    #[async_trait::async_trait]
    impl KeyPackagePublisher for ClockSteppingPublisher {
        fn legacy_slot_id(
            &self,
            account_id: &cgka_traits::MemberId,
        ) -> Result<Option<String>, marmot_session::KeyPackagePublishError> {
            self.inner.legacy_slot_id(account_id)
        }

        async fn prepare_key_package(
            &self,
            publication: marmot_session::KeyPackagePublication,
        ) -> Result<cgka_traits::SignedPublicationArtifact, marmot_session::KeyPackagePublishError>
        {
            let artifact = self.inner.prepare_key_package(publication).await?;
            let step = self
                .advance_on_prepare
                .swap(0, std::sync::atomic::Ordering::SeqCst);
            if step > 0 {
                self.wall.set(self.wall.now().0.saturating_add(step));
            }
            Ok(artifact)
        }

        async fn publish_prepared_key_package(
            &self,
            publication: &marmot_session::KeyPackagePublication,
            artifact: &cgka_traits::SignedPublicationArtifact,
        ) -> Result<marmot_session::KeyPackagePublishReceipt, marmot_session::KeyPackagePublishError>
        {
            self.inner
                .publish_prepared_key_package(publication, artifact)
                .await
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot expired pending").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let inner = RecordingKeyPackages::default();
    let advance_on_prepare = Arc::new(std::sync::atomic::AtomicU64::new(31 * DAY));
    let publisher = ClockSteppingPublisher {
        inner: inner.clone(),
        wall: wall.clone(),
        advance_on_prepare: advance_on_prepare.clone(),
    };
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher,
        &wall,
        0,
        &[KEY_ENDPOINT],
    );

    // The signer returned after the staged pending replacement already expired:
    // publish_fresh_key_package must refuse without publishing it.
    let error = runtime
        .publish_fresh_key_package()
        .await
        .expect_err("expired prepared replacement must not publish");
    assert!(
        matches!(
            error,
            marmot_session::AccountError::KeyPackage(ref err) if !err.externally_exposed
        ),
        "expected unexposed KeyPackage error, got {error:?}"
    );
    assert!(inner.publications().is_empty());

    // Bring the test clock back to real time and mark the staged replacement as
    // expired at `now` (simulating a replacement staged 30 days earlier) so a
    // freshly generated OpenMLS replacement has a valid future `not_after`.
    wall.set(now);
    let mut lifecycle = slot_lifecycle(&runtime);
    lifecycle.pending_replacement.as_mut().unwrap().not_after = Timestamp(now);
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();
    let expired_pending = lifecycle.pending_replacement.unwrap();

    // While paused, maintenance does not schedule or retry an expired pending
    // replacement (it is obsolete, not publishable prepared work).
    runtime.pause_maintenance();
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(expired_pending.not_after));
    assert!(!due.retry_while_owed);

    // Unpausing and publishing replaces the expired pending artifact with a fresh
    // package and retires the expired retained private material during promotion.
    runtime.resume_maintenance();
    assert!(runtime.key_package_network_maintenance_due().unwrap());
    let fresh = runtime.publish_fresh_key_package().await.unwrap();
    assert_ne!(fresh, expired_pending.key_package);
    assert_eq!(inner.publications().len(), 1);
    assert_eq!(inner.publications()[0].key_package, fresh);
    let promoted = slot_lifecycle(&runtime);
    assert!(promoted.pending_replacement.is_none());
    assert!(
        promoted.retained_private_material.is_empty(),
        "expired superseded pending material must be retired on promotion"
    );
    assert!(
        !runtime
            .durably_owned_key_packages()
            .unwrap()
            .contains(&expired_pending.key_package)
    );
}

#[tokio::test]
async fn an_expired_current_key_package_is_not_republished_or_fanned_out() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp slot expired current fanout").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = RefusingKeyPackages::default();
    publisher
        .partial
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT, "wss://keys-2.example"],
    );
    let first = runtime.publish_fresh_key_package().await.unwrap();
    let mut published = slot_lifecycle(&runtime);
    let first_event = published.authored_event_id.clone().unwrap();
    assert!(runtime.key_package_has_pending_fanout().unwrap());

    // Once current_not_after elapses (at real time `now` so a fresh replacement
    // is valid), the expired current event is no longer eligible for fanout
    // retry or republication.
    published.current_not_after = Some(Timestamp(now));
    runtime
        .session()
        .put_key_package_lifecycle(&published)
        .unwrap();
    assert!(
        !runtime.key_package_has_pending_fanout().unwrap(),
        "expired current KeyPackage must not advertise pending fanout"
    );

    // Republishing an expired current KeyPackage falls back to a fresh one and
    // retires the expired current bundle during promotion rather than retaining it.
    publisher
        .partial
        .store(false, std::sync::atomic::Ordering::Relaxed);
    let replacement = runtime.republish_key_package().await.unwrap();
    assert_ne!(replacement, first);
    let after = slot_lifecycle(&runtime);
    assert!(
        after.retained_private_material.is_empty(),
        "expired current KeyPackage must be retired on promotion, not retained"
    );
    assert!(
        !runtime
            .durably_owned_key_packages()
            .unwrap()
            .contains(&first)
    );
    assert_eq!(
        publisher.attempts(),
        vec![
            (first_event, true),
            (after.authored_event_id.unwrap(), true),
        ]
    );
}

#[tokio::test]
async fn empty_routing_does_not_strand_key_package_publication_once_a_writable_relay_is_added() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("kp slot empty routing recovery").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = RecordingKeyPackages::default();

    // Staging or publishing with zero endpoints refuses without persisting a
    // zero-target pending replacement, and maintenance does not spin retrying
    // a KeyPackage publish until at least one writable endpoint is configured.
    let mut empty_runtime = slot_runtime(
        current_session(database.clone(), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[],
    );
    assert!(!empty_runtime.key_package_network_maintenance_due().unwrap());
    assert!(!empty_runtime.maintenance_due(&[]).unwrap().retry_while_owed);
    let err = empty_runtime
        .publish_fresh_key_package()
        .await
        .expect_err("empty routing must fail before staging");
    assert!(matches!(
        err,
        marmot_session::AccountError::KeyPackage(ref err) if !err.externally_exposed
    ));
    assert!(
        empty_runtime
            .key_package_maintenance_status()
            .unwrap()
            .is_none_or(|lifecycle| lifecycle.pending_replacement.is_none()),
        "empty routing must not persist a zero-target pending replacement"
    );
    drop(empty_runtime);

    // Even if an existing persisted pending replacement has zero targets, adding
    // a writable relay immediately makes maintenance due and publishes the exact
    // signed artifact without waiting for expiry.
    let mut seeded = slot_runtime(
        current_session(database.clone(), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    assert!(seeded.key_package_network_maintenance_due().unwrap());
    assert!(seeded.maintenance_due(&[]).unwrap().retry_while_owed);
    seeded
        .prepare_fresh_key_package(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .await
        .unwrap();
    let mut lifecycle = slot_lifecycle(&seeded);
    let signed_before = lifecycle
        .pending_replacement
        .as_ref()
        .unwrap()
        .signed_event
        .clone()
        .unwrap();
    lifecycle
        .pending_replacement
        .as_mut()
        .unwrap()
        .targets
        .clear();
    seeded
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();
    drop(seeded);

    let writable = "wss://writable.example";
    let mut recovered = slot_runtime(
        current_session(database, &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[writable],
    );
    assert!(recovered.key_package_network_maintenance_due().unwrap());
    assert!(recovered.maintenance_due(&[]).unwrap().retry_while_owed);
    recovered.run_due_maintenance().await.unwrap();
    let promoted = slot_lifecycle(&recovered);
    assert!(promoted.pending_replacement.is_none());
    assert_eq!(promoted.authored_signed_event, Some(signed_before));
    let publications = publisher.publications();
    assert_eq!(publications.len(), 1);
    assert_eq!(
        publications[0].endpoints,
        vec![TransportEndpoint(writable.into())]
    );
}

#[tokio::test]
async fn persisted_pending_and_fanout_retries_respect_removed_or_read_only_relays() {
    use cgka_traits::TransportFanoutAttemptState;

    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("kp slot read-only retry policy").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let read_only = "wss://became-read-only.example";
    let writable = "wss://writable.example";
    let accepted = "wss://accepted.example";

    // Part 1: A persisted pending replacement originally targeted a relay that
    // later became read-only (removed from key_package_endpoints).
    let failing = RefusingKeyPackages::default();
    failing
        .refuse_all
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let mut runtime = slot_runtime(
        current_session(database.clone(), &key, b"alice"),
        failing.clone(),
        &wall,
        0,
        &[read_only],
    );
    runtime.publish_fresh_key_package().await.unwrap_err();
    let lifecycle = slot_lifecycle(&runtime);
    let pending = lifecycle.pending_replacement.unwrap();
    let earliest_expiry = lifecycle
        .retained_private_material
        .iter()
        .map(|material| material.delete_at())
        .chain(std::iter::once(pending.not_after))
        .min();
    let signed_event = pending.signed_event.clone().unwrap();
    drop(runtime);

    // When no writable relay remains, maintenance neither schedules nor sends to
    // the removed/read-only relay.
    let no_routes = slot_runtime(
        current_session(database.clone(), &key, b"alice"),
        RecordingKeyPackages::default(),
        &wall,
        0,
        &[],
    );
    wall.set(now + 60);
    assert!(!no_routes.key_package_network_maintenance_due().unwrap());
    let due = no_routes.maintenance_due(&[]).unwrap();
    // `RefusingKeyPackages` returns `unusable_artifact`, which supersedes the
    // first staged KeyPackage into `retained_private_material`; if the two
    // builds cross a second boundary, the retained entry expires 1s earlier.
    assert_eq!(due.at, earliest_expiry);
    assert!(!due.retry_while_owed);
    drop(no_routes);

    // When a writable relay replaces the read-only relay, maintenance preserves
    // the exact signed bytes, marks the old relay PolicyProhibited, and sends
    // only to the writable relay.
    let publisher = RecordingKeyPackages::default();
    let mut switched = slot_runtime(
        current_session(database.clone(), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[writable],
    );
    assert!(switched.key_package_network_maintenance_due().unwrap());
    switched.run_due_maintenance().await.unwrap();
    let calls = publisher.publications();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].endpoints, vec![TransportEndpoint(writable.into())]);
    let promoted = slot_lifecycle(&switched);
    assert_eq!(promoted.authored_signed_event, Some(signed_event.clone()));
    assert!(promoted.publication_targets.iter().any(|target| {
        target.endpoint == TransportEndpoint(read_only.into())
            && target.state == TransportFanoutAttemptState::PolicyProhibited
    }));
    drop(switched);

    // Restoring that previously PolicyProhibited relay to writable routing
    // makes fanout immediately owed and delivers the exact same signed artifact.
    let mut restored_pending_target = slot_runtime(
        current_session(database, &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[writable, read_only],
    );
    assert!(
        restored_pending_target
            .key_package_has_pending_fanout()
            .unwrap()
    );
    assert!(
        restored_pending_target
            .maintenance_due(&[])
            .unwrap()
            .retry_while_owed
    );
    restored_pending_target.run_due_maintenance().await.unwrap();
    let calls = publisher.publications();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[1].endpoints,
        vec![TransportEndpoint(read_only.into())]
    );
    let restored_lifecycle = slot_lifecycle(&restored_pending_target);
    assert_eq!(restored_lifecycle.authored_signed_event, Some(signed_event));
    assert!(
        restored_lifecycle
            .publication_targets
            .iter()
            .all(|target| { target.state == TransportFanoutAttemptState::Accepted })
    );
    drop(restored_pending_target);

    // Part 2: Current publication fanout with one accepted relay (A) and two
    // failed relays (B = read_only, C = writable). Removing B while C remains
    // writable retries only C; later restoring B delivers the exact same artifact
    // to B without waiting for rotation.
    let partial_db = dir.path().join("bob.sqlite");
    let partial = PartialFanoutKeyPackages::default();
    let mut fanout_runtime = slot_runtime(
        current_session(partial_db.clone(), &key, b"bob"),
        partial.clone(),
        &wall,
        0,
        &[accepted, read_only, writable],
    );
    fanout_runtime.publish_fresh_key_package().await.unwrap();
    let initial_artifact = slot_lifecycle(&fanout_runtime)
        .authored_signed_event
        .unwrap();
    assert!(fanout_runtime.key_package_has_pending_fanout().unwrap());
    drop(fanout_runtime);

    // With B removed from routing and C still writable, fanout retries only C.
    let mut c_only = slot_runtime(
        current_session(partial_db.clone(), &key, b"bob"),
        partial.clone(),
        &wall,
        0,
        &[accepted, writable],
    );
    wall.set(now + 120);
    assert!(c_only.key_package_has_pending_fanout().unwrap());
    c_only.run_due_maintenance().await.unwrap();
    assert!(!c_only.key_package_has_pending_fanout().unwrap());
    let calls = partial.publications();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[1].0.endpoints,
        vec![TransportEndpoint(writable.into())]
    );
    assert_eq!(calls[1].1, initial_artifact);
    drop(c_only);

    // Restoring B to writable routing resumes fanout to B with the exact same
    // signed artifact.
    let mut b_restored = slot_runtime(
        current_session(partial_db, &key, b"bob"),
        partial.clone(),
        &wall,
        0,
        &[accepted, writable, read_only],
    );
    wall.set(now + 240);
    assert!(b_restored.key_package_has_pending_fanout().unwrap());
    b_restored.run_due_maintenance().await.unwrap();
    let calls = partial.publications();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[2].0.endpoints,
        vec![TransportEndpoint(read_only.into())]
    );
    assert_eq!(calls[2].1, initial_artifact);
    assert!(!b_restored.key_package_has_pending_fanout().unwrap());
}

#[derive(Clone, Default)]
struct FailSigningKeyPackages {
    fail_signing: Arc<std::sync::atomic::AtomicBool>,
    inner: RecordingKeyPackages,
}

#[async_trait]
impl KeyPackagePublisher for FailSigningKeyPackages {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        self.inner.legacy_slot_id(account_id)
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        if self.fail_signing.load(Ordering::Relaxed) {
            return Err(KeyPackagePublishError::unexposed("signing unavailable"));
        }
        self.inner.prepare_key_package(publication).await
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        self.inner
            .publish_prepared_key_package(publication, artifact)
            .await
    }
}

#[tokio::test]
async fn empty_routes_do_not_announce_unsigned_or_stale_pending_replacement() {
    use cgka_traits::app_components::{
        DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterV1, DeviceSlotId,
        NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, decode_device_roster_v1,
        encode_device_roster_v1, encode_nostr_routing_v1,
    };

    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key_phrase = "kp slot empty routes unsigned pending";
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let device_group_relay = "wss://device-group.example";
    let device_group_route = [0x6b; 32];
    let slot: DeviceSlotId = [0x42; 32];

    let mut supported = default_group_components();
    supported.extend([DEVICE_ROSTER_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID]);
    let open_session = || {
        AccountDeviceSession::open(
            SessionConfig::new(
                database.clone(),
                SqlCipherKey::new(key_phrase).unwrap(),
                pad32(b"alice"),
                Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
                Arc::new(nostr_sealer(b"alice")),
            )
            .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
                keys: deterministic_nostr_keys(b"alice"),
            }))
            .protocol_profile(ProtocolProfile::Current)
            .supported_app_components(supported.clone()),
        )
        .unwrap()
    };

    let mut session = open_session();
    session
        .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(
            hex::encode(slot),
        ))
        .unwrap();
    let mut roster = DeviceRosterV1 {
        leaf_tag_key: [0x31; 32].into(),
        ..DeviceRosterV1::default()
    };
    roster.devices.insert(
        slot,
        DeviceEntryV1 {
            linked_at: now,
            announced_key_package: None,
            tag_signature_key: Some(session.own_signature_key()),
            ..DeviceEntryV1::default()
        },
    );
    let created = session
        .create_group(CreateGroupRequest {
            name: "device group".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: vec![
                AppComponentData {
                    component_id: DEVICE_ROSTER_COMPONENT_ID,
                    data: encode_device_roster_v1(&roster).unwrap(),
                },
                AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: encode_nostr_routing_v1(
                        &NostrRoutingV1::new(device_group_route, vec![device_group_relay.into()])
                            .unwrap(),
                    )
                    .unwrap(),
                },
            ],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    match &created.effects.publish[..] {
        [PublishWork::FoundingGroupCreated { .. }] => {}
        [PublishWork::GroupCreated { pending, .. }] => {
            session.confirm_published(*pending).await.unwrap();
        }
        _ => panic!("expected group creation publication"),
    }
    let device_group = created.group_id;
    drop(session);

    let announced_ref = |runtime: &mut AccountDeviceRuntime<
        RecordingAdapter,
        StaticTransportRouting,
        FailSigningKeyPackages,
    >| {
        let roster_data = runtime
            .session_mut()
            .app_component(&device_group, DEVICE_ROSTER_COMPONENT_ID)
            .unwrap()
            .unwrap();
        let merged = decode_device_roster_v1(&roster_data).unwrap();
        merged
            .devices
            .get(&slot)
            .unwrap()
            .announced_key_package
            .clone()
    };

    let build_runtime = |publisher: FailSigningKeyPackages, kp_endpoints: &[&str]| {
        let adapter = RecordingAdapter::default();
        let routing = StaticTransportRouting::new(vec![])
            .key_package_endpoints(
                kp_endpoints
                    .iter()
                    .map(|endpoint| TransportEndpoint((*endpoint).into()))
                    .collect(),
            )
            .with_group_route(
                device_group.clone(),
                device_group_route.to_vec(),
                vec![TransportEndpoint(device_group_relay.into())],
            );
        let mut runtime =
            AccountDeviceRuntime::new(open_session(), adapter.clone(), routing, publisher)
                .with_maintenance_sources(
                    wall.clone(),
                    Arc::new(TestMonotonicClock::default()),
                    Arc::new(TestRandom::new(0)),
                );
        runtime.set_key_package_announcement_group(Some(device_group.clone()));
        runtime
            .set_device_tag_group(Some(device_group.clone()))
            .unwrap();
        (runtime, adapter)
    };

    // 1. Stage a replacement whose signing fails, leaving a durable unsigned
    // pending replacement in the lifecycle record.
    let publisher = FailSigningKeyPackages::default();
    publisher.fail_signing.store(true, Ordering::Relaxed);
    let (mut staging, _) = build_runtime(publisher.clone(), &[KEY_ENDPOINT]);
    staging
        .prepare_fresh_key_package(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .await
        .expect_err("signing failure must fail preparation");
    let unsigned_pending = slot_lifecycle(&staging)
        .pending_replacement
        .expect("staging leaves durable unsigned pending replacement");
    assert!(unsigned_pending.signed_event.is_none());
    drop(staging);

    // 2. Remove all writable KeyPackage routes. Maintenance with a settled
    // device group must not announce the unsigned pending replacement or emit
    // any roster commit, and idle maintenance_due stays non-owed afterwards.
    let (mut no_routes, adapter) = build_runtime(publisher.clone(), &[]);
    assert!(!no_routes.key_package_network_maintenance_due().unwrap());
    no_routes.run_due_maintenance().await.unwrap();
    assert!(
        adapter.publishes().is_empty(),
        "maintenance must not commit an unsigned pending replacement when routes are empty"
    );
    assert_eq!(announced_ref(&mut no_routes), None);
    let due = no_routes.maintenance_due(&[]).unwrap();
    assert!(!due.retry_while_owed);
    assert!(due.at.is_some());

    // Direct announcement calls also refuse an unsigned pending replacement.
    no_routes.announce_key_package_holding(&[]).await.unwrap();
    assert!(adapter.publishes().is_empty());
    assert_eq!(announced_ref(&mut no_routes), None);
    drop(no_routes);

    // 3. Restoring a writable route and working signer signs, announces, and
    // publishes the pending replacement in the settled device group.
    publisher.fail_signing.store(false, Ordering::Relaxed);
    let (mut recovered, recovered_adapter) = build_runtime(publisher.clone(), &[KEY_ENDPOINT]);
    assert!(recovered.key_package_network_maintenance_due().unwrap());
    recovered.run_due_maintenance().await.unwrap();
    assert_eq!(
        announced_ref(&mut recovered),
        Some(unsigned_pending.key_package_ref.clone())
    );
    assert_eq!(recovered_adapter.publishes().len(), 1);
    assert!(slot_lifecycle(&recovered).pending_replacement.is_none());
    drop(recovered);

    // 4. Stage and sign a second pending replacement (without announcing it
    // yet), then expire it and remove writable routes: maintenance must not
    // announce the obsolete pending replacement either.
    let (mut pre_expire, _) = build_runtime(publisher.clone(), &[KEY_ENDPOINT]);
    pre_expire.set_key_package_announcement_group(None);
    pre_expire
        .prepare_fresh_key_package(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .await
        .unwrap();
    let expired_pending = slot_lifecycle(&pre_expire).pending_replacement.unwrap();
    assert!(expired_pending.signed_event.is_some());
    assert_ne!(
        expired_pending.key_package_ref,
        unsigned_pending.key_package_ref
    );
    drop(pre_expire);

    wall.set(expired_pending.not_after.0);
    let (mut expired_no_routes, expired_adapter) = build_runtime(publisher, &[]);
    assert!(
        !expired_no_routes
            .key_package_network_maintenance_due()
            .unwrap()
    );
    expired_no_routes.run_due_maintenance().await.unwrap();
    assert!(
        expired_adapter.publishes().is_empty(),
        "maintenance must not announce an expired pending replacement when routes are empty"
    );
    assert_eq!(
        announced_ref(&mut expired_no_routes),
        Some(unsigned_pending.key_package_ref)
    );
}

async fn unsettled_laptop_device_group(
    dir: &tempfile::TempDir,
    wall: &Arc<TestWallClock>,
    kp_endpoints: &[&str],
) -> (
    std::path::PathBuf,
    GroupId,
    AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, RecordingKeyPackages>,
    RecordingAdapter,
    cgka_traits::app_components::DeviceSlotId,
) {
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterOperationV1,
        DeviceRosterUpdateV1, DeviceRosterV1, DeviceSlotId, NOSTR_ROUTING_COMPONENT_ID,
        NostrRoutingV1, encode_device_roster_update_v1, encode_device_roster_v1,
        encode_nostr_routing_v1,
    };

    let key = SqlCipherKey::new("device group runtime key").unwrap();
    let phone_slot: DeviceSlotId = [0x11; 32];
    let laptop_slot: DeviceSlotId = [0x22; 32];
    let device_group = GroupId::new(vec![0xD8; 16]);
    let device_group_route = [0x7c; 32];
    let device_group_relay = "wss://device-group-due.example";
    let mut supported = default_group_components();
    supported.extend([
        ACCOUNT_DEVICES_COMPONENT_ID,
        DEVICE_ROSTER_COMPONENT_ID,
        NOSTR_ROUTING_COMPONENT_ID,
    ]);
    let open_db = |name: &str| {
        let path = dir.path().join(format!("{name}.sqlite"));
        let session = AccountDeviceSession::open(
            SessionConfig::new(
                path.clone(),
                SqlCipherKey::new(key.as_secret_str()).unwrap(),
                pad32(b"alice"),
                Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
                Arc::new(nostr_sealer(b"alice")),
            )
            .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
                keys: deterministic_nostr_keys(b"alice"),
            }))
            .protocol_profile(ProtocolProfile::Current)
            .supported_app_components(supported.clone()),
        )
        .unwrap();
        (path, session)
    };
    let build_runtime = |session: AccountDeviceSession, endpoints: &[&str]| {
        let adapter = RecordingAdapter::default();
        let routing = StaticTransportRouting::new(vec![])
            .key_package_endpoints(
                endpoints
                    .iter()
                    .map(|e| TransportEndpoint((*e).into()))
                    .collect(),
            )
            .with_group_route(
                device_group.clone(),
                device_group_route.to_vec(),
                vec![TransportEndpoint(device_group_relay.into())],
            );
        let runtime = AccountDeviceRuntime::new(
            session,
            adapter.clone(),
            routing,
            RecordingKeyPackages::default(),
        )
        .with_maintenance_sources(
            wall.clone(),
            Arc::new(TestMonotonicClock::default()),
            Arc::new(TestRandom::new(0)),
        );
        (runtime, adapter)
    };

    let (_phone_path, phone_session) = open_db("phone");
    phone_session
        .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(
            hex::encode(phone_slot),
        ))
        .unwrap();
    let (mut phone, _) = build_runtime(phone_session, &[]);

    let (laptop_path, laptop_session) = open_db("laptop");
    laptop_session
        .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(
            hex::encode(laptop_slot),
        ))
        .unwrap();
    let (mut laptop, _) = build_runtime(laptop_session, &[KEY_ENDPOINT]);
    let laptop_kp = laptop.publish_fresh_key_package().await.unwrap();
    let event_id = slot_lifecycle(&laptop).authored_event_id.unwrap();
    let laptop_kp = cgka_traits::engine::KeyPackage {
        source: Some(cgka_traits::engine::KeyPackageSource { event_id }),
        ..laptop_kp
    };
    let laptop_meta = cgka_engine::key_package::key_package_metadata(&laptop_kp).unwrap();
    let laptop_kp_ref = hex::decode(&laptop_meta.key_package_ref_hex).unwrap();

    let founding = DeviceRosterV1 {
        leaf_tag_key: [0x33; 32].into(),
        devices: [(
            phone_slot,
            DeviceEntryV1 {
                linked_at: wall.now().0,
                tag_signature_key: Some(phone.session().own_signature_key()),
                ..DeviceEntryV1::default()
            },
        )]
        .into_iter()
        .collect(),
        ..DeviceRosterV1::default()
    };
    let add_laptop_entry = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
        laptop_slot,
        DeviceEntryV1 {
            linked_at: wall.now().0,
            tag_signature_key: Some(laptop_meta.leaf_signature_key),
            announced_key_package: Some(laptop_kp_ref.clone()),
            ..DeviceEntryV1::default()
        },
    )])
    .unwrap();
    laptop
        .session_mut()
        .expect_device_group_welcome(&cgka_traits::storage::DeviceGroupWelcomeExpectation {
            group_id: device_group.clone(),
            sender_signature_key: phone.session().own_signature_key(),
            key_package_ref: laptop_kp_ref,
            expires_at: u64::MAX,
        })
        .unwrap();

    let routing_component = encode_nostr_routing_v1(
        &NostrRoutingV1::new(device_group_route, vec![device_group_relay.into()]).unwrap(),
    )
    .unwrap();
    let created = phone
        .session_mut()
        .create_group_with_chosen_id_and_audit_context(
            CreateGroupRequest {
                name: "device group".into(),
                description: String::new(),
                members: vec![laptop_kp],
                required_features: Vec::new(),
                app_components: vec![
                    AppComponentData {
                        component_id: DEVICE_ROSTER_COMPONENT_ID,
                        data: encode_device_roster_v1(&founding).unwrap(),
                    },
                    AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: routing_component,
                    },
                ],
                initial_admins: Vec::new(),
            },
            device_group.clone(),
            Some(encode_device_roster_update_v1(&add_laptop_entry).unwrap()),
            Timestamp(u64::MAX),
            Default::default(),
        )
        .await
        .unwrap();
    let [PublishWork::FoundingGroupCreated { welcomes }] = &created.effects.publish[..] else {
        panic!("expected founding group creation");
    };
    assert_eq!(
        laptop
            .session_mut()
            .ingest(welcomes[0].clone())
            .await
            .unwrap()
            .outcome,
        cgka_traits::IngestOutcome::Processed
    );
    drop(laptop);

    let (_laptop_path2, laptop_session) = open_db("laptop");
    let (mut runtime, adapter) = build_runtime(laptop_session, kp_endpoints);
    runtime.set_key_package_announcement_group(Some(device_group.clone()));
    runtime
        .set_device_tag_group(Some(device_group.clone()))
        .unwrap();
    (laptop_path, device_group, runtime, adapter, laptop_slot)
}

#[tokio::test]
async fn key_package_refresh_overdue_reports_true_when_tag_key_unsettled_and_refs_cleared() {
    let dir = relaxed_storage_dir().unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let (_path, device_group, mut runtime, _adapter, laptop_slot) =
        unsettled_laptop_device_group(&dir, &wall, &[KEY_ENDPOINT]).await;

    // Clear both pending_replacement and current_key_package_ref, plus
    // authored_event_created_at, while the device's tag key is still unsettled.
    let mut cleared = cgka_traits::KeyPackageLifecycleState::slot_only(hex::encode(laptop_slot));
    cleared.authored_event_created_at = Some(Timestamp(wall.now().0));
    runtime
        .session()
        .put_key_package_lifecycle(&cleared)
        .unwrap();
    assert!(
        !runtime.key_package_refresh_overdue().unwrap(),
        "within weekly refresh bound must not be overdue yet"
    );

    cleared.authored_event_created_at = None;
    runtime
        .session()
        .put_key_package_lifecycle(&cleared)
        .unwrap();
    assert!(
        runtime.key_package_refresh_overdue().unwrap(),
        "unsettled tag key with cleared KP refs and no recent publication must report refresh overdue"
    );

    // Settling the device's tag key clears the tag-key overdue blocker when no KP ref is owed.
    runtime.set_device_tag_key_holding(&[]).await.unwrap();
    assert!(
        !runtime.key_package_refresh_overdue().unwrap(),
        "settled tag key with no staged/current ref is not held back by announcement {device_group:?}"
    );
}

#[tokio::test]
async fn maintenance_due_reports_tag_key_announcement_and_removed_slot_deadlines() {
    use cgka_traits::app_components::{
        DEVICE_ROSTER_COMPONENT_ID, DeviceRosterOperationV1, DeviceRosterUpdateV1,
        RejectedSlotReasonV1, RejectedSlotV1, decode_device_roster_v1,
        encode_device_roster_update_v1,
    };

    const REMOVED_RETENTION: u64 = 30 * DAY;

    let dir = relaxed_storage_dir().unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let (laptop_path, device_group, mut runtime, _adapter, laptop_slot) =
        unsettled_laptop_device_group(&dir, &wall, &[]).await;

    // Push KeyPackage refresh/expiry far out so key_package_due is neither owed nor early.
    let mut lifecycle = slot_lifecycle(&runtime);
    let far_future = Timestamp(now + 40 * DAY);
    lifecycle.refresh_at = Some(far_future);
    lifecycle.current_not_after = Some(far_future);
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();

    // Populate `component_migration_checked_at` while holding `device_group` so
    // the 10-minute component check does not dominate `retry_while_owed`.
    runtime
        .run_due_maintenance_holding(std::slice::from_ref(&device_group))
        .await
        .unwrap();

    // 1. Unsettled tag key on `device_tag_group`.
    let unheld = runtime.maintenance_due(&[]).unwrap();
    assert!(
        unheld.retry_while_owed,
        "unsettled tag key must make maintenance owed: {unheld:?}"
    );
    let hold_until = Timestamp(now + 120);
    let held = runtime
        .maintenance_due(&[(device_group.clone(), hold_until)])
        .unwrap();
    assert!(!held.retry_while_owed);
    assert_eq!(held.at, Some(hold_until));

    runtime.pause_maintenance();
    let paused = runtime.maintenance_due(&[]).unwrap();
    assert!(!paused.retry_while_owed);
    runtime.resume_maintenance();

    // 2. Settle tag key, publish a tagged KeyPackage without announcing it yet,
    //    then re-enable announcement_group so ONLY KP announcement is owed.
    runtime.set_device_tag_key_holding(&[]).await.unwrap();
    drop(runtime);
    let key = SqlCipherKey::new("device group runtime key").unwrap();
    let device_group_route = [0x7c; 32];
    let device_group_relay = "wss://device-group-due.example";
    let mut supported = default_group_components();
    supported.extend([
        cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID,
        DEVICE_ROSTER_COMPONENT_ID,
        cgka_traits::app_components::NOSTR_ROUTING_COMPONENT_ID,
    ]);
    let laptop_session = AccountDeviceSession::open(
        SessionConfig::new(
            laptop_path.clone(),
            key,
            pad32(b"alice"),
            Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
            Arc::new(nostr_sealer(b"alice")),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: deterministic_nostr_keys(b"alice"),
        }))
        .protocol_profile(ProtocolProfile::Current)
        .supported_app_components(supported),
    )
    .unwrap();
    let mut runtime = AccountDeviceRuntime::new(
        laptop_session,
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint(KEY_ENDPOINT.into())])
            .with_group_route(
                device_group.clone(),
                device_group_route.to_vec(),
                vec![TransportEndpoint(device_group_relay.into())],
            ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    runtime
        .set_device_tag_group(Some(device_group.clone()))
        .unwrap();
    runtime.set_key_package_announcement_group(None);
    runtime.publish_fresh_key_package().await.unwrap();
    let mut lifecycle = slot_lifecycle(&runtime);
    lifecycle.refresh_at = Some(far_future);
    lifecycle.current_not_after = Some(far_future);
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();
    runtime
        .run_due_maintenance_holding(std::slice::from_ref(&device_group))
        .await
        .unwrap();
    runtime.set_key_package_announcement_group(Some(device_group.clone()));
    let unheld_announce = runtime.maintenance_due(&[]).unwrap();
    assert!(
        unheld_announce.retry_while_owed,
        "unannounced KeyPackage on announcement group must make maintenance owed: {unheld_announce:?}"
    );
    let held_announce = runtime
        .maintenance_due(&[(device_group.clone(), hold_until)])
        .unwrap();
    assert!(!held_announce.retry_while_owed);
    assert_eq!(held_announce.at, Some(hold_until));

    runtime.announce_key_package_holding(&[]).await.unwrap();
    let idle = runtime.maintenance_due(&[]).unwrap();
    assert!(
        !idle.retry_while_owed,
        "once tag key and KP announcement are settled, maintenance is idle: {idle:?}"
    );
    assert!(idle.at.is_some_and(|at| at.0 > now + 300));

    // Changing device_self_report makes announcement owed again.
    runtime.set_device_self_report(marmot_session::DeviceSelfReport {
        client: "marmot-test".into(),
        platform: "macos".into(),
    });
    assert!(runtime.maintenance_due(&[]).unwrap().retry_while_owed);
    runtime.announce_key_package_holding(&[]).await.unwrap();
    assert!(!runtime.maintenance_due(&[]).unwrap().retry_while_owed);

    // 3. Rejected slots: old `not_me` must NOT add a deadline; `removed` adds
    //    `rejected_at + 30d` (clamped by `held` when held past expiry). Use a
    //    30-day boundary within the 10-minute component recheck window.
    let not_me_slot = [0xC1; 32];
    let removed_slot = [0x11; 32];
    let current_roster = decode_device_roster_v1(
        &runtime
            .session()
            .app_component(&device_group, DEVICE_ROSTER_COMPONENT_ID)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let phone_tag_key = current_roster.devices[&removed_slot]
        .tag_signature_key
        .clone()
        .expect("phone tag key");
    let removed_rejected_at = now - REMOVED_RETENTION + 100;
    let removed_expiry = Timestamp(removed_rejected_at + REMOVED_RETENTION);
    let unlink_update = DeviceRosterUpdateV1::new(vec![
        DeviceRosterOperationV1::RemoveDevice(removed_slot),
        DeviceRosterOperationV1::SetRejectedSlot(
            removed_slot,
            RejectedSlotV1 {
                rejected_at: removed_rejected_at,
                reason: RejectedSlotReasonV1::Removed,
                tag_signature_key: Some(phone_tag_key.clone()),
            },
        ),
    ])
    .unwrap();
    let _ = runtime
        .send(SendIntent::UnlinkDevice {
            group_id: device_group.clone(),
            leaf_signature_key: phone_tag_key,
            roster_update: encode_device_roster_update_v1(&unlink_update).unwrap(),
        })
        .await
        .unwrap();
    let not_me_update = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetRejectedSlot(
        not_me_slot,
        RejectedSlotV1 {
            rejected_at: now - 40 * DAY,
            reason: RejectedSlotReasonV1::NotMe,
            tag_signature_key: None,
        },
    )])
    .unwrap();
    let _ = runtime
        .send(SendIntent::UpdateAppComponents {
            group_id: device_group.clone(),
            updates: vec![AppComponentData {
                component_id: DEVICE_ROSTER_COMPONENT_ID,
                data: encode_device_roster_update_v1(&not_me_update).unwrap(),
            }],
        })
        .await
        .unwrap();
    // Re-sync KP announcement & component check after UnlinkDevice commit rotated own leaf.
    runtime.announce_key_package_holding(&[]).await.unwrap();
    let _ = laptop_slot;

    // `removed_expiry` (`now + 100`) is earlier than the 600s component check and `far_future`.
    let expiry_due = runtime.maintenance_due(&[]).unwrap();
    assert!(!expiry_due.retry_while_owed);
    assert_eq!(
        expiry_due.at,
        Some(removed_expiry),
        "removed slot must schedule 30-day expiry deadline: {expiry_due:?}"
    );
    let hold_past_expiry = Timestamp(removed_expiry.0 + 150);
    let held_expiry = runtime
        .maintenance_due(&[(device_group.clone(), hold_past_expiry)])
        .unwrap();
    assert_eq!(held_expiry.at, Some(hold_past_expiry));

    // At expiry, maintenance runs and removes only `removed_slot` (leaving `not_me_slot`).
    wall.set(removed_expiry.0);
    assert_eq!(
        runtime.maintenance_due(&[]).unwrap().at,
        Some(removed_expiry)
    );
    runtime.run_due_maintenance().await.unwrap();
    let roster_bytes = runtime
        .session()
        .app_component(&device_group, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .unwrap();
    let roster = decode_device_roster_v1(&roster_bytes).unwrap();
    assert!(!roster.rejected_slots.contains_key(&removed_slot));
    assert!(roster.rejected_slots.contains_key(&not_me_slot));
    drop(laptop_path);
}

#[tokio::test]
async fn record_removed_slot_rejects_not_me_reason() {
    use cgka_traits::app_components::{RejectedSlotReasonV1, RejectedSlotV1};

    let dir = relaxed_storage_dir().unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let (_laptop_path, device_group, mut runtime, adapter, _laptop_slot) =
        unsettled_laptop_device_group(&dir, &wall, &[]).await;
    runtime.set_device_tag_key_holding(&[]).await.unwrap();
    let publishes_before = adapter.publishes().len();

    let slot = [0xD9; 32];
    let not_me = RejectedSlotV1 {
        reason: RejectedSlotReasonV1::NotMe,
        rejected_at: now,
        tag_signature_key: None,
    };
    let held_error = runtime
        .record_removed_slot(
            &device_group,
            std::slice::from_ref(&device_group),
            slot,
            not_me.clone(),
            Default::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            held_error,
            AccountError::Engine(cgka_traits::EngineError::Other(_))
        ),
        "expected Engine(Other) rejection even when held, got {held_error:?}"
    );
    let error = runtime
        .record_removed_slot(&device_group, &[], slot, not_me, Default::default())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            AccountError::Engine(cgka_traits::EngineError::Other(_))
        ),
        "expected Engine(Other) rejection, got {error:?}"
    );
    assert_eq!(adapter.publishes().len(), publishes_before);
}

#[tokio::test]
async fn slot_lifecycle_and_roster_announcement_preserve_48_byte_key_package_ref() {
    use cgka_traits::app_components::{DEVICE_ROSTER_COMPONENT_ID, decode_device_roster_v1};

    let dir = relaxed_storage_dir().unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let (_laptop_path, device_group, mut runtime, adapter, laptop_slot) =
        unsettled_laptop_device_group(&dir, &wall, &[KEY_ENDPOINT]).await;
    runtime.set_device_tag_key_holding(&[]).await.unwrap();
    let publishes_before = adapter.publishes().len();

    let sha384_ref = vec![0x48_u8; 48];
    let mut lifecycle = runtime.session().key_package_lifecycle().unwrap().unwrap();
    lifecycle.current_key_package_ref = Some(sha384_ref.clone());
    lifecycle.authored_event_created_at = None;
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();

    assert_eq!(
        runtime
            .session()
            .key_package_lifecycle()
            .unwrap()
            .unwrap()
            .current_key_package_ref
            .as_deref(),
        Some(sha384_ref.as_slice())
    );
    assert!(runtime.key_package_refresh_overdue().unwrap());

    let effects = runtime.announce_key_package_holding(&[]).await.unwrap();
    assert!(!effects.reports.is_empty());
    assert_eq!(adapter.publishes().len(), publishes_before + 1);
    assert!(!runtime.key_package_refresh_overdue().unwrap());

    let roster_bytes = runtime
        .session()
        .app_component(&device_group, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .unwrap();
    let roster = decode_device_roster_v1(&roster_bytes).unwrap();
    assert_eq!(
        roster.devices[&laptop_slot].announced_key_package.as_deref(),
        Some(sha384_ref.as_slice())
    );
}

#[tokio::test]
async fn default_runtime_publishes_only_primary_0x0001_slot() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp default single slot").unwrap();
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let publisher = RecordingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    assert_eq!(
        runtime.supported_ciphersuite_ids(),
        vec![cgka_traits::DEFAULT_CIPHERSUITE_ID]
    );
    assert!(runtime.secondary_ciphersuite_ids().is_empty());

    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications();
    assert_eq!(publications.len(), 1);
    let primary_slot = slot_lifecycle(&runtime).stable_slot_id;
    assert_eq!(publications[0].slot_id, primary_slot);
    let meta = cgka_engine::key_package::key_package_metadata(&publications[0].key_package).unwrap();
    assert_eq!(meta.ciphersuite, cgka_traits::DEFAULT_CIPHERSUITE_ID);
    assert_eq!(
        runtime.session().key_package_lifecycles().unwrap().len(),
        1
    );
}

#[tokio::test]
async fn secondary_slot_publication_waits_for_primary_and_device_group_self_update_then_publishes_independently()
 {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, AppComponentData, DEVICE_ROSTER_COMPONENT_ID,
        DeviceEntryV1, DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1,
        DeviceSlotId, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, default_group_components,
        decode_device_roster_v1, derive_suite_slot, encode_device_roster_update_v1,
        encode_device_roster_v1, encode_nostr_routing_v1,
    };

    const PQ_ID: u16 = 0x0020;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("pq device group secondary slot").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));

    let phone_slot: DeviceSlotId = [0x11; 32];
    let laptop_slot: DeviceSlotId = [0x22; 32];
    let device_group = GroupId::new(vec![0xD9; 16]);
    let device_group_route = [0x7d; 32];
    let device_group_relay = "wss://device-group-pq.example";
    let mut supported = default_group_components();
    supported.extend([
        ACCOUNT_DEVICES_COMPONENT_ID,
        DEVICE_ROSTER_COMPONENT_ID,
        NOSTR_ROUTING_COMPONENT_ID,
    ]);
    let laptop_path = dir.path().join("laptop.sqlite");
    let open_laptop = |suites: &[u16]| {
        let mut cfg = SessionConfig::new(
            laptop_path.clone(),
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            pad32(b"alice"),
            Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
            Arc::new(nostr_sealer(b"alice")),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: deterministic_nostr_keys(b"alice"),
        }))
        .protocol_profile(ProtocolProfile::Current)
        .supported_app_components(supported.clone());
        if !suites.is_empty() {
            cfg = cfg.supported_ciphersuites(suites.iter().copied());
        }
        AccountDeviceSession::open(cfg).unwrap()
    };

    let phone_session = AccountDeviceSession::open(
        SessionConfig::new(
            dir.path().join("phone.sqlite"),
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            pad32(b"alice"),
            Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
            Arc::new(nostr_sealer(b"alice")),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: deterministic_nostr_keys(b"alice"),
        }))
        .protocol_profile(ProtocolProfile::Current)
        .supported_app_components(supported.clone()),
    )
    .unwrap();
    phone_session
        .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(
            hex::encode(phone_slot),
        ))
        .unwrap();
    let mut phone = slot_runtime(phone_session, RecordingKeyPackages::default(), &wall, 0, &[]);

    let laptop_session = open_laptop(&[]);
    laptop_session
        .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(
            hex::encode(laptop_slot),
        ))
        .unwrap();
    let mut laptop = slot_runtime(
        laptop_session,
        RecordingKeyPackages::default(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    let laptop_kp = laptop.publish_fresh_key_package().await.unwrap();
    let event_id = slot_lifecycle(&laptop).authored_event_id.unwrap();
    let laptop_kp = cgka_traits::engine::KeyPackage {
        source: Some(cgka_traits::engine::KeyPackageSource { event_id }),
        ..laptop_kp
    };
    let laptop_meta = cgka_engine::key_package::key_package_metadata(&laptop_kp).unwrap();
    let laptop_kp_ref = hex::decode(&laptop_meta.key_package_ref_hex).unwrap();
    let founding = DeviceRosterV1 {
        leaf_tag_key: [0x35; 32].into(),
        devices: [(
            phone_slot,
            DeviceEntryV1 {
                linked_at: now,
                tag_signature_key: Some(phone.session().own_signature_key()),
                ..DeviceEntryV1::default()
            },
        )]
        .into_iter()
        .collect(),
        ..DeviceRosterV1::default()
    };
    let add_laptop_entry = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
        laptop_slot,
        DeviceEntryV1 {
            linked_at: now,
            tag_signature_key: Some(laptop_meta.leaf_signature_key),
            announced_key_package: Some(laptop_kp_ref.clone()),
            ..DeviceEntryV1::default()
        },
    )])
    .unwrap();
    laptop
        .session_mut()
        .expect_device_group_welcome(&cgka_traits::storage::DeviceGroupWelcomeExpectation {
            group_id: device_group.clone(),
            sender_signature_key: phone.session().own_signature_key(),
            key_package_ref: laptop_kp_ref.clone(),
            expires_at: u64::MAX,
        })
        .unwrap();
    let routing_component = encode_nostr_routing_v1(
        &NostrRoutingV1::new(device_group_route, vec![device_group_relay.into()]).unwrap(),
    )
    .unwrap();
    let created = phone
        .session_mut()
        .create_group_with_chosen_id_and_audit_context(
            CreateGroupRequest {
                name: "device group".into(),
                description: String::new(),
                members: vec![laptop_kp],
                required_features: Vec::new(),
                app_components: vec![
                    AppComponentData {
                        component_id: DEVICE_ROSTER_COMPONENT_ID,
                        data: encode_device_roster_v1(&founding).unwrap(),
                    },
                    AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: routing_component,
                    },
                ],
                initial_admins: Vec::new(),
            },
            device_group.clone(),
            Some(encode_device_roster_update_v1(&add_laptop_entry).unwrap()),
            Timestamp(u64::MAX),
            Default::default(),
        )
        .await
        .unwrap();
    let [PublishWork::FoundingGroupCreated { welcomes }] = &created.effects.publish[..] else {
        panic!("expected founding group");
    };
    assert_eq!(
        laptop
            .session_mut()
            .ingest(welcomes[0].clone())
            .await
            .unwrap()
            .outcome,
        cgka_traits::IngestOutcome::Processed
    );
    drop(laptop);

    // Reopen laptop with [0x0001, 0x0020] and device group active; secondary
    // publication must refuse until primary advertises 0x0020 AND own leaf
    // SelfUpdate advertises 0x0020.
    let publisher = RecordingKeyPackages::default();
    let routing = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .with_group_route(
            device_group.clone(),
            device_group_route.to_vec(),
            vec![TransportEndpoint(device_group_relay.into())],
        );
    let mut runtime = AccountDeviceRuntime::new(
        open_laptop(&[DEFAULT_CIPHERSUITE_ID, PQ_ID]),
        RecordingAdapter::default(),
        routing,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    runtime.set_key_package_announcement_group(Some(device_group.clone()));
    runtime
        .set_device_tag_group(Some(device_group.clone()))
        .unwrap();
    runtime.set_device_tag_key_holding(&[]).await.unwrap();
    assert!(!runtime.key_package_network_maintenance_due_for(PQ_ID).unwrap());
    assert!(matches!(
        runtime.publish_fresh_key_package_for(PQ_ID).await,
        Err(AccountError::KeyPackageAnnouncementPending)
    ));
    assert!(publisher.publications().is_empty());

    // Maintenance upgrades primary KeyPackage to advertise [0x0001, 0x0020],
    // announces it in the roster and SelfUpdates own leaf in device_group.
    // The first 0x0020 KeyPackage then waits 15 minutes, so siblings learn
    // the suite from the leaf before its slot appears, and only then goes
    // into derive_suite_slot(laptop_slot, 0x0020).
    runtime.run_due_maintenance().await.unwrap();
    assert!(
        runtime
            .own_leaf_advertises_ciphersuite_id(&device_group, PQ_ID)
            .unwrap()
    );
    assert_eq!(publisher.publications().len(), 1, "the first 0x0020 KeyPackage waits");
    wall.set(wall.now().0 + 15 * 60);
    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications();
    assert_eq!(publications.len(), 2);
    assert_eq!(publications[0].slot_id, hex::encode(laptop_slot));
    let expected_secondary_slot = hex::encode(derive_suite_slot(&laptop_slot, PQ_ID));
    assert_eq!(publications[1].slot_id, expected_secondary_slot);

    let primary_state = runtime
        .key_package_maintenance_status_for(DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    let secondary_state = runtime
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert_eq!(secondary_state.stable_slot_id, expected_secondary_slot);
    // Roster announcement stays on primary ref (never overwritten by secondary ref).
    let roster_bytes = runtime
        .session()
        .app_component(&device_group, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .unwrap();
    let roster = decode_device_roster_v1(&roster_bytes).unwrap();
    assert_eq!(
        roster.devices[&laptop_slot].announced_key_package.as_deref(),
        primary_state.current_key_package_ref.as_deref()
    );
    assert_ne!(
        roster.devices[&laptop_slot].announced_key_package.as_deref(),
        secondary_state.current_key_package_ref.as_deref()
    );
    assert!(
        !runtime
            .key_package_network_maintenance_due()
            .unwrap(),
        "both primary and secondary suites must be settled"
    );

    // Unused publisher import check: exercise `publisher.withdraw_key_package_slot` trait cleanly.
    let _ = &publisher;
}

#[tokio::test]
async fn disabling_secondary_ciphersuite_withdraws_with_backoff_and_sweeps_expired_material() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    use cgka_traits::app_components::derive_suite_slot;

    const PQ_ID: u16 = 0x0020;

    #[derive(Clone, Default)]
    struct ControlledWithdrawalPublisher {
        inner: RecordingKeyPackages,
        withdrawals: Arc<Mutex<Vec<KeyPackageSlotWithdrawal>>>,
        refuse: Arc<AtomicBool>,
    }

    #[async_trait]
    impl KeyPackagePublisher for ControlledWithdrawalPublisher {
        fn legacy_slot_id(
            &self,
            account_id: &MemberId,
        ) -> Result<Option<String>, KeyPackagePublishError> {
            self.inner.legacy_slot_id(account_id)
        }

        async fn prepare_key_package(
            &self,
            publication: KeyPackagePublication,
        ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
            self.inner.prepare_key_package(publication).await
        }

        async fn publish_prepared_key_package(
            &self,
            publication: &KeyPackagePublication,
            artifact: &cgka_traits::SignedPublicationArtifact,
        ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
            self.inner
                .publish_prepared_key_package(publication, artifact)
                .await
        }

        async fn withdraw_key_package_slot(
            &self,
            withdrawal: &KeyPackageSlotWithdrawal,
        ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
            self.withdrawals.lock().unwrap().push(withdrawal.clone());
            Ok(if self.refuse.load(Ordering::Relaxed) {
                KeyPackagePublishReceipt {
                    accepted: Vec::new(),
                    failed: withdrawal.endpoints.clone(),
                }
            } else {
                KeyPackagePublishReceipt {
                    accepted: withdrawal.endpoints.clone(),
                    failed: Vec::new(),
                }
            })
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let db = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("pq disabled withdraw backoff sweep").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = ControlledWithdrawalPublisher::default();

    let open_session = |suites: &[u16]| {
        let mut cfg = mock_session_config(&db, &key, b"alice", Arc::new(MockSealer));
        if !suites.is_empty() {
            cfg = cfg.supported_ciphersuites(suites.iter().copied());
        }
        AccountDeviceSession::open(cfg).unwrap()
    };

    let mut enabled = slot_runtime(
        open_session(&[DEFAULT_CIPHERSUITE_ID, PQ_ID]),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    enabled.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.inner.publications().len(), 2);
    let primary_slot: cgka_traits::app_components::DeviceSlotId = hex::decode(
        enabled
            .key_package_maintenance_status_for(DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .stable_slot_id,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let derived_pq_slot = hex::encode(derive_suite_slot(&primary_slot, PQ_ID));
    let pq_not_after = enabled
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap()
        .current_not_after
        .unwrap()
        .0;
    assert_eq!(enabled.durably_owned_key_packages().unwrap().len(), 2);
    drop(enabled);

    // Reopen classical-only (`[0x0001]`) while relays initially refuse withdrawal.
    wall.set(now + 100);
    publisher.refuse.store(true, Ordering::Relaxed);
    let mut disabled = slot_runtime(
        open_session(&[]),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    assert!(disabled.maintenance_due(&[]).unwrap().retry_while_owed);
    disabled.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.withdrawals.lock().unwrap().len(), 1);
    assert_eq!(
        publisher.withdrawals.lock().unwrap()[0].slot_id,
        derived_pq_slot
    );
    let status_after_refusal = disabled
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert!(
        status_after_refusal.slot_withdrawn_at.is_none(),
        "refused withdrawal must not confirm slot_withdrawn_at"
    );
    assert!(
        status_after_refusal.slot_withdrawal_pending_at.is_some(),
        "refused withdrawal must retain slot_withdrawal_pending_at floor"
    );
    let due_backoff = disabled.maintenance_due(&[]).unwrap();
    assert!(
        !due_backoff.retry_while_owed,
        "failed disabled-secondary withdrawal must back off instead of hot-spinning"
    );
    assert_eq!(due_backoff.at, Some(Timestamp(now + 130)));

    // Inside the 30s backoff window, maintenance makes no second withdrawal attempt.
    wall.set(now + 110);
    disabled.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.withdrawals.lock().unwrap().len(), 1);

    // Once backoff elapses and relays accept, the slot is withdrawn.
    wall.set(now + 130);
    publisher.refuse.store(false, Ordering::Relaxed);
    disabled.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.withdrawals.lock().unwrap().len(), 2);
    let status_after_accept = disabled
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert!(status_after_accept.slot_withdrawn_at.is_some());
    assert!(status_after_accept.slot_withdrawal_pending_at.is_none());

    // OpenMLS `Lifetime::new` reads OS time, so all packages built in this test share
    // nearly identical `not_after`. Advancing past the latest `not_after` deterministically
    // sweeps all three (disabled `0x0020`, rotated-out `0x0001` retained, and rotated `0x0001`
    // current), then resetting `wall` avoids `ClockSkewBlocked` while confirming only
    // `0x0001` republishes.
    let primary_not_after = disabled
        .key_package_maintenance_status_for(DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap()
        .current_not_after
        .unwrap()
        .0;
    wall.set(pq_not_after.max(primary_not_after) + 10);
    let swept = disabled.sweep_expired_key_package_private_material().unwrap();
    assert_eq!(swept, 3);
    let pq_after = disabled
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert!(pq_after.current_key_package.is_none());
    assert!(pq_after.retained_private_material.is_empty());
    assert!(pq_after.slot_withdrawn_at.is_some());
    assert!(disabled.durably_owned_key_packages().unwrap().is_empty());
    assert!(
        !disabled
            .key_package_network_maintenance_due_for(PQ_ID)
            .unwrap()
    );
    assert!(
        disabled
            .key_package_network_maintenance_due_for(DEFAULT_CIPHERSUITE_ID)
            .unwrap()
    );

    wall.set(now + 200);
    disabled.run_due_maintenance().await.unwrap();
    let remaining = disabled.durably_owned_key_packages().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        cgka_engine::key_package::key_package_metadata(&remaining[0])
            .unwrap()
            .ciphersuite,
        DEFAULT_CIPHERSUITE_ID
    );
}

#[tokio::test]
async fn interrupted_disabled_secondary_withdrawal_retries_on_restart_and_forces_republish_if_reenabled() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    use tokio::sync::Notify;

    const PQ_ID: u16 = 0x0020;

    #[derive(Clone, Default)]
    struct InterruptibleWithdrawalPublisher {
        inner: RecordingKeyPackages,
        withdrawals: Arc<Mutex<Vec<KeyPackageSlotWithdrawal>>>,
        hang: Arc<AtomicBool>,
        started: Arc<Notify>,
    }

    #[async_trait]
    impl KeyPackagePublisher for InterruptibleWithdrawalPublisher {
        fn legacy_slot_id(
            &self,
            account_id: &MemberId,
        ) -> Result<Option<String>, KeyPackagePublishError> {
            self.inner.legacy_slot_id(account_id)
        }

        async fn prepare_key_package(
            &self,
            publication: KeyPackagePublication,
        ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
            self.inner.prepare_key_package(publication).await
        }

        async fn publish_prepared_key_package(
            &self,
            publication: &KeyPackagePublication,
            artifact: &cgka_traits::SignedPublicationArtifact,
        ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
            self.inner
                .publish_prepared_key_package(publication, artifact)
                .await
        }

        async fn withdraw_key_package_slot(
            &self,
            withdrawal: &KeyPackageSlotWithdrawal,
        ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
            self.withdrawals.lock().unwrap().push(withdrawal.clone());
            self.started.notify_one();
            if self.hang.load(Ordering::Acquire) {
                std::future::pending::<()>().await;
                unreachable!()
            }
            Ok(KeyPackagePublishReceipt {
                accepted: withdrawal.endpoints.clone(),
                failed: Vec::new(),
            })
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("pq interrupted disabled withdrawal").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));

    let open_session = |db: &std::path::Path, suites: &[u16]| {
        let mut cfg = mock_session_config(db, &key, b"alice", Arc::new(MockSealer));
        if !suites.is_empty() {
            cfg = cfg.supported_ciphersuites(suites.iter().copied());
        }
        AccountDeviceSession::open(cfg).unwrap()
    };

    // Part 1: Interrupted disabled withdrawal persists pending intent without setting
    // confirmed `slot_withdrawn_at`, so restarting still disabled retries withdrawal.
    let db_retry = dir.path().join("retry.sqlite");
    let pub_retry = InterruptibleWithdrawalPublisher::default();
    let mut enabled = slot_runtime(
        open_session(&db_retry, &[DEFAULT_CIPHERSUITE_ID, PQ_ID]),
        pub_retry.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    enabled.run_due_maintenance().await.unwrap();
    assert_eq!(pub_retry.inner.publications().len(), 2);
    drop(enabled);

    wall.set(now + 100);
    pub_retry.hang.store(true, Ordering::Release);
    let mut disabled = slot_runtime(
        open_session(&db_retry, &[]),
        pub_retry.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    tokio::select! {
        biased;
        res = disabled.run_due_maintenance() => panic!("expected hang during withdrawal, got {res:?}"),
        _ = pub_retry.started.notified() => {}
    }
    drop(disabled);
    assert_eq!(pub_retry.withdrawals.lock().unwrap().len(), 1);

    pub_retry.hang.store(false, Ordering::Release);
    wall.set(now + 120);
    let mut restarted_disabled = slot_runtime(
        open_session(&db_retry, &[]),
        pub_retry.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    let pq_before_retry = restarted_disabled
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert!(pq_before_retry.slot_withdrawn_at.is_none());
    assert!(pq_before_retry.slot_withdrawal_pending_at.is_some());
    assert!(restarted_disabled.maintenance_due(&[]).unwrap().retry_while_owed);

    restarted_disabled.run_due_maintenance().await.unwrap();
    assert_eq!(pub_retry.withdrawals.lock().unwrap().len(), 2);
    let pq_after_retry = restarted_disabled
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert!(pq_after_retry.slot_withdrawn_at.is_some());
    assert!(pq_after_retry.slot_withdrawal_pending_at.is_none());
    drop(restarted_disabled);

    // Part 2: If re-enabled after an interrupted withdrawal, `slot_withdrawal_pending_at`
    // still forces a fresh KeyPackage strictly newer than the pending floor.
    let db_reenable = dir.path().join("reenable.sqlite");
    let pub_reenable = InterruptibleWithdrawalPublisher::default();
    wall.set(now);
    let mut enabled2 = slot_runtime(
        open_session(&db_reenable, &[DEFAULT_CIPHERSUITE_ID, PQ_ID]),
        pub_reenable.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    enabled2.run_due_maintenance().await.unwrap();
    drop(enabled2);

    wall.set(now + 100);
    pub_reenable.hang.store(true, Ordering::Release);
    let mut disabled2 = slot_runtime(
        open_session(&db_reenable, &[]),
        pub_reenable.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    tokio::select! {
        biased;
        res = disabled2.run_due_maintenance() => panic!("expected hang during withdrawal, got {res:?}"),
        _ = pub_reenable.started.notified() => {}
    }
    drop(disabled2);

    pub_reenable.hang.store(false, Ordering::Release);
    wall.set(now + 105);
    let mut reenabled = slot_runtime(
        open_session(&db_reenable, &[DEFAULT_CIPHERSUITE_ID, PQ_ID]),
        pub_reenable.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    let pending_at = reenabled
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap()
        .slot_withdrawal_pending_at
        .expect("interrupted withdrawal must leave pending floor when re-enabling");
    assert!(
        reenabled
            .key_package_network_maintenance_due_for(PQ_ID)
            .unwrap()
    );
    reenabled.run_due_maintenance().await.unwrap();
    let pq_reenabled = reenabled
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert!(pq_reenabled.authored_event_created_at.unwrap() > pending_at);
    assert!(pq_reenabled.slot_withdrawn_at.is_none());
    assert!(pq_reenabled.slot_withdrawal_pending_at.is_none());
}

#[tokio::test]
async fn ambiguous_failed_disabled_secondary_withdrawal_keeps_pending_floor_on_reenable() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;

    const PQ_ID: u16 = 0x0020;

    #[derive(Clone, Copy)]
    enum FailureMode {
        Accept,
        EmptyReceipt,
        ExposedError,
    }

    #[derive(Clone)]
    struct AmbiguousWithdrawalPublisher {
        inner: RecordingKeyPackages,
        withdrawals: Arc<Mutex<Vec<KeyPackageSlotWithdrawal>>>,
        mode: Arc<Mutex<FailureMode>>,
    }

    impl AmbiguousWithdrawalPublisher {
        fn new(mode: FailureMode) -> Self {
            Self {
                inner: RecordingKeyPackages::default(),
                withdrawals: Arc::new(Mutex::new(Vec::new())),
                mode: Arc::new(Mutex::new(mode)),
            }
        }
    }

    #[async_trait]
    impl KeyPackagePublisher for AmbiguousWithdrawalPublisher {
        fn legacy_slot_id(
            &self,
            account_id: &MemberId,
        ) -> Result<Option<String>, KeyPackagePublishError> {
            self.inner.legacy_slot_id(account_id)
        }

        async fn prepare_key_package(
            &self,
            publication: KeyPackagePublication,
        ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
            self.inner.prepare_key_package(publication).await
        }

        async fn publish_prepared_key_package(
            &self,
            publication: &KeyPackagePublication,
            artifact: &cgka_traits::SignedPublicationArtifact,
        ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
            self.inner
                .publish_prepared_key_package(publication, artifact)
                .await
        }

        async fn withdraw_key_package_slot(
            &self,
            withdrawal: &KeyPackageSlotWithdrawal,
        ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
            self.withdrawals.lock().unwrap().push(withdrawal.clone());
            match *self.mode.lock().unwrap() {
                FailureMode::Accept => Ok(KeyPackagePublishReceipt {
                    accepted: withdrawal.endpoints.clone(),
                    failed: Vec::new(),
                }),
                FailureMode::EmptyReceipt => Ok(KeyPackagePublishReceipt {
                    accepted: Vec::new(),
                    failed: withdrawal.endpoints.clone(),
                }),
                FailureMode::ExposedError => Err(KeyPackagePublishError::exposed("relay ack lost")),
            }
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("pq ambiguous failed withdrawal").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));

    let open_session = |db: &std::path::Path, suites: &[u16]| {
        let mut cfg = mock_session_config(db, &key, b"alice", Arc::new(MockSealer));
        if !suites.is_empty() {
            cfg = cfg.supported_ciphersuites(suites.iter().copied());
        }
        AccountDeviceSession::open(cfg).unwrap()
    };

    for (label, mode) in [
        ("empty_receipt", FailureMode::EmptyReceipt),
        ("exposed_error", FailureMode::ExposedError),
    ] {
        wall.set(now);
        let db = dir.path().join(format!("{label}.sqlite"));
        let publisher = AmbiguousWithdrawalPublisher::new(FailureMode::Accept);
        let mut enabled = slot_runtime(
            open_session(&db, &[DEFAULT_CIPHERSUITE_ID, PQ_ID]),
            publisher.clone(),
            &wall,
            0,
            &[KEY_ENDPOINT],
        );
        enabled.run_due_maintenance().await.unwrap();
        assert_eq!(publisher.inner.publications().len(), 2, "{label}");
        drop(enabled);

        wall.set(now + 100);
        *publisher.mode.lock().unwrap() = mode;
        let mut disabled = slot_runtime(
            open_session(&db, &[]),
            publisher.clone(),
            &wall,
            0,
            &[KEY_ENDPOINT],
        );
        disabled.run_due_maintenance().await.unwrap();
        let withdrawals = publisher.withdrawals.lock().unwrap().clone();
        assert_eq!(withdrawals.len(), 1, "{label}");
        let withdrawal_created_at = withdrawals[0].created_at;
        assert_eq!(withdrawal_created_at, Timestamp(now + 100), "{label}");

        let status_after_failure = disabled
            .key_package_maintenance_status_for(PQ_ID)
            .unwrap()
            .unwrap();
        assert!(status_after_failure.slot_withdrawn_at.is_none(), "{label}");
        assert_eq!(
            status_after_failure.slot_withdrawal_pending_at,
            Some(withdrawal_created_at),
            "{label}"
        );
        let due_backoff = disabled.maintenance_due(&[]).unwrap();
        assert!(!due_backoff.retry_while_owed, "{label}");
        assert_eq!(due_backoff.at, Some(Timestamp(now + 130)), "{label}");
        drop(disabled);

        wall.set(now + 105);
        *publisher.mode.lock().unwrap() = FailureMode::Accept;
        let mut reenabled = slot_runtime(
            open_session(&db, &[DEFAULT_CIPHERSUITE_ID, PQ_ID]),
            publisher.clone(),
            &wall,
            0,
            &[KEY_ENDPOINT],
        );
        assert!(
            reenabled.key_package_network_maintenance_due().unwrap(),
            "{label}"
        );
        reenabled.run_due_maintenance().await.unwrap();
        let pq_reenabled = reenabled
            .key_package_maintenance_status_for(PQ_ID)
            .unwrap()
            .unwrap();
        assert!(
            pq_reenabled.authored_event_created_at.unwrap() > withdrawal_created_at,
            "{label}: re-enable replacement must outrank ambiguous withdrawal floor"
        );
        assert!(pq_reenabled.slot_withdrawn_at.is_none(), "{label}");
        assert!(pq_reenabled.slot_withdrawal_pending_at.is_none(), "{label}");
    }
}

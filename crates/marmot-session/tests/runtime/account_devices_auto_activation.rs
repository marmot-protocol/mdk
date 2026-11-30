// Automatic account-devices activation (account-devices-v1.md, "Activation in
// an existing group"; marmot#528). An admin's device whose host turns it on
// activates `marmot.group.account-devices.v1` in an existing group once every
// leaf advertises it, after a random delay, with no user request.

/// Every draw returns `self.0`, so every random delay is known.
struct FixedRandom(u64);

impl EntropySource for FixedRandom {
    fn fill_bytes(&self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            chunk.copy_from_slice(&self.0.to_le_bytes()[..chunk.len()]);
        }
    }
}

/// Alice made a group with Bob before her build advertised account-devices.
/// Once her upgraded device refreshes its leaf, the group is eligible; her
/// device, an admin's, commits the activation only after its random delay
/// and only while its host turns automatic activation on. Bob accepts it.
#[tokio::test]
async fn an_admin_device_activates_account_devices_after_its_delay_once_every_leaf_supports_it() {
    use cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID;

    const DELAY_SECS: u64 = 5 * 60;
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("automatic account-devices activation").unwrap();
    let alice_database = dir.path().join("alice.sqlite");
    let mut bob = account_devices_session(dir.path().join("bob.sqlite"), &key, b"bob", true);
    let mut alice = account_devices_session(&alice_database, &key, b"alice", false);
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let welcome = welcome_for_key_package(&mut alice, &bob.self_id(), bob_kp, "chat").await;
    let joined = bob.ingest(welcome).await.unwrap();
    assert_eq!(joined.outcome, cgka_traits::IngestOutcome::Processed);
    let group_id = joined_group(&joined);
    drop(alice);

    let requires = |record: cgka_traits::group::Group| {
        record
            .required_capabilities
            .app_components
            .contains(ACCOUNT_DEVICES_COMPONENT_ID)
    };
    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let adapter = RecordingAdapter::default();
    let routing = StaticTransportRouting::new(vec![])
        .required_acks(1)
        .with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![TransportEndpoint("wss://group.example".into())],
        );
    let mut runtime = AccountDeviceRuntime::new(
        account_devices_session(&alice_database, &key, b"alice", true),
        adapter.clone(),
        routing,
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        // Each random delay, the leaf refresh's included, is DELAY_SECS.
        Arc::new(FixedRandom(DELAY_SECS * 1_000)),
    )
    .with_maintenance_timing(MaintenanceTiming {
        account_devices_activation_delay_max: Duration::from_secs(2 * DELAY_SECS),
        ..MaintenanceTiming::immediate()
    });
    assert!(!runtime.account_devices_auto_activation(), "off by default");
    let commits = |adapter: &RecordingAdapter| -> Vec<_> {
        adapter
            .publishes()
            .into_iter()
            .map(|publish| publish.message)
            .filter(|message| matches!(message.envelope, TransportEnvelope::GroupMessage { .. }))
            .collect()
    };

    // Alice's own leaf holds the group back: her device refreshes it first.
    runtime.run_due_maintenance().await.unwrap();
    wall.set(start + DELAY_SECS);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(commits(&adapter).len(), 1, "the leaf refresh");
    assert_eq!(
        runtime.account_devices_activation_refusal(&group_id).unwrap(),
        None,
        "every leaf now advertises account-devices"
    );

    // Eligible, but the host has not turned automatic activation on.
    monotonic.set_millis(10 * 60 * 1_000);
    wall.set(start + 4 * DELAY_SECS);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(commits(&adapter).len(), 1);

    // Turned on, the next eligibility read draws the delay and sends nothing.
    runtime.set_account_devices_auto_activation(true);
    monotonic.set_millis(20 * 60 * 1_000);
    let noticed = start + 5 * DELAY_SECS;
    wall.set(noticed);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(commits(&adapter).len(), 1);
    assert!(
        runtime
            .maintenance_due(&[])
            .unwrap()
            .at
            .is_some_and(|at| at <= Timestamp(noticed + DELAY_SECS)),
        "maintenance wakes for the due activation"
    );
    wall.set(noticed + DELAY_SECS - 1);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(commits(&adapter).len(), 1);
    assert!(!requires(runtime.session().group_record(&group_id).unwrap()));

    // When the delay ends, one Commit activates it.
    wall.set(noticed + DELAY_SECS);
    runtime.run_due_maintenance().await.unwrap();
    let commits = commits(&adapter);
    assert_eq!(commits.len(), 2);
    assert!(requires(runtime.session().group_record(&group_id).unwrap()));
    assert_eq!(
        runtime.account_devices_activation_refusal(&group_id).unwrap(),
        Some(cgka_traits::error::AccountDevicesActivationRefusal::AlreadyRequired)
    );

    // Bob accepts the refresh and the activation.
    for commit in commits {
        let ingested = bob.ingest(commit).await.unwrap();
        assert!(
            matches!(
                ingested.outcome,
                cgka_traits::IngestOutcome::Buffered { .. } | cgka_traits::IngestOutcome::Processed
            ),
            "{:?}",
            ingested.outcome
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(
        cgka_engine::canonicalization::V1_SETTLEMENT_QUIESCENCE_MS + 200,
    ))
    .await;
    bob.advance_convergence(&group_id).await.unwrap();
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        runtime.session().epoch(&group_id).unwrap()
    );
    assert!(requires(bob.group_record(&group_id).unwrap()));
}

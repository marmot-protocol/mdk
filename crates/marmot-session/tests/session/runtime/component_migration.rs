// Refreshing a stale own leaf, driven by account maintenance: a group whose own
// leaf advertises fewer app components than the build supports gets a
// self-update with persisted contention jitter.
// `marmot.group.avatar-url.v1` stands in for the new component: it is optional
// for new groups, so a group created before the "upgrade" does not require it.

fn component_migration_session(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
    upgraded: bool,
) -> AccountDeviceSession {
    use cgka_traits::app_components::GROUP_AVATAR_URL_COMPONENT_ID;
    let keys = deterministic_nostr_keys(identity);
    let mut components = default_group_components();
    if upgraded {
        components.insert(GROUP_AVATAR_URL_COMPONENT_ID);
    }
    AccountDeviceSession::open(
        SessionConfig::new(
            path,
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            pad32(identity),
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
        .protocol_profile(ProtocolProfile::Current)
        .supported_app_components(components),
    )
    .unwrap()
}

#[tokio::test]
async fn maintenance_refreshes_a_stale_leaf_at_a_persisted_random_time() {
    use cgka_traits::app_components::GROUP_AVATAR_URL_COMPONENT_ID;

    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("component migration key").unwrap();
    let mut old = AccountDeviceRuntime::new(
        component_migration_session(database.clone(), &key, b"alice", false),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    let (group_id, created) = old
        .create_group(CreateGroupRequest {
            name: "predates the component".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert!(created.failures.is_empty());
    let mut state = old.session().group_maintenance(&group_id).unwrap().unwrap();
    // Not periodically enrolled: the refresh must not depend on enrollment,
    // and no periodic rotation can stand in for it.
    state.periodic_enrolled = false;
    state.next_periodic_rotation_at = None;
    old.session().put_group_maintenance(&state).unwrap();
    drop(old);

    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    let mut runtime = AccountDeviceRuntime::new(
        component_migration_session(database.clone(), &key, b"alice", true),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .required_acks(1)
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![TransportEndpoint("wss://group-a.example".into())],
            ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(15_000)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    assert_eq!(
        runtime
            .session()
            .own_leaf_missing_app_components(&group_id)
            .unwrap()
            .ids
            .into_iter()
            .collect::<Vec<_>>(),
        vec![GROUP_AVATAR_URL_COMPONENT_ID]
    );

    // The first tick persists the obligation but does not rotate yet.
    let epoch_before = runtime.session().epoch(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    let pending = runtime
        .session()
        .maintenance_obligations_for_group(&group_id)
        .unwrap();
    assert_eq!(pending.len(), 1);
    let due = pending[0]
        .not_before
        .expect("queued with contention jitter");
    assert!(due.0 > start && due.0 <= start + 15 * 60);
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), epoch_before);

    // A restart keeps the sampled due time instead of resampling it.
    drop(runtime);
    let mut runtime = AccountDeviceRuntime::new(
        component_migration_session(database, &key, b"alice", true),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .required_acks(1)
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![TransportEndpoint("wss://group-a.example".into())],
            ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(1_000)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime
            .session()
            .maintenance_obligations_for_group(&group_id)
            .unwrap(),
        pending
    );

    // The queued self-update publishes after its contention delay.
    wall.set(due.0);
    runtime.run_due_maintenance().await.unwrap();
    assert!(
        runtime
            .session()
            .own_leaf_missing_app_components(&group_id)
            .unwrap()
            .is_empty(),
        "the refresh self-update re-advertised the supported set"
    );
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap().0,
        epoch_before.0 + 1
    );
}

#[tokio::test]
async fn a_current_leaf_in_a_group_without_a_maintenance_row_writes_no_row() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("component migration no-row key").unwrap();
    let mut runtime = AccountDeviceRuntime::new(
        component_migration_session(database.clone(), &key, b"alice", true),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    let (group_id, _) = runtime
        .create_group(CreateGroupRequest {
            name: "no maintenance row".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    drop(runtime);
    // An old group with no enrollment row, whose leaf is already current.
    SqliteAccountStorage::open_encrypted(&database, &key)
        .unwrap()
        .delete_group_maintenance(&group_id)
        .unwrap();

    let mut runtime = AccountDeviceRuntime::new(
        component_migration_session(database, &key, b"alice", true),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    assert!(
        runtime
            .session()
            .own_leaf_missing_app_components(&group_id)
            .unwrap()
            .is_empty()
    );
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.session().group_maintenance(&group_id).unwrap(),
        None,
        "nothing to schedule, so no row is created"
    );
}

fn migration_group_request(name: impl Into<String>) -> CreateGroupRequest {
    CreateGroupRequest {
        name: name.into(),
        description: String::new(),
        members: Vec::new(),
        required_features: Vec::new(),
        app_components: Vec::new(),
        initial_admins: Vec::new(),
    }
}

fn migration_runtime(
    database: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    wall: Arc<TestWallClock>,
    routed_groups: &[GroupId],
    jitter_ms: u64,
) -> AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, RecordingKeyPackages> {
    let mut routing = StaticTransportRouting::new(vec![]).required_acks(1);
    for group_id in routed_groups {
        routing = routing.with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![TransportEndpoint("wss://group-a.example".into())],
        );
    }
    AccountDeviceRuntime::new(
        component_migration_session(database, key, b"alice", true),
        RecordingAdapter::default(),
        routing,
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall,
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(jitter_ms)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate())
}

#[tokio::test]
async fn maintenance_paces_overdue_self_updates_across_passes() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("component migration pacing key").unwrap();
    let mut old = AccountDeviceRuntime::new(
        component_migration_session(database.clone(), &key, b"alice", false),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    let mut periodic_groups = Vec::new();
    for index in 0..5 {
        let (group_id, created) = old
            .create_group(migration_group_request(format!(
                "predates the component {index}"
            )))
            .await
            .unwrap();
        assert!(created.failures.is_empty());
        let mut state = old.session().group_maintenance(&group_id).unwrap().unwrap();
        state.periodic_enrolled = false;
        state.next_periodic_rotation_at = None;
        old.session().put_group_maintenance(&state).unwrap();
        periodic_groups.push(group_id);
    }
    drop(old);

    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    let mut runtime = migration_runtime(database.clone(), &key, wall.clone(), &periodic_groups, 15_000);

    // First pass queues all five periodic leaf-refresh obligations and moves
    // them from Quiet into Jitter (`not_before = start + 15`).
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 0);

    // Create a current-leaf group after the periodic backlog so its manual
    // obligation has a later `created_at` than every periodic one.
    wall.set(start + 10);
    let (manual_due_group, _) = runtime
        .create_group(migration_group_request("manual due"))
        .await
        .unwrap();
    drop(runtime);

    let all_routed: Vec<GroupId> = periodic_groups
        .iter()
        .chain([&manual_due_group])
        .cloned()
        .collect();
    let mut runtime = migration_runtime(database, &key, wall.clone(), &all_routed, 15_000);

    // Advance `manual_due_group` into Jitter before the periodic backlog falls
    // due (`start + 15`).
    runtime
        .schedule_manual_self_update(&manual_due_group)
        .unwrap();
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 0);

    // Enqueue a Periodic obligation in Quiet created at `start + 20` so it
    // sorts strictly AFTER the two budget-consuming obligations on pass 1.
    wall.set(start + 20);
    let (late_quiet_group, _) = runtime
        .create_group(migration_group_request("late quiet after cap"))
        .await
        .unwrap();
    let mut late_quiet_state = runtime
        .session()
        .group_maintenance(&late_quiet_group)
        .unwrap()
        .unwrap();
    late_quiet_state.periodic_enrolled = true;
    late_quiet_state.next_periodic_rotation_at = Some(Timestamp(start + 20));
    runtime
        .session()
        .put_group_maintenance(&late_quiet_state)
        .unwrap();

    let periodic_epochs_before: Vec<_> = periodic_groups
        .iter()
        .map(|group_id| runtime.session().epoch(group_id).unwrap().0)
        .collect();
    let manual_due_epoch_before = runtime.session().epoch(&manual_due_group).unwrap().0;
    let late_quiet_epoch_before = runtime.session().epoch(&late_quiet_group).unwrap().0;

    // Pass 1: six obligations are due in Jitter (one Manual + five Periodic),
    // and `late_quiet_group` is a Periodic obligation created at `start + 20`
    // (so it sorts strictly AFTER the two budget-consuming obligations).
    // Only two SelfUpdate commits fire: the Manual group first and one
    // Periodic group. The remaining four due Periodic obligations stay cleanly
    // in Jitter, and `late_quiet_group` still advances from Quiet to Jitter.
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 2);
    assert_eq!(
        runtime.session().epoch(&manual_due_group).unwrap().0,
        manual_due_epoch_before + 1,
        "manual self-update must not starve behind an older periodic backlog"
    );
    assert_eq!(
        runtime.session().epoch(&late_quiet_group).unwrap().0,
        late_quiet_epoch_before
    );
    let late_quiet_obligations = runtime
        .session()
        .maintenance_obligations_for_group(&late_quiet_group)
        .unwrap();
    assert_eq!(late_quiet_obligations.len(), 1);
    assert_eq!(
        late_quiet_obligations[0].phase,
        cgka_traits::MaintenancePhase::Jitter,
        "non-sending transitions after the cap is exhausted must still advance"
    );

    let mut rotated_periodic = 0usize;
    let mut deferred_periodic = 0usize;
    for (group_id, before) in periodic_groups.iter().zip(&periodic_epochs_before) {
        let now_epoch = runtime.session().epoch(group_id).unwrap().0;
        if now_epoch == before + 1 {
            rotated_periodic += 1;
        } else {
            assert_eq!(now_epoch, *before);
            let pending = runtime
                .session()
                .maintenance_obligations_for_group(group_id)
                .unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(
                pending[0].phase,
                cgka_traits::MaintenancePhase::Jitter,
                "paced obligations stay in Jitter instead of faking a Retry failure"
            );
            assert_eq!(pending[0].attempt_count, 0);
            assert_eq!(pending[0].last_failure_code, None);
            deferred_periodic += 1;
        }
    }
    assert_eq!(rotated_periodic, 1);
    assert_eq!(deferred_periodic, 4);

    let due = runtime.maintenance_due(&[]).unwrap();
    assert!(
        due.at.is_some_and(|at| at.0 <= start + 20),
        "remaining paced obligations stay visible to maintenance_due: {due:?}"
    );

    // Subsequent passes drain the remaining four periodic obligations at <= 2
    // per pass (keeping `wall` before `late_quiet_group`'s `not_before`).
    wall.set(start + 21);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 2);

    wall.set(start + 22);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 2);

    for (group_id, before) in periodic_groups.iter().zip(&periodic_epochs_before) {
        assert_eq!(runtime.session().epoch(group_id).unwrap().0, before + 1);
        assert!(
            runtime
                .session()
                .own_leaf_missing_app_components(group_id)
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn failing_self_updates_do_not_starve_healthy_groups_under_pass_cap() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("component migration failing starvation key").unwrap();
    let mut old = AccountDeviceRuntime::new(
        component_migration_session(database.clone(), &key, b"alice", false),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    let mut broken_groups = Vec::new();
    for index in 0..2 {
        let (group_id, _) = old
            .create_group(migration_group_request(format!("unrouted {index}")))
            .await
            .unwrap();
        let mut state = old.session().group_maintenance(&group_id).unwrap().unwrap();
        state.periodic_enrolled = false;
        state.next_periodic_rotation_at = None;
        old.session().put_group_maintenance(&state).unwrap();
        broken_groups.push(group_id);
    }
    let mut healthy_groups = Vec::new();
    for index in 0..2 {
        let (group_id, _) = old
            .create_group(migration_group_request(format!("healthy {index}")))
            .await
            .unwrap();
        let mut state = old.session().group_maintenance(&group_id).unwrap().unwrap();
        state.periodic_enrolled = false;
        state.next_periodic_rotation_at = None;
        old.session().put_group_maintenance(&state).unwrap();
        healthy_groups.push(group_id);
    }
    drop(old);

    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    // Only the healthy groups have routes; the two older broken groups fail on
    // every send attempt with `MissingGroupRoute` before retaining a fanout.
    let mut runtime =
        migration_runtime(database.clone(), &key, wall.clone(), &healthy_groups, 15_000);

    // Queue all four obligations. Give the two broken groups earlier
    // `not_before` deadlines and Manual priority so they sort strictly first
    // on pass 1 and consume both slots.
    runtime.run_due_maintenance().await.unwrap();
    for group_id in &broken_groups {
        let mut obligation = runtime
            .session()
            .maintenance_obligations_for_group(group_id)
            .unwrap()
            .pop()
            .unwrap();
        obligation.trigger = cgka_traits::MaintenanceTrigger::Manual;
        obligation.not_before = Some(Timestamp(start + 5));
        runtime
            .session()
            .put_maintenance_obligation(&obligation)
            .unwrap();
    }

    let healthy_epochs_before: Vec<_> = healthy_groups
        .iter()
        .map(|group_id| runtime.session().epoch(group_id).unwrap().0)
        .collect();

    // Pass 1: the two broken Manual obligations sort first, fail without
    // confirming, and consume both slots (`attempt_count` advances 0 -> 1).
    wall.set(start + 20);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 2);
    for group_id in &broken_groups {
        let obligation = runtime
            .session()
            .maintenance_obligations_for_group(group_id)
            .unwrap()
            .pop()
            .unwrap();
        assert!(matches!(
            obligation.phase,
            cgka_traits::MaintenancePhase::PendingPublication
                | cgka_traits::MaintenancePhase::Retry
        ));
        assert_eq!(obligation.attempt_count, 1);
    }
    for (group_id, before) in healthy_groups.iter().zip(&healthy_epochs_before) {
        assert_eq!(runtime.session().epoch(group_id).unwrap().0, *before);
    }

    // Reopen to prove fairness is durable across restarts: on pass 2, the two
    // healthy obligations (`attempt_count == 0`) sort ahead of the failing
    // Manual obligations (`attempt_count == 1`) and both rotate.
    drop(runtime);
    let mut runtime = migration_runtime(database, &key, wall.clone(), &healthy_groups, 15_000);
    wall.set(start + 35);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 2);
    for (group_id, before) in healthy_groups.iter().zip(&healthy_epochs_before) {
        assert_eq!(
            runtime.session().epoch(group_id).unwrap().0,
            before + 1,
            "healthy groups must rotate instead of starving behind repeatedly failing groups"
        );
        assert!(
            runtime
                .session()
                .own_leaf_missing_app_components(group_id)
                .unwrap()
                .is_empty()
        );
    }

    // Pass 3: with the healthy backlog drained, the broken obligations still
    // get retried rather than abandoned (`attempt_count` advances 1 -> 2).
    wall.set(start + 50);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 2);
    for group_id in &broken_groups {
        let obligation = runtime
            .session()
            .maintenance_obligations_for_group(group_id)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(obligation.attempt_count, 2);
    }
}

#[tokio::test]
async fn manual_self_update_promotes_periodic_leaf_refresh_out_of_periodic_jitter() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("manual promotes periodic key").unwrap();
    let mut old = AccountDeviceRuntime::new(
        component_migration_session(database.clone(), &key, b"alice", false),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    let mut groups = Vec::new();
    for name in ["immediate-jitter", "default-quiet", "default-nearly-due"] {
        let (group_id, created) = old
            .create_group(migration_group_request(name))
            .await
            .unwrap();
        assert!(created.failures.is_empty());
        let mut state = old.session().group_maintenance(&group_id).unwrap().unwrap();
        state.periodic_enrolled = false;
        state.next_periodic_rotation_at = None;
        old.session().put_group_maintenance(&state).unwrap();
        groups.push(group_id);
    }
    drop(old);
    let [immediate_group, quiet_group, nearly_due_group] = groups.try_into().unwrap();

    // Case 1: Under `MaintenanceTiming::immediate()`, background leaf-refresh
    // queues a `Periodic` obligation in `Jitter` with a 10-minute delay. A
    // manual self-update must coalesce onto that same obligation, promote it
    // to `Manual`, cap its `not_before` to `now`, and rotate on the next pass.
    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    let mut runtime = migration_runtime(
        database.clone(),
        &key,
        wall.clone(),
        std::slice::from_ref(&immediate_group),
        600_000,
    );
    let epoch_before = runtime.session().epoch(&immediate_group).unwrap().0;
    runtime.run_due_maintenance().await.unwrap();
    let periodic = runtime
        .session()
        .maintenance_obligations_for_group(&immediate_group)
        .unwrap();
    assert_eq!(periodic.len(), 1);
    assert_eq!(periodic[0].trigger, cgka_traits::MaintenanceTrigger::Periodic);
    assert_eq!(periodic[0].phase, cgka_traits::MaintenancePhase::Jitter);
    let periodic_due = periodic[0]
        .not_before
        .expect("periodic leaf refresh must enter Jitter with a due time");
    assert!(
        periodic_due.0 >= start + 600 && periodic_due.0 <= start + 15 * 60,
        "expected ~10m periodic jitter, got {periodic_due:?}"
    );
    assert_eq!(runtime.session().epoch(&immediate_group).unwrap().0, epoch_before);

    let promoted_id = runtime
        .schedule_manual_self_update(&immediate_group)
        .unwrap();
    assert_eq!(
        promoted_id, periodic[0].id,
        "manual request must coalesce onto the existing obligation id"
    );
    let after_promote = runtime
        .session()
        .maintenance_obligations_for_group(&immediate_group)
        .unwrap();
    assert_eq!(after_promote.len(), 1);
    assert_eq!(
        after_promote[0].trigger,
        cgka_traits::MaintenanceTrigger::Manual
    );
    assert_eq!(after_promote[0].sampled_jitter_ms, 0);
    assert_eq!(after_promote[0].not_before, Some(Timestamp(start)));

    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.session().epoch(&immediate_group).unwrap().0,
        epoch_before + 1,
        "promoted manual self-update must rotate immediately instead of waiting 10 minutes"
    );
    assert!(
        runtime
            .session()
            .own_leaf_missing_app_components(&immediate_group)
            .unwrap()
            .is_empty()
    );
    drop(runtime);

    // Case 2 & 3: Under production `MaintenanceTiming::default()`:
    // - A `Periodic` obligation still in `Quiet` gets manual jitter (<= 30 s)
    //   instead of its original 10-minute periodic jitter.
    // - A `Periodic` obligation already in `Jitter` with only 5 s left is NOT
    //   pushed out to 25 s when promoted.
    let monotonic = Arc::new(TestMonotonicClock::default());
    let mut routing = StaticTransportRouting::new(vec![]).required_acks(1);
    for group_id in [&quiet_group, &nearly_due_group] {
        routing = routing.with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![TransportEndpoint("wss://group-a.example".into())],
        );
    }
    let mut runtime = AccountDeviceRuntime::new(
        component_migration_session(database, &key, b"alice", true),
        RecordingAdapter::default(),
        routing,
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(25_000)),
    )
    .with_maintenance_timing(MaintenanceTiming::default());

    // Put `quiet_group` back into `Quiet` with a 10-minute Periodic jitter, and
    // leave `nearly_due_group` in `Jitter` with 5 seconds left before `now`.
    let mut quiet_ob = runtime
        .session()
        .maintenance_obligations_for_group(&quiet_group)
        .unwrap()
        .pop()
        .unwrap();
    quiet_ob.trigger = cgka_traits::MaintenanceTrigger::Periodic;
    quiet_ob.phase = cgka_traits::MaintenancePhase::Quiet;
    quiet_ob.quiet_since = Some(Timestamp(start));
    quiet_ob.sampled_jitter_ms = 600_000;
    quiet_ob.not_before = None;
    runtime
        .session()
        .put_maintenance_obligation(&quiet_ob)
        .unwrap();

    let mut nearly_due_ob = runtime
        .session()
        .maintenance_obligations_for_group(&nearly_due_group)
        .unwrap()
        .pop()
        .unwrap();
    nearly_due_ob.trigger = cgka_traits::MaintenanceTrigger::Periodic;
    nearly_due_ob.phase = cgka_traits::MaintenancePhase::Jitter;
    nearly_due_ob.sampled_jitter_ms = 600_000;
    nearly_due_ob.not_before = Some(Timestamp(start + 5));
    runtime
        .session()
        .put_maintenance_obligation(&nearly_due_ob)
        .unwrap();

    let quiet_epoch_before = runtime.session().epoch(&quiet_group).unwrap().0;
    let nearly_due_epoch_before = runtime.session().epoch(&nearly_due_group).unwrap().0;

    assert_eq!(
        runtime.schedule_manual_self_update(&quiet_group).unwrap(),
        quiet_ob.id
    );
    assert_eq!(
        runtime
            .schedule_manual_self_update(&nearly_due_group)
            .unwrap(),
        nearly_due_ob.id
    );

    let promoted_quiet = runtime
        .session()
        .maintenance_obligation(&quiet_ob.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        promoted_quiet.trigger,
        cgka_traits::MaintenanceTrigger::Manual
    );
    assert_eq!(promoted_quiet.phase, cgka_traits::MaintenancePhase::Quiet);
    assert_eq!(promoted_quiet.sampled_jitter_ms, 25_000);

    let promoted_nearly_due = runtime
        .session()
        .maintenance_obligation(&nearly_due_ob.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        promoted_nearly_due.trigger,
        cgka_traits::MaintenanceTrigger::Manual
    );
    assert_eq!(
        promoted_nearly_due.not_before,
        Some(Timestamp(start + 5)),
        "promotion must not push an earlier Jitter deadline further into the future"
    );

    // At `start + 5`, `nearly_due_group` rotates on its preserved deadline.
    wall.set(start + 5);
    monotonic.set_millis(5_000);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.session().epoch(&nearly_due_group).unwrap().0,
        nearly_due_epoch_before + 1
    );

    // After the 60 s quiet window, `quiet_group` enters `Jitter` with the 25 s
    // manual delay (not 600 s) and rotates at `start + 60 + 25`.
    wall.set(start + 60);
    monotonic.set_millis(60_000);
    runtime.run_due_maintenance().await.unwrap();
    let in_jitter = runtime
        .session()
        .maintenance_obligation(&quiet_ob.id)
        .unwrap()
        .unwrap();
    assert_eq!(in_jitter.phase, cgka_traits::MaintenancePhase::Jitter);
    assert_eq!(in_jitter.not_before, Some(Timestamp(start + 85)));
    assert_eq!(
        runtime.session().epoch(&quiet_group).unwrap().0,
        quiet_epoch_before
    );

    wall.set(start + 85);
    monotonic.set_millis(85_000);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.session().epoch(&quiet_group).unwrap().0,
        quiet_epoch_before + 1
    );
}

#[tokio::test]
async fn manual_self_update_preserves_oversized_backoff_and_post_join_trigger() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("manual preserves guards key").unwrap();
    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    let mut runtime = AccountDeviceRuntime::new(
        component_migration_session(database.clone(), &key, b"alice", true),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]).required_acks(1),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());

    let (oversized_group, _) = runtime
        .create_group(migration_group_request("oversized-backoff"))
        .await
        .unwrap();
    let (post_join_group, _) = runtime
        .create_group(migration_group_request("post-join-preserved"))
        .await
        .unwrap();
    drop(runtime);

    let mut runtime = migration_runtime(
        database,
        &key,
        wall.clone(),
        &[oversized_group.clone(), post_join_group.clone()],
        0,
    );

    let oversized_id = cgka_traits::MessageId::new(vec![0x51; 32]);
    let oversized_deadline = Timestamp(start + 3_600);
    runtime
        .session()
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: oversized_id.clone(),
            group_id: oversized_group.clone(),
            trigger: cgka_traits::MaintenanceTrigger::Periodic,
            phase: cgka_traits::MaintenancePhase::Jitter,
            created_at: Timestamp(start),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: Some(
                runtime.session().own_leaf_hash(&oversized_group).unwrap(),
            ),
            sampled_jitter_ms: 600_000,
            not_before: Some(oversized_deadline),
            attempt_count: 1,
            semantic_rearm_count: 0,
            last_failure_code: Some("event_too_large".into()),
        })
        .unwrap();

    let post_join_id = cgka_traits::MessageId::new(vec![0x52; 32]);
    let post_join_deadline = Timestamp(start + 600);
    runtime
        .session()
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: post_join_id.clone(),
            group_id: post_join_group.clone(),
            trigger: cgka_traits::MaintenanceTrigger::PostJoin,
            phase: cgka_traits::MaintenancePhase::Jitter,
            created_at: Timestamp(start),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: Some(
                runtime.session().own_leaf_hash(&post_join_group).unwrap(),
            ),
            sampled_jitter_ms: 600_000,
            not_before: Some(post_join_deadline),
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();

    let oversized_epoch_before = runtime.session().epoch(&oversized_group).unwrap().0;
    let post_join_epoch_before = runtime.session().epoch(&post_join_group).unwrap().0;

    assert_eq!(
        runtime
            .schedule_manual_self_update(&oversized_group)
            .unwrap(),
        oversized_id
    );
    assert_eq!(
        runtime
            .schedule_manual_self_update(&post_join_group)
            .unwrap(),
        post_join_id
    );

    let oversized = runtime
        .session()
        .maintenance_obligation(&oversized_id)
        .unwrap()
        .unwrap();
    assert_eq!(oversized.trigger, cgka_traits::MaintenanceTrigger::Manual);
    assert_eq!(oversized.sampled_jitter_ms, 0);
    assert_eq!(
        oversized.not_before,
        Some(oversized_deadline),
        "manual promotion must not bypass an event_too_large retry backoff"
    );

    let post_join = runtime
        .session()
        .maintenance_obligation(&post_join_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        post_join.trigger,
        cgka_traits::MaintenanceTrigger::PostJoin,
        "manual self-update must keep a PostJoin obligation's trigger intact"
    );
    assert_eq!(post_join.not_before, Some(post_join_deadline));

    // Neither group rotates early at `start`.
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.session().epoch(&oversized_group).unwrap().0,
        oversized_epoch_before
    );
    assert_eq!(
        runtime.session().epoch(&post_join_group).unwrap().0,
        post_join_epoch_before
    );
}

// Refreshing a stale own leaf, driven by account maintenance: a group whose own
// leaf advertises fewer app components than the build supports gets a
// self-update with persisted contention jitter.
// `marmot.group.avatar-url.v1` stands in for the new component: it is optional
// for new groups, so a group created before the "upgrade" does not require it.

fn group_obligations(
    device: &FloorRuntime,
    group: &GroupId,
) -> Vec<cgka_traits::maintenance::MaintenanceObligation> {
    device
        .session()
        .maintenance_obligations_for_group(group)
        .unwrap()
}

fn leaf_is_current(device: &FloorRuntime, group: &GroupId) -> bool {
    device
        .session()
        .own_leaf_missing_app_components(group)
        .unwrap()
        .is_empty()
}

fn component_migration_session(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
    upgraded: bool,
) -> AccountDeviceSession {
    use cgka_traits::app_components::GROUP_AVATAR_URL_COMPONENT_ID;
    let mut components = default_group_components();
    if upgraded {
        components.insert(GROUP_AVATAR_URL_COMPONENT_ID);
    }
    AccountDeviceSession::open(
        mock_session_config(path, key, identity, Arc::new(MockSealer))
        .protocol_profile(ProtocolProfile::Current)
        .supported_app_components(components),
    )
    .unwrap()
}

fn migration_setup(database: &std::path::Path, key: &SqlCipherKey, upgraded: bool) -> FloorRuntime {
    recording_runtime(
        component_migration_session(database, key, b"alice", upgraded),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
    )
}

#[tokio::test]
async fn maintenance_refreshes_a_stale_leaf_at_a_persisted_random_time() {
    use cgka_traits::app_components::GROUP_AVATAR_URL_COMPONENT_ID;

    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = raw_test_key("component migration key");
    let mut old = migration_setup(&database, &key, false);
    let (group_id, created) = old
        .create_group(group_request("predates the component", vec![]))
        .await
        .unwrap();
    assert!(created.failures.is_empty());
    // Not periodically enrolled: the refresh must not depend on enrollment,
    // and no periodic rotation can stand in for it.
    disable_periodic_rotation(&old, &group_id);
    drop(old);

    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    let mut runtime = migration_runtime(
        database.clone(),
        &key,
        wall.clone(),
        std::slice::from_ref(&group_id),
        15_000,
    );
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
    let pending = group_obligations(&runtime, &group_id);
    assert_eq!(pending.len(), 1);
    let due = pending[0]
        .not_before
        .expect("queued with contention jitter");
    assert!(due.0 > start && due.0 <= start + 15 * 60);
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), epoch_before);

    // A restart keeps the sampled due time instead of resampling it.
    drop(runtime);
    let mut runtime = migration_runtime(
        database,
        &key,
        wall.clone(),
        std::slice::from_ref(&group_id),
        1_000,
    );
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(group_obligations(&runtime, &group_id), pending);

    // The queued self-update publishes after its contention delay.
    wall.set(due.0);
    runtime.run_due_maintenance().await.unwrap();
    assert!(
        leaf_is_current(&runtime, &group_id),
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
    let key = raw_test_key("component migration no-row key");
    let mut runtime = migration_setup(&database, &key, true);
    let (group_id, _) = runtime
        .create_group(group_request("no maintenance row", vec![]))
        .await
        .unwrap();
    drop(runtime);
    // An old group with no enrollment row, whose leaf is already current.
    SqliteAccountStorage::open_encrypted(&database, &key)
        .unwrap()
        .delete_group_maintenance(&group_id)
        .unwrap();

    let mut runtime = migration_setup(&database, &key, true).with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    assert!(leaf_is_current(&runtime, &group_id));
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.session().group_maintenance(&group_id).unwrap(),
        None,
        "nothing to schedule, so no row is created"
    );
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
    let key = raw_test_key("component migration pacing key");
    let mut old = migration_setup(&database, &key, false);
    let mut periodic_groups = Vec::new();
    for index in 0..5 {
        let (group_id, created) = old
            .create_group(group_request(format!("predates the component {index}"), vec![]))
            .await
            .unwrap();
        assert!(created.failures.is_empty());
        disable_periodic_rotation(&old, &group_id);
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
        .create_group(group_request("manual due", vec![]))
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
        .create_group(group_request("late quiet after cap", vec![]))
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
    let late_quiet_obligations = group_obligations(&runtime, &late_quiet_group);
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
            let pending = group_obligations(&runtime, group_id);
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
    for offset in [21, 22] {
        wall.set(start + offset);
        runtime.run_due_maintenance().await.unwrap();
        assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 2);
    }

    for (group_id, before) in periodic_groups.iter().zip(&periodic_epochs_before) {
        assert_eq!(runtime.session().epoch(group_id).unwrap().0, before + 1);
        assert!(leaf_is_current(&runtime, group_id));
    }
}

#[tokio::test]
async fn failing_self_updates_do_not_starve_healthy_groups_under_pass_cap() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = raw_test_key("component migration failing starvation key");
    let mut old = migration_setup(&database, &key, false);
    let mut broken_groups = Vec::new();
    for index in 0..2 {
        let (group_id, _) = old
            .create_group(group_request(format!("unrouted {index}"), vec![]))
            .await
            .unwrap();
        disable_periodic_rotation(&old, &group_id);
        broken_groups.push(group_id);
    }
    let mut healthy_groups = Vec::new();
    for index in 0..2 {
        let (group_id, _) = old
            .create_group(group_request(format!("healthy {index}"), vec![]))
            .await
            .unwrap();
        disable_periodic_rotation(&old, &group_id);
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
        let mut obligation = group_obligations(&runtime, group_id).pop().unwrap();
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
        let obligation = group_obligations(&runtime, group_id).pop().unwrap();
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
        assert!(leaf_is_current(&runtime, group_id));
    }

    // Pass 3: with the healthy backlog drained, the broken obligations still
    // get retried rather than abandoned (`attempt_count` advances 1 -> 2).
    wall.set(start + 50);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.take_maintenance_activity().self_update_attempts, 2);
    for group_id in &broken_groups {
        let obligation = group_obligations(&runtime, group_id).pop().unwrap();
        assert_eq!(obligation.attempt_count, 2);
    }
}

#[tokio::test]
async fn manual_self_update_promotes_periodic_leaf_refresh_out_of_periodic_jitter() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = raw_test_key("manual promotes periodic key");
    let mut old = migration_setup(&database, &key, false);
    let mut groups = Vec::new();
    for name in ["immediate-jitter", "default-quiet", "default-nearly-due"] {
        let (group_id, created) = old.create_group(group_request(name, vec![])).await.unwrap();
        assert!(created.failures.is_empty());
        disable_periodic_rotation(&old, &group_id);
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
    let periodic = group_obligations(&runtime, &immediate_group);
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
    let after_promote = group_obligations(&runtime, &immediate_group);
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
    assert!(leaf_is_current(&runtime, &immediate_group));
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
    let mut quiet_ob = group_obligations(&runtime, &quiet_group).pop().unwrap();
    quiet_ob.trigger = cgka_traits::MaintenanceTrigger::Periodic;
    quiet_ob.phase = cgka_traits::MaintenancePhase::Quiet;
    quiet_ob.quiet_since = Some(Timestamp(start));
    quiet_ob.sampled_jitter_ms = 600_000;
    quiet_ob.not_before = None;
    runtime
        .session()
        .put_maintenance_obligation(&quiet_ob)
        .unwrap();

    let mut nearly_due_ob = group_obligations(&runtime, &nearly_due_group)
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

    let promoted_quiet = stored_obligation(&runtime, &quiet_ob.id);
    assert_eq!(
        promoted_quiet.trigger,
        cgka_traits::MaintenanceTrigger::Manual
    );
    assert_eq!(promoted_quiet.phase, cgka_traits::MaintenancePhase::Quiet);
    assert_eq!(promoted_quiet.sampled_jitter_ms, 25_000);

    let promoted_nearly_due = stored_obligation(&runtime, &nearly_due_ob.id);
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
    let in_jitter = stored_obligation(&runtime, &quiet_ob.id);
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
    let key = raw_test_key("manual preserves guards key");
    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    let mut runtime = migration_runtime(&database, &key, wall.clone(), &[], 0);

    let (oversized_group, _) = runtime
        .create_group(group_request("oversized-backoff", vec![]))
        .await
        .unwrap();
    let (post_join_group, _) = runtime
        .create_group(group_request("post-join-preserved", vec![]))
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
    let post_join_id = MessageId::new(vec![0x52; 32]);
    let post_join_deadline = Timestamp(start + 600);
    let jitter = |id: &MessageId, group_id: &GroupId, trigger, deadline| {
        cgka_traits::maintenance::MaintenanceObligation {
            id: id.clone(),
            group_id: group_id.clone(),
            trigger,
            phase: cgka_traits::MaintenancePhase::Jitter,
            created_at: Timestamp(start),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: Some(runtime.session().own_leaf_hash(group_id).unwrap()),
            sampled_jitter_ms: 600_000,
            not_before: Some(deadline),
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        }
    };
    let mut oversized = jitter(
        &oversized_id,
        &oversized_group,
        cgka_traits::MaintenanceTrigger::Periodic,
        oversized_deadline,
    );
    oversized.attempt_count = 1;
    oversized.last_failure_code = Some("event_too_large".into());
    runtime
        .session()
        .put_maintenance_obligation(&oversized)
        .unwrap();
    let post_join = jitter(
        &post_join_id,
        &post_join_group,
        cgka_traits::MaintenanceTrigger::PostJoin,
        post_join_deadline,
    );
    runtime
        .session()
        .put_maintenance_obligation(&post_join)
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

    let oversized = stored_obligation(&runtime, &oversized_id);
    assert_eq!(oversized.trigger, cgka_traits::MaintenanceTrigger::Manual);
    assert_eq!(oversized.sampled_jitter_ms, 0);
    assert_eq!(
        oversized.not_before,
        Some(oversized_deadline),
        "manual promotion must not bypass an event_too_large retry backoff"
    );

    let post_join = stored_obligation(&runtime, &post_join_id);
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

#[tokio::test]
async fn maintenance_due_and_runner_preserve_semantics_with_mixed_terminal_and_open_obligations() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = raw_test_key("indexed open obligations regression key");
    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));

    // Create two legacy groups (missing the upgraded app component) so the
    // upgraded runtime would also want to schedule leaf refreshes for both.
    let mut old = migration_setup(&database, &key, false);
    let (terminal_only_group, _) = old
        .create_group(group_request("terminal only", vec![]))
        .await
        .unwrap();
    let (mixed_open_group, _) = old
        .create_group(group_request("mixed terminal and open", vec![]))
        .await
        .unwrap();
    drop(old);

    let mut runtime = migration_runtime(
        database,
        &key,
        wall.clone(),
        &[terminal_only_group.clone(), mixed_open_group.clone()],
        0,
    );

    let make_obligation = |tag: u8,
                           group_id: &GroupId,
                           phase: cgka_traits::MaintenancePhase,
                           not_before: Option<Timestamp>| {
        cgka_traits::maintenance::MaintenanceObligation {
            id: cgka_traits::MessageId::new(vec![tag; 32]),
            group_id: group_id.clone(),
            trigger: cgka_traits::MaintenanceTrigger::Periodic,
            phase,
            created_at: Timestamp(start - 100),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: Some(runtime.session().own_leaf_hash(group_id).unwrap()),
            sampled_jitter_ms: 0,
            not_before,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        }
    };

    // Seed terminal rows for `terminal_only_group` with an exact future
    // periodic rotation deadline (`start + 300`), and seed three terminal rows
    // followed by one open Ready obligation for `mixed_open_group` whose
    // stored periodic deadline is earlier (`start + 50`).
    for (tag, phase) in [
        (0x61, cgka_traits::MaintenancePhase::Complete),
        (0x62, cgka_traits::MaintenancePhase::Failed),
        (0x63, cgka_traits::MaintenancePhase::Complete),
    ] {
        runtime
            .session()
            .put_maintenance_obligation(&make_obligation(tag, &terminal_only_group, phase, None))
            .unwrap();
    }
    for (tag, phase) in [
        (0x71, cgka_traits::MaintenancePhase::Complete),
        (0x72, cgka_traits::MaintenancePhase::Failed),
        (0x73, cgka_traits::MaintenancePhase::Complete),
    ] {
        runtime
            .session()
            .put_maintenance_obligation(&make_obligation(tag, &mixed_open_group, phase, None))
            .unwrap();
    }
    runtime
        .session()
        .put_maintenance_obligation(&make_obligation(
            0x74,
            &mixed_open_group,
            cgka_traits::MaintenancePhase::Retry,
            None,
        ))
        .unwrap();

    let mut terminal_state = runtime
        .session()
        .group_maintenance(&terminal_only_group)
        .unwrap()
        .expect("enrolled group");
    terminal_state.periodic_enrolled = true;
    terminal_state.next_periodic_rotation_at = Some(Timestamp(start + 300));
    runtime
        .session()
        .put_group_maintenance(&terminal_state)
        .unwrap();

    let mut mixed_state = runtime
        .session()
        .group_maintenance(&mixed_open_group)
        .unwrap()
        .expect("enrolled group");
    mixed_state.periodic_enrolled = true;
    mixed_state.next_periodic_rotation_at = Some(Timestamp(start + 50));
    runtime.session().put_group_maintenance(&mixed_state).unwrap();

    // `mixed_open_group` has an open Ready obligation, so its earlier
    // `start + 50` periodic deadline is ignored; `terminal_only_group` has
    // only terminal rows, so its exact `start + 300` periodic deadline is
    // reported.
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(Timestamp(start + 300)), "{due:?}");
    assert!(due.retry_while_owed, "{due:?}");

    // Holding `mixed_open_group` reports its hold-end time when earlier than
    // `start + 300`, and keeps `terminal_only_group`'s `start + 300` when the
    // hold extends past it.
    let earlier_hold = Timestamp(start + 150);
    let earlier_held_due = runtime
        .maintenance_due(&[(mixed_open_group.clone(), earlier_hold)])
        .unwrap();
    assert_eq!(earlier_held_due.at, Some(earlier_hold), "{earlier_held_due:?}");

    let held_until = Timestamp(start + 900);
    let held_due = runtime
        .maintenance_due(&[(mixed_open_group.clone(), held_until)])
        .unwrap();
    assert_eq!(held_due.at, Some(Timestamp(start + 300)), "{held_due:?}");

    // Pausing maintenance suppresses periodic deadlines and periodic obligations.
    runtime.pause_maintenance();
    let paused_due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(
        paused_due.at, None,
        "paused maintenance suppresses periodic deadlines and periodic obligations: {paused_due:?}"
    );
    runtime.resume_maintenance();

    // Advance to `terminal_only_group`'s periodic deadline while holding
    // `mixed_open_group` so `mixed_open_group`'s open obligation remains open.
    // Periodic scheduling persists one Quiet obligation for
    // `terminal_only_group` and updates the open index in place so
    // `schedule_leaf_refreshes` does NOT append a duplicate leaf-refresh
    // obligation for either group.
    wall.set(start + 300);
    runtime
        .run_due_maintenance_holding(std::slice::from_ref(&mixed_open_group))
        .await
        .unwrap();

    let open_terminal_group: Vec<_> = group_obligations(&runtime, &terminal_only_group)
        .into_iter()
        .filter(|o| {
            !matches!(
                o.phase,
                cgka_traits::MaintenancePhase::Complete | cgka_traits::MaintenancePhase::Failed
            )
        })
        .collect();
    assert_eq!(
        open_terminal_group.len(),
        1,
        "periodic obligation must deduplicate same-pass leaf refresh: {open_terminal_group:?}"
    );
    assert_eq!(
        open_terminal_group[0].phase,
        cgka_traits::MaintenancePhase::Jitter
    );

    let open_mixed_group: Vec<_> = group_obligations(&runtime, &mixed_open_group)
        .into_iter()
        .filter(|o| {
            !matches!(
                o.phase,
                cgka_traits::MaintenancePhase::Complete | cgka_traits::MaintenancePhase::Failed
            )
        })
        .collect();
    assert_eq!(
        open_mixed_group.len(),
        1,
        "existing open obligation must suppress both periodic and leaf-refresh scheduling: {open_mixed_group:?}"
    );
    assert_eq!(open_mixed_group[0].id, cgka_traits::MessageId::new(vec![0x74; 32]));
}

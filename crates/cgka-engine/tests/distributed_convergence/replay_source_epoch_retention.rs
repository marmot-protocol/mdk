//! Delayed and replayed applications pin disappearing-message retention from
//! their authenticated source epoch rather than the replay's tip state, and emit
//! `retention: None` when a historical source anchor is no longer available
//! (#2419).

use super::*;
use cgka_traits::app_components::{AppComponentData, GROUP_MESSAGE_RETENTION_COMPONENT_ID};
use cgka_traits::app_event::AppMessageRetentionDecision;

async fn create_group_with_members(
    creator: &mut Engine<SqliteAccountStorage>,
    members: &mut [&mut Engine<SqliteAccountStorage>],
    name: &str,
    initial_admins: Vec<MemberId>,
) -> GroupId {
    let mut key_packages = Vec::with_capacity(members.len());
    for member in members.iter_mut() {
        key_packages.push(member.fresh_key_package().await.unwrap());
    }
    let (group_id, create) = creator
        .create_group(CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members: key_packages,
            required_features: vec![],
            app_components: vec![],
            initial_admins,
        })
        .await
        .unwrap();
    let (pending, welcomes) = match create {
        SendResult::GroupCreated { pending, welcomes } => (pending, welcomes),
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    let welcomes = seal_and_bind(creator, &welcomes);
    creator.confirm_published(pending).await.unwrap();
    for welcome in welcomes {
        let recipient = match &welcome.envelope {
            TransportEnvelope::Welcome { recipient } => recipient.clone(),
            other => panic!("expected Welcome envelope, got {other:?}"),
        };
        let target = members
            .iter_mut()
            .find(|member| member.self_id() == recipient)
            .expect("matching invitee");
        join_raw(target, welcome).await.unwrap();
    }
    group_id
}

async fn set_retention(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    seconds: u64,
) -> TransportMessage {
    let (commit, pending) = evolution(
        engine
            .send(SendIntent::UpdateAppComponents {
                group_id: group_id.clone(),
                updates: vec![AppComponentData {
                    component_id: GROUP_MESSAGE_RETENTION_COMPONENT_ID,
                    data: seconds.to_be_bytes().to_vec(),
                }],
            })
            .await
            .unwrap(),
    );
    engine.confirm_published(pending).await.unwrap();
    route(commit, group_id)
}

async fn self_update(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
) -> TransportMessage {
    let (commit, pending) = evolution(
        engine
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .await
            .unwrap(),
    );
    engine.confirm_published(pending).await.unwrap();
    route(commit, group_id)
}

async fn send_app_at(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    created_at: u64,
    text: &str,
) -> TransportMessage {
    let payload = MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        created_at,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        text,
    )
    .encode()
    .unwrap();
    match engine
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => route(msg, group_id),
        other => panic!("expected ApplicationMessage, got {other:?}"),
    }
}

fn received_retention_map(
    engine: &mut Engine<SqliteAccountStorage>,
) -> std::collections::BTreeMap<String, (EpochId, Option<AppMessageRetentionDecision>)> {
    engine
        .drain_events()
        .into_iter()
        .filter_map(|event| match event {
            GroupEvent::MessageReceived {
                epoch,
                payload,
                retention,
                ..
            } => {
                let text = String::from_utf8(app_content(&payload)).expect("utf8 content");
                Some((text, (epoch, retention)))
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn canonical_apply_pins_source_epoch_retention_when_policy_enables_disables_or_changes() {
    // Subcase A: 0 -> 60s across a multi-pass convergence batch that prunes the
    // source epoch's retained anchor before completion.
    {
        let (mut alice, _) = build_client(b"alice-apply-subcase-a");
        let (mut carol, carol_storage) = build_client(b"carol-apply-subcase-a");
        let group_id =
            create_group_with_members(&mut alice, &mut [&mut carol], "apply-subcase-a", vec![])
                .await;
        let start = carol.epoch(&group_id).unwrap().0;

        let commit_e1 = self_update(&mut alice, &group_id).await;
        let t_disabled = 1_700_000_000;
        let app_disabled = send_app_at(&mut alice, &group_id, t_disabled, "disabled-e2").await;
        let commit_enable = set_retention(&mut alice, &group_id, 60).await;
        let commit_e3 = self_update(&mut alice, &group_id).await;

        for commit in [commit_e1, commit_enable, commit_e3] {
            carol
                .buffer_openmls_convergence_message_at(&group_id, commit, 1_000)
                .unwrap();
        }
        carol
            .converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .unwrap();
        assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(start + 3));
        carol.drain_events();

        let mut late_batch = vec![app_disabled];
        for _ in 0..4 {
            late_batch.push(self_update(&mut alice, &group_id).await);
        }
        for msg in late_batch {
            carol
                .buffer_openmls_convergence_message_at(&group_id, msg, 2_000_000)
                .unwrap();
        }
        for now_ms in (3..=5).map(|step| step * 1_000_000) {
            carol
                .converge_stored_openmls_messages_at(&group_id, now_ms)
                .unwrap();
        }
        assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(start + 7));
        assert!(
            carol_storage
                .list_group_snapshots(&group_id)
                .unwrap()
                .iter()
                .all(|name| name != &format!("openmls-retained-anchor-{}", start + 1)),
            "source anchor must be pruned once tip advances past the rewind horizon"
        );
        let received = received_retention_map(&mut carol);
        assert_eq!(
            received.get("disabled-e2"),
            Some(&(
                EpochId(start + 1),
                Some(AppMessageRetentionDecision::new(t_disabled, 0))
            )),
            "late app sent while retention was disabled must not inherit later 60s tip policy"
        );
    }

    // Subcase B: disabling (60 -> 0), shortening (60 -> 15), and extending (15 -> 300).
    {
        let (mut alice, _) = build_client(b"alice-apply-subcase-b");
        let (mut carol, _) = build_client(b"carol-apply-subcase-b");
        let group_id =
            create_group_with_members(&mut alice, &mut [&mut carol], "apply-subcase-b", vec![])
                .await;

        let commit_60 = set_retention(&mut alice, &group_id, 60).await;
        carol
            .buffer_openmls_convergence_message_at(&group_id, commit_60, 1_000)
            .unwrap();
        carol
            .converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .unwrap();
        carol.drain_events();

        // 60 -> 0 (disable), while shortening 60 -> 15 is tested right after in a parallel branch check,
        // and extending 15 -> 300 follows sequentially.
        let t_before_shorten = 1_700_000_100;
        let app_60_before_shorten =
            send_app_at(&mut alice, &group_id, t_before_shorten, "app-60-before-15").await;
        let e_app_60 = alice.epoch(&group_id).unwrap();
        let commit_15 = set_retention(&mut alice, &group_id, 15).await;
        carol
            .buffer_openmls_convergence_message_at(&group_id, commit_15, 2_000_000)
            .unwrap();
        carol
            .converge_stored_openmls_messages_at(&group_id, 3_000_000)
            .unwrap();
        carol.drain_events();

        let commit_after_15 = self_update(&mut alice, &group_id).await;
        for msg in [app_60_before_shorten, commit_after_15] {
            carol
                .buffer_openmls_convergence_message_at(&group_id, msg, 4_000_000)
                .unwrap();
        }
        carol
            .converge_stored_openmls_messages_at(&group_id, 5_000_000)
            .unwrap();

        let t_before_extend = 1_700_000_200;
        let app_15_before_extend =
            send_app_at(&mut alice, &group_id, t_before_extend, "app-15-before-300").await;
        let e_app_15 = alice.epoch(&group_id).unwrap();
        let commit_300 = set_retention(&mut alice, &group_id, 300).await;
        carol
            .buffer_openmls_convergence_message_at(&group_id, commit_300, 6_000_000)
            .unwrap();
        carol
            .converge_stored_openmls_messages_at(&group_id, 7_000_000)
            .unwrap();

        let commit_after_300 = self_update(&mut alice, &group_id).await;
        for msg in [app_15_before_extend, commit_after_300] {
            carol
                .buffer_openmls_convergence_message_at(&group_id, msg, 8_000_000)
                .unwrap();
        }
        carol
            .converge_stored_openmls_messages_at(&group_id, 9_000_000)
            .unwrap();

        let t_before_disable = 1_700_000_300;
        let app_300_before_disable =
            send_app_at(&mut alice, &group_id, t_before_disable, "app-300-before-0").await;
        let e_app_300 = alice.epoch(&group_id).unwrap();
        let commit_0 = set_retention(&mut alice, &group_id, 0).await;
        carol
            .buffer_openmls_convergence_message_at(&group_id, commit_0, 10_000_000)
            .unwrap();
        carol
            .converge_stored_openmls_messages_at(&group_id, 11_000_000)
            .unwrap();

        let commit_after_0 = self_update(&mut alice, &group_id).await;
        for msg in [app_300_before_disable, commit_after_0] {
            carol
                .buffer_openmls_convergence_message_at(&group_id, msg, 12_000_000)
                .unwrap();
        }
        carol
            .converge_stored_openmls_messages_at(&group_id, 13_000_000)
            .unwrap();

        let received = received_retention_map(&mut carol);
        assert_eq!(
            received.get("app-60-before-15"),
            Some(&(
                e_app_60,
                Some(AppMessageRetentionDecision::new(t_before_shorten, 60))
            ))
        );
        assert_eq!(
            received.get("app-15-before-300"),
            Some(&(
                e_app_15,
                Some(AppMessageRetentionDecision::new(t_before_extend, 15))
            ))
        );
        assert_eq!(
            received.get("app-300-before-0"),
            Some(&(
                e_app_300,
                Some(AppMessageRetentionDecision::new(t_before_disable, 300))
            ))
        );
    }

    // Subcase C: `!has_new_commits` canonical apply path (winning commit is
    // already `Processed` at tip; a losing rival commit opens a pass where a
    // late pre-change application is admitted with `source_epoch < apply_start_epoch`).
    {
        let (mut alice, _) = build_client(b"alice-apply-subcase-c");
        let (mut bob, _) = build_client(b"bob-apply-subcase-c");
        let (mut carol, _) = build_client(b"carol-apply-subcase-c");
        let group_id = create_group_with_members(
            &mut alice,
            &mut [&mut bob, &mut carol],
            "apply-subcase-c",
            vec![],
        )
        .await;
        let pre_fork_epoch = carol.epoch(&group_id).unwrap();

        let t_pre_fork = 1_700_000_500;
        let app_pre_fork = send_app_at(&mut alice, &group_id, t_pre_fork, "pre-fork-zero").await;
        let bob_rival_self_update = self_update(&mut bob, &group_id).await;
        // Privileged admin retention commit outranks Bob's ordinary SelfUpdate.
        let alice_enable_commit = set_retention(&mut alice, &group_id, 60).await;
        let alice_enable_id = content_hex(&alice_enable_commit);

        carol
            .buffer_openmls_convergence_message_at(&group_id, alice_enable_commit, 1_000)
            .unwrap();
        carol
            .converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .unwrap();
        let tip_after_enable = carol.epoch(&group_id).unwrap();
        assert_eq!(tip_after_enable.0, pre_fork_epoch.0 + 1);
        carol.drain_events();

        // Now Carol already applied `alice_enable_commit` (`has_new_commits == false`).
        // Re-evaluating the fork alongside `app_pre_fork` must still capture
        // `pre_fork_epoch`'s disabled retention rather than reading tip 60s.
        carol
            .buffer_openmls_convergence_message_at(&group_id, bob_rival_self_update, 2_000_000)
            .unwrap();
        carol
            .buffer_openmls_convergence_message_at(&group_id, app_pre_fork, 2_000_000)
            .unwrap();
        let result = carol
            .converge_stored_openmls_messages_at(&group_id, 3_000_000)
            .unwrap();
        assert_eq!(carol.epoch(&group_id).unwrap(), tip_after_enable);
        assert_eq!(result.accepted_commits, vec![alice_enable_id]);

        let received = received_retention_map(&mut carol);
        assert_eq!(
            received.get("pre-fork-zero"),
            Some(&(
                pre_fork_epoch,
                Some(AppMessageRetentionDecision::new(t_pre_fork, 0))
            )),
            "canonical apply with !has_new_commits must resolve source-epoch retention"
        );
    }
}

#[tokio::test]
async fn background_application_replay_pins_source_epoch_retention_across_policy_changes() {
    let (mut alice, _) = build_client(b"alice-drain-retention");
    let (mut carol, carol_storage) = build_client(b"carol-drain-retention");
    let group_id =
        create_group_with_members(&mut alice, &mut [&mut carol], "drain-retention", vec![]).await;

    // 1. Source retention = 0 (disabled), later commit enables 60s.
    let t_from_0 = 1_700_001_000;
    let app_from_0 = send_app_at(&mut alice, &group_id, t_from_0, "drain-from-0").await;
    let e_0 = alice.epoch(&group_id).unwrap();
    let commit_60 = set_retention(&mut alice, &group_id, 60).await;
    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_60, 1_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();
    carol.drain_events();

    carol
        .buffer_openmls_convergence_message_at(&group_id, app_from_0, 2_000_000)
        .unwrap();
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 3_000_000)
            .await
            .unwrap()
    );

    // 2. Source retention = 60s, later commit shortens to 15s.
    let t_from_60 = 1_700_001_100;
    let app_from_60 = send_app_at(&mut alice, &group_id, t_from_60, "drain-from-60").await;
    let e_60 = alice.epoch(&group_id).unwrap();
    let commit_15 = set_retention(&mut alice, &group_id, 15).await;
    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_15, 4_000_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 5_000_000)
        .unwrap();

    carol
        .buffer_openmls_convergence_message_at(&group_id, app_from_60, 6_000_000)
        .unwrap();
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 7_000_000)
            .await
            .unwrap()
    );

    // 3. Source retention = 15s, later commit extends to 300s.
    let t_from_15 = 1_700_001_200;
    let app_from_15 = send_app_at(&mut alice, &group_id, t_from_15, "drain-from-15").await;
    let e_15 = alice.epoch(&group_id).unwrap();
    let commit_300 = set_retention(&mut alice, &group_id, 300).await;
    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_300, 8_000_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 9_000_000)
        .unwrap();

    carol
        .buffer_openmls_convergence_message_at(&group_id, app_from_15, 10_000_000)
        .unwrap();
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 11_000_000)
            .await
            .unwrap()
    );

    // 4. Source retention = 300s, later commit disables (0s).
    let t_from_300 = 1_700_001_300;
    let app_from_300 = send_app_at(&mut alice, &group_id, t_from_300, "drain-from-300").await;
    let e_300 = alice.epoch(&group_id).unwrap();
    let commit_0 = set_retention(&mut alice, &group_id, 0).await;
    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_0, 12_000_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 13_000_000)
        .unwrap();

    carol
        .buffer_openmls_convergence_message_at(&group_id, app_from_300, 14_000_000)
        .unwrap();
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 15_000_000)
            .await
            .unwrap()
    );

    let received = received_retention_map(&mut carol);
    assert_eq!(
        received.get("drain-from-0"),
        Some(&(e_0, Some(AppMessageRetentionDecision::new(t_from_0, 0))))
    );
    assert_eq!(
        received.get("drain-from-60"),
        Some(&(e_60, Some(AppMessageRetentionDecision::new(t_from_60, 60))))
    );
    assert_eq!(
        received.get("drain-from-15"),
        Some(&(e_15, Some(AppMessageRetentionDecision::new(t_from_15, 15))))
    );
    assert_eq!(
        received.get("drain-from-300"),
        Some(&(
            e_300,
            Some(AppMessageRetentionDecision::new(t_from_300, 300))
        ))
    );

    let persisted = carol_storage
        .list_pending_application_events()
        .unwrap()
        .into_iter()
        .filter_map(|event| match event {
            GroupEvent::MessageReceived {
                payload, retention, ..
            } => Some((
                String::from_utf8(app_content(&payload)).expect("utf8 content"),
                retention,
            )),
            _ => None,
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        persisted.get("drain-from-0"),
        Some(&Some(AppMessageRetentionDecision::new(t_from_0, 0)))
    );
    assert_eq!(
        persisted.get("drain-from-60"),
        Some(&Some(AppMessageRetentionDecision::new(t_from_60, 60)))
    );
    assert_eq!(
        persisted.get("drain-from-15"),
        Some(&Some(AppMessageRetentionDecision::new(t_from_15, 15)))
    );
    assert_eq!(
        persisted.get("drain-from-300"),
        Some(&Some(AppMessageRetentionDecision::new(t_from_300, 300)))
    );
}

#[tokio::test]
async fn late_replay_emits_none_retention_when_source_anchor_is_pruned() {
    let (mut alice, _) = build_client(b"alice-missing-anchor-retention");
    let (mut carol, carol_storage) = build_client(b"carol-missing-anchor-retention");
    let group_id = create_group_with_members(
        &mut alice,
        &mut [&mut carol],
        "missing-anchor-retention",
        vec![],
    )
    .await;

    // Direction 1: 0 -> 60s, then delete source anchor before late drain / apply.
    let e_zero = alice.epoch(&group_id).unwrap();
    let app_for_drain = send_app_at(&mut alice, &group_id, 1_700_002_000, "pruned-drain-0").await;
    let app_for_apply = send_app_at(&mut alice, &group_id, 1_700_002_001, "pruned-apply-0").await;
    let commit_60 = set_retention(&mut alice, &group_id, 60).await;
    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_60, 1_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();
    carol.drain_events();

    carol_storage
        .release_group_snapshot(&group_id, &format!("openmls-retained-anchor-{}", e_zero.0))
        .unwrap();

    carol
        .buffer_openmls_convergence_message_at(&group_id, app_for_drain, 2_000_000)
        .unwrap();
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 3_000_000)
            .await
            .unwrap()
    );

    let commit_after = self_update(&mut alice, &group_id).await;
    for msg in [app_for_apply, commit_after] {
        carol
            .buffer_openmls_convergence_message_at(&group_id, msg, 4_000_000)
            .unwrap();
    }
    carol
        .converge_stored_openmls_messages_at(&group_id, 5_000_000)
        .unwrap();

    // Direction 2: 60 -> 0s, then delete source anchor before late drain.
    let e_sixty = alice.epoch(&group_id).unwrap();
    let app_for_drain_rev =
        send_app_at(&mut alice, &group_id, 1_700_002_100, "pruned-drain-60").await;
    let commit_0 = set_retention(&mut alice, &group_id, 0).await;
    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_0, 6_000_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 7_000_000)
        .unwrap();

    carol_storage
        .release_group_snapshot(&group_id, &format!("openmls-retained-anchor-{}", e_sixty.0))
        .unwrap();

    carol
        .buffer_openmls_convergence_message_at(&group_id, app_for_drain_rev, 8_000_000)
        .unwrap();
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 9_000_000)
            .await
            .unwrap()
    );

    let received = received_retention_map(&mut carol);
    assert_eq!(
        received.get("pruned-drain-0"),
        Some(&(e_zero, None)),
        "missing source anchor in background drain must yield retention: None, never tip 60s"
    );
    assert_eq!(
        received.get("pruned-apply-0"),
        Some(&(e_zero, None)),
        "missing source anchor in canonical apply must yield retention: None, never tip 60s"
    );
    assert_eq!(
        received.get("pruned-drain-60"),
        Some(&(e_sixty, None)),
        "missing source anchor in reverse 60->0 drain must yield retention: None, never tip 0s"
    );
}

#[tokio::test]
async fn replay_openmls_messages_pins_source_epoch_retention_across_in_pass_commits_and_late_anchors()
 {
    use cgka_engine::openmls_projection::{
        OpenMlsCandidatePath, OpenMlsReplayObservation, materialize_openmls_candidate_paths,
        replay_openmls_messages,
    };
    use std::sync::{Arc, Mutex};

    fn extract_app_retention(
        observations: &[OpenMlsReplayObservation],
        message: &TransportMessage,
    ) -> (u64, Option<AppMessageRetentionDecision>) {
        let target_id = hex::encode(message.id.as_slice());
        observations
            .iter()
            .find_map(|obs| match obs {
                OpenMlsReplayObservation::ApplicationProcessed {
                    message_id,
                    source_epoch,
                    retention,
                    ..
                } if *message_id == target_id => Some((*source_epoch, *retention)),
                _ => None,
            })
            .expect("ApplicationProcessed observation exists for replayed message")
    }

    fn observe_snapshot_restores<T>(
        storage: &SqliteAccountStorage,
        run: impl FnOnce() -> T,
    ) -> (T, Vec<(String, bool)>) {
        let restores = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&restores);
        storage.fail_snapshot_restores_for_test(Some(Arc::new(move |_, name, in_transaction| {
            recorded
                .lock()
                .unwrap()
                .push((name.to_string(), in_transaction));
            Ok(())
        })));
        let value = run();
        storage.fail_snapshot_restores_for_test(None);
        let restores = restores.lock().unwrap().clone();
        (value, restores)
    }

    let (mut alice, _) = build_client(b"alice-replay-openmls");
    let (mut carol, carol_storage) = build_client(b"carol-replay-openmls");
    let group_id =
        create_group_with_members(&mut alice, &mut [&mut carol], "replay-openmls", vec![]).await;

    // Case A: in-pass commits before delayed app (`0 -> 60s`).
    let e_zero = alice.epoch(&group_id).unwrap();
    let t_zero = 1_700_003_000;
    let app_e_zero = send_app_at(&mut alice, &group_id, t_zero, "replay-from-0").await;
    let commit_60 = set_retention(&mut alice, &group_id, 60).await;

    // Deliberately pass commit BEFORE app in the slice (`[commit_60, app_e_zero]`).
    // `replay_openmls_messages` restores live state via its contained guard,
    // so Carol remains at `e_zero` afterwards.
    let obs_0_to_60 = replay_openmls_messages(
        &carol_storage,
        &group_id,
        &[commit_60.clone(), app_e_zero.clone()],
    )
    .unwrap();
    assert_eq!(
        extract_app_retention(&obs_0_to_60, &app_e_zero),
        (e_zero.0, Some(AppMessageRetentionDecision::new(t_zero, 0))),
        "in-pass commit enabling retention must not rewrite earlier-epoch app retention"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), e_zero);

    // Advance Carol to `60s` epoch (`e_zero + 1`), keeping `e_zero`'s anchor retained.
    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_60, 1_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap().0, e_zero.0 + 1);

    // Case B (anchor present): `replay_openmls_messages` starting past `e_zero`
    // resolves `app_e_zero` from retained anchor `e_zero` (`0s`), not tip (`60s`),
    // inside the same exclusive transaction window as replay authentication.
    let (obs_late_with_anchor, replay_restores) = observe_snapshot_restores(&carol_storage, || {
        replay_openmls_messages(&carol_storage, &group_id, std::slice::from_ref(&app_e_zero))
            .unwrap()
    });
    assert_eq!(
        extract_app_retention(&obs_late_with_anchor, &app_e_zero),
        (e_zero.0, Some(AppMessageRetentionDecision::new(t_zero, 0))),
        "standalone replay past source epoch must resolve source retention from retained anchor"
    );
    let expected_anchor = format!("openmls-retained-anchor-{}", e_zero.0);
    let anchor_pos = replay_restores
        .iter()
        .position(|(name, in_tx)| name == &expected_anchor && *in_tx)
        .expect("retained anchor restored inside exclusive replay transaction");
    let probe_pos = replay_restores
        .iter()
        .position(|(name, in_tx)| name.starts_with("openmls-probe-") && *in_tx)
        .expect("replay guard snapshot restored inside exclusive replay transaction");
    assert!(
        anchor_pos < probe_pos,
        "anchor read must occur inside the replay window before final restore: {replay_restores:?}"
    );
    assert!(
        replay_restores
            .iter()
            .all(|(name, _)| !name.starts_with("encrypted-media-source-restore-")),
        "late replay enrichment must not reopen a separate outside guard: {replay_restores:?}"
    );

    // Case A: shortening (`60 -> 15`), extending (`15 -> 300`), disabling (`300 -> 0`).
    let e_60 = alice.epoch(&group_id).unwrap();
    let t_60 = 1_700_003_100;
    let app_e_60 = send_app_at(&mut alice, &group_id, t_60, "replay-from-60").await;
    let commit_15 = set_retention(&mut alice, &group_id, 15).await;

    // Public `materialize_openmls_candidate_paths` resolves late `e_zero` app
    // retention from `e_zero`'s retained anchor in the same single window.
    let (candidates_with_anchor, mat_restores) = observe_snapshot_restores(&carol_storage, || {
        materialize_openmls_candidate_paths(
            &carol_storage,
            &group_id,
            &[OpenMlsCandidatePath {
                branch_id: "late-anchor-present".into(),
                messages: vec![commit_15.clone(), app_e_zero.clone()],
            }],
        )
        .unwrap()
    });
    assert_eq!(candidates_with_anchor.len(), 1);
    assert_eq!(
        extract_app_retention(&candidates_with_anchor[0].observations, &app_e_zero),
        (e_zero.0, Some(AppMessageRetentionDecision::new(t_zero, 0))),
        "public candidate materializer must resolve late application retention from retained anchor"
    );
    assert!(
        mat_restores
            .iter()
            .any(|(name, in_tx)| name == &expected_anchor && *in_tx),
        "candidate materializer must restore retained anchor inside its window: {mat_restores:?}"
    );
    assert!(
        mat_restores
            .iter()
            .all(|(name, _)| !name.starts_with("encrypted-media-source-restore-")),
        "candidate materializer must not reopen a separate outside guard: {mat_restores:?}"
    );

    let obs_60_to_15 = replay_openmls_messages(
        &carol_storage,
        &group_id,
        &[commit_15.clone(), app_e_60.clone()],
    )
    .unwrap();
    assert_eq!(
        extract_app_retention(&obs_60_to_15, &app_e_60),
        (e_60.0, Some(AppMessageRetentionDecision::new(t_60, 60)))
    );

    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_15, 2_000_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 3_000_000)
        .unwrap();

    let e_15 = alice.epoch(&group_id).unwrap();
    let t_15 = 1_700_003_200;
    let app_e_15 = send_app_at(&mut alice, &group_id, t_15, "replay-from-15").await;
    let commit_300 = set_retention(&mut alice, &group_id, 300).await;
    let obs_15_to_300 = replay_openmls_messages(
        &carol_storage,
        &group_id,
        &[commit_300.clone(), app_e_15.clone()],
    )
    .unwrap();
    assert_eq!(
        extract_app_retention(&obs_15_to_300, &app_e_15),
        (e_15.0, Some(AppMessageRetentionDecision::new(t_15, 15)))
    );

    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_300, 4_000_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 5_000_000)
        .unwrap();

    let e_300 = alice.epoch(&group_id).unwrap();
    let t_300 = 1_700_003_300;
    let app_e_300 = send_app_at(&mut alice, &group_id, t_300, "replay-from-300").await;
    let commit_0 = set_retention(&mut alice, &group_id, 0).await;
    let obs_300_to_0 = replay_openmls_messages(
        &carol_storage,
        &group_id,
        &[commit_0.clone(), app_e_300.clone()],
    )
    .unwrap();
    assert_eq!(
        extract_app_retention(&obs_300_to_0, &app_e_300),
        (e_300.0, Some(AppMessageRetentionDecision::new(t_300, 300)))
    );

    // Case B (anchor pruned): once `e_zero`'s retained anchor is gone,
    // `replay_openmls_messages` and `materialize_openmls_candidate_paths` emit
    // `retention: None`, never tip retention.
    carol_storage
        .release_group_snapshot(&group_id, &format!("openmls-retained-anchor-{}", e_zero.0))
        .unwrap();
    let obs_late_pruned =
        replay_openmls_messages(&carol_storage, &group_id, std::slice::from_ref(&app_e_zero))
            .unwrap();
    assert_eq!(
        extract_app_retention(&obs_late_pruned, &app_e_zero),
        (e_zero.0, None),
        "standalone replay with pruned source anchor must yield retention: None"
    );

    let candidates_pruned = materialize_openmls_candidate_paths(
        &carol_storage,
        &group_id,
        &[OpenMlsCandidatePath {
            branch_id: "late-anchor-pruned".into(),
            messages: vec![app_e_zero.clone(), commit_0],
        }],
    )
    .unwrap();
    assert_eq!(candidates_pruned.len(), 1);
    assert_eq!(
        extract_app_retention(&candidates_pruned[0].observations, &app_e_zero),
        (e_zero.0, None),
        "public candidate materializer with pruned source anchor must yield retention: None"
    );
}

#[tokio::test]
async fn background_application_replay_defers_anchor_lookup_until_authenticated() {
    use cgka_engine::openmls_projection::OpenMlsContentKind;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let (mut alice, _) = build_client(b"alice-drain-defer-anchor");
    let (mut carol, carol_storage) = build_client(b"carol-drain-defer-anchor");
    let group_id =
        create_group_with_members(&mut alice, &mut [&mut carol], "drain-defer-anchor", vec![])
            .await;

    let e_0 = alice.epoch(&group_id).unwrap();
    let t_auth = 1_700_004_000;
    let app_authentic_e0 = send_app_at(&mut alice, &group_id, t_auth, "authentic-e0").await;

    // Craft an unauthentic late application claiming `source_epoch == e_0`:
    // corrupting the trailing ciphertext breaks AEAD authentication while
    // leaving header projection intact (`kind == Application`, `source_epoch == e_0`).
    let mut unauthentic_late_e0 = app_authentic_e0.clone();
    unauthentic_late_e0.id = MessageId::new(vec![0x77; 32]);
    let last_byte = unauthentic_late_e0
        .payload
        .last_mut()
        .expect("non-empty MLS ciphertext payload");
    *last_byte ^= 0xff;
    let unauthentic_id = content_id(&unauthentic_late_e0);
    let proj = project_mls_message(&unauthentic_late_e0.payload).unwrap();
    assert_eq!(proj.kind, OpenMlsContentKind::Application);
    assert_eq!(proj.source_epoch, Some(e_0.0));

    let commit_60 = set_retention(&mut alice, &group_id, 60).await;
    carol
        .buffer_openmls_convergence_message_at(&group_id, commit_60, 1_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap().0, e_0.0 + 1);
    carol.drain_events();

    let t_tip = 1_700_004_100;
    let app_at_tip = send_app_at(&mut alice, &group_id, t_tip, "tip-60s").await;

    // Inject an anchor restore fault for `e_0`. An unauthentic late row must
    // be invalidated without touching the anchor or blocking `app_at_tip`.
    let fault_hits = Arc::new(AtomicUsize::new(0));
    let expected_anchor = format!("openmls-retained-anchor-{}", e_0.0);
    {
        let fault_hits = Arc::clone(&fault_hits);
        let expected_anchor = expected_anchor.clone();
        carol_storage.fail_snapshot_restores_for_test(Some(Arc::new(move |_, name, _| {
            if name == expected_anchor {
                fault_hits.fetch_add(1, Ordering::SeqCst);
                return Err(cgka_traits::storage::StorageError::Backend(
                    "injected anchor restore fault".into(),
                ));
            }
            Ok(())
        })));
    }

    carol
        .buffer_openmls_convergence_message_at(&group_id, unauthentic_late_e0.clone(), 2_000_000)
        .unwrap();
    carol
        .buffer_openmls_convergence_message_at(&group_id, app_at_tip, 2_000_000)
        .unwrap();
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 3_000_000)
            .await
            .unwrap()
    );
    assert_eq!(
        fault_hits.load(Ordering::SeqCst),
        0,
        "unauthentic late row must not touch retained anchor"
    );

    let events = carol.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::AppMessageInvalidated { message_id, .. } if *message_id == unauthentic_id
        )),
        "unauthentic late row must be invalidated: {events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::MessageReceived {
                payload,
                retention,
                ..
            } if String::from_utf8(app_content(payload)).as_deref() == Ok("tip-60s")
                && *retention == Some(AppMessageRetentionDecision::new(t_tip, 60))
        )),
        "later ready tip row must still be processed in the same drain: {events:?}"
    );
    assert_message_state(
        &carol_storage,
        &unauthentic_late_e0,
        MessageState::EpochInvalidated,
    );

    // An authentic late row from `e_0` still propagates the anchor error and
    // rolls back ratchet consumption atomically so retrying after recovery delivers it.
    carol
        .buffer_openmls_convergence_message_at(&group_id, app_authentic_e0, 4_000_000)
        .unwrap();
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 5_000_000)
            .await
            .is_err(),
        "authentic late row needing e_0 anchor must propagate restore failure"
    );
    assert_eq!(
        fault_hits.load(Ordering::SeqCst),
        1,
        "authentic late row must consult e_0 anchor once"
    );

    carol_storage.fail_snapshot_restores_for_test(None);
    assert!(
        carol
            .advance_convergence_inputs_until_settled(&group_id, 6_000_000)
            .await
            .unwrap()
    );
    let recovered = received_retention_map(&mut carol);
    assert_eq!(
        recovered.get("authentic-e0"),
        Some(&(e_0, Some(AppMessageRetentionDecision::new(t_auth, 0)))),
        "retrying after transient anchor fault must deliver authentic late message with e_0 retention"
    );
}

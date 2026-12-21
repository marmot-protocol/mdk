//! Failure injection for resumable native projection and ordered subscribers.
use super::*;
use crate::tests::ScriptedPushRelayClient;
use crate::{AccountHome, MarmotApp};
use cgka_traits::app_event::{GROUP_SYSTEM_TYPE_GROUP_RENAMED, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM};
use cgka_traits::engine::{GroupEvent, GroupStateChange, GroupStateInvalidationReason};
use std::sync::Arc;

fn rename(group: &GroupId, actor: &str, id: u8) -> GroupEvent {
    GroupEvent::GroupStateChanged {
        group_id: group.clone(),
        epoch: cgka_traits::EpochId(1),
        actor: Some(cgka_traits::MemberId::new(hex::decode(actor).unwrap())),
        change: GroupStateChange::GroupRenamed {
            name: format!("rename {id}"),
            previous_name: None,
        },
        origin_commit_id: Some(cgka_traits::MessageId::new(vec![id; 32])),
    }
}

fn timeline(app: &MarmotApp, group: &GroupId) -> crate::TimelinePage {
    app.timeline_messages_with_query(
        "alice",
        storage_sqlite::TimelineMessageQuery {
            group_id_hex: Some(hex::encode(group.as_slice())),
            ..Default::default()
        },
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restored_copy_retry_preserves_a_new_pending_send() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected activity'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![
            GroupEvent::LocalGroupCopyTerminated {
                group_id: group.clone(),
                voluntary: false,
            },
            GroupEvent::LocalGroupCopyRestored {
                group_id: group.clone(),
            },
            rename(&group, &account.account_id_hex, 0x76),
        ],
        ..Default::default()
    };
    assert!(
        client
            .observe_drained_session_events(&effects)
            .await
            .is_err()
    );
    assert_eq!(
        app.stored_group_self_membership("alice", &hex::encode(group.as_slice()))
            .unwrap(),
        Some(storage_sqlite::SelfMembership::Member)
    );
    relay.fail_publishes_as_unavailable();
    let sent = client.send(&group, b"after restoration").await.unwrap();
    assert_eq!(
        sent.accept_disposition,
        cgka_traits::SendAcceptDisposition::CompletionUnknown
    );
    let fanouts = client.runtime.session().outbound_fanouts().unwrap();
    assert_eq!(fanouts.len(), 1);
    connection
        .execute_batch("DROP TRIGGER fail_activity")
        .unwrap();
    client
        .retry_pending_runtime_group_subscription_refresh()
        .await
        .unwrap();
    assert_eq!(
        client.runtime.session().outbound_fanouts().unwrap(),
        fanouts
    );
    let row = timeline(&app, &group)
        .messages
        .into_iter()
        .find(|row| row.plaintext == "after restoration")
        .unwrap();
    assert!(row.source_message_id_hex.is_none());
    assert!(
        row.invalidation_status.is_none(),
        "an old termination must not fail a later send"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repaired_activity_is_returned_before_its_newer_withdrawal() {
    assert_repaired_activity_precedes_withdrawal(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_retry_returns_older_activity_before_retained_withdrawal() {
    assert_repaired_activity_precedes_withdrawal(true).await;
}

async fn assert_repaired_activity_precedes_withdrawal(checkpoint_retry: bool) {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected activity'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![rename(&group, &account.account_id_hex, 0x76)],
        ..Default::default()
    };
    assert!(
        client
            .observe_drained_session_events(&effects)
            .await
            .is_err()
    );
    connection
        .execute_batch("DROP TRIGGER fail_activity")
        .unwrap();
    let newer = marmot_session::AccountDeviceEffects {
        events: vec![GroupEvent::GroupStateInvalidated {
            group_id: group.clone(),
            epoch: cgka_traits::EpochId(1),
            invalidated_commit_id: cgka_traits::MessageId::new(vec![0x76; 32]),
            reason: GroupStateInvalidationReason::SupersededByBranchSelection,
        }],
        ..Default::default()
    };
    let mut returned = SyncSummary::default();
    if checkpoint_retry {
        client
            .observe_account_device_effects(
                &marmot_session::AccountDeviceEffects::default(),
                &mut returned,
                "older",
                122,
            )
            .await
            .unwrap();
        // The real activity projection succeeded but its enclosing checkpoint
        // has not: this is the same ownership transfer as a failed drain save.
        let (unreported, _) = client.checkpoint_failure_summary(
            returned,
            SyncCheckpointError::BeforePersistence(AppError::BlockingTask(
                "injected checkpoint failure".into(),
            )),
        );
        assert!(unreported.projection_updates.is_empty());
        client.retain_applied_effects(&newer);
        client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
        returned = client.take_pending_applied_sync_summary();
    } else {
        client
            .observe_account_device_effects(&newer, &mut returned, "newer", 123)
            .await
            .unwrap();
    }
    let mut window = crate::TimelinePage {
        messages: vec![],
        has_more_before: false,
        has_more_after: false,
    };
    for update in &returned.projection_updates {
        crate::runtime::apply_projection_to_window(
            &mut window,
            update,
            100,
            crate::runtime::TimelineOrder::GroupCanonical,
        );
    }
    let buffered = client.take_pending_applied_sync_summary();
    for update in &buffered.projection_updates {
        crate::runtime::apply_projection_to_window(
            &mut window,
            update,
            100,
            crate::runtime::TimelineOrder::GroupCanonical,
        );
    }
    let stored = timeline(&app, &group);
    assert_eq!(stored.messages.len(), 1);
    assert!(stored.messages[0].invalidation_status.is_some());
    assert_eq!(
        window.messages, stored.messages,
        "subscriber order must agree with SQLite"
    );
    assert!(buffered.projection_updates.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiet_public_clients_return_repaired_activity_once() {
    for next_event in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app =
            MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("retry", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let connection =
            super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
        connection.execute_batch(&format!("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 AND NEW.origin_commit_id = '{}' BEGIN SELECT RAISE(FAIL, 'injected activity'); END;", "77".repeat(32))).unwrap();
        let effects = marmot_session::AccountDeviceEffects {
            events: vec![
                rename(&group, &account.account_id_hex, 0x76),
                rename(&group, &account.account_id_hex, 0x77),
            ],
            ..Default::default()
        };
        assert!(
            client
                .observe_drained_session_events(&effects)
                .await
                .is_err()
        );
        connection
            .execute_batch("DROP TRIGGER fail_activity")
            .unwrap();
        let summary = tokio::time::timeout(Duration::from_secs(5), async {
            if next_event {
                client.next_event().await
            } else {
                client.sync().await
            }
        })
        .await
        .expect("quiet repair cannot wait for a new delivery")
        .unwrap();
        let row_ids: Vec<_> = summary
            .projection_updates
            .iter()
            .flat_map(|update| &update.timeline_changes)
            .filter_map(|change| match change {
                crate::TimelineMessageChange::Upsert { message, .. } if message.kind == 1210 => {
                    Some(message.message_id_hex.clone())
                }
                _ => None,
            })
            .collect();
        assert_eq!(row_ids.len(), 2, "each repaired activity is returned once");
        assert_ne!(row_ids[0], row_ids[1]);
        assert!(
            client
                .take_pending_applied_sync_summary()
                .projection_updates
                .is_empty()
        );
        let second = client
            .observe_drained_session_events(&Default::default())
            .await
            .unwrap();
        assert!(second.projection_updates.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_drain_checkpoint_retains_progress_and_notifications() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut client = app.client("alice").await.unwrap();
    client.prepare_transport().await.unwrap();
    let telemetry = PerformanceRecorder::default();
    let group = client
        .create_group_with_options_and_telemetry("retry", &[], Default::default(), &telemetry)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
        .group_id;
    client
        .create_group_with_options_and_telemetry(
            "pending route",
            &[],
            Default::default(),
            &telemetry,
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![
            GroupEvent::LocalGroupCopyTerminated {
                group_id: group.clone(),
                voluntary: false,
            },
            GroupEvent::LocalGroupCopyRestored {
                group_id: group.clone(),
            },
            rename(&group, &account.account_id_hex, 0x76),
        ],
        ..Default::default()
    };
    relay.block_next_subscribe();
    {
        let observe = client.observe_drained_session_events(&effects);
        tokio::pin!(observe);
        tokio::select! {
            result = &mut observe => panic!("checkpoint should block: {result:?}"),
            _ = relay.wait_for_blocked_subscribe() => {},
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("checkpoint never reached subscription"),
        }
        // Drop the future exactly as a maintenance timeout does.
    }
    assert_eq!(client.pending_applied_effects.len(), 1);
    assert!(
        client.pending_applied_effects[0]
            .progress
            .events
            .iter()
            .all(|event| event.completed)
    );
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER reject_repeated_cleanup BEFORE UPDATE OF self_membership ON account_groups WHEN NEW.self_membership = 'removed' BEGIN SELECT RAISE(FAIL, 'cleanup repeated'); END;").unwrap();
    let summary = client
        .observe_drained_session_events(&Default::default())
        .await
        .unwrap();
    assert!(client.pending_applied_effects.is_empty());
    assert_eq!(summary.projection_updates.iter().flat_map(|update| &update.timeline_changes).filter(|change| matches!(change, crate::TimelineMessageChange::Upsert { message, .. } if message.kind == 1210)).count(), 1);
    assert!(
        client
            .take_pending_applied_sync_summary()
            .projection_updates
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_commit_keeps_output() {
    #[derive(Clone, Copy, Debug)]
    enum Observer {
        Command,
        Maintenance,
        Manual,
        Scheduled,
    }

    for observer in [
        Observer::Command,
        Observer::Maintenance,
        Observer::Manual,
        Observer::Scheduled,
    ] {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        let telemetry = PerformanceRecorder::default();
        let group = client
            .create_group_with_options_and_telemetry(
                "before rename",
                &[],
                Default::default(),
                &telemetry,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
            .group_id;
        client
            .create_group_with_options_and_telemetry(
                "pending route",
                &[],
                Default::default(),
                &telemetry,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        client.take_pending_applied_sync_summary();
        client.take_pending_projection_updates();
        let mut effects = client
            .runtime
            .send(cgka_traits::engine::SendIntent::UpdateGroupData {
                group_id: group.clone(),
                name: Some("committed rename".into()),
                description: None,
            })
            .await
            .unwrap();
        assert!(effects.failures.is_empty());
        assert!(!effects.reports.is_empty());
        assert_eq!(
            client.runtime.group_record(&group).unwrap().name,
            "committed rename"
        );
        // The existing native-decision fixture forces the post-commit route
        // refresh while the engine's final canonical copy remains live.
        effects.events.splice(
            0..0,
            [
                GroupEvent::LocalGroupCopyTerminated {
                    group_id: group.clone(),
                    voluntary: false,
                },
                GroupEvent::LocalGroupCopyRestored {
                    group_id: group.clone(),
                },
            ],
        );
        let published = relay.published_event_ids();
        relay.block_next_subscribe();
        {
            let observe = async {
                match observer {
                    Observer::Command => {
                        client
                            .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                            .await
                    }
                    Observer::Maintenance => client
                        .finish_maintenance_effects(&effects)
                        .await
                        .map(|_| ()),
                    Observer::Manual => client
                        .observe_convergence_retry_effects(&group, &effects)
                        .await
                        .map(|_| ()),
                    Observer::Scheduled => client
                        .finish_scheduled_convergence_effects(&group, &effects)
                        .await
                        .map(|_| ()),
                }
            };
            tokio::pin!(observe);
            tokio::select! {
                result = &mut observe => panic!("{observer:?} returned before subscription blocked: {result:?}"),
                _ = relay.wait_for_blocked_subscribe() => {},
                _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("{observer:?} never reached subscription"),
            }
        }
        let mut repaired = client
            .observe_drained_session_events(&Default::default())
            .await
            .unwrap();
        repaired
            .projection_updates
            .extend(client.take_pending_projection_updates());
        let rows = timeline(&app, &group);
        let mut activity = rows
            .messages
            .iter()
            .filter(|row| row.kind == MARMOT_APP_EVENT_KIND_GROUP_SYSTEM);
        let row = activity
            .next()
            .expect("committed rename missing from timeline");
        assert!(activity.next().is_none(), "{observer:?}");
        assert_eq!(
            row.group_system.as_ref().unwrap().system_type,
            GROUP_SYSTEM_TYPE_GROUP_RENAMED
        );
        let mut notified = repaired
            .projection_updates
            .iter()
            .flat_map(|update| &update.timeline_changes)
            .filter_map(|change| match change {
                crate::TimelineMessageChange::Upsert { message, .. }
                    if message.kind == MARMOT_APP_EVENT_KIND_GROUP_SYSTEM =>
                {
                    Some(&message.message_id_hex)
                }
                _ => None,
            });
        assert_eq!(notified.next(), Some(&row.message_id_hex), "{observer:?}");
        assert!(notified.next().is_none(), "{observer:?}");
        assert_eq!(
            relay.published_event_ids(),
            published,
            "projection retry must not republish the MLS commit"
        );
        let next = client
            .observe_drained_session_events(&Default::default())
            .await
            .unwrap();
        assert!(next.projection_updates.iter().flat_map(|update| &update.timeline_changes)
            .all(|change| !matches!(change, crate::TimelineMessageChange::Upsert { message, .. } if message.kind == MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)), "{observer:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_sync_failure_transfers_the_committed_prefix_once() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch(&format!("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 AND NEW.origin_commit_id = '{}' BEGIN SELECT RAISE(FAIL, 'injected activity'); END;", "77".repeat(32))).unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![
            rename(&group, &account.account_id_hex, 0x76),
            rename(&group, &account.account_id_hex, 0x77),
        ],
        ..Default::default()
    };
    assert!(
        client
            .observe_drained_session_events(&effects)
            .await
            .is_err()
    );
    let failure = client.sync_with_partial_progress().await.unwrap_err();
    assert_eq!(failure.partial_summary.projection_updates.len(), 1);
    assert!(
        client
            .take_pending_applied_sync_summary()
            .projection_updates
            .is_empty()
    );
    connection
        .execute_batch("DROP TRIGGER fail_activity")
        .unwrap();
    let repaired = client.sync().await.unwrap();
    assert_eq!(repaired.projection_updates.len(), 1);
    assert_ne!(
        repaired.projection_updates[0],
        failure.partial_summary.projection_updates[0]
    );
    assert!(client.sync().await.unwrap().projection_updates.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_cleanup_retries_conversion_without_sweeping_new_sends() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    relay.fail_publishes_as_unavailable();
    client
        .send(&group, b"purged before restoration")
        .await
        .unwrap();
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_cleanup_conversion BEFORE INSERT ON chat_list_rows WHEN EXISTS (SELECT 1 FROM app_events WHERE direction = 'sent' AND invalidated = 1) BEGIN SELECT RAISE(FAIL, 'injected cleanup conversion'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![
            GroupEvent::LocalGroupCopyTerminated {
                group_id: group.clone(),
                voluntary: false,
            },
            GroupEvent::LocalGroupCopyRestored {
                group_id: group.clone(),
            },
        ],
        ..Default::default()
    };
    let error = client
        .observe_drained_session_events(&effects)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("injected cleanup conversion"));
    assert!(
        timeline(&app, &group).messages[0]
            .invalidation_status
            .is_some()
    );
    connection
        .execute_batch("DROP TRIGGER fail_cleanup_conversion")
        .unwrap();
    let sent = client
        .send(&group, b"accepted after native restoration")
        .await
        .unwrap();
    assert_eq!(
        sent.accept_disposition,
        cgka_traits::SendAcceptDisposition::CompletionUnknown
    );
    // Every send drains older projection debt, even when its own publication
    // produced no native events. The repaired notification remains buffered.
    assert!(client.pending_applied_effects.is_empty());
    let summary = client
        .observe_drained_session_events(&Default::default())
        .await
        .unwrap();
    let stored = timeline(&app, &group);
    let old = stored
        .messages
        .iter()
        .find(|message| message.plaintext == "purged before restoration")
        .unwrap();
    let new = stored
        .messages
        .iter()
        .find(|message| message.plaintext == "accepted after native restoration")
        .unwrap();
    assert!(old.invalidation_status.is_some());
    assert!(new.invalidation_status.is_none());
    assert!(summary.projection_updates.iter().flat_map(|update| &update.timeline_changes).any(|change| matches!(change, crate::TimelineMessageChange::Upsert { message, .. } if message.message_id_hex == old.message_id_hex && message.invalidation_status.is_some())), "the original cleanup notification must survive conversion failure");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_public_waits_keeps_repaired_notifications() {
    for next_event in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        let telemetry = PerformanceRecorder::default();
        let group = client
            .create_group_with_options_and_telemetry("retry", &[], Default::default(), &telemetry)
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
            .group_id;
        client
            .create_group_with_options_and_telemetry(
                "pending route",
                &[],
                Default::default(),
                &telemetry,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let connection =
            super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
        connection.execute_batch("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected activity'); END;").unwrap();
        let mut events = vec![];
        if next_event {
            events.extend([
                GroupEvent::LocalGroupCopyTerminated {
                    group_id: group.clone(),
                    voluntary: false,
                },
                GroupEvent::LocalGroupCopyRestored {
                    group_id: group.clone(),
                },
            ]);
        }
        events.push(rename(&group, &account.account_id_hex, 0x76));
        let effects = marmot_session::AccountDeviceEffects {
            events,
            ..Default::default()
        };
        assert!(
            client
                .observe_account_device_effects(
                    &effects,
                    &mut SyncSummary::default(),
                    "source",
                    123
                )
                .await
                .is_err()
        );
        connection
            .execute_batch("DROP TRIGGER fail_activity")
            .unwrap();
        if next_event {
            relay.block_next_subscribe();
            let observe = client.next_event();
            tokio::pin!(observe);
            tokio::select! {
                result = &mut observe => panic!("subscription should block: {result:?}"),
                _ = relay.wait_for_blocked_subscribe() => {},
                _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("subscription never started"),
            }
        } else {
            assert!(
                tokio::time::timeout(Duration::from_millis(20), client.sync_sdk_relay(None))
                    .await
                    .is_err()
            );
        }
        assert!(
            client.pending_applied_effects.is_empty(),
            "cancellation happened after repair"
        );
        let summary = if next_event {
            client.next_event().await.unwrap()
        } else {
            client.sync_sdk_relay(None).await.unwrap()
        };
        assert_eq!(summary.projection_updates.iter().flat_map(|update| &update.timeline_changes).filter(|change| matches!(change, crate::TimelineMessageChange::Upsert { message, .. } if message.kind == 1210)).count(), 1);
        assert!(
            client
                .take_pending_applied_sync_summary()
                .projection_updates
                .is_empty()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_message_projection_does_not_duplicate_its_deferred_summary() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let payload = cgka_traits::app_event::MarmotAppEvent::new(
        account.account_id_hex.clone(),
        unix_now_seconds(),
        9,
        vec![],
        "one deferred message",
    )
    .encode()
    .unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![GroupEvent::MessageReceived {
            authority: None,
            group_id: group.clone(),
            message_id: cgka_traits::MessageId::new(vec![0x81; 32]),
            sender: cgka_traits::MemberId::new(hex::decode(account.account_id_hex).unwrap()),
            sender_leaf_index: None,
            sender_signature_key: None,
            epoch: client.runtime.group_record(&group).unwrap().epoch,
            payload,
            retention: None,
            encrypted_media_secret: None,
        }],
        ..Default::default()
    };
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_message BEFORE INSERT ON app_events WHEN NEW.kind = 9 BEGIN SELECT RAISE(FAIL, 'injected message projection'); END;").unwrap();
    let mut failed = SyncSummary::default();
    assert!(
        client
            .observe_account_device_effects(&effects, &mut failed, "source", 123)
            .await
            .is_err()
    );
    assert!(failed.messages.is_empty());
    connection
        .execute_batch("DROP TRIGGER fail_message")
        .unwrap();
    let summary = client.next_event().await.unwrap();
    assert_eq!(summary.messages.len(), 1);
    assert_eq!(summary.messages[0].plaintext, "one deferred message");
    assert_eq!(timeline(&app, &group).messages.len(), 1);
    assert!(
        client.pending_application_event_acks.is_empty(),
        "direct next_event checkpoints the repaired acknowledgement"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_local_delete_discards_retry_that_crossed_the_old_frontier() {
    for drained in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app =
            MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("deleted retry", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        client.delete_group_local(&group).await.unwrap();
        let payload = cgka_traits::app_event::MarmotAppEvent::new(
            &account.account_id_hex,
            unix_now_seconds(),
            9,
            vec![],
            "new after first delete",
        )
        .encode()
        .unwrap();
        let sent = client
            .runtime
            .send(cgka_traits::engine::SendIntent::AppMessage {
                group_id: group.clone(),
                payload: payload.clone(),
                expected_epoch: None,
                only_to_members: None,
            })
            .await
            .unwrap();
        let effects = marmot_session::AccountDeviceEffects {
            events: vec![GroupEvent::MessageReceived {
                authority: None,
                group_id: group.clone(),
                message_id: sent.reports[0].message_id.clone(),
                sender: cgka_traits::MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
                sender_leaf_index: None,
                sender_signature_key: None,
                epoch: client.runtime.group_record(&group).unwrap().epoch,
                payload,
                retention: None,
                encrypted_media_secret: None,
            }],
            ..Default::default()
        };
        let connection =
            super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
        connection.execute_batch("CREATE TRIGGER fail_new_chat BEFORE INSERT ON app_events WHEN NEW.kind = 9 BEGIN SELECT RAISE(FAIL, 'injected new chat'); END;").unwrap();
        let failed = if drained {
            client
                .observe_drained_session_events(&effects)
                .await
                .map(|_| ())
        } else {
            client
                .observe_account_device_effects(
                    &effects,
                    &mut SyncSummary::default(),
                    "source",
                    unix_now_seconds(),
                )
                .await
                .map(|_| ())
        };
        assert!(failed.is_err());
        assert_eq!(client.pending_applied_effects.len(), 1);
        assert_eq!(
            client.pending_applied_effects[0].progress.events[0].crosses_frontier,
            Some(true)
        );
        assert!(client.delete_group_local(&group).await.unwrap());
        connection
            .execute_batch("DROP TRIGGER fail_new_chat")
            .unwrap();
        let summary = client
            .observe_drained_session_events(&Default::default())
            .await
            .unwrap();
        assert!(summary.messages.is_empty());
        assert!(
            summary
                .projection_updates
                .iter()
                .all(|update| update.group_id_hex != hex::encode(group.as_slice()))
        );
        assert!(timeline(&app, &group).messages.is_empty());
        assert!(
            app.account_storage("alice")
                .unwrap()
                .app_storage()
                .local_group_deletion_frontier(&hex::encode(group.as_slice()))
                .unwrap()
                .is_some()
        );
        // Durable outbox replay is classified against the newer marker too.
        let replayed = client
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
        assert!(replayed.messages.is_empty());
        assert!(timeline(&app, &group).messages.is_empty());
    }
}

/// A fresh winner may describe the same activity as a withdrawn sibling commit.
/// Its adoption and revival must be atomic, and stale loser replay is harmless.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identical_fork_activity_adopts_canonical_origin_atomically() {
    use cgka_traits::{MessageRecord, MessageState, MessageStorage};
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("fork", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let loser = rename(&group, &account.account_id_hex, 0x76);
    let mut winner = loser.clone();
    if let GroupEvent::GroupStateChanged {
        origin_commit_id, ..
    } = &mut winner
    {
        *origin_commit_id = Some(cgka_traits::MessageId::new(vec![0x77; 32]));
    }
    let storage = app.account_storage("alice").unwrap();
    client.project_group_system_rows(std::slice::from_ref(&loser), 10);
    let original_id = timeline(&app, &group).messages[0].message_id_hex.clone();
    app.invalidate_timeline_origin_commit("alice", &"76".repeat(32), "SupersededByBranchSelection")
        .unwrap();
    for (tag, state) in [
        (0x76, MessageState::ConvergenceDeferred),
        (0x77, MessageState::Processed),
    ] {
        storage
            .put_message(&MessageRecord {
                id: cgka_traits::MessageId::new(vec![tag; 32]),
                group_id: group.clone(),
                epoch: cgka_traits::EpochId(0),
                state,
                payload: vec![],
                deferred_peel: None,
            })
            .unwrap();
    }
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_revival BEFORE UPDATE OF invalidated ON app_events WHEN OLD.invalidated = 1 AND NEW.invalidated = 0 BEGIN SELECT RAISE(FAIL, 'injected revival'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![winner],
        ..Default::default()
    };
    assert!(
        client
            .observe_drained_session_events(&effects)
            .await
            .is_err()
    );
    let origin: String = connection
        .query_row(
            "SELECT origin_commit_id FROM app_events WHERE message_id_hex = ?1",
            [&original_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        origin,
        "76".repeat(32),
        "failed revival must roll back origin adoption"
    );
    assert!(
        timeline(&app, &group).messages[0]
            .invalidation_status
            .is_some()
    );
    connection
        .execute_batch("DROP TRIGGER fail_revival")
        .unwrap();
    client
        .observe_drained_session_events(&Default::default())
        .await
        .unwrap();
    let current = timeline(&app, &group);
    assert_eq!(current.messages.len(), 1);
    assert_eq!(current.messages[0].message_id_hex, original_id);
    assert!(current.messages[0].invalidation_status.is_none());
    assert!(client.project_group_system_rows(&[loser], 20).is_empty());
    let origin: String = connection
        .query_row(
            "SELECT origin_commit_id FROM app_events WHERE message_id_hex = ?1",
            [&original_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(origin, "77".repeat(32));
    assert!(
        app.invalidate_timeline_origin_commit(
            "alice",
            &"76".repeat(32),
            "SupersededByBranchSelection"
        )
        .unwrap()
        .is_none()
    );
    assert!(
        timeline(&app, &group).messages[0]
            .invalidation_status
            .is_none()
    );
}

/// Metadata-only failures are queued too; conversion failure must not lose a
/// committed invalidation or repeat a previously returned prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eventless_failed_messages_retry_committed_conversion_and_prefix_once() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("metadata retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let mut failed_app_messages = Vec::new();
    for (index, content) in ["first", "second"].iter().enumerate() {
        let event = cgka_traits::app_event::MarmotAppEvent::new(
            &account.account_id_hex,
            10,
            9,
            vec![],
            *content,
        );
        client
            .record_send_intent_projection(&group, &account.account_id_hex, &event)
            .unwrap();
        failed_app_messages.push(marmot_session::FailedApplicationMessage {
            group_id: group.clone(),
            app_event_id: event.id,
            message_id: cgka_traits::MessageId::new(vec![index as u8; 32]),
            reason: "test publish failure".into(),
        });
    }
    let second = failed_app_messages[1].app_event_id.clone();
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch(&format!("CREATE TRIGGER fail_metadata_conversion BEFORE INSERT ON chat_list_rows WHEN EXISTS (SELECT 1 FROM app_events WHERE message_id_hex = '{second}' AND invalidated = 1) BEGIN SELECT RAISE(FAIL, 'injected metadata conversion'); END;")).unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        failed_app_messages,
        ..Default::default()
    };
    assert!(
        client
            .observe_drained_session_events(&effects)
            .await
            .is_err()
    );
    assert!(
        timeline(&app, &group)
            .messages
            .iter()
            .all(|row| row.invalidation_status.is_some())
    );
    assert_eq!(client.pending_applied_effects.len(), 1);
    assert_eq!(client.pending_applied_effects[0].failed_message_cursor, 1);
    assert!(
        client.pending_applied_effects[0]
            .failed_message_update
            .is_some()
    );
    let first = client.take_pending_applied_sync_summary();
    assert_eq!(first.projection_updates.len(), 1);
    connection
        .execute_batch("DROP TRIGGER fail_metadata_conversion")
        .unwrap();
    let repaired = client
        .observe_drained_session_events(&Default::default())
        .await
        .unwrap();
    assert_eq!(repaired.projection_updates.len(), 1);
    assert!(client.pending_applied_effects.is_empty());
    assert!(
        client
            .observe_drained_session_events(&Default::default())
            .await
            .unwrap()
            .projection_updates
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn never_projected_terminal_group_does_not_stall_live_effects() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let terminal = client
        .create_group("terminal", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let healthy = client
        .create_group("healthy", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    crate::tests::make_group_terminal(&client, &terminal, true);
    // Model terminal MLS apply completing before the first app projection.
    let terminal_hex = hex::encode(terminal.as_slice());
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection
        .execute(
            "DELETE FROM account_groups WHERE group_id_hex = ?1",
            [&terminal_hex],
        )
        .unwrap();
    client
        .state
        .groups
        .retain(|group| group.group_id_hex != terminal_hex);
    assert!(app.group("alice", &terminal_hex).unwrap().is_none());
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![
            GroupEvent::GroupJoined {
                group_id: terminal.clone(),
                via_welcome: cgka_traits::MessageId::new(vec![0x75; 32]),
                welcomer: None,
                explicitly_confirmed: true,
                forwarded: Default::default(),
            },
            GroupEvent::GroupStateChanged {
                group_id: terminal,
                epoch: cgka_traits::EpochId(1),
                actor: Some(client.runtime.session().self_id()),
                change: GroupStateChange::GroupDisbanded,
                origin_commit_id: None,
            },
            rename(&healthy, &account.account_id_hex, 0x76),
        ],
        ..Default::default()
    };
    let mut summary = SyncSummary::default();
    client
        .observe_account_device_effects(&effects, &mut summary, "batch", 10)
        .await
        .unwrap();
    assert!(client.pending_applied_effects.is_empty());
    assert_eq!(timeline(&app, &healthy).messages.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_bookkeeping_failure_retains_native_effects() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("bookkeeping", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![rename(&group, &account.account_id_hex, 0x76)],
        ..Default::default()
    };
    client
        .history_recovery
        .test_state()
        .released_backfill_reload_pending = true;
    client.fail_next_released_backfill_reload = true;
    assert!(
        client
            .observe_drained_session_events(&effects)
            .await
            .is_err()
    );
    assert!(timeline(&app, &group).messages.is_empty());
    assert_eq!(client.pending_applied_effects.len(), 1);
    let repaired = client
        .observe_drained_session_events(&Default::default())
        .await
        .unwrap();
    assert_eq!(repaired.projection_updates.len(), 1);
    assert_eq!(timeline(&app, &group).messages.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_own_group_command_retains_failed_activity_without_republishing() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("own activity", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_own_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected own activity'); END;").unwrap();
    let result = client
        .update_group_profile(&group, Some("retained own rename"), None)
        .await
        .unwrap();
    assert_eq!(
        result.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    assert!(timeline(&app, &group).messages.is_empty());
    assert!(client.has_pending_effect_projections());
    let published = relay.published_event_ids().len();
    connection
        .execute_batch("DROP TRIGGER fail_own_activity")
        .unwrap();
    let repaired = client
        .observe_drained_session_events(&Default::default())
        .await
        .unwrap();
    assert_eq!(repaired.projection_updates.len(), 1);
    assert_eq!(timeline(&app, &group).messages.len(), 1);
    assert_eq!(relay.published_event_ids().len(), published);
}

/// A committed rename remains an activity even when the command's later local
/// profile refresh fails. Its canonical event will not be emitted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_own_activity_survives_later_local_refresh_failure() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("before refresh", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    client.take_pending_projection_updates();
    client.take_pending_applied_sync_summary();
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_own_refresh BEFORE INSERT ON account_groups WHEN NEW.profile_name = 'committed rename' BEGIN SELECT RAISE(FAIL, 'injected local refresh'); END;").unwrap();
    assert!(
        client
            .update_group_profile(&group, Some("committed rename"), None)
            .await
            .is_err()
    );
    assert_eq!(timeline(&app, &group).messages.len(), 1);
    let published = relay.published_event_ids().len();
    connection
        .execute_batch("DROP TRIGGER fail_own_refresh")
        .unwrap();
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    let mut repaired = client
        .observe_drained_session_events(&Default::default())
        .await
        .unwrap();
    repaired
        .projection_updates
        .extend(client.take_pending_projection_updates());
    assert_eq!(repaired.projection_updates.iter().flat_map(|update| &update.timeline_changes)
        .filter(|change| matches!(change, crate::TimelineMessageChange::Upsert { message, .. } if message.kind == MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)).count(), 1);
    assert_eq!(timeline(&app, &group).messages.len(), 1);
    assert_eq!(relay.published_event_ids().len(), published);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_source_finalization_rolls_back_when_revival_conversion_fails() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("source atomicity", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let event = cgka_traits::app_event::MarmotAppEvent::new(
        &account.account_id_hex,
        unix_now_seconds(),
        9,
        vec![],
        "revived send",
    );
    client
        .record_send_intent_projection(&group, &account.account_id_hex, &event)
        .unwrap();
    app.invalidate_timeline_app_event(
        "alice",
        &hex::encode(group.as_slice()),
        &event.id,
        crate::LOCAL_PUBLISH_FAILED_REASON,
    )
    .unwrap();
    let effects = client
        .runtime
        .send(cgka_traits::engine::SendIntent::AppMessage {
            group_id: group.clone(),
            payload: event.encode().unwrap(),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    assert_eq!(effects.published_app_messages.len(), 1);
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_source_revival BEFORE INSERT ON chat_list_rows WHEN EXISTS (SELECT 1 FROM app_events WHERE invalidated = 0 AND source_message_id_hex IS NOT NULL) BEGIN SELECT RAISE(FAIL, 'injected source revival'); END;").unwrap();
    assert!(
        client
            .finalize_published_app_message_source_retention(&effects)
            .unwrap()
            .is_empty()
    );
    let failed = timeline(&app, &group).messages.remove(0);
    assert!(failed.source_message_id_hex.is_none());
    assert!(failed.invalidation_status.is_some());
    connection
        .execute_batch("DROP TRIGGER fail_source_revival")
        .unwrap();
    assert!(
        !client
            .finalize_published_app_message_source_retention(&effects)
            .unwrap()
            .is_empty()
    );
    let repaired = timeline(&app, &group).messages.remove(0);
    assert!(repaired.source_message_id_hex.is_some());
    assert!(repaired.invalidation_status.is_none());
}

/// A resumed accepted send owes its recipient wake after revival and checkpoint,
/// including when either step has to finish on a later worker pass. It wakes
/// members exactly when the same send would have: never for the agent's
/// remarks, and for an agent item or a new version of one only while it needs
/// a person.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resumed_publication_wakes_after_revival_and_checkpoint() {
    use cgka_traits::MARMOT_APP_EVENT_KIND_POLL;
    use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_AGENT_ITEM;
    let item_tags = |state: &str| {
        [
            ["v", "2"],
            ["state", state],
            ["title", "Allow?"],
            ["harness", "codex"],
            ["item_id", "i"],
            ["seq", "3"],
            ["fields", r#"{"type":"approval"}"#],
        ]
        .map(|tag| tag.map(str::to_owned).to_vec())
        .to_vec()
    };
    for case in [
        "chat",
        "poll",
        "thread",
        "commentary",
        "waiting_item",
        "settled_item",
        "waiting_item_edit",
    ] {
        let (kind, wakes) = match case {
            "chat" | "commentary" => (MARMOT_APP_EVENT_KIND_CHAT, case == "chat"),
            "poll" => (MARMOT_APP_EVENT_KIND_POLL, true),
            "thread" => (cgka_traits::NIP22_COMMENT_KIND, true),
            "waiting_item_edit" => (MARMOT_APP_EVENT_KIND_EDIT, true),
            _ => (MARMOT_APP_EVENT_KIND_AGENT_ITEM, case == "waiting_item"),
        };
        for fault in [
            "none",
            "checkpoint",
            "revival",
            "withdrawn",
            "forgotten",
            "terminal",
            "acknowledgement",
            "direct_acknowledgement",
            "incomplete_fanout",
        ] {
            if matches!(fault, "acknowledgement" | "direct_acknowledgement")
                && !cfg!(feature = "test-policy-overrides")
            {
                continue;
            }
            if fault == "direct_acknowledgement" && case != "chat" {
                continue;
            }
            // Every other case shares the chat wake path past its first check.
            if !matches!(case, "chat" | "poll") && fault != "none" {
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            let home = AccountHome::open(dir.path());
            let alice = home.create_account("alice").unwrap();
            let bob = home.create_account("bob").unwrap();
            let relay = Arc::new(ScriptedPushRelayClient::default());
            // Classical pin: the wake goes to a push v1 token; a `0x0020`
            // group is push-v2-only (#4236).
            let app = crate::tests::push_v1_app(dir.path()).with_test_relay_client(relay.clone());
            crate::tests::remember_test_member_inbox(
                &app,
                &bob.account_id_hex,
                "wss://relay.example",
            );
            let mut bob_client = app.client("bob").await.unwrap();
            bob_client.sync().await.unwrap();
            let mut client = app.client("alice").await.unwrap();
            let group = client
                .create_group("resumed push", &[&bob.account_id_hex])
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members");
            let group_hex = hex::encode(group.as_slice());
            app.upsert_group_push_token(
                "alice",
                &crate::notifications::GroupPushTokenRecord {
                    group_id_hex: group_hex.clone(),
                    member_id_hex: bob.account_id_hex.clone(),
                    leaf_index: 1,
                    platform: crate::notifications::PushPlatform::Apns,
                    token_fingerprint: "resumed-peer".into(),
                    server_pubkey_hex: bob.account_id_hex,
                    relay_hint: Some("wss://relay.example".into()),
                    encrypted_token: vec![1; crate::notifications::PUSH_ENCRYPTED_TOKEN_LEN],
                    owner_ts: 1,
                    owner_sig: String::new(),
                    updated_at_ms: 1,
                },
            )
            .unwrap();
            if fault == "direct_acknowledgement" {
                client.fail_next_published_app_message_acknowledgement = true;
                let before = relay.published_event_ids().len();
                client.send(&group, b"direct wake ownership").await.unwrap();
                assert_eq!(relay.published_event_ids().len(), before + 2);
                assert_eq!(client.pending_resumed_message_notifications.len(), 1);
                assert!(!client.has_pending_runtime_group_subscription_refresh());
                client
                    .advance_convergence_after_runtime_sync(&group)
                    .await
                    .unwrap();
                assert_eq!(
                    relay.published_event_ids().len(),
                    before + 2,
                    "direct-send cleanup must not duplicate its wake"
                );
                assert!(client.pending_resumed_message_notifications.is_empty());
                continue;
            }
            let now = unix_now_seconds();
            let tags = if kind == MARMOT_APP_EVENT_KIND_POLL {
                cgka_traits::poll_tags(
                    now,
                    "Lunch?",
                    &["Yes".into(), "No".into()],
                    cgka_traits::PollType::SingleChoice,
                    None,
                )
                .unwrap()
            } else if kind == cgka_traits::NIP22_COMMENT_KIND {
                vec![
                    vec!["e".into(), "aa".repeat(32)],
                    vec!["k".into(), "9".into()],
                ]
            } else if case == "commentary" {
                vec![vec!["phase".into(), "commentary".into()]]
            } else if case == "waiting_item_edit" {
                let mut tags = vec![vec!["e".into(), "aa".repeat(32)]];
                tags.extend(item_tags("waiting"));
                tags
            } else if kind == MARMOT_APP_EVENT_KIND_AGENT_ITEM {
                item_tags(if wakes { "waiting" } else { "done" })
            } else {
                vec![]
            };
            let event = cgka_traits::app_event::MarmotAppEvent::new(
                &alice.account_id_hex,
                now,
                kind,
                tags,
                "Lunch?",
            );
            client
                .record_send_intent_projection(&group, &alice.account_id_hex, &event)
                .unwrap();
            app.invalidate_timeline_app_event(
                "alice",
                &group_hex,
                &event.id,
                crate::LOCAL_PUBLISH_FAILED_REASON,
            )
            .unwrap();
            let effects = client
                .runtime
                .send(cgka_traits::engine::SendIntent::AppMessage {
                    group_id: group.clone(),
                    payload: event.encode().unwrap(),
                    expected_epoch: None,
                    only_to_members: None,
                })
                .await
                .unwrap();
            assert_eq!(effects.published_app_messages.len(), 1);
            if fault == "incomplete_fanout" {
                let original = client
                    .runtime
                    .session()
                    .outbound_fanouts_for_group(&group)
                    .unwrap()
                    .remove(0);
                let mut request = original.request().clone();
                let cgka_traits::TransportPublishTarget::Group { endpoints, .. } =
                    &mut request.target
                else {
                    panic!("group send")
                };
                endpoints.push(cgka_traits::TransportEndpoint(
                    "wss://second.example".into(),
                ));
                let mut partial = cgka_traits::OutboundFanout::stage(
                    request,
                    None,
                    Some(group.clone()),
                    original.created_at_ms(),
                )
                .unwrap();
                partial
                    .set_application_message(original.application_message().unwrap().clone())
                    .unwrap();
                partial
                    .record_published_message_id(
                        effects.published_app_messages[0].message_id.clone(),
                    )
                    .unwrap();
                partial.mark_target_accepted(0).unwrap();
                client
                    .runtime
                    .session()
                    .delete_outbound_fanout(original.message_id())
                    .unwrap();
                client
                    .runtime
                    .session()
                    .put_outbound_fanout(&partial)
                    .unwrap();
            }
            let before = relay.published_event_ids().len();
            let connection =
                super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
            match fault {
                "terminal" => crate::tests::make_group_terminal(&client, &group, false),
                "acknowledgement" => client.fail_next_published_app_message_acknowledgement = true,
                "checkpoint" | "forgotten" => connection.execute_batch("CREATE TRIGGER fail_resumed_checkpoint BEFORE INSERT ON account_groups BEGIN SELECT RAISE(FAIL, 'injected checkpoint'); END;").unwrap(),
                "revival" => connection.execute_batch("CREATE TRIGGER fail_resumed_revival BEFORE INSERT ON chat_list_rows WHEN EXISTS (SELECT 1 FROM app_events WHERE invalidated = 0 AND source_message_id_hex IS NOT NULL) BEGIN SELECT RAISE(FAIL, 'injected revival'); END;").unwrap(),
                "withdrawn" => { app.invalidate_timeline_app_event("alice", &group_hex, &event.id, "fork_loser").unwrap(); },
                _ => {}
            }
            if matches!(fault, "checkpoint" | "forgotten") {
                client
                    .pending_group_projection_updates
                    .insert(group_hex.clone());
            }
            let observed = client
                .observe_scheduled_convergence_effects(&group, &effects)
                .await;
            match fault {
                "checkpoint" | "forgotten" => {
                    assert!(observed.is_err());
                    assert_eq!(relay.published_event_ids().len(), before);
                    assert!(client.has_pending_runtime_group_subscription_refresh());
                    connection
                        .execute_batch("DROP TRIGGER fail_resumed_checkpoint")
                        .unwrap();
                    if fault == "forgotten" {
                        client.forget_pending_effect_projections(&group);
                    }
                    client
                        .retry_pending_runtime_group_subscription_refresh()
                        .await
                        .unwrap();
                }
                "revival" => {
                    observed.unwrap();
                    assert_eq!(relay.published_event_ids().len(), before);
                    assert_eq!(client.pending_resumed_message_notifications.len(), 1);
                    connection
                        .execute_batch("DROP TRIGGER fail_resumed_revival")
                        .unwrap();
                    // This is the actual scheduled retry of the durable accepted
                    // fanout; it must not publish the application bytes again.
                    client
                        .advance_convergence_after_runtime_sync(&group)
                        .await
                        .unwrap();
                }
                _ => {
                    observed.unwrap();
                }
            }
            let expected = before
                + usize::from(wakes && !matches!(fault, "withdrawn" | "forgotten" | "terminal"));
            assert_eq!(
                relay.published_event_ids().len(),
                expected,
                "case={case} fault={fault}"
            );
            if fault == "incomplete_fanout" {
                assert_eq!(client.pending_resumed_message_notifications.len(), 1);
                assert!(!client.has_pending_runtime_group_subscription_refresh());
                client
                    .observe_scheduled_convergence_effects(&group, &effects)
                    .await
                    .unwrap();
                assert_eq!(
                    relay.published_event_ids().len(),
                    expected,
                    "incomplete fanout metadata must not duplicate its wake"
                );
                let mut partial = client
                    .runtime
                    .session()
                    .outbound_fanouts_for_group(&group)
                    .unwrap()
                    .remove(0);
                partial.mark_attempt_started(1).unwrap();
                client
                    .runtime
                    .session()
                    .put_outbound_fanout(&partial)
                    .unwrap();
                partial.mark_target_accepted(1).unwrap();
                client
                    .runtime
                    .session()
                    .put_outbound_fanout(&partial)
                    .unwrap();
            }
            if matches!(fault, "acknowledgement" | "incomplete_fanout") {
                assert_eq!(client.pending_resumed_message_notifications.len(), 1);
                client
                    .advance_convergence_after_runtime_sync(&group)
                    .await
                    .unwrap();
                assert_eq!(
                    relay.published_event_ids().len(),
                    expected,
                    "acknowledgement replay must not duplicate a wake"
                );
            }
            assert!(
                client.pending_resumed_message_notifications.is_empty(),
                "case={case} fault={fault}"
            );
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap();
            assert_eq!(
                relay.published_event_ids().len(),
                expected,
                "retry must not duplicate a wake"
            );
        }
    }
}

/// mdk#2318: a hydration-quarantined group's events must not hold the account's
/// retained projection queue. Covers both entries that used to retain them
/// (a locally deleted group, and a healthy send before the first drain),
/// repeated retries, a restart, and recovery that keeps the delete intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quarantined_group_events_do_not_retain_account_projection() {
    use cgka_traits::storage::MessageStorage;

    for (locally_deleted, outgoing_first) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let case = format!("locally_deleted={locally_deleted} outgoing_first={outgoing_first}");
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        let mut client = app.client("alice").await.unwrap();
        let broken = client
            .create_group("quarantined", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let healthy = client
            .create_group("healthy", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        if locally_deleted {
            assert!(client.delete_group_local(&broken).await.unwrap());
        }
        drop(client);

        // Two ambiguous apply snapshots make hydration fail with the
        // production reason without touching the group's stored state.
        let storage = app.account_storage("alice").unwrap();
        storage
            .create_group_snapshot(&broken, "openmls-apply-incident-a")
            .unwrap();
        storage
            .create_group_snapshot(&broken, "openmls-apply-incident-b")
            .unwrap();

        // Open twice: the second open is a restart that re-quarantines.
        for _restart in 0..2 {
            let mut client = app.client("alice").await.unwrap();
            assert_eq!(client.quarantined_groups().len(), 1, "{case}");
            assert_eq!(
                client.quarantined_groups()[0].reason,
                crate::AppGroupHydrationQuarantineReason::GroupRecordLoadFailed
            );
            if outgoing_first {
                let before = relay.published_event_ids().len();
                client
                    .send(&healthy, b"healthy outgoing before drain")
                    .await
                    .unwrap();
                assert!(relay.published_event_ids().len() > before, "{case}");
            }
            client.drain_pending_session_events().await.unwrap();
            assert!(!client.has_pending_effect_projections(), "{case}");
            assert!(
                client
                    .routing
                    .snapshot()
                    .group_routes
                    .iter()
                    .any(|route| route.group_id == broken),
                "{case}: a quarantined group keeps its route"
            );
            for _ in 0..3 {
                client
                    .retry_pending_runtime_group_subscription_refresh()
                    .await
                    .unwrap();
                assert!(!client.has_pending_effect_projections(), "{case}");
            }
            // With nothing retained, the next event waits on transport for a
            // delivery instead of failing on the quarantined group.
            assert!(
                tokio::time::timeout(Duration::from_millis(200), client.next_event())
                    .await
                    .is_err(),
                "{case}: next_event must reach the transport read"
            );
            let before = relay.published_event_ids().len();
            client.send(&healthy, b"healthy outgoing").await.unwrap();
            assert!(relay.published_event_ids().len() > before, "{case}");
            assert!(!client.has_pending_effect_projections(), "{case}");
            assert_eq!(client.quarantined_groups().len(), 1, "{case}");
            assert_eq!(
                client.state_group_record(&broken).is_none(),
                locally_deleted,
                "{case}"
            );
            assert_eq!(
                client.has_local_group_deletion_frontier(&broken).unwrap(),
                locally_deleted,
                "{case}"
            );
        }

        // Repair the fixture. Recovery reinstalls the hidden group's route
        // without resurrecting its chat or dropping its delete intent.
        storage
            .release_group_snapshot(&broken, "openmls-apply-incident-a")
            .unwrap();
        storage
            .release_group_snapshot(&broken, "openmls-apply-incident-b")
            .unwrap();
        let mut client = app.client("alice").await.unwrap();
        client.drain_pending_session_events().await.unwrap();
        assert!(client.quarantined_groups().is_empty(), "{case}");
        assert!(!client.has_pending_effect_projections(), "{case}");
        assert_eq!(
            client.state_group_record(&broken).is_none(),
            locally_deleted,
            "{case}"
        );
        assert_eq!(
            client.has_local_group_deletion_frontier(&broken).unwrap(),
            locally_deleted,
            "{case}"
        );
        assert!(
            client
                .routing
                .snapshot()
                .group_routes
                .iter()
                .any(|route| route.group_id == broken),
            "{case}: a live hidden group keeps its route"
        );
    }
}

/// mdk#2318 hardening: a path that still reads a quarantined group strictly
/// defers that group's events instead of retaining the batch at the head of
/// the account queue, where it would hold every conversation's receives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_quarantined_group_read_defers_instead_of_holding_receives() {
    use cgka_traits::storage::MessageStorage;

    for (locally_deleted, outgoing_first) in [(true, false), (false, true), (true, true)] {
        let case = format!("locally_deleted={locally_deleted} outgoing_first={outgoing_first}");
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        let mut client = app.client("alice").await.unwrap();
        let broken = client
            .create_group("quarantined", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let healthy = client
            .create_group("healthy", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        if locally_deleted {
            assert!(client.delete_group_local(&broken).await.unwrap());
        }
        drop(client);
        let storage = app.account_storage("alice").unwrap();
        storage
            .create_group_snapshot(&broken, "openmls-apply-incident-a")
            .unwrap();
        storage
            .create_group_snapshot(&broken, "openmls-apply-incident-b")
            .unwrap();

        let mut client = app.client("alice").await.unwrap();
        client.strict_quarantined_group_reads = true;
        assert_eq!(client.quarantined_groups().len(), 1, "{case}");
        if outgoing_first {
            client
                .send(&healthy, b"healthy outgoing before drain")
                .await
                .unwrap();
        }
        let drained = client.drain_pending_session_events().await.unwrap();
        assert!(!client.has_pending_effect_projections(), "{case}");
        assert_eq!(client.retained_projection_failures, 0, "{case}");
        if !outgoing_first {
            assert!(
                drained.events.iter().any(|event| matches!(
                    event,
                    GroupEvent::GroupHydrationQuarantined { group_id, .. } if *group_id == broken
                )),
                "{case}: a deferred event still reaches subscribers"
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(200), client.next_event())
                .await
                .is_err(),
            "{case}: next_event must reach the transport read"
        );
        let before = relay.published_event_ids().len();
        client.send(&healthy, b"healthy outgoing").await.unwrap();
        assert!(relay.published_event_ids().len() > before, "{case}");
        assert!(!client.has_pending_effect_projections(), "{case}");
        assert_eq!(client.quarantined_groups().len(), 1, "{case}");
        assert_eq!(
            client.state_group_record(&broken).is_none(),
            locally_deleted,
            "{case}"
        );
        assert_eq!(
            client.has_local_group_deletion_frontier(&broken).unwrap(),
            locally_deleted,
            "{case}"
        );
    }
}

/// Deferral is only for quarantined groups. Any other projection failure
/// keeps its batch retained, and repeated failures are counted for the
/// held-receive warning until the batch settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_projection_failure_stays_retained_and_counts_toward_stall_warning() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected activity'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![rename(&group, &account.account_id_hex, 0x76)],
        ..Default::default()
    };
    assert!(
        client
            .observe_drained_session_events(&effects)
            .await
            .is_err()
    );
    for _ in 0..RETAINED_PROJECTION_STALL_WARNING_FAILURES {
        assert!(
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .is_err()
        );
        assert!(client.has_pending_effect_projections());
    }
    assert_eq!(
        client.retained_projection_failures,
        RETAINED_PROJECTION_STALL_WARNING_FAILURES + 1
    );
    connection
        .execute_batch("DROP TRIGGER fail_activity")
        .unwrap();
    client
        .retry_pending_runtime_group_subscription_refresh()
        .await
        .unwrap();
    assert!(!client.has_pending_effect_projections());
    assert_eq!(client.retained_projection_failures, 0);
}

/// A deferred group's event that already projected keeps its durable row, so
/// it is not skipped: it falls through to stage its outbox acknowledgement
/// again. Only unprojected events wait, and only non-outbox ones still reach
/// subscribers (outbox events replay after recovery).
#[test]
fn deferral_skips_only_unprojected_events_of_deferred_groups() {
    let deferred = GroupId::new(vec![0x51; 16]);
    let healthy = GroupId::new(vec![0x52; 16]);
    let joined = |group_id: &GroupId| GroupEvent::GroupJoined {
        group_id: group_id.clone(),
        via_welcome: cgka_traits::MessageId::new(vec![0x53; 32]),
        welcomer: None,
        explicitly_confirmed: false,
        forwarded: Default::default(),
    };
    let quarantined = GroupEvent::GroupHydrationQuarantined {
        group_id: deferred.clone(),
        reason: cgka_traits::engine::GroupHydrationQuarantineReason::OpenMlsLoadFailed,
    };
    let groups = std::slice::from_ref(&deferred);
    let mut summary = SyncSummary::default();

    assert!(defer_event_projection(
        &joined(&deferred),
        groups,
        false,
        &mut summary,
        |_| true
    ));
    assert!(summary.events.is_empty(), "an outbox event replays instead");
    assert!(
        !defer_event_projection(&joined(&deferred), groups, true, &mut summary, |_| true),
        "a projected outbox event must stage its acknowledgement"
    );
    assert!(!defer_event_projection(
        &joined(&healthy),
        groups,
        false,
        &mut summary,
        |_| true
    ));
    assert!(summary.events.is_empty());

    assert!(defer_event_projection(
        &quarantined,
        groups,
        false,
        &mut summary,
        |_| true
    ));
    assert_eq!(
        summary.events.len(),
        1,
        "a non-outbox event still reaches subscribers"
    );
    assert!(!defer_event_projection(
        &quarantined,
        groups,
        true,
        &mut summary,
        |_| true
    ));
    assert_eq!(
        summary.events.len(),
        1,
        "a projected event is not published twice"
    );

    // A group the host may not see, the account's device group, is deferred
    // like any other, but none of its events reach subscribers.
    let mut summary = SyncSummary::default();
    assert!(defer_event_projection(
        &quarantined,
        groups,
        false,
        &mut summary,
        |_| false
    ));
    assert!(summary.events.is_empty());
}

/// A drained batch whose projection succeeds but whose checkpoint keeps
/// failing stays retained, holding receives, so it counts toward the warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_drained_checkpoint_counts_toward_stall_warning() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("checkpoint", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    client.fail_drained_effect_checkpoints = true;
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![rename(&group, &account.account_id_hex, 0x78)],
        ..Default::default()
    };
    assert!(
        client
            .observe_drained_session_events(&effects)
            .await
            .is_err()
    );
    for _ in 0..RETAINED_PROJECTION_STALL_WARNING_FAILURES {
        assert!(
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .is_err()
        );
        assert!(client.has_pending_effect_projections());
    }
    assert_eq!(
        client.retained_projection_failures,
        RETAINED_PROJECTION_STALL_WARNING_FAILURES + 1
    );
    client.fail_drained_effect_checkpoints = false;
    client
        .retry_pending_runtime_group_subscription_refresh()
        .await
        .unwrap();
    assert!(!client.has_pending_effect_projections());
    assert_eq!(client.retained_projection_failures, 0);
}

/// A source is usable only once its authenticated media key is durable too.
/// A failed key write must leave the engine's outbox available across restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn received_media_key_failure_rolls_back_source_and_replays_after_restart() {
    use cgka_traits::app_components::{
        GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    };
    use cgka_traits::storage::MessageStorage;

    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("media key retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_hex = hex::encode(group.as_slice());
    let (epoch, source_secret) = client
        .runtime
        .exporter_secret_with_epoch(&group, GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY, 32)
        .unwrap();
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture_with_secret(
        b"atomic media source",
        source_secret.as_ref(),
    );
    reference.source_epoch = epoch.0;
    reference.locators.push(crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    });
    let event = cgka_traits::app_event::MarmotAppEvent::new(
        &account.account_id_hex,
        unix_now_seconds(),
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![reference.imeta_tag()],
        "atomic media source",
    );
    let app_message_id = event.id.clone();
    let payload = event.encode().unwrap();
    let sent = client
        .runtime
        .send(cgka_traits::SendIntent::AppMessage {
            group_id: group.clone(),
            payload: payload.clone(),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let source_id = sent.reports[0].message_id.clone();
    let received = GroupEvent::MessageReceived {
        authority: None,
        group_id: group.clone(),
        message_id: source_id.clone(),
        sender: cgka_traits::MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
        sender_leaf_index: None,
        sender_signature_key: None,
        epoch,
        payload,
        retention: None,
        encrypted_media_secret: Some(cgka_traits::EncryptedMediaSecret::new(
            source_secret.clone(),
        )),
    };
    let storage = app.account_storage("alice").unwrap();
    // The runtime owns a durable delivery before app projection, as on ingest.
    storage.put_pending_application_event(&received).unwrap();
    storage
        .app_storage()
        .remember_encrypted_media_epoch_secret(
            &group_hex,
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            epoch.0,
            &[0xcc; 32],
        )
        .unwrap();
    let connection =
        super::runtime_group_subscription_refresh_tests::projection_fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_media_secret BEFORE UPDATE OF secret ON encrypted_media_epoch_secrets BEGIN SELECT RAISE(FAIL, 'injected media secret cache'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![received],
        ..Default::default()
    };
    let mut summary = SyncSummary::default();
    let failed = client
        .observe_account_device_effects(&effects, &mut summary, "media source", unix_now_seconds())
        .await;
    assert!(
        matches!(failed,
        Err(AppError::Storage(cgka_traits::StorageError::Backend(ref details)))
            if details.contains("injected media secret cache")),
        "the required media-key write failure must remain retryable"
    );
    assert!(summary.messages.is_empty());
    assert!(summary.projection_updates.is_empty());
    assert!(
        storage
            .app_storage()
            .timeline_message(&group_hex, &app_message_id)
            .unwrap()
            .is_none(),
        "a source without its correct key must not become live"
    );
    assert!(
        storage
            .app_storage()
            .attachment_history_page(&group_hex, 1, None)
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(!client.pending_application_event_acks.contains(&source_id));
    assert!(storage.list_pending_application_events().unwrap().iter().any(|event|
        matches!(event, GroupEvent::MessageReceived { message_id, .. } if message_id == &source_id)));
    drop(client);

    let mut reopened = app.client("alice").await.unwrap();
    connection
        .execute_batch("DROP TRIGGER fail_media_secret")
        .unwrap();
    let repaired = reopened.drain_pending_session_events().await.unwrap();
    assert_eq!(repaired.messages.len(), 1);
    assert_eq!(repaired.messages[0].message_id_hex, app_message_id);
    let source = storage
        .app_storage()
        .timeline_message(&group_hex, &app_message_id)
        .unwrap()
        .unwrap();
    assert!(!source.deleted && source.invalidation_status.is_none());
    assert_eq!(
        storage
            .app_storage()
            .attachment_history_page(&group_hex, 1, None)
            .unwrap()
            .entries
            .len(),
        1
    );
    let secret = storage
        .app_storage()
        .encrypted_media_epoch_secret(&group_hex, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, epoch.0)
        .unwrap()
        .unwrap();
    assert!(
        secret.as_slice() == source_secret.as_slice(),
        "the authenticated source key must replace the stale cached key"
    );
    assert!(
        storage
            .list_pending_application_events()
            .unwrap()
            .is_empty()
    );
}

/// A legacy event may outlive its retained source exporter. Missing historic
/// material must not block valid message content from inbox projection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn media_metadata_without_a_source_exporter_still_projects() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::default().with_deployment(crate::MarmotDeployment::neutral()),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("metadata only", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(!client.state.groups[0].encrypted_media.required);
    let epoch = client.runtime.group_record(&group).unwrap().epoch;
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"metadata only");
    reference.locators.push(crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    });
    let app_event = cgka_traits::app_event::MarmotAppEvent::new(
        &account.account_id_hex,
        unix_now_seconds(),
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![reference.imeta_tag()],
        "keep media metadata",
    );
    let app_message_id = app_event.id.clone();
    let payload = app_event.encode().unwrap();
    let sent = client
        .runtime
        .send(cgka_traits::SendIntent::AppMessage {
            group_id: group.clone(),
            payload: payload.clone(),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    // A legacy durable event may already be authenticated while projection
    // waits long enough for its source anchor to leave the retained horizon.
    for _ in 0..6 {
        client
            .runtime
            .send(cgka_traits::SendIntent::SelfUpdate {
                group_id: group.clone(),
            })
            .await
            .unwrap();
    }
    assert!(
        client
            .runtime
            .retained_encrypted_media_exporter_secret(&group, epoch)
            .unwrap()
            .is_none()
    );
    assert!(
        app.account_storage("alice")
            .unwrap()
            .app_storage()
            .encrypted_media_epoch_secret(
                &hex::encode(group.as_slice()),
                cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                epoch.0,
            )
            .unwrap()
            .is_none()
    );
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![GroupEvent::MessageReceived {
            authority: None,
            group_id: group.clone(),
            message_id: sent.reports[0].message_id.clone(),
            sender: cgka_traits::MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
            sender_leaf_index: None,
            sender_signature_key: None,
            epoch,
            payload,
            retention: None,
            encrypted_media_secret: None,
        }],
        ..Default::default()
    };
    let mut summary = SyncSummary::default();
    client
        .observe_account_device_effects(
            &effects,
            &mut summary,
            "metadata source",
            unix_now_seconds(),
        )
        .await
        .unwrap();
    assert_eq!(summary.messages.len(), 1);
    assert_eq!(summary.messages[0].plaintext, "keep media metadata");
    let storage = app.account_storage("alice").unwrap().app_storage();
    let row = storage
        .timeline_message(&hex::encode(group.as_slice()), &app_message_id)
        .unwrap()
        .unwrap();
    assert!(!row.deleted && row.invalidation_status.is_none());
    assert_eq!(row.tags, vec![reference.imeta_tag()]);
}

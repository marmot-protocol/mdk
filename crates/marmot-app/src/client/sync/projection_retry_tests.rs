//! Failure injection for resumable native projection and ordered subscribers.
use super::fixtures::{pending_route, scripted_account, solo_group};
use super::*;
use crate::tests::{ScriptedPushRelayClient, fault_connection};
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

fn restore_events(group: &GroupId) -> [GroupEvent; 2] {
    [
        GroupEvent::LocalGroupCopyTerminated {
            group_id: group.clone(),
            voluntary: false,
        },
        GroupEvent::LocalGroupCopyRestored {
            group_id: group.clone(),
        },
    ]
}

fn restored_rename(group: &GroupId, actor: &str) -> marmot_session::AccountDeviceEffects {
    let [terminated, restored] = restore_events(group);
    marmot_session::AccountDeviceEffects {
        events: vec![terminated, restored, rename(group, actor, 0x76)],
        ..Default::default()
    }
}

fn retry_drain(client: &mut AppClient) -> impl Future<Output = SyncSummary> {
    crate::client::boxed(|| async move {
        client
            .observe_drained_session_events(&Default::default())
            .await
            .unwrap()
    })
}

fn assert_drain_fails<'a>(
    client: &'a mut AppClient,
    effects: &'a marmot_session::AccountDeviceEffects,
) -> impl Future<Output = ()> + 'a {
    crate::client::boxed(|| async move {
        assert!(
            client
                .observe_drained_session_events(effects)
                .await
                .is_err()
        );
    })
}

fn assert_no_pending_updates(client: &mut AppClient) {
    assert!(
        client
            .take_pending_applied_sync_summary()
            .projection_updates
            .is_empty()
    );
}

fn system_row_ids(summary: &SyncSummary) -> impl Iterator<Item = &String> {
    summary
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
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restored_copy_retry_preserves_a_new_pending_send() {
    let (_dir, account, relay, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "retry").await;
    let connection = fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected activity'); END;").unwrap();
    let effects = restored_rename(&group, &account.account_id_hex);
    assert_drain_fails(&mut client, &effects).await;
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
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "retry").await;
    let connection = fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected activity'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![rename(&group, &account.account_id_hex, 0x76)],
        ..Default::default()
    };
    assert_drain_fails(&mut client, &effects).await;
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
        let (_dir, account, _, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let group = solo_group(&mut client, "retry").await;
        let connection = fault_connection(&app);
        connection.execute_batch(&format!("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 AND NEW.origin_commit_id = '{}' BEGIN SELECT RAISE(FAIL, 'injected activity'); END;", "77".repeat(32))).unwrap();
        let effects = marmot_session::AccountDeviceEffects {
            events: vec![
                rename(&group, &account.account_id_hex, 0x76),
                rename(&group, &account.account_id_hex, 0x77),
            ],
            ..Default::default()
        };
        assert_drain_fails(&mut client, &effects).await;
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
        assert_no_pending_updates(&mut client);
        let second = retry_drain(&mut client).await;
        assert!(second.projection_updates.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_drain_checkpoint_retains_progress_and_notifications() {
    let (_dir, account, relay, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    client.prepare_transport().await.unwrap();
    let telemetry = PerformanceRecorder::default();
    let group = pending_route(&mut client, "retry", &telemetry).await;
    pending_route(&mut client, "pending route", &telemetry).await;
    let effects = restored_rename(&group, &account.account_id_hex);
    relay.block_next_subscribe();
    {
        let observe = client.observe_drained_session_events(&effects);
        tokio::pin!(observe);
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = &mut observe => panic!("checkpoint should block: {result:?}"),
                _ = relay.wait_for_blocked_subscribe() => {},
            }
        })
        .await
        .expect("checkpoint never reached subscription");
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
    let connection = fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER reject_repeated_cleanup BEFORE UPDATE OF self_membership ON account_groups WHEN NEW.self_membership = 'removed' BEGIN SELECT RAISE(FAIL, 'cleanup repeated'); END;").unwrap();
    let summary = retry_drain(&mut client).await;
    assert!(client.pending_applied_effects.is_empty());
    assert_eq!(summary.projection_updates.iter().flat_map(|update| &update.timeline_changes).filter(|change| matches!(change, crate::TimelineMessageChange::Upsert { message, .. } if message.kind == 1210)).count(), 1);
    assert_no_pending_updates(&mut client);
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
        let (_dir, _, relay, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        let telemetry = PerformanceRecorder::default();
        let group = pending_route(&mut client, "before rename", &telemetry).await;
        pending_route(&mut client, "pending route", &telemetry).await;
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
        effects.events.splice(0..0, restore_events(&group));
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
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::select! {
                    result = &mut observe => panic!("{observer:?} returned before subscription blocked: {result:?}"),
                    _ = relay.wait_for_blocked_subscribe() => {},
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{observer:?} never reached subscription"));
        }
        let mut repaired = retry_drain(&mut client).await;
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
        let mut notified = system_row_ids(&repaired);
        assert_eq!(notified.next(), Some(&row.message_id_hex), "{observer:?}");
        assert!(notified.next().is_none(), "{observer:?}");
        assert_eq!(
            relay.published_event_ids(),
            published,
            "projection retry must not republish the MLS commit"
        );
        let next = retry_drain(&mut client).await;
        assert!(system_row_ids(&next).next().is_none(), "{observer:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_sync_failure_transfers_the_committed_prefix_once() {
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "retry").await;
    let connection = fault_connection(&app);
    connection.execute_batch(&format!("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 AND NEW.origin_commit_id = '{}' BEGIN SELECT RAISE(FAIL, 'injected activity'); END;", "77".repeat(32))).unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![
            rename(&group, &account.account_id_hex, 0x76),
            rename(&group, &account.account_id_hex, 0x77),
        ],
        ..Default::default()
    };
    assert_drain_fails(&mut client, &effects).await;
    let failure = client.sync_with_partial_progress().await.unwrap_err();
    assert_eq!(failure.partial_summary.projection_updates.len(), 1);
    assert_no_pending_updates(&mut client);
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
    let (_dir, _, relay, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "retry").await;
    relay.fail_publishes_as_unavailable();
    client
        .send(&group, b"purged before restoration")
        .await
        .unwrap();
    let connection = fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_cleanup_conversion BEFORE INSERT ON chat_list_rows WHEN EXISTS (SELECT 1 FROM app_events WHERE direction = 'sent' AND invalidated = 1) BEGIN SELECT RAISE(FAIL, 'injected cleanup conversion'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: restore_events(&group).into(),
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
    let summary = retry_drain(&mut client).await;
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

#[tokio::test(start_paused = true)]
async fn cancelling_public_waits_keeps_repaired_notifications() {
    for next_event in [false, true] {
        let (_dir, account, relay, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        let telemetry = PerformanceRecorder::default();
        let group = pending_route(&mut client, "retry", &telemetry).await;
        pending_route(&mut client, "pending route", &telemetry).await;
        let connection = fault_connection(&app);
        connection.execute_batch("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected activity'); END;").unwrap();
        let mut events = vec![];
        if next_event {
            events.extend(restore_events(&group));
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
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::select! {
                    result = &mut observe => panic!("subscription should block: {result:?}"),
                    _ = relay.wait_for_blocked_subscribe() => {},
                }
            })
            .await
            .expect("subscription never started");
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
        assert_no_pending_updates(&mut client);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_message_projection_does_not_duplicate_its_deferred_summary() {
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "retry").await;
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
            epoch: client.runtime.group_record(&group).unwrap().epoch,
            payload,
            retention: None,
            encrypted_media_secret: None,
        }],
        ..Default::default()
    };
    let connection = fault_connection(&app);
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
        let (_dir, account, _, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let group = solo_group(&mut client, "deleted retry").await;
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
                epoch: client.runtime.group_record(&group).unwrap().epoch,
                payload,
                retention: None,
                encrypted_media_secret: None,
            }],
            ..Default::default()
        };
        let connection = fault_connection(&app);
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
        let summary = retry_drain(&mut client).await;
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
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "fork").await;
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
    let connection = fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_revival BEFORE UPDATE OF invalidated ON app_events WHEN OLD.invalidated = 1 AND NEW.invalidated = 0 BEGIN SELECT RAISE(FAIL, 'injected revival'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![winner],
        ..Default::default()
    };
    assert_drain_fails(&mut client, &effects).await;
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
    retry_drain(&mut client).await;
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
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "metadata retry").await;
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
    let second = &failed_app_messages[1].app_event_id;
    let connection = fault_connection(&app);
    connection.execute_batch(&format!("CREATE TRIGGER fail_metadata_conversion BEFORE INSERT ON chat_list_rows WHEN EXISTS (SELECT 1 FROM app_events WHERE message_id_hex = '{second}' AND invalidated = 1) BEGIN SELECT RAISE(FAIL, 'injected metadata conversion'); END;")).unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        failed_app_messages,
        ..Default::default()
    };
    let error = client
        .observe_drained_session_events(&effects)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AppError::Storage(cgka_traits::StorageError::Backend(details))
        if details.contains("injected metadata conversion")),
        "{error:?}"
    );
    let first_id = &effects.failed_app_messages[0].app_event_id;
    let second_id = &effects.failed_app_messages[1].app_event_id;
    assert_ne!(first_id, second_id);
    let page = timeline(&app, &group);
    assert_eq!(page.messages.len(), 2);
    for id in [first_id, second_id] {
        assert!(
            page.messages
                .iter()
                .any(|row| &row.message_id_hex == id && row.invalidation_status.is_some()),
            "missing invalidation for {id}"
        );
    }
    let assert_update = |summary: &SyncSummary, id: &str| {
        assert_eq!(summary.projection_updates.len(), 1);
        let changes = &summary.projection_updates[0].timeline_changes;
        assert!(
            matches!(changes.as_slice(), [crate::TimelineMessageChange::Upsert { message, .. }]
            if message.message_id_hex == id && message.invalidation_status.is_some()),
            "expected one invalidation for {id}, got {changes:?}"
        );
    };
    assert_eq!(client.pending_applied_effects.len(), 1);
    assert_eq!(client.pending_applied_effects[0].failed_message_cursor, 1);
    assert!(
        client.pending_applied_effects[0]
            .failed_message_update
            .is_some()
    );
    let first = client.take_pending_applied_sync_summary();
    assert_update(&first, first_id);
    connection
        .execute_batch("DROP TRIGGER fail_metadata_conversion")
        .unwrap();
    let repaired = retry_drain(&mut client).await;
    assert_update(&repaired, second_id);
    assert!(client.pending_applied_effects.is_empty());
    assert!(retry_drain(&mut client).await.projection_updates.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn never_projected_terminal_group_does_not_stall_live_effects() {
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let terminal = solo_group(&mut client, "terminal").await;
    let healthy = solo_group(&mut client, "healthy").await;
    crate::tests::make_group_terminal(&client, &terminal, true);
    // Model terminal MLS apply completing before the first app projection.
    let terminal_hex = hex::encode(terminal.as_slice());
    let connection = fault_connection(&app);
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
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "bookkeeping").await;
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![rename(&group, &account.account_id_hex, 0x76)],
        ..Default::default()
    };
    client
        .history_recovery
        .test_state()
        .released_backfill_reload_pending = true;
    client.fail_next_released_backfill_reload = true;
    assert_drain_fails(&mut client, &effects).await;
    assert!(timeline(&app, &group).messages.is_empty());
    assert_eq!(client.pending_applied_effects.len(), 1);
    let repaired = retry_drain(&mut client).await;
    assert_eq!(repaired.projection_updates.len(), 1);
    assert_eq!(timeline(&app, &group).messages.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_own_group_command_retains_failed_activity_without_republishing() {
    let (_dir, _, relay, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "own activity").await;
    let connection = fault_connection(&app);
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
    let repaired = retry_drain(&mut client).await;
    assert_eq!(repaired.projection_updates.len(), 1);
    assert_eq!(timeline(&app, &group).messages.len(), 1);
    assert_eq!(relay.published_event_ids().len(), published);
}

/// A committed rename remains an activity even when the command's later local
/// profile refresh fails. Its canonical event will not be emitted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_own_activity_survives_later_local_refresh_failure() {
    let (_dir, _, relay, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "before refresh").await;
    client.take_pending_projection_updates();
    client.take_pending_applied_sync_summary();
    let connection = fault_connection(&app);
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
    let mut repaired = retry_drain(&mut client).await;
    repaired
        .projection_updates
        .extend(client.take_pending_projection_updates());
    assert_eq!(system_row_ids(&repaired).count(), 1);
    assert_eq!(timeline(&app, &group).messages.len(), 1);
    assert_eq!(relay.published_event_ids().len(), published);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_source_finalization_rolls_back_when_revival_conversion_fails() {
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "source atomicity").await;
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
    let connection = fault_connection(&app);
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

/// Alice's client in a group whose other member, Bob, has a push token.
pub(crate) struct PushedGroup {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) relay: Arc<ScriptedPushRelayClient>,
    pub(crate) app: MarmotApp,
    pub(crate) client: AppClient,
    pub(crate) group: GroupId,
    alice: marmot_account::AccountSummary,
}

impl PushedGroup {
    pub(crate) fn open() -> impl std::future::Future<Output = Self> {
        crate::client::boxed(|| async {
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
            app.upsert_group_push_token(
                "alice",
                &crate::notifications::GroupPushTokenRecord {
                    group_id_hex: hex::encode(group.as_slice()),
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
            Self {
                _dir: dir,
                relay,
                app,
                client,
                group,
                alice,
            }
        })
    }
}

/// Have the group's accepted send still wait for a second relay.
fn owe_second_relay(client: &AppClient, group: &GroupId, first_accepted: bool) {
    let session = client.runtime.session();
    let original = session
        .outbound_fanouts_for_group(group)
        .unwrap()
        .into_iter()
        .find(|fanout| fanout.application_message().is_some())
        .unwrap();
    let mut request = original.request().clone();
    let cgka_traits::TransportPublishTarget::Group { endpoints, .. } = &mut request.target else {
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
        .record_published_message_id(original.outcome().message_id)
        .unwrap();
    if first_accepted {
        partial.mark_target_accepted(0).unwrap();
    }
    session
        .delete_outbound_fanout(original.message_id())
        .unwrap();
    session.put_outbound_fanout(&partial).unwrap();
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
            let PushedGroup {
                _dir,
                relay,
                app,
                mut client,
                group,
                alice,
            } = PushedGroup::open().await;
            let group_hex = hex::encode(group.as_slice());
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
                owe_second_relay(&client, &group, true);
            }
            let before = relay.published_event_ids().len();
            let connection = fault_connection(&app);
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

/// mdk#4827: a send accepted right before a crash still wakes its recipient
/// once, also when the next worker crashes before the wake's first attempt.
/// Once that attempt has ended, a further restart owes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_accepted_before_a_crash_hands_off_one_wake() {
    let PushedGroup {
        _dir,
        relay,
        app,
        mut client,
        group,
        alice,
    } = PushedGroup::open().await;
    let event = cgka_traits::app_event::MarmotAppEvent::new(
        &alice.account_id_hex,
        unix_now_seconds(),
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "accepted before the crash",
    );
    client
        .record_send_intent_projection(&group, &alice.account_id_hex, &event)
        .unwrap();
    client
        .runtime
        .send(cgka_traits::engine::SendIntent::AppMessage {
            group_id: group.clone(),
            payload: event.encode().unwrap(),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    drop(client);
    restarts_send_one_wake(&app, &relay, &group, WorkerPass::Convergence).await;
}

/// mdk#4827: a worker answers a send before the wake's first attempt. Until
/// that attempt has ended, a crash leaves the wake to the next worker, and no
/// pass of the same worker queues it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crash_after_the_answer_hands_off_one_wake() {
    let PushedGroup {
        _dir,
        relay,
        app,
        mut client,
        group,
        ..
    } = PushedGroup::open().await;
    client.detach_push_triggers();
    client.send(&group, b"answered").await.unwrap();
    client
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    assert_eq!(client.take_pending_push_wakes().len(), 1);
    assert!(
        !client.runtime.has_pending_outbound_fanouts(&group).unwrap(),
        "a send that only owes its wake keeps no pass busy"
    );
    drop(client);
    restarts_send_one_wake(&app, &relay, &group, WorkerPass::Convergence).await;
}

/// mdk#4827: the drain that a wake-only start runs on open, the one of any
/// worker and maintenance resume an accepted send as well, and must hand off
/// its wake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_pass_hands_off_the_wake_of_a_resumed_send() {
    for pass in [
        WorkerPass::FrozenOpen,
        WorkerPass::Drain,
        WorkerPass::Maintenance,
    ] {
        let PushedGroup {
            _dir,
            relay,
            mut app,
            mut client,
            group,
            ..
        } = PushedGroup::open().await;
        client.detach_push_triggers();
        client.send(&group, b"answered").await.unwrap();
        drop(client);
        if pass == WorkerPass::FrozenOpen {
            app.inner_mut().config.cursor_persistence = CursorPersistence::Frozen;
        }
        restarts_send_one_wake(&app, &relay, &group, pass).await;
    }
}

/// The pass in which a restarted worker resumes the send.
#[derive(Clone, Copy, PartialEq)]
enum WorkerPass {
    Convergence,
    FrozenOpen,
    Drain,
    Maintenance,
}

/// The next worker crashes before the owed wake, the one after it sends it.
async fn restarts_send_one_wake(
    app: &MarmotApp,
    relay: &ScriptedPushRelayClient,
    group: &GroupId,
    pass: WorkerPass,
) {
    let accepted = relay.published_event_ids().len();
    for (owed, sends) in [(1, false), (1, true), (0, true)] {
        let mut worker = app.client("alice").await.unwrap();
        worker.detach_push_triggers();
        // A frozen open hydrates a group only for what arrives in it.
        worker.runtime.ensure_group_hydrated(group).unwrap();
        for _ in 0..2 {
            match pass {
                WorkerPass::Convergence => {
                    worker.advance_convergence_after_runtime_sync(group).await
                }
                WorkerPass::FrozenOpen => worker.drain_worker_open_events().await,
                WorkerPass::Drain => worker.drain_pending_session_events().await,
                WorkerPass::Maintenance => {
                    let resumed = worker.runtime.resume_outbound_fanouts().await.unwrap();
                    worker.finish_maintenance_effects(&resumed).await.unwrap();
                    worker
                        .retry_pending_runtime_group_subscription_refresh()
                        .await
                        .map(|_| Default::default())
                }
            }
            .unwrap();
        }
        let wakes = worker.take_pending_push_wakes();
        assert_eq!(wakes.len(), owed);
        assert!(
            app.inner.unsent_push_wakes.is_closed(),
            "`drain_push_wakes` waits for no wake of an earlier run"
        );
        if sends {
            for wake in wakes {
                let (wake, _) = wake.run(tokio_util::sync::CancellationToken::new()).await;
                wake.end(&mut worker);
            }
        }
    }
    assert_eq!(relay.published_event_ids().len(), accepted + 1);
    let mut last = app.client("alice").await.unwrap();
    last.runtime.ensure_group_hydrated(group).unwrap();
    let fanouts = last.runtime.outbound_fanouts_for_group(group).unwrap();
    assert!(
        fanouts
            .iter()
            .all(|fanout| fanout.application_message().is_none())
    );
}

/// mdk#4827: a relay's copy of the account's own pending commit resumes the
/// group's fanouts, also the one of an accepted send that a crash left without
/// its wake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_echo_hands_off_the_wake_of_a_resumed_send() {
    let PushedGroup {
        _dir,
        relay,
        app,
        mut client,
        group,
        ..
    } = PushedGroup::open().await;
    client.detach_push_triggers();
    client.send(&group, b"answered").await.unwrap();
    relay.fail_publishes_as_possibly_exposed();
    client
        .update_group_profile(&group, Some("renamed"), None)
        .await
        .unwrap();
    let commit = client
        .runtime
        .outbound_fanouts_for_group(&group)
        .unwrap()
        .into_iter()
        .find(|fanout| matches!(fanout.mls_state(), cgka_traits::FanoutMlsState::Pending(_)))
        .expect("the rename waits for a relay");
    let event = transport_nostr_peeler::NostrTransportEvent::from_transport_message(
        &commit.request().message,
    )
    .unwrap();
    drop(client);

    let mut worker = app.client("alice").await.unwrap();
    worker.detach_push_triggers();
    worker.prepare_transport().await.unwrap();
    let echo = worker
        .adapter
        .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
            endpoint: cgka_traits::TransportEndpoint("wss://relay.example".into()),
            subscription_id: None,
            event,
        })
        .await
        .unwrap()
        .remove(0);
    assert!(worker.take_pending_push_wakes().is_empty());
    worker.ingest_received_delivery(echo).await.unwrap();
    assert!(
        !worker
            .runtime
            .epoch_state(&group)
            .unwrap()
            .is_resolving_local_publish(),
        "the echo confirms the rename"
    );
    for _ in 0..2 {
        worker
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
    }
    assert_eq!(worker.take_pending_push_wakes().len(), 1);
    let fanouts = worker.runtime.outbound_fanouts_for_group(&group).unwrap();
    assert!(
        fanouts
            .iter()
            .any(|fanout| fanout.application_message().is_some()),
        "the wake's first attempt has not ended"
    );
}

/// mdk#4827: a pass that resumed an accepted send and failed later on may leave
/// a relay tail, whose end then hands off the wake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_tail_hands_off_the_wake_that_no_pass_owned() {
    let PushedGroup {
        _dir,
        relay,
        app,
        mut client,
        group,
        ..
    } = PushedGroup::open().await;
    client.detach_push_triggers();
    client.send(&group, b"answered").await.unwrap();
    owe_second_relay(&client, &group, false);
    drop(client);

    let mut worker = app.client("alice").await.unwrap();
    worker.detach_push_triggers();
    worker.detach_welcome_waves();
    worker.runtime.ensure_group_hydrated(&group).unwrap();
    let (_, release) =
        relay.hold_next_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);
    // The failed pass returns no effects.
    let _ = worker.runtime.resume_outbound_fanouts().await.unwrap();
    let tail = worker
        .runtime
        .take_prepared_outbound_fanout_tails()
        .pop()
        .expect("one relay still has the send");
    release.notify_one();
    let ended = tail.run().await;
    worker.settle_outbound_fanout_tail(ended);
    for _ in 0..2 {
        worker
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
    }
    assert_eq!(worker.take_pending_push_wakes().len(), 1);
}

/// mdk#4827: an accepted send whose checkpoint fails still owes its wake, which
/// the worker's quiet retry hands off. One that wakes no one owes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_checkpoint_keeps_the_wake_of_an_accepted_send() {
    for wakes in [true, false] {
        let PushedGroup {
            _dir,
            app,
            mut client,
            group,
            ..
        } = PushedGroup::open().await;
        client.detach_push_triggers();
        let first = client.send(&group, b"first").await.unwrap();
        for wake in client.take_pending_push_wakes() {
            wake.end(&mut client);
        }
        let connection = fault_connection(&app);
        connection
            .execute_batch(
                "CREATE TRIGGER fail_checkpoint BEFORE INSERT ON account_groups \
                 BEGIN SELECT RAISE(FAIL, 'injected checkpoint'); END;",
            )
            .unwrap();
        client
            .pending_group_projection_updates
            .insert(hex::encode(group.as_slice()));
        let sent = if wakes {
            client.send(&group, b"second").await
        } else {
            client
                .react_to_message(&group, &first.message_ids[0], "+")
                .await
        };
        assert!(sent.is_err(), "wakes={wakes}");
        assert!(client.take_pending_push_wakes().is_empty());
        assert_eq!(
            client.pending_resumed_message_notifications.len(),
            usize::from(wakes)
        );
        // A crash here must leave the record that owes the wake at restart.
        let stored = client.runtime.session().outbound_fanouts_for_group(&group);
        assert_eq!(stored.unwrap().len(), usize::from(wakes));
        connection
            .execute_batch("DROP TRIGGER fail_checkpoint")
            .unwrap();
        for _ in 0..2 {
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap();
        }
        assert_eq!(client.take_pending_push_wakes().len(), usize::from(wakes));
    }
}

/// Rule L1: a send's wake moves to the client that replaces its own, also while
/// the group is not hydrated there. It stays unsent for `drain_push_wakes`, and
/// the send that the new client resumes adds no second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sends_wake_moves_to_the_replacing_client() {
    let PushedGroup {
        _dir,
        relay,
        app,
        mut client,
        group,
        ..
    } = PushedGroup::open().await;
    client.detach_push_triggers();
    client.send(&group, b"answered").await.unwrap();
    let accepted = relay.published_event_ids().len();
    let mut wake = client.take_pending_push_wakes().pop_front().unwrap();
    wake.unbind(&client);
    drop(client);

    let plane = app.inner.relay_plane.clone();
    let mut next = app
        .local_client_with_relay_plane_and_hydration_scoped("alice", &plane, None, true, None, None)
        .await
        .unwrap();
    assert_eq!(
        next.runtime.unhydrated_group_ids(),
        std::slice::from_ref(&group)
    );
    next.detach_push_triggers();
    wake.rebind(&mut next);
    next.publish_checkpointed_resumed_message_notifications()
        .await
        .unwrap();
    assert!(next.runtime.ensure_group_hydrated(&group).unwrap());
    for _ in 0..2 {
        next.advance_convergence_after_runtime_sync(&group)
            .await
            .unwrap();
    }
    assert!(next.take_pending_push_wakes().is_empty());
    let mut drained = std::pin::pin!(app.inner.unsent_push_wakes.closed());
    assert!(futures::poll!(drained.as_mut()).is_pending());

    let (wake, _) = wake.run(tokio_util::sync::CancellationToken::new()).await;
    wake.end(&mut next);
    drained.await;
    assert_eq!(relay.published_event_ids().len(), accepted + 1);
    let fanouts = next.runtime.outbound_fanouts_for_group(&group).unwrap();
    assert!(
        fanouts
            .iter()
            .all(|fanout| fanout.application_message().is_none())
    );
}

/// Rule L1: replacing the client ends a first push attempt that is out. The
/// new client makes it again, once, for a send and for a group change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_client_hands_its_unfinished_wake_to_the_next() {
    const HANG: Duration = Duration::from_secs(30);
    const GIFT_WRAP: u64 = transport_nostr_peeler::KIND_NIP59_GIFT_WRAP;
    for group_change in [false, true] {
        let PushedGroup {
            _dir,
            relay,
            app,
            client,
            group,
            alice,
        } = PushedGroup::open().await;
        drop(client);
        let bob = app.account_home().account("bob").unwrap().account_id_hex;
        let runtime = crate::MarmotAppRuntime::new(app);
        runtime.reconcile_accounts().await.unwrap();
        runtime.catch_up_accounts().await.unwrap();
        let wakes = |events: Vec<transport_nostr_peeler::NostrTransportEvent>| {
            events
                .into_iter()
                .filter(|event| event.kind == GIFT_WRAP)
                .map(|event| event.id)
                .collect::<Vec<_>>()
        };
        let before = wakes(relay.attempted_events()).len();

        let (stalled, _release) = relay.hold_next_publish_of_kind(GIFT_WRAP);
        if group_change {
            runtime.promote_admin("alice", &group, &bob).await.unwrap();
        } else {
            runtime
                .send_tagged_text("alice", &group, "stalled".to_owned(), Vec::new())
                .await
                .unwrap();
        }
        tokio::time::timeout(HANG, stalled.notified())
            .await
            .expect("the first attempt reaches the push relay");
        // A host that waits for the wakes waits through the replacement.
        let draining = tokio::spawn({
            let (runtime, relay) = (runtime.clone(), relay.clone());
            async move {
                runtime.drain_push_wakes().await;
                relay.published_event_ids()
            }
        });
        crate::runtime::tests::trigger_worker_reconnect(&runtime, &alice.account_id_hex).await;

        let attempts = tokio::time::timeout(HANG, async {
            loop {
                let attempts = wakes(relay.attempted_events()).split_off(before);
                if attempts.len() > 1 {
                    break attempts;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the new client makes the attempt again");
        let published = tokio::time::timeout(HANG, draining)
            .await
            .expect("the new client's attempt ends")
            .unwrap();
        assert!(
            published.contains(&attempts[1]),
            "group_change={group_change}: the wait ended before the wake was sent"
        );
        // A further replacement owes nothing. The shutdown waits for a wake
        // that it started.
        crate::runtime::tests::trigger_worker_reconnect(&runtime, &alice.account_id_hex).await;
        runtime.catch_up_accounts().await.unwrap();
        runtime.shutdown().await;
        assert_eq!(
            wakes(relay.attempted_events()).split_off(before),
            attempts,
            "group_change={group_change}"
        );
        assert_eq!(attempts.len(), 2);
        assert!(!relay.published_event_ids().contains(&attempts[0]));
        assert!(relay.published_event_ids().contains(&attempts[1]));
    }
}

/// mdk#4827: a stop that finds the worker reconnecting, before it has a new client
/// or while that one restores its transport, still gives the unfinished wake its
/// short time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_during_a_reconnect_lets_the_unfinished_wake_go_out() {
    const GIFT_WRAP: u64 = transport_nostr_peeler::KIND_NIP59_GIFT_WRAP;
    for (sign_out, restoring) in [(false, false), (false, true), (true, false), (true, true)] {
        let PushedGroup {
            _dir,
            relay,
            app,
            client,
            group,
            alice,
        } = PushedGroup::open().await;
        drop(client);
        let bob = app.account_home().account("bob").unwrap().account_id_hex;
        let runtime = crate::MarmotAppRuntime::new(app);
        runtime.reconcile_accounts().await.unwrap();
        runtime.catch_up_accounts().await.unwrap();
        let wakes = || {
            let sent = relay.published_events.lock().unwrap();
            sent.iter().filter(|event| event.kind == GIFT_WRAP).count()
        };
        let before = wakes();

        let (stalled, _release) = relay.hold_next_publish_of_kind(GIFT_WRAP);
        runtime.promote_admin("alice", &group, &bob).await.unwrap();
        stalled.notified().await;
        if restoring {
            relay.block_account_inbox_subscribe(hex::decode(&alice.account_id_hex).unwrap());
        }
        let commands =
            crate::runtime::tests::begin_worker_reconnect(&runtime, &alice.account_id_hex).await;
        if restoring {
            crate::runtime::tests::reconnect_now(&commands);
            tokio::time::timeout(Duration::from_secs(10), relay.wait_for_blocked_subscribe())
                .await
                .expect("the new client restores its transport");
        }
        let case = format!("sign_out={sign_out}, restoring={restoring}");
        assert_eq!(wakes(), before, "{case}");
        if sign_out {
            crate::runtime::tests::stop_account_worker(&runtime, &alice.account_id_hex).await;
        } else {
            runtime.shutdown().await;
        }
        assert_eq!(wakes(), before + 1, "{case}");
        relay.release_subscribe();
        runtime.shutdown().await;
    }
}

struct QuarantinedGroups {
    dir: tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    app: MarmotApp,
    broken: GroupId,
    healthy: GroupId,
    storage: storage_sqlite::SqliteAccountStorage,
}

fn quarantined_groups(locally_deleted: bool) -> impl Future<Output = QuarantinedGroups> {
    use cgka_traits::storage::MessageStorage;

    crate::client::boxed(move || async move {
        let (dir, _, relay, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let broken = solo_group(&mut client, "quarantined").await;
        let healthy = solo_group(&mut client, "healthy").await;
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
        QuarantinedGroups {
            dir,
            relay,
            app,
            broken,
            healthy,
            storage,
        }
    })
}

fn assert_receives_not_held<'a>(
    client: &'a mut AppClient,
    relay: &'a ScriptedPushRelayClient,
    healthy: &'a GroupId,
    broken: &'a GroupId,
    locally_deleted: bool,
    case: &'a str,
) -> impl Future<Output = ()> + 'a {
    crate::client::boxed(move || async move {
        let before = relay.published_event_ids().len();
        client.send(healthy, b"healthy outgoing").await.unwrap();
        assert!(relay.published_event_ids().len() > before, "{case}");
        assert!(!client.has_pending_effect_projections(), "{case}");
        assert_eq!(client.quarantined_groups().len(), 1, "{case}");
        assert_eq!(
            client.state_group_record(broken).is_none(),
            locally_deleted,
            "{case}"
        );
        assert_eq!(
            client.has_local_group_deletion_frontier(broken).unwrap(),
            locally_deleted,
            "{case}"
        );
    })
}

/// mdk#2318: a hydration-quarantined group's events must not hold the account's
/// retained projection queue. Covers both entries that used to retain them
/// (a locally deleted group, and a healthy send before the first drain),
/// repeated retries, a restart, and recovery that keeps the delete intact.
#[tokio::test(start_paused = true)]
async fn quarantined_group_events_do_not_retain_account_projection() {
    use cgka_traits::storage::MessageStorage;

    for (locally_deleted, outgoing_first) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let case = format!("locally_deleted={locally_deleted} outgoing_first={outgoing_first}");
        let QuarantinedGroups {
            dir: _dir,
            relay,
            app,
            broken,
            healthy,
            storage,
        } = quarantined_groups(locally_deleted).await;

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
            assert_receives_not_held(
                &mut client,
                &relay,
                &healthy,
                &broken,
                locally_deleted,
                &case,
            )
            .await;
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
#[tokio::test(start_paused = true)]
async fn strict_quarantined_group_read_defers_instead_of_holding_receives() {
    for (locally_deleted, outgoing_first) in [(true, false), (false, true), (true, true)] {
        let case = format!("locally_deleted={locally_deleted} outgoing_first={outgoing_first}");
        let QuarantinedGroups {
            dir: _dir,
            relay,
            app,
            broken,
            healthy,
            storage: _storage,
        } = quarantined_groups(locally_deleted).await;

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
        // With nothing retained, the next event waits on transport for a
        // delivery instead of failing on the quarantined group.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), client.next_event())
                .await
                .is_err(),
            "{case}: next_event must reach the transport read"
        );
        assert_receives_not_held(
            &mut client,
            &relay,
            &healthy,
            &broken,
            locally_deleted,
            &case,
        )
        .await;
    }
}

fn assert_stalled(client: &mut AppClient) -> impl Future<Output = ()> {
    crate::client::boxed(|| async move {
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
    })
}

fn assert_refresh_recovers(client: &mut AppClient) -> impl Future<Output = ()> {
    crate::client::boxed(|| async move {
        client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
        assert!(!client.has_pending_effect_projections());
        assert_eq!(client.retained_projection_failures, 0);
    })
}

/// Deferral is only for quarantined groups. Any other projection failure
/// keeps its batch retained, and repeated failures are counted for the
/// held-receive warning until the batch settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_projection_failure_stays_retained_and_counts_toward_stall_warning() {
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "retry").await;
    let connection = fault_connection(&app);
    connection.execute_batch("CREATE TRIGGER fail_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected activity'); END;").unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![rename(&group, &account.account_id_hex, 0x76)],
        ..Default::default()
    };
    assert_drain_fails(&mut client, &effects).await;
    assert_stalled(&mut client).await;
    connection
        .execute_batch("DROP TRIGGER fail_activity")
        .unwrap();
    assert_refresh_recovers(&mut client).await;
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
    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "checkpoint").await;
    client.fail_drained_effect_checkpoints = true;
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![rename(&group, &account.account_id_hex, 0x78)],
        ..Default::default()
    };
    assert_drain_fails(&mut client, &effects).await;
    assert_stalled(&mut client).await;
    client.fail_drained_effect_checkpoints = false;
    assert_refresh_recovers(&mut client).await;
}

/// A source is usable only once its authenticated media key is durable too.
/// A failed key write must leave the engine's outbox available across restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn received_media_key_failure_rolls_back_source_and_replays_after_restart() {
    use cgka_traits::app_components::{
        GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    };
    use cgka_traits::storage::MessageStorage;

    let (_dir, account, _, app) = scripted_account("wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let group = solo_group(&mut client, "media key retry").await;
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
    let connection = fault_connection(&app);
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
    let group = solo_group(&mut client, "metadata only").await;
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

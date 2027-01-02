//! Restart scheduling must separate required publication from secondary replication.
use super::fixtures::{scripted_account, solo_group};
use super::*;
use crate::MarmotApp;
use crate::tests::{client_on_app_relay_plane, epoch_gap_probe};
use cgka_traits::{
    MarmotAppEvent, MessageId, OutboundFanout, Timestamp, TransportDelivery,
    TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint, TransportEndpointFailure,
    TransportEndpointFailureKind, TransportEnvelope, TransportMessage, TransportPublishRequest,
    TransportPublishTarget, TransportSource,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarted_safe_queued_send_does_not_inherit_secondary_retry_cutoff() {
    assert_restart_schedule(1, InboundReplay::Absent).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarted_below_quorum_send_keeps_required_retry_cutoff() {
    assert_restart_schedule(2, InboundReplay::Absent).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn due_replay_secondary_ready() {
    assert_restart_schedule(1, InboundReplay::Due).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn due_replay_required_blocked() {
    assert_restart_schedule(2, InboundReplay::Due).await;
}

enum InboundReplay {
    Absent,
    Due,
}

async fn assert_restart_schedule(required_acks: usize, replay: InboundReplay) {
    let due_replay = matches!(replay, InboundReplay::Due);
    let (_dir, _, _, app) = scripted_account("wss://relay.example");
    let mut client = client_on_app_relay_plane(&app, "alice").await;
    let group = solo_group(&mut client, "queued restart").await;
    let account = client.runtime.session().self_id();
    if due_replay {
        seed_due_handoff(&app, &mut client, &group).await;
    }
    let payload = MarmotAppEvent::new(
        hex::encode(account.as_slice()),
        1_700_000_000,
        9,
        vec![],
        "queued restart",
    )
    .encode()
    .unwrap();
    client
        .runtime
        .session_mut()
        .queue_app_message_with_audit_context(group.clone(), payload, None, Default::default())
        .await
        .unwrap();
    let retained = retain_second_relay(&mut client, &group, required_acks);
    drop(client);

    // Local reopen restores persisted work without an inbound event or network-maintenance drain.
    let mut reopened = app
        .local_client_with_relay_plane("alice", &app.inner.relay_plane, None)
        .await
        .unwrap();
    assert!(
        !reopened
            .runtime
            .has_pending_convergence_inputs(&group)
            .unwrap()
    );
    assert!(
        reopened
            .runtime
            .outbound_fanout_retry_delay_ms(&group)
            .unwrap()
            .unwrap()
            > 20_000
    );
    if due_replay {
        assert!(reopened.has_epoch_gap_handoff(&group));
        assert_eq!(
            reopened
                .runtime
                .deferred_peel_cutoff_delay_ms(&group)
                .unwrap(),
            Some(0)
        );
        assert!(
            reopened
                .runtime
                .has_queued_outbound_intents(&group)
                .unwrap()
        );
        let schedule = reopened.convergence_schedule_state(&group).unwrap();
        if required_acks == 1 {
            assert_eq!(schedule, ConvergenceScheduleState::Ready);
        } else {
            assert!(matches!(
                schedule,
                ConvergenceScheduleState::PendingOutbound { retry_after_ms: Some(ms) } if ms > 20_000
            ));
        }
        assert!(reopened.has_epoch_gap_handoff(&group));
        assert_eq!(
            app.account_storage("alice")
                .unwrap()
                .app_storage()
                .pending_epoch_backfill_intents()
                .unwrap()
                .len(),
            1
        );
        return;
    }
    let schedule = reopened.convergence_schedule_state(&group).unwrap();
    if required_acks == 1 {
        assert_eq!(
            schedule,
            ConvergenceScheduleState::PendingOutbound {
                retry_after_ms: None
            },
            "restart must arm the queued send independently of secondary replication"
        );
        reopened.prepare_transport().await.unwrap();
        let effects = reopened.runtime.advance_convergence(&group).await.unwrap();
        assert_eq!(effects.published_app_messages.len(), 1);
        assert!(
            !reopened
                .runtime
                .has_queued_outbound_intents(&group)
                .unwrap()
        );
        let fanouts = reopened
            .runtime
            .session()
            .outbound_fanouts_for_group(&group)
            .unwrap();
        assert!(
            fanouts.iter().any(|fanout| fanout == &retained),
            "the older exact-byte retry must remain unchanged"
        );
    } else {
        assert!(
            matches!(schedule, ConvergenceScheduleState::PendingOutbound { retry_after_ms: Some(ms) } if ms > 20_000)
        );
        let effects = reopened.runtime.advance_convergence(&group).await.unwrap();
        assert!(effects.published_app_messages.is_empty());
        assert!(
            reopened
                .runtime
                .has_queued_outbound_intents(&group)
                .unwrap()
        );
    }
}

/// Store a message one relay took while the other waits for its next attempt.
/// With `required_acks` 2 it is still below quorum.
fn retain_second_relay(
    client: &mut crate::AppClient,
    group: &cgka_traits::GroupId,
    required_acks: usize,
) -> OutboundFanout {
    let now = crate::unix_now_seconds() * 1_000;
    let secondary = TransportEndpoint("wss://secondary.example".into());
    let mut retained = OutboundFanout::stage(
        TransportPublishRequest {
            account_id: client.runtime.session().self_id(),
            message: TransportMessage {
                id: MessageId::new(vec![0xa1; 32]),
                payload: vec![0xa1],
                timestamp: Timestamp(100),
                causal_deps: vec![],
                source: TransportSource("scheduler-fixture".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: group.as_slice().to_vec(),
                },
            },
            target: TransportPublishTarget::Group {
                group_id: group.clone(),
                transport_group_id: group.as_slice().to_vec(),
                endpoints: vec![
                    TransportEndpoint("wss://relay.example".into()),
                    secondary.clone(),
                ],
            },
            required_acks,
        },
        None,
        None,
        now,
    )
    .unwrap();
    retained.mark_attempt_started_at(0, now).unwrap();
    retained.mark_target_accepted(0).unwrap();
    retained.mark_attempt_started_at(1, now).unwrap();
    retained
        .record_target_failure(
            1,
            TransportEndpointFailure {
                pre_send: false,
                size_class: None,
                required_pow_difficulty: None,
                endpoint: secondary,
                reason: "acknowledgement unknown".into(),
                kind: TransportEndpointFailureKind::PossiblyExposed,
                rejection_category: None,
            },
        )
        .unwrap();
    client
        .runtime
        .session()
        .put_outbound_fanout(&retained)
        .unwrap();
    retained
}

/// A message that only waits for its second relay does not hold back a leave
/// that owes its next step. One below quorum does: nothing is staged behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leave_does_not_inherit_secondary_retry_cutoff() {
    use cgka_traits::LeaveRequestStorage;
    for required_acks in [1, 2] {
        let (_dir, _, _, app) = scripted_account("wss://relay.example");
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let group = solo_group(&mut client, "leave behind a retry").await;
        retain_second_relay(&mut client, &group, required_acks);
        app.account_storage("alice")
            .unwrap()
            .put_leave_request(&cgka_traits::storage::LeaveRequest {
                group_id: group.clone(),
                requested_at_ms: 0,
                last_proposed_epoch: None,
                last_proposal: None,
                blocked: None,
                retry: None,
            })
            .unwrap();
        let ConvergenceScheduleState::PendingOutbound {
            retry_after_ms: Some(delay),
        } = client.convergence_schedule_state(&group).unwrap()
        else {
            panic!("the retained message keeps a timer")
        };
        assert_eq!(delay == 0, required_acks == 1, "waits {delay} ms");
    }
}

async fn seed_due_handoff(
    app: &MarmotApp,
    client: &mut crate::AppClient,
    group: &cgka_traits::GroupId,
) {
    let stalled_epoch = client.runtime.group_record(group).unwrap().epoch.0;
    client
        .update_group_profile(group, Some("advanced handoff"), None)
        .await
        .unwrap();
    assert!(client.runtime.group_record(group).unwrap().epoch.0 > stalled_epoch);
    let group_id_hex = hex::encode(group.as_slice());
    let route = app
        .group("alice", &group_id_hex)
        .unwrap()
        .unwrap()
        .nostr_routing;
    let now = crate::unix_now_seconds();
    let account_id = client.runtime.session().self_id();
    let ingested = client
        .runtime
        .session_mut()
        .ingest_delivery(&TransportDelivery {
            account_id,
            group_id_hint: Some(group.clone()),
            message: epoch_gap_probe(&route.nostr_group_id_hex, now, "scheduler-deferred-peel")
                .to_transport_message()
                .unwrap(),
            received_at: Timestamp(now),
            source: TransportDeliverySource {
                transport: TransportSource("nostr".into()),
                plane: TransportDeliveryPlane::Group,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        })
        .await
        .unwrap();
    assert!(matches!(
        ingested.outcome,
        IngestOutcome::TransportDeferred { .. }
    ));
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex,
            stalled_epoch,
        }])
        .unwrap();
    client.queue_epoch_gap_handoffs();
    assert!(client.has_epoch_gap_handoff(group));
    assert_eq!(
        client.runtime.deferred_peel_cutoff_delay_ms(group).unwrap(),
        Some(0)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publication_barrier_rejects_unhydrated_inventory() {
    let (_dir, _, _, app) = scripted_account("wss://relay.example");
    let mut client = client_on_app_relay_plane(&app, "alice").await;
    let group = solo_group(&mut client, "deferred inventory").await;
    drop(client);
    let mut reopened = app
        .local_client_with_relay_plane_and_hydration(
            "alice",
            &app.inner.relay_plane,
            None,
            true,
            None,
        )
        .await
        .unwrap();
    assert!(
        reopened
            .runtime
            .session()
            .unhydrated_group_ids()
            .contains(&group)
    );
    let error = reopened
        .runtime
        .queued_outbound_intents_blocked_by_fanouts(&group)
        .expect_err("hidden fanouts must not certify an unhydrated group safe");
    assert!(
        matches!(error.as_engine_error(), Some(cgka_traits::EngineError::GroupNotHydrated(id)) if id == &group),
        "{error:?}"
    );
    reopened
        .runtime
        .session_mut()
        .ensure_group_hydrated(&group)
        .unwrap();
    assert!(
        !reopened
            .runtime
            .queued_outbound_intents_blocked_by_fanouts(&group)
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publication_barrier_keeps_pending_mls_after_quorum() {
    let (_dir, _, _, app) = scripted_account("wss://relay.example");
    let mut client = client_on_app_relay_plane(&app, "alice").await;
    let group = solo_group(&mut client, "pending confirmation").await;
    seed_due_handoff(&app, &mut client, &group).await;
    assert_eq!(
        client.convergence_schedule_state(&group).unwrap(),
        ConvergenceScheduleState::Ready
    );
    let effects = client
        .runtime
        .session_mut()
        .send(cgka_traits::SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    let (message, pending) = match &effects.publish[0] {
        marmot_session::PublishWork::GroupEvolution { msg, pending, .. } => (msg.clone(), *pending),
        other => panic!("expected staged evolution, got {other:?}"),
    };
    let transport_group_id = match &message.envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => transport_group_id.clone(),
        other => panic!("expected group envelope, got {other:?}"),
    };
    let mut fanout = OutboundFanout::stage(
        TransportPublishRequest {
            account_id: client.runtime.session().self_id(),
            message,
            target: TransportPublishTarget::Group {
                group_id: group.clone(),
                transport_group_id,
                endpoints: vec![TransportEndpoint("wss://relay.example".into())],
            },
            required_acks: 1,
        },
        Some(pending),
        Some(group.clone()),
        crate::unix_now_seconds() * 1_000,
    )
    .unwrap();
    fanout.mark_attempt_started(0).unwrap();
    fanout.mark_target_accepted(0).unwrap();
    client
        .runtime
        .session()
        .put_outbound_fanout(&fanout)
        .unwrap();
    assert_eq!(fanout.outcome().outstanding_targets, 0);
    assert!(
        client
            .runtime
            .queued_outbound_intents_blocked_by_fanouts(&group)
            .unwrap(),
        "relay acknowledgement alone does not confirm the MLS transition"
    );
    assert_eq!(
        client.convergence_schedule_state(&group).unwrap(),
        ConvergenceScheduleState::PendingOutbound {
            retry_after_ms: None
        }
    );
    assert!(client.has_epoch_gap_handoff(&group));
}

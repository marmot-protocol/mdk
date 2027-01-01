// Query budgets are part of the session's account-size scaling contract.
// These tests trace the real SQLite connection, including cached statements.
use cgka_traits::storage::{MessageStorage, MemberValidationCacheStorage};
use rusqlite::trace::{TraceEvent, TraceEventCodes};
use std::cell::RefCell;

thread_local! {
    static SESSION_SELECTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn count_session_select(event: TraceEvent<'_>) {
    if let TraceEvent::Stmt(statement, _) = event {
        let sql = statement.sql().to_ascii_lowercase();
        if sql.trim_start().starts_with("select") {
            SESSION_SELECTS.with_borrow_mut(|queries| queries.push(sql));
        }
    }
}

struct SessionQueryTrace(storage_sqlite::SqliteAccountStorage);
impl SessionQueryTrace {
    fn start(storage: &storage_sqlite::SqliteAccountStorage) -> Self {
        SESSION_SELECTS.with_borrow_mut(Vec::clear);
        storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(count_session_select),
            )
            .unwrap();
        Self(storage.clone())
    }
    fn count(&self, fragment: &str) -> usize {
        SESSION_SELECTS
            .with_borrow(|queries| queries.iter().filter(|sql| sql.contains(fragment)).count())
    }
}
impl Drop for SessionQueryTrace {
    fn drop(&mut self) {
        self.0
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
    }
}

type QueryRuntime =
    AccountDeviceRuntime<DummyRuntimeAdapter, StaticTransportRouting, NoopKeyPackagePublisher>;
fn query_runtime(name: &[u8]) -> QueryRuntime {
    let keys = unit_deterministic_keys(name);
    let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
    let config = SessionConfig::with_storage(
        storage,
        Duration::ZERO,
        keys.public_key().to_bytes().to_vec(),
        Box::new(DummyUnitPeeler),
        Arc::new(DummyUnitSealer),
    )
    .account_identity_proof_signer(Arc::new(UnitProofSigner(keys)));
    AccountDeviceRuntime::new(
        AccountDeviceSession::open(config).unwrap(),
        DummyRuntimeAdapter,
        StaticTransportRouting::new(Vec::new()),
        NoopKeyPackagePublisher,
    )
}

fn founding_messages(created: crate::session::CreateGroupEffects) -> Vec<TransportMessage> {
    match created.effects.publish.into_iter().next().unwrap() {
        PublishWork::FoundingGroupCreated { welcomes } => welcomes,
        other => panic!("expected a current-profile founding create, got {other:?}"),
    }
}

#[tokio::test]
async fn welcome_publication_performs_no_group_evolution_scan() {
    let mut sender = query_runtime(b"query-sender");
    let mut recipient = query_runtime(b"query-recipient");
    let kp = recipient.session.fresh_key_package().await.unwrap();
    let messages =
        founding_messages(unit_create_group_with_member(&mut sender.session, "query", kp).await);
    sender.routing = StaticTransportRouting::new(Vec::new()).with_inbox_route(
        recipient.self_id(),
        vec![TransportEndpoint("wss://inbox.example".into())],
    );
    let trace = SessionQueryTrace::start(&sender.session.storage);
    let mut effects = AccountDeviceEffects::default();
    let result = sender
        .publish_legacy_one(messages[0].clone(), &mut effects, None)
        .await
        .unwrap();
    assert!(result.met_required_acks);
    assert_eq!(effects.reports.len(), 1);
    assert_eq!(trace.count("from cgka_group_evolutions"), 0);
    assert_eq!(
        sender
            .session
            .stored_outbound_welcome_status(&messages[0].id, sender.wall_clock.now())
            .unwrap(),
        crate::session::OutboundWelcomeStatus::Settled(
            crate::session::WelcomeSettlement::Delivered
        )
    );
}

#[tokio::test]
async fn steady_maintenance_loads_account_tables_once_per_pass() {
    let mut runtime = query_runtime(b"query-maintenance");
    // Prime the startup readers. Repeated passes still need fresh snapshots,
    // but no step in this empty, steady account mutates a maintenance table.
    runtime.run_due_maintenance_holding(&[]).await.unwrap();
    for _ in 0..2 {
        let trace = SessionQueryTrace::start(&runtime.session.storage);
        let effects = runtime.run_due_maintenance_holding(&[]).await.unwrap();
        assert!(effects.reports.is_empty());
        assert!(effects.failures.is_empty());
        assert_eq!(trace.count("from cgka_key_package_lifecycle"), 1);
        assert_eq!(trace.count("from cgka_maintenance_obligations"), 1);
        // One live-group inventory plus the engine's own-intent repair scan.
        assert_eq!(trace.count("from cgka_groups"), 2);
    }
}

#[tokio::test]
async fn welcome_outcomes_batch_rows_origins_and_keep_device_order() {
    use cgka_traits::maintenance::{
        WelcomeDeliveryRecord, WelcomeDeliveryState, WelcomeRelayCounts,
    };
    use cgka_traits::message::{MessageRecord, StoredMessagePayload};
    let mut sender = query_runtime(b"query-outcomes");
    let mut recipient = query_runtime(b"query-outcomes-recipient");
    let kp = recipient.session.fresh_key_package().await.unwrap();
    let created = unit_create_group_with_member(&mut sender.session, "query", kp).await;
    let group = created.group_id.clone();
    let template = founding_messages(created).remove(0);
    let storage = sender.session.storage.clone();
    let origin = cgka_traits::MessageId::new(vec![90; 32]);
    storage
        .put_message(&MessageRecord {
            id: origin.clone(),
            group_id: group.clone(),
            epoch: EpochId(0),
            state: MessageState::Processed,
            payload: vec![],
            deferred_peel: None,
        })
        .unwrap();
    let deadline = Timestamp(sender.wall_clock.now().0 + 1_000);
    let mut expected = Vec::new();
    let records = (1..=12)
        .map(|id| {
            let mut message = template.clone();
            message.id = cgka_traits::MessageId::new(vec![id; 32]);
            let state = match id % 3 {
                0 => MessageState::Processed,
                1 => MessageState::Sent,
                _ => MessageState::Failed,
            };
            let status = match state {
                MessageState::Processed => WelcomeDeliveryState::RelayAccepted,
                MessageState::Sent => WelcomeDeliveryState::Sending { last_problem: None },
                _ => WelcomeDeliveryState::Cancelled {
                    reason: cgka_traits::maintenance::WelcomeCancelReason::Withdrawn,
                },
            };
            storage
                .put_message(&MessageRecord {
                    id: message.id.clone(),
                    group_id: group.clone(),
                    epoch: EpochId(0),
                    state,
                    payload: StoredMessagePayload::outbound_welcome(
                        message.clone(),
                        Some(origin.clone()),
                        None,
                        Some(deadline),
                    )
                    .encode()
                    .unwrap(),
                    deferred_peel: None,
                })
                .unwrap();
            expected.push((message.id.clone(), status));
            WelcomeDeliveryRecord {
                welcome_id: message.id,
                group_id: group.clone(),
                recipient: recipient.self_id(),
                origin_commit_id: Some(origin.clone()),
                created_at: sender.wall_clock.now(),
                attempts: 0,
                last_attempt_at: None,
                accepted_at: None,
                relays: WelcomeRelayCounts::default(),
                last_problem: None,
            }
        })
        .collect::<Vec<_>>();
    sender
        .session
        .insert_missing_welcome_delivery_records(&group, &records)
        .unwrap();
    let trace = SessionQueryTrace::start(&storage);
    let actual = sender
        .welcome_delivery_outcomes(Some(&group), None)
        .unwrap();
    assert_eq!(actual.len(), 1);
    assert_eq!(
        actual[0]
            .iter()
            .map(|outcome| (outcome.record.welcome_id.clone(), outcome.state))
            .collect::<Vec<_>>(),
        expected
    );
    assert!(
        actual[0]
            .iter()
            .all(|outcome| outcome.deliver_until == Some(deadline))
    );
    assert_eq!(trace.count("from cgka_messages where id in"), 2);
    assert_eq!(trace.count("from cgka_messages where id ="), 0);
}

#[tokio::test]
async fn hydration_reconciles_detached_welcomes_once_for_the_whole_batch() {
    let mut sender = query_runtime(b"query-hydration");
    let mut recipient = query_runtime(b"query-hydration-recipient");
    let mut groups = Vec::new();
    let mut welcomes = Vec::new();
    for _ in 0..4 {
        let kp = recipient.session.fresh_key_package().await.unwrap();
        let created = unit_create_group_with_member(&mut sender.session, "query", kp).await;
        groups.push(created.group_id.clone());
        welcomes.extend(founding_messages(created));
    }
    let storage = sender.session.storage.clone();
    drop(sender);
    let keys = unit_deterministic_keys(b"query-hydration");
    let config = SessionConfig::with_storage(
        storage.clone(),
        Duration::ZERO,
        keys.public_key().to_bytes().to_vec(),
        Box::new(DummyUnitPeeler),
        Arc::new(DummyUnitSealer),
    )
    .account_identity_proof_signer(Arc::new(UnitProofSigner(keys)))
    .defer_group_hydration();
    let mut sender = AccountDeviceRuntime::new(
        AccountDeviceSession::open(config).unwrap(),
        DummyRuntimeAdapter,
        StaticTransportRouting::new(Vec::new()).with_inbox_route(
            recipient.self_id(),
            vec![TransportEndpoint("wss://inbox.example".into())],
        ),
        NoopKeyPackagePublisher,
    );
    for group in &groups[..2] {
        assert!(sender.session.ensure_group_hydrated(group).unwrap());
    }
    let task = sender
        .prepare_welcome_retry_task_with_audit_context(
            welcomes[..2].to_vec(),
            AuditEventContext::default(),
        )
        .unwrap();
    assert_eq!(sender.session.detached_welcome_publishes.len(), 2);
    // Two foreground markers already exist. Refuse the second background
    // write so individual commits would leave the first one behind.
    storage.execute_batch_for_test(
        "CREATE TEMP TRIGGER refuse_second_marker BEFORE INSERT ON cgka_member_validation_cache
         WHEN (SELECT count(*) FROM cgka_member_validation_cache) = 3
         BEGIN SELECT RAISE(ABORT, 'marker refused'); END;"
    ).unwrap();
    let trace = SessionQueryTrace::start(&storage);
    let progress = sender
        .session
        .hydrate_next_groups(&[groups[3].clone(), groups[3].clone()], 2)
        .unwrap();
    assert_eq!(
        progress,
        crate::session::HydrationProgress {
            hydrated: 2,
            quarantined: 0,
            remaining: 0
        }
    );
    assert_eq!(trace.count("from cgka_messages where id in"), 1);
    assert_eq!(trace.count("from cgka_messages where id ="), 0);
    for id in &groups[2..] {
        assert_eq!(storage.validated_tree_marker(id).unwrap(), None);
    }
    let holds = sender.session.detached_welcome_holds.lock().unwrap();
    assert!(
        welcomes[..2]
            .iter()
            .all(|message| holds[&message.id].is_none())
    );
    drop(holds);
    drop(trace);
    // Release the reservation without starting relay I/O.
    sender.abandon_welcome_publish_task(
        &welcomes[..2]
            .iter()
            .map(|message| message.id.clone())
            .collect::<Vec<_>>(),
    );
    drop(task);
}

#[test]
fn maintenance_lifecycle_snapshot_sees_writes_and_ends_with_the_pass() {
    use cgka_traits::storage::MaintenanceStorage;
    let runtime = query_runtime(b"query-lifecycle");
    let storage = runtime.session.storage.clone();
    let trace = SessionQueryTrace::start(&storage);
    let pass = runtime.session.maintenance_read_scope();
    assert_eq!(runtime.session.key_package_lifecycle().unwrap(), None);
    assert_eq!(runtime.session.key_package_lifecycle().unwrap(), None);
    assert_eq!(trace.count("from cgka_key_package_lifecycle"), 1);
    let mut lifecycle = KeyPackageLifecycleState::slot_only("query-slot".into());
    // Use the independent handle as an engine/host write would: bypassing
    // session setters must still invalidate the pass's snapshot.
    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();
    assert_eq!(
        runtime.session.key_package_lifecycle().unwrap(),
        Some(lifecycle.clone())
    );
    assert_eq!(trace.count("from cgka_key_package_lifecycle"), 2);
    drop(pass);
    lifecycle.upgrade_rotation_recorded = true;
    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();
    assert_eq!(
        runtime.session.key_package_lifecycle().unwrap(),
        Some(lifecycle)
    );
    assert_eq!(trace.count("from cgka_key_package_lifecycle"), 3);
}

#[tokio::test]
async fn maintenance_delivery_holds_share_one_account_snapshot() {
    let mut runtime = query_runtime(b"query-delivery-holds");
    let mut recipient = query_runtime(b"query-delivery-holds-recipient");
    let mut obligations = Vec::new();
    for id in 1..=3 {
        let kp = recipient.session.fresh_key_package().await.unwrap();
        let created = unit_create_group_with_member(&mut runtime.session, "held", kp).await;
        let obligation_id = runtime
            .schedule_manual_self_update(&created.group_id)
            .unwrap();
        let mut obligation = runtime
            .session
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap();
        obligation.phase = MaintenancePhase::Jitter;
        obligation.not_before = Some(runtime.wall_clock.now());
        runtime
            .session
            .put_maintenance_obligation(&obligation)
            .unwrap();
        runtime
            .session
            .merge_commit_refusal(&CommitRefusal {
                fanout_id: cgka_traits::MessageId::new(vec![id; 32]),
                commit_id: cgka_traits::MessageId::new(vec![id + 10; 32]),
                group_id: created.group_id,
                since: runtime.wall_clock.now(),
                relay_count: 1,
                refused: vec![RefusedTarget {
                    endpoint: TransportEndpoint("wss://refused.example".into()),
                    cause: cgka_traits::CommitRefusalCause::Rejected,
                }],
                acknowledged: false,
            })
            .unwrap();
        obligations.push(obligation_id);
    }
    runtime.run_due_maintenance().await.unwrap();
    let trace = SessionQueryTrace::start(&runtime.session.storage);
    let effects = runtime.run_due_maintenance().await.unwrap();
    assert!(effects.reports.is_empty());
    assert!(effects.pending.is_empty());
    assert_eq!(trace.count("from cgka_maintenance_obligations order"), 1);
    // One supersession reconciler plus one delivery snapshot, independent
    // of the three groups whose self-updates are held by recent refusals.
    assert_eq!(trace.count("from cgka_commit_refusals"), 2);
    for id in obligations {
        let obligation = runtime
            .session
            .maintenance_obligation(&id)
            .unwrap()
            .unwrap();
        assert_eq!(obligation.phase, MaintenancePhase::Retry);
        assert_eq!(
            obligation.last_failure_code.as_deref(),
            Some("commit_delivery_hold")
        );
        assert_eq!(obligation.attempt_count, 0);
    }
}

/// An expired delivery view reads only its selected, non-detached retry rows.
/// A corrupt row for another recipient or a detached attempt cannot block it.
#[tokio::test]
async fn welcome_outcomes_only_read_selected_expired_fanouts() {
    use cgka_traits::maintenance::{
        WelcomeDeliveryRecord, WelcomeDeliveryState, WelcomeRelayCounts,
    };
    use cgka_traits::message::StoredMessagePayload;

    let mut sender = query_runtime(b"query-expired-fanouts");
    let mut recipient = query_runtime(b"query-expired-recipient");
    let kp = recipient.session.fresh_key_package().await.unwrap();
    let created = unit_create_group_with_member(&mut sender.session, "query", kp).await;
    let group = created.group_id.clone();
    let template = founding_messages(created).remove(0);
    let storage = sender.session.storage.clone();
    let original = storage.get_message(&template.id).unwrap();
    sender.routing = StaticTransportRouting::new(Vec::new())
        .with_inbox_route(
            recipient.self_id(),
            vec![TransportEndpoint("wss://inbox.example".into())],
        )
        .with_inbox_route(
            sender.self_id(),
            vec![TransportEndpoint("wss://other.example".into())],
        );

    let mut messages = Vec::new();
    let mut records = Vec::new();
    for id in 1..=5 {
        let mut message = template.clone();
        message.id = cgka_traits::MessageId::new(vec![id; 32]);
        let to = if id == 5 {
            sender.self_id()
        } else {
            recipient.self_id()
        };
        message.envelope = TransportEnvelope::Welcome {
            recipient: to.clone(),
        };
        let mut row = original.clone();
        row.id = message.id.clone();
        // Keep it deliverable until the real preparation has saved its retry.
        row.payload = StoredMessagePayload::outbound_welcome(
            message.clone(),
            None,
            None,
            Some(Timestamp(sender.wall_clock.now().0 + 1_000)),
        )
        .encode()
        .unwrap();
        storage.put_message(&row).unwrap();
        records.push(WelcomeDeliveryRecord {
            welcome_id: message.id.clone(),
            group_id: group.clone(),
            recipient: to,
            origin_commit_id: None,
            created_at: sender.wall_clock.now(),
            attempts: 0,
            last_attempt_at: None,
            accepted_at: None,
            relays: WelcomeRelayCounts::default(),
            last_problem: None,
        });
        messages.push(message);
    }
    sender
        .session
        .insert_missing_welcome_delivery_records(&group, &records)
        .unwrap();
    let mut effects = AccountDeviceEffects::default();
    for at in [0, 1, 4] {
        assert!(matches!(
            sender
                .prepare_legacy_publish(messages[at].clone(), &mut effects, None, false)
                .unwrap(),
            PreparedLegacyPublish::Network(_)
        ));
    }
    // One saved acceptance meets its policy; the other's two-ack policy is
    // still short. A third Welcome has no retry row at all.
    for (at, required_acks) in [(0, 1), (1, 2)] {
        let mut fanout = sender
            .session
            .transport_fanout(&messages[at].id)
            .unwrap()
            .unwrap();
        fanout.targets[0].state = TransportFanoutAttemptState::Accepted;
        fanout.required_acks = required_acks;
        sender.session.put_transport_fanout(&fanout).unwrap();
    }
    let task = sender
        .prepare_welcome_retry_task_with_audit_context(
            vec![messages[3].clone()],
            AuditEventContext::default(),
        )
        .unwrap();
    assert!(
        sender
            .session
            .detached_welcome_publishes
            .contains(&messages[3].id)
    );
    // Expire the Welcomes after preparation, and corrupt only the two fanouts
    // this filtered view must never read: the detached and other recipient's.
    for message in &messages {
        let mut row = storage.get_message(&message.id).unwrap();
        row.payload =
            StoredMessagePayload::outbound_welcome(message.clone(), None, None, Some(Timestamp(0)))
                .encode()
                .unwrap();
        storage.put_message(&row).unwrap();
    }
    storage
        .execute_batch_for_test(&format!(
            "UPDATE cgka_transport_fanout SET record = X'00' WHERE id IN (X'{}', X'{}')",
            hex::encode(messages[3].id.as_slice()),
            hex::encode(messages[4].id.as_slice())
        ))
        .unwrap();

    let trace = SessionQueryTrace::start(&storage);
    let actual = sender
        .welcome_delivery_outcomes(Some(&group), Some(&recipient.self_id()))
        .unwrap();
    assert_eq!(actual.len(), 1);
    assert_eq!(
        actual[0]
            .iter()
            .map(|outcome| (outcome.record.welcome_id.clone(), outcome.state))
            .collect::<Vec<_>>(),
        vec![
            (
                messages[0].id.clone(),
                WelcomeDeliveryState::Sending { last_problem: None }
            ),
            (
                messages[1].id.clone(),
                WelcomeDeliveryState::Undeliverable {
                    cause: cgka_traits::maintenance::WelcomeDeliveryProblem::RelaysUnreachable
                }
            ),
            (
                messages[2].id.clone(),
                WelcomeDeliveryState::Undeliverable {
                    cause: cgka_traits::maintenance::WelcomeDeliveryProblem::RelaysUnreachable
                }
            ),
            (
                messages[3].id.clone(),
                WelcomeDeliveryState::Sending { last_problem: None }
            ),
        ]
    );
    assert!(
        actual[0]
            .iter()
            .all(|outcome| outcome.deliver_until == Some(Timestamp(0)))
    );
    assert_eq!(trace.count("from cgka_transport_fanout"), 1);
    assert_eq!(trace.count("from cgka_transport_fanout where id in"), 1);
    assert!(
        sender
            .session
            .transport_fanouts_by_ids(&[])
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        trace.count("from cgka_transport_fanout"),
        1,
        "empty batches issue no query"
    );
    drop(trace);
    sender.abandon_welcome_publish_task(&[messages[3].id.clone()]);
    drop(task);
}

#[tokio::test]
async fn maintenance_due_loads_group_maintenance_rows_at_most_once_across_obligations() {
    let mut runtime = query_runtime(b"query-maintenance-due-cache");
    let mut peer_a = query_runtime(b"query-maintenance-due-peer-a");
    let mut peer_b = query_runtime(b"query-maintenance-due-peer-b");
    let kp_a = peer_a.session.fresh_key_package().await.unwrap();
    let kp_b = peer_b.session.fresh_key_package().await.unwrap();
    let group_a = unit_create_group_with_member(&mut runtime.session, "due-a", kp_a)
        .await
        .group_id;
    let group_b = unit_create_group_with_member(&mut runtime.session, "due-b", kp_b)
        .await
        .group_id;

    for (idx, group_id) in [&group_a, &group_b].into_iter().enumerate() {
        runtime
            .session
            .put_maintenance_obligation(&MaintenanceObligation {
                id: cgka_traits::MessageId::new(vec![0x40 + idx as u8; 32]),
                group_id: group_id.clone(),
                trigger: MaintenanceTrigger::Periodic,
                phase: MaintenancePhase::Retry,
                created_at: Timestamp(1_000),
                operational_target_at: None,
                overdue: false,
                eose_deadline_at: None,
                grace_until: None,
                quiet_since: None,
                own_leaf_baseline_hash: None,
                sampled_jitter_ms: 0,
                not_before: None,
                attempt_count: 0,
                semantic_rearm_count: 0,
                last_failure_code: None,
            })
            .unwrap();
    }

    let trace = SessionQueryTrace::start(&runtime.session.storage);
    let due = runtime.maintenance_due(&[]).unwrap();
    assert!(due.retry_while_owed);
    assert_eq!(trace.count("select record from cgka_transport_fanout"), 1);
    assert_eq!(trace.count("from cgka_commit_refusals"), 1);
}

#[tokio::test]
async fn group_has_owed_post_join_rejects_quarantined_and_unhydrated_groups() {
    use cgka_traits::{EngineError, MaintenanceStorage, PostJoinHistoryFetch};

    let keys = unit_deterministic_keys(b"query-post-join-liveness");
    let mut runtime = query_runtime(b"query-post-join-liveness");
    let mut peer = query_runtime(b"query-post-join-liveness-peer");
    let kp = peer.session.fresh_key_package().await.unwrap();
    let group_id = unit_create_group_with_member(&mut runtime.session, "pj-live", kp)
        .await
        .group_id;

    let storage = runtime.session.storage.clone();
    let mut maintenance = storage.group_maintenance(&group_id).unwrap().unwrap();
    maintenance.post_join_history = Some(PostJoinHistoryFetch::new(cgka_traits::MessageId::new(
        vec![0x99; 32],
    )));
    storage.put_group_maintenance(&maintenance).unwrap();
    assert!(
        runtime.session.group_has_owed_post_join(&group_id).unwrap(),
        "live group with incomplete post_join_history must report true"
    );

    // Unhydrated group: re-open the same storage with deferred hydration and
    // verify `check_group_live` returns `GroupNotHydrated` instead of `Ok(true)`.
    let deferred_cfg = SessionConfig::with_storage(
        storage.clone(),
        Duration::ZERO,
        keys.public_key().to_bytes().to_vec(),
        Box::new(DummyUnitPeeler),
        Arc::new(DummyUnitSealer),
    )
    .account_identity_proof_signer(Arc::new(UnitProofSigner(keys.clone())))
    .defer_group_hydration();
    let deferred = AccountDeviceSession::open(deferred_cfg).unwrap();
    let unhydrated_err = deferred.group_has_owed_post_join(&group_id).unwrap_err();
    assert!(
        matches!(
            unhydrated_err,
            SessionError::Engine(EngineError::GroupNotHydrated(_))
        ),
        "expected GroupNotHydrated on unhydrated group, got {unhydrated_err:?}"
    );
    drop(deferred);

    // Quarantined group: clear group-scoped OpenMLS state so eager hydration
    // quarantines the group on reopen, then confirm `UnknownGroup` instead of `Ok(true)`.
    storage
        .execute_batch_for_test("DELETE FROM openmls_values WHERE group_key IS NOT NULL;")
        .unwrap();
    let quarantined_cfg = SessionConfig::with_storage(
        storage,
        Duration::ZERO,
        keys.public_key().to_bytes().to_vec(),
        Box::new(DummyUnitPeeler),
        Arc::new(DummyUnitSealer),
    )
    .account_identity_proof_signer(Arc::new(UnitProofSigner(keys)));
    let quarantined = AccountDeviceSession::open(quarantined_cfg).unwrap();
    assert_eq!(
        quarantined.quarantined_group_count(),
        1,
        "group with missing OpenMLS state must be quarantined on open"
    );
    let quarantined_err = quarantined.group_has_owed_post_join(&group_id).unwrap_err();
    assert!(
        matches!(
            quarantined_err,
            SessionError::Engine(EngineError::UnknownGroup(_))
        ),
        "expected UnknownGroup on quarantined group, got {quarantined_err:?}"
    );
}

#[tokio::test]
async fn group_rejoin_status_uses_keyed_recipient_lookup_without_scanning_coordinator_rows() {
    use cgka_traits::group_recovery::{GroupRecoveryBody, GroupRecoveryMessage};
    use cgka_traits::storage::GroupStorage;
    use storage_sqlite::{GroupRecoveryPhase, GroupRecoveryRecord, GroupRecoveryRole};

    let mut runtime = query_runtime(b"query-rejoin-keyed");
    let mut peer = query_runtime(b"query-rejoin-keyed-peer");
    let kp = peer.session.fresh_key_package().await.unwrap();
    let group_id = unit_create_group_with_member(&mut runtime.session, "rejoin-keyed", kp)
        .await
        .group_id;

    let storage = runtime.session.storage.clone();
    let mut group = runtime.session.group_record(&group_id).unwrap();
    group.unrecoverable = true;
    storage.put_group_keeping_roster(&group).unwrap();

    storage
        .put_group_recovery(&GroupRecoveryRecord {
            group_id: group_id.clone(),
            request_id: [0x10; 32],
            role: GroupRecoveryRole::Recipient,
            peer: peer.self_id(),
            leaf_index: 0,
            local_state_token: Some([0x20; 32]),
            expires_at: 10_000,
            retry_at: 500,
            attempts: 1,
            total_attempts: 3,
            candidate_set_hash: None,
            native_epoch: None,
            observed_epoch: None,
            remote_rearmed: false,
            commit_started_at: None,
            phase: GroupRecoveryPhase::Parked,
            message: GroupRecoveryMessage {
                group_id: group_id.clone(),
                request_id: [0x10; 32],
                expires_at: 10_000,
                body: GroupRecoveryBody::Request {
                    device_key_hash: [0x30; 32],
                },
            },
            outbound: None,
            commit_id: None,
        })
        .unwrap();
    // Corrupt coordinator row would fail full-table list_group_recoveries decode.
    storage
        .put_group_recovery(&GroupRecoveryRecord {
            group_id: group_id.clone(),
            request_id: [0x11; 32],
            role: GroupRecoveryRole::Coordinator,
            peer: peer.self_id(),
            leaf_index: 1,
            local_state_token: None,
            expires_at: 10_000,
            retry_at: 500,
            attempts: 1,
            total_attempts: 1,
            candidate_set_hash: None,
            native_epoch: None,
            observed_epoch: None,
            remote_rearmed: false,
            commit_started_at: None,
            phase: GroupRecoveryPhase::Publishing,
            message: GroupRecoveryMessage {
                group_id: group_id.clone(),
                request_id: [0x11; 32],
                expires_at: 10_000,
                body: GroupRecoveryBody::Request {
                    device_key_hash: [0x31; 32],
                },
            },
            outbound: None,
            commit_id: None,
        })
        .unwrap();
    storage
        .execute_batch_for_test("UPDATE cgka_group_rejoin SET record = X'00' WHERE role = 1")
        .unwrap();

    let trace = SessionQueryTrace::start(&storage);
    assert_eq!(
        runtime.group_rejoin_status(&group_id).unwrap(),
        GroupRejoinStatus::Parked { attempts: 3 }
    );
    assert_eq!(trace.count("from cgka_group_rejoin"), 1);
    assert_eq!(
        trace.count("where group_id = ?1 and role = 0"),
        1,
        "group_rejoin_status must hit cgka_group_rejoin_recipient_idx"
    );
}

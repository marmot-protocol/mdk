include!("../../support/fanout_fixture.rs");

#[track_caller]
fn assert_retry_delay<A: TransportAdapter>(
    runtime: &AccountDeviceRuntime<A, StaticTransportRouting, RecordingKeyPackages>,
    group: &GroupId,
    expected: Option<u64>,
) {
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(group).unwrap(),
        expected
    );
}

fn one_ack_routing(group: &GroupId, endpoints: Vec<TransportEndpoint>) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![])
        .required_acks(1)
        .with_group_route(group.clone(), group.as_slice().to_vec(), endpoints)
}

#[track_caller]
fn assert_one_confirmation(pending: &[PendingResolution]) {
    assert!(
        matches!(pending, [PendingResolution::Confirmed { .. }]),
        "{pending:?}"
    );
}

#[track_caller]
fn assert_one_rollback(pending: &[PendingResolution]) {
    assert!(
        matches!(pending, [PendingResolution::RolledBack { .. }]),
        "{pending:?}"
    );
}

#[tokio::test]
async fn retained_welcome_retry_cutoff() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("retained Welcome scheduling key");
    let path = dir.path().join("alice.sqlite");
    let mut alice = session(&path, &key, b"welcome-retry-alice");
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"welcome-retry-bob");
    let mut carol = session(
        dir.path().join("carol.sqlite"),
        &key,
        b"welcome-retry-carol",
    );
    let group = confirmed_fanout_group(&mut alice, "retained Welcome", vec![]).await;
    let effects = invite_fanout_pair(&mut alice, &group, &mut bob, &mut carol).await;
    let PublishWork::GroupEvolution { welcomes, .. } = &effects.publish[0] else {
        panic!("expected invite");
    };
    assert_eq!(welcomes.len(), 2);
    let unfinished = MockSealer.seal_welcome(&welcomes[0]).await.unwrap().id;
    let rejected = MockSealer.seal_welcome(&welcomes[1]).await.unwrap();
    let inbox = TransportEndpoint("wss://welcome-retry-inbox.example".into());
    let endpoint = TransportEndpoint("wss://welcome-retry-group.example".into());
    let policy = StaticTransportRouting::new(vec![inbox.clone()])
        .with_inbox_route(bob.self_id(), vec![inbox.clone()])
        .with_inbox_route(carol.self_id(), vec![inbox.clone()])
        .with_group_route(
            group.clone(),
            group.as_slice().to_vec(),
            vec![endpoint.clone()],
        );
    let adapter = RecordingAdapter::default();
    adapter.unavailable(vec![inbox]);
    let wall = Arc::new(TestWallClock::new(100));
    let mut runtime = fanout_runtime(alice, adapter.clone(), policy.clone(), wall.clone());
    // A failed completion persist retains the confirmed parent. The other
    // recipient's real rejection still persists its own attempt/backoff.
    runtime.arm_finish_stage_failure(unfinished.clone());
    let error = runtime.publish_session_effects(effects).await.unwrap_err();
    assert!(matches!(
        error.as_engine_error(),
        Some(cgka_traits::EngineError::Storage(
            cgka_traits::storage::StorageError::Busy(_)
        ))
    ));
    let fanouts = runtime.outbound_fanouts_for_group(&group).unwrap();
    assert_eq!(fanouts.len(), 1);
    assert!(matches!(fanouts[0].mls_state(), FanoutMlsState::Confirmed));
    assert_eq!(fanouts[0].outcome().outstanding_targets, 0);
    assert_eq!(fanouts[0].pending_post_confirmation_welcomes().len(), 2);
    assert!(runtime.has_pending_outbound_fanouts(&group).unwrap());
    assert_retry_delay(&runtime, &group, None);
    drop(runtime);

    let adapter = RecordingAdapter::default();
    let mut runtime = fanout_runtime(
        session(&path, &key, b"welcome-retry-alice"),
        adapter.clone(),
        policy,
        wall.clone(),
    );
    // Complete only the recipient whose bookkeeping failed. The retained
    // sibling must now schedule from its rejection, not the accepted commit.
    let delivered = runtime.redeliver_welcome(&unfinished).await.unwrap();
    assert!(delivered.welcome_failures.is_empty());
    assert!(runtime.has_pending_outbound_fanouts(&group).unwrap());
    assert_retry_delay(&runtime, &group, Some(30_000));
    // A Welcome continuation is not the ordering barrier for a newer Commit.
    let staged = runtime
        .session_mut()
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    let PublishWork::GroupEvolution { msg, pending, .. } = &staged.publish[0] else {
        panic!("expected staged self-update");
    };
    let TransportEnvelope::GroupMessage { transport_group_id } = &msg.envelope else {
        panic!("expected group Commit");
    };
    let ready = OutboundFanout::stage(
        TransportPublishRequest {
            account_id: runtime.session().self_id(),
            message: msg.clone(),
            target: TransportPublishTarget::Group {
                group_id: group.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint],
            },
            required_acks: 1,
        },
        Some(*pending),
        Some(group.clone()),
        100_001,
    )
    .unwrap();
    runtime.session().put_outbound_fanout(&ready).unwrap();
    assert_retry_delay(&runtime, &group, Some(0));
    runtime
        .session()
        .delete_outbound_fanout(ready.message_id())
        .unwrap();
    runtime
        .session_mut()
        .publish_failed(*pending)
        .await
        .unwrap();
    assert_retry_delay(&runtime, &group, Some(30_000));
    wall.set(129);
    assert_retry_delay(&runtime, &group, Some(1_000));
    assert_eq!(adapter.publishes().len(), 1);
    wall.set(130);
    assert_retry_delay(&runtime, &group, Some(0));
    let retried = runtime.resume_outbound_fanouts().await.unwrap();
    assert!(retried.failures.is_empty());
    assert!(retried.welcome_failures.is_empty());
    let publishes = adapter.publishes();
    assert_eq!(
        publishes.len(),
        2,
        "neither the commit nor delivered sibling is republished"
    );
    assert_eq!(publishes[1].message, rejected);
    assert!(!runtime.has_pending_outbound_fanouts(&group).unwrap());
    assert_retry_delay(&runtime, &group, None);
    let deliveries = runtime.outstanding_welcome_deliveries().unwrap();
    assert!(
        deliveries
            .iter()
            .all(|(_, message)| message.id != rejected.id)
    );
    runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(adapter.publishes().len(), 2);
}

#[tokio::test]
async fn mixed_welcome_retry_cutoff() {
    for welcome_first in [true, false] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("mixed Welcome scheduling key");
        let path = dir.path().join("alice.sqlite");
        let mut alice = session(&path, &key, b"mixed-retry-alice");
        let mut bob = session(dir.path().join("bob.sqlite"), &key, b"mixed-retry-bob");
        let mut carol = session(dir.path().join("carol.sqlite"), &key, b"mixed-retry-carol");
        let group = confirmed_fanout_group(&mut alice, "mixed Welcome retry", vec![]).await;
        let effects = invite_fanout_pair(&mut alice, &group, &mut bob, &mut carol).await;
        let PublishWork::GroupEvolution { msg, welcomes, .. } = &effects.publish[0] else {
            panic!("expected invite");
        };
        let commit = msg.clone();
        assert_eq!(welcomes.len(), 2);
        let unfinished = MockSealer.seal_welcome(&welcomes[0]).await.unwrap();
        let rejected = MockSealer.seal_welcome(&welcomes[1]).await.unwrap();
        let primary = TransportEndpoint("wss://mixed-retry-primary.example".into());
        let secondary = TransportEndpoint("wss://mixed-retry-secondary.example".into());
        let inbox = TransportEndpoint("wss://mixed-retry-inbox.example".into());
        let policy = StaticTransportRouting::new(vec![inbox.clone()])
            .with_inbox_route(bob.self_id(), vec![inbox.clone()])
            .with_inbox_route(carol.self_id(), vec![inbox.clone()])
            .with_group_route(
                group.clone(),
                group.as_slice().to_vec(),
                vec![primary.clone(), secondary.clone()],
            );
        let adapter = RecordingAdapter::default();
        adapter.possibly_exposed(vec![primary, secondary.clone()]);
        let wall = Arc::new(TestWallClock::new(100));
        let mut runtime = fanout_runtime(alice, adapter.clone(), policy.clone(), wall.clone());
        let first = runtime.publish_session_effects(effects).await.unwrap();
        assert_eq!(first.unresolved_publishes.len(), 1);
        assert_eq!(adapter.publishes().len(), 2);
        assert_eq!(
            runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
            Some(30_000),
            "unconfirmed Welcomes must not hide the Commit's durable cutoff"
        );

        // The second Commit attempt confirms MLS, but gives the secondary a
        // 60-second backoff. A real Welcome completion failure retains both
        // continuations; its sibling has a persisted 30-second retry cutoff.
        wall.set(130);
        adapter.possibly_exposed(vec![secondary.clone(), inbox.clone()]);
        runtime.arm_finish_stage_failure(unfinished.id.clone());
        let error = runtime.resume_outbound_fanouts().await.unwrap_err();
        assert!(matches!(
            error.as_engine_error(),
            Some(cgka_traits::EngineError::Storage(
                cgka_traits::storage::StorageError::Busy(_)
            ))
        ));
        let fanouts = runtime.outbound_fanouts_for_group(&group).unwrap();
        assert_eq!(fanouts.len(), 1);
        assert!(matches!(fanouts[0].mls_state(), FanoutMlsState::Confirmed));
        assert_eq!(fanouts[0].request().message, commit);
        assert_eq!(fanouts[0].outcome().accepted_targets, 1);
        assert_eq!(fanouts[0].outcome().outstanding_targets, 1);
        assert_eq!(fanouts[0].pending_post_confirmation_welcomes().len(), 2);
        assert_eq!(
            runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
            None,
            "unfinished Welcome bookkeeping still needs the ordinary scheduler delay"
        );
        drop(runtime);

        let adapter = RecordingAdapter::default();
        let mut runtime = fanout_runtime(
            session(&path, &key, b"mixed-retry-alice"),
            adapter.clone(),
            policy,
            wall.clone(),
        );
        let delivered = runtime.redeliver_welcome(&unfinished.id).await.unwrap();
        assert!(delivered.welcome_failures.is_empty());
        assert_eq!(adapter.publishes()[0].message, unfinished);
        assert_eq!(
            runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
            Some(30_000),
            "the retained Welcome is due at 160, before the secondary at 190"
        );
        if !welcome_first {
            wall.set(140);
            adapter.possibly_exposed(vec![inbox]);
            let failed = runtime.redeliver_welcome(&rejected.id).await.unwrap();
            assert_eq!(failed.welcome_failures.len(), 1);
            assert_eq!(failed.welcome_failures[0].message_id, rejected.id);
            adapter.possibly_exposed(vec![]);
            assert_eq!(
                runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
                Some(50_000),
                "the secondary at 190 precedes the Welcome's new cutoff at 200"
            );
        }

        let cutoff = if welcome_first { 160 } else { 190 };
        wall.set(cutoff - 1);
        assert_retry_delay(&runtime, &group, Some(1_000));
        let prior = adapter.publishes().len();
        wall.set(cutoff);
        assert_retry_delay(&runtime, &group, Some(0));
        let retried = runtime.resume_outbound_fanouts().await.unwrap();
        assert!(retried.failures.is_empty());
        if welcome_first {
            let attempts = adapter.publishes();
            assert_eq!(attempts.len(), prior + 1);
            assert_eq!(attempts[prior].message, rejected);
            assert!(
                retried.pending.is_empty(),
                "the parent Commit already confirmed"
            );
            assert_retry_delay(&runtime, &group, Some(30_000));
            wall.set(189);
            assert_retry_delay(&runtime, &group, Some(1_000));
            runtime.resume_outbound_fanouts().await.unwrap();
            assert_eq!(adapter.publishes().len(), prior + 1);
            wall.set(190);
            runtime.resume_outbound_fanouts().await.unwrap();
        }
        let attempts = adapter.publishes();
        let target_index = prior + usize::from(welcome_first);
        assert_eq!(attempts.len(), target_index + 1);
        assert_eq!(attempts[target_index].message, commit);
        assert_eq!(attempts[target_index].target.endpoints(), &[secondary]);
        assert!(!runtime.has_pending_outbound_fanouts(&group).unwrap());
        if !welcome_first {
            assert!(
                runtime
                    .outstanding_welcome_deliveries()
                    .unwrap()
                    .iter()
                    .any(|(_, message)| message.id == rejected.id)
            );
            wall.set(200);
            let delivered = runtime.redeliver_welcome(&rejected.id).await.unwrap();
            assert!(delivered.welcome_failures.is_empty());
            assert_eq!(adapter.publishes().last().unwrap().message, rejected);
        }
        assert!(runtime.outstanding_welcome_deliveries().unwrap().is_empty());
    }
}
#[derive(Clone, Default)]
struct CrashDuringFanoutPublishAdapter {
    publishes: Arc<Mutex<Vec<TransportPublishRequest>>>,
}

impl CrashDuringFanoutPublishAdapter {
    fn publishes(&self) -> Vec<TransportPublishRequest> {
        self.publishes.lock().unwrap().clone()
    }
}

#[async_trait]
impl TransportAdapter for CrashDuringFanoutPublishAdapter {
    async fn activate_account(
        &self,
        _activation: TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn sync_account_groups(
        &self,
        _sync: TransportGroupSync,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn deactivate_account(
        &self,
        _account_id: &MemberId,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn publish(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        self.publishes.lock().unwrap().push(request);
        // The send-before-side-effect edge (`Attempting`) is already durable
        // for every target when the concurrent publishes run; crash inside
        // the first one polled.
        panic!("simulated process crash during the fanout publish");
    }

    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        Ok(None)
    }
}

#[track_caller]
fn assert_attempted_endpoints(
    publishes: &[TransportPublishRequest],
    expected: &[TransportEndpoint],
) {
    let mut attempted = publishes
        .iter()
        .flat_map(|publish| publish.target.endpoints())
        .collect::<Vec<_>>();
    attempted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut expected = expected.iter().collect::<Vec<_>>();
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(attempted, expected);
}

async fn assert_frozen_fanout_case(
    accept_at: Option<usize>,
    error_at: &[usize],
    error_kind: Option<TransportEndpointFailureKind>,
    expect_unresolved: bool,
) {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot fanout matrix key");
    let mut alice = session(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice-fanout-matrix",
    );
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob-fanout-matrix");
    let group_id = confirmed_fanout_group(
        &mut alice,
        "fanout matrix",
        vec![bob.fresh_key_package().await.unwrap()],
    )
    .await;

    let endpoints = vec![
        TransportEndpoint("wss://fanout-one.example".into()),
        TransportEndpoint("wss://fanout-two.example".into()),
        TransportEndpoint("wss://fanout-three.example".into()),
    ];
    let adapter = RecordingAdapter::default();
    adapter.accept_only_endpoints(
        accept_at
            .map(|index| vec![endpoints[index].clone()])
            .unwrap_or_default(),
    );
    // The production adapter surfaces a rejected/unreachable relay as a
    // whole-call `Err` on that endpoint's single-endpoint publish (an unmet
    // `required_acks: 1` discards the report), so error endpoints model the
    // real contract rather than an `Ok` report with no receipt.
    let error_endpoints = error_at
        .iter()
        .map(|&index| endpoints[index].clone())
        .collect();
    if let Some(kind) = error_kind {
        adapter.fail_endpoints_as(error_endpoints, kind);
    } else {
        adapter.error_for_endpoints(error_endpoints);
    }
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
        .with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            endpoints.clone(),
        );
    let mut runtime = recording_runtime(alice, adapter.clone(), policy);

    let effects = runtime
        .send(rename_group(group_id.clone(), "fanout result"))
        .await
        .unwrap();

    // Every outstanding endpoint is attempted as its own concurrent
    // single-endpoint publish with `required_acks: 1` — the per-endpoint
    // adapter contract — instead of one awaited ack at a time. Completion
    // order is nondeterministic, so compare the attempted set.
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), endpoints.len());
    assert_attempted_endpoints(&publishes, &endpoints);
    assert!(publishes.iter().all(|publish| publish.required_acks == 1));
    assert_eq!(effects.reports.len(), 1);
    assert_eq!(effects.fanout.len(), 1);
    assert_eq!(effects.fanout[0].fanout_complete, !expect_unresolved);
    assert_eq!(
        effects.fanout[0].outstanding_targets,
        if expect_unresolved { error_at.len() } else { 0 }
    );
    assert_eq!(
        runtime.session().outbound_fanouts().unwrap().is_empty(),
        !expect_unresolved,
        "unresolved fanouts must remain durable while terminal fanouts are pruned"
    );

    if accept_at.is_some() {
        assert!(effects.fanout[0].mls_confirmed);
        assert_eq!(effects.fanout[0].accepted_targets, 1);
        assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 2);
        assert_one_confirmation(&effects.pending);
    } else if expect_unresolved {
        assert!(effects.failures.is_empty());
        assert!(matches!(
            effects.unresolved_publishes.as_slice(),
            [marmot_session::UnresolvedPublish {
                reason,
                ..
            }] if *reason == match error_kind {
                Some(TransportEndpointFailureKind::RetryableUnavailable) => {
                    marmot_session::UnresolvedPublishReason::RetryableUnavailable
                }
                _ => marmot_session::UnresolvedPublishReason::AcknowledgementUnknown,
            }
        ));
        assert!(!effects.fanout[0].mls_confirmed);
        assert_eq!(effects.fanout[0].accepted_targets, 0);
        assert_eq!(
            runtime.session().epoch(&group_id).unwrap().0,
            2,
            "the staged MLS transition must remain intact while completion is unknown"
        );
        assert!(effects.pending.is_empty());
    } else {
        assert!(!effects.fanout[0].mls_confirmed);
        assert_eq!(effects.fanout[0].accepted_targets, 0);
        assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 1);
        assert_one_rollback(&effects.pending);
    }

    let privacy_safe = serde_json::to_string(&effects.fanout[0]).unwrap();
    assert!(!privacy_safe.contains("wss://"));
    let publish_count = adapter.publishes().len();
    let duplicate_resume = runtime.resume_outbound_fanouts().await.unwrap();
    assert!(duplicate_resume.reports.is_empty());
    assert!(duplicate_resume.pending.is_empty());
    assert_eq!(adapter.publishes().len(), publish_count);
}

#[tokio::test]
async fn frozen_fanout_first_middle_last_ack_and_all_fail_are_terminal() {
    for accept_at in [Some(0), Some(1), Some(2), None] {
        assert_frozen_fanout_case(accept_at, &[], None, false).await;
    }
}

#[tokio::test]
async fn frozen_fanout_ambiguous_adapter_errors_remain_unresolved() {
    assert_frozen_fanout_case(None, &[0, 1, 2], None, true).await;
}

fn app_fanout_request(
    alice: &AccountDeviceSession,
    group_id: &GroupId,
    id: u8,
    source: &str,
    endpoints: Vec<TransportEndpoint>,
    required_acks: usize,
) -> TransportPublishRequest {
    TransportPublishRequest {
        required_acks,
        account_id: alice.self_id(),
        message: TransportMessage {
            id: MessageId::new(vec![id; 32]),
            payload: vec![id],
            timestamp: Timestamp(100),
            causal_deps: Vec::new(),
            source: TransportSource(source.into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
        },
        target: TransportPublishTarget::Group {
            group_id: group_id.clone(),
            transport_group_id: group_id.as_slice().to_vec(),
            endpoints,
        },
    }
}

#[tokio::test]
async fn terminal_application_fanout_replays_failure_after_restart_before_delete() {
    // None is also the real SDK shape after an earlier ambiguous attempt:
    // reopening must never infer a size proof from the payload or last category.
    // A refusal before sending, over the relay's known limit, proves size too.
    use TransportEndpointFailureKind::{NotExposed, TerminalRejected};
    for (kind, category, size_class) in [
        (
            TerminalRejected,
            TransportEndpointRejectionCategory::Blocked,
            None,
        ),
        (
            TerminalRejected,
            TransportEndpointRejectionCategory::TooLarge,
            None,
        ),
        (
            TerminalRejected,
            TransportEndpointRejectionCategory::TooLarge,
            Some(cgka_traits::EventSizeClass::Under64Kib),
        ),
        (
            NotExposed,
            TransportEndpointRejectionCategory::TooLarge,
            Some(cgka_traits::EventSizeClass::From64To128Kib),
        ),
    ] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("marmot terminal app fanout key");
        let database = dir.path().join("alice.sqlite");
        let mut alice = session(&database, &key, b"alice-terminal-app-fanout");
        let group_id = confirmed_fanout_group(&mut alice, "terminal app fanout", vec![]).await;

        let endpoint = TransportEndpoint("wss://terminal-app-fanout.example".into());
        let message_id = MessageId::new(vec![0xA1; 32]);
        let mut fanout = OutboundFanout::stage(
            app_fanout_request(
                &alice,
                &group_id,
                0xA1,
                "terminal-app-fanout-test",
                vec![endpoint.clone()],
                1,
            ),
            None,
            None,
            100_000,
        )
        .unwrap();
        fanout
            .set_application_message(OutboundApplicationMessage {
                authority: None,
                group_id: group_id.clone(),
                app_event_id: "terminal-app-event".into(),
                source_epoch: EpochId(1),
                retention: AppMessageRetentionDecision::new(100, 0),
                gives_way: false,
                await_failure_projection: false,
            })
            .unwrap();
        fanout.mark_attempt_started_at(0, 100_000).unwrap();
        fanout
            .record_target_failure(
                0,
                TransportEndpointFailure {
                    pre_send: false,
                    size_class,
                    endpoint: endpoint.clone(),
                    reason: "relay rejected the event".into(),
                    kind,
                    rejection_category: Some(category),
                required_pow_difficulty: None },
            )
            .unwrap();
        assert!(fanout.outcome().fanout_complete);
        alice.put_outbound_fanout(&fanout).unwrap();
        drop(alice);
        let alice = session(&database, &key, b"alice-terminal-app-fanout");
        assert_eq!(alice.outbound_fanouts().unwrap(), vec![fanout]);

        let policy = one_ack_routing(&group_id, vec![endpoint]);
        let mut runtime = recording_runtime(alice, RecordingAdapter::default(), policy);

        let effects = runtime.resume_outbound_fanouts().await.unwrap();

        assert!(matches!(
            effects.failures.as_slice(),
            [marmot_session::PublishFailure {
                message_id: failed_message_id,
                reason,
                oversized,
                no_usable_relay: false,
            }] if failed_message_id == &message_id
                && reason == "insufficient publish acknowledgements"
                && *oversized == size_class.map(|size_class| marmot_session::OversizedEvent {
                    artifact: marmot_session::OversizedArtifact::ApplicationMessage, size_class,
                })
        ));
        assert!(matches!(
            effects.failed_app_messages.as_slice(),
            [marmot_session::FailedApplicationMessage {
                group_id: failed_group_id,
                app_event_id,
                message_id: failed_message_id,
                reason,
            }] if failed_group_id == &group_id
                && app_event_id == "terminal-app-event"
                && failed_message_id == &message_id
                && reason == "insufficient publish acknowledgements"
        ));
        assert!(runtime.session().outbound_fanouts().unwrap().is_empty());
    }
}

#[tokio::test]
async fn await_failure_projection_fanout_replays_until_acknowledged() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot await failure projection key");
    let mut alice = session(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice-await-failure-projection",
    );
    let group_id = confirmed_fanout_group(&mut alice, "await failure projection", vec![]).await;
    let endpoint = TransportEndpoint("wss://await-failure.example".into());
    let mut fanout = OutboundFanout::stage(
        app_fanout_request(
            &alice,
            &group_id,
            0x47,
            "await-failure-fanout",
            vec![endpoint.clone()],
            1,
        ),
        None,
        None,
        100_000,
    )
    .unwrap();
    fanout
        .set_application_message(OutboundApplicationMessage {
            authority: None,
            group_id: group_id.clone(),
            app_event_id: "history-delivery-event".into(),
            source_epoch: EpochId(1),
            retention: AppMessageRetentionDecision::new(100, 0),
            gives_way: false,
            await_failure_projection: true,
        })
        .unwrap();
    fanout.mark_attempt_started_at(0, 100_000).unwrap();
    fanout
        .record_target_failure(
            0,
            TransportEndpointFailure {
                pre_send: false,
                size_class: None,
                endpoint: endpoint.clone(),
                reason: "relay rejected the event".into(),
                kind: TransportEndpointFailureKind::TerminalRejected,
                rejection_category: Some(TransportEndpointRejectionCategory::Blocked),
                required_pow_difficulty: None,
            },
        )
        .unwrap();
    let message_id = fanout.message_id().clone();
    alice.put_outbound_fanout(&fanout).unwrap();

    let adapter = RecordingAdapter::default();
    let policy = one_ack_routing(&group_id, vec![endpoint]);
    let mut runtime = recording_runtime(alice, adapter.clone(), policy);

    assert!(runtime.has_pending_outbound_fanouts(&group_id).unwrap());
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group_id).unwrap(),
        None
    );

    let first = runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(
        first.failures,
        [marmot_session::PublishFailure {
            oversized: None,
            no_usable_relay: false,
            message_id: message_id.clone(),
            reason: "insufficient publish acknowledgements".into(),
        }]
    );
    assert_eq!(
        first.failed_app_messages,
        [marmot_session::FailedApplicationMessage {
            group_id: group_id.clone(),
            app_event_id: "history-delivery-event".into(),
            message_id: message_id.clone(),
            reason: "insufficient publish acknowledgements".into(),
        }]
    );
    assert!(adapter.publishes().is_empty());
    assert_eq!(runtime.session().outbound_fanouts().unwrap().len(), 1);

    // Without acknowledgement, a second resume replays the same failure and
    // PublishFailure classification again without re-publishing.
    let second = runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(second.failures, first.failures);
    assert_eq!(second.failed_app_messages, first.failed_app_messages);
    assert!(adapter.publishes().is_empty());

    // Once acknowledged, the terminal fanout is deleted and no longer replays.
    runtime
        .acknowledge_failed_app_messages(&second.failed_app_messages)
        .unwrap();
    assert!(runtime.session().outbound_fanouts().unwrap().is_empty());
    assert!(!runtime.has_pending_outbound_fanouts(&group_id).unwrap());
    let after_ack = runtime.resume_outbound_fanouts().await.unwrap();
    assert!(after_ack.failures.is_empty());
    assert!(after_ack.failed_app_messages.is_empty());
}

#[tokio::test]
async fn has_pending_outbound_fanouts_stays_true_when_accepted_app_message_has_detached_secondary_target()
 {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot accepted detached secondary key");
    let mut alice = session(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice-accepted-detached-secondary",
    );
    let group_id = confirmed_fanout_group(&mut alice, "accepted detached secondary", vec![]).await;
    let fast = TransportEndpoint("wss://relay-fast.example".into());
    let slow = TransportEndpoint("wss://relay-slow.example".into());
    let mut fanout = OutboundFanout::stage(
        app_fanout_request(
            &alice,
            &group_id,
            0x48,
            "detached-secondary-app-event",
            vec![fast.clone(), slow.clone()],
            1,
        ),
        None,
        None,
        100_000,
    )
    .unwrap();
    fanout
        .set_application_message(OutboundApplicationMessage {
            authority: None,
            group_id: group_id.clone(),
            app_event_id: "detached-secondary-app-event".into(),
            source_epoch: EpochId(1),
            retention: AppMessageRetentionDecision::new(100, 0),
            gives_way: false,
            await_failure_projection: true,
        })
        .unwrap();
    alice.put_outbound_fanout(&fanout).unwrap();

    let adapter = RecordingAdapter::default();
    let gate = adapter.gate_endpoint(slow.clone());
    let policy = one_ack_routing(&group_id, vec![fast, slow]);
    let wall = Arc::new(TestWallClock::new(200_000));
    let mut runtime = fanout_runtime(alice, adapter, policy, wall);
    runtime.set_detached_outbound_fanout_tails(true);

    // Fast target accepts immediately (quorum met, `outcome.accepted_targets == 1`)
    // while slow target detaches into an in-flight secondary tail (`fanout_complete == false`).
    let _resumed = runtime.resume_outbound_fanouts().await.unwrap();
    let tails = runtime.take_prepared_outbound_fanout_tails();
    assert_eq!(tails.len(), 1, "slow target must detach as a secondary tail");
    assert!(
        runtime.has_pending_outbound_fanouts(&group_id).unwrap(),
        "an accepted application message with a detached secondary target must still count as pending"
    );
    gate.add_permits(1);
    for tail in tails {
        let completed = tail.run().await;
        runtime.finish_outbound_fanout_tail(completed).unwrap();
    }
}

#[tokio::test]
async fn terminally_failed_queued_app_message_is_retired_instead_of_rearmed() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot terminal queued app key");
    let mut alice = session(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice-terminal-queued-app",
    );
    let sender_hex = hex::encode(alice.self_id().as_slice());
    let group_id = confirmed_fanout_group(&mut alice, "terminal queued app", vec![]).await;

    let endpoint = TransportEndpoint("wss://terminal-queued-app.example".into());
    let adapter = RecordingAdapter::default();
    adapter.fail_endpoints_as(
        vec![endpoint.clone()],
        TransportEndpointFailureKind::TerminalRejected,
    );
    let policy = one_ack_routing(&group_id, vec![endpoint]);
    let mut runtime = recording_runtime(alice, adapter.clone(), policy);

    let queued = runtime
        .queue_app_message_with_audit_context(
            group_id.clone(),
            app_payload_for(&sender_hex, b"terminal queued message"),
            None,
            Default::default(),
        )
        .await
        .unwrap();
    assert!(queued.failures.is_empty());
    assert!(adapter.publishes().is_empty());

    let failed = runtime.advance_convergence(&group_id).await.unwrap();
    assert_eq!(failed.failed_app_messages.len(), 1);
    let publish_count = adapter.publishes().len();
    assert_eq!(publish_count, 1);

    let repeated = runtime.advance_convergence(&group_id).await.unwrap();
    assert!(repeated.failed_app_messages.is_empty());
    assert_eq!(
        adapter.publishes().len(),
        publish_count,
        "a terminally failed queued intent must not regenerate on the next convergence pass"
    );
}

#[tokio::test]
async fn queued_app_message_with_missing_route_remains_retryable() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot queued app missing route key");
    let mut alice = session(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice-queued-app-missing-route",
    );
    let sender_hex = hex::encode(alice.self_id().as_slice());
    let group_id = confirmed_fanout_group(&mut alice, "queued app missing route", vec![]).await;

    let mut runtime = AccountDeviceRuntime::new(
        alice,
        RecordingAdapter::default(),
        StaticTransportRouting::new(Vec::new()),
        RecordingKeyPackages::default(),
    );
    runtime
        .queue_app_message_with_audit_context(
            group_id.clone(),
            app_payload_for(&sender_hex, b"wait for a route"),
            None,
            Default::default(),
        )
        .await
        .unwrap();

    let failed = runtime.advance_convergence(&group_id).await.unwrap();
    assert_eq!(failed.failures.len(), 1);
    assert!(failed.failed_app_messages.is_empty());
    assert!(
        runtime.has_queued_outbound_intents(&group_id).unwrap(),
        "a routing failure has not proved terminal delivery failure"
    );
}

#[tokio::test]
async fn deferred_fanout_blocks_newer_sends_but_not_convergence_settlement() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot ordered fanout key");
    let alice_clock = manual_convergence_clock();
    let mut alice = session_with_convergence_clock(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice-ordered-fanout",
        alice_clock.clone(),
    );
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob-ordered-fanout");
    let group_id = joined_fanout_group(&mut alice, &mut bob, "ordered fanout").await;

    buffer_peer_update(&mut alice, &mut bob, &group_id).await;
    assert!(alice.has_pending_convergence_inputs(&group_id).unwrap());

    queue_fanout_message(&mut alice, &group_id, b"newer queued message").await;

    let unrelated = alice
        .create_group(group_request("unrelated fanout", vec![]))
        .await
        .unwrap();
    let [PublishWork::GroupCreated { pending, .. }] = unrelated.effects.publish.as_slice() else {
        panic!("expected founding group publication");
    };
    alice.confirm_published(*pending).await.unwrap();

    let endpoint = TransportEndpoint("wss://ordered-fanout.example".into());
    let blocked = TransportEndpoint("wss://ordered-fanout-blocked.example".into());
    let make_request = |group_id: &GroupId, id, endpoints: Vec<TransportEndpoint>| {
        let required = endpoints.len();
        app_fanout_request(
            &alice,
            group_id,
            id,
            "ordered-fanout-test",
            endpoints,
            required,
        )
    };
    let mut older = OutboundFanout::stage(
        make_request(&group_id, 1, vec![endpoint.clone(), blocked.clone()]),
        None,
        None,
        100_000,
    )
    .unwrap();
    accept_first_target_expose_second(&mut older, blocked, "acknowledgement unknown");
    let newer = OutboundFanout::stage(
        make_request(&group_id, 2, vec![endpoint.clone()]),
        None,
        None,
        100_001,
    )
    .unwrap();
    let other = OutboundFanout::stage(
        make_request(&unrelated.group_id, 3, vec![endpoint.clone()]),
        None,
        None,
        100_002,
    )
    .unwrap();
    alice.put_outbound_fanout(&older).unwrap();
    alice.put_outbound_fanout(&newer).unwrap();
    alice.put_outbound_fanout(&other).unwrap();
    let convergence_delay = alice
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .unwrap()
        .expect("buffered commit must open a convergence pass");

    let adapter = RecordingAdapter::default();
    let wall = Arc::new(TestWallClock::new(100));
    let policy = one_ack_routing(&group_id, vec![endpoint]);
    let mut runtime = fanout_runtime(alice, adapter.clone(), policy, wall);

    alice_clock.advance_ms(convergence_delay.saturating_add(1));

    let effects = runtime.advance_convergence(&group_id).await.unwrap();

    assert!(effects.reports.is_empty());
    assert!(adapter.publishes().is_empty());
    assert!(
        !runtime.has_pending_convergence_inputs(&group_id).unwrap(),
        "the older transport fanout must not wedge convergence settlement"
    );
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group_id).unwrap(),
        Some(30_000),
        "the later NotAttempted fanout must not pull the older retry cutoff forward"
    );
    let stored = runtime.outbound_fanouts_for_group(&group_id).unwrap();
    assert_eq!(stored.len(), 2);
    assert_eq!(
        stored[1].target_status(0),
        Some(FanoutTargetStatus::NotAttempted),
        "the newer event must remain untouched until the older obligation is retryable"
    );
    assert!(
        runtime.has_queued_outbound_intents(&group_id).unwrap(),
        "newer queued outbound work must remain behind the older durable fanout"
    );

    runtime.resume_outbound_fanouts().await.unwrap();
    let attempts = adapter.publishes();
    assert_eq!(attempts.len(), 1);
    assert_eq!(&attempts[0].message, &other.request().message);
    assert_eq!(attempts[0].target, other.request().target);
}

#[tokio::test]
async fn met_quorum_secondary_retry_allows_queued_app_after_convergence() {
    assert_met_quorum_secondary_retry(false).await;
}

#[tokio::test]
async fn met_quorum_tail_does_not_hide_newer_unmet_quorum_fanout() {
    assert_met_quorum_secondary_retry(true).await;
}

/// Exercise both replication-only debt and an unsafe publication hidden behind it.
async fn assert_met_quorum_secondary_retry(newer_below_quorum: bool) {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot met quorum ordered fanout key");
    let alice_path = dir.path().join("alice.sqlite");
    let audit_path = dir.path().join("application-audit.jsonl");
    let alice_clock = manual_convergence_clock();
    let open_alice = || {
        let session = session_with_convergence_clock(
            &alice_path,
            &key,
            b"alice-met-quorum-order",
            alice_clock.clone(),
        );
        session
            .audit_recorder()
            .swap(v5_audit_recorder(&audit_path));
        session
    };
    let mut alice = open_alice();
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob-met-quorum-order");
    let group_id = joined_fanout_group(&mut alice, &mut bob, "met quorum ordered fanout").await;

    buffer_peer_update(&mut alice, &mut bob, &group_id).await;

    queue_fanout_message(&mut alice, &group_id, b"queued behind met quorum").await;
    let healthy = TransportEndpoint("wss://met-quorum-healthy.example".into());
    let secondary = TransportEndpoint("wss://met-quorum-secondary.example".into());
    let older_id = MessageId::new(vec![0xA1; 32]);
    let mut older = OutboundFanout::stage(
        app_fanout_request(
            &alice,
            &group_id,
            0xA1,
            "met-quorum-order-test",
            vec![healthy.clone(), secondary.clone()],
            1,
        ),
        None,
        None,
        100_000,
    )
    .unwrap();
    accept_first_target_expose_second(&mut older, secondary.clone(), "acknowledgement unknown");
    assert_eq!(older.outcome().accepted_targets, 1);
    assert_eq!(older.outcome().outstanding_targets, 1);
    alice.put_outbound_fanout(&older).unwrap();
    let newer_id = MessageId::new(vec![0xA2; 32]);
    if newer_below_quorum {
        let mut request = older.request().clone();
        request.message.id = newer_id.clone();
        request.message.payload = vec![0xA2];
        request.required_acks = 2;
        let mut newer = OutboundFanout::stage(request, None, None, 100_001).unwrap();
        accept_first_target_expose_second(
            &mut newer,
            secondary.clone(),
            "second required acknowledgement unknown",
        );
        alice.put_outbound_fanout(&newer).unwrap();
    }
    let convergence_delay = alice
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .unwrap()
        .expect("buffered update must open a convergence pass");

    let adapter = RecordingAdapter::default();
    adapter.possibly_exposed(vec![secondary.clone()]);
    let wall = Arc::new(TestWallClock::new(100));
    let policy = one_ack_routing(&group_id, vec![healthy.clone(), secondary.clone()]);
    let mut runtime = fanout_runtime(alice, adapter.clone(), policy.clone(), wall.clone());

    alice_clock.advance_ms(convergence_delay.saturating_add(1));
    let held = runtime.advance_convergence(&group_id).await.unwrap();
    assert_eq!(
        held.published_app_messages.len(),
        usize::from(!newer_below_quorum)
    );
    let early_app_id = held
        .published_app_messages
        .first()
        .map(|message| message.message_id.clone());
    let early_publishes = adapter.publishes();
    assert_eq!(
        early_publishes.len(),
        if newer_below_quorum { 0 } else { 2 }
    );
    if let Some(app_id) = &early_app_id {
        assert!(
            early_publishes
                .iter()
                .all(|publish| &publish.message.id == app_id)
        );
        assert!(
            early_publishes
                .iter()
                .any(|publish| publish.target.endpoints() == [healthy.clone()])
        );
        assert!(
            early_publishes
                .iter()
                .any(|publish| publish.target.endpoints() == [secondary.clone()])
        );
    }
    assert!(!runtime.has_pending_convergence_inputs(&group_id).unwrap());
    assert_eq!(
        runtime.has_queued_outbound_intents(&group_id).unwrap(),
        newer_below_quorum
    );
    let retained = runtime.outbound_fanouts_for_group(&group_id).unwrap();
    let retained_old = retained
        .iter()
        .find(|fanout| fanout.message_id() == &older_id)
        .unwrap();
    assert_eq!(retained_old.request(), older.request());
    assert_eq!(
        retained_old.target_status(0),
        Some(FanoutTargetStatus::Accepted)
    );
    assert_eq!(
        retained_old.target_status(1),
        Some(FanoutTargetStatus::PossiblyExposed)
    );
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group_id).unwrap(),
        Some(30_000),
    );

    drop(runtime);
    let mut runtime = fanout_runtime(open_alice(), adapter.clone(), policy, wall.clone());
    assert_eq!(
        runtime.has_queued_outbound_intents(&group_id).unwrap(),
        newer_below_quorum
    );
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group_id).unwrap(),
        Some(30_000),
    );
    let deferred = runtime.resume_outbound_fanouts().await.unwrap();
    assert!(
        deferred
            .published_app_messages
            .iter()
            .all(|published| Some(&published.message_id) == early_app_id.as_ref())
    );
    assert_eq!(adapter.publishes().len(), early_publishes.len());

    adapter.possibly_exposed(Vec::new());
    wall.set(130);
    let released = runtime.advance_convergence(&group_id).await.unwrap();
    let publishes = adapter.publishes();
    assert_eq!(released.published_app_messages.len(), 1);
    let app_id = released.published_app_messages[0].message_id.clone();
    assert_eq!(
        publishes.len(),
        early_publishes.len() + if newer_below_quorum { 4 } else { 2 }
    );
    assert_eq!(publishes[early_publishes.len()].message.id, older_id);
    assert_eq!(
        publishes[early_publishes.len()].message.payload,
        older.request().message.payload
    );
    assert_eq!(
        publishes[early_publishes.len()].target.endpoints(),
        std::slice::from_ref(&secondary)
    );
    if newer_below_quorum {
        assert_eq!(publishes[1].message.id, newer_id);
        assert_eq!(
            publishes[1].target.endpoints(),
            std::slice::from_ref(&secondary)
        );
        assert!(
            publishes[2..]
                .iter()
                .all(|publish| publish.message.id == app_id)
        );
    } else {
        assert_eq!(early_app_id.as_ref(), Some(&app_id));
        assert_eq!(publishes[early_publishes.len() + 1].message.id, app_id);
        assert_eq!(
            publishes[early_publishes.len() + 1].message.payload,
            early_publishes[0].message.payload
        );
        assert_eq!(
            publishes[early_publishes.len() + 1].target.endpoints(),
            &[secondary]
        );
    }
    assert!(!runtime.has_queued_outbound_intents(&group_id).unwrap());
    runtime
        .acknowledge_published_app_messages(&released.published_app_messages)
        .unwrap();

    let repeated = runtime.advance_convergence(&group_id).await.unwrap();
    assert!(repeated.published_app_messages.is_empty());
    assert_eq!(adapter.publishes().len(), publishes.len());
    drop(runtime);
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!audit.contains("queued behind met quorum"));
    assert!(!audit.contains("wss://"));
    assert!(!audit.contains(&hex::encode(group_id.as_slice())));
    let rows = audit
        .lines()
        .map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).expect("strict v5 row");
            serde_json::from_str::<serde_json::Value>(line).unwrap()
        })
        .collect::<Vec<_>>();
    let queued = rows
        .iter()
        .find(|row| {
            row["event"]["type"] == "send_outcome" && row["event"]["result_kind"] == "queued"
        })
        .expect("queued admission audit");
    let operation = queued["event"]["record_context"]["operation_ref"]
        .as_str()
        .unwrap();
    let correlated = rows
        .iter()
        .filter(|row| row["event"]["record_context"]["operation_ref"].as_str() == Some(operation))
        .collect::<Vec<_>>();
    assert_eq!(
        correlated
            .iter()
            .filter(|row| row["event"]["type"] == "send_outcome"
                && row["event"]["result_kind"] == "application_message")
            .count(),
        1
    );
    assert_eq!(
        correlated
            .iter()
            .filter(|row| row["event"]["type"] == "publish_outcome")
            .count(),
        if newer_below_quorum { 1 } else { 2 },
        "queue admission, preparation, first publication and retained retry must share one operation"
    );
}

#[tokio::test]
async fn ambiguous_commit_retries_exact_event_after_restart_and_peer_can_advance() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-unknown-retry.sqlite");
    let key_text = "marmot unknown retry key";
    let key = raw_test_key(key_text);
    let mut alice = session(&alice_path, &key, b"alice-unknown-retry");
    let bob_clock = manual_convergence_clock();
    let mut bob = session_with_convergence_clock(
        dir.path().join("bob-unknown-retry.sqlite"),
        &key,
        b"bob-unknown-retry",
        bob_clock.clone(),
    );
    let group_id = joined_fanout_group(&mut alice, &mut bob, "unknown retry").await;

    let endpoint = TransportEndpoint("wss://unknown-retry.example".into());
    let adapter = RecordingAdapter::default();
    let transport_event_id = MessageId::new(vec![0xE7; 32]);
    adapter.report_message_id_next(transport_event_id.clone());
    adapter.report_message_id_next(transport_event_id.clone());
    adapter.possibly_exposed(vec![endpoint.clone()]);
    let policy = StaticTransportRouting::new(vec![TransportEndpoint(
        "wss://unknown-retry-inbox.example".into(),
    )])
    .with_group_route(
        group_id.clone(),
        group_id.as_slice().to_vec(),
        vec![endpoint],
    );
    let wall = Arc::new(TestWallClock::new(100_000));
    let mut runtime = fanout_runtime(alice, adapter.clone(), policy.clone(), wall.clone());

    let unresolved = runtime
        .send(rename_group(group_id.clone(), "possibly exposed"))
        .await
        .unwrap();
    assert!(unresolved.pending.is_empty());
    assert_eq!(unresolved.unresolved_publishes.len(), 1);
    assert_eq!(
        unresolved.unresolved_publishes[0].message_id,
        transport_event_id
    );
    let first_attempt = adapter.publishes()[0].clone();

    // The endpoint could have forwarded these exact bytes even though its OK
    // was lost. A peer applying them proves sender rollback would split state.
    bob.ingest(first_attempt.message.clone()).await.unwrap();
    let convergence_delay = bob
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .unwrap()
        .expect("buffered commit must open a convergence pass");
    bob_clock.advance_ms(convergence_delay.saturating_add(1));
    bob.advance_convergence(&group_id).await.unwrap();
    assert_eq!(bob.epoch(&group_id).unwrap().0, 2);
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 2);
    drop(runtime);

    adapter.error_for_endpoints(Vec::new());
    let reopened = session(
        &alice_path,
        &raw_test_key(key_text),
        b"alice-unknown-retry",
    );
    let mut restarted = fanout_runtime(reopened, adapter.clone(), policy, wall.clone());

    let deferred = restarted.resume_outbound_fanouts().await.unwrap();
    assert!(deferred.reports.is_empty());
    assert_eq!(adapter.publishes().len(), 1);

    wall.set(100_030);
    let recovered = restarted.resume_outbound_fanouts().await.unwrap();
    assert_one_confirmation(&recovered.pending);
    assert_eq!(restarted.session().epoch(&group_id).unwrap().0, 2);
    assert_eq!(recovered.reports[0].message_id, transport_event_id);
    assert!(restarted.session().outbound_fanouts().unwrap().is_empty());
    let attempts = adapter.publishes();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].message.id, attempts[1].message.id);
    assert_eq!(attempts[0].message.payload, attempts[1].message.payload);
}

#[tokio::test]
async fn ambiguous_application_publish_is_retained_without_definite_failure() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot unknown app message key");
    let mut alice = session(
        dir.path().join("alice-unknown-app.sqlite"),
        &key,
        b"alice-unknown-app",
    );
    let mut bob = session(
        dir.path().join("bob-unknown-app.sqlite"),
        &key,
        b"bob-unknown-app",
    );
    let alice_id = alice.self_id();
    let alice_hex = hex::encode(alice_id.as_slice());
    let group_id = joined_fanout_group(&mut alice, &mut bob, "unknown app message").await;
    let endpoint = TransportEndpoint("wss://unknown-app.example".into());
    let adapter = RecordingAdapter::default();
    let transport_event_id = MessageId::new(vec![0xA7; 32]);
    adapter.report_message_id_next(transport_event_id.clone());
    adapter.possibly_exposed(vec![endpoint.clone()]);
    let policy = StaticTransportRouting::new(vec![TransportEndpoint(
        "wss://unknown-app-inbox.example".into(),
    )])
    .with_group_route(
        group_id.clone(),
        group_id.as_slice().to_vec(),
        vec![endpoint],
    );
    let mut runtime = recording_runtime(alice, adapter, policy);
    let payload = app_payload_for(&alice_hex, b"only one semantic message");
    let app_event_id = MarmotAppEvent::decode(&payload).unwrap().id;

    let effects = runtime
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();

    assert!(effects.failures.is_empty());
    assert!(effects.published_app_messages.is_empty());
    assert_eq!(effects.unresolved_app_messages.len(), 1);
    assert_eq!(effects.unresolved_app_messages[0].group_id, group_id);
    assert_eq!(
        effects.unresolved_app_messages[0].app_event_id,
        app_event_id
    );
    assert_eq!(
        effects.unresolved_app_messages[0].message_id,
        transport_event_id
    );
    assert_eq!(
        effects.unresolved_app_messages[0].reason,
        marmot_session::UnresolvedPublishReason::AcknowledgementUnknown
    );
    assert_eq!(runtime.session().outbound_fanouts().unwrap().len(), 1);
}

#[tokio::test]
async fn legacy_create_seal_refusal_reopens_as_a_solo_group() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot refused create key");
    let alice_path = dir.path().join("alice-refused-create.sqlite");
    let alice_identity = b"alice-refused-create";
    let sealer = Arc::new(SwitchableSealer::default());
    sealer.fail.store(true, Ordering::SeqCst);
    let alice = AccountDeviceSession::open(
        mock_session_config(&alice_path, &key, alice_identity, sealer)
            .legacy_compatibility_profile(),
    )
    .unwrap();
    let alice_id = alice.self_id();
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob-refused-create");
    let bob_id = bob.self_id();
    let relay = TransportEndpoint("wss://refused-create.example".into());
    let adapter = RecordingAdapter::default();
    let policy = StaticTransportRouting::new(vec![relay.clone()])
        .with_inbox_route(bob_id.clone(), vec![relay.clone()]);
    let mut runtime = recording_runtime(alice, adapter.clone(), policy.clone());

    let created = runtime
        .prepare_create_group(
            group_request(
                "refused create",
                vec![bob.fresh_key_package().await.unwrap()],
            ),
            CreateGroupOptions::default(),
            Default::default(),
        )
        .await
        .unwrap();
    let group_id = created.group_id;
    let [PublishWork::GroupCreated { welcomes, .. }] = created.effects.publish.as_slice() else {
        panic!("expected pending legacy create");
    };
    let [welcome] = welcomes.as_slice() else {
        panic!("expected one legacy create Welcome");
    };
    let local_id = welcome.local_id.clone();
    assert_eq!(
        runtime.session().stored_message_state(&local_id).unwrap(),
        Some(cgka_traits::MessageState::Sent),
    );
    let error = runtime
        .publish_prepared_session_effects_with_audit_context(created.effects, Default::default())
        .await
        .unwrap_err();
    assert!(matches!(
        error.as_engine_error(),
        Some(cgka_traits::EngineError::Peeler(PeelerError::WrapFailed(reason)))
            if reason == "test sealer refuses Welcomes"
    ));
    assert!(adapter.publishes().is_empty());
    drop(runtime);

    let reopened = session(&alice_path, &key, alice_identity);
    assert_eq!(reopened.live_group_ids().unwrap(), vec![group_id.clone()]);
    assert!(reopened.outbound_fanouts().unwrap().is_empty());
    assert_eq!(reopened.stored_message_state(&local_id).unwrap(), None);
    assert!(matches!(
        reopened.epoch_state(&group_id),
        Some(cgka_traits::EpochState::Stable { epoch: EpochId(0) })
    ));
    let members = reopened.members(&group_id).unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].id, alice_id);

    let mut restarted = AccountDeviceRuntime::new(
        reopened,
        adapter,
        policy.with_group_route(group_id.clone(), group_id.as_slice().to_vec(), vec![relay]),
        RecordingKeyPackages::default(),
    );
    let sent = restarted
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob.fresh_key_package().await.unwrap()],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert_one_confirmation(&sent.pending);
    assert_eq!(restarted.session().epoch(&group_id).unwrap(), EpochId(1));
    let members = restarted.members(&group_id).unwrap();
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|member| member.id == bob_id));
}

#[tokio::test]
async fn ambiguous_legacy_create_welcome_confirms_after_restart_with_exact_retry() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-create-unknown.sqlite");
    let key_text = "marmot unknown create key";
    let key = raw_test_key(key_text);
    let alice = session(&alice_path, &key, b"alice-create-unknown");
    let mut bob = session(
        dir.path().join("bob-create-unknown.sqlite"),
        &key,
        b"bob-create-unknown",
    );
    let bob_id = bob.self_id();
    let endpoint = TransportEndpoint("wss://create-unknown.example".into());
    let adapter = RecordingAdapter::default();
    let transport_event_id = MessageId::new(vec![0xC7; 32]);
    adapter.report_message_id_next(transport_event_id.clone());
    adapter.report_message_id_next(transport_event_id.clone());
    adapter.possibly_exposed(vec![endpoint.clone()]);
    let policy = StaticTransportRouting::new(vec![endpoint.clone()])
        .with_inbox_route(bob_id, vec![endpoint]);
    let wall = Arc::new(TestWallClock::new(200_000));
    let mut runtime = fanout_runtime(alice, adapter.clone(), policy.clone(), wall.clone());

    let (group_id, unresolved) = runtime
        .create_group(group_request("unknown create", vec![bob.fresh_key_package().await.unwrap()]))
        .await
        .unwrap();
    assert!(unresolved.pending.is_empty());
    assert_eq!(unresolved.unresolved_publishes.len(), 1);
    assert_eq!(runtime.session().outbound_fanouts().unwrap().len(), 1);
    let first_attempt = adapter.publishes()[0].clone();
    drop(runtime);

    adapter.possibly_exposed(Vec::new());
    let reopened = session(
        &alice_path,
        &raw_test_key(key_text),
        b"alice-create-unknown",
    );
    let mut restarted = fanout_runtime(reopened, adapter.clone(), policy, wall.clone());
    wall.set(200_030);

    let recovered = restarted.resume_outbound_fanouts().await.unwrap();
    assert!(
        matches!(
            recovered.pending.as_slice(),
            [PendingResolution::Confirmed { .. }]
        ),
        "recovered effects: {recovered:?}; fanouts: {:?}; quarantined: {:?}",
        restarted.session().outbound_fanouts().unwrap(),
        restarted.session().quarantined_groups()
    );
    assert_eq!(restarted.session().epoch(&group_id).unwrap().0, 1);
    let attempts = adapter.publishes();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].message, attempts[1].message);
    assert_eq!(recovered.reports[0].message_id, transport_event_id);
    bob.ingest(first_attempt.message).await.unwrap();
}

#[tokio::test]
async fn ambiguous_invite_commit_recovery_publishes_its_frozen_welcome() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-invite-unknown.sqlite");
    let key_text = "marmot unknown invite key";
    let key = raw_test_key(key_text);
    let mut alice = session(&alice_path, &key, b"alice-invite-unknown");
    let mut bob = session(
        dir.path().join("bob-invite-unknown.sqlite"),
        &key,
        b"bob-invite-unknown",
    );
    let mut carol = session(
        dir.path().join("carol-invite-unknown.sqlite"),
        &key,
        b"carol-invite-unknown",
    );
    let carol_id = carol.self_id();
    let group_id = confirmed_fanout_group(
        &mut alice,
        "unknown invite",
        vec![bob.fresh_key_package().await.unwrap()],
    )
    .await;

    let group_endpoint = TransportEndpoint("wss://invite-commit.example".into());
    let inbox_endpoint = TransportEndpoint("wss://invite-welcome.example".into());
    let adapter = RecordingAdapter::default();
    adapter.possibly_exposed(vec![group_endpoint.clone()]);
    let policy = StaticTransportRouting::new(vec![inbox_endpoint.clone()])
        .with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![group_endpoint.clone()],
        )
        .with_inbox_route(carol_id, vec![inbox_endpoint.clone()]);
    let wall = Arc::new(TestWallClock::new(300_000));
    let mut runtime = fanout_runtime(alice, adapter.clone(), policy.clone(), wall.clone());

    let unresolved = runtime
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol.fresh_key_package().await.unwrap()],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert!(unresolved.pending.is_empty());
    assert_eq!(unresolved.unresolved_publishes.len(), 1);
    let original_commit = adapter.publishes()[0].message.clone();
    drop(runtime);

    adapter.possibly_exposed(Vec::new());
    adapter.accept_only_endpoints(vec![group_endpoint, inbox_endpoint]);
    let reopened = session(
        &alice_path,
        &raw_test_key(key_text),
        b"alice-invite-unknown",
    );
    let mut restarted = fanout_runtime(reopened, adapter.clone(), policy, wall.clone());
    wall.set(300_030);

    let recovered = restarted.resume_outbound_fanouts().await.unwrap();
    assert_one_confirmation(&recovered.pending);
    let attempts = adapter.publishes();
    assert_eq!(
        attempts.len(),
        3,
        "commit retry must release the frozen Welcome"
    );
    assert_eq!(attempts[1].message, original_commit);
    let recovered_welcome = attempts
        .iter()
        .find(|attempt| matches!(attempt.message.envelope, TransportEnvelope::Welcome { .. }))
        .expect("confirmed invite must publish its Welcome")
        .message
        .clone();
    carol.ingest(recovered_welcome).await.unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap().0, 2);
}

#[tokio::test]
async fn ambiguous_disband_recovery_preserves_terminal_pending_kind() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-disband-unknown.sqlite");
    let key_text = "marmot unknown disband key";
    let key = raw_test_key(key_text);
    let mut alice = current_session(&alice_path, &key, b"alice-disband-unknown");
    let created = alice
        .create_group(group_request("unknown disband", vec![]))
        .await
        .unwrap();
    let group_id = created.group_id;
    alice
        .send(SendIntent::Disband {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();

    let endpoint = TransportEndpoint("wss://disband-unknown.example".into());
    let adapter = RecordingAdapter::default();
    adapter.possibly_exposed(vec![endpoint.clone()]);
    let policy = one_ack_routing(&group_id, vec![endpoint.clone()]);
    let wall = Arc::new(TestWallClock::new(400_000));
    let mut runtime = fanout_runtime(alice, adapter.clone(), policy.clone(), wall.clone());

    let unresolved = runtime.advance_convergence(&group_id).await.unwrap();
    assert_eq!(unresolved.unresolved_publishes.len(), 1);
    assert!(unresolved.pending.is_empty());
    let original_commit = adapter.publishes()[0].message.clone();
    drop(runtime);

    adapter.possibly_exposed(Vec::new());
    adapter.accept_only_endpoints(vec![endpoint]);
    let reopened = current_session(
        &alice_path,
        &raw_test_key(key_text),
        b"alice-disband-unknown",
    );
    let mut restarted = fanout_runtime(reopened, adapter.clone(), policy, wall.clone());
    wall.set(400_030);

    let recovered = restarted.resume_outbound_fanouts().await.unwrap();
    assert_one_confirmation(&recovered.pending);
    assert!(
        recovered.pending_convergence.contains(&group_id),
        "disband confirmation must schedule its terminal convergence pass"
    );
    let attempts = adapter.publishes();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[1].message, original_commit);
}

/// The production-adapter partial-accept shape: one relay accepts while its
/// siblings surface whole-call `Err`s. The accepted endpoint must stay
/// accepted and confirm pending MLS state — sibling errors must never read as
/// "everything failed".
#[tokio::test]
async fn frozen_fanout_partial_accept_with_sibling_adapter_errors_confirms_mls() {
    assert_frozen_fanout_case(Some(0), &[1, 2], None, true).await;
    assert_frozen_fanout_case(Some(2), &[0, 1], None, true).await;
    // Accepted + explicit rejection + acknowledgement-unknown remains
    // confirmed while retaining only the unresolved endpoint.
    assert_frozen_fanout_case(Some(0), &[2], None, true).await;
}

#[tokio::test]
async fn frozen_fanout_typed_unavailable_is_retryable_but_rejection_is_terminal() {
    assert_frozen_fanout_case(
        None,
        &[0, 1, 2],
        Some(TransportEndpointFailureKind::RetryableUnavailable),
        true,
    )
    .await;
    assert_frozen_fanout_case(
        None,
        &[0, 1, 2],
        Some(TransportEndpointFailureKind::TerminalRejected),
        false,
    )
    .await;
}

fn replacement_route(group: GroupId) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![TransportEndpoint(
        "wss://replacement-inbox.example".into(),
    )])
    .with_group_route(
        group,
        vec![0xEE; 32],
        vec![TransportEndpoint("wss://replacement.example".into())],
    )
}

async fn assert_frozen_fanout_restart_edge(
    send_before_ack_persist: bool,
    resume_via_deferred_advance: bool,
) {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-restart-edge.sqlite");
    let key_text = "marmot fanout restart edge key";
    let key = raw_test_key(key_text);
    let mut alice = session(&alice_path, &key, b"alice-fanout-restart-edge");
    let mut bob = session(
        dir.path().join("bob-restart-edge.sqlite"),
        &key,
        b"bob-fanout-restart-edge",
    );
    let group_id = confirmed_fanout_group(
        &mut alice,
        "fanout restart edge",
        vec![bob.fresh_key_package().await.unwrap()],
    )
    .await;

    let staged = alice
        .send(rename_group(group_id.clone(), "resume frozen bytes"))
        .await
        .unwrap();
    let (message, pending) = match &staged.publish[0] {
        PublishWork::GroupEvolution { msg, pending, .. } => (msg.clone(), *pending),
        other => panic!("expected GroupEvolution publish work, got {other:?}"),
    };
    let transport_group_id = match &message.envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => transport_group_id.clone(),
        other => panic!("expected group message, got {other:?}"),
    };
    let endpoints = vec![
        TransportEndpoint("wss://restart-one.example".into()),
        TransportEndpoint("wss://restart-two.example".into()),
        TransportEndpoint("wss://restart-three.example".into()),
    ];
    let request = TransportPublishRequest {
        account_id: alice.self_id(),
        message: message.clone(),
        target: TransportPublishTarget::Group {
            group_id: group_id.clone(),
            transport_group_id: transport_group_id.clone(),
            endpoints: endpoints.clone(),
        },
        required_acks: 1,
    };
    let mut fanout =
        OutboundFanout::stage(request.clone(), Some(pending), Some(group_id.clone()), 0).unwrap();
    alice.put_outbound_fanout(&fanout).unwrap();

    let adapter = RecordingAdapter::default();
    if send_before_ack_persist {
        fanout.mark_attempt_started(0).unwrap();
        alice.put_outbound_fanout(&fanout).unwrap();
        adapter
            .publish(TransportPublishRequest {
                account_id: request.account_id.clone(),
                message: message.clone(),
                target: TransportPublishTarget::Group {
                    group_id: group_id.clone(),
                    transport_group_id: transport_group_id.clone(),
                    endpoints: vec![endpoints[0].clone()],
                },
                required_acks: 1,
            })
            .await
            .unwrap();
    }
    let pre_restart_publish_count = adapter.publishes().len();
    drop(alice);

    let key = raw_test_key(key_text);
    let identity = b"alice-fanout-restart-edge";
    let reopened = if resume_via_deferred_advance {
        deferred_session(&alice_path, &key, identity)
    } else {
        session(&alice_path, &key, identity)
    };
    if resume_via_deferred_advance {
        assert_eq!(reopened.unhydrated_group_ids(), vec![group_id.clone()]);
    }
    let replacement_policy = replacement_route(group_id.clone());
    let mut resumed = recording_runtime(reopened, adapter.clone(), replacement_policy);
    let effects = if resume_via_deferred_advance {
        resumed.advance_convergence(&group_id).await.unwrap()
    } else {
        resumed.drain().await.unwrap()
    };

    assert!(effects.fanout[0].mls_confirmed);
    assert!(effects.fanout[0].fanout_complete);
    assert!(resumed.session().unhydrated_group_ids().is_empty());
    assert_eq!(resumed.session().epoch(&group_id).unwrap().0, 2);
    let attempts = adapter.publishes();
    let resumed_attempts = &attempts[pre_restart_publish_count..];
    // Every outstanding target — including the pre-restart `Attempting` one —
    // resumes as concurrent single-endpoint publishes over the frozen route.
    assert_eq!(resumed_attempts.len(), endpoints.len());
    assert!(resumed_attempts.iter().all(|attempt| {
        attempt.message.id == message.id && attempt.message.payload == message.payload
    }));
    assert_attempted_endpoints(resumed_attempts, &endpoints);
}

#[tokio::test]
async fn frozen_fanout_resumes_after_intent_and_after_send_before_ack_persistence() {
    assert_frozen_fanout_restart_edge(false, false).await;
    assert_frozen_fanout_restart_edge(true, false).await;
}

#[tokio::test]
async fn scheduled_advance_hydrates_before_resuming_frozen_fanout() {
    assert_frozen_fanout_restart_edge(false, true).await;
}

#[tokio::test]
async fn frozen_fanout_survives_crash_and_ignores_changed_routing_on_resume() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-frozen-fanout.sqlite");
    let key_text = "marmot frozen fanout key";
    let key = raw_test_key(key_text);
    let mut alice = session(&alice_path, &key, b"alice-frozen-fanout");
    let mut bob = session(
        dir.path().join("bob-frozen-fanout.sqlite"),
        &key,
        b"bob-frozen-fanout",
    );
    let group_id = confirmed_fanout_group(
        &mut alice,
        "frozen fanout",
        vec![bob.fresh_key_package().await.unwrap()],
    )
    .await;

    let original_endpoints = vec![
        TransportEndpoint("wss://original-one.example".into()),
        TransportEndpoint("wss://original-two.example".into()),
        TransportEndpoint("wss://original-three.example".into()),
    ];
    let crash_adapter = CrashDuringFanoutPublishAdapter::default();
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                original_endpoints.clone(),
            );
    let mut runtime = recording_runtime(alice, crash_adapter.clone(), policy);
    let rename = rename_group(group_id.clone(), "published before crash");
    let crashed = tokio::spawn(async move { runtime.send(rename).await }).await;
    assert!(crashed.unwrap_err().is_panic());

    // The stream initially polls publishes in order; the crash lands
    // in the first one, before its siblings are polled.
    let first_attempts = crash_adapter.publishes();
    assert_eq!(first_attempts.len(), 1);
    assert_eq!(
        first_attempts[0].target.endpoints(),
        &original_endpoints[..1]
    );
    let frozen_id = first_attempts[0].message.id.clone();
    let frozen_bytes = first_attempts[0].message.payload.clone();

    {
        let stored = SqliteAccountStorage::open_encrypted(
            &alice_path,
            &raw_test_key(key_text),
        )
        .unwrap();
        let fanouts = stored.list_outbound_fanouts().unwrap();
        assert_eq!(fanouts.len(), 1);
        assert_eq!(fanouts[0].message_id(), &frozen_id);
        assert_eq!(fanouts[0].request().message.payload, frozen_bytes);
        assert_eq!(fanouts[0].request().target.endpoints(), original_endpoints);
        assert_eq!(
            fanouts[0].target_statuses(),
            &[
                FanoutTargetStatus::Attempting,
                FanoutTargetStatus::Attempting,
                FanoutTargetStatus::Attempting,
            ]
        );
        assert!(matches!(fanouts[0].mls_state(), FanoutMlsState::Pending(_)));
    }

    let reopened = session(
        &alice_path,
        &raw_test_key(key_text),
        b"alice-frozen-fanout",
    );
    let resumed_adapter = RecordingAdapter::default();
    let replacement_policy = replacement_route(group_id);
    let mut resumed = recording_runtime(reopened, resumed_adapter.clone(), replacement_policy);

    let effects = resumed.resume_outbound_fanouts().await.unwrap();
    assert_eq!(effects.reports.len(), 1);
    assert_eq!(effects.fanout.len(), 1);
    assert!(effects.fanout[0].mls_confirmed);
    assert!(effects.fanout[0].fanout_complete);

    let resumed_attempts = resumed_adapter.publishes();
    // The resumed fanout re-attempts every outstanding target as concurrent
    // single-endpoint publishes over the frozen route, ignoring the
    // replacement routing policy.
    assert_eq!(resumed_attempts.len(), original_endpoints.len());
    assert_attempted_endpoints(&resumed_attempts, &original_endpoints);
    assert!(resumed_attempts.iter().all(|request| {
        request.message.id == frozen_id && request.message.payload == frozen_bytes
    }));

    let duplicate_resume = resumed.resume_outbound_fanouts().await.unwrap();
    assert!(duplicate_resume.reports.is_empty());
    assert_eq!(resumed_adapter.publishes().len(), original_endpoints.len());
}

#[tokio::test]
#[ignore = "diagnostic member-size and stalled-relay timing matrix"]
async fn send_skips_slow_relay() {
    for member_count in [2, 5, 9, 17] {
        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::new("send latency test key").unwrap();
        let mut alice = session(dir.path().join("alice.sqlite"), &key, b"latency-alice");
        let sender = hex::encode(alice.self_id().as_slice());
        let mut members = Vec::new();
        for index in 1..member_count {
            let name = format!("latency-member-{index}");
            let mut member = session(
                dir.path().join(format!("{index}.sqlite")),
                &key,
                name.as_bytes(),
            );
            members.push(member.fresh_key_package().await.unwrap());
        }
        let created = alice
            .create_group(CreateGroupRequest {
                name: "send latency".into(),
                description: String::new(),
                members,
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        let group_id = created.group_id;
        let pending = match &created.effects.publish[0] {
            PublishWork::GroupCreated { pending, .. } => *pending,
            other => panic!("expected group creation, got {other:?}"),
        };
        alice.confirm_published(pending).await.unwrap();
        let fast = TransportEndpoint("wss://fast.example".into());
        let slow = TransportEndpoint("wss://slow.example".into());
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let adapter = RecordingAdapter::default();
        let routing = StaticTransportRouting::new(Vec::new()).with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![fast, slow.clone()],
        );
        let mut runtime = AccountDeviceRuntime::new(
            alice,
            adapter.clone(),
            routing,
            RecordingKeyPackages::default(),
        );
        let mut timings = Vec::new();
        for index in 0..10 {
            let payload = app_payload_for(&sender, format!("healthy send {index}"));
            let started = std::time::Instant::now();
            let effects = runtime
                .send(SendIntent::AppMessage {
                    group_id: group_id.clone(),
                    payload,
                    expected_epoch: None,
                    only_to_members: None,
                })
                .await
                .unwrap();
            timings.push(started.elapsed().as_micros());
            assert_eq!(effects.published_app_messages.len(), 1);
        }
        eprintln!("members={member_count} healthy_send_us={timings:?}");
        adapter.inner.publishes.lock().unwrap().clear();
        *adapter.inner.endpoint_gate.lock().unwrap() = Some((slow, gate.clone()));
        let send = runtime.send(SendIntent::AppMessage {
            group_id,
            payload: app_payload_for(&sender, b"latency probe"),
            expected_epoch: None,
            only_to_members: None,
        });
        // The first acknowledgement releases the caller while the second
        // relay remains stalled and its exact event stays durable for retry.
        let effects = tokio::time::timeout(Duration::from_secs(1), send)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(effects.published_app_messages.len(), 1);
        assert_eq!(effects.reports[0].required_acks, 1);
        assert_eq!(effects.reports[0].accepted.len(), 1);
        assert_eq!(adapter.publishes().len(), 2);
        assert_eq!(effects.fanout[0].outstanding_targets, 1);
    }
}

/// Poll a gated operation until its expected publish attempts have started.
async fn wait_for_publish_count<F: std::future::Future>(
    mut future: std::pin::Pin<&mut F>,
    adapter: &RecordingAdapter,
    expected: usize,
) {
    tokio::time::timeout(
        Duration::from_secs(10),
        std::future::poll_fn(|cx| {
            assert!(
                future.as_mut().poll(cx).is_pending(),
                "must wait for quorum"
            );
            if adapter.publishes().len() == expected {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        }),
    )
    .await
    .expect("publishes must reach the gated relay");
}

/// Quorum releases Welcomes once; cancelled relay retries retain their backoff across restart.
#[tokio::test]
async fn invite_quorum_survives_restart() {
    for required_acks in [0, 1, 2] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("invite quorum test key");
        let alice_path = dir.path().join("alice.sqlite");
        let mut alice = session(&alice_path, &key, b"invite-quorum-alice");
        let mut bob = session(dir.path().join("bob.sqlite"), &key, b"invite-quorum-bob");
        let group_id = confirmed_fanout_group(&mut alice, "invite quorum", vec![]).await;
        let slow = TransportEndpoint("wss://slow.example".into());
        let routing = StaticTransportRouting::new(vec![])
            .required_acks(required_acks)
            .with_inbox_route(
                bob.self_id(),
                vec![
                    TransportEndpoint("wss://inbox-one.example".into()),
                    TransportEndpoint("wss://inbox-two.example".into()),
                ],
            )
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![slow.clone(), TransportEndpoint("wss://fast.example".into())],
            );
        let adapter = RecordingAdapter::default();
        let gate = adapter.gate_endpoint(slow.clone());
        let wall = Arc::new(TestWallClock::new(100_000));
        let mut runtime = fanout_runtime(alice, adapter.clone(), routing.clone(), wall.clone());
        let first = {
            let send = runtime.send(SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![bob.fresh_key_package().await.unwrap()],
                initial_admins: vec![],
            });
            tokio::pin!(send);
            if required_acks == 2 {
                wait_for_publish_count(send.as_mut(), &adapter, 2).await;
                None
            } else {
                Some(
                    tokio::time::timeout(Duration::from_secs(10), send)
                        .await
                        .unwrap()
                        .unwrap(),
                )
            }
        };
        let effects = if required_acks == 2 {
            assert_eq!(adapter.publishes().len(), 2);
            let fanouts = runtime.session().outbound_fanouts().unwrap();
            assert_eq!(fanouts[0].outcome().accepted_targets, 1);
            assert!(matches!(fanouts[0].mls_state(), FanoutMlsState::Pending(_)));
            drop(runtime);
            runtime = AccountDeviceRuntime::new(
                session(&alice_path, &key, b"invite-quorum-alice"),
                adapter.clone(),
                routing.clone(),
                RecordingKeyPackages::default(),
            );
            let retry = runtime.resume_outbound_fanouts();
            tokio::pin!(retry);
            wait_for_publish_count(retry.as_mut(), &adapter, 3).await;
            assert_eq!(
                adapter.publishes().len(),
                3,
                "restart must not release Welcome early"
            );
            gate.add_permits(1);
            retry.await.unwrap()
        } else {
            first.expect("invite must finish once its acknowledgement threshold is met")
        };
        assert!(effects.failures.is_empty());
        assert!(
            effects
                .pending
                .iter()
                .any(|pending| matches!(pending, PendingResolution::Confirmed { .. }))
        );
        // Two commit sends, then the Welcome: a resumed commit send and one
        // request to both inbox relays when it needs both, otherwise one
        // request per inbox relay.
        assert_eq!(
            adapter.publishes().len(),
            4,
            "Welcome starts once quorum is met"
        );
        assert!(matches!(
            adapter.publishes().last().unwrap().message.envelope,
            TransportEnvelope::Welcome { .. }
        ));
        if required_acks == 2 {
            assert!(runtime.session().outbound_fanouts().unwrap().is_empty());
            continue;
        }
        let fanouts = runtime.session().outbound_fanouts().unwrap();
        assert_eq!(fanouts.len(), 1);
        assert_eq!(fanouts[0].outcome().accepted_targets, 1);
        assert_eq!(fanouts[0].outcome().outstanding_targets, 1);
        assert_eq!(
            fanouts[0].target_status(0),
            Some(FanoutTargetStatus::PossiblyExposed)
        );
        assert!(fanouts[0].outcome().mls_confirmed);
        assert!(effects.pending_convergence.contains(&group_id));
        assert_retry_delay(&runtime, &group_id, Some(30_000));
        drop(runtime);

        let resumed_adapter = RecordingAdapter::default();
        *resumed_adapter.inner.endpoint_gate.lock().unwrap() = Some((slow.clone(), gate.clone()));
        let mut resumed = fanout_runtime(
            session(&alice_path, &key, b"invite-quorum-alice"),
            resumed_adapter.clone(),
            routing,
            wall.clone(),
        );
        let deferred = resumed.resume_outbound_fanouts().await.unwrap();
        assert!(deferred.reports.is_empty());
        assert!(resumed_adapter.publishes().is_empty());
        assert_retry_delay(&resumed, &group_id, Some(30_000));
        wall.set(100_030);
        {
            let retry = resumed.resume_outbound_fanouts();
            tokio::pin!(retry);
            wait_for_publish_count(retry.as_mut(), &resumed_adapter, 1).await;
            gate.add_permits(1);
            let effects = retry.await.unwrap();
            assert!(effects.failures.is_empty());
            assert!(
                effects.pending.is_empty(),
                "MLS must not be confirmed twice"
            );
        }
        let attempts = resumed_adapter.publishes();
        assert_eq!(
            attempts.len(),
            1,
            "retry only the outstanding relay, without repeating the Welcome"
        );
        assert_eq!(attempts[0].target.endpoints(), &[slow]);
        assert_eq!(attempts[0].message, fanouts[0].request().message);
        assert!(resumed.session().outbound_fanouts().unwrap().is_empty());
    }
}

/// Foreground pressure can interrupt confirmed replication, never an unmet quorum.
#[tokio::test(start_paused = true)]
async fn secondary_retry_yield_preserves_exact_fanout_and_required_quorum() {
    for required_acks in [1, 2] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("secondary retry yield key");
        let path = dir.path().join("alice.sqlite");
        let mut alice = session(&path, &key, b"secondary-yield-alice");
        let mut bob = session(dir.path().join("bob.sqlite"), &key, b"secondary-yield-bob");
        let group = confirmed_fanout_group(&mut alice, "secondary yield", vec![]).await;
        let slow = TransportEndpoint("wss://yield-slow.example".into());
        let fast = TransportEndpoint("wss://yield-fast.example".into());
        let routing = StaticTransportRouting::new(vec![])
            .required_acks(required_acks)
            .with_inbox_route(
                bob.self_id(),
                vec![
                    TransportEndpoint("wss://yield-welcome-one.example".into()),
                    TransportEndpoint("wss://yield-welcome-two.example".into()),
                ],
            )
            .with_group_route(
                group.clone(),
                group.as_slice().to_vec(),
                vec![slow.clone(), fast],
            );
        let adapter = RecordingAdapter::default();
        let gate = adapter.gate_endpoint(slow.clone());
        let wall = Arc::new(TestWallClock::new(100_000));
        let mut runtime = fanout_runtime(alice, adapter.clone(), routing.clone(), wall.clone());
        {
            let send = runtime.send(SendIntent::Invite {
                group_id: group.clone(),
                key_packages: vec![bob.fresh_key_package().await.unwrap()],
                initial_admins: vec![],
            });
            tokio::pin!(send);
            if required_acks == 2 {
                wait_for_publish_count(send.as_mut(), &adapter, 2).await;
            } else {
                tokio::time::timeout(Duration::from_secs(10), send)
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
        let original = runtime
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .remove(0);
        assert_eq!(original.outcome().accepted_targets, 1);
        assert_eq!(
            matches!(original.mls_state(), FanoutMlsState::Pending(_)),
            required_acks == 2
        );
        wall.set(100_031);
        let (request_yield, requested) = tokio::sync::oneshot::channel();
        {
            let retry = runtime.advance_convergence_with_publication_progress_and_yield(
                &group,
                Arc::new(|_, _| {}),
                async {
                    let _ = requested.await;
                },
            );
            tokio::pin!(retry);
            // With one required ACK, the released Welcome asked each of its
            // two inbox relays on its own.
            wait_for_publish_count(
                retry.as_mut(),
                &adapter,
                if required_acks == 1 { 5 } else { 3 },
            )
            .await;
            request_yield.send(()).unwrap();
            if required_acks == 2 {
                assert!(
                    tokio::time::timeout(Duration::from_millis(30), retry.as_mut())
                        .await
                        .is_err(),
                    "foreground work cannot cancel the second required ACK or pending MLS"
                );
                gate.add_permits(1);
            }
            tokio::time::timeout(Duration::from_secs(2), retry)
                .await
                .expect("confirmed secondary retry must yield while its ACK is withheld")
                .unwrap();
        }
        let attempts = adapter.publishes();
        let retried = &attempts[if required_acks == 1 { 4 } else { 2 }];
        assert_eq!(retried.message, original.request().message);
        assert_eq!(retried.target.endpoints(), std::slice::from_ref(&slow));
        let welcome_sends = attempts
            .iter()
            .filter(|attempt| matches!(attempt.message.envelope, TransportEnvelope::Welcome { .. }))
            .flat_map(|attempt| attempt.target.endpoints().to_vec())
            .collect::<Vec<_>>();
        assert_eq!(
            welcome_sends.len(),
            2,
            "required confirmation must release its Welcome exactly once despite foreground pressure"
        );
        assert_ne!(
            welcome_sends[0], welcome_sends[1],
            "once to each inbox relay"
        );
        if required_acks == 1 {
            let retained = runtime
                .outbound_fanouts_for_group(&group)
                .unwrap()
                .remove(0);
            assert_eq!(retained.request(), original.request());
            assert_eq!(retained.outcome().accepted_targets, 1);
            assert_eq!(
                retained.target_status(0),
                Some(FanoutTargetStatus::PossiblyExposed)
            );
            let delay = runtime
                .outbound_fanout_retry_delay_ms(&group)
                .unwrap()
                .unwrap();
            assert!(delay >= 30_000);
            drop(runtime);
            runtime = fanout_runtime(
                session(&path, &key, b"secondary-yield-alice"),
                adapter.clone(),
                routing,
                wall.clone(),
            );
            assert_eq!(
                runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
                Some(delay)
            );
            wall.set(100_031 + delay.div_ceil(1_000));
            runtime
                .advance_convergence_with_publication_progress_and_yield(
                    &group,
                    Arc::new(|_, _| {}),
                    std::future::ready(()),
                )
                .await
                .unwrap();
            assert_eq!(
                adapter.publishes().len(),
                5,
                "already-ready pressure must not start another attempt"
            );
            assert_eq!(
                runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
                Some(0),
                "skipped attempts must not move the retry deadline"
            );
            gate.add_permits(1);
            runtime.advance_convergence(&group).await.unwrap();
            assert_eq!(
                adapter.publishes().len(),
                6,
                "a fresh quiet pass must resume replication"
            );
            assert_eq!(adapter.publishes()[5].message, original.request().message);
            assert_eq!(
                adapter.publishes()[5].target.endpoints(),
                std::slice::from_ref(&slow)
            );
        }
        assert!(
            runtime
                .outbound_fanouts_for_group(&group)
                .unwrap()
                .is_empty(),
            "replication must finish after foreground pressure ends"
        );
    }
}

const PUSH: u64 = cgka_traits::push_notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE;

fn app_message_of_kind(sender: MemberId, group: &GroupId, kind: u64) -> SendIntent {
    let sender = hex::encode(sender.as_slice());
    let event = MarmotAppEvent::new(sender, 1_700_000_000, kind, vec![], "content");
    SendIntent::AppMessage {
        group_id: group.clone(),
        expected_epoch: None,
        only_to_members: None,
        payload: event.encode().unwrap(),
    }
}

/// Push gossip ends its relay wait for a waiting send, also below quorum, and
/// the outbox delivers it later. A chat message keeps waiting (mdk#5091).
#[tokio::test(start_paused = true)]
async fn push_gossip_gives_way_below_quorum() {
    use cgka_traits::push_notifications as push;
    for kind in [
        MARMOT_APP_EVENT_KIND_CHAT,
        PUSH,
        push::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        push::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
    ] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("push gives way key");
        let mut alice = session(dir.path().join("alice.sqlite"), &key, b"gives-way-alice");
        let group = confirmed_fanout_group(&mut alice, "push gives way", vec![]).await;
        let message = app_message_of_kind(alice.self_id(), &group, kind);
        let silent = TransportEndpoint("wss://gives-way-silent.example".into());
        let adapter = RecordingAdapter::default();
        let gate = adapter.gate_endpoint(silent.clone());
        let routing = one_ack_routing(&group, vec![silent]);
        let wall = Arc::new(TestWallClock::new(100));
        let mut runtime = fanout_runtime(alice, adapter.clone(), routing, wall.clone());

        let (send_waits, waiting) = tokio::sync::oneshot::channel();
        let pass = runtime.yield_relay_waits_to(async {
            let _ = waiting.await;
        });
        {
            let send = runtime.send(message);
            tokio::pin!(send);
            wait_for_publish_count(send.as_mut(), &adapter, 1).await;
            send_waits.send(()).unwrap();
            let ended = tokio::time::timeout(Duration::from_secs(1), send.as_mut()).await;
            if kind == MARMOT_APP_EVENT_KIND_CHAT {
                assert!(ended.is_err(), "a chat message waits for its relay");
                gate.add_permits(1);
                send.await.unwrap();
                continue;
            }
            ended.expect("push gossip gives way").unwrap();
        }
        drop(pass);
        let retained = runtime.outbound_fanouts_for_group(&group).unwrap();
        assert_eq!(
            retained[0].target_status(0),
            Some(FanoutTargetStatus::PossiblyExposed)
        );
        assert_retry_delay(&runtime, &group, Some(30_000));

        // A pass that a send already waits for starts no attempt.
        wall.set(130);
        let pass = runtime.yield_relay_waits_to(std::future::ready(()));
        runtime.advance_convergence(&group).await.unwrap();
        drop(pass);
        assert_eq!(adapter.publishes().len(), 1);
        assert_retry_delay(&runtime, &group, Some(0));

        gate.add_permits(1);
        runtime.advance_convergence(&group).await.unwrap();
        let publishes = adapter.publishes();
        assert_eq!(publishes.len(), 2);
        assert_eq!(publishes[1].message, publishes[0].message);
        assert_retry_delay(&runtime, &group, None);

        // Nor does it for a new message, whose record says so.
        let message = app_message_of_kind(runtime.self_id(), &group, kind);
        let pass = runtime.yield_relay_waits_to(std::future::ready(()));
        runtime.send(message).await.unwrap();
        drop(pass);
        assert_eq!(adapter.publishes().len(), 2);
        let retained = runtime.outbound_fanouts_for_group(&group).unwrap();
        let staged = retained.last().unwrap();
        assert_eq!(
            (staged.target_status(0), staged.target_attempt_count(0)),
            (Some(FanoutTargetStatus::NotAttempted), 0)
        );
    }
}

/// Unsent push gossip goes out after the other messages its group still owes,
/// and holds back neither those nor queued sends (mdk#5091).
#[tokio::test]
async fn unsent_push_gossip_holds_back_no_other_send() {
    for gossip_due in [false, true] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("push order key");
        let mut alice = session(dir.path().join("alice.sqlite"), &key, b"push-order-alice");
        let group = confirmed_fanout_group(&mut alice, "push order", vec![]).await;
        let relay = TransportEndpoint("wss://push-order.example".into());
        let adapter = RecordingAdapter::default();
        adapter.possibly_exposed(vec![relay.clone()]);
        let routing = one_ack_routing(&group, vec![relay]);
        let wall = Arc::new(TestWallClock::new(100));
        let mut runtime = fanout_runtime(alice, adapter.clone(), routing, wall.clone());
        let alice_id = runtime.self_id();

        // The gossip fails twice, so its next attempt is a minute away while
        // the newer chat message's is half a minute away.
        for (now, kind) in [(100, PUSH), (130, MARMOT_APP_EVENT_KIND_CHAT)] {
            wall.set(now);
            runtime.advance_convergence(&group).await.unwrap();
            let message = app_message_of_kind(alice_id.clone(), &group, kind);
            runtime.send(message).await.unwrap();
        }
        let failed = adapter.publishes();
        let (gossip, chat) = (&failed[0].message, &failed[2].message);
        assert_eq!((failed.len(), &failed[1].message), (3, gossip));
        assert_retry_delay(&runtime, &group, Some(30_000));

        adapter.possibly_exposed(vec![]);
        wall.set(if gossip_due { 190 } else { 160 });
        let effects = runtime.advance_convergence(&group).await.unwrap();
        runtime
            .acknowledge_published_app_messages(&effects.published_app_messages)
            .unwrap();
        let sent = adapter.publishes().split_off(3);
        let sent = sent.iter().map(|sent| &sent.message).collect::<Vec<_>>();
        if gossip_due {
            assert_eq!(sent, [chat, gossip]);
        } else {
            assert_eq!(sent, [chat]);
            assert_retry_delay(&runtime, &group, Some(30_000));
        }
        assert!(
            !runtime
                .queued_outbound_intents_blocked_by_fanouts(&group)
                .unwrap()
        );
    }
}

type SharedRoutingRuntime =
    AccountDeviceRuntime<RecordingAdapter, SharedRouting, RecordingKeyPackages>;

/// The outbox gets push gossip out until enough relays take it, unless it lacks
/// a relay the group uses now. A queued send may be push gossip too (mdk#5101).
#[tokio::test]
async fn the_outbox_sends_push_gossip_until_the_groups_relays_take_it() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("unsent push key");
    let mut alice = session(dir.path().join("alice.sqlite"), &key, b"unsent-push-alice");
    let group = confirmed_fanout_group(&mut alice, "unsent push", vec![]).await;
    let [first, second, third] = ["first", "second", "third"]
        .map(|name| TransportEndpoint(format!("wss://unsent-push-{name}.example")));
    let both = vec![first.clone(), second.clone()];
    let adapter = RecordingAdapter::default();
    adapter.possibly_exposed(both.clone());
    let routing = SharedRouting(Arc::new(Mutex::new(one_ack_routing(&group, both.clone()))));
    let wall = Arc::new(TestWallClock::new(100));
    let mut runtime = fanout_runtime(alice, adapter.clone(), routing.clone(), wall.clone());
    let will_send =
        |runtime: &SharedRoutingRuntime| runtime.outbox_will_send_push_gossip(&group).unwrap();
    let message = |kind| app_message_of_kind(runtime.self_id(), &group, kind);
    let (gossip, chat) = (message(PUSH), message(MARMOT_APP_EVENT_KIND_CHAT));

    assert!(!will_send(&runtime));
    runtime.send(gossip).await.unwrap();
    assert!(will_send(&runtime));
    for (relays, still_reaches_all) in [
        (vec![first.clone()], true),
        (vec![first.clone(), third.clone()], false),
        (both.clone(), true),
    ] {
        routing.update(|_| one_ack_routing(&group, relays));
        assert_eq!(will_send(&runtime), still_reaches_all);
    }
    // A group that changes its route id keeps the former route, behind the
    // current one, to receive on.
    let former_id = group.as_slice().to_vec();
    routing.update(|_| {
        StaticTransportRouting::new(vec![])
            .with_group_route(group.clone(), vec![7; 32], vec![third])
            .with_group_route(group.clone(), former_id, both.clone())
    });
    assert!(!will_send(&runtime));
    routing.update(|_| one_ack_routing(&group, both.clone()));

    adapter.possibly_exposed(vec![second]);
    wall.set(130);
    runtime.advance_convergence(&group).await.unwrap();
    assert!(!will_send(&runtime), "one relay is enough here");

    adapter.possibly_exposed(both);
    runtime.send(chat.clone()).await.unwrap();
    assert!(
        !will_send(&runtime),
        "an unsent chat message is something else"
    );
    let SendIntent::AppMessage { payload, .. } = chat else {
        unreachable!("an app message");
    };
    runtime
        .queue_app_message_with_audit_context(group.clone(), payload, None, Default::default())
        .await
        .unwrap();
    assert!(will_send(&runtime));
}

/// The outbox stays at a message ahead of push gossip that does not wait for a
/// relay the group uses now, also when that relay answers. A new send reaches
/// the relay, so the gossip needs one. The message ahead can be push gossip
/// that this relay refused for good, such as a list it finds too large
/// (mdk#5101).
#[tokio::test]
async fn push_gossip_behind_a_message_that_passes_a_relay_by_needs_a_new_send() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ahead {
        PushGossip,
        ChatMessage,
        QueuedChatMessage,
        RefusedChatMessage,
        RefusedPushGossip,
    }
    for case in [
        Ahead::PushGossip,
        Ahead::ChatMessage,
        Ahead::QueuedChatMessage,
        Ahead::RefusedChatMessage,
        Ahead::RefusedPushGossip,
    ] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("push behind key");
        let mut alice = session(dir.path().join("alice.sqlite"), &key, b"push-behind-alice");
        let group = confirmed_fanout_group(&mut alice, "push behind", vec![]).await;
        let [away, answering] = ["away", "answering"]
            .map(|name| TransportEndpoint(format!("wss://push-behind-{name}.example")));
        let both = vec![away.clone(), answering.clone()];
        let adapter = RecordingAdapter::default();
        adapter.possibly_exposed(both.clone());
        let routing = one_ack_routing(&group, vec![away.clone()]);
        let routing = SharedRouting(Arc::new(Mutex::new(routing)));
        let wall = Arc::new(TestWallClock::new(100));
        let mut runtime = fanout_runtime(alice, adapter.clone(), routing.clone(), wall.clone());
        let message = |kind| app_message_of_kind(runtime.self_id(), &group, kind);
        let (gossip, chat) = (message(PUSH), message(MARMOT_APP_EVENT_KIND_CHAT));
        let accepted = |runtime: &SharedRoutingRuntime| {
            let fanouts = runtime.outbound_fanouts_for_group(&group).unwrap();
            let relays = fanouts.iter().map(|sent| sent.outcome().accepted_targets);
            relays.collect::<Vec<_>>()
        };

        if matches!(case, Ahead::RefusedChatMessage | Ahead::RefusedPushGossip) {
            routing.update(|_| one_ack_routing(&group, both.clone()));
            adapter.script_failures(answering.clone(), vec![blocked(&answering)]);
        }
        match (case, chat) {
            (Ahead::PushGossip | Ahead::RefusedPushGossip, _) => {
                drop(runtime.send(gossip.clone()).await.unwrap());
            }
            (Ahead::QueuedChatMessage, SendIntent::AppMessage { payload, .. }) => {
                runtime
                    .queue_app_message_with_audit_context(
                        group.clone(),
                        payload,
                        None,
                        Default::default(),
                    )
                    .await
                    .unwrap();
                runtime.advance_convergence(&group).await.unwrap();
            }
            (_, chat) => drop(runtime.send(chat).await.unwrap()),
        }
        routing.update(|_| one_ack_routing(&group, both));
        runtime.send(gossip.clone()).await.unwrap();

        adapter.possibly_exposed(vec![away]);
        wall.set(130);
        runtime.advance_convergence(&group).await.unwrap();
        assert_eq!(accepted(&runtime), [0, 0], "{case:?}");
        let will_send = runtime.outbox_will_send_push_gossip(&group).unwrap();
        assert!(!will_send, "{case:?}");

        runtime.send(gossip).await.unwrap();
        assert_eq!(accepted(&runtime), [0, 0, 1], "{case:?}");
    }
}

fn recovery_inbox_delivery(account_id: MemberId, message: TransportMessage) -> TransportDelivery {
    TransportDelivery {
        account_id,
        group_id_hint: None,
        message,
        received_at: Timestamp(0),
        source: TransportDeliverySource {
            transport: TransportSource("recovery-test".into()),
            plane: TransportDeliveryPlane::AccountInbox,
            endpoint: None,
            subscription_id: None,
            wire: None,
        },
    }
}

#[tokio::test]
async fn recovery_live_cancel_resume() {
    assert_recovery_cancel(RecoveryCancelPoint::Commit).await;
}

#[tokio::test]
async fn recovery_one_admin_device() {
    let mut peers = recovery_peers(0).await;
    let key = raw_test_key("live recovery cancellation key");
    let mut sibling = Device::open(
        peers._dir.path().join("admin-sibling.sqlite"),
        &key,
        b"cancel-alice",
    )
    .await;
    let alice_id = peers.coordinator.self_id();
    let bob_id = peers.recipient.self_id();
    assert_eq!(sibling.runtime.self_id(), alice_id);
    peers
        .coordinator
        .send(SendIntent::Invite {
            group_id: peers.group.clone(),
            key_packages: vec![sibling.key_package.clone()],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome = peers.adapter.publishes().into_iter().find(|request| matches!(
        &request.message.envelope, TransportEnvelope::Welcome { recipient } if recipient == &alice_id
    )).unwrap().message;
    sibling.ingest(&welcome).await;
    let epoch = peers.coordinator.session().epoch(&peers.group).unwrap();
    assert_eq!(
        sibling.runtime.session().epoch(&peers.group).unwrap(),
        epoch
    );
    let inbox = TransportEndpoint("wss://recovery-inbox.example".into());
    let routing = StaticTransportRouting::new(vec![inbox.clone()])
        .key_package_endpoints(vec![inbox.clone()])
        .with_group_route(
            peers.group.clone(),
            vec![0x5a; 32],
            vec![TransportEndpoint("wss://recovery-group.example".into())],
        )
        .with_inbox_route(alice_id.clone(), vec![inbox.clone()])
        .with_inbox_route(bob_id.clone(), vec![inbox]);
    let sibling_adapter = sibling.adapter.clone();
    drop(sibling);
    let mut sibling = fanout_runtime(
        nostr_device_session(
            peers._dir.path().join("admin-sibling.sqlite"),
            &key,
            b"cancel-alice",
        ),
        sibling_adapter.clone(),
        routing,
        peers.wall.clone(),
    );
    let prior = peers.adapter.publishes().len();
    recovery_turn(&mut peers.recipient).await;
    let request = peers
        .bob_adapter
        .publishes()
        .last()
        .unwrap()
        .message
        .clone();
    for coordinator in [&mut peers.coordinator, &mut sibling] {
        coordinator
            .ingest_delivery(&recovery_inbox_delivery(alice_id.clone(), request.clone()))
            .await
            .unwrap();
        recovery_turn(coordinator).await;
    }
    for adapter in [&peers.adapter, &sibling_adapter] {
        let challenge = adapter.publishes().last().unwrap().message.clone();
        peers
            .recipient
            .ingest_delivery(&recovery_inbox_delivery(bob_id.clone(), challenge))
            .await
            .unwrap();
    }
    recovery_turn(&mut peers.recipient).await;
    let grant = peers
        .bob_adapter
        .publishes()
        .last()
        .unwrap()
        .message
        .clone();
    for coordinator in [&mut peers.coordinator, &mut sibling] {
        coordinator
            .ingest_delivery(&recovery_inbox_delivery(alice_id.clone(), grant.clone()))
            .await
            .unwrap();
        recovery_turn(coordinator).await;
    }
    let sent = peers.adapter.publishes();
    let commits = sent[prior..]
        .iter()
        .chain(sibling_adapter.publishes().iter())
        .filter(|request| {
            matches!(
                request.message.envelope,
                TransportEnvelope::GroupMessage { .. }
            )
        })
        .count();
    assert_eq!(
        commits, 1,
        "one grant must authorize only its selected coordinator device"
    );
    assert!(peers.coordinator.session().epoch(&peers.group).unwrap() > epoch);
    assert_eq!(sibling.session().epoch(&peers.group).unwrap(), epoch);
    let welcome = sent[prior..]
        .iter()
        .find(|request| is_recovery_welcome(&request.message))
        .unwrap()
        .message
        .clone();
    ingest_recovery_welcome(&mut peers, bob_id, welcome).await;
    peers.assert_chat().await;
}

/// mdk#4276: a member of a post-quantum group is recovered end to end. Its
/// grant carries a KeyPackage in the group's suite, signed by the same key
/// as its leaf there, so its own engine signs the grant and the coordinator
/// re-adds it. While that suite's slot may not publish, the grant waits
/// without failing the recovery turn.
#[tokio::test]
async fn recovery_in_pq_group() {
    const PQ_ID: u16 = 0x0020;
    let mut peers = recovery_peers_in(0, PQ_ID).await;
    assert_eq!(
        peers.coordinator.session().group_ciphersuite_id(&peers.group).unwrap(),
        PQ_ID
    );
    let challenge = issue_recovery_challenge(&mut peers).await;
    let bob_id = peers.recipient.self_id();
    peers
        .recipient
        .ingest_delivery(&recovery_inbox_delivery(bob_id.clone(), challenge))
        .await
        .unwrap();
    // An unreadable device group keeps the secondary slot from publishing.
    peers
        .recipient
        .set_key_package_announcement_group(Some(GroupId::new(vec![0xd9; 16])));
    let sent = peers.bob_adapter.publishes().len();
    recovery_turn(&mut peers.recipient).await;
    assert_eq!(peers.bob_adapter.publishes().len(), sent, "no grant yet");
    peers.recipient.set_key_package_announcement_group(None);
    // Past the turn's jittered retry backoff, inside the Challenge's lifetime.
    peers.wall.set(peers.wall.now().0 + 150);
    recovery_turn(&mut peers.recipient).await;
    let grant = peers.bob_adapter.publishes().last().unwrap().message.clone();
    let alice_id = peers.coordinator.self_id();
    peers
        .coordinator
        .ingest_delivery(&recovery_inbox_delivery(alice_id, grant))
        .await
        .unwrap();
    recovery_turn(&mut peers.coordinator).await;
    let welcome = peers
        .adapter
        .publishes()
        .into_iter()
        .find(|request| is_recovery_welcome(&request.message))
        .expect("the coordinator re-adds the recovering device")
        .message;
    ingest_recovery_welcome(&mut peers, bob_id, welcome).await;
    assert_recovered_epoch_and_chat(&mut peers).await;
}

#[tokio::test]
async fn recovery_welcome_cancel() {
    assert_recovery_cancel(RecoveryCancelPoint::Welcome).await;
}

#[tokio::test]
async fn recovery_lost_welcome() {
    let mut peers = recovery_peers(0).await;
    let old_leaf = peers.recipient.own_leaf_index(&peers.group).unwrap();
    exchange_recovery(&mut peers).await;
    advance_recovery(&mut peers.coordinator).await;
    let bob_id = peers.recipient.self_id();
    let current = peers
        .coordinator
        .canonical_group_membership(&peers.group)
        .unwrap();
    let moved_leaf = current
        .member_leaves
        .iter()
        .find(|leaf| leaf.member == bob_id)
        .unwrap()
        .leaf_index;
    assert_ne!(moved_leaf, old_leaf);
    // The acknowledged Welcome is lost before the offline device sees it.
    let lost = peers
        .adapter
        .publishes()
        .into_iter()
        .find(|attempt| is_recovery_welcome(&attempt.message))
        .unwrap()
        .message;
    peers.wall.set(peers.wall.now().0 + 1_200);
    exchange_recovery(&mut peers).await;
    advance_recovery(&mut peers.coordinator).await;
    let replacement = peers
        .adapter
        .publishes()
        .into_iter()
        .rfind(|attempt| is_recovery_welcome(&attempt.message))
        .unwrap()
        .message;
    assert_ne!(replacement.id, lost.id);
    ingest_recovery_welcome(&mut peers, bob_id, replacement).await;
    assert_recovered_epoch_and_chat(&mut peers).await;
}

#[derive(Clone, Copy)]
enum RecoveryCancelPoint {
    Commit,
    Welcome,
}

#[tokio::test]
async fn recovery_heal_race() {
    let mut peers = recovery_peers(0).await;
    exchange_recovery(&mut peers).await;
    advance_recovery(&mut peers.coordinator).await;
    let first_round = peers.adapter.publishes();
    let first = first_round.iter().find(|attempt| is_recovery_welcome(&attempt.message)).unwrap();
    peers.wall.set(peers.wall.now().0 + 1_200);
    exchange_recovery(&mut peers).await;
    let bob = peers.recipient.self_id();
    ingest_recovery_welcome(&mut peers, bob.clone(), first.message.clone()).await;
    // Its second grant was already delivered before the first Welcome healed it.
    advance_recovery(&mut peers.coordinator).await;
    let attempts = peers.adapter.publishes();
    let attempts = &attempts[first_round.len()..];
    let commit = attempts
        .iter()
        .rfind(|attempt| {
            matches!(
                attempt.message.envelope,
                TransportEnvelope::GroupMessage { .. }
            )
        })
        .unwrap()
        .message
        .clone();
    let welcome = attempts
        .iter()
        .rfind(|attempt| is_recovery_welcome(&attempt.message))
        .unwrap()
        .message
        .clone();
    for id in [&commit.id, &welcome.id] {
        assert!(!first_round.iter().any(|attempt| &attempt.message.id == id));
    }
    peers
        .recipient
        .ingest_delivery(&recovery_inbox_delivery(bob, welcome))
        .await
        .unwrap();
    peers.recipient.session_mut().ingest(commit).await.unwrap();
    if let Some(delay) = peers
        .recipient
        .session_mut()
        .prepare_convergence_cutoff_delay_ms(&peers.group)
        .unwrap()
    {
        peers.recipient_clock.advance_ms(delay.saturating_add(1));
        peers
            .recipient
            .advance_convergence(&peers.group)
            .await
            .unwrap();
    }
    peers
        .recipient
        .retry_rejoins_after_trusted_removal()
        .await
        .unwrap();
    assert!(!peers.recipient.group_record(&peers.group).unwrap().removed);
    assert_recovered_epoch_and_chat(&mut peers).await;
}

// Fixture-owned keys identify the actual MLS Welcome, not every inbox control.
fn is_recovery_welcome(message: &TransportMessage) -> bool {
    if !matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
        return false;
    }
    let event = nostr::prelude::Event::from_json(&message.payload).unwrap();
    let unwrapped =
        nostr::nips::nip59::extract_rumor(&deterministic_nostr_keys(b"cancel-bob"), &event)
            .unwrap();
    unwrapped.rumor.kind
        == nostr::prelude::Kind::Custom(transport_nostr_peeler::KIND_MARMOT_WELCOME_RUMOR)
}

impl RecoveryCancelPoint {
    fn matches_artifact(self, message: &TransportMessage) -> bool {
        match self {
            Self::Commit => matches!(message.envelope, TransportEnvelope::GroupMessage { .. }),
            Self::Welcome => is_recovery_welcome(message),
        }
    }
}

type RecoveryRuntime =
    AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, RecordingKeyPackages>;

struct RecoveryPeers {
    coordinator: RecoveryRuntime,
    recipient: RecoveryRuntime,
    recipient_clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
    adapter: RecordingAdapter,
    bob_adapter: RecordingAdapter,
    wall: Arc<TestWallClock>,
    group: GroupId,
    before: cgka_traits::EpochId,
    _dir: tempfile::TempDir,
}

async fn recovery_peers(extra_updates: u32) -> RecoveryPeers {
    recovery_peers_in(extra_updates, cgka_traits::DEFAULT_CIPHERSUITE_ID).await
}

/// A session for one of [`recovery_peers_in`]'s devices: the classical
/// default, or configured for `ciphersuite` beside it.
fn recovery_session(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    account: &[u8],
    ciphersuite: u16,
) -> AccountDeviceSession {
    AccountDeviceSession::open(recovery_session_config(path, key, account, ciphersuite)).unwrap()
}

fn recovery_session_config(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    account: &[u8],
    ciphersuite: u16,
) -> SessionConfig {
    let mut config = nostr_device_config(path, key, account, Arc::new(nostr_sealer(account)));
    if ciphersuite != cgka_traits::DEFAULT_CIPHERSUITE_ID {
        config = config.supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, ciphersuite]);
    }
    config
}

/// A device whose fetched KeyPackage is in `ciphersuite`.
async fn recovery_device(
    path: std::path::PathBuf,
    key: &SqlCipherKey,
    account: &[u8],
    ciphersuite: u16,
) -> Device {
    let mut device = Device::with_session(
        recovery_session(path, key, account, ciphersuite),
        cgka_traits::engine::KeyPackage::new(Vec::new()),
    );
    // A secondary suite's slot waits for the primary KeyPackage to advertise it.
    device.publish().await;
    if ciphersuite != cgka_traits::DEFAULT_CIPHERSUITE_ID {
        let key_package = device
            .runtime
            .publish_fresh_key_package_for(ciphersuite)
            .await
            .unwrap();
        let event_id = device
            .runtime
            .key_package_maintenance_status_for(ciphersuite)
            .unwrap()
            .unwrap()
            .authored_event_id
            .unwrap();
        device.key_package = cgka_traits::engine::KeyPackage {
            source: Some(cgka_traits::engine::KeyPackageSource { event_id }),
            ..key_package
        };
    }
    device
}

/// Alice and Bob share a group in `ciphersuite`, and Bob's copy is marked
/// unrecoverable so he asks Alice to recover him.
async fn recovery_peers_in(extra_updates: u32, ciphersuite: u16) -> RecoveryPeers {
    use cgka_traits::storage::GroupStorage;

    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("live recovery cancellation key");
    let bob_path = dir.path().join("bob.sqlite");
    let mut bob_device = recovery_device(bob_path.clone(), &key, b"cancel-bob", ciphersuite).await;
    let filler = recovery_device(
        dir.path().join("filler.sqlite"),
        &key,
        b"cancel-filler",
        ciphersuite,
    )
    .await;
    let bob_id = bob_device.runtime.self_id();
    let mut alice = recovery_session(
        dir.path().join("alice.sqlite"),
        &key,
        b"cancel-alice",
        ciphersuite,
    );
    let alice_id = alice.self_id();
    let (group, welcomes) = create_group_in(
        &mut alice,
        &[&filler.key_package, &bob_device.key_package],
        "cancel recovery",
        ciphersuite,
    )
    .await;
    let welcome = welcomes
        .iter()
        .find(|message| {
            matches!(&message.envelope,
        TransportEnvelope::Welcome { recipient } if recipient == &bob_id)
        })
        .unwrap();
    bob_device.ingest(welcome).await;
    alice.mark_sent_welcome_delivered(&welcome.id).unwrap();
    // A lower vacant slot makes recovery move the target's current leaf.
    evolve(
        &mut alice,
        SendIntent::RemoveMembers {
            group_id: group.clone(),
            members: vec![filler.runtime.self_id()],
        },
    )
    .await;
    let before = alice.epoch(&group).unwrap();
    for _ in 0..extra_updates {
        evolve(
            bob_device.runtime.session_mut(),
            SendIntent::SelfUpdate {
                group_id: group.clone(),
            },
        )
        .await;
    }
    drop(bob_device);
    let store = storage_sqlite::SqliteAccountStorage::open_encrypted(
        &bob_path,
        &key,
    )
    .unwrap();
    let mut frozen = store.get_group(&group).unwrap();
    frozen.unrecoverable = true;
    store.put_group(&frozen).unwrap();
    drop(store);
    let recipient_clock = manual_convergence_clock();
    let bob = AccountDeviceSession::open(
        recovery_session_config(bob_path, &key, b"cancel-bob", ciphersuite)
            .convergence_clock_for_test(recipient_clock.clone()),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let wall = Arc::new(TestWallClock::new(now));
    let group_endpoint = TransportEndpoint("wss://recovery-group.example".into());
    let inbox = TransportEndpoint("wss://recovery-inbox.example".into());
    let routing = StaticTransportRouting::new(vec![inbox.clone()])
        .key_package_endpoints(vec![inbox.clone()])
        .with_group_route(group.clone(), vec![0x5a; 32], vec![group_endpoint.clone()])
        .with_inbox_route(alice_id.clone(), vec![inbox.clone()])
        .with_inbox_route(bob_id.clone(), vec![inbox.clone()]);
    let adapter = RecordingAdapter::default();
    let bob_adapter = RecordingAdapter::default();
    let coordinator = fanout_runtime(alice, adapter.clone(), routing.clone(), wall.clone());
    let recipient = fanout_runtime(bob, bob_adapter.clone(), routing, wall.clone());
    RecoveryPeers {
        _dir: dir,
        coordinator,
        recipient,
        recipient_clock,
        adapter,
        bob_adapter,
        wall,
        group,
        before,
    }
}

async fn exchange_recovery(peers: &mut RecoveryPeers) {
    let challenge = issue_recovery_challenge(peers).await;
    let RecoveryPeers {
        coordinator,
        recipient,
        bob_adapter,
        ..
    } = peers;
    let alice_id = coordinator.self_id();
    let bob_id = recipient.self_id();
    let challenged = recipient
        .ingest_delivery(&recovery_inbox_delivery(bob_id.clone(), challenge))
        .await
        .unwrap();
    assert!(
        matches!(
            challenged.outcome,
            cgka_traits::IngestOutcome::GroupRecovery { .. }
        ) && !challenged.left_object_unpersisted,
        "a selected coordinator's source must not be ordered against the losing native branch"
    );
    recovery_turn(recipient).await;
    let grant = bob_adapter.publishes().last().unwrap().message.clone();
    coordinator
        .ingest_delivery(&recovery_inbox_delivery(alice_id.clone(), grant))
        .await
        .unwrap();
    coordinator.prepare_group_recovery().unwrap();
}

async fn assert_recovery_cancel(point: RecoveryCancelPoint) {
    let mut peers = recovery_peers(0).await;
    exchange_recovery(&mut peers).await;
    let RecoveryPeers {
        _dir,
        mut coordinator,
        mut recipient,
        adapter,
        wall,
        group,
        before,
        ..
    } = peers;
    let bob_id = recipient.self_id();
    let now = wall.now().0;
    let group_endpoint = TransportEndpoint("wss://recovery-group.example".into());
    let inbox = TransportEndpoint("wss://recovery-inbox.example".into());
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let endpoint = match point {
        RecoveryCancelPoint::Commit => group_endpoint,
        RecoveryCancelPoint::Welcome => inbox,
    };
    *adapter.inner.endpoint_gate.lock().unwrap() = Some((endpoint, gate));
    let mut in_flight = AccountDeviceEffects::default();
    let mut publication = Box::pin(coordinator.advance_group_recovery(&[], &mut in_flight));
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            _ = async {
                while !adapter.publishes().iter().any(|attempt| point.matches_artifact(&attempt.message)) {
                    tokio::task::yield_now().await;
                }
            } => {}
            result = &mut publication => panic!("publication must remain in flight: {result:?}"),
        }
    }).await.unwrap();
    drop(publication);
    let original = adapter
        .publishes()
        .into_iter()
        .find(|attempt| {
            matches!(
                attempt.message.envelope,
                TransportEnvelope::GroupMessage { .. }
            )
        })
        .unwrap()
        .message;
    let interrupted = adapter
        .publishes()
        .into_iter()
        .find(|attempt| point.matches_artifact(&attempt.message))
        .unwrap()
        .message;
    recipient
        .session_mut()
        .ingest(original.clone())
        .await
        .unwrap();
    assert!(recipient.group_record(&group).unwrap().unrecoverable);
    let fanouts = coordinator.outbound_fanouts().unwrap();
    match point {
        RecoveryCancelPoint::Commit => {
            assert!(
                fanouts
                    .iter()
                    .any(|fanout| matches!(fanout.mls_state(), FanoutMlsState::Pending(_)))
            );
            assert!(
                !adapter
                    .publishes()
                    .iter()
                    .any(|attempt| is_recovery_welcome(&attempt.message))
            );
        }
        RecoveryCancelPoint::Welcome => {
            assert!(fanouts.iter().any(|fanout| matches!(
                fanout.mls_state(),
                FanoutMlsState::Confirmed
            )
                && !fanout.pending_post_confirmation_welcomes().is_empty()));
        }
    }

    *adapter.inner.endpoint_gate.lock().unwrap() = None;
    // Authorization may expire after staging; a possibly exposed Commit still
    // owns its exact retry and Welcome on this same live runtime.
    wall.set(now + 1_200);
    coordinator.prepare_group_recovery().unwrap();
    let mut resumed = AccountDeviceEffects::default();
    coordinator
        .advance_group_recovery(&[], &mut resumed)
        .await
        .unwrap();
    if matches!(point, RecoveryCancelPoint::Commit) {
        assert_one_confirmation(&resumed.pending);
    }
    let attempts = adapter.publishes();
    let retried = attempts
        .iter()
        .filter(|attempt| point.matches_artifact(&attempt.message))
        .collect::<Vec<_>>();
    assert_eq!(retried.len(), 2);
    assert_eq!(retried[1].message, interrupted);
    let welcome = attempts
        .iter()
        .find(|attempt| is_recovery_welcome(&attempt.message))
        .unwrap()
        .message
        .clone();
    recipient
        .ingest_delivery(&recovery_inbox_delivery(bob_id, welcome))
        .await
        .unwrap();
    assert!(!recipient.group_record(&group).unwrap().unrecoverable);
    assert!(recipient.session().epoch(&group).unwrap() > before);
    assert_eq!(
        recipient.session().epoch(&group).unwrap(),
        coordinator.session().epoch(&group).unwrap()
    );
    assert_recovery_chat(&mut coordinator, &adapter, &mut recipient, &group).await;
}

async fn assert_recovery_chat(
    coordinator: &mut RecoveryRuntime,
    adapter: &RecordingAdapter,
    recipient: &mut RecoveryRuntime,
    group: &GroupId,
) {
    let alice_id = coordinator.self_id();
    let payload = app_payload_for(
        &hex::encode(alice_id.as_slice()),
        b"chat after cancelled recovery",
    );
    coordinator
        .send(SendIntent::AppMessage {
            group_id: group.clone(),
            expected_epoch: None,
            only_to_members: None,
            payload: payload.clone(),
        })
        .await
        .unwrap();
    let message = adapter.publishes().last().unwrap().message.clone();
    let received = recipient.session_mut().ingest(message).await.unwrap();
    assert!(received.effects.events.iter().any(|event| matches!(event,
        GroupEvent::MessageReceived { group_id, sender, payload: actual, .. }
            if group_id == group && sender == &alice_id && actual == &payload)));
}

/// mdk#3265: a coordinator's recovery job makes session maintenance due at
/// once, and owed while its grant is under way, so its reply does not wait
/// for an unrelated wake before the request's ten minutes run out.
#[tokio::test]
async fn a_recovery_job_makes_session_maintenance_due() {
    let mut peers = recovery_peers(0).await;
    let before = peers.coordinator.maintenance_due(&[]).unwrap();
    exchange_recovery(&mut peers).await;
    let after = peers.coordinator.maintenance_due(&[]).unwrap();
    let storage = SqliteAccountStorage::open_encrypted(
        peers._dir.path().join("alice.sqlite"),
        &raw_test_key("live recovery cancellation key"),
    )
    .unwrap();
    let retry_at = storage
        .list_group_recoveries()
        .unwrap()
        .iter()
        .map(|record| record.retry_at)
        .min()
        .expect("the coordinator holds a recovery job");
    assert_eq!(before.at, None, "{before:?}");
    assert_eq!(
        after.at,
        Some(cgka_traits::Timestamp(retry_at)),
        "before {before:?}, after {after:?}"
    );
}

async fn gated_secondary(
    dir: &std::path::Path,
    secret: &str,
    seed: &[u8],
    name: &str,
    relay: &str,
    failure: Option<TransportEndpointFailureKind>,
) -> (
    FloorRuntime,
    GroupId,
    RecordingAdapter,
    Arc<tokio::sync::Semaphore>,
) {
    let key = raw_test_key(secret);
    let mut alice = session(dir.join("alice.sqlite"), &key, seed);
    let group = confirmed_fanout_group(&mut alice, name, vec![]).await;
    let slow = TransportEndpoint(format!("wss://{relay}-slow.example"));
    let fast = TransportEndpoint(format!("wss://{relay}-fast.example"));
    let routing = one_ack_routing(&group, vec![slow.clone(), fast]);
    let adapter = RecordingAdapter::default();
    let gate = adapter.gate_endpoint(slow.clone());
    if let Some(kind) = failure {
        adapter.fail_endpoints_as(vec![slow], kind);
    }
    let wall = Arc::new(TestWallClock::new(200_000));
    let mut runtime = fanout_runtime(alice, adapter.clone(), routing, wall);
    runtime.set_detached_outbound_fanout_tails(true);
    (runtime, group, adapter, gate)
}

async fn detach_rename(
    runtime: &mut FloorRuntime,
    group: &GroupId,
    name: &str,
) -> marmot_session::PreparedOutboundFanoutTail {
    runtime
        .send(rename_group(group.clone(), name))
        .await
        .unwrap();
    runtime
        .take_prepared_outbound_fanout_tails()
        .into_iter()
        .next()
        .expect("slow relay detached")
}

/// Quorum-met secondary relays detach into a background tail instead of being
/// cancelled and marked `PossiblyExposed`: MLS confirms immediately, zero
/// retries are scheduled while the tail runs, and once the secondary relay
/// acknowledges, the fanout settles in a single attempt and retires.
#[tokio::test]
async fn quorum_met_secondary_relay_finishes_in_detached_tail_without_cancellation() {
    use cgka_traits::FanoutTargetStatus;

    let dir = relaxed_storage_dir().unwrap();
    let (mut runtime, group, adapter, gate) = gated_secondary(
        dir.path(),
        "detached quorum secondary key",
        b"detach-alice",
        "detached secondary",
        "detach",
        None,
    )
    .await;

    // Send a commit (UpdateGroupData): fast relay ACKs immediately while slow
    // relay stays gated; send must return without blocking on slow relay.
    let effects = tokio::time::timeout(
        Duration::from_secs(5),
        runtime.send(rename_group(group.clone(), "renamed")),
    )
    .await
    .expect("quorum met on fast relay must not wait on slow relay")
    .unwrap();
    assert!(
        effects.pending_convergence.is_empty(),
        "detached secondary relay must not queue immediate convergence retry: {:?}",
        effects.pending_convergence
    );
    let tails = runtime.take_prepared_outbound_fanout_tails();
    assert_eq!(tails.len(), 1, "slow relay must detach into one tail");
    let tail = tails.into_iter().next().unwrap();
    assert_eq!(tail.target_indexes(), &[0]);

    // While the detached tail runs: MLS is already Confirmed, slow relay stays
    // durably Attempting (not PossiblyExposed), and no retry is scheduled.
    let stored = runtime.outbound_fanouts_for_group(&group).unwrap();
    assert_eq!(stored.len(), 1);
    assert!(matches!(stored[0].mls_state(), FanoutMlsState::Confirmed));
    assert_eq!(stored[0].target_status(0), Some(FanoutTargetStatus::Attempting));
    assert_eq!(stored[0].target_status(1), Some(FanoutTargetStatus::Accepted));
    assert_eq!(stored[0].target_attempt_count(0), 1);
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
        None,
        "reserved detached secondary target must not schedule a 0 ms retry"
    );
    // An intervening convergence pass must not double-send the reserved target.
    runtime.advance_convergence(&group).await.unwrap();
    assert_eq!(
        adapter.publishes().len(),
        2,
        "reserved detached target must not be retried concurrently"
    );

    // Release slow relay's gate and complete the detached tail in the background.
    gate.add_permits(1);
    let completed = tokio::time::timeout(Duration::from_secs(5), tail.run())
        .await
        .expect("detached tail finishes once slow relay ACKs");
    let tail_effects = runtime.finish_outbound_fanout_tail(completed).unwrap();
    assert!(tail_effects.pending_convergence.is_empty());
    assert!(
        runtime
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty(),
        "settled commit fanout must retire once detached secondary relay ACKs"
    );
    assert_eq!(
        adapter.publishes().len(),
        2,
        "both relays completed in a single attempt with zero retries"
    );
}

/// mdk#3234: a send detached into a tail keeps running before the host adopts
/// the tail. It was queued for a fair lock the adapter shares with later
/// publishes when quorum detached it; while nothing polled it, the lock went
/// to it on release and every later publish waited behind it, including the
/// one that kept the host from adopting the tail.
#[tokio::test]
async fn a_detached_send_takes_its_turn_before_the_host_adopts_its_tail() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("detached tail lock key");
    let mut alice = session(dir.path().join("alice.sqlite"), &key, b"detach-lock-alice");
    let shared = confirmed_fanout_group(&mut alice, "shared relays", vec![]).await;
    let slow_only = confirmed_fanout_group(&mut alice, "slow relay only", vec![]).await;

    let slow = TransportEndpoint("wss://detach-lock-slow.example".into());
    let fast = TransportEndpoint("wss://detach-lock-fast.example".into());
    let routing = fanout_route(&shared, vec![slow.clone(), fast.clone()])
        .required_acks(1)
        .with_group_route(
            slow_only.clone(),
            slow_only.as_slice().to_vec(),
            vec![slow.clone()],
        );
    let adapter = RecordingAdapter::default();
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    *adapter.inner.endpoint_lock.lock().unwrap() = Some((slow.clone(), lock.clone()));
    let mut runtime = fanout_runtime(
        alice,
        adapter.clone(),
        routing,
        Arc::new(TestWallClock::new(200_000)),
    );
    runtime.set_detached_outbound_fanout_tails(true);
    let sender = hex::encode(runtime.self_id().as_slice());
    let message = |group: &GroupId, text: &str| SendIntent::AppMessage {
        group_id: group.clone(),
        expected_epoch: None,
        only_to_members: None,
        payload: app_payload_for(&sender, text),
    };

    // The slow relay's send queues for the held lock; the fast relay meets
    // quorum, so that send detaches into a tail the host has not adopted.
    let held = lock.clone().lock_owned().await;
    tokio::time::timeout(
        Duration::from_secs(5),
        runtime.send(message(&shared, "first")),
    )
    .await
    .expect("quorum on the fast relay must not wait for the slow relay")
    .unwrap();
    assert!(runtime.has_prepared_outbound_fanout_tails());
    drop(held);

    // A later publish needs the same lock before the tail is adopted.
    tokio::time::timeout(
        Duration::from_secs(5),
        runtime.send(message(&slow_only, "second")),
    )
    .await
    .expect("a detached send must not keep the lock from later publishes")
    .unwrap();

    let tails = runtime.take_prepared_outbound_fanout_tails();
    assert_eq!(tails.len(), 1, "the first send's slow relay detached");
    for tail in tails {
        let completed = tokio::time::timeout(Duration::from_secs(5), tail.run())
            .await
            .expect("the detached send finished on its own");
        runtime.finish_outbound_fanout_tail(completed).unwrap();
    }
    let stored = runtime.outbound_fanouts_for_group(&shared).unwrap();
    assert!(
        !stored.is_empty()
            && stored.iter().all(|fanout| {
            fanout.target_status(0) == Some(cgka_traits::FanoutTargetStatus::Accepted)
        }),
        "the detached send reached its relay"
    );
}

/// Abandoning a detached secondary tail (cancellation/shutdown) releases its
/// reservation while leaving the durable `Attempting` status in SQLite so the
/// next pass retries the exact frozen event with exposure preserved.
#[tokio::test]
async fn abandoned_detached_fanout_tail_leaves_attempting_target_retryable() {
    use cgka_traits::FanoutTargetStatus;

    let dir = relaxed_storage_dir().unwrap();
    let (mut runtime, group, _adapter, gate) = gated_secondary(
        dir.path(),
        "abandoned detached tail key",
        b"abandon-alice",
        "abandoned tail",
        "abandon",
        None,
    )
    .await;

    let tail = detach_rename(&mut runtime, &group, "renamed").await;
    let msg_id = tail.message_id().clone();
    let indexes = tail.target_indexes().to_vec();
    drop(tail);
    runtime.abandon_outbound_fanout_tail(&msg_id, &indexes);

    let stored = runtime.outbound_fanouts_for_group(&group).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].target_status(0), Some(FanoutTargetStatus::Attempting));
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
        Some(0),
        "abandoned Attempting target must be immediately retryable"
    );

    // Unblock slow relay and confirm retry delivers the exact frozen event and retires it.
    gate.add_permits(2);
    runtime.advance_convergence(&group).await.unwrap();
    assert!(
        runtime
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty(),
        "retried abandoned target must settle and retire the fanout"
    );
}

/// When a detached secondary relay returns a real retryable failure, finishing
/// the tail records the failure, schedules backoff, and surfaces the group in
/// `pending_convergence` for normal retry.
#[tokio::test]
async fn detached_fanout_tail_records_real_secondary_failure_for_backoff() {
    let dir = relaxed_storage_dir().unwrap();
    let (mut runtime, group, _adapter, gate) = gated_secondary(
        dir.path(),
        "failed detached tail key",
        b"fail-tail-alice",
        "failed tail",
        "fail",
        Some(TransportEndpointFailureKind::RetryableUnavailable),
    )
    .await;

    let tail = detach_rename(&mut runtime, &group, "renamed").await;
    gate.add_permits(1);
    let completed = tail.run().await;
    let effects = runtime.finish_outbound_fanout_tail(completed).unwrap();
    assert_eq!(effects.pending_convergence, vec![group.clone()]);
    let slow = TransportEndpoint("wss://fail-slow.example".into());
    let (fanout, index) = stored_fanout(&runtime, &slow);
    assert_eq!(fanout.target_status(index), Some(FanoutTargetStatus::RetryableUnavailable));
    assert_eq!(fanout.target_attempt_count(index), 1);
    assert_retry_delay(&runtime, &group, Some(5_000));
}

/// Foreground pressure yielding an already-confirmed secondary retry pass
/// detaches the in-flight relay future into a `PreparedOutboundFanoutTail`
/// instead of cancelling its socket (`YieldConfirmedForegroundToDetached`).
#[tokio::test]
async fn confirmed_secondary_retry_yields_into_detached_tail() {
    use cgka_traits::FanoutTargetStatus;

    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("yield detached tail key");
    let mut alice = session(dir.path().join("alice.sqlite"), &key, b"yield-tail-alice");
    let group = confirmed_fanout_group(&mut alice, "yield detached", vec![]).await;

    let slow = TransportEndpoint("wss://yield-detached-slow.example".into());
    let fast = TransportEndpoint("wss://yield-detached-fast.example".into());
    let routing = one_ack_routing(&group, vec![slow.clone(), fast.clone()]);
    let adapter = RecordingAdapter::default();
    adapter.unavailable(vec![slow.clone()]);
    let wall = Arc::new(TestWallClock::new(200_000));
    let mut runtime = fanout_runtime(alice, adapter.clone(), routing, wall.clone());
    runtime.set_detached_outbound_fanout_tails(true);

    // Pass 1: fast ACKs (MLS confirmed), slow fails retryably and enters backoff.
    runtime
        .send(rename_group(group.clone(), "renamed"))
        .await
        .unwrap();
    assert!(
        runtime.take_prepared_outbound_fanout_tails().is_empty(),
        "both relays finished synchronously on pass 1"
    );
    assert_eq!(adapter.publishes().len(), 2);

    // Advance past retry backoff, let slow succeed once unblocked, and gate it.
    let delay_ms = runtime
        .outbound_fanout_retry_delay_ms(&group)
        .unwrap()
        .expect("slow relay backed off");
    wall.set(200_000 + delay_ms.div_ceil(1_000) + 1);
    adapter.unavailable(vec![]);
    let gate = adapter.gate_endpoint(slow.clone());

    let (request_yield, requested) = tokio::sync::oneshot::channel();
    {
        let retry = runtime.advance_convergence_with_publication_progress_and_yield(
            &group,
            Arc::new(|_, _| {}),
            async {
                let _ = requested.await;
            },
        );
        tokio::pin!(retry);
        wait_for_publish_count(retry.as_mut(), &adapter, 3).await;
        request_yield.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), retry)
            .await
            .expect("confirmed secondary retry yields promptly into detached tail")
            .unwrap();
    }

    let tails = runtime.take_prepared_outbound_fanout_tails();
    assert_eq!(tails.len(), 1, "yielded retry must detach instead of cancel");
    let tail = tails.into_iter().next().unwrap();
    assert_eq!(tail.target_indexes(), &[0]);
    let stored = runtime.outbound_fanouts_for_group(&group).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].target_status(0), Some(FanoutTargetStatus::Attempting));
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
        None,
        "reserved yielded tail must not schedule a concurrent retry"
    );

    gate.add_permits(1);
    let completed = tokio::time::timeout(Duration::from_secs(5), tail.run())
        .await
        .expect("yielded detached tail finishes once unblocked");
    runtime.finish_outbound_fanout_tail(completed).unwrap();
    assert!(
        runtime
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty(),
        "settled fanout must retire once yielded detached tail ACKs"
    );
    assert_eq!(
        adapter.publishes().len(),
        3,
        "yielded secondary retry finished on its detached future without a third attempt"
    );
}

/// When a first-attempt secondary relay returns a definitive `TerminalRejected`
/// (e.g. `blocked: policy`) on its detached tail, reattaching the attempt's
/// `HeldAttemptToken` lets `finish_outbound_fanout_tail` end that target
/// `Failed` without setting the exposure bit and retire the fanout cleanly.
#[tokio::test]
async fn detached_fanout_tail_terminal_rejection_ends_target_and_retires_fanout() {
    let dir = relaxed_storage_dir().unwrap();
    let (mut runtime, group, adapter, gate) = gated_secondary(
        dir.path(),
        "terminal rejected detached tail key",
        b"term-rej-alice",
        "terminal rejected tail",
        "policy-refuse",
        Some(TransportEndpointFailureKind::TerminalRejected),
    )
    .await;

    let tail = detach_rename(&mut runtime, &group, "renamed").await;
    gate.add_permits(1);
    let completed = tokio::time::timeout(Duration::from_secs(5), tail.run())
        .await
        .expect("detached tail returns terminal rejection");
    let effects = runtime.finish_outbound_fanout_tail(completed).unwrap();
    assert!(
        effects.pending_convergence.is_empty(),
        "terminally refused secondary target must not schedule retry: {:?}",
        effects.pending_convergence
    );
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
        None,
        "terminally refused secondary target must not remain retryable"
    );
    assert!(
        runtime
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty(),
        "fanout must retire once secondary target ends Failed via TerminalRejected"
    );
    let slow = TransportEndpoint("wss://policy-refuse-slow.example".into());
    let report = runtime.undelivered_commit(&group).unwrap().unwrap();
    assert_eq!(report.refused_endpoints, [refused(&slow, CommitRefusalCause::Rejected)]);
    assert_eq!(
        adapter.publishes().len(),
        2,
        "terminally refused secondary target must not be retried"
    );
}

/// A pass ends by deleting the stored fanout of a commit that is settled. When
/// only that fails, the pass still says how the commit ended, and the first
/// pass that can delete the fanout does so without sending the commit again.
#[tokio::test]
async fn a_pass_that_cannot_delete_a_settled_fanout_still_returns_its_result() {
    let refusing = TransportEndpoint("wss://cleanup-refusing.example".into());
    let accepting = TransportEndpoint("wss://cleanup-accepting.example".into());
    for accepted in [false, true] {
        let (name, relays) = if accepted {
            ("cleanup-confirmed", vec![&refusing, &accepting])
        } else {
            ("cleanup-rolled-back", vec![&refusing])
        };
        let (fixture, alice) = FloorFixture::new(name, &relays).await;
        let adapter = RecordingAdapter::default();
        adapter.refuse_commits_as_too_large(vec![refusing.clone()]);
        let mut runtime = fixture.runtime(alice, &adapter);
        let connection = rusqlite::Connection::open(&fixture.alice_path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &connection,
            &raw_test_key(FLOOR_KEY),
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER fail_fanout_cleanup BEFORE DELETE ON cgka_outbound_fanout
                 BEGIN SELECT RAISE(ABORT, 'injected fanout cleanup failure'); END;",
            )
            .unwrap();

        let effects = runtime.send(fixture.rename()).await.unwrap();

        if accepted {
            assert_one_confirmation(&effects.pending);
        } else {
            assert_one_rollback(&effects.pending);
        }
        runtime.resume_outbound_fanouts().await.unwrap();
        assert_eq!(runtime.session().outbound_fanouts().unwrap().len(), 1);

        connection
            .execute_batch("DROP TRIGGER fail_fanout_cleanup;")
            .unwrap();
        runtime.resume_outbound_fanouts().await.unwrap();
        assert!(runtime.session().outbound_fanouts().unwrap().is_empty());
        assert_eq!(adapter.commit_publishes().len(), usize::from(accepted));
    }
}

/// `RetryableUnavailable` targets back off exponentially (`5s -> 10s -> 20s ->
/// ... -> 1h`) instead of spinning every 5 seconds forever, while a restored
/// connectivity wake still schedules an immediate retry.
#[tokio::test]
async fn retryable_unavailable_backs_off_exponentially_to_one_hour() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("exponential unavailable backoff key");
    let mut alice = session(dir.path().join("alice.sqlite"), &key, b"exp-unavail-alice");
    let group = confirmed_fanout_group(&mut alice, "exp backoff", vec![]).await;

    let dead = TransportEndpoint("wss://dead-unavail.example".into());
    let fast = TransportEndpoint("wss://fast-unavail.example".into());
    let routing = one_ack_routing(&group, vec![fast.clone(), dead.clone()]);
    let adapter = RecordingAdapter::default();
    adapter.unavailable(vec![dead.clone()]);
    let mut now_secs = 200_000_u64;
    let wall = Arc::new(TestWallClock::new(now_secs));
    let mut runtime = fanout_runtime(alice, adapter.clone(), routing, wall.clone());

    runtime
        .send(rename_group(group.clone(), "backoff curve"))
        .await
        .unwrap();
    // Attempts 1..=11: 5s, 10s, 20s, 40s, 80s, 160s, 320s, 640s, 1280s, 2560s, 3600s (1h cap).
    let expected_delays_ms = [
        5_000_u64,
        10_000,
        20_000,
        40_000,
        80_000,
        160_000,
        320_000,
        640_000,
        1_280_000,
        2_560_000,
        3_600_000,
        3_600_000,
    ];
    for (step, &expected_ms) in expected_delays_ms.iter().enumerate() {
        assert_eq!(
            runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
            Some(expected_ms),
            "attempt {} must back off for {} ms",
            step + 1,
            expected_ms
        );
        // Before the backoff elapses, resume must not send again.
        let before = adapter.publishes().len();
        wall.set(now_secs + expected_ms / 1_000 - 1);
        runtime.resume_outbound_fanouts().await.unwrap();
        assert_eq!(
            adapter.publishes().len(),
            before,
            "attempt {} must not fire before {} ms",
            step + 1,
            expected_ms
        );
        // Once the backoff elapses, resume fires exactly one retry.
        now_secs += expected_ms / 1_000;
        wall.set(now_secs);
        runtime.resume_outbound_fanouts().await.unwrap();
        assert_eq!(
            adapter.publishes().len(),
            before + 1,
            "attempt {} must fire at {} ms",
            step + 1,
            expected_ms
        );
    }

    // Restored connectivity clears the stored attempt timestamp and wakes immediately.
    let mut fanout = runtime
        .outbound_fanouts_for_group(&group)
        .unwrap()
        .remove(0);
    assert_eq!(fanout.wake_targets_for_restored_connectivity(), 1);
    runtime.session().put_outbound_fanout(&fanout).unwrap();
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
        Some(0),
        "connectivity restore must wake backed-off unavailable relay immediately"
    );
}

/// Secondary catch-up relays on already-confirmed commits and already-accepted
/// application messages expire after 24 hours so dead relays do not accumulate
/// eternal fanout rows (preserving any explicit `CommitRefusal`). By contrast,
/// an unconfirmed `Pending` commit (including `PossiblyExposed`) NEVER expires.
#[tokio::test]
async fn secondary_relays_expire_after_24h_on_confirmed_commit_and_accepted_app_message_while_pending_commit_never_expires()
{
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("secondary ttl key");
    let mut alice = session(dir.path().join("alice.sqlite"), &key, b"sec-ttl-alice");
    let sender = hex::encode(alice.self_id().as_slice());
    let group = confirmed_fanout_group(&mut alice, "secondary ttl", vec![]).await;

    let fast = TransportEndpoint("wss://ttl-fast.example".into());
    let dead = TransportEndpoint("wss://ttl-dead.example".into());
    let refused = TransportEndpoint("wss://ttl-refused.example".into());
    let routing = one_ack_routing(&group, vec![fast.clone(), dead.clone(), refused.clone()]);
    let adapter = RecordingAdapter::default();
    adapter.unavailable(vec![dead.clone()]);
    adapter.refuse_commits_as_too_large(vec![refused.clone()]);
    let start_secs = 500_000_u64;
    let wall = Arc::new(TestWallClock::new(start_secs));
    let mut runtime = fanout_runtime(alice, adapter.clone(), routing.clone(), wall.clone());

    // Case A: Confirmed commit with 1 accepted, 1 dead (retryable), 1 refused (terminal).
    runtime
        .send(rename_group(
            group.clone(),
            "confirmed with dead secondary",
        ))
        .await
        .unwrap();
    // Case B: Accepted application message with 1 accepted, 1 dead, 1 refused.
    let app_effects = runtime
        .send(SendIntent::AppMessage {
            group_id: group.clone(),
            payload: app_payload_for(&sender, b"app msg with dead secondary"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    runtime
        .acknowledge_published_app_messages(&app_effects.published_app_messages)
        .unwrap();
    assert_eq!(runtime.outbound_fanouts_for_group(&group).unwrap().len(), 2);

    // Just before 24h: dead secondary is still reported as owed.
    wall.set(start_secs + 24 * 60 * 60 - 60);
    let (before_commits, _) = runtime.undelivered_commits_in(&group, None).unwrap();
    assert_eq!(before_commits.len(), 1);
    assert_eq!(before_commits[0].owed_endpoints, vec![dead.clone()]);
    assert_eq!(before_commits[0].refused_endpoints.len(), 1);

    // At 24h: undelivered_commits_in clears owed_endpoints (while keeping refusal),
    // and resuming retires both the confirmed commit and accepted app message fanouts
    // without another publish attempt to the dead relay.
    wall.set(start_secs + 24 * 60 * 60);
    let (at_ttl_commits, _) = runtime.undelivered_commits_in(&group, None).unwrap();
    assert_eq!(at_ttl_commits.len(), 1);
    assert!(
        at_ttl_commits[0].owed_endpoints.is_empty(),
        "expired secondary relay must stop being reported as owed at 24h"
    );
    assert_eq!(
        at_ttl_commits[0].refused_endpoints.len(),
        1,
        "explicit CommitRefusal must remain until acknowledged"
    );
    let publishes_before = adapter.publishes().len();
    let resumed = runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(
        adapter.publishes().len(),
        publishes_before,
        "expired secondary targets must retire without sending again"
    );
    // Acknowledge the app message's final projection (as marmot-app does after
    // every drain) so its settled fanout retires too.
    runtime
        .acknowledge_published_app_messages(&resumed.published_app_messages)
        .unwrap();
    assert!(
        runtime
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty(),
        "both confirmed commit and accepted app message fanouts must retire at 24h"
    );
    // Explicit refusal survived fanout retirement.
    let (after_retire_commits, _) = runtime.undelivered_commits_in(&group, None).unwrap();
    assert_eq!(after_retire_commits.len(), 1);
    assert!(after_retire_commits[0].owed_endpoints.is_empty());
    assert_eq!(after_retire_commits[0].refused_endpoints.len(), 1);

    // Case C: Unconfirmed Pending commit with PossiblyExposed MUST NEVER expire,
    // even past 24h and 72h.
    runtime.acknowledge_commit_refusals(&group).unwrap();
    adapter.refuse_commits_as_too_large(Vec::new());
    adapter.possibly_exposed(vec![fast.clone(), dead.clone(), refused.clone()]);
    let pending_start = start_secs + 24 * 60 * 60 + 10;
    wall.set(pending_start);
    runtime
        .send(rename_group(group.clone(), "pending exposed commit"))
        .await
        .unwrap();
    for jump_hours in [24_u64, 72] {
        wall.set(pending_start + jump_hours * 60 * 60);
        let before = adapter.publishes().len();
        runtime.resume_outbound_fanouts().await.unwrap();
        assert!(
            adapter.publishes().len() > before,
            "unconfirmed Pending commit must keep retrying at +{jump_hours}h"
        );
        let stored = runtime.outbound_fanouts_for_group(&group).unwrap();
        assert_eq!(stored.len(), 1);
        assert!(
            matches!(stored[0].mls_state(), FanoutMlsState::Pending(_)),
            "unconfirmed Pending commit must never be abandoned or retired at +{jump_hours}h"
        );
        assert!(
            stored[0]
                .target_statuses()
                .iter()
                .all(|status| *status != FanoutTargetStatus::Abandoned),
            "no target on a Pending commit may ever be Abandoned"
        );
    }
}

#[derive(Debug)]
struct TestWallClockMs(AtomicU64);

impl TestWallClockMs {
    fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }

    fn set_ms(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::Relaxed);
    }

    fn advance_ms(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::Relaxed);
    }
}

impl WallClock for TestWallClockMs {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::Relaxed) / 1_000)
    }

    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Clone)]
struct ClockAdvancingFailureAdapter {
    inner: RecordingAdapter,
    wall: Arc<TestWallClockMs>,
    advance_per_publish_ms: Arc<AtomicU64>,
}

#[async_trait]
impl TransportAdapter for ClockAdvancingFailureAdapter {
    async fn activate_account(
        &self,
        activation: TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        self.inner.activate_account(activation).await
    }

    async fn sync_account_groups(
        &self,
        sync: TransportGroupSync,
    ) -> Result<(), TransportAdapterError> {
        self.inner.sync_account_groups(sync).await
    }

    async fn deactivate_account(&self, account_id: &MemberId) -> Result<(), TransportAdapterError> {
        self.inner.deactivate_account(account_id).await
    }

    async fn publish(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        let delta = self.advance_per_publish_ms.load(Ordering::Relaxed);
        if delta > 0 {
            self.wall.advance_ms(delta);
        }
        self.inner.publish(request).await
    }

    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        self.inner.receive().await
    }

    async fn read_back(
        &self,
        account_id: &MemberId,
        message: &TransportMessage,
        endpoints: &[TransportEndpoint],
    ) -> Vec<TransportReadBack> {
        self.inner.read_back(account_id, message, endpoints).await
    }

    async fn commit_size_refusals(
        &self,
        message: &TransportMessage,
        target: &TransportPublishTarget,
    ) -> Vec<TransportEndpointFailure> {
        self.inner.commit_size_refusals(message, target).await
    }

    fn event_len(&self, message: &TransportMessage) -> Option<usize> {
        self.inner.event_len(message)
    }

    async fn warm_event_limits(&self, endpoints: &[TransportEndpoint]) {
        self.inner.warm_event_limits(endpoints).await
    }

    fn event_size_limits(&self) -> Arc<dyn cgka_traits::EventSizeLimits> {
        self.inner.event_size_limits()
    }

    async fn publish_commit(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        let delta = self.advance_per_publish_ms.load(Ordering::Relaxed);
        if delta > 0 {
            self.wall.advance_ms(delta);
        }
        self.inner.publish_commit(request).await
    }
}

/// Offline connect/publish failures taking >= 5s on a below-quorum / `Pending`
/// fanout must refresh the target's retry clock on failure so `outbound_fanout_retry_delay_ms`
/// schedules a full 5s cooldown instead of `Some(0)` tight-spinning, while
/// strictly preserving `first_attempt_at_ms`.
#[tokio::test]
async fn offline_slow_pending_fanout_failure_schedules_full_cooldown_without_spin() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("offline slow spin key");
    let mut alice = session(dir.path().join("alice.sqlite"), &key, b"offline-spin-alice");
    let group = confirmed_fanout_group(&mut alice, "offline spin", vec![]).await;

    let relay = TransportEndpoint("wss://offline-slow.example".into());
    let routing = one_ack_routing(&group, vec![relay.clone()]);
    let recording = RecordingAdapter::default();
    recording.unavailable(vec![relay]);
    let start_ms = 500_000_000_u64;
    let wall = Arc::new(TestWallClockMs::new(start_ms));
    let advance_per_publish_ms = Arc::new(AtomicU64::new(7_000));
    let adapter = ClockAdvancingFailureAdapter {
        inner: recording.clone(),
        wall: wall.clone(),
        advance_per_publish_ms: advance_per_publish_ms.clone(),
    };
    let mut runtime = fanout_runtime(alice, adapter, routing, wall.clone());

    runtime
        .send(rename_group(group.clone(), "offline slow"))
        .await
        .unwrap();
    assert_eq!(recording.publishes().len(), 1);
    assert_eq!(wall.now_ms(), start_ms + 7_000);

    // Must schedule full 5_000ms cooldown from the failure completion timestamp, NOT Some(0)!
    assert_retry_delay(&runtime, &group, Some(5_000));
    let stored = runtime.outbound_fanouts_for_group(&group).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].first_attempt_at_ms(),
        Some(start_ms),
        "first_attempt_at_ms must stay at original attempt start"
    );

    // Resuming just before +5_000ms must send zero retries.
    wall.advance_ms(4_999);
    assert_retry_delay(&runtime, &group, Some(1));
    runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(recording.publishes().len(), 1);

    // Advancing the final 1ms fires one retry, which again advances 7s and cools down 5s.
    wall.advance_ms(1);
    assert_retry_delay(&runtime, &group, Some(0));
    runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(recording.publishes().len(), 2);
    assert_retry_delay(&runtime, &group, Some(5_000));
    assert_eq!(
        runtime.outbound_fanouts_for_group(&group).unwrap()[0].first_attempt_at_ms(),
        Some(start_ms)
    );
}

/// Sub-second precision in `drive_outbound_fanout` and `undelivered_commits_in`:
/// when a commit's attempt was recorded at a sub-second ms (`100_350ms`), its
/// 5s retry must fire at `105_350ms` (with zero spin iterations when
/// `outbound_fanout_retry_delay_ms` returns `Some(0)`), and secondary retention
/// expiry must honor sub-second ms consistently across both methods.
#[tokio::test]
async fn subsecond_frozen_fanout_retry_fires_once_at_due_ms_without_spin() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("subsecond precision key");
    let mut alice = session(dir.path().join("alice.sqlite"), &key, b"subsec-alice");
    let group = confirmed_fanout_group(&mut alice, "subsecond", vec![]).await;

    let fast = TransportEndpoint("wss://subsec-fast.example".into());
    let slow = TransportEndpoint("wss://subsec-slow.example".into());
    let routing = one_ack_routing(&group, vec![fast, slow.clone()]);
    let adapter = RecordingAdapter::default();
    adapter.unavailable(vec![slow]);
    let start_ms = 500_000_350_u64;
    let wall = Arc::new(TestWallClockMs::new(start_ms));
    let mut runtime = fanout_runtime(alice, adapter.clone(), routing, wall.clone());

    runtime
        .send(rename_group(group.clone(), "subsecond renamed"))
        .await
        .unwrap();
    let stored = runtime.outbound_fanouts_for_group(&group).unwrap();
    assert_eq!(stored[0].created_at_ms(), start_ms);
    let before = adapter.publishes().len();

    // 1ms before due (at 500_005_349ms): delay is Some(1), resume publishes nothing.
    wall.set_ms(start_ms + 4_999);
    assert_retry_delay(&runtime, &group, Some(1));
    runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(adapter.publishes().len(), before);

    // At exact due ms (500_005_350ms): delay is Some(0), resume MUST fire once immediately.
    wall.set_ms(start_ms + 5_000);
    assert_retry_delay(&runtime, &group, Some(0));
    runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(
        adapter.publishes().len(),
        before + 1,
        "retry must execute at exact due millisecond without spinning on truncated seconds"
    );
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group).unwrap(),
        Some(10_000),
        "second failure on confirmed secondary relay enters 10s backoff"
    );

    // At 24h sub-second retention boundary (`first_accepted_ms + 24h`), both
    // undelivered_commits_in and drive_outbound_fanout see the exact ms expiry.
    let first_accepted_ms = stored[0].first_acceptance_observation().unwrap().at_ms;
    let ttl_ms = 24 * 60 * 60 * 1_000;
    wall.set_ms(first_accepted_ms + ttl_ms - 1);
    let (before_ttl, _) = runtime.undelivered_commits_in(&group, None).unwrap();
    assert_eq!(before_ttl.len(), 1);
    assert_eq!(before_ttl[0].owed_endpoints.len(), 1);

    wall.set_ms(first_accepted_ms + ttl_ms);
    let (at_ttl, _) = runtime.undelivered_commits_in(&group, None).unwrap();
    assert!(
        at_ttl.is_empty(),
        "undelivered_commits_in must expire secondary target at exact sub-second TTL"
    );
    let publishes_at_ttl = adapter.publishes().len();
    runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(adapter.publishes().len(), publishes_at_ttl);
    assert!(
        runtime
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty(),
        "drive_outbound_fanout must retire expired secondary target at exact sub-second TTL"
    );
}

/// #3867: while an in-flight detached secondary tail owns the only outstanding
/// targets of a confirmed fanout, `has_pending_outbound_fanouts` must return
/// `false`, matching `outbound_fanout_retry_delay_ms == Ok(None)`. Once the
/// tail is abandoned, `has_pending_outbound_fanouts` becomes `true` again.
#[tokio::test]
async fn detached_fanout_tail_excludes_reserved_targets_from_has_pending_outbound_fanouts() {
    let dir = relaxed_storage_dir().unwrap();
    let (mut runtime, group, _adapter, gate) = gated_secondary(
        dir.path(),
        "detached tail pending check key",
        b"tail-pend-alice",
        "tail pending",
        "tail-pend",
        None,
    )
    .await;

    let tail = detach_rename(&mut runtime, &group, "tail pending updated").await;

    assert_retry_delay(&runtime, &group, None);
    assert!(
        !runtime.has_pending_outbound_fanouts(&group).unwrap(),
        "reserved detached tail targets must not keep has_pending_outbound_fanouts true"
    );

    // Abandoning the tail releases the reservation so durable Attempting is retryable again.
    runtime.abandon_outbound_fanout_tail(tail.message_id(), tail.target_indexes());
    assert!(
        runtime.has_pending_outbound_fanouts(&group).unwrap(),
        "abandoned tail leaves unreserved Attempting target pending"
    );
    gate.add_permits(1);
    drop(tail);
}

/// `absorb_account_effects` must preserve `other.fanout` so maintenance passes
/// return `OutboundFanoutOutcome` values to callers.
#[tokio::test]
async fn maintenance_effects_preserve_outbound_fanout_outcomes() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("maintenance fanout outcomes key");
    let mut alice = session(dir.path().join("alice.sqlite"), &key, b"maint-fanout-alice");
    let group = confirmed_fanout_group(&mut alice, "maint fanout", vec![]).await;

    let relay = TransportEndpoint("wss://maint-fanout.example".into());
    let routing = one_ack_routing(&group, vec![relay.clone()]);
    let adapter = RecordingAdapter::default();
    adapter.unavailable(vec![relay]);
    let wall = Arc::new(TestWallClock::new(200_000));
    let mut runtime = AccountDeviceRuntime::new(
        alice,
        adapter.clone(),
        routing,
        RecordingKeyPackages::default(),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate())
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );

    // Enroll a due jitter manual obligation so `run_due_maintenance` stages a
    // self-update whose initial publish fails retryably (`PendingPublication`).
    let obligation_id = cgka_traits::MessageId::new(vec![0x5A; 32]);
    runtime
        .session()
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: obligation_id.clone(),
            group_id: group.clone(),
            trigger: cgka_traits::MaintenanceTrigger::Manual,
            phase: cgka_traits::MaintenancePhase::Jitter,
            created_at: Timestamp(100_000),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: Some(Timestamp(100_000)),
            own_leaf_baseline_hash: Some(runtime.session().own_leaf_hash(&group).unwrap()),
            sampled_jitter_ms: 0,
            not_before: Some(Timestamp(0)),
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();
    let initial_maint = runtime.run_due_maintenance().await.unwrap();
    assert_eq!(initial_maint.fanout.len(), 1);
    assert!(!initial_maint.fanout[0].mls_confirmed);
    assert_eq!(
        stored_obligation(&runtime, &obligation_id).phase,
        cgka_traits::MaintenancePhase::PendingPublication
    );

    // Let the relay accept on the maintenance retry and run maintenance.
    adapter.unavailable(Vec::new());
    wall.set(200_010);
    let maint_effects = runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        maint_effects.fanout.len(),
        1,
        "maintenance must preserve resumed OutboundFanoutOutcome values"
    );
    assert!(maint_effects.fanout[0].mls_confirmed);
    assert_eq!(maint_effects.fanout[0].accepted_targets, 1);
}

/// Regression for #5128 item 2: optional relay size-limit warmup inside
/// `advance_convergence_for_catch_up` must yield promptly when the catch-up
/// yield signal fires while settling inbound convergence inputs locally and
/// leaving queued invites pending, whereas an ordinary
/// `advance_convergence_with_publication_progress_and_yield` pass (even with an
/// already-ready foreground-send yield signal) must still complete size-limit
/// warmup before draining so an oversized Welcome is refused instead of
/// published unchecked.
#[tokio::test]
async fn advance_convergence_yields_stalled_warm_event_limits_without_blocking() {
    struct StalledWarmupAdapter {
        inner: RecordingAdapter,
        stalled: Arc<AtomicBool>,
        reached: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl TransportAdapter for StalledWarmupAdapter {
        async fn activate_account(
            &self,
            activation: TransportAccountActivation,
        ) -> Result<(), TransportAdapterError> {
            self.inner.activate_account(activation).await
        }

        async fn sync_account_groups(
            &self,
            sync: TransportGroupSync,
        ) -> Result<(), TransportAdapterError> {
            self.inner.sync_account_groups(sync).await
        }

        async fn deactivate_account(
            &self,
            account_id: &MemberId,
        ) -> Result<(), TransportAdapterError> {
            self.inner.deactivate_account(account_id).await
        }

        async fn publish(
            &self,
            request: TransportPublishRequest,
        ) -> Result<TransportPublishReport, TransportAdapterError> {
            self.inner.publish(request).await
        }

        async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
            self.inner.receive().await
        }

        async fn read_back(
            &self,
            account_id: &MemberId,
            message: &TransportMessage,
            endpoints: &[TransportEndpoint],
        ) -> Vec<TransportReadBack> {
            self.inner.read_back(account_id, message, endpoints).await
        }

        async fn commit_size_refusals(
            &self,
            message: &TransportMessage,
            target: &TransportPublishTarget,
        ) -> Vec<TransportEndpointFailure> {
            self.inner.commit_size_refusals(message, target).await
        }

        fn event_len(&self, message: &TransportMessage) -> Option<usize> {
            self.inner.event_len(message)
        }

        async fn warm_event_limits(&self, endpoints: &[TransportEndpoint]) {
            if !self.stalled.load(Ordering::SeqCst) {
                self.inner.warm_event_limits(endpoints).await;
                return;
            }
            let released = self.release.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            self.reached.notify_waiters();
            if self.stalled.load(Ordering::SeqCst) {
                released.await;
            }
            self.inner.warm_event_limits(endpoints).await;
        }

        fn event_size_limits(&self) -> Arc<dyn cgka_traits::EventSizeLimits> {
            self.inner.event_size_limits()
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("stalled warmup yield key");
    let conv_clock = manual_convergence_clock();
    let mut alice = session_with_convergence_clock(
        dir.path().join("alice.sqlite"),
        &key,
        b"warmup-alice",
        Arc::clone(&conv_clock),
    );
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"warmup-bob");
    let mut carol = session(dir.path().join("carol.sqlite"), &key, b"warmup-carol");

    let group = joined_fanout_group(&mut alice, &mut bob, "stalled warmup").await;
    let epoch_before = alice.group_record(&group).unwrap().epoch;
    let carol_kp = carol.fresh_key_package().await.unwrap();

    // Buffer Bob's SelfUpdate so Alice opens a convergence window, then queue
    // Carol's invite during that collecting window.
    buffer_peer_update(&mut alice, &mut bob, &group).await;
    let queued = alice
        .send(SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![carol_kp],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert!(!queued.queued.is_empty(), "Carol invite must be queued");
    // Advance past the quiescence window so inbound convergence is ready.
    conv_clock.advance_ms(60_000);

    let relay = TransportEndpoint("wss://warmup-group.example".into());
    let carol_inbox = TransportEndpoint("wss://warmup-carol-inbox.example".into());
    let routing = one_ack_routing(&group, vec![relay])
        .with_inbox_route(carol.self_id(), vec![carol_inbox.clone()]);

    let recording = RecordingAdapter::default();
    recording.refuse_welcomes_as_too_large(vec![carol_inbox]);
    let stalled = Arc::new(AtomicBool::new(true));
    let reached = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let adapter = StalledWarmupAdapter {
        inner: recording.clone(),
        stalled: Arc::clone(&stalled),
        reached: Arc::clone(&reached),
        release: Arc::clone(&release),
    };
    let wall = Arc::new(TestWallClock::new(300_000));
    let mut runtime = fanout_runtime(alice, adapter, routing, wall);

    let (yield_tx, yield_rx) = tokio::sync::oneshot::channel();
    let reached_fut = reached.notified();
    tokio::pin!(reached_fut);
    reached_fut.as_mut().enable();

    {
        let advance = runtime.advance_convergence_for_catch_up(
            &group,
            Arc::new(|_, _| {}),
            async move {
                let _ = yield_rx.await;
            },
        );
        tokio::pin!(advance);

        tokio::select! {
            res = &mut advance => panic!("advance_convergence unexpectedly finished before warmup stalled: {res:?}"),
            () = reached_fut => {}
        }

        // Signal yield while `warm_event_limits` is still stalled: `advance`
        // must yield promptly without waiting for `release`, settle Bob's
        // inbound commit locally, and leave Carol's queued invite intact.
        yield_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), advance)
            .await
            .expect("advance_convergence must yield promptly when warm_event_limits stalls")
            .unwrap();
    }
    assert!(
        runtime.has_queued_outbound_intents(&group).unwrap(),
        "queued invite must remain queued when catch-up warmup yielded before drain"
    );
    assert!(
        runtime.group_record(&group).unwrap().epoch > epoch_before,
        "yielding optional warmup must still settle inbound convergence inputs locally"
    );

    // Once unstalled, an ordinary scheduled pass with an already-ready
    // foreground-send yield signal MUST still complete `warm_event_limits`
    // before draining, loading the inbox size limit and refusing the oversized
    // invite unsent (`QueuedIntentRefused`) with zero commits published.
    stalled.store(false, Ordering::SeqCst);
    release.notify_waiters();
    let drained = runtime
        .advance_convergence_with_publication_progress_and_yield(
            &group,
            Arc::new(|_, _| {}),
            std::future::ready(()),
        )
        .await
        .unwrap();
    assert!(
        drained
            .events
            .iter()
            .any(|event| matches!(event, GroupEvent::QueuedIntentRefused { .. })),
        "ordinary scheduled pass must still warm size limits and refuse an oversized queued invite even with foreground-send yield set: {:?}",
        drained.events
    );
    assert!(
        recording.publishes().is_empty(),
        "oversized invite must be refused before publishing any commit"
    );
    assert!(
        !runtime.has_queued_outbound_intents(&group).unwrap(),
        "refused oversized invite must leave the outbound queue"
    );
}

/// Regression for #5128 follow-up: if the convergence yield signal fires while
/// `advance_convergence_for_catch_up` is parked waiting on the
/// Welcome-selection fence (`pause_welcome_publishes`), it must recheck the
/// yield signal after acquiring the fence and settle inbound inputs without
/// draining new queued outbound intents.
#[tokio::test]
async fn advance_convergence_skips_queued_outbound_drain_when_yield_fires_at_welcome_fence() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("welcome fence yield key");
    let conv_clock = manual_convergence_clock();
    let mut alice = session_with_convergence_clock(
        dir.path().join("alice.sqlite"),
        &key,
        b"fence-alice",
        Arc::clone(&conv_clock),
    );
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"fence-bob");
    let mut carol = session(dir.path().join("carol.sqlite"), &key, b"fence-carol");

    let group = joined_fanout_group(&mut alice, &mut bob, "welcome fence yield").await;
    let epoch_before = alice.group_record(&group).unwrap().epoch;
    let carol_kp = carol.fresh_key_package().await.unwrap();

    buffer_peer_update(&mut alice, &mut bob, &group).await;
    let queued = alice
        .send(SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![carol_kp],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert!(!queued.queued.is_empty(), "Carol invite must be queued");
    conv_clock.advance_ms(60_000);

    let relay = TransportEndpoint("wss://fence-group.example".into());
    let carol_inbox = TransportEndpoint("wss://fence-carol-inbox.example".into());
    let routing = one_ack_routing(&group, vec![relay])
        .with_inbox_route(carol.self_id(), vec![carol_inbox]);

    let adapter = RecordingAdapter::default();
    let wall = Arc::new(TestWallClock::new(300_000));
    let mut runtime = fanout_runtime(alice, adapter, routing, wall);

    // Hold the Welcome-selection fence before starting `advance_convergence`,
    // so `advance` passes `warm_size_check_limits` and parks on the fence.
    let welcome_fence = runtime.pause_welcome_starts_for_forget().await;
    let (yield_tx, yield_rx) = tokio::sync::oneshot::channel();
    {
        let advance = runtime.advance_convergence_for_catch_up(
            &group,
            Arc::new(|_, _| {}),
            async move {
                let _ = yield_rx.await;
            },
        );
        tokio::pin!(advance);

        // Poll `advance` until it parks on `pause_welcome_publishes`.
        tokio::select! {
            biased;
            res = &mut advance => panic!("advance_convergence unexpectedly passed held Welcome fence: {res:?}"),
            () = tokio::task::yield_now() => {}
        }

        // Fire yield while `advance` is waiting on the fence, then release the fence.
        yield_tx.send(()).unwrap();
        drop(welcome_fence);

        tokio::time::timeout(Duration::from_secs(2), advance)
            .await
            .expect("advance_convergence finishes promptly once Welcome fence releases")
            .unwrap();
    }

    assert!(
        runtime.has_queued_outbound_intents(&group).unwrap(),
        "queued invite must remain pending when yield fired while waiting on the Welcome-selection fence"
    );
    assert!(
        runtime.group_record(&group).unwrap().epoch > epoch_before,
        "inbound convergence inputs must still settle after acquiring the Welcome-selection fence"
    );

    // A subsequent quiet pass drains the deferred queued invite cleanly.
    runtime.advance_convergence(&group).await.unwrap();
    assert!(
        !runtime.has_queued_outbound_intents(&group).unwrap(),
        "queued invite must drain on the next quiet convergence pass"
    );
}

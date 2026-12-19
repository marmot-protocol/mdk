fn fanout_runtime<A: TransportAdapter, R: TransportRoutingPolicy>(
    session: AccountDeviceSession,
    adapter: A,
    routing: R,
    wall: Arc<dyn WallClock>,
) -> AccountDeviceRuntime<A, R, RecordingKeyPackages> {
    AccountDeviceRuntime::new(session, adapter, routing, RecordingKeyPackages::default())
        .with_maintenance_sources(
            wall,
            Arc::new(TestMonotonicClock::default()),
            Arc::new(TestRandom::new(0)),
        )
}

fn fanout_request(name: &str, members: Vec<cgka_traits::engine::KeyPackage>) -> CreateGroupRequest {
    CreateGroupRequest {
        name: name.into(),
        description: String::new(),
        members,
        required_features: vec![],
        app_components: vec![],
        initial_admins: vec![],
    }
}

async fn confirmed_fanout_group(
    alice: &mut AccountDeviceSession,
    name: &str,
    members: Vec<cgka_traits::engine::KeyPackage>,
) -> GroupId {
    let created = alice
        .create_group(fanout_request(name, members))
        .await
        .unwrap();
    let pending = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, .. } => *pending,
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    created.group_id
}

async fn joined_fanout_group(
    alice: &mut AccountDeviceSession,
    bob: &mut AccountDeviceSession,
    name: &str,
) -> GroupId {
    let members = vec![bob.fresh_key_package().await.unwrap()];
    let created = alice
        .create_group(fanout_request(name, members))
        .await
        .unwrap();
    let (pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => {
            (*pending, seal_and_bind(alice, welcomes).await.remove(0))
        }
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    bob.ingest(welcome).await.unwrap();
    created.group_id
}

async fn buffer_peer_update(
    alice: &mut AccountDeviceSession,
    bob: &mut AccountDeviceSession,
    group: &GroupId,
) {
    let update = bob
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    let (commit, pending) = match &update.publish[0] {
        PublishWork::GroupEvolution { msg, pending, .. } => (msg.clone(), *pending),
        other => panic!("expected GroupEvolution publish work, got {other:?}"),
    };
    bob.confirm_published(pending).await.unwrap();
    assert!(matches!(
        alice.ingest(commit).await.unwrap().outcome,
        cgka_traits::ingest::IngestOutcome::Buffered { .. }
    ));
}

async fn queue_fanout_message(alice: &mut AccountDeviceSession, group: &GroupId, message: &[u8]) {
    let sender = hex::encode(alice.self_id().as_slice());
    alice
        .queue_app_message_with_audit_context(
            group.clone(),
            app_payload_for(&sender, message),
            None,
            Default::default(),
        )
        .await
        .unwrap();
}

fn accept_first_target_expose_second(
    fanout: &mut OutboundFanout,
    endpoint: TransportEndpoint,
    reason: &str,
) {
    fanout.mark_attempt_started_at(0, 100_000).unwrap();
    fanout.mark_target_accepted(0).unwrap();
    fanout.mark_attempt_started_at(1, 100_000).unwrap();
    fanout
        .record_target_failure(
            1,
            TransportEndpointFailure {
                pre_send: false,
                size_class: None,
                required_pow_difficulty: None,
                endpoint,
                reason: reason.into(),
                kind: TransportEndpointFailureKind::PossiblyExposed,
                rejection_category: None,
            },
        )
        .unwrap();
}

fn fanout_route(group: &GroupId, endpoints: Vec<TransportEndpoint>) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![]).with_group_route(
        group.clone(),
        group.as_slice().to_vec(),
        endpoints,
    )
}

impl RecordingAdapter {
    fn gate_endpoint(&self, endpoint: TransportEndpoint) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        *self.inner.endpoint_gate.lock().unwrap() = Some((endpoint, gate.clone()));
        gate
    }
}

async fn send_rename_with_detached_tail(
    runtime: &mut AccountDeviceRuntime<
        RecordingAdapter,
        StaticTransportRouting,
        RecordingKeyPackages,
    >,
    group: &GroupId,
) -> marmot_session::PreparedOutboundFanoutTail {
    runtime
        .send(SendIntent::UpdateGroupData {
            group_id: group.clone(),
            name: Some("renamed".into()),
            description: None,
        })
        .await
        .unwrap();
    runtime
        .take_prepared_outbound_fanout_tails()
        .into_iter()
        .next()
        .expect("slow relay detached")
}

async fn run_until_fast_inbox_accepts(
    runtime: &mut WithdrawalRuntime,
    adapter: &RecordingAdapter,
) -> (
    Arc<tokio::sync::Semaphore>,
    MessageId,
    marmot_session::CompletedWelcomePublishTask,
) {
    let gate = adapter.gate_endpoint(TransportEndpoint(SLOW_INBOX.into()));
    let task = the_wave(runtime);
    let welcome = task.message_ids()[0].clone();
    let completed = tokio::time::timeout(Duration::from_secs(5), task.run())
        .await
        .expect("the wave returns at the fast relay's acceptance");
    (gate, welcome, completed)
}

async fn invite_fanout_pair(
    alice: &mut AccountDeviceSession,
    group: &GroupId,
    bob: &mut AccountDeviceSession,
    carol: &mut AccountDeviceSession,
) -> marmot_session::SessionEffects {
    alice
        .send(SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![
                bob.fresh_key_package().await.unwrap(),
                carol.fresh_key_package().await.unwrap(),
            ],
            initial_admins: vec![],
        })
        .await
        .unwrap()
}

async fn prepare_founding_wave(runtime: &mut WithdrawalRuntime, erin: &mut AccountDeviceSession) {
    let created = runtime
        .prepare_create_group_with_audit_context(
            fanout_request(
                "founding wave",
                vec![erin.fresh_key_package().await.unwrap()],
            ),
            Default::default(),
        )
        .await
        .unwrap();
    runtime
        .publish_prepared_session_effects_with_audit_context(created.effects, Default::default())
        .await
        .unwrap();
}

async fn create_link_welcome(
    alice: &mut AccountDeviceSession,
    bob: &mut AccountDeviceSession,
    chosen: GroupId,
) -> TransportMessage {
    let created = alice
        .create_group_with_chosen_id_and_audit_context(
            fanout_request("", vec![bob.fresh_key_package().await.unwrap()]),
            chosen,
            None,
            Timestamp(300_100),
            Default::default(),
        )
        .await
        .unwrap();
    match &created.effects.publish[0] {
        PublishWork::FoundingGroupCreated { welcomes } => welcomes[0].clone(),
        other => panic!("expected FoundingGroupCreated publish work, got {other:?}"),
    }
}

fn welcome_group_route(group: &GroupId) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
        .with_group_route(
            group.clone(),
            group.as_slice().to_vec(),
            vec![TransportEndpoint("wss://group.example".into())],
        )
}

fn welcome_deadline(runtime: &WithdrawalRuntime, welcome: &TransportMessage) -> Timestamp {
    runtime
        .session()
        .sent_welcome_deliver_until(&welcome.id)
        .unwrap()
        .expect("an invite's Welcome has a delivery deadline")
}

fn save_welcome_acceptance(runtime: &WithdrawalRuntime, welcome: &TransportMessage) {
    let mut fanout = runtime
        .session()
        .transport_fanout(&welcome.id)
        .unwrap()
        .expect("the failed pass keeps a retry record");
    for target in &mut fanout.targets {
        target.state = cgka_traits::TransportFanoutAttemptState::Accepted;
    }
    runtime.session().put_transport_fanout(&fanout).unwrap();
}

fn startup_welcome_wave(
    runtime: &mut WithdrawalRuntime,
) -> (Vec<MessageId>, marmot_session::PreparedWelcomePublishTask) {
    runtime
        .prepare_owed_welcome_retry_task_with_audit_context(Default::default())
        .unwrap()
        .expect("the startup retry finds owed Welcomes")
}

type PowRuntime =
    AccountDeviceRuntime<PowScriptAdapter, StaticTransportRouting, RecordingKeyPackages>;

impl PowScriptAdapter {
    fn with_real_sealer(sealer: Arc<transport_nostr_peeler::NostrInboxSealer>) -> Self {
        Self {
            inner: Arc::new(PowScriptAdapterInner {
                real_sealer_for_pow_check: Some(sealer),
                ..Default::default()
            }),
        }
    }

    fn require_pow(&self, endpoint: TransportEndpoint, bits: u8) {
        self.inner
            .enforced_pow
            .lock()
            .unwrap()
            .insert(endpoint, (bits, true));
    }

    fn require_unadvertised_pow(&self, endpoint: TransportEndpoint, bits: u8) {
        self.inner
            .enforced_pow
            .lock()
            .unwrap()
            .insert(endpoint, (bits, false));
    }

    fn mark_unreachable(&self, endpoint: TransportEndpoint) {
        self.inner.unreachable.lock().unwrap().insert(endpoint);
    }
}

fn pow_founding_request(name: &str, carol: cgka_traits::engine::KeyPackage) -> CreateGroupRequest {
    CreateGroupRequest {
        app_components: vec![nostr_routing()],
        ..fanout_request(name, vec![carol])
    }
}

async fn prepare_pow_welcomes(
    runtime: &mut PowRuntime,
    name: &str,
    carol: cgka_traits::engine::KeyPackage,
) -> (GroupId, Vec<TransportMessage>) {
    let created = runtime
        .prepare_create_group_with_optional_app_components_and_audit_context(
            pow_founding_request(name, carol),
            vec![],
            marmot_forensics::AuditEventContext::default(),
        )
        .await
        .unwrap();
    match created.effects.publish.into_iter().next().unwrap() {
        PublishWork::FoundingGroupCreated { welcomes } => (created.group_id, welcomes),
        other => panic!("expected FoundingGroupCreated, got {other:?}"),
    }
}

async fn publish_pow_welcome(
    runtime: &mut PowRuntime,
    name: &str,
    carol: cgka_traits::engine::KeyPackage,
) -> MessageId {
    let (group, welcomes) = prepare_pow_welcomes(runtime, name, carol).await;
    let canonical_id = welcomes[0].id.clone();
    runtime
        .publish_welcome_messages_with_audit_context(
            welcomes,
            Some(group),
            marmot_forensics::AuditEventContext::default(),
        )
        .await
        .unwrap();
    canonical_id
}

async fn advance_recovery_turn(runtime: &mut RecoveryRuntime) {
    runtime
        .advance_group_recovery(&[], &mut AccountDeviceEffects::default())
        .await
        .unwrap();
}

async fn run_recovery_turn(runtime: &mut RecoveryRuntime) {
    runtime.prepare_group_recovery().unwrap();
    advance_recovery_turn(runtime).await;
}

async fn ingest_recovery_welcome(
    peers: &mut RecoveryPeers,
    recipient: MemberId,
    welcome: TransportMessage,
) {
    peers
        .recipient
        .ingest_delivery(&recovery_inbox_delivery(recipient, welcome))
        .await
        .unwrap();
    assert!(
        !peers
            .recipient
            .group_record(&peers.group)
            .unwrap()
            .unrecoverable
    );
}

async fn assert_recovered_epoch_and_chat(peers: &mut RecoveryPeers) {
    assert_eq!(
        peers.recipient.session().epoch(&peers.group).unwrap(),
        peers.coordinator.session().epoch(&peers.group).unwrap()
    );
    assert_recovery_chat(
        &mut peers.coordinator,
        &peers.adapter,
        &mut peers.recipient,
        &peers.group,
    )
    .await;
}

async fn join_phone_by_rumor(
    bob: &mut AccountDeviceSession,
    phone: &mut Device,
    name: &str,
) -> GroupId {
    let (group, welcomes) = create_group(bob, &[&phone.key_package], name).await;
    let [to_phone] = &rumors_for(&welcomes, b"alice", &[&phone.key_package]).await[..] else {
        unreachable!()
    };
    assert_eq!(
        phone.ingest(to_phone).await.outcome,
        cgka_traits::IngestOutcome::Processed
    );
    group
}

async fn remove_and_refresh_phone(
    bob: &mut AccountDeviceSession,
    group: &GroupId,
    phone: &mut Device,
) {
    evolve(
        bob,
        SendIntent::RemoveMembers {
            group_id: group.clone(),
            members: vec![phone.runtime.session().self_id()],
        },
    )
    .await;
    phone.publish().await;
}

async fn invite_both_devices(
    bob: &mut AccountDeviceSession,
    group: &GroupId,
    phone: &Device,
    laptop: &Device,
) -> [TransportMessage; 2] {
    let welcomes = evolve(
        bob,
        SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![phone.key_package.clone(), laptop.key_package.clone()],
            initial_admins: Vec::new(),
        },
    )
    .await;
    rumors_for(
        &welcomes,
        b"alice",
        &[&phone.key_package, &laptop.key_package],
    )
    .await
    .try_into()
    .expect("one rumor for each device")
}

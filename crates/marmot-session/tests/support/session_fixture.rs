fn recording_runtime<A: TransportAdapter, R: TransportRoutingPolicy>(
    session: AccountDeviceSession,
    adapter: A,
    routing: R,
) -> AccountDeviceRuntime<A, R, RecordingKeyPackages> {
    AccountDeviceRuntime::new(session, adapter, routing, RecordingKeyPackages::default())
}

fn timed_runtime<A: TransportAdapter, R: TransportRoutingPolicy, K: KeyPackagePublisher>(
    runtime: AccountDeviceRuntime<A, R, K>,
    wall: Arc<dyn WallClock>,
    seed: u64,
) -> AccountDeviceRuntime<A, R, K> {
    runtime.with_maintenance_sources(
        wall,
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(seed)),
    )
}

fn key_package_routing(endpoints: &[&str]) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![]).key_package_endpoints(
        endpoints
            .iter()
            .map(|endpoint| TransportEndpoint((*endpoint).into()))
            .collect(),
    )
}

fn key_package_runtime<K: KeyPackagePublisher>(
    session: AccountDeviceSession,
    routing: StaticTransportRouting,
    publisher: K,
) -> AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, K> {
    AccountDeviceRuntime::new(session, RecordingAdapter::default(), routing, publisher)
}

fn local_runtime(session: AccountDeviceSession) -> SelfUpdateRuntime {
    recording_runtime(
        session,
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
    )
}

fn group_routing(group: &GroupId, endpoints: Vec<TransportEndpoint>) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![]).with_group_route(
        group.clone(),
        group.as_slice().to_vec(),
        endpoints,
    )
}

fn single_relay_routing(group: &GroupId) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![])
        .required_acks(1)
        .with_group_route(
            group.clone(),
            group.as_slice().to_vec(),
            vec![TransportEndpoint("wss://group-a.example".into())],
        )
}

fn disable_periodic_rotation(runtime: &SelfUpdateRuntime, group_id: &GroupId) {
    let mut state = runtime
        .session()
        .group_maintenance(group_id)
        .unwrap()
        .unwrap();
    state.periodic_enrolled = false;
    state.next_periodic_rotation_at = None;
    runtime.session().put_group_maintenance(&state).unwrap();
}

async fn manual_only_group(
    database: &std::path::Path,
    key: &SqlCipherKey,
    name: &str,
) -> (GroupId, EpochId) {
    let mut initial = local_runtime(current_session(database, key, b"alice"));
    let (group_id, created) = initial
        .create_group(group_request(name, vec![]))
        .await
        .unwrap();
    assert!(created.failures.is_empty());
    disable_periodic_rotation(&initial, &group_id);
    let source_epoch = initial.session().epoch(&group_id).unwrap();
    drop(initial);
    (group_id, source_epoch)
}

async fn partially_hydrated_session(
    database: &std::path::Path,
    key: &SqlCipherKey,
    identity: &[u8],
) -> (AccountDeviceSession, GroupId, GroupId) {
    let mut initial = local_runtime(current_session(database, key, identity));
    for name in ["first enrolled group", "second enrolled group"] {
        initial
            .create_group(group_request(name, vec![]))
            .await
            .unwrap();
    }
    drop(initial);

    let mut reopened = deferred_current_session(database, key, identity);
    let listed = reopened.live_group_ids().unwrap();
    assert_eq!(listed.len(), 2);
    let (unhydrated, live) = (listed[0].clone(), listed[1].clone());
    assert!(reopened.ensure_group_hydrated(&live).unwrap());
    assert_eq!(
        reopened.unhydrated_group_ids().as_slice(),
        std::slice::from_ref(&unhydrated)
    );
    (reopened, unhydrated, live)
}

async fn join_founding_group(
    creator: &mut AccountDeviceSession,
    member: &mut AccountDeviceSession,
    name: &str,
) -> GroupId {
    let key_package = member.fresh_key_package().await.unwrap();
    let created = creator
        .create_group(group_request(name, vec![key_package]))
        .await
        .unwrap();
    let welcome = match &created.effects.publish[0] {
        PublishWork::FoundingGroupCreated { welcomes } => welcomes[0].clone(),
        other => panic!("expected FoundingGroupCreated publish work, got {other:?}"),
    };
    member.ingest(welcome).await.unwrap();
    created.group_id
}

async fn post_join_welcome(
    inviter: &mut AccountDeviceSession,
    recipient: &MemberId,
    request: CreateGroupRequest,
) -> (GroupId, TransportMessage) {
    let created = inviter.create_group(request).await.unwrap();
    let welcome = match &created.effects.publish[0] {
        PublishWork::GroupCreated { welcomes, pending } => {
            let welcomes = seal_and_bind(inviter, welcomes).await;
            inviter.confirm_published(*pending).await.unwrap();
            welcomes.into_iter().find(|message| matches!(
                &message.envelope,
                TransportEnvelope::Welcome { recipient: addressed } if addressed == recipient
            )).expect("welcome addressed to alice")
        }
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    (created.group_id, welcome)
}

async fn schedule_through_jitter(
    runtime: &mut SelfUpdateRuntime,
    group: &GroupId,
    wall: &TestWallClock,
    monotonic: &TestMonotonicClock,
) -> MessageId {
    let id = runtime.schedule_manual_self_update(group).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    monotonic.set_millis(60_000);
    wall.set(120_060);
    runtime.run_due_maintenance().await.unwrap();
    let jittered = stored_obligation(runtime, &id);
    wall.set(jittered.not_before.unwrap().0);
    id
}

fn park_commit(database: &std::path::Path, key: &SqlCipherKey, commit: &MessageId) {
    use cgka_traits::MessageStorage;
    let storage = SqliteAccountStorage::open_encrypted(database, key).unwrap();
    storage
        .update_message_state(commit, cgka_traits::MessageState::ConvergenceDeferred)
        .unwrap();
}

fn open_slot<K: KeyPackagePublisher>(
    database: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    publisher: K,
    wall: &Arc<TestWallClock>,
) -> AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, K> {
    slot_runtime(
        current_session(database, key, b"alice"),
        publisher,
        wall,
        0,
        &[KEY_ENDPOINT],
    )
}

const PQ_ID: u16 = 0x0020;

fn open_secondary_slot<K: KeyPackagePublisher>(
    database: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    publisher: K,
    wall: &Arc<TestWallClock>,
) -> AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, K> {
    let config = mock_session_config(database, key, b"alice", Arc::new(MockSealer))
        .supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_ID]);
    slot_runtime(
        AccountDeviceSession::open(config).unwrap(),
        publisher,
        wall,
        0,
        &[KEY_ENDPOINT],
    )
}

fn slot_lifecycle_for<K: KeyPackagePublisher>(
    runtime: &AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, K>,
    suite: u16,
) -> cgka_traits::KeyPackageLifecycleState {
    runtime
        .key_package_maintenance_status_for(suite)
        .unwrap()
        .unwrap()
}

fn device_slot_config(
    database: impl Into<std::path::PathBuf>,
    key: SqlCipherKey,
    supported: std::collections::BTreeSet<cgka_traits::app_components::AppComponentId>,
) -> SessionConfig {
    SessionConfig::new(
        database,
        key,
        pad32(b"alice"),
        Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
        Arc::new(nostr_sealer(b"alice")),
    )
    .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
        keys: deterministic_nostr_keys(b"alice"),
    }))
    .protocol_profile(ProtocolProfile::Current)
    .supported_app_components(supported)
}

async fn link_laptop(
    phone: &mut SelfUpdateRuntime,
    laptop: &mut SelfUpdateRuntime,
    device_group: &GroupId,
    device_group_route: [u8; 32],
    device_group_relay: &str,
    leaf_tag_key: [u8; 32],
    linked_at: impl Fn() -> u64,
) {
    use cgka_traits::app_components::{
        DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterOperationV1, DeviceRosterUpdateV1,
        DeviceRosterV1, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_device_roster_update_v1,
        encode_device_roster_v1, encode_nostr_routing_v1,
    };
    let laptop_kp = laptop.publish_fresh_key_package().await.unwrap();
    let event_id = slot_lifecycle(laptop).authored_event_id.unwrap();
    let laptop_kp = cgka_traits::engine::KeyPackage {
        source: Some(cgka_traits::engine::KeyPackageSource { event_id }),
        ..laptop_kp
    };
    let laptop_meta = cgka_engine::key_package::key_package_metadata(&laptop_kp).unwrap();
    let laptop_kp_ref = hex::decode(&laptop_meta.key_package_ref_hex).unwrap();

    let founding = DeviceRosterV1 {
        leaf_tag_key: leaf_tag_key.into(),
        devices: [(
            PHONE_SLOT,
            DeviceEntryV1 {
                linked_at: linked_at(),
                tag_signature_key: Some(phone.session().own_signature_key()),
                ..DeviceEntryV1::default()
            },
        )]
        .into_iter()
        .collect(),
        ..DeviceRosterV1::default()
    };
    let add_laptop_entry = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
        LAPTOP_SLOT,
        DeviceEntryV1 {
            linked_at: linked_at(),
            tag_signature_key: Some(laptop_meta.leaf_signature_key),
            announced_key_package: Some(laptop_kp_ref.clone()),
            ..DeviceEntryV1::default()
        },
    )])
    .unwrap();
    laptop
        .session_mut()
        .expect_device_group_welcome(&cgka_traits::storage::DeviceGroupWelcomeExpectation {
            group_id: device_group.clone(),
            sender_signature_key: phone.session().own_signature_key(),
            key_package_ref: laptop_kp_ref,
            expires_at: u64::MAX,
        })
        .unwrap();

    let routing_component = encode_nostr_routing_v1(
        &NostrRoutingV1::new(device_group_route, vec![device_group_relay.into()]).unwrap(),
    )
    .unwrap();
    let created = phone
        .session_mut()
        .create_group_with_chosen_id_and_audit_context(
            CreateGroupRequest {
                app_components: vec![
                    AppComponentData {
                        component_id: DEVICE_ROSTER_COMPONENT_ID,
                        data: encode_device_roster_v1(&founding).unwrap(),
                    },
                    AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: routing_component,
                    },
                ],
                ..group_request("device group", vec![laptop_kp])
            },
            device_group.clone(),
            Some(encode_device_roster_update_v1(&add_laptop_entry).unwrap()),
            Timestamp(u64::MAX),
            Default::default(),
        )
        .await
        .unwrap();
    let [PublishWork::FoundingGroupCreated { welcomes }] = &created.effects.publish[..] else {
        panic!("expected founding group creation");
    };
    assert_eq!(
        laptop
            .session_mut()
            .ingest(welcomes[0].clone())
            .await
            .unwrap()
            .outcome,
        cgka_traits::IngestOutcome::Processed
    );
}

const PHONE_SLOT: cgka_traits::app_components::DeviceSlotId = [0x11; 32];
const LAPTOP_SLOT: cgka_traits::app_components::DeviceSlotId = [0x22; 32];

async fn prepare_refused_replacement(
    runtime: &mut AccountDeviceRuntime<
        RecordingAdapter,
        StaticTransportRouting,
        RefusingKeyPackages,
    >,
    publisher: &RefusingKeyPackages,
) -> (
    cgka_traits::engine::KeyPackage,
    cgka_traits::SignedPublicationArtifact,
) {
    let stale = runtime
        .prepare_fresh_key_package(vec![TransportEndpoint(KEY_ENDPOINT.into())])
        .await
        .unwrap();
    let event = slot_lifecycle(runtime)
        .pending_replacement
        .unwrap()
        .signed_event
        .unwrap();
    publisher.refuse(&event.id);
    (stale, event)
}

impl RecoveryPeers {
    fn recipient_record(&self) -> (SqliteAccountStorage, storage_sqlite::GroupRecoveryRecord) {
        let store = SqliteAccountStorage::open_encrypted(
            self._dir.path().join("bob.sqlite"),
            &SqlCipherKey::new("live recovery cancellation key").unwrap(),
        )
        .unwrap();
        let row = store
            .list_group_recoveries()
            .unwrap()
            .into_iter()
            .find(|record| {
                record.group_id == self.group
                    && record.role == storage_sqlite::GroupRecoveryRole::Recipient
            })
            .unwrap();
        (store, row)
    }

    async fn deliver_recovery_welcome(&mut self) {
        let welcome = self
            .adapter
            .publishes()
            .into_iter()
            .find(|attempt| is_recovery_welcome(&attempt.message))
            .unwrap()
            .message;
        self.recipient
            .ingest_delivery(&recovery_inbox_delivery(self.recipient.self_id(), welcome))
            .await
            .unwrap();
    }
}

async fn advance_recovery(runtime: &mut RecoveryRuntime) {
    runtime
        .advance_group_recovery(&[], &mut AccountDeviceEffects::default())
        .await
        .unwrap();
}

fn fanout_target_index(fanout: &OutboundFanout, endpoint: &TransportEndpoint) -> usize {
    fanout
        .request()
        .target
        .endpoints()
        .iter()
        .position(|target| target == endpoint)
        .unwrap()
}

fn routed_slot_runtime<K: KeyPackagePublisher>(
    session: AccountDeviceSession,
    publisher: K,
    wall: Arc<dyn WallClock>,
    seed: u64,
    routing: StaticTransportRouting,
) -> AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, K> {
    timed_runtime(key_package_runtime(session, routing, publisher), wall, seed)
}

fn post_join_obligation(
    session: &AccountDeviceSession,
    group: &GroupId,
    id: &MessageId,
    phase: cgka_traits::MaintenancePhase,
    created_at: Timestamp,
    sampled_jitter_ms: u64,
) -> cgka_traits::MaintenanceObligation {
    cgka_traits::MaintenanceObligation {
        id: id.clone(),
        group_id: group.clone(),
        trigger: cgka_traits::MaintenanceTrigger::PostJoin,
        phase,
        created_at,
        operational_target_at: None,
        overdue: false,
        eose_deadline_at: None,
        grace_until: None,
        quiet_since: None,
        own_leaf_baseline_hash: Some(session.own_leaf_hash(group).unwrap()),
        sampled_jitter_ms,
        not_before: None,
        attempt_count: 0,
        semantic_rearm_count: 0,
        last_failure_code: None,
    }
}

fn alice_inbox() -> StaticTransportRouting {
    StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
}

fn bob_inbox(bob: MemberId) -> StaticTransportRouting {
    alice_inbox().with_inbox_route(
        bob,
        vec![TransportEndpoint("wss://bob-inbox.example".into())],
    )
}

fn bob_and_carol_inboxes(bob: MemberId, carol: MemberId) -> StaticTransportRouting {
    bob_inbox(bob).with_inbox_route(
        carol,
        vec![TransportEndpoint("wss://carol-inbox.example".into())],
    )
}

async fn stored_current_group(
    database: &std::path::Path,
    key: &SqlCipherKey,
    name: &str,
) -> GroupId {
    let mut initial = current_session(database, key, b"alice");
    initial
        .create_group(group_request(name, vec![]))
        .await
        .unwrap()
        .group_id
}

fn device_components() -> std::collections::BTreeSet<cgka_traits::app_components::AppComponentId> {
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID,
    };
    let mut supported = default_group_components();
    supported.extend([
        ACCOUNT_DEVICES_COMPONENT_ID,
        DEVICE_ROSTER_COMPONENT_ID,
        NOSTR_ROUTING_COMPONENT_ID,
    ]);
    supported
}

async fn create_device_group(
    session: &mut AccountDeviceSession,
    name: &str,
    roster: &cgka_traits::app_components::DeviceRosterV1,
    route: [u8; 32],
    relay: &str,
) -> GroupId {
    use cgka_traits::app_components::{
        DEVICE_ROSTER_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1,
        encode_device_roster_v1, encode_nostr_routing_v1,
    };
    let created = session
        .create_group(CreateGroupRequest {
            app_components: vec![
                AppComponentData {
                    component_id: DEVICE_ROSTER_COMPONENT_ID,
                    data: encode_device_roster_v1(roster).unwrap(),
                },
                AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: encode_nostr_routing_v1(
                        &NostrRoutingV1::new(route, vec![relay.into()]).unwrap(),
                    )
                    .unwrap(),
                },
            ],
            ..group_request(name, vec![])
        })
        .await
        .unwrap();
    match &created.effects.publish[..] {
        [PublishWork::FoundingGroupCreated { .. }] => {}
        [PublishWork::GroupCreated { pending, .. }] => {
            session.confirm_published(*pending).await.unwrap();
        }
        _ => panic!("expected group creation publication"),
    }
    created.group_id
}

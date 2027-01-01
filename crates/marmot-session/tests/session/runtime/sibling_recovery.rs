// Wave 2A (`marmot#574` @ 36b695e6) — Session & Runtime Lifecycle Alignment Tests:
// 1. Pre-publish deliverability: inline `recovery_welcome` exceeding the device
//    group's relay limit when `grant.key_package` lacks `0xf2e1` (or external
//    upload is unavailable) abandons the Commit BEFORE publishing
//    (`SiblingRecoveryPublishOutcome::Undeliverable`), leaving the requester's
//    old leaf intact.
// 2. `SiblingRecoveryCommitStatus::{Confirmed, Deferred, TerminallyInvalidated}`:
//    distinguishes temporary deferral within `max_rewind_commits` (suspending
//    Welcome release and retaining it) from terminal invalidation (permanently
//    retiring Welcome & blob).
// 3. `Lifetime.not_after` passing before first publication (during Blossom
//    upload) rolls back the Commit without publishing (`RolledBackUnexposed`)
//    and condemns the uploaded blob; plus `reserve_sibling_recovery_welcome_carrier`
//    and heartbeat-driven `rearm_sibling_recovery_welcome`.

mod sibling_recovery_runtime_tests {
    use super::*;
    use cgka_traits::IngestOutcome;
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1,
        DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1, DeviceSlotId,
        NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, decode_device_roster_v1,
        encode_device_roster_update_v1, encode_device_roster_v1, encode_nostr_routing_v1,
    };
    use cgka_traits::engine::KeyPackage;
    use cgka_traits::ratchet_tree_reference::{
        OutboundRatchetTreeBlobState, RATCHET_TREE_REFERENCE_EXTENSION_TYPE,
        RatchetTreeBlobUploadError, RatchetTreeBlobUploader, RatchetTreeLocator,
    };
    use cgka_traits::storage::DeviceGroupWelcomeExpectation;
    use marmot_session::{
        SiblingRecoveryCommitStatus, SiblingRecoveryGrantOptions, SiblingRecoveryMessage,
        SiblingRecoveryProbeEvaluation, SiblingRecoveryPublishOutcome,
        SiblingWelcomeResendOutcome, key_package_metadata,
    };

    const SR_DG_ROUTE: [u8; 32] = [0xe6; 32];
    const SR_CHAT_ROUTE: [u8; 32] = [0x6a; 32];
    const SR_RELAY: &str = "wss://sr-group.example";
    const SR_BLOSSOM: &str = "https://blossom.sr.example";
    fn sr_now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn sr_session(
        dir: &tempfile::TempDir,
        name: &str,
        account: &[u8],
        wall_clock: Arc<TestWallClock>,
        conv_clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
        with_0xf2e1: bool,
    ) -> AccountDeviceSession {
        let mut supported = default_group_components();
        supported.extend([
            NOSTR_ROUTING_COMPONENT_ID,
            ACCOUNT_DEVICES_COMPONENT_ID,
            DEVICE_ROSTER_COMPONENT_ID,
        ]);
        let mut registry = selfremove_registry();
        if with_0xf2e1 {
            registry.register(
                Feature("ratchet-tree-reference"),
                CapabilityRequirement {
                    requires: Capability::Extension(RATCHET_TREE_REFERENCE_EXTENSION_TYPE),
                    level: RequirementLevel::Optional,
                    description: "external ratchet tree reference",
                },
            );
        }
        AccountDeviceSession::open(
            SessionConfig::new(
                dir.path().join(format!("{name}.sqlite")),
                raw_test_key("sr runtime test"),
                pad32(account),
                Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
                Arc::new(nostr_sealer(account)),
            )
            .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
                keys: deterministic_nostr_keys(account),
            }))
            .protocol_profile(ProtocolProfile::Current)
            .supported_app_components(supported)
            .feature_registry(registry)
            .convergence_clock_for_test(conv_clock)
            .maintenance_sources(wall_clock, Arc::new(marmot_session::OsEntropy)),
        )
        .unwrap()
    }

    async fn sr_device(
        dir: &tempfile::TempDir,
        name: &str,
        account: &[u8],
        slot: DeviceSlotId,
        wall_clock: Arc<TestWallClock>,
        conv_clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
        with_0xf2e1: bool,
    ) -> Device {
        let session = sr_session(
            dir,
            name,
            account,
            wall_clock.clone(),
            conv_clock,
            with_0xf2e1,
        );
        session
            .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(
                hex::encode(slot),
            ))
            .unwrap();
        let mut dev = Device::with_session(session, KeyPackage::new(Vec::new()));
        dev.runtime = dev.runtime.with_maintenance_sources(
            wall_clock,
            Arc::new(marmot_session::SystemMonotonicClock::default()),
            Arc::new(marmot_session::OsEntropy),
        );
        dev.publish().await;
        dev
    }

    fn sr_slot(device: &Device) -> DeviceSlotId {
        hex::decode(device.lifecycle().stable_slot_id)
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn sr_kp_ref(kp: &KeyPackage) -> Vec<u8> {
        hex::decode(key_package_metadata(kp).unwrap().key_package_ref_hex).unwrap()
    }

    fn sr_route(device: &Device, gid: &GroupId, route: [u8; 32]) {
        device.routing.update(|r| {
            r.with_group_route(
                gid.clone(),
                route.to_vec(),
                vec![TransportEndpoint(SR_RELAY.into())],
            )
        });
    }

    fn sr_group_messages(device: &Device) -> Vec<TransportMessage> {
        device
            .adapter
            .publishes()
            .into_iter()
            .map(|p| p.message)
            .filter(|m| matches!(m.envelope, TransportEnvelope::GroupMessage { .. }))
            .collect()
    }

    fn sr_roster(device: &Device, dg: &GroupId) -> DeviceRosterV1 {
        let bytes = device
            .runtime
            .session()
            .app_component(dg, DEVICE_ROSTER_COMPONENT_ID)
            .unwrap()
            .expect("device group carries roster");
        decode_device_roster_v1(&bytes).unwrap()
    }

    async fn ingest_commit(
        dev: &mut Device,
        msg: &TransportMessage,
        gid: &GroupId,
        conv_clock: &cgka_engine::convergence_clock::ManualConvergenceClock,
    ) {
        let _ = dev.ingest(msg).await;
        for _ in 0..2 {
            conv_clock.advance_ms(1_000_000);
            let _ = dev.runtime.advance_convergence(gid).await.unwrap();
        }
    }

    async fn send_self_update(dev: &mut Device, gid: &GroupId) -> TransportMessage {
        let before = sr_group_messages(dev).len();
        let res = dev
            .runtime
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .await
            .unwrap();
        assert!(res.failures.is_empty(), "{:?}", res.failures);
        let msgs = sr_group_messages(dev);
        assert_eq!(msgs.len(), before + 1);
        msgs.into_iter().last().unwrap()
    }

    async fn setup_tagged_pair_and_chat(
        dir: &tempfile::TempDir,
        wall_clock: Arc<TestWallClock>,
        conv_clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
        requester_has_0xf2e1: bool,
        with_carol: bool,
    ) -> (Device, Device, Device, Option<Device>, GroupId, GroupId) {
        let mut phone = sr_device(
            dir,
            "bob-phone",
            b"bob",
            [1; 32],
            wall_clock.clone(),
            conv_clock.clone(),
            true,
        )
        .await;
        let mut laptop = sr_device(
            dir,
            "bob-laptop",
            b"bob",
            [2; 32],
            wall_clock.clone(),
            conv_clock.clone(),
            requester_has_0xf2e1,
        )
        .await;
        let mut alice = sr_device(
            dir,
            "alice",
            b"alice",
            [3; 32],
            wall_clock.clone(),
            conv_clock.clone(),
            true,
        )
        .await;
        let mut carol = if with_carol {
            Some(
                sr_device(
                    dir,
                    "carol",
                    b"carol",
                    [4; 32],
                    wall_clock.clone(),
                    conv_clock.clone(),
                    true,
                )
                .await,
            )
        } else {
            None
        };

        let dg = GroupId::new(vec![0xe6; 16]);
        let phone_entry = DeviceEntryV1 {
            label: "Phone".into(),
            client: "test-client".into(),
            tag_signature_key: Some(phone.runtime.own_signature_key()),
            ..DeviceEntryV1::default()
        };
        let founding = DeviceRosterV1 {
            leaf_tag_key: [0x33; 32].into(),
            devices: [(sr_slot(&phone), phone_entry)].into_iter().collect(),
            ..DeviceRosterV1::default()
        };
        let laptop_entry = DeviceEntryV1 {
            label: "Laptop".into(),
            client: "test-client".into(),
            announced_key_package: Some(sr_kp_ref(&laptop.key_package)),
            tag_signature_key: Some(
                key_package_metadata(&laptop.key_package)
                    .unwrap()
                    .leaf_signature_key,
            ),
            ..DeviceEntryV1::default()
        };
        let roster_update = encode_device_roster_update_v1(
            &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
                sr_slot(&laptop),
                laptop_entry,
            )])
            .unwrap(),
        )
        .unwrap();
        laptop
            .runtime
            .expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
                group_id: dg.clone(),
                sender_signature_key: phone.runtime.own_signature_key(),
                key_package_ref: sr_kp_ref(&laptop.key_package),
                expires_at: u64::MAX,
            })
            .unwrap();
        let dg_routing = NostrRoutingV1::new(SR_DG_ROUTE, vec![SR_RELAY.into()]).unwrap();
        let created = phone
            .runtime
            .session_mut()
            .create_group_with_options(
                CreateGroupRequest {
                    name: String::new(),
                    description: String::new(),
                    members: vec![laptop.key_package.clone()],
                    required_features: Vec::new(),
                    app_components: vec![
                        AppComponentData {
                            component_id: DEVICE_ROSTER_COMPONENT_ID,
                            data: encode_device_roster_v1(&founding).unwrap(),
                        },
                        AppComponentData {
                            component_id: NOSTR_ROUTING_COMPONENT_ID,
                            data: encode_nostr_routing_v1(&dg_routing).unwrap(),
                        },
                    ],
                    initial_admins: Vec::new(),
                },
                under_id(dg.clone(), Some(roster_update), Timestamp(u64::MAX)),
                Default::default(),
            )
            .await
            .unwrap();
        let [PublishWork::FoundingGroupCreated { welcomes }] = &created.effects.publish[..] else {
            panic!("expected founding device group");
        };
        let [to_laptop] = &rumors_for(welcomes, b"bob", &[&laptop.key_package]).await[..] else {
            unreachable!()
        };
        assert_eq!(
            laptop.ingest(to_laptop).await.outcome,
            IngestOutcome::Processed
        );
        for dev in [&mut phone, &mut laptop] {
            sr_route(dev, &dg, SR_DG_ROUTE);
            dev.runtime.set_device_tag_group(Some(dg.clone())).unwrap();
        }
        // Laptop commits its own tag signature key.
        let before = sr_group_messages(&laptop).len();
        let eff = laptop.runtime.set_device_tag_key_holding(&[]).await.unwrap();
        assert!(eff.failures.is_empty());
        let update = sr_group_messages(&laptop)[before].clone();
        ingest_commit(&mut phone, &update, &dg, &conv_clock).await;

        // Alice founds the 0x800d chat with phone, laptop, and optional carol.
        phone.publish().await;
        laptop.publish().await;
        let kp_phone = phone.key_package.clone();
        let kp_laptop = laptop.key_package.clone();
        let mut members = vec![kp_phone.clone(), kp_laptop.clone()];
        let kp_carol = if let Some(c) = carol.as_mut() {
            c.publish().await;
            let k = c.key_package.clone();
            members.push(k.clone());
            Some(k)
        } else {
            None
        };
        let chat_routing = NostrRoutingV1::new(SR_CHAT_ROUTE, vec![SR_RELAY.into()]).unwrap();
        let initial_admins = if let Some(c) = carol.as_ref() {
            vec![c.runtime.session().self_id()]
        } else {
            Vec::new()
        };
        let chat_created = alice
            .runtime
            .session_mut()
            .create_group_with_options(
                CreateGroupRequest {
                    name: "sr-chat".into(),
                    description: String::new(),
                    members,
                    required_features: Vec::new(),
                    app_components: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&chat_routing).unwrap(),
                    }],
                    initial_admins,
                },
                CreateGroupOptions::default(),
                Default::default(),
            )
            .await
            .unwrap();
        let chat_gid = chat_created.group_id;
        let [PublishWork::FoundingGroupCreated { welcomes }] = &chat_created.effects.publish[..]
        else {
            panic!("expected founding chat");
        };
        let bob_welcomes = rumors_for(&welcomes[0..2], b"bob", &[&kp_phone, &kp_laptop]).await;
        assert_eq!(
            phone.ingest(&bob_welcomes[0]).await.outcome,
            IngestOutcome::Processed
        );
        assert_eq!(
            laptop.ingest(&bob_welcomes[1]).await.outcome,
            IngestOutcome::Processed
        );
        if let (Some(c), Some(kp_c)) = (carol.as_mut(), kp_carol.as_ref()) {
            let to_carol = &rumors_for(&welcomes[2..3], b"carol", &[kp_c]).await[0];
            assert_eq!(c.ingest(to_carol).await.outcome, IngestOutcome::Processed);
            sr_route(c, &chat_gid, SR_CHAT_ROUTE);
        }
        sr_route(&alice, &chat_gid, SR_CHAT_ROUTE);
        sr_route(&phone, &chat_gid, SR_CHAT_ROUTE);
        sr_route(&laptop, &chat_gid, SR_CHAT_ROUTE);

        // Alice advances by 1 commit; phone (and carol) receive it, laptop stays behind.
        let c1 = send_self_update(&mut alice, &chat_gid).await;
        ingest_commit(&mut phone, &c1, &chat_gid, &conv_clock).await;
        if let Some(c) = carol.as_mut() {
            ingest_commit(c, &c1, &chat_gid, &conv_clock).await;
        }
        (alice, phone, laptop, carol, chat_gid, dg)
    }

    #[tokio::test]
    async fn sibling_recovery_pre_publish_deliverability_abandons_oversized_inline_without_0xf2e1()
    {
        let dir = relaxed_storage_dir().unwrap();
        let start_secs = sr_now_secs();
        let wall = Arc::new(TestWallClock::new(start_secs));
        let conv = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
            0,
            start_secs * 1000,
        ));
        let (_alice, mut phone, mut laptop, _carol, chat_gid, dg) =
            setup_tagged_pair_and_chat(&dir, wall.clone(), conv.clone(), false, false).await;

        let coord_slot = sr_slot(&phone);
        let req_slot = sr_slot(&laptop);
        let roster = sr_roster(&phone, &dg);
        let req_id = [0x31; 32];
        let exp = start_secs + 600;
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = laptop
            .runtime
            .build_sibling_recovery_probe(&chat_gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = phone
            .runtime
            .evaluate_sibling_recovery_probe(&chat_gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _) = laptop
            .runtime
            .issue_sibling_recovery_key_package(&chat_gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = laptop
            .runtime
            .sign_sibling_recovery_grant(
                &chat_gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corroborated_by_other_account,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant");
        };

        // Restrict device-group relay max_event_bytes to 512 bytes so the inline
        // `recovery_welcome` exceeds the device group's delivery limit, while
        // `grant.key_package` lacks `0xf2e1` (and no Blossom uploader is installed).
        phone
            .adapter
            .refuse_welcomes_as_too_large(vec![TransportEndpoint(SR_RELAY.into())]);
        phone.adapter.limit_welcomes_to(512);

        let publishes_before = sr_group_messages(&phone).len();
        let epoch_before = phone.runtime.session().group_record(&chat_gid).unwrap().epoch;
        let members_before = phone.runtime.session().group_record(&chat_gid).unwrap().members;

        let outcome = phone
            .runtime
            .stage_and_publish_sibling_recovery_grant(
                &chat_gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &grant,
                Some(&dg),
            )
            .await
            .unwrap();
        assert!(
            matches!(outcome, SiblingRecoveryPublishOutcome::Undeliverable),
            "oversized inline recovery_welcome without 0xf2e1 MUST abort before publish with Undeliverable, got {outcome:?}"
        );
        assert_eq!(
            sr_group_messages(&phone).len(),
            publishes_before,
            "Undeliverable grant MUST publish ZERO Commit to transport"
        );
        assert_eq!(
            phone.runtime.session().group_record(&chat_gid).unwrap().epoch,
            epoch_before,
            "coordinator epoch must remain unchanged after pre-publish abandon"
        );
        assert_eq!(
            phone.runtime.session().group_record(&chat_gid).unwrap().members,
            members_before,
            "requester's old leaf must remain intact after pre-publish abandon"
        );
    }

    #[tokio::test]
    async fn sibling_recovery_commit_status_distinguishes_deferred_from_terminally_invalidated_and_supports_heartbeat_resend()
    {
        let dir = relaxed_storage_dir().unwrap();
        let start_secs = sr_now_secs();
        let wall = Arc::new(TestWallClock::new(start_secs));
        let conv = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
            0,
            start_secs * 1000,
        ));
        let (mut alice, mut phone, mut laptop, carol_opt, chat_gid, dg) =
            setup_tagged_pair_and_chat(&dir, wall.clone(), conv.clone(), true, true).await;
        let mut carol = carol_opt.unwrap();

        let coord_slot = sr_slot(&phone);
        let req_slot = sr_slot(&laptop);
        let roster = sr_roster(&phone, &dg);
        let req_id = [0x32; 32];
        let exp = start_secs + 600;
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = laptop
            .runtime
            .build_sibling_recovery_probe(&chat_gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = phone
            .runtime
            .evaluate_sibling_recovery_probe(&chat_gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _) = laptop
            .runtime
            .issue_sibling_recovery_key_package(&chat_gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = laptop
            .runtime
            .sign_sibling_recovery_grant(
                &chat_gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corroborated_by_other_account,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant");
        };

        let before = sr_group_messages(&phone).len();
        let outcome = phone
            .runtime
            .stage_and_publish_sibling_recovery_grant(
                &chat_gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &grant,
                Some(&dg),
            )
            .await
            .unwrap();
        let SiblingRecoveryPublishOutcome::Published { commit_id, .. } = outcome else {
            panic!("expected Published, got {outcome:?}");
        };
        let rec_commit = sr_group_messages(&phone)[before].clone();
        assert_eq!(
            phone.runtime.sibling_recovery_commit_status(&commit_id).unwrap(),
            SiblingRecoveryCommitStatus::Confirmed
        );
        // Deliver rec_commit to carol so carol can later reselect phone's branch!
        ingest_commit(&mut carol, &rec_commit, &chat_gid, &conv).await;

        // Reserve carrier & deliver initial recovery_welcome, then test
        // heartbeat-driven resend via `rearm_sibling_recovery_welcome`!
        let owed = phone
            .runtime
            .owed_sibling_recovery_welcomes(Timestamp(start_secs))
            .unwrap();
        assert_eq!(owed.len(), 1);
        let owed_id = owed[0].id.clone();
        let carrier_1 = b"session-sr-carrier-1".to_vec();
        assert!(
            phone
                .runtime
                .reserve_sibling_recovery_welcome_carrier(
                    &owed_id,
                    &dg,
                    &req_slot,
                    &carrier_1,
                    start_secs,
                )
                .unwrap()
        );
        assert!(
            phone
                .runtime
                .sibling_recovery_welcome_delivered(&owed_id, &carrier_1)
                .unwrap()
        );
        assert_eq!(
            phone
                .runtime
                .rearm_sibling_recovery_welcome(
                    &owed_id,
                    &carrier_1,
                    Timestamp(start_secs + 600),
                    &roster,
                )
                .unwrap(),
            SiblingWelcomeResendOutcome::Rearmed
        );
        assert_eq!(
            phone
                .runtime
                .owed_sibling_recovery_welcomes(Timestamp(start_secs + 600))
                .unwrap()
                .len(),
            1
        );

        // Competing Admin commit from Alice (`UpdateGroupData`, Admin priority >
        // Ordinary `rec_commit`) defers phone's Commit within `max_rewind_commits = 5`
        // -> status is `Deferred` (NOT `Confirmed` and NOT `TerminallyInvalidated`),
        // and delivery suspends!
        async fn send_admin_rename(
            dev: &mut Device,
            gid: &GroupId,
            name: &'static str,
        ) -> TransportMessage {
            let before = sr_group_messages(dev).len();
            let res = dev
                .runtime
                .send(SendIntent::UpdateGroupData {
                    group_id: gid.clone(),
                    name: Some(name.into()),
                    description: None,
                })
                .await
                .unwrap();
            assert!(res.failures.is_empty(), "{:?}", res.failures);
            let msgs = sr_group_messages(dev);
            assert_eq!(msgs.len(), before + 1);
            msgs.into_iter().last().unwrap()
        }
        let a1 = send_admin_rename(&mut alice, &chat_gid, "alice-branch-1").await;
        ingest_commit(&mut phone, &a1, &chat_gid, &conv).await;
        assert_eq!(
            phone.runtime.sibling_recovery_commit_status(&commit_id).unwrap(),
            SiblingRecoveryCommitStatus::Deferred
        );
        assert!(
            phone
                .runtime
                .owed_sibling_recovery_welcomes(Timestamp(start_secs + 610))
                .unwrap()
                .is_empty()
        );

        // Carol (also admin) extends `rec_commit`'s branch with an Admin commit
        // (height 2 > Alice's height 1, equal Admin priority) -> `rec_commit`
        // is reselected -> status returns to `Confirmed` and delivery resumes!
        let c_ext_1 = send_admin_rename(&mut carol, &chat_gid, "carol-reselect").await;
        ingest_commit(&mut phone, &c_ext_1, &chat_gid, &conv).await;
        assert_eq!(
            phone.runtime.sibling_recovery_commit_status(&commit_id).unwrap(),
            SiblingRecoveryCommitStatus::Confirmed
        );
        assert_eq!(
            phone
                .runtime
                .owed_sibling_recovery_welcomes(Timestamp(start_secs + 620))
                .unwrap()
                .len(),
            1
        );

        // Alice extends competing branch past `max_rewind_commits = 5` ->
        // status becomes `TerminallyInvalidated` and delivery permanently ends!
        let a2 = send_admin_rename(&mut alice, &chat_gid, "alice-branch-2").await;
        let a3 = send_admin_rename(&mut alice, &chat_gid, "alice-branch-3").await;
        ingest_commit(&mut phone, &a2, &chat_gid, &conv).await;
        ingest_commit(&mut phone, &a3, &chat_gid, &conv).await;
        for _ in 0..5 {
            let comp = send_self_update(&mut alice, &chat_gid).await;
            ingest_commit(&mut phone, &comp, &chat_gid, &conv).await;
        }
        assert_eq!(
            phone.runtime.sibling_recovery_commit_status(&commit_id).unwrap(),
            SiblingRecoveryCommitStatus::TerminallyInvalidated
        );
        assert!(
            phone
                .runtime
                .owed_sibling_recovery_welcomes(Timestamp(start_secs + 630))
                .unwrap()
                .is_empty()
        );
        assert!(
            phone
                .runtime
                .sibling_recovery_welcome_resend_has_ended(&owed_id, Timestamp(start_secs + 630))
                .unwrap()
        );
    }

    struct ClockAdvancingUploader {
        wall: Arc<TestWallClock>,
        advance_to: u64,
    }

    #[async_trait]
    impl RatchetTreeBlobUploader for ClockAdvancingUploader {
        fn deployment_upload_endpoints(&self) -> Vec<String> {
            vec![SR_BLOSSOM.to_owned()]
        }

        fn upload_endpoint_allowed(&self, _endpoint: &str) -> bool {
            true
        }

        async fn upload_blob(
            &self,
            server: &str,
            _payload: &[u8],
            blob_sha256: &[u8; 32],
            _upload_secret_key: &[u8; 32],
        ) -> Result<RatchetTreeLocator, RatchetTreeBlobUploadError> {
            self.wall.set(self.advance_to);
            RatchetTreeLocator::canonical_blossom_v1(server, blob_sha256)
                .map_err(RatchetTreeBlobUploadError::new)
        }

        fn note_custody_changed(&self) {}
    }

    #[tokio::test]
    async fn sibling_recovery_kp_expiry_during_external_upload_abandons_before_publish_and_condemns_blob()
    {
        let dir = relaxed_storage_dir().unwrap();
        let start_secs = sr_now_secs();
        let wall = Arc::new(TestWallClock::new(start_secs));
        let conv = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
            0,
            start_secs * 1000,
        ));
        let (_alice, mut phone, mut laptop, _carol, chat_gid, dg) =
            setup_tagged_pair_and_chat(&dir, wall.clone(), conv.clone(), true, false).await;

        let coord_slot = sr_slot(&phone);
        let req_slot = sr_slot(&laptop);
        let roster = sr_roster(&phone, &dg);
        let req_id = [0x33; 32];
        let exp = start_secs + 600;
        let (SiblingRecoveryMessage::Probe(probe), tok, _) = laptop
            .runtime
            .build_sibling_recovery_probe(&chat_gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = phone
            .runtime
            .evaluate_sibling_recovery_probe(&chat_gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _) = laptop
            .runtime
            .issue_sibling_recovery_key_package(&chat_gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = laptop
            .runtime
            .sign_sibling_recovery_grant(
                &chat_gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corroborated_by_other_account,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant");
        };
        let kp_not_after = laptop
            .runtime
            .active_sibling_recovery_grant(&chat_gid)
            .unwrap()
            .unwrap()
            .kp_not_after;

        // Force external Blossom delivery via a low inline threshold AND advance
        // wall clock to `kp_not_after` during upload so `Lifetime.not_after`
        // passes BEFORE first publication of the Commit!
        phone.runtime.set_ratchet_tree_inline_threshold_bytes(1);
        phone
            .runtime
            .set_ratchet_tree_uploader(Some(Arc::new(ClockAdvancingUploader {
                wall: wall.clone(),
                advance_to: kp_not_after,
            })));

        let publishes_before = sr_group_messages(&phone).len();
        let outcome = phone
            .runtime
            .stage_and_publish_sibling_recovery_grant(
                &chat_gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &grant,
                Some(&dg),
            )
            .await
            .unwrap();
        assert!(
            matches!(
                outcome,
                SiblingRecoveryPublishOutcome::RolledBackUnexposed { .. }
            ),
            "kp_not_after passing before first publish MUST abandon Commit without publishing, got {outcome:?}"
        );
        assert_eq!(
            sr_group_messages(&phone).len(),
            publishes_before,
            "abandoned expired Commit MUST NOT be published to transport"
        );
        let condemned = phone
            .runtime
            .ratchet_tree_custody()
            .list_outbound_blobs(Some(&chat_gid), Some(OutboundRatchetTreeBlobState::Condemned))
            .unwrap();
        assert_eq!(
            condemned.len(),
            1,
            "uploaded ratchet-tree blob MUST be condemned when abandoned before publish"
        );
    }

    struct LocatorTightLimitUploader {
        storage: SqliteAccountStorage,
        chat_gid: GroupId,
        adapter: RecordingAdapter,
        pre_locator_est: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl RatchetTreeBlobUploader for LocatorTightLimitUploader {
        fn deployment_upload_endpoints(&self) -> Vec<String> {
            vec![SR_BLOSSOM.to_owned()]
        }

        fn upload_endpoint_allowed(&self, _endpoint: &str) -> bool {
            true
        }

        async fn upload_blob(
            &self,
            server: &str,
            _payload: &[u8],
            blob_sha256: &[u8; 32],
            _upload_secret_key: &[u8; 32],
        ) -> Result<RatchetTreeLocator, RatchetTreeBlobUploadError> {
            // Measure the exact staged pre-locator `recovery_welcome` JSON size
            // before `attach_locators` runs, and set the device-group relay
            // limit strictly ABOVE the pre-locator wrapped estimate (`+ 50`)
            // and strictly BELOW the post-locator wrapped estimate (locators
            // add > 200 JSON bytes -> > 260 wrapped bytes), proving the test
            // fails if locator splicing is omitted.
            let rows = cgka_traits::MessageStorage::list_messages_in_states(
                &self.storage,
                &self.chat_gid,
                &[cgka_traits::MessageState::Sent],
                EpochId(0),
            )
            .unwrap();
            let pre_locator_json_len = rows
                .into_iter()
                .find_map(|row| match cgka_traits::message::StoredMessagePayload::decode(&row.payload) {
                    Ok(cgka_traits::message::StoredMessagePayload::StagedSiblingRecoveryWelcome {
                        recovery_welcome,
                        ..
                    }) => Some(recovery_welcome.len()),
                    _ => None,
                })
                .expect("staged external recovery welcome row present during upload");
            let raw_equiv = pre_locator_json_len.saturating_mul(3) / 4;
            let pre_est = (raw_equiv.saturating_mul(16) / 9).saturating_add(1_024);
            self.pre_locator_est
                .store(pre_est, std::sync::atomic::Ordering::SeqCst);
            self.adapter
                .refuse_welcomes_as_too_large(vec![TransportEndpoint(SR_RELAY.into())]);
            self.adapter.limit_welcomes_to(pre_est + 50);
            RatchetTreeLocator::canonical_blossom_v1(server, blob_sha256)
                .map_err(RatchetTreeBlobUploadError::new)
        }

        fn note_custody_changed(&self) {}
    }

    #[tokio::test]
    async fn sibling_recovery_external_upload_exceeding_device_group_limit_rolls_back_and_condemns_blob()
    {
        let dir = relaxed_storage_dir().unwrap();
        let start_secs = sr_now_secs();
        let wall = Arc::new(TestWallClock::new(start_secs));
        let conv = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
            0,
            start_secs * 1000,
        ));
        let (_alice, mut phone, mut laptop, _carol, chat_gid, dg) =
            setup_tagged_pair_and_chat(&dir, wall.clone(), conv.clone(), true, false).await;

        let coord_slot = sr_slot(&phone);
        let req_slot = sr_slot(&laptop);
        let roster = sr_roster(&phone, &dg);
        let req_id = [0x44; 32];
        let exp = start_secs + 600;
        let (SiblingRecoveryMessage::Probe(probe), tok, _old_kh) = laptop
            .runtime
            .build_sibling_recovery_probe(&chat_gid, req_id, exp)
            .unwrap()
        else {
            panic!("expected probe");
        };
        let SiblingRecoveryProbeEvaluation::Eligible {
            coordinator_key_hash,
            corroborated_by_other_account,
            ..
        } = phone
            .runtime
            .evaluate_sibling_recovery_probe(&chat_gid, &roster, req_slot, &probe)
            .unwrap()
        else {
            panic!("expected eligible");
        };
        let (kp, _kp_ref) = laptop
            .runtime
            .issue_sibling_recovery_key_package(&chat_gid, &coord_slot, true)
            .unwrap();
        let SiblingRecoveryMessage::Grant(grant) = laptop
            .runtime
            .sign_sibling_recovery_grant(
                &chat_gid,
                coord_slot,
                coordinator_key_hash,
                req_id,
                exp,
                &tok,
                &kp,
                SiblingRecoveryGrantOptions {
                    offer_corroborated: corroborated_by_other_account,
                    ..Default::default()
                },
            )
            .unwrap()
        else {
            panic!("expected grant");
        };

        // Force external Blossom delivery via a low inline threshold. During
        // upload, set the device-group relay limit strictly between the
        // pre-locator external Welcome estimate and the post-locator estimate
        // (with attached `ratchet_tree` locators).
        let pre_locator_est = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        phone.runtime.set_ratchet_tree_inline_threshold_bytes(1);
        phone
            .runtime
            .set_ratchet_tree_uploader(Some(Arc::new(LocatorTightLimitUploader {
                storage: SqliteAccountStorage::open_encrypted(
                    dir.path().join("bob-phone.sqlite"),
                    &raw_test_key("sr runtime test"),
                )
                .unwrap(),
                chat_gid: chat_gid.clone(),
                adapter: phone.adapter.clone(),
                pre_locator_est: pre_locator_est.clone(),
            })));

        let epoch_before = phone.runtime.group_record(&chat_gid).unwrap().epoch;
        let publishes_before = sr_group_messages(&phone).len();
        let outcome = phone
            .runtime
            .stage_and_publish_sibling_recovery_grant(
                &chat_gid,
                &roster,
                req_slot,
                probe.tip,
                corroborated_by_other_account,
                &grant,
                Some(&dg),
            )
            .await
            .unwrap();
        assert!(
            pre_locator_est.load(std::sync::atomic::Ordering::SeqCst) > 1_024,
            "uploader must have measured non-trivial pre-locator external envelope size"
        );
        assert!(
            matches!(outcome, SiblingRecoveryPublishOutcome::Undeliverable),
            "oversized external recovery_welcome with locators MUST return Undeliverable, got {outcome:?}"
        );
        assert_eq!(
            sr_group_messages(&phone).len(),
            publishes_before,
            "undeliverable external Commit MUST be rolled back before publishing"
        );
        assert_eq!(
            phone.runtime.group_record(&chat_gid).unwrap().epoch,
            epoch_before,
            "requester's old leaf and coordinator epoch MUST remain intact after rollback"
        );
        let condemned = phone
            .runtime
            .ratchet_tree_custody()
            .list_outbound_blobs(
                Some(&chat_gid),
                Some(OutboundRatchetTreeBlobState::Condemned),
            )
            .unwrap();
        assert_eq!(
            condemned.len(),
            1,
            "uploaded ratchet-tree blob MUST be condemned when final external envelope exceeds device-group relay limit"
        );
    }

    #[tokio::test]
    async fn reserve_sibling_recovery_welcome_carrier_rejects_unknown_device_group_without_mutating_storage()
     {
        let dir = relaxed_storage_dir().unwrap();
        let start_secs = sr_now_secs();
        let wall = Arc::new(TestWallClock::new(start_secs));
        let conv = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
            0,
            start_secs * 1000,
        ));
        let (_alice, phone, _laptop, _carol, _chat_gid, _dg) =
            setup_tagged_pair_and_chat(&dir, wall.clone(), conv.clone(), false, false).await;
        let unknown_dg = GroupId::new(vec![0xAB; 16]);
        let welcome_id = MessageId::new(vec![0xCD; 32]);
        let target_slot = [0x02; 32];
        let carrier = [0xEF; 32];

        let err = phone
            .runtime
            .reserve_sibling_recovery_welcome_carrier(
                &welcome_id,
                &unknown_dg,
                &target_slot,
                &carrier,
                start_secs,
            )
            .expect_err("unknown device group must be refused before mutating resend storage");
        assert!(
            matches!(
                err,
                marmot_session::AccountError::Session(marmot_session::SessionError::Engine(
                    cgka_traits::error::EngineError::Storage(cgka_traits::StorageError::NotFound)
                        | cgka_traits::error::EngineError::GroupNotHydrated(_)
                ))
            ),
            "expected NotFound or GroupNotHydrated from check_group_live, got {err:?}"
        );
        let storage = SqliteAccountStorage::open_encrypted(
            dir.path().join("bob-phone.sqlite"),
            &raw_test_key("sr runtime test"),
        )
        .unwrap();
        assert!(
            storage
                .app_storage()
                .sibling_welcome_resend_batch(None, 32)
                .unwrap()
                .is_empty(),
            "refused reservation MUST NOT mutate sibling_welcome_resends storage"
        );
    }
}

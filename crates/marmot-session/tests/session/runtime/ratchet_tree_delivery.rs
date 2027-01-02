// Unified Policy A ratchet-tree delivery tests in `marmot-session`:
// - Unsettled `ExternalReference` Invite queueing cleanly when a due
//   `SelfRemove` auto-commit triggers during admission.
// - Async cancellation recovery when a drained Invite's Blossom upload future
//   is dropped mid-flight (`sealing_commits` -> `settle_dropped_seals`).
// - Bounded exponential backoff and `ratchet_tree_blob_upload_failed`
//   retirement when Blossom stays unreachable for a drained queued Invite.

mod ratchet_tree_delivery_tests {
    use super::*;
    use cgka_traits::ratchet_tree_reference::{
        OutboundRatchetTreeMode, RATCHET_TREE_REFERENCE_EXTENSION_TYPE, RatchetTreeBlobUploadError,
        RatchetTreeBlobUploader, RatchetTreeLocator,
    };
    use marmot_session::{PreparedSessionSend, QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS};

    const RTD_RELAY: &str = "wss://rtd.example";
    const RTD_BLOSSOM: &str = "https://blossom.rtd.example";
    const RTD_START_SECS: u64 = 1_700_000_000;

    type RtdRuntime =
        AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, RecordingKeyPackages>;

    enum UploadBehavior {
        Succeed,
        Fail,
        StallOnce {
            started: Arc<tokio::sync::Notify>,
            stalled: AtomicBool,
        },
    }

    struct ScriptedRatchetTreeUploader {
        endpoints: Vec<String>,
        attempts: AtomicUsize,
        custody_notes: AtomicUsize,
        behavior: Mutex<UploadBehavior>,
    }

    impl ScriptedRatchetTreeUploader {
        fn new(behavior: UploadBehavior) -> Arc<Self> {
            Arc::new(Self {
                endpoints: vec![RTD_BLOSSOM.to_owned()],
                attempts: AtomicUsize::new(0),
                custody_notes: AtomicUsize::new(0),
                behavior: Mutex::new(behavior),
            })
        }

        fn set_behavior(&self, behavior: UploadBehavior) {
            *self.behavior.lock().unwrap() = behavior;
        }

        fn attempts(&self) -> usize {
            self.attempts.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl RatchetTreeBlobUploader for ScriptedRatchetTreeUploader {
        fn deployment_upload_endpoints(&self) -> Vec<String> {
            self.endpoints.clone()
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
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let action = {
                let guard = self.behavior.lock().unwrap();
                match &*guard {
                    UploadBehavior::Succeed => Ok(None),
                    UploadBehavior::Fail => Err(RatchetTreeBlobUploadError::new("blossom down")),
                    UploadBehavior::StallOnce { started, stalled } => {
                        if !stalled.swap(true, Ordering::SeqCst) {
                            Ok(Some(Arc::clone(started)))
                        } else {
                            Ok(None)
                        }
                    }
                }
            };
            match action {
                Ok(Some(started)) => {
                    started.notify_one();
                    std::future::pending::<()>().await;
                    RatchetTreeLocator::canonical_blossom_v1(server, blob_sha256)
                        .map_err(RatchetTreeBlobUploadError::new)
                }
                Ok(None) => RatchetTreeLocator::canonical_blossom_v1(server, blob_sha256)
                    .map_err(RatchetTreeBlobUploadError::new),
                Err(err) => Err(err),
            }
        }

        fn note_custody_changed(&self) {
            self.custody_notes.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn rtd_session_config(
        path: impl Into<std::path::PathBuf>,
        key: &SqlCipherKey,
        account: &[u8],
        clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
        sealer: Arc<dyn InboxSealer>,
    ) -> SessionConfig {
        let mut registry = selfremove_registry();
        registry.register(
            Feature("ratchet-tree-reference"),
            CapabilityRequirement {
                requires: Capability::Extension(RATCHET_TREE_REFERENCE_EXTENSION_TYPE),
                level: RequirementLevel::Optional,
                description: "external ratchet tree reference",
            },
        );
        SessionConfig::new(
            path,
            duplicate_test_key(key),
            pad32(account),
            Box::new(MockPeeler),
            sealer,
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: deterministic_nostr_keys(account),
        }))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(registry)
        .convergence_clock_for_test(clock)
    }

    async fn deliver_group_msg(
        runtime: &mut RtdRuntime,
        group_id: &GroupId,
        message: TransportMessage,
    ) {
        runtime
            .ingest_delivery(&TransportDelivery {
                account_id: runtime.session().self_id(),
                group_id_hint: Some(group_id.clone()),
                message,
                received_at: Timestamp(unix_now()),
                source: TransportDeliverySource {
                    transport: TransportSource("rtd-test".into()),
                    plane: TransportDeliveryPlane::Group,
                    endpoint: Some(TransportEndpoint(RTD_RELAY.into())),
                    subscription_id: None,
                    wire: None,
                },
            })
            .await
            .unwrap();
    }

    struct RtdFixture {
        _dir: tempfile::TempDir,
        group_id: GroupId,
        alice: RtdRuntime,
        alice_adapter: RecordingAdapter,
        alice_clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
        alice_wall: Arc<TestWallClock>,
        bob: RtdRuntime,
        bob_adapter: RecordingAdapter,
        carol_id: MemberId,
        carol_kp: cgka_traits::engine::KeyPackage,
        uploader: Arc<ScriptedRatchetTreeUploader>,
    }

    impl RtdFixture {
        async fn setup(tag: &str, behavior: UploadBehavior) -> Self {
            let dir = relaxed_storage_dir().unwrap();
            let key = raw_test_key(tag);
            let relay = TransportEndpoint(RTD_RELAY.into());

            let make_clock = || {
                Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
                    0,
                    unix_now() * 1_000,
                ))
            };
            let alice_clock = make_clock();
            let bob_clock = make_clock();
            let carol_clock = make_clock();

            let alice_wall = Arc::new(TestWallClock::new(RTD_START_SECS));
            let bob_wall = Arc::new(TestWallClock::new(RTD_START_SECS));
            let alice_mono = Arc::new(TestMonotonicClock::default());
            let bob_mono = Arc::new(TestMonotonicClock::default());

            let alice_name = format!("{tag}-alice");
            let bob_name = format!("{tag}-bob");
            let carol_name = format!("{tag}-carol");

            let mut alice_session = AccountDeviceSession::open(rtd_session_config(
                dir.path().join("alice.db"),
                &key,
                alice_name.as_bytes(),
                Arc::clone(&alice_clock),
                Arc::new(MockSealer),
            ))
            .unwrap();
            let mut bob_session = AccountDeviceSession::open(rtd_session_config(
                dir.path().join("bob.db"),
                &key,
                bob_name.as_bytes(),
                Arc::clone(&bob_clock),
                Arc::new(MockSealer),
            ))
            .unwrap();
            let mut carol_session = AccountDeviceSession::open(rtd_session_config(
                dir.path().join("carol.db"),
                &key,
                carol_name.as_bytes(),
                Arc::clone(&carol_clock),
                Arc::new(MockSealer),
            ))
            .unwrap();

            let bob_id = bob_session.self_id();
            let carol_id = carol_session.self_id();
            let bob_kp = bob_session.fresh_key_package().await.unwrap();
            let carol_kp = carol_session.fresh_key_package().await.unwrap();

            let welcome = welcome_for_key_package_with_admins(
                &mut alice_session,
                &bob_id,
                bob_kp,
                &format!("{tag}-group"),
                Vec::new(),
                Vec::new(),
            )
            .await;
            let joined = bob_session.ingest(welcome).await.unwrap();
            let group_id = joined_group(&joined);

            let alice_adapter = RecordingAdapter::default();
            let bob_adapter = RecordingAdapter::default();
            let uploader = ScriptedRatchetTreeUploader::new(behavior);

            let alice_routing = StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                )
                .with_inbox_route(bob_id.clone(), vec![relay.clone()])
                .with_inbox_route(carol_id.clone(), vec![relay.clone()]);
            let mut alice = AccountDeviceRuntime::new(
                alice_session,
                alice_adapter.clone(),
                alice_routing,
                RecordingKeyPackages::default(),
            )
            .with_maintenance_sources(
                alice_wall.clone(),
                alice_mono.clone(),
                Arc::new(cgka_engine::OsEntropy),
            )
            .with_ratchet_tree_uploader(Arc::clone(&uploader) as Arc<dyn RatchetTreeBlobUploader>);

            let bob_routing = StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                );
            let bob = AccountDeviceRuntime::new(
                bob_session,
                bob_adapter.clone(),
                bob_routing,
                RecordingKeyPackages::default(),
            )
            .with_maintenance_sources(bob_wall, bob_mono, Arc::new(cgka_engine::OsEntropy));

            // Force every Welcome over the Policy A threshold (1 byte) so the
            // session coordinator always routes through Blossom.
            alice.set_ratchet_tree_inline_threshold_bytes(1);

            Self {
                _dir: dir,
                group_id,
                alice,
                alice_adapter,
                alice_clock,
                alice_wall,
                bob,
                bob_adapter,
                carol_id,
                carol_kp,
                uploader,
            }
        }
    }

    #[tokio::test]
    async fn oversized_external_invite_queues_cleanly_when_self_remove_auto_commit_is_due() {
        let mut f = RtdFixture::setup("self-remove-due", UploadBehavior::Succeed).await;

        // Bob (non-admin) leaves, producing a SelfRemove proposal.
        f.bob
            .send(SendIntent::Leave {
                group_id: f.group_id.clone(),
            })
            .await
            .unwrap();
        let proposal = f
            .bob_adapter
            .publishes()
            .into_iter()
            .last()
            .expect("Bob SelfRemove proposal")
            .message;
        deliver_group_msg(&mut f.alice, &f.group_id, proposal).await;

        let delay_ms = f
            .alice
            .scheduled_self_remove_auto_commit_delay_ms(&f.group_id)
            .unwrap()
            .expect("SelfRemove auto-commit must be scheduled");
        // Advance Alice's convergence clock so the SelfRemove auto-commit becomes
        // due right when the Invite runs `admit_outbound_send`.
        f.alice_clock.advance_ms(delay_ms.saturating_add(1_000));

        let endpoints = f.alice.ratchet_tree_upload_endpoints(Some(&f.group_id));
        let prepared = f
            .alice
            .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
                SendIntent::Invite {
                    group_id: f.group_id.clone(),
                    key_packages: vec![f.carol_kp.clone()],
                    initial_admins: vec![],
                },
                OutboundRatchetTreeMode::ExternalReference,
                &endpoints,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .expect("ExternalReference Invite must queue cleanly when SelfRemove is due");

        let PreparedSessionSend::Queued(session_effects) = prepared else {
            panic!("expected PreparedSessionSend::Queued while due SelfRemove auto-commit stages");
        };
        assert!(
            f.alice.has_queued_outbound_intents(&f.group_id).unwrap(),
            "Carol's Invite must be retained in queued_outbound_intents"
        );
        assert_eq!(
            f.uploader.attempts(),
            0,
            "queued Invite must not upload to Blossom before drain"
        );

        // Publishing the returned effects publishes & confirms the due SelfRemove commit.
        f.alice
            .publish_prepared_session_effects_with_audit_context(
                session_effects,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();

        // Advance convergence so Carol's queued Invite drains and upgrades to Blossom.
        f.alice_clock.advance_ms(60_000);
        let before = f.alice_adapter.publishes().len();
        let drained = f.alice.advance_convergence(&f.group_id).await.unwrap();
        assert_one_confirmation(&drained.pending);
        let members = f.alice.members(&f.group_id).unwrap();
        assert!(members.iter().any(|member| member.id == f.carol_id));
        assert!(!members.iter().any(|member| member.id == f.bob.self_id()));
        assert!(f.alice_adapter.publishes()[before..].iter().any(|request| matches!(
            &request.message.envelope,
            TransportEnvelope::Welcome { recipient } if recipient == &f.carol_id
        )));
        assert!(
            !f.alice.has_queued_outbound_intents(&f.group_id).unwrap(),
            "queued Invite should drain and confirm after SelfRemove settles"
        );
        assert_eq!(
            f.uploader.attempts(),
            1,
            "drained Invite must upload its ratchet tree to Blossom"
        );
    }

    #[tokio::test]
    async fn cancelled_drained_invite_upload_recovers_via_maintenance_and_retries() {
        let started = Arc::new(tokio::sync::Notify::new());
        let mut f = RtdFixture::setup(
            "cancel-upload",
            UploadBehavior::StallOnce {
                started: Arc::clone(&started),
                stalled: AtomicBool::new(false),
            },
        )
        .await;

        // Bob's SelfUpdate opens a convergence settlement window on Alice.
        f.bob
            .send(SendIntent::SelfUpdate {
                group_id: f.group_id.clone(),
            })
            .await
            .unwrap();
        let update = f
            .bob_adapter
            .publishes()
            .into_iter()
            .last()
            .expect("Bob SelfUpdate")
            .message;
        deliver_group_msg(&mut f.alice, &f.group_id, update).await;

        // Queue Carol's Invite while unsettled.
        let endpoints = f.alice.ratchet_tree_upload_endpoints(Some(&f.group_id));
        let prepared = f
            .alice
            .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
                SendIntent::Invite {
                    group_id: f.group_id.clone(),
                    key_packages: vec![f.carol_kp.clone()],
                    initial_admins: vec![],
                },
                OutboundRatchetTreeMode::ExternalReference,
                &endpoints,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();
        let PreparedSessionSend::Queued(session_effects) = prepared else {
            panic!("expected PreparedSessionSend::Queued");
        };
        f.alice
            .publish_prepared_session_effects_with_audit_context(
                session_effects,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();

        // Advance past settlement quiescence and drop `advance_convergence`
        // while the replacement ExternalReference commit is awaiting Blossom PUT.
        f.alice_clock.advance_ms(60_000);
        {
            let drain = f.alice.advance_convergence(&f.group_id);
            tokio::pin!(drain);
            tokio::select! {
                _ = &mut drain => panic!("stalled uploader should never resolve before cancellation"),
                _ = started.notified() => {}
            }
        }

        assert!(
            matches!(
                f.alice.epoch_state(&f.group_id),
                Some(cgka_traits::EpochState::PendingPublish(_))
            ),
            "dropped upload future leaves replacement commit in PendingPublish"
        );
        assert!(
            f.alice
                .session()
                .outbound_fanouts_for_group(&f.group_id)
                .unwrap()
                .is_empty(),
            "cancelled upload must not have persisted an outbound fanout"
        );
        assert!(
            f.alice.maintenance_due(&[]).unwrap().retry_while_owed,
            "dropped upload commit must keep maintenance immediately due via sealing_commits"
        );

        // Maintenance rolls back the stranded PendingPublish and restores Stable.
        let recovered = f.alice.run_due_maintenance().await.unwrap();
        assert!(
            recovered
                .pending
                .iter()
                .any(|res| matches!(res, marmot_session::PendingResolution::RolledBack { .. })),
            "maintenance must roll back the dropped upload commit"
        );
        assert!(
            matches!(
                f.alice.epoch_state(&f.group_id),
                Some(cgka_traits::EpochState::Stable { .. })
            ),
            "group must return to Stable after maintenance rollback"
        );
        assert!(
            f.alice.has_queued_outbound_intents(&f.group_id).unwrap(),
            "queued Invite must remain retained for retry after cancellation rollback"
        );

        // Subsequent drain succeeds cleanly once Blossom responds.
        f.uploader.set_behavior(UploadBehavior::Succeed);
        f.alice.advance_convergence(&f.group_id).await.unwrap();
        assert!(
            !f.alice.has_queued_outbound_intents(&f.group_id).unwrap(),
            "queued Invite must drain and confirm on retry"
        );
        assert_eq!(f.uploader.attempts(), 2);
    }

    #[tokio::test]
    async fn failed_drained_invite_upload_backs_off_and_retires_after_max_attempts() {
        let mut f = RtdFixture::setup("upload-backoff", UploadBehavior::Fail).await;

        // Bob's SelfUpdate opens a settlement window on Alice.
        f.bob
            .send(SendIntent::SelfUpdate {
                group_id: f.group_id.clone(),
            })
            .await
            .unwrap();
        let update = f
            .bob_adapter
            .publishes()
            .into_iter()
            .last()
            .expect("Bob SelfUpdate")
            .message;
        deliver_group_msg(&mut f.alice, &f.group_id, update).await;

        // Queue Carol's Invite and then queue an AppMessage behind it.
        let endpoints = f.alice.ratchet_tree_upload_endpoints(Some(&f.group_id));
        let prepared = f
            .alice
            .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
                SendIntent::Invite {
                    group_id: f.group_id.clone(),
                    key_packages: vec![f.carol_kp.clone()],
                    initial_admins: vec![],
                },
                OutboundRatchetTreeMode::ExternalReference,
                &endpoints,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();
        let PreparedSessionSend::Queued(session_effects) = prepared else {
            panic!("expected queued Invite");
        };
        f.alice
            .publish_prepared_session_effects_with_audit_context(
                session_effects,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();

        let app_payload = app_payload_for(
            &hex::encode(f.alice.session().self_id().as_slice()),
            b"queued behind invite",
        );
        let app_id = MarmotAppEvent::decode(&app_payload).unwrap().id;
        f.alice
            .send(SendIntent::AppMessage {
                group_id: f.group_id.clone(),
                payload: app_payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .await
            .unwrap();

        // Settle convergence window.
        f.alice_clock.advance_ms(60_000);

        // Attempt 1 fails upload -> rolls back and arms >= 5s backoff.
        let publishes_before = f.alice_adapter.publishes().len();
        f.alice.advance_convergence(&f.group_id).await.unwrap();
        assert_eq!(f.uploader.attempts(), 1);
        assert_eq!(
            f.alice_adapter.publishes().len(),
            publishes_before,
            "unknown-limit relay must not receive an inline fallback commit"
        );
        // Calling advance_convergence repeatedly inside the backoff window
        // must send ZERO additional Blossom PUTs.
        for _ in 0..3 {
            f.alice.advance_convergence(&f.group_id).await.unwrap();
        }
        assert_eq!(
            f.uploader.attempts(),
            1,
            "repeated drains inside backoff window must not spam Blossom PUTs"
        );

        let mut now_secs = RTD_START_SECS;
        let mut retired_reason: Option<String> = None;
        for (index, base_ms) in [5_000, 10_000, 20_000, 40_000].into_iter().enumerate() {
            let delay_ms = f
                .alice
                .queued_ratchet_tree_upload_retry_delay_ms(&f.group_id)
                .unwrap()
                .expect("backoff delay must stay armed before retirement");
            assert!((base_ms..base_ms + base_ms / 4).contains(&delay_ms),
                "expected {base_ms}ms plus less than 25% jitter, got {delay_ms}ms");
            now_secs = now_secs.saturating_add(delay_ms.div_ceil(1_000).saturating_add(1));
            f.alice_wall.set(now_secs);
            let effects = f.alice.advance_convergence(&f.group_id).await.unwrap();
            assert_eq!(f.uploader.attempts(), index + 2);
            for event in &effects.events {
                if let GroupEvent::QueuedIntentRefused { reason, .. } = event {
                    assert_eq!(f.uploader.attempts(), 5);
                    retired_reason = Some(reason.clone());
                }
            }
        }

        assert_eq!(
            retired_reason.as_deref(),
            Some("ratchet_tree_blob_upload_failed"),
            "exhausting upload retries must retire the queued Invite with ratchet_tree_blob_upload_failed"
        );
        assert_eq!(
            f.alice
                .queued_ratchet_tree_upload_retry_delay_ms(&f.group_id)
                .unwrap(),
            None,
            "backoff entry must clear upon retirement"
        );

        // Follow-up AppMessage behind the retired Invite now drains and publishes!
        let sent = f.alice.advance_convergence(&f.group_id).await.unwrap();
        assert!(
            !f.alice.has_queued_outbound_intents(&f.group_id).unwrap(),
            "queued AppMessage behind retired Invite must drain cleanly"
        );
        let publishes = f.alice_adapter.publishes();
        let [request] = &publishes[publishes_before..] else {
            panic!("expected only the queued AppMessage to publish");
        };
        assert_drained_publication(&sent, &f.group_id, &app_id, &request.message.id);
    }

    struct StallOnceSealer {
        started: Arc<tokio::sync::Notify>,
        armed: AtomicBool,
    }

    #[async_trait]
    impl InboxSealer for StallOnceSealer {
        async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
            MockSealer.unseal(msg).await
        }

        async fn seal_welcome(
            &self,
            welcome: &OutboundWelcome,
        ) -> Result<TransportMessage, PeelerError> {
            if self.armed.swap(false, Ordering::SeqCst) {
                self.started.notify_one();
                std::future::pending::<()>().await;
            }
            MockSealer.seal_welcome(welcome).await
        }

        async fn seal_welcome_with_pow(
            &self,
            welcome: &OutboundWelcome,
            pow_difficulty: u8,
        ) -> Result<TransportMessage, PeelerError> {
            if self.armed.swap(false, Ordering::SeqCst) {
                self.started.notify_one();
                std::future::pending::<()>().await;
            }
            MockSealer.seal_welcome_with_pow(welcome, pow_difficulty).await
        }

        async fn seal_group_recovery(
            &self,
            message: &cgka_traits::GroupRecoveryMessage,
            recipient: &MemberId,
        ) -> Result<TransportMessage, PeelerError> {
            MockSealer.seal_group_recovery(message, recipient).await
        }

        fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
            MockSealer.sealed_welcome_len(welcome)
        }
    }

    /// Sealing one Welcome takes this long, as with a slow remote signer.
    const SLOW_SEAL_SECS: u64 = 30;

    struct SlowSealer(Arc<TestWallClock>);

    #[async_trait]
    impl InboxSealer for SlowSealer {
        async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
            MockSealer.unseal(msg).await
        }

        async fn seal_welcome(
            &self,
            welcome: &OutboundWelcome,
        ) -> Result<TransportMessage, PeelerError> {
            self.0.set(self.0.now().0 + SLOW_SEAL_SECS);
            MockSealer.seal_welcome(welcome).await
        }

        async fn seal_group_recovery(
            &self,
            message: &cgka_traits::GroupRecoveryMessage,
            recipient: &MemberId,
        ) -> Result<TransportMessage, PeelerError> {
            MockSealer.seal_group_recovery(message, recipient).await
        }

        fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
            MockSealer.sealed_welcome_len(welcome)
        }
    }

    /// Each Welcome by reference gets its full period from its own sealing,
    /// also when sealing the ones before it took time.
    #[tokio::test]
    async fn each_external_tree_welcome_gets_a_full_period_from_its_own_sealing() {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("slow-seal");
        let wall = Arc::new(TestWallClock::new(unix_now()));
        let convergence = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
            0,
            unix_now() * 1_000,
        ));
        let config = |name: &str, sealer: Arc<dyn InboxSealer>| {
            rtd_session_config(
                dir.path().join(format!("{name}.db")),
                &key,
                name.as_bytes(),
                Arc::clone(&convergence),
                sealer,
            )
            .maintenance_sources(wall.clone(), Arc::new(cgka_engine::OsEntropy))
        };
        let mut alice_session = AccountDeviceSession::open(config(
            "slow-seal-alice",
            Arc::new(SlowSealer(wall.clone())),
        ))
        .unwrap();
        let relay = TransportEndpoint(RTD_RELAY.into());
        let mut routing = StaticTransportRouting::new(vec![relay.clone()]).required_acks(1);
        let mut offers = Vec::new();
        for name in ["slow-seal-bob", "slow-seal-carol", "slow-seal-dave"] {
            let mut session =
                AccountDeviceSession::open(config(name, Arc::new(MockSealer))).unwrap();
            routing = routing.with_inbox_route(session.self_id(), vec![relay.clone()]);
            offers.push((session.self_id(), session.fresh_key_package().await.unwrap()));
        }
        let (bob_id, bob_kp) = offers.remove(0);
        welcome_for_key_package_with_admins(
            &mut alice_session,
            &bob_id,
            bob_kp,
            "slow-seal-group",
            Vec::new(),
            Vec::new(),
        )
        .await;
        let group_id = alice_session.live_group_ids().unwrap().remove(0);
        let routing = routing.with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![relay],
        );
        let mut alice = AccountDeviceRuntime::new(
            alice_session,
            RecordingAdapter::default(),
            routing,
            RecordingKeyPackages::default(),
        );
        let PreparedSessionSend::Commit(prepared) = alice
            .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
                SendIntent::Invite {
                    group_id: group_id.clone(),
                    key_packages: offers.into_iter().map(|(_, offer)| offer).collect(),
                    initial_admins: vec![],
                },
                OutboundRatchetTreeMode::ExternalReference,
                &[],
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap()
        else {
            panic!("expected a staged Commit")
        };
        let (effects, _) = prepared.into_effects_and_welcomes();
        alice
            .publish_prepared_session_effects_with_audit_context(
                effects,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();
        // The upload, after which maintenance seals both Welcomes.
        let custody = alice.ratchet_tree_custody();
        let blob = custody.list_outbound_blob_metadata(Some(&group_id), None).unwrap()[0].blob_sha256;
        let locator =
            RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob).unwrap();
        custody.attach_locators(&blob, &[locator]).unwrap();
        alice.run_due_maintenance().await.unwrap();

        let custody = alice.ratchet_tree_custody();
        let mut released: Vec<_> = custody
            .list_invite_custody(
                Some(&group_id),
                Some(cgka_traits::RatchetTreeInviteCustodyState::Active),
            )
            .unwrap()
            .into_iter()
            .map(|row| (row.released_at, row.available_until))
            .collect();
        released.sort_unstable();
        let [first, second] = released.as_slice() else {
            panic!("expected two released invitations, got {released:?}")
        };
        assert_eq!(second.0, first.0 + SLOW_SEAL_SECS);
        let retention = custody.policy().retention_secs;
        for (released_at, available_until) in &released {
            assert_eq!(*available_until, released_at + retention);
        }
    }

    #[tokio::test]
    async fn cancelled_direct_external_invite_probe_recovers_via_maintenance() {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("cancel-probe-seal");
        let relay = TransportEndpoint(RTD_RELAY.into());
        let make_clock = || {
            Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
                0,
                unix_now() * 1_000,
            ))
        };
        let alice_clock = make_clock();
        let bob_clock = make_clock();
        let carol_clock = make_clock();

        let started = Arc::new(tokio::sync::Notify::new());
        let sealer = Arc::new(StallOnceSealer {
            started: Arc::clone(&started),
            armed: AtomicBool::new(false),
        });

        let mut registry = selfremove_registry();
        registry.register(
            Feature("ratchet-tree-reference"),
            CapabilityRequirement {
                requires: Capability::Extension(RATCHET_TREE_REFERENCE_EXTENSION_TYPE),
                level: RequirementLevel::Optional,
                description: "external ratchet tree reference",
            },
        );
        let alice_cfg = SessionConfig::new(
            dir.path().join("alice.db"),
            duplicate_test_key(&key),
            pad32(b"cancel-probe-alice"),
            Box::new(MockPeeler),
            Arc::clone(&sealer) as Arc<dyn InboxSealer>,
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: deterministic_nostr_keys(b"cancel-probe-alice"),
        }))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(registry)
        .convergence_clock_for_test(alice_clock.clone());

        let mut alice_session = AccountDeviceSession::open(alice_cfg).unwrap();
        let mut bob_session = AccountDeviceSession::open(rtd_session_config(
            dir.path().join("bob.db"),
            &key,
            b"cancel-probe-bob",
            bob_clock,
            Arc::new(MockSealer),
        ))
        .unwrap();
        let mut carol_session = AccountDeviceSession::open(rtd_session_config(
            dir.path().join("carol.db"),
            &key,
            b"cancel-probe-carol",
            carol_clock,
            Arc::new(MockSealer),
        ))
        .unwrap();

        let bob_id = bob_session.self_id();
        let carol_id = carol_session.self_id();
        let bob_kp = bob_session.fresh_key_package().await.unwrap();
        let carol_kp = carol_session.fresh_key_package().await.unwrap();

        let welcome = welcome_for_key_package_with_admins(
            &mut alice_session,
            &bob_id,
            bob_kp,
            "cancel-probe-group",
            Vec::new(),
            Vec::new(),
        )
        .await;
        let joined = bob_session.ingest(welcome).await.unwrap();
        let group_id = joined_group(&joined);

        let uploader = ScriptedRatchetTreeUploader::new(UploadBehavior::Succeed);
        let alice_routing = StaticTransportRouting::new(vec![relay.clone()])
            .required_acks(1)
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![relay.clone()],
            )
            .with_inbox_route(bob_id, vec![relay.clone()])
            .with_inbox_route(carol_id, vec![relay.clone()]);
        let mut alice = AccountDeviceRuntime::new(
            alice_session,
            RecordingAdapter::default(),
            alice_routing,
            RecordingKeyPackages::default(),
        )
        .with_ratchet_tree_uploader(uploader as Arc<dyn RatchetTreeBlobUploader>);
        alice.set_ratchet_tree_inline_threshold_bytes(1);

        // Arm the sealer so `seal_reference_invite_size_probes` stalls right
        // after `send_session_intent` stages the ExternalReference commit.
        sealer.armed.store(true, Ordering::SeqCst);
        let endpoints = alice.ratchet_tree_upload_endpoints(Some(&group_id));
        {
            let prepare = alice
                .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
                    SendIntent::Invite {
                        group_id: group_id.clone(),
                        key_packages: vec![carol_kp],
                        initial_admins: vec![],
                    },
                    OutboundRatchetTreeMode::ExternalReference,
                    &endpoints,
                    marmot_forensics::AuditEventContext::default(),
                );
            tokio::pin!(prepare);
            tokio::select! {
                _ = &mut prepare => panic!("stalled probe sealer should not resolve before drop"),
                _ = started.notified() => {}
            }
        }

        assert!(
            matches!(
                alice.epoch_state(&group_id),
                Some(cgka_traits::EpochState::PendingPublish(_))
            ),
            "dropped probe future leaves ExternalReference commit in PendingPublish"
        );
        assert!(
            alice.maintenance_due(&[]).unwrap().retry_while_owed,
            "sealing_commits registration before probe await must keep maintenance due"
        );

        let recovered = alice.run_due_maintenance().await.unwrap();
        assert!(
            recovered
                .pending
                .iter()
                .any(|res| matches!(res, marmot_session::PendingResolution::RolledBack { .. })),
            "maintenance must roll back the dropped probe commit"
        );
        assert!(
            matches!(
                alice.epoch_state(&group_id),
                Some(cgka_traits::EpochState::Stable { .. })
            ),
            "group must return to Stable after maintenance rollback"
        );
    }

    #[tokio::test]
    async fn failed_retirement_transaction_recovers_without_extra_ratchet_tree_upload() {
        const TAG: &str = "retire-tx-fail";
        let mut f = RtdFixture::setup(TAG, UploadBehavior::Fail).await;

        // Bob's SelfUpdate opens a settlement window on Alice.
        f.bob
            .send(SendIntent::SelfUpdate {
                group_id: f.group_id.clone(),
            })
            .await
            .unwrap();
        let update = f
            .bob_adapter
            .publishes()
            .into_iter()
            .last()
            .expect("Bob SelfUpdate")
            .message;
        deliver_group_msg(&mut f.alice, &f.group_id, update).await;

        // Queue Carol's Invite and then queue an AppMessage behind it.
        let endpoints = f.alice.ratchet_tree_upload_endpoints(Some(&f.group_id));
        let prepared = f
            .alice
            .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
                SendIntent::Invite {
                    group_id: f.group_id.clone(),
                    key_packages: vec![f.carol_kp.clone()],
                    initial_admins: vec![],
                },
                OutboundRatchetTreeMode::ExternalReference,
                &endpoints,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();
        let PreparedSessionSend::Queued(session_effects) = prepared else {
            panic!("expected queued Invite");
        };
        f.alice
            .publish_prepared_session_effects_with_audit_context(
                session_effects,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();

        let app_payload = app_payload_for(
            &hex::encode(f.alice.session().self_id().as_slice()),
            b"queued behind failing retirement",
        );
        f.alice
            .send(SendIntent::AppMessage {
                group_id: f.group_id.clone(),
                payload: app_payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .await
            .unwrap();

        // Settle convergence window and exhaust the first MAX - 1 upload attempts.
        f.alice_clock.advance_ms(60_000);
        let publishes_before = f.alice_adapter.publishes().len();
        f.alice.advance_convergence(&f.group_id).await.unwrap();
        assert_eq!(f.uploader.attempts(), 1);

        let mut now_secs = RTD_START_SECS;
        for expected_attempt in 2..QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS {
            let delay_ms = f
                .alice
                .queued_ratchet_tree_upload_retry_delay_ms(&f.group_id)
                .unwrap()
                .expect("backoff delay must stay armed before final attempt");
            now_secs = now_secs.saturating_add(delay_ms.div_ceil(1_000).saturating_add(1));
            f.alice_wall.set(now_secs);
            f.alice.advance_convergence(&f.group_id).await.unwrap();
            assert_eq!(f.uploader.attempts(), expected_attempt as usize);
        }

        // Inject a one-shot storage failure on the retirement DELETE right
        // before the final upload attempt hits the attempt cap.
        let connection = rusqlite::Connection::open(f._dir.path().join("alice.db")).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &connection,
            &raw_test_key(TAG),
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER fail_intent_retirement BEFORE DELETE ON cgka_queued_outbound
                 BEGIN SELECT RAISE(ABORT, 'injected intent retirement failure'); END;",
            )
            .unwrap();

        let final_delay_ms = f
            .alice
            .queued_ratchet_tree_upload_retry_delay_ms(&f.group_id)
            .unwrap()
            .expect("backoff delay must stay armed before final attempt");
        now_secs = now_secs.saturating_add(final_delay_ms.div_ceil(1_000).saturating_add(1));
        f.alice_wall.set(now_secs);

        let err = f
            .alice
            .advance_convergence(&f.group_id)
            .await
            .expect_err("injected trigger must fail the retirement transaction");
        assert!(
            matches!(
                err,
                AccountError::Session(SessionError::Engine(cgka_traits::EngineError::Storage(_)))
            ),
            "expected storage error from failed retirement transaction, got {err:?}"
        );
        assert_eq!(
            f.uploader.attempts(),
            QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS as usize
        );
        assert!(
            f.alice.maintenance_due(&[]).unwrap().retry_while_owed,
            "failed retirement must stay owed in sealing_commits for maintenance recovery"
        );
        assert!(
            f.alice.has_queued_outbound_intents(&f.group_id).unwrap(),
            "aborted retirement transaction leaves queued intents intact until recovery"
        );

        // Clear the transient storage fault and run dropped-seal recovery.
        connection
            .execute_batch("DROP TRIGGER fail_intent_retirement;")
            .unwrap();
        drop(connection);

        let recovered = f.alice.run_due_maintenance().await.unwrap();
        assert!(
            recovered.events.iter().any(|event| matches!(
                event,
                GroupEvent::QueuedIntentRefused { reason, .. }
                    if reason == "ratchet_tree_blob_upload_failed"
            )),
            "recovery must retire the queued Invite with ratchet_tree_blob_upload_failed"
        );
        assert_eq!(
            f.uploader.attempts(),
            QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS as usize,
            "recovery must retire the exhausted Invite without performing another upload"
        );
        assert_eq!(
            f.alice
                .queued_ratchet_tree_upload_retry_delay_ms(&f.group_id)
                .unwrap(),
            None,
            "backoff counter must clear once retirement succeeds"
        );

        // The queued AppMessage behind the retired Invite now drains cleanly
        // with no additional Blossom upload attempts.
        f.alice.advance_convergence(&f.group_id).await.unwrap();
        assert!(
            !f.alice.has_queued_outbound_intents(&f.group_id).unwrap(),
            "queued AppMessage behind retired Invite must drain cleanly"
        );
        assert_eq!(
            f.uploader.attempts(),
            QUEUED_RATCHET_TREE_UPLOAD_MAX_ATTEMPTS as usize
        );
        assert!(
            f.alice_adapter.publishes().len() > publishes_before,
            "follow-up AppMessage must publish once the blocked Invite is retired"
        );
    }
}

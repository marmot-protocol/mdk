// Automatic `ReInit` ciphersuite upgrades (mdk#3976 PR 2.3c; marmot#546). An
// admin device whose host turned on the group's tier upgrades a group once
// every leaf can: a random delay after every leaf advertises the target it
// asks for `kind 463` offers with a `kind 462`; a new delay after every other
// leaf has one it commits the `ReInit`; once that settles it creates `G_new`.
// Members answer a `kind 462` on their own. The target is the strongest
// ciphersuite the device is configured for, so the default `[0x0001]` (the
// #3973 rollout gate) upgrades nothing.

mod reinit_auto_upgrade {
    use super::*;

    const REINIT_PQ_SUITE: u16 = 0x0020;
    const REINIT_DELAY_SECS: u64 = 5 * 60;
    const REINIT_START: u64 = 100_000;
    const REINIT_RELAY: &str = "wss://reinit.example";

    use cgka_engine::reinit::{KIND_REINIT_KEY_PACKAGE_OFFER, KIND_REINIT_KEY_PACKAGE_REQUEST};
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    use cgka_traits::ReInitAutoUpgradeStep;
    use marmot_session::ReInitAutoUpgradeTiers;

    type ReInitRuntime =
        AccountDeviceRuntime<RecordingAdapter, SharedRouting, RecordingKeyPackages>;

    /// Every draw returns `self.0`, so every random delay is known.
    struct ReInitFixedRandom(u64);

    impl EntropySource for ReInitFixedRandom {
        fn fill_bytes(&self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                chunk.copy_from_slice(&self.0.to_le_bytes()[..chunk.len()]);
            }
        }
    }

    /// A hybrid account key: `account`'s Nostr key for the classical half of
    /// `0x8011`, and an ML-DSA-44 key derived from `account`.
    struct ReInitV3Signer {
        keys: nostr::prelude::Keys,
        pq: cgka_engine::account_identity_proof::MlDsa44ProofKeyPair,
    }

    impl cgka_engine::account_identity_proof::AccountIdentityProofV3Signer for ReInitV3Signer {
        fn pq_public_key(&self) -> [u8; cgka_traits::app_components::ML_DSA_44_PUBLIC_KEY_LEN] {
            self.pq.public_key()
        }

        fn sign_classical_v3_proof(
            &self,
            request: &cgka_engine::account_identity_proof::AccountIdentityProofV3Request,
        ) -> Result<[u8; 64], String> {
            let event = request
                .proof_event()
                .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
            request.signature_from_signed_event(event)
        }

        fn sign_pq_v3_proof(
            &self,
            tbs: &[u8],
        ) -> Result<[u8; cgka_traits::app_components::ML_DSA_44_SIGNATURE_LEN], String> {
            self.pq.sign_hedged(tbs, &cgka_engine::OsEntropy)
        }
    }

    /// The optional feature a White Noise create requires to pin `{0x8009}`
    /// (`marmot-app`'s `push_v2_readiness`).
    const ACCOUNT_IDENTITY_PROOF_V2_FEATURE: Feature = Feature("account-identity-proof-v2");

    /// A device's config; one that `takes_trees_by_reference` advertises
    /// `0xF2E1` in its leaves and KeyPackages, as every MDK build does, and
    /// one that `carries_v3` holds a hybrid account key ([`ReInitV3Signer`]).
    fn reinit_config(
        path: impl Into<std::path::PathBuf>,
        key: &SqlCipherKey,
        account: &[u8],
        suites: &[u16],
        clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
        takes_trees_by_reference: bool,
        carries_v3: bool,
    ) -> SessionConfig {
        use cgka_traits::ratchet_tree_reference::{
            RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
        };
        let mut components = default_group_components();
        components.insert(cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID);
        let mut registry = FeatureRegistry::new();
        if takes_trees_by_reference {
            registry.register(
                RATCHET_TREE_REFERENCE_FEATURE,
                CapabilityRequirement {
                    requires: RATCHET_TREE_REFERENCE_CAPABILITY,
                    level: RequirementLevel::Optional,
                    description: "ratchet tree by reference",
                },
            );
        }
        registry.register(
            ACCOUNT_IDENTITY_PROOF_V2_FEATURE,
            CapabilityRequirement {
                requires: Capability::AppComponent(
                    cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                ),
                level: RequirementLevel::Optional,
                description: "account identity proof v2 (0x8009) group requirement",
            },
        );
        let config = SessionConfig::new(
            path,
            duplicate_test_key(key),
            pad32(account),
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: deterministic_nostr_keys(account),
        }))
        .protocol_profile(ProtocolProfile::Current)
        .supported_app_components(components)
        .supported_ciphersuites(suites.iter().copied())
        .feature_registry(registry)
        .convergence_clock_for_test(clock);
        if !carries_v3 {
            return config;
        }
        use sha2::Digest as _;
        let seed: [u8; 32] =
            sha2::Sha256::digest([b"reinit-v3:".as_slice(), account].concat()).into();
        config.account_identity_proof_v3_signer(Arc::new(ReInitV3Signer {
            keys: deterministic_nostr_keys(account),
            pq: cgka_engine::account_identity_proof::MlDsa44ProofKeyPair::from_seed(seed),
        }))
    }

    /// One device in a [`ReInitFixture`]: its runtime, what it published, and
    /// its clocks.
    struct ReInitDevice {
        runtime: ReInitRuntime,
        adapter: RecordingAdapter,
        routing: SharedRouting,
        convergence: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
        /// Publishes already handed to the other device.
        delivered: usize,
    }

    impl ReInitDevice {
        fn open(
            session: AccountDeviceSession,
            convergence: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
            group_id: &GroupId,
            wall: Arc<TestWallClock>,
            monotonic: Arc<TestMonotonicClock>,
            tiers: ReInitAutoUpgradeTiers,
            peers: &[MemberId],
        ) -> Self {
            let adapter = RecordingAdapter::default();
            let relay = TransportEndpoint(REINIT_RELAY.into());
            let mut routing = StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                );
            for peer in peers {
                routing = routing.with_inbox_route(peer.clone(), vec![relay.clone()]);
            }
            let routing = SharedRouting(Arc::new(Mutex::new(routing)));
            let mut runtime = AccountDeviceRuntime::new(
                session,
                adapter.clone(),
                routing.clone(),
                RecordingKeyPackages::default(),
            )
            .with_maintenance_sources(
                wall,
                monotonic,
                Arc::new(ReInitFixedRandom(REINIT_DELAY_SECS * 1_000)),
            )
            .with_maintenance_timing(MaintenanceTiming {
                reinit_auto_upgrade_delay_max: Duration::from_secs(2 * REINIT_DELAY_SECS),
                ..MaintenanceTiming::immediate()
            });
            runtime.set_reinit_auto_upgrade_tiers(tiers);
            Self {
                runtime,
                adapter,
                routing,
                convergence,
                delivered: 0,
            }
        }

        /// Every distinct message this device published since the last call.
        fn take_new(&mut self) -> Vec<TransportMessage> {
            let mut messages: Vec<TransportMessage> = Vec::new();
            for publish in self.adapter.publishes() {
                if !messages.iter().any(|m| m.id == publish.message.id) {
                    messages.push(publish.message);
                }
            }
            let new = messages.split_off(self.delivered.min(messages.len()));
            self.delivered += new.len();
            new
        }

        async fn deliver(
            &mut self,
            message: TransportMessage,
            group_id_hint: Option<GroupId>,
            plane: TransportDeliveryPlane,
        ) -> marmot_session::AccountIngestEffects {
            self.runtime
                .ingest_delivery(&TransportDelivery {
                    account_id: self.runtime.session().self_id(),
                    group_id_hint,
                    message,
                    received_at: Timestamp(unix_now()),
                    source: TransportDeliverySource {
                        transport: TransportSource("reinit-test".into()),
                        plane,
                        endpoint: Some(TransportEndpoint(REINIT_RELAY.into())),
                        subscription_id: None,
                        wire: None,
                    },
                })
                .await
                .unwrap()
        }

        fn maintenance(&self, group: &GroupId) -> cgka_traits::GroupMaintenanceState {
            self.runtime
                .session()
                .group_maintenance(group)
                .unwrap()
                .unwrap()
        }

        /// Ingest `messages`' group messages and return the inner app-event
        /// kinds this device received.
        async fn ingest(
            &mut self,
            group_id: &GroupId,
            messages: Vec<TransportMessage>,
        ) -> Vec<u64> {
            let mut kinds = Vec::new();
            for message in messages {
                if matches!(message.envelope, TransportEnvelope::Welcome { .. }) {
                    continue;
                }
                let ingested = self
                    .deliver(
                        message,
                        Some(group_id.clone()),
                        TransportDeliveryPlane::Group,
                    )
                    .await;
                kinds.extend(ingested.effects.events.iter().filter_map(|event| {
                    match event {
                        GroupEvent::MessageReceived { payload, .. } => {
                            cgka_traits::MarmotAppEvent::decode(payload)
                                .ok()
                                .map(|event| event.kind)
                        }
                        _ => None,
                    }
                }));
            }
            kinds
        }

        fn welcomes_to(&self, recipient: &MemberId) -> usize {
            let mut seen = std::collections::HashSet::new();
            self.adapter
                .publishes()
                .into_iter()
                .filter(|p| seen.insert(p.message.id.clone()))
                .filter(|p| {
                    matches!(
                        &p.message.envelope,
                        TransportEnvelope::Welcome { recipient: to } if to == recipient
                    )
                })
                .count()
        }

        /// Ingest a Welcome from this device's inbox and return the group it
        /// joined.
        async fn join(&mut self, welcome: TransportMessage) -> GroupId {
            let ingested = self
                .deliver(welcome, None, TransportDeliveryPlane::AccountInbox)
                .await;
            ingested
                .effects
                .events
                .iter()
                .find_map(|event| match event {
                    GroupEvent::GroupJoined { group_id, .. } => Some(group_id.clone()),
                    _ => None,
                })
                .expect("the Welcome joined a group")
        }

        /// Open this device's pending convergence pass, then let it settle
        /// once its quiescence window has passed.
        async fn settle(&mut self, group_id: &GroupId) {
            self.runtime.advance_convergence(group_id).await.unwrap();
            self.convergence
                .advance_ms(cgka_engine::canonicalization::V1_SETTLEMENT_QUIESCENCE_MS + 1);
            self.runtime.advance_convergence(group_id).await.unwrap();
        }

        fn schedule(&self, group_id: &GroupId) -> Option<cgka_traits::ReInitAutoUpgrade> {
            self.runtime
                .session()
                .group_maintenance(group_id)
                .unwrap()
                .and_then(|state| state.reinit_auto_upgrade)
        }
    }

    /// Alice, an admin, and Bob in a 1:1 group on `0x0001`, each device
    /// configured for `alice_suites` / `bob_suites`.
    struct ReInitFixture {
        _dir: tempfile::TempDir,
        key: SqlCipherKey,
        group_id: GroupId,
        wall: Arc<TestWallClock>,
        monotonic: Arc<TestMonotonicClock>,
        alice: ReInitDevice,
        bob: ReInitDevice,
        alice_suites: Vec<u16>,
        tiers: ReInitAutoUpgradeTiers,
        peers: Vec<MemberId>,
        v3: V3Accounts,
    }

    /// Which accounts of a [`ReInitFixture`] hold a hybrid account key and so
    /// carry `0x8011` besides `0x8009`. A DM with any is created pinned to
    /// `{0x8009}`, as a White Noise create on `0x0001` pins it.
    #[derive(Clone, Copy, Debug, Default)]
    struct V3Accounts {
        alice: bool,
        bob: bool,
    }

    impl ReInitFixture {
        async fn direct_message(
            alice_suites: &[u16],
            bob_suites: &[u16],
            tiers: ReInitAutoUpgradeTiers,
        ) -> Self {
            Self::direct_message_with_admins(alice_suites, bob_suites, tiers, false, false).await
        }

        /// [`Self::direct_message`], with Bob a second admin when
        /// `bob_admin`, and his offers taking the ratchet tree by reference
        /// (`0xF2E1`) when `bob_takes_trees_by_reference`.
        async fn direct_message_with_admins(
            alice_suites: &[u16],
            bob_suites: &[u16],
            tiers: ReInitAutoUpgradeTiers,
            bob_admin: bool,
            bob_takes_trees_by_reference: bool,
        ) -> Self {
            Self::open(
                alice_suites,
                bob_suites,
                tiers,
                bob_admin,
                bob_takes_trees_by_reference,
                V3Accounts::default(),
                b"bob",
            )
            .await
        }

        /// A chat holding only Alice's account: her first device and, in the
        /// `bob` seat, her second device, both admins as admin rights are her
        /// account's. Both devices are configured for `suites`.
        async fn note_to_self(suites: &[u16], tiers: ReInitAutoUpgradeTiers) -> Self {
            Self::open(
                suites,
                suites,
                tiers,
                false,
                false,
                V3Accounts::default(),
                b"alice",
            )
            .await
        }

        /// The device in the `bob` seat belongs to `bob_account`.
        async fn open(
            alice_suites: &[u16],
            bob_suites: &[u16],
            tiers: ReInitAutoUpgradeTiers,
            bob_admin: bool,
            bob_takes_trees_by_reference: bool,
            v3: V3Accounts,
            bob_account: &[u8],
        ) -> Self {
            let dir = relaxed_storage_dir().unwrap();
            let key = raw_test_key("automatic reinit upgrade");
            let clock = || {
                Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
                    0,
                    unix_now() * 1_000,
                ))
            };
            let (alice_clock, bob_clock) = (clock(), clock());
            let mut alice = AccountDeviceSession::open(reinit_config(
                dir.path().join("alice.sqlite"),
                &key,
                b"alice",
                alice_suites,
                alice_clock.clone(),
                false,
                v3.alice,
            ))
            .unwrap();
            let mut bob = AccountDeviceSession::open(reinit_config(
                dir.path().join("bob.sqlite"),
                &key,
                bob_account,
                bob_suites,
                bob_clock.clone(),
                bob_takes_trees_by_reference,
                v3.bob,
            ))
            .unwrap();
            let bob_kp = bob.fresh_key_package().await.unwrap();
            let admins = if bob_admin {
                vec![bob.self_id()]
            } else {
                Vec::new()
            };
            let required_features = if v3.alice || v3.bob {
                vec![ACCOUNT_IDENTITY_PROOF_V2_FEATURE]
            } else {
                Vec::new()
            };
            let welcome = welcome_for_key_package_with_admins(
                &mut alice,
                &bob.self_id(),
                bob_kp,
                "direct message",
                admins,
                required_features,
            )
            .await;
            let joined = bob.ingest(welcome).await.unwrap();
            let group_id = joined_group(&joined);
            let wall = Arc::new(TestWallClock::new(REINIT_START));
            let monotonic = Arc::new(TestMonotonicClock::default());
            let peers = vec![alice.self_id(), bob.self_id()];
            let alice = ReInitDevice::open(
                alice,
                alice_clock,
                &group_id,
                wall.clone(),
                monotonic.clone(),
                tiers,
                &peers,
            );
            let bob = ReInitDevice::open(
                bob,
                bob_clock,
                &group_id,
                wall.clone(),
                monotonic.clone(),
                tiers,
                &peers,
            );
            Self {
                _dir: dir,
                key,
                group_id,
                wall,
                monotonic,
                alice,
                bob,
                alice_suites: alice_suites.to_vec(),
                tiers,
                peers,
                v3,
            }
        }

        /// Close Alice's device and open it again from its database, first
        /// deleting the group's maintenance row when `forget_maintenance` (a
        /// group from before enrollment rows).
        fn restart_alice(mut self, forget_maintenance: bool) -> Self {
            let convergence = self.alice.convergence.clone();
            drop(self.alice);
            let path = self._dir.path().join("alice.sqlite");
            if forget_maintenance {
                SqliteAccountStorage::open_encrypted(&path, &self.key)
                    .unwrap()
                    .delete_group_maintenance(&self.group_id)
                    .unwrap();
            }
            let session = AccountDeviceSession::open(reinit_config(
                path,
                &self.key,
                b"alice",
                &self.alice_suites,
                convergence.clone(),
                false,
                self.v3.alice,
            ))
            .unwrap();
            self.alice = ReInitDevice::open(
                session,
                convergence,
                &self.group_id,
                self.wall.clone(),
                self.monotonic.clone(),
                self.tiers,
                &self.peers,
            );
            self
        }

        async fn ready_direct_message() -> Self {
            Self::direct_message(&BOTH_SUITES, &BOTH_SUITES, ReInitAutoUpgradeTiers::all()).await
        }

        async fn exchange_at(&mut self, wall: u64) -> (Vec<u64>, Vec<u64>) {
            self.run_at(wall).await;
            self.exchange().await
        }

        /// Advance past the component recheck and run a pass on both devices at
        /// `wall`.
        async fn recheck_at(&mut self, wall: u64) {
            let elapsed = self.monotonic.elapsed() + Duration::from_secs(10 * 60);
            self.monotonic
                .set_millis(u64::try_from(elapsed.as_millis()).unwrap());
            self.run_at(wall).await;
        }

        async fn run_at(&mut self, wall: u64) {
            self.wall.set(wall);
            self.alice.runtime.run_due_maintenance().await.unwrap();
            self.bob.runtime.run_due_maintenance().await.unwrap();
        }

        /// Hand each device's new publishes to the other, and return the app
        /// event kinds (Bob received, Alice received).
        async fn exchange(&mut self) -> (Vec<u64>, Vec<u64>) {
            let group_id = self.group_id.clone();
            let from_alice = self.alice.take_new();
            let from_bob = self.bob.take_new();
            let to_bob = self.bob.ingest(&group_id, from_alice).await;
            let to_alice = self.alice.ingest(&group_id, from_bob).await;
            (to_bob, to_alice)
        }
    }

    /// A direct message both devices are configured to upgrade to `0x0020`,
    /// with the direct-message tier on and the accounts in `v3` carrying
    /// `0x8011`.
    async fn upgradable_direct_message(v3: V3Accounts) -> ReInitFixture {
        let suites = [DEFAULT_CIPHERSUITE_ID, REINIT_PQ_SUITE];
        let tiers = ReInitAutoUpgradeTiers {
            direct_messages: true,
            multi_member_groups: false,
        };
        ReInitFixture::open(&suites, &suites, tiers, false, false, v3, b"bob").await
    }

    /// [`settle_upgrade`] of an [`upgradable_direct_message`] whose accounts
    /// carry only `0x8009`.
    async fn settled_direct_message() -> (ReInitFixture, cgka_traits::group::ReInitTombstone, u64) {
        settle_upgrade(upgradable_direct_message(V3Accounts::default()).await).await
    }

    /// An [`upgradable_direct_message`] upgraded through Phase 1 by the
    /// automatic steps: a request after the first delay, Bob's offer on his
    /// own, and the `ReInit` Commit after a second delay, settled on both
    /// devices before Alice's next pass. Returns the tombstone and the wall
    /// time Bob's offer arrived.
    async fn settle_upgrade(
        mut fixture: ReInitFixture,
    ) -> (ReInitFixture, cgka_traits::group::ReInitTombstone, u64) {
        let group_id = fixture.group_id.clone();

        // Every leaf advertises 0x0020: the request waits for its delay.
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        fixture.exchange().await;
        let schedule = fixture.alice.schedule(&group_id).expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::RequestOffers);
        assert_eq!(schedule.due_at, Timestamp(noticed + REINIT_DELAY_SECS));
        assert_eq!(schedule.request, None);
        assert_eq!(fixture.bob.schedule(&group_id), None, "Bob is no admin");

        let (to_bob, _) = fixture.exchange_at(noticed + REINIT_DELAY_SECS - 1).await;
        assert!(!to_bob.contains(&KIND_REINIT_KEY_PACKAGE_REQUEST));
        let (to_bob, _) = fixture.exchange_at(noticed + REINIT_DELAY_SECS).await;
        assert_eq!(to_bob, vec![KIND_REINIT_KEY_PACKAGE_REQUEST]);
        let request = fixture
            .alice
            .schedule(&group_id)
            .and_then(|schedule| schedule.request)
            .expect("the request is recorded");
        assert_eq!(
            request.sent_at,
            Some(Timestamp(noticed + REINIT_DELAY_SECS))
        );

        // Bob answers on his own; Alice records his offer and schedules the
        // Commit a new delay later.
        let answered = noticed + 2 * REINIT_DELAY_SECS;
        let (_, to_alice) = fixture.exchange_at(answered).await;
        assert_eq!(to_alice, vec![KIND_REINIT_KEY_PACKAGE_OFFER]);
        fixture.run_at(answered).await;
        let schedule = fixture.alice.schedule(&group_id).expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(schedule.due_at, Timestamp(answered + REINIT_DELAY_SECS));

        // The Commit goes out at its due time, and the engine's staged request
        // replaces the schedule.
        fixture.run_at(answered + REINIT_DELAY_SECS).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert!(maintenance.reinit_request.is_some());
        assert_eq!(maintenance.reinit_auto_upgrade, None);

        // Phase 1 settles on both; Alice, the primary creator, creates G_new on
        // her next pass and publishes Bob's Welcome.
        fixture.exchange().await;
        fixture.alice.settle(&group_id).await;
        fixture.bob.settle(&group_id).await;
        let tombstone = fixture
            .alice
            .runtime
            .group_record(&group_id)
            .unwrap()
            .reinitialized
            .expect("Alice's copy settled Reinitialized");
        (fixture, tombstone, answered)
    }

    /// The whole upgrade of a direct message with both devices configured for
    /// `0x0020`: a request after the first delay, Bob's offer on his own, the
    /// `ReInit` Commit after a second delay, and once it settles `G_new` with a
    /// Welcome for Bob.
    #[tokio::test]
    async fn an_admin_device_upgrades_a_ready_direct_message_after_its_delays() {
        let (mut fixture, tombstone, answered) = settled_direct_message().await;
        // The DM's founding Welcome, retried now that Bob has an inbox route.
        let bob_id = fixture.bob.runtime.session().self_id();
        let before = fixture.alice.welcomes_to(&bob_id);
        fixture.run_at(answered + REINIT_DELAY_SECS + 1).await;
        assert_eq!(
            fixture.alice.welcomes_to(&bob_id),
            before + 1,
            "Phase 2 publishes Bob's G_new Welcome"
        );
        assert!(
            fixture
                .alice
                .runtime
                .session()
                .reinit_phase2_owed_group_ids()
                .unwrap()
                .is_empty()
        );

        // Bob joins G_new from that Welcome, on 0x0020.
        let welcome = fixture
            .alice
            .adapter
            .publishes()
            .into_iter()
            .rev()
            .find_map(|p| {
                matches!(
                    &p.message.envelope,
                    TransportEnvelope::Welcome { recipient } if *recipient == bob_id
                )
                .then_some(p.message)
            });
        let joined = fixture
            .bob
            .join(welcome.expect("Bob's G_new Welcome"))
            .await;
        assert_eq!(joined, tombstone.new_group_id);
        for device in [&fixture.alice, &fixture.bob] {
            assert_eq!(
                device
                    .runtime
                    .session()
                    .group_ciphersuite_id(&tombstone.new_group_id)
                    .unwrap(),
                REINIT_PQ_SUITE
            );
        }
    }

    /// The account proofs `group_id` requires on Alice's device, of `0x8009`
    /// and `0x8011`.
    fn required_account_proofs(fixture: &ReInitFixture, group_id: &GroupId) -> Vec<u16> {
        use cgka_traits::app_components::{
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            APP_COMPONENTS_COMPONENT_ID, decode_components_list,
        };
        let raw = fixture
            .alice
            .runtime
            .session()
            .app_component(group_id, APP_COMPONENTS_COMPONENT_ID)
            .unwrap()
            .expect("the group requires an app_components list");
        decode_components_list(&raw)
            .unwrap()
            .into_iter()
            .filter(|id| {
                [
                    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                ]
                .contains(id)
            })
            .collect()
    }

    /// mdk#4235: an upgrade to a post-quantum suite requires `{0x8011}` once
    /// every member carries it, even from a DM pinned to `{0x8009}` for push
    /// v1, which a post-quantum group cannot use. While a member has no
    /// `0x8011` to offer, the upgrade still goes ahead and keeps `{0x8009}`.
    #[tokio::test]
    async fn an_upgrade_requires_0x8011_once_every_member_carries_it() {
        use cgka_traits::app_components::{
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID as V2, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID as V3,
        };
        for (bob, successor_requires) in [(true, V3), (false, V2)] {
            let fixture = upgradable_direct_message(V3Accounts { alice: true, bob }).await;
            assert_eq!(
                required_account_proofs(&fixture, &fixture.group_id),
                vec![V2],
                "the DM is pinned to 0x8009"
            );
            let (mut fixture, tombstone, answered) = settle_upgrade(fixture).await;
            fixture.run_at(answered + REINIT_DELAY_SECS + 1).await;
            assert_eq!(
                required_account_proofs(&fixture, &tombstone.new_group_id),
                vec![successor_requires],
                "Bob carries 0x8011: {bob}"
            );
        }
    }

    /// Maintenance does not take owed Phase 2s while paused, and the Phase 2
    /// stays owed for resume.
    #[tokio::test]
    async fn a_host_takes_no_owed_phase2_while_maintenance_is_paused() {
        let (mut fixture, _, _) = settled_direct_message().await;
        let group_id = fixture.group_id.clone();
        let runtime = &mut fixture.alice.runtime;
        runtime.pause_maintenance();
        assert!(runtime.take_owed_reinit_phase2().is_empty());
        runtime.resume_maintenance();
        assert_eq!(runtime.take_owed_reinit_phase2(), vec![group_id]);
    }

    /// A host that takes an owed Phase 2 has it alone, until it reports that
    /// the Phase 2 failed.
    #[tokio::test]
    async fn a_phase2_a_host_reports_failed_is_owed_again() {
        let (mut fixture, _, _) = settled_direct_message().await;
        let group_id = fixture.group_id.clone();
        let runtime = &mut fixture.alice.runtime;
        assert_eq!(
            runtime.take_owed_reinit_phase2(),
            std::slice::from_ref(&group_id)
        );
        assert!(runtime.take_owed_reinit_phase2().is_empty());
        runtime.reinit_phase2_failed("ratchet_tree_blob_upload_failed");
        assert_eq!(runtime.take_owed_reinit_phase2(), [group_id]);
    }

    const BOTH_SUITES: [u16; 2] = [DEFAULT_CIPHERSUITE_ID, REINIT_PQ_SUITE];

    /// Two admins that both upgrade a group commit their `ReInit`s at the
    /// same epoch, before either sees the other's. Convergence keeps one;
    /// only its committer completes Phase 2, and the other admin joins that
    /// one successor from its Welcome.
    #[tokio::test]
    async fn co_admins_committing_at_once_settle_on_one_successor() {
        let fixture = ReInitFixture::direct_message_with_admins(
            &BOTH_SUITES,
            &BOTH_SUITES,
            ReInitAutoUpgradeTiers::all(),
            true,
            false,
        )
        .await;
        co_admins_settle_on_one_successor(fixture).await;
    }

    /// Drive a group whose two devices are both admins through their
    /// simultaneous `ReInit`s to the one successor both join, and return
    /// it with the fixture.
    async fn co_admins_settle_on_one_successor(
        mut fixture: ReInitFixture,
    ) -> (ReInitFixture, GroupId) {
        let group_id = fixture.group_id.clone();
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        fixture.exchange().await;
        let (to_bob, to_alice) = fixture.exchange_at(noticed + REINIT_DELAY_SECS).await;
        assert_eq!(to_bob, vec![KIND_REINIT_KEY_PACKAGE_REQUEST]);
        assert_eq!(to_alice, vec![KIND_REINIT_KEY_PACKAGE_REQUEST]);
        let answered = noticed + 2 * REINIT_DELAY_SECS;
        let (to_bob, to_alice) = fixture.exchange_at(answered).await;
        assert_eq!(to_bob, vec![KIND_REINIT_KEY_PACKAGE_OFFER]);
        assert_eq!(to_alice, vec![KIND_REINIT_KEY_PACKAGE_OFFER]);
        fixture.run_at(answered).await;

        // Both Commit before either delivers: two staged ReInits at one epoch.
        fixture.run_at(answered + REINIT_DELAY_SECS).await;
        for device in [&fixture.alice, &fixture.bob] {
            let maintenance = device.maintenance(&group_id);
            assert!(
                maintenance.reinit_request.is_some(),
                "both admins committed"
            );
        }
        fixture.exchange().await;
        fixture.alice.settle(&group_id).await;
        fixture.bob.settle(&group_id).await;
        let tombstones = [&fixture.alice, &fixture.bob].map(|device| {
            device
                .runtime
                .group_record(&group_id)
                .unwrap()
                .reinitialized
                .expect("settled Reinitialized")
        });
        assert_eq!(tombstones[0].new_group_id, tombstones[1].new_group_id);
        assert_eq!(tombstones[0].primary_creator, tombstones[1].primary_creator);

        // Only the winner owes Phase 2; the other admin joins its successor.
        let alice_id = fixture.alice.runtime.session().self_id();
        let bob_id = fixture.bob.runtime.session().self_id();
        // By leaf, not account: both devices may hold one account.
        let alice_won = tombstones[0].local_was_committer_leaf;
        assert_ne!(alice_won, tombstones[1].local_was_committer_leaf);
        let (before_to_bob, before_to_alice) = (
            fixture.alice.welcomes_to(&bob_id),
            fixture.bob.welcomes_to(&alice_id),
        );
        fixture.run_at(answered + REINIT_DELAY_SECS + 1).await;
        let (winner, loser, loser_id, before) = if alice_won {
            assert_eq!(fixture.bob.welcomes_to(&alice_id), before_to_alice);
            (&fixture.alice, &mut fixture.bob, bob_id, before_to_bob)
        } else {
            assert_eq!(fixture.alice.welcomes_to(&bob_id), before_to_bob);
            (&fixture.bob, &mut fixture.alice, alice_id, before_to_alice)
        };
        assert_eq!(winner.welcomes_to(&loser_id), before + 1);
        let welcome = winner.adapter.publishes().into_iter().rev().find_map(|p| {
            matches!(
                &p.message.envelope,
                TransportEnvelope::Welcome { recipient } if *recipient == loser_id
            )
            .then_some(p.message)
        });
        let joined = loser.join(welcome.expect("the G_new Welcome")).await;
        assert_eq!(joined, tombstones[0].new_group_id);
        (fixture, joined)
    }

    /// A chat holding only one account's devices (notes to self)
    /// upgrades like any other. Both devices are admins through their
    /// account, so each asks the other for an offer and both commit at one
    /// epoch; convergence keeps one `ReInit`, and the other device joins its
    /// successor from the Welcome addressed to their own account.
    #[tokio::test]
    async fn a_note_to_self_across_one_accounts_devices_upgrades() {
        let fixture =
            ReInitFixture::note_to_self(&BOTH_SUITES, ReInitAutoUpgradeTiers::all()).await;
        let (fixture, successor) = co_admins_settle_on_one_successor(fixture).await;
        for device in [&fixture.alice, &fixture.bob] {
            assert_eq!(
                device
                    .runtime
                    .session()
                    .group_ciphersuite_id(&successor)
                    .unwrap(),
                REINIT_PQ_SUITE
            );
        }
    }

    /// A note to self on one device, made before the post-quantum gate was
    /// on, upgrades once its leaf refreshes. With no other leaf to offer,
    /// the device commits the `ReInit` a delay after it notices, with no
    /// request, and creates the successor alone.
    #[tokio::test]
    async fn a_note_to_self_on_one_device_upgrades_without_a_request() {
        let (_dir, mut device, group_id) = solo_group(Vec::new()).await;
        device.refresh_leaf(&group_id).await;
        let noticed = REINIT_START + 2 * REINIT_DELAY_SECS;
        device.recheck_at(noticed).await;
        let schedule = device.reinit.schedule(&group_id).expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(schedule.request, None);
        assert_eq!(schedule.due_at, Timestamp(noticed + REINIT_DELAY_SECS));

        device.run_at(noticed + REINIT_DELAY_SECS).await;
        let maintenance = device.reinit.maintenance(&group_id);
        assert!(
            maintenance.reinit_request.is_some(),
            "the ReInit is committed"
        );
        assert!(
            device
                .reinit
                .take_new()
                .iter()
                .all(|message| !matches!(message.envelope, TransportEnvelope::Welcome { .. })),
            "and nothing but the Commit went out"
        );
        device.reinit.settle(&group_id).await;
        let tombstone = device
            .reinit
            .runtime
            .group_record(&group_id)
            .unwrap()
            .reinitialized
            .expect("settled Reinitialized");
        device.run_at(noticed + REINIT_DELAY_SECS + 1).await;
        let session = device.reinit.runtime.session();
        assert!(session.reinit_phase2_owed_group_ids().unwrap().is_empty());
        assert_eq!(
            session
                .group_ciphersuite_id(&tombstone.new_group_id)
                .unwrap(),
            REINIT_PQ_SUITE
        );
    }

    /// The account's device group (`0x800e`) holds one account too, but is
    /// never upgraded: the engine refuses its `ReInit`, so no tier may
    /// schedule one, however ready its leaves.
    #[tokio::test]
    async fn the_device_group_is_never_scheduled() {
        use cgka_traits::app_components::{
            DEVICE_ROSTER_COMPONENT_ID, DeviceRosterV1, encode_device_roster_v1,
        };
        let roster = AppComponentData {
            component_id: DEVICE_ROSTER_COMPONENT_ID,
            data: encode_device_roster_v1(&DeviceRosterV1::default()).unwrap(),
        };
        let (_dir, mut device, group_id) = solo_group(vec![roster]).await;
        assert!(
            device
                .reinit
                .runtime
                .group_record(&group_id)
                .unwrap()
                .required_capabilities
                .app_components
                .contains(DEVICE_ROSTER_COMPONENT_ID),
            "a device group"
        );
        device.refresh_leaf(&group_id).await;
        device
            .recheck_at(REINIT_START + 2 * REINIT_DELAY_SECS)
            .await;
        device.run_at(REINIT_START + 10 * REINIT_DELAY_SECS).await;
        assert_eq!(device.reinit.schedule(&group_id), None);
        assert_eq!(
            device
                .reinit
                .runtime
                .session()
                .group_maintenance(&group_id)
                .unwrap()
                .and_then(|state| state.reinit_request),
            None
        );
    }

    /// One device of Alice's, alone in a group it created.
    struct SoloDevice {
        reinit: ReInitDevice,
        wall: Arc<TestWallClock>,
        monotonic: Arc<TestMonotonicClock>,
    }

    impl SoloDevice {
        async fn recheck_at(&mut self, wall: u64) {
            let elapsed = self.monotonic.elapsed() + Duration::from_secs(10 * 60);
            self.monotonic
                .set_millis(u64::try_from(elapsed.as_millis()).unwrap());
            self.run_at(wall).await;
        }

        async fn run_at(&mut self, wall: u64) {
            self.wall.set(wall);
            self.reinit.runtime.run_due_maintenance().await.unwrap();
        }

        /// Refresh this device's leaf in `group_id` to advertise the
        /// post-quantum gate: maintenance queues the self-update, which
        /// goes out after its jitter.
        async fn refresh_leaf(&mut self, group_id: &GroupId) {
            let before = self.reinit.runtime.session().epoch(group_id).unwrap();
            self.recheck_at(REINIT_START).await;
            self.run_at(REINIT_START + REINIT_DELAY_SECS).await;
            let after = self.reinit.runtime.session().epoch(group_id).unwrap();
            assert_eq!(after.0, before.0 + 1, "the leaf refreshed");
            assert_eq!(self.reinit.schedule(group_id), None);
        }
    }

    /// Alice alone in a group with `app_components`, on a device configured
    /// for [`BOTH_SUITES`] with every tier on that, like every MDK device,
    /// supports the device roster.
    async fn solo_group(
        app_components: Vec<AppComponentData>,
    ) -> (tempfile::TempDir, SoloDevice, GroupId) {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("automatic reinit upgrade");
        let convergence = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
            0,
            unix_now() * 1_000,
        ));
        // Made while the post-quantum gate was off: a leaf with neither
        // `0x0020` nor `0x8010`.
        let config = |suites: &[u16], reinit: bool| {
            let mut components = default_group_components();
            components.insert(cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID);
            if reinit {
                components.insert(cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID);
            }
            reinit_config(
                dir.path().join("alice.sqlite"),
                &key,
                b"alice",
                suites,
                convergence.clone(),
                false,
                false,
            )
            .supported_app_components(components)
        };
        let mut session =
            AccountDeviceSession::open(config(&[DEFAULT_CIPHERSUITE_ID], false)).unwrap();
        let created = session
            .create_group(CreateGroupRequest {
                name: "notes".into(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components,
                initial_admins: Vec::new(),
            })
            .await
            .unwrap();
        for work in created.effects.publish {
            if let PublishWork::GroupCreated { pending, .. } = work {
                session.confirm_published(pending).await.unwrap();
            }
        }
        drop(session);
        // The gate turns on.
        let session = AccountDeviceSession::open(config(&BOTH_SUITES, true)).unwrap();
        let group_id = created.group_id;
        let wall = Arc::new(TestWallClock::new(REINIT_START));
        let monotonic = Arc::new(TestMonotonicClock::default());
        let peers = vec![session.self_id()];
        let reinit = ReInitDevice::open(
            session,
            convergence,
            &group_id,
            wall.clone(),
            monotonic.clone(),
            ReInitAutoUpgradeTiers::all(),
            &peers,
        );
        (
            dir,
            SoloDevice {
                reinit,
                wall,
                monotonic,
            },
            group_id,
        )
    }

    /// Run Alice's and Bob's passes well past every delay and assert Alice
    /// neither scheduled nor sent an upgrade.
    async fn assert_no_upgrade(fixture: &mut ReInitFixture) {
        let group_id = fixture.group_id.clone();
        fixture.recheck_at(REINIT_START + REINIT_DELAY_SECS).await;
        fixture.exchange().await;
        assert_eq!(fixture.alice.schedule(&group_id), None);
        let (to_bob, _) = fixture
            .exchange_at(REINIT_START + 10 * REINIT_DELAY_SECS)
            .await;
        assert!(!to_bob.contains(&KIND_REINIT_KEY_PACKAGE_REQUEST));
        assert_eq!(fixture.alice.schedule(&group_id), None);
    }

    /// The #3973 gate: a device configured only for the default suite has
    /// no upgrade target, whatever its tiers and its peers' leaves.
    #[tokio::test]
    async fn a_device_on_the_default_suite_list_never_upgrades() {
        let mut fixture = ReInitFixture::direct_message(
            &[DEFAULT_CIPHERSUITE_ID],
            &BOTH_SUITES,
            ReInitAutoUpgradeTiers::all(),
        )
        .await;
        assert_no_upgrade(&mut fixture).await;
    }

    /// A member whose leaf does not advertise the target holds the group
    /// back.
    #[tokio::test]
    async fn a_member_without_the_target_suite_holds_the_group_back() {
        let mut fixture = ReInitFixture::direct_message(
            &BOTH_SUITES,
            &[DEFAULT_CIPHERSUITE_ID],
            ReInitAutoUpgradeTiers::all(),
        )
        .await;
        assert_no_upgrade(&mut fixture).await;
    }

    /// Each tier turns on alone: with only the multi-member tier on, a DM
    /// waits, and it is scheduled on the next recheck once its tier is on.
    #[tokio::test]
    async fn a_direct_message_waits_for_its_own_tier() {
        let mut fixture = ReInitFixture::direct_message(
            &BOTH_SUITES,
            &BOTH_SUITES,
            ReInitAutoUpgradeTiers {
                direct_messages: false,
                multi_member_groups: true,
            },
        )
        .await;
        assert_no_upgrade(&mut fixture).await;

        let group_id = fixture.group_id.clone();
        fixture
            .alice
            .runtime
            .set_reinit_auto_upgrade_tiers(ReInitAutoUpgradeTiers {
                direct_messages: true,
                multi_member_groups: false,
            });
        let noticed = REINIT_START + 20 * REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        let schedule = fixture.alice.schedule(&group_id).expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::RequestOffers);
        assert_eq!(schedule.due_at, Timestamp(noticed + REINIT_DELAY_SECS));
    }

    /// A host's post-quantum hold (mdk#4236) keeps a ready direct message on
    /// its suite, and the next recheck after the hold lifts schedules it.
    #[tokio::test]
    async fn a_post_quantum_hold_keeps_a_ready_group_until_it_lifts() {
        let mut fixture = upgradable_direct_message(V3Accounts::default()).await;
        fixture
            .alice
            .runtime
            .set_post_quantum_upgrade_hold(Some("push_v2_server_kem_missing"));
        assert_no_upgrade(&mut fixture).await;

        let group_id = fixture.group_id.clone();
        fixture.alice.runtime.set_post_quantum_upgrade_hold(None);
        let noticed = REINIT_START + 20 * REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        let schedule = fixture.alice.schedule(&group_id).expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::RequestOffers);
        assert_eq!(schedule.target_ciphersuite, REINIT_PQ_SUITE);
    }

    /// A held member (mdk#4236) leaves another admin's request toward a
    /// post-quantum suite unanswered, so the group cannot be upgraded under
    /// it; once the hold lifts, the admin's next request is answered.
    #[tokio::test]
    async fn a_held_member_does_not_offer_until_its_hold_lifts() {
        let mut fixture = upgradable_direct_message(V3Accounts::default()).await;
        fixture
            .bob
            .runtime
            .set_post_quantum_upgrade_hold(Some("push_v2_server_kem_missing"));
        let group_id = fixture.group_id.clone();
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        fixture.exchange().await;
        let (to_bob, _) = fixture.exchange_at(noticed + REINIT_DELAY_SECS).await;
        assert_eq!(to_bob, vec![KIND_REINIT_KEY_PACKAGE_REQUEST]);
        let (_, to_alice) = fixture.exchange_at(noticed + 2 * REINIT_DELAY_SECS).await;
        assert!(to_alice.is_empty(), "held Bob sends no offer");
        let schedule = fixture.alice.schedule(&group_id).expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::RequestOffers);

        // Lifted: Alice asks again a day on, and Bob answers.
        fixture.bob.runtime.set_post_quantum_upgrade_hold(None);
        // `REINIT_OFFER_REREQUEST_SECS`, a day while the epoch holds.
        let reasked = noticed + REINIT_DELAY_SECS + 24 * 60 * 60;
        let (to_bob, _) = fixture.exchange_at(reasked).await;
        assert_eq!(to_bob, vec![KIND_REINIT_KEY_PACKAGE_REQUEST]);
        let (_, to_alice) = fixture.exchange_at(reasked + 60).await;
        assert_eq!(to_alice, vec![KIND_REINIT_KEY_PACKAGE_OFFER]);
    }

    /// Bob answers one request once. When his offer never arrives, only a new
    /// request, a day later, gets Alice another.
    #[tokio::test]
    async fn a_lost_offer_is_asked_for_again_a_day_later() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        fixture.exchange().await;
        let requested = noticed + REINIT_DELAY_SECS;
        let (to_bob, _) = fixture.exchange_at(requested).await;
        assert_eq!(to_bob, [KIND_REINIT_KEY_PACKAGE_REQUEST]);
        fixture.run_at(requested + 60).await;
        assert_eq!(fixture.bob.take_new().len(), 1, "Bob's offer, lost");

        fixture.alice.runtime = fixture.alice.runtime.with_maintenance_sources(
            fixture.wall.clone(),
            fixture.monotonic.clone(),
            Arc::new(ReInitFixedRandom(REINIT_DELAY_SECS * 1_000 - 1)),
        );
        let asked_again = requested + 24 * 60 * 60;
        let (to_bob, _) = fixture.exchange_at(asked_again - 1).await;
        assert!(to_bob.is_empty(), "{to_bob:?}");
        let (to_bob, _) = fixture.exchange_at(asked_again).await;
        assert_eq!(to_bob, [KIND_REINIT_KEY_PACKAGE_REQUEST]);
        let (_, to_alice) = fixture.exchange_at(asked_again + 60).await;
        assert_eq!(to_alice, [KIND_REINIT_KEY_PACKAGE_OFFER]);
    }

    /// A pass that stopped after recording its request may have sent it, so
    /// the next one repeats that id and Bob answers at most once.
    #[tokio::test]
    async fn a_request_that_may_have_gone_out_is_repeated_under_its_id() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let group_id = fixture.group_id.clone();
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        let recorded = cgka_traits::ReInitAutoUpgradeRequest {
            request_id: "ab".repeat(32),
            epoch: fixture.alice.runtime.session().epoch(&group_id).unwrap(),
            sent_at: None,
        };
        let mut state = fixture.alice.maintenance(&group_id);
        state.reinit_auto_upgrade.as_mut().unwrap().request = Some(recorded.clone());
        let session = fixture.alice.runtime.session();
        session.put_group_maintenance(&state).unwrap();

        let due = noticed + REINIT_DELAY_SECS;
        fixture.run_at(due).await;
        let sent = fixture.alice.schedule(&group_id).unwrap().request;
        assert_eq!(
            sent,
            Some(cgka_traits::ReInitAutoUpgradeRequest {
                sent_at: Some(Timestamp(due)),
                ..recorded
            })
        );
    }

    /// Many groups can come due together. Each pass sends one step, so they
    /// do not all reach the relays at once.
    #[tokio::test]
    async fn groups_due_together_take_one_pass_each() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let session = fixture.alice.runtime.session_mut();
        let created = session
            .create_group(group_request("notes", Vec::new()))
            .await
            .unwrap();
        for work in created.effects.publish {
            if let PublishWork::GroupCreated { pending, .. } = work {
                session.confirm_published(pending).await.unwrap();
            }
        }
        let groups = [fixture.group_id.clone(), created.group_id];
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        let due = noticed + REINIT_DELAY_SECS;
        let still_due = |fixture: &ReInitFixture| {
            groups
                .iter()
                .filter_map(|group_id| fixture.alice.schedule(group_id))
                .filter(|schedule| schedule.due_at == Timestamp(due))
                .count()
        };
        assert_eq!(still_due(&fixture), 2);
        fixture.run_at(due).await;
        assert_eq!(still_due(&fixture), 1);
        fixture.run_at(due).await;
        assert_eq!(still_due(&fixture), 0);
    }

    /// A group the user is disbanding, or one this device cannot follow any
    /// more, is not upgraded.
    #[tokio::test]
    async fn a_disbanding_or_unrecoverable_group_is_not_upgraded() {
        use cgka_traits::GroupStorage as _;

        let mut disbanding = ReInitFixture::ready_direct_message().await;
        let group_id = disbanding.group_id.clone();
        let session = disbanding.alice.runtime.session_mut();
        session.send(SendIntent::Disband { group_id }).await.unwrap();
        disbanding
            .recheck_at(REINIT_START + REINIT_DELAY_SECS)
            .await;
        assert_eq!(disbanding.alice.schedule(&disbanding.group_id), None);

        let mut unrecoverable = ReInitFixture::ready_direct_message().await;
        let group_id = unrecoverable.group_id.clone();
        let path = unrecoverable._dir.path().join("alice.sqlite");
        let storage = SqliteAccountStorage::open_encrypted(path, &unrecoverable.key).unwrap();
        let mut record = storage.get_group(&group_id).unwrap();
        record.unrecoverable = true;
        storage.put_group(&record).unwrap();
        unrecoverable
            .recheck_at(REINIT_START + REINIT_DELAY_SECS)
            .await;
        assert_eq!(unrecoverable.alice.schedule(&group_id), None);
    }

    /// The countdown is durable: a device restarted mid-countdown keeps its
    /// due time and sends the request then, not a new delay later.
    #[tokio::test]
    async fn a_restart_mid_countdown_keeps_the_due_time() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let group_id = fixture.group_id.clone();
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        let due = fixture.alice.schedule(&group_id).expect("scheduled").due_at;

        let mut fixture = fixture.restart_alice(false);
        fixture.recheck_at(due.0 - 1).await;
        assert_eq!(
            fixture
                .alice
                .schedule(&group_id)
                .map(|schedule| schedule.due_at),
            Some(due)
        );
        let (to_bob, _) = fixture.exchange().await;
        assert!(!to_bob.contains(&KIND_REINIT_KEY_PACKAGE_REQUEST));
        let (to_bob, _) = fixture.exchange_at(due.0).await;
        assert_eq!(to_bob, vec![KIND_REINIT_KEY_PACKAGE_REQUEST]);
    }

    /// A member who joins during the Commit countdown has no offer: the
    /// Commit does not go out, and Alice asks the grown group for offers
    /// again after a new delay. (A member leaving can only make the group
    /// ready; the engine's readiness owns that.)
    #[tokio::test]
    async fn a_member_joining_mid_countdown_sends_the_group_back_to_requesting_offers() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let group_id = fixture.group_id.clone();
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        fixture.run_at(noticed + REINIT_DELAY_SECS).await;
        fixture.exchange().await;
        let answered = noticed + 2 * REINIT_DELAY_SECS;
        let (_, to_alice) = fixture.exchange_at(answered).await;
        assert_eq!(to_alice, vec![KIND_REINIT_KEY_PACKAGE_OFFER]);
        fixture.run_at(answered).await;
        let commit_due = fixture.alice.schedule(&group_id).expect("scheduled");
        assert_eq!(commit_due.step, ReInitAutoUpgradeStep::Commit);

        let mut carol = AccountDeviceSession::open(reinit_config(
            fixture._dir.path().join("carol.sqlite"),
            &fixture.key,
            b"carol",
            &BOTH_SUITES,
            Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
                0,
                unix_now() * 1_000,
            )),
            false,
            false,
        ))
        .unwrap();
        fixture
            .alice
            .runtime
            .send(SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![carol.fresh_key_package().await.unwrap()],
                initial_admins: Vec::new(),
            })
            .await
            .unwrap();
        fixture.exchange().await;
        fixture.bob.settle(&group_id).await;

        fixture.run_at(commit_due.due_at.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert_eq!(maintenance.reinit_request, None, "no ReInit Commit");
        let schedule = maintenance.reinit_auto_upgrade.expect("still scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::RequestOffers);
        assert_eq!(schedule.request, None);
        assert_eq!(
            schedule.due_at,
            Timestamp(commit_due.due_at.0 + REINIT_DELAY_SECS)
        );
        let (to_bob, _) = fixture.exchange_at(schedule.due_at.0).await;
        assert_eq!(to_bob, vec![KIND_REINIT_KEY_PACKAGE_REQUEST]);
    }

    /// Drive a direct message, every leaf ready, to Alice's Commit
    /// countdown and return its schedule.
    async fn commit_countdown(fixture: &mut ReInitFixture) -> cgka_traits::ReInitAutoUpgrade {
        let group_id = fixture.group_id.clone();
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        fixture.run_at(noticed + REINIT_DELAY_SECS).await;
        fixture.exchange().await;
        let answered = noticed + 2 * REINIT_DELAY_SECS;
        fixture.run_at(answered).await;
        fixture.exchange().await;
        fixture.run_at(answered).await;
        let schedule = fixture.alice.schedule(&group_id).expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        schedule
    }

    /// A Commit every relay rejects is rolled back without an error. The
    /// group keeps a countdown, a new delay later, instead of waiting for the
    /// next component recheck (mdk#3976 2.3c-1 follow-up).
    #[tokio::test]
    async fn a_rolled_back_commit_keeps_its_countdown() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let group_id = fixture.group_id.clone();
        let commit_due = commit_countdown(&mut fixture).await.due_at;

        let relay = TransportEndpoint(REINIT_RELAY.into());
        let rejected = TransportEndpointFailureKind::TerminalRejected;
        fixture
            .alice
            .adapter
            .fail_endpoints_as(vec![relay], rejected);
        fixture.run_at(commit_due.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert_eq!(maintenance.reinit_request, None, "the Commit rolled back");
        let schedule = maintenance
            .reinit_auto_upgrade
            .expect("the countdown survives the rollback");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(schedule.due_at, Timestamp(commit_due.0 + REINIT_DELAY_SECS));

        fixture
            .alice
            .adapter
            .fail_endpoints_as(Vec::new(), rejected);
        fixture.run_at(schedule.due_at.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert!(maintenance.reinit_request.is_some(), "the retry committed");
        assert_eq!(maintenance.reinit_auto_upgrade, None);
    }

    /// mdk#4199: an automatic upgrade commits Phase 1 only when the Welcome
    /// its Phase 2 would send reaches every member: inline, or by
    /// ratchet-tree reference when a Blossom endpoint is configured and every
    /// offer takes `0xF2E1`. Until then the group stays classical with Phase 1
    /// uncommitted, the schedule records why, and a later retry commits once
    /// the cause is gone.
    #[tokio::test]
    async fn a_commit_waits_until_its_phase_2_can_reach_every_member() {
        use cgka_traits::ReInitPhase2Undeliverable as Undeliverable;
        for (bob_takes_trees_by_reference, tree_by_reference, reason) in [
            (false, true, Undeliverable::MemberCannotTakeTreeByReference),
            (true, false, Undeliverable::NoRatchetTreeEndpoint),
            (true, true, Undeliverable::ReferencedWelcomeTooLarge),
        ] {
            let mut fixture = ReInitFixture::direct_message_with_admins(
                &BOTH_SUITES,
                &BOTH_SUITES,
                ReInitAutoUpgradeTiers::all(),
                false,
                bob_takes_trees_by_reference,
            )
            .await;
            let group_id = fixture.group_id.clone();
            let commit_due = commit_countdown(&mut fixture).await.due_at;

            // Every Welcome is over Bob's inbox relay's limit.
            struct TestUploader {
                endpoints: Vec<String>,
            }
            #[async_trait::async_trait]
            impl cgka_traits::RatchetTreeBlobUploader for TestUploader {
                fn deployment_upload_endpoints(&self) -> Vec<String> {
                    self.endpoints.clone()
                }
                fn upload_endpoint_allowed(&self, _raw_endpoint: &str) -> bool {
                    true
                }
                async fn upload_blob(
                    &self,
                    server: &str,
                    _payload: &[u8],
                    blob_sha256: &[u8; 32],
                    _upload_secret_key: &[u8; 32],
                ) -> Result<
                    cgka_traits::RatchetTreeLocator,
                    cgka_traits::RatchetTreeBlobUploadError,
                > {
                    cgka_traits::RatchetTreeLocator::canonical_blossom_v1(server, blob_sha256)
                        .map_err(|_| cgka_traits::RatchetTreeBlobUploadError::new("invalid_url"))
                }
            }
            let relay = TransportEndpoint(REINIT_RELAY.into());
            fixture
                .alice
                .adapter
                .refuse_welcomes_as_too_large(vec![relay.clone()]);
            fixture.alice.runtime.set_ratchet_tree_uploader(
                tree_by_reference.then(|| {
                    Arc::new(TestUploader {
                        endpoints: vec!["https://blossom.example".to_owned()],
                    }) as Arc<dyn cgka_traits::RatchetTreeBlobUploader>
                }),
            );
            fixture.run_at(commit_due.0).await;
            let maintenance = fixture.alice.maintenance(&group_id);
            assert_eq!(maintenance.reinit_request, None, "{reason:?}: no Phase 1");
            assert_eq!(
                fixture
                    .alice
                    .runtime
                    .session()
                    .group_ciphersuite_id(&group_id)
                    .unwrap(),
                DEFAULT_CIPHERSUITE_ID
            );
            let schedule = maintenance
                .reinit_auto_upgrade
                .expect("the countdown is kept");
            assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
            assert_eq!(schedule.undeliverable, Some(reason));
            assert_eq!(schedule.due_at, Timestamp(commit_due.0 + REINIT_DELAY_SECS));

            if bob_takes_trees_by_reference {
                // A Blossom endpoint, and a relay limit the Welcome fits only
                // by reference.
                let measured = fixture
                    .alice
                    .runtime
                    .session()
                    .measure_reinit_phase2_before_commit(
                        &group_id,
                        REINIT_PQ_SUITE,
                        cgka_engine::ReInitAccountProofTransition::Preserve,
                        true,
                    )
                    .unwrap();
                let largest = |welcomes: &[cgka_traits::OutboundWelcome]| {
                    welcomes
                        .iter()
                        .map(|welcome| fixture.alice.runtime.sealed_welcome_len(welcome))
                        .max()
                        .unwrap()
                };
                let inline = largest(&measured.inline.welcomes);
                let referenced = largest(&measured.by_reference.expect("Bob takes references"));
                assert!(referenced < inline, "{referenced} < {inline}");
                fixture.alice.runtime.set_ratchet_tree_uploader(Some(Arc::new(
                    TestUploader {
                        endpoints: vec!["https://blossom.example".to_owned()],
                    },
                )));
                fixture
                    .alice
                    .adapter
                    .limit_welcomes_to((referenced + inline) / 2);
            } else {
                // Bob's relay raises its limit: the Welcome fits inline.
                fixture
                    .alice
                    .adapter
                    .refuse_welcomes_as_too_large(Vec::new());
            }
            fixture.run_at(schedule.due_at.0).await;
            let maintenance = fixture.alice.maintenance(&group_id);
            assert!(
                maintenance.reinit_request.is_some(),
                "{reason:?}: the retry commits"
            );
            assert_eq!(maintenance.reinit_auto_upgrade, None);
        }
    }

    /// mdk#5184: when an inline Phase 2 Welcome exceeds the 64 KiB threshold
    /// and by-reference delivery is unavailable, Phase 1 must NOT commit when
    /// the recipient's inbox relay only advertises a large frame limit
    /// (`max_event_bytes`) with no verified event-size limit admitting the
    /// payload; once a verified event-size limit admits it, the retry commits.
    #[tokio::test]
    async fn a_commit_refuses_inline_phase_2_over_threshold_without_explicit_relay_admission() {
        use cgka_traits::ReInitPhase2Undeliverable as Undeliverable;

        let mut fixture = ReInitFixture::direct_message_with_admins(
            &BOTH_SUITES,
            &BOTH_SUITES,
            ReInitAutoUpgradeTiers::all(),
            false,
            false,
        )
        .await;
        let group_id = fixture.group_id.clone();
        // Force the measured inline Phase 2 Welcome past the inline threshold
        // without changing ciphersuite sizes, exercising the >64 KiB gate.
        fixture
            .alice
            .runtime
            .set_ratchet_tree_inline_threshold_bytes(1_024);
        let commit_due = commit_countdown(&mut fixture).await.due_at;

        // No Blossom uploader and Bob lacks 0xF2E1. Bob's relay advertises a
        // large frame limit (`999_990`, like strfry's NIP-11 1 MB
        // `max_message_length`) that admits the payload, but has NO verified
        // event-size limit above the threshold (`verified_max_event_bytes: Some(512)`).
        let relay = TransportEndpoint(REINIT_RELAY.into());
        fixture
            .alice
            .adapter
            .refuse_welcomes_as_too_large(vec![relay]);
        fixture.alice.adapter.limit_welcomes_to(999_990);
        fixture.alice.adapter.limit_welcomes_verified_to(Some(512));

        fixture.run_at(commit_due.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert_eq!(
            maintenance.reinit_request, None,
            "Phase 1 must not retire G_old when only a frame limit admits >threshold inline Phase 2"
        );
        let schedule = maintenance
            .reinit_auto_upgrade
            .expect("the countdown is kept");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(
            schedule.undeliverable,
            Some(Undeliverable::MemberCannotTakeTreeByReference)
        );

        // Once the relay has an explicit verified limit (e.g. deployment 2 MiB
        // preset) that admits the inline Welcome, the retry commits Phase 1.
        fixture
            .alice
            .adapter
            .limit_welcomes_verified_to(Some(2 * 1024 * 1024));
        fixture.run_at(schedule.due_at.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert!(
            maintenance.reinit_request.is_some(),
            "Phase 1 commits once the relay has a verified limit admitting the inline Welcome"
        );
        assert_eq!(maintenance.reinit_auto_upgrade, None);
    }

    /// mdk#5184: Phase 1 preflight must recognize a usable group-only
    /// predecessor Blossom endpoint (`encrypted-media.v2`) even when no
    /// deployment-wide Blossom endpoints are configured, so an unverified
    /// frame-only relay limit does not block Phase 1 when all members support
    /// ratchet-tree references.
    #[tokio::test]
    async fn a_commit_uses_group_only_predecessor_endpoint_when_frame_limit_is_unverified() {
        use cgka_traits::app_components::{
            AppComponentData, EncryptedMediaPolicyV2, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            encode_encrypted_media_policy_v2,
        };

        struct GroupOnlyUploader;
        #[async_trait::async_trait]
        impl cgka_traits::RatchetTreeBlobUploader for GroupOnlyUploader {
            fn deployment_upload_endpoints(&self) -> Vec<String> {
                Vec::new()
            }
            fn upload_endpoint_allowed(&self, _raw_endpoint: &str) -> bool {
                true
            }
            async fn upload_blob(
                &self,
                server: &str,
                _payload: &[u8],
                blob_sha256: &[u8; 32],
                _upload_secret_key: &[u8; 32],
            ) -> Result<cgka_traits::RatchetTreeLocator, cgka_traits::RatchetTreeBlobUploadError>
            {
                cgka_traits::RatchetTreeLocator::canonical_blossom_v1(server, blob_sha256)
                    .map_err(|_| cgka_traits::RatchetTreeBlobUploadError::new("invalid_url"))
            }
        }

        let mut fixture = ReInitFixture::direct_message_with_admins(
            &BOTH_SUITES,
            &BOTH_SUITES,
            ReInitAutoUpgradeTiers::all(),
            false,
            true,
        )
        .await;
        let group_id = fixture.group_id.clone();

        // Install a group-only Blossom policy endpoint on G_old (and no
        // deployment-level upload endpoints on the uploader).
        let media = encode_encrypted_media_policy_v2(
            &EncryptedMediaPolicyV2::blossom_default(vec![
                "https://group-blossom.example".to_owned(),
            ])
            .unwrap(),
        )
        .unwrap();
        let _ = fixture
            .alice
            .runtime
            .send(cgka_traits::SendIntent::UpdateAppComponents {
                group_id: group_id.clone(),
                updates: vec![AppComponentData {
                    component_id: GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                    data: media,
                }],
            })
            .await
            .unwrap();
        fixture.exchange().await;
        fixture.alice.settle(&group_id).await;
        fixture.bob.settle(&group_id).await;

        fixture
            .alice
            .runtime
            .set_ratchet_tree_uploader(Some(Arc::new(GroupOnlyUploader)));
        assert!(
            !fixture
                .alice
                .runtime
                .has_deployment_ratchet_tree_upload_endpoints()
        );
        assert!(
            !fixture
                .alice
                .runtime
                .ratchet_tree_upload_endpoints(Some(&group_id))
                .is_empty()
        );

        fixture
            .alice
            .runtime
            .set_ratchet_tree_inline_threshold_bytes(1_024);
        // Drive to the Commit countdown; settle Alice if Bob's post-update
        // maintenance rotated his leaf before answering the offer request.
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        fixture.run_at(noticed + REINIT_DELAY_SECS).await;
        fixture.exchange().await;
        fixture.alice.settle(&group_id).await;
        let answered = noticed + 2 * REINIT_DELAY_SECS;
        fixture.run_at(answered).await;
        fixture.exchange().await;
        fixture.run_at(answered).await;
        let schedule = fixture.alice.schedule(&group_id).expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        let commit_due = schedule.due_at;

        // First: Bob's sole inbox relay requires auth (`welcome_ineligible`)
        // and its byte limit rejects inline while fitting the referenced
        // Welcome. Phase 1 must stay on hold because Phase 2 delivers Welcomes
        // anonymously and no eligible inbox relay exists.
        let measured = fixture
            .alice
            .runtime
            .session()
            .measure_reinit_phase2_before_commit(
                &group_id,
                REINIT_PQ_SUITE,
                cgka_engine::ReInitAccountProofTransition::Preserve,
                true,
            )
            .unwrap();
        let largest = |welcomes: &[cgka_traits::OutboundWelcome]| {
            welcomes
                .iter()
                .map(|welcome| fixture.alice.runtime.sealed_welcome_len(welcome))
                .max()
                .unwrap()
        };
        let inline_len = largest(&measured.inline.welcomes);
        let referenced_len = largest(&measured.by_reference.expect("Bob takes references"));
        assert!(referenced_len < inline_len, "{referenced_len} < {inline_len}");

        let relay = TransportEndpoint(REINIT_RELAY.into());
        fixture
            .alice
            .adapter
            .refuse_welcomes_as_too_large(vec![relay.clone()]);
        fixture
            .alice
            .adapter
            .limit_welcomes_to((referenced_len + inline_len) / 2);
        fixture
            .alice
            .adapter
            .mark_welcome_ineligible(vec![relay]);

        fixture.run_at(commit_due.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert_eq!(
            maintenance.reinit_request, None,
            "Phase 1 must stay on hold when a member's only inbox relay requires auth"
        );
        let schedule = maintenance
            .reinit_auto_upgrade
            .expect("the countdown is kept");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(
            schedule.undeliverable, None,
            "auth-only hold must not be misreported as ReferencedWelcomeTooLarge"
        );

        // Once the relay allows anonymous Welcome delivery and has only a large
        // unverified frame limit (no verified event-size limit above threshold),
        // inline is NOT admitted, but Phase 2 can use the group-only
        // predecessor endpoint, so the retry commits Phase 1 cleanly.
        fixture.alice.adapter.mark_welcome_ineligible(Vec::new());
        fixture.alice.adapter.limit_welcomes_to(999_990);
        fixture.alice.adapter.limit_welcomes_verified_to(Some(512));

        fixture.run_at(schedule.due_at.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert!(
            maintenance.reinit_request.is_some(),
            "Phase 1 must commit when a group-only predecessor Blossom endpoint can deliver Phase 2 by reference"
        );
        assert_eq!(maintenance.reinit_auto_upgrade, None);
    }

    /// mdk#5184: when Phase 2 needs references and a member's inbox route is
    /// missing from this device's cache, Phase 1 preflight holds the commit
    /// AND asks the host to discover the missing route via
    /// `plan_welcome_route_lookups`, then commits on retry once the host
    /// installs the route and finishes the lookup.
    #[tokio::test]
    async fn a_commit_discovers_missing_inbox_route_before_retrying_referenced_phase_2() {
        struct DeploymentUploader;
        #[async_trait::async_trait]
        impl cgka_traits::RatchetTreeBlobUploader for DeploymentUploader {
            fn deployment_upload_endpoints(&self) -> Vec<String> {
                vec!["https://blossom.example".to_owned()]
            }
            fn upload_endpoint_allowed(&self, _raw_endpoint: &str) -> bool {
                true
            }
            async fn upload_blob(
                &self,
                server: &str,
                _payload: &[u8],
                blob_sha256: &[u8; 32],
                _upload_secret_key: &[u8; 32],
            ) -> Result<cgka_traits::RatchetTreeLocator, cgka_traits::RatchetTreeBlobUploadError>
            {
                cgka_traits::RatchetTreeLocator::canonical_blossom_v1(server, blob_sha256)
                    .map_err(|_| cgka_traits::RatchetTreeBlobUploadError::new("invalid_url"))
            }
        }

        let mut fixture = ReInitFixture::direct_message_with_admins(
            &BOTH_SUITES,
            &BOTH_SUITES,
            ReInitAutoUpgradeTiers::all(),
            false,
            true,
        )
        .await;
        let group_id = fixture.group_id.clone();
        let alice_id = fixture.alice.runtime.session().self_id();
        let bob_id = fixture.bob.runtime.session().self_id();
        let relay = TransportEndpoint(REINIT_RELAY.into());

        fixture
            .alice
            .runtime
            .set_ratchet_tree_uploader(Some(Arc::new(DeploymentUploader)));
        fixture
            .alice
            .runtime
            .set_ratchet_tree_inline_threshold_bytes(1_024);
        let commit_due = commit_countdown(&mut fixture).await.due_at;

        // Drop Bob's cached inbox route before preflight runs.
        fixture.alice.routing.update(|_| {
            StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                )
                .with_inbox_route(alice_id.clone(), vec![relay.clone()])
        });

        fixture.run_at(commit_due.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert_eq!(
            maintenance.reinit_request, None,
            "Phase 1 must hold while Bob's inbox route is missing from cache"
        );
        let schedule = maintenance
            .reinit_auto_upgrade
            .expect("the countdown is kept");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(
            schedule.undeliverable, None,
            "missing-route hold must not be misreported as ReferencedWelcomeTooLarge"
        );

        // The host's normal lookup planner must surface Bob even though no owed
        // Welcome exists yet.
        let plan = fixture
            .alice
            .runtime
            .plan_welcome_route_lookups(4, &[])
            .unwrap();
        assert_eq!(plan.start, vec![bob_id.clone()]);
        assert!(plan.stop.is_empty());

        // Host discovers Bob's inbox relay, installs it, and reports completion.
        fixture.alice.routing.update(|_| {
            StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                )
                .with_inbox_route(alice_id, vec![relay.clone()])
                .with_inbox_route(bob_id.clone(), vec![relay])
        });
        fixture
            .alice
            .runtime
            .finish_welcome_route_lookup(&bob_id, marmot_session::WelcomeRouteLookup::Routed);

        // The next retry commits Phase 1 cleanly and leaves no pending lookups.
        fixture.run_at(schedule.due_at.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert!(
            maintenance.reinit_request.is_some(),
            "Phase 1 must commit on retry after Bob's inbox route is discovered"
        );
        assert_eq!(maintenance.reinit_auto_upgrade, None);
        assert_eq!(
            fixture
                .alice
                .runtime
                .plan_welcome_route_lookups(4, &[])
                .unwrap(),
            marmot_session::WelcomeRouteLookupPlan::default()
        );
    }

    /// mdk#5184: when references are unavailable and an inline Phase 2 Welcome
    /// exceeds the 64 KiB threshold, a missing cached member inbox route holds
    /// Phase 1, asks the host to discover the route via
    /// `plan_welcome_route_lookups`, and commits on retry once the discovered
    /// relay has a verified limit admitting the inline Welcome.
    #[tokio::test]
    async fn a_commit_discovers_missing_inbox_route_before_retrying_inline_phase_2() {
        let mut fixture = ReInitFixture::direct_message_with_admins(
            &BOTH_SUITES,
            &BOTH_SUITES,
            ReInitAutoUpgradeTiers::all(),
            false,
            false,
        )
        .await;
        let group_id = fixture.group_id.clone();
        let alice_id = fixture.alice.runtime.session().self_id();
        let bob_id = fixture.bob.runtime.session().self_id();
        let relay = TransportEndpoint(REINIT_RELAY.into());

        fixture
            .alice
            .runtime
            .set_ratchet_tree_inline_threshold_bytes(1_024);
        let commit_due = commit_countdown(&mut fixture).await.due_at;

        // Drop Bob's cached inbox route before preflight runs.
        fixture.alice.routing.update(|_| {
            StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                )
                .with_inbox_route(alice_id.clone(), vec![relay.clone()])
        });

        fixture.run_at(commit_due.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert_eq!(
            maintenance.reinit_request, None,
            "Phase 1 must hold while Bob's inbox route is missing from cache"
        );
        let schedule = maintenance
            .reinit_auto_upgrade
            .expect("the countdown is kept");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(
            schedule.undeliverable, None,
            "missing-route hold must not be persisted as a capability/size error"
        );

        let plan = fixture
            .alice
            .runtime
            .plan_welcome_route_lookups(4, &[])
            .unwrap();
        assert_eq!(plan.start, vec![bob_id.clone()]);
        assert!(plan.stop.is_empty());

        // Host discovers Bob's inbox relay (with a verified 2 MiB limit),
        // installs it, and reports completion.
        fixture.alice.routing.update(|_| {
            StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                )
                .with_inbox_route(alice_id, vec![relay.clone()])
                .with_inbox_route(bob_id.clone(), vec![relay.clone()])
        });
        fixture
            .alice
            .adapter
            .refuse_welcomes_as_too_large(vec![relay]);
        fixture.alice.adapter.limit_welcomes_to(2 * 1024 * 1024);
        fixture
            .alice
            .adapter
            .limit_welcomes_verified_to(Some(2 * 1024 * 1024));
        fixture
            .alice
            .runtime
            .finish_welcome_route_lookup(&bob_id, marmot_session::WelcomeRouteLookup::Routed);

        // The retry commits Phase 1 cleanly and leaves no pending lookups.
        fixture.run_at(schedule.due_at.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert!(
            maintenance.reinit_request.is_some(),
            "Phase 1 must commit on retry after Bob's verified inbox route is discovered"
        );
        assert_eq!(maintenance.reinit_auto_upgrade, None);
        assert_eq!(
            fixture
                .alice
                .runtime
                .plan_welcome_route_lookups(4, &[])
                .unwrap(),
            marmot_session::WelcomeRouteLookupPlan::default()
        );
    }

    /// Replace Alice's stored group-maintenance record through a second
    /// connection on the same SQLCipher database, returning the previous
    /// bytes so a test can restore it.
    fn replace_group_maintenance_record(
        database: &std::path::Path,
        key: &SqlCipherKey,
        group_id: &GroupId,
        record: &[u8],
    ) -> Vec<u8> {
        let connection = rusqlite::Connection::open(database).unwrap();
        connection
            .pragma_update(None, "key", key.as_secret_str())
            .unwrap();
        let previous = connection
            .query_row(
                "SELECT record FROM cgka_group_maintenance WHERE group_id = ?1",
                rusqlite::params![group_id.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap();
        let updated = connection
            .execute(
                "UPDATE cgka_group_maintenance SET record = ?2 WHERE group_id = ?1",
                rusqlite::params![group_id.as_slice(), record],
            )
            .unwrap();
        assert_eq!(updated, 1, "the group maintenance row must exist");
        previous
    }

    /// mdk#5184: a transient `group_maintenance` read error during
    /// `plan_welcome_route_lookups` must not treat the group as having left
    /// `Commit` and discard its preflight missing-route hold. Queued and
    /// in-flight lookups stay intact and can still finish.
    #[tokio::test]
    async fn a_transient_maintenance_read_error_preserves_reinit_preflight_route_lookups() {
        let mut fixture = ReInitFixture::direct_message_with_admins(
            &BOTH_SUITES,
            &BOTH_SUITES,
            ReInitAutoUpgradeTiers::all(),
            false,
            false,
        )
        .await;
        let group_id = fixture.group_id.clone();
        let alice_id = fixture.alice.runtime.session().self_id();
        let bob_id = fixture.bob.runtime.session().self_id();
        let relay = TransportEndpoint(REINIT_RELAY.into());

        fixture
            .alice
            .runtime
            .set_ratchet_tree_inline_threshold_bytes(1_024);
        let commit_due = commit_countdown(&mut fixture).await.due_at;

        // Drop Bob's cached inbox route before preflight runs.
        fixture.alice.routing.update(|_| {
            StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                )
                .with_inbox_route(alice_id.clone(), vec![relay.clone()])
        });

        fixture.run_at(commit_due.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert_eq!(
            maintenance.reinit_request, None,
            "Phase 1 must hold while Bob's inbox route is missing from cache"
        );
        let schedule = maintenance
            .reinit_auto_upgrade
            .expect("the countdown is kept");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::Commit);
        assert_eq!(schedule.undeliverable, None);

        let database = fixture._dir.path().join("alice.sqlite");
        storage_sqlite::expect_uncounted_writes_for_test(&database);
        let saved_record = replace_group_maintenance_record(
            &database,
            &fixture.key,
            &group_id,
            b"transient maintenance read failure",
        );
        assert!(
            fixture
                .alice
                .runtime
                .session()
                .group_maintenance(&group_id)
                .is_err(),
            "the corrupted maintenance record must make the read fail"
        );

        // Queued lookup intent survives the failed maintenance read.
        let queued = fixture
            .alice
            .runtime
            .plan_welcome_route_lookups(4, &[])
            .unwrap();
        assert_eq!(queued.start, vec![bob_id.clone()]);
        assert!(queued.stop.is_empty());

        // In-flight lookup intent survives another failed read.
        let running = fixture
            .alice
            .runtime
            .plan_welcome_route_lookups(4, std::slice::from_ref(&bob_id))
            .unwrap();
        assert!(running.start.is_empty());
        assert!(running.stop.is_empty());

        replace_group_maintenance_record(&database, &fixture.key, &group_id, &saved_record);

        // Host discovers Bob's inbox relay (with a verified 2 MiB limit),
        // installs it, and reports completion.
        fixture.alice.routing.update(|_| {
            StaticTransportRouting::new(vec![relay.clone()])
                .required_acks(1)
                .with_group_route(
                    group_id.clone(),
                    group_id.as_slice().to_vec(),
                    vec![relay.clone()],
                )
                .with_inbox_route(alice_id, vec![relay.clone()])
                .with_inbox_route(bob_id.clone(), vec![relay.clone()])
        });
        fixture
            .alice
            .adapter
            .refuse_welcomes_as_too_large(vec![relay]);
        fixture.alice.adapter.limit_welcomes_to(2 * 1024 * 1024);
        fixture
            .alice
            .adapter
            .limit_welcomes_verified_to(Some(2 * 1024 * 1024));
        fixture
            .alice
            .runtime
            .finish_welcome_route_lookup(&bob_id, marmot_session::WelcomeRouteLookup::Routed);

        // The next retry commits Phase 1 cleanly after the read recovered.
        fixture.run_at(schedule.due_at.0).await;
        let maintenance = fixture.alice.maintenance(&group_id);
        assert!(
            maintenance.reinit_request.is_some(),
            "Phase 1 must still finish after the transient maintenance read error"
        );
        assert_eq!(maintenance.reinit_auto_upgrade, None);
    }

    /// A step that comes due while the group is held at an epoch gap is due
    /// when the hold ends, not on every 15-second retry until then
    /// (mdk#3976 2.3c-1 follow-up).
    #[tokio::test]
    async fn a_held_group_is_due_when_its_hold_ends() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let group_id = fixture.group_id.clone();
        let commit_due = commit_countdown(&mut fixture).await.due_at;
        fixture.wall.set(commit_due.0 + 1);
        let runtime = &fixture.alice.runtime;
        assert_eq!(runtime.maintenance_due(&[]).unwrap().at, Some(commit_due));
        let hold_ends = Timestamp(commit_due.0 + 600);
        assert_eq!(
            runtime
                .maintenance_due(&[(group_id, hold_ends)])
                .unwrap()
                .at,
            Some(hold_ends)
        );
    }

    /// A group from before enrollment rows has no maintenance record; its
    /// upgrade is scheduled all the same.
    #[tokio::test]
    async fn a_group_without_a_maintenance_row_is_scheduled() {
        let fixture = ReInitFixture::ready_direct_message().await;
        let group_id = fixture.group_id.clone();
        let mut fixture = fixture.restart_alice(true);
        assert_eq!(
            fixture
                .alice
                .runtime
                .session()
                .group_maintenance(&group_id)
                .unwrap(),
            None
        );
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        let state = fixture
            .alice
            .runtime
            .session()
            .group_maintenance(&group_id)
            .unwrap()
            .expect("the schedule wrote a row");
        assert!(!state.periodic_enrolled, "and enrolled it in nothing else");
        let schedule = state.reinit_auto_upgrade.expect("scheduled");
        assert_eq!(schedule.step, ReInitAutoUpgradeStep::RequestOffers);
        assert_eq!(schedule.due_at, Timestamp(noticed + REINIT_DELAY_SECS));
    }

    /// A restart between Phase 1 settling and Phase 2 leaves only the
    /// engine's tombstone: the reopened device's maintenance is due at once,
    /// with no other live group to wake it, and its pass creates `G_new`.
    #[tokio::test]
    async fn a_restart_before_phase_2_keeps_it_due() {
        let (fixture, tombstone, answered) = settled_direct_message().await;
        let mut fixture = fixture.restart_alice(false);
        let session = fixture.alice.runtime.session();
        assert!(
            session.live_group_ids().unwrap().is_empty(),
            "only G_old, terminal"
        );
        assert!(
            fixture
                .alice
                .runtime
                .maintenance_due(&[])
                .unwrap()
                .retry_while_owed,
            "the owed Phase 2 wakes maintenance"
        );

        fixture.run_at(answered + REINIT_DELAY_SECS + 1).await;
        let session = fixture.alice.runtime.session();
        assert!(session.reinit_phase2_owed_group_ids().unwrap().is_empty());
        assert_eq!(
            session
                .group_ciphersuite_id(&tombstone.new_group_id)
                .unwrap(),
            REINIT_PQ_SUITE
        );
        fixture.run_at(answered + REINIT_DELAY_SECS + 2).await;
        assert!(
            !fixture
                .alice
                .runtime
                .maintenance_due(&[])
                .unwrap()
                .retry_while_owed,
            "a finished upgrade lets the device sleep"
        );
    }

    /// A Phase 2 that fails, here because the host still holds a prepared one,
    /// is tried again on the next pass.
    #[tokio::test]
    async fn a_failed_phase_2_is_tried_again_on_the_next_pass() {
        let (mut fixture, tombstone, answered) = settled_direct_message().await;
        let group_id = fixture.group_id.clone();
        let runtime = &mut fixture.alice.runtime;
        let prepared = runtime.prepare_reinit_phase2_reference(&group_id).unwrap();
        fixture.run_at(answered + REINIT_DELAY_SECS + 1).await;
        let runtime = &fixture.alice.runtime;
        assert!(runtime.group_record(&tombstone.new_group_id).is_err());

        runtime
            .abort_prepared_reinit_phase2(prepared, "test")
            .unwrap();
        fixture.run_at(answered + REINIT_DELAY_SECS + 2).await;
        let successor = fixture.alice.runtime.group_record(&tombstone.new_group_id);
        assert!(successor.is_ok(), "{successor:?}");
    }

    /// Answering a peer's `kind 462` ReInit request waits for a randomized
    /// `[5, 60] s` jitter window instead of echoing `kind 463` immediately.
    #[tokio::test]
    async fn a_reinit_offer_response_waits_for_randomized_jitter_before_sending() {
        for (draw, delay) in [(0, 5), (55, 60)] {
            assert_offer_after(draw, delay).await;
        }
    }

    async fn assert_offer_after(draw: u64, delay: u64) {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let noticed = REINIT_START + REINIT_DELAY_SECS;
        fixture.recheck_at(noticed).await;
        fixture.exchange().await;
        let requested_at = noticed + REINIT_DELAY_SECS;
        fixture.run_at(requested_at).await;
        fixture.bob.runtime = fixture.bob.runtime.with_maintenance_sources(
            fixture.wall.clone(),
            fixture.monotonic.clone(),
            Arc::new(ReInitFixedRandom(draw)),
        );
        // Bob's maintenance baseline before ingesting Alice's kind 462 request.
        let before_due = fixture.bob.runtime.maintenance_due(&[]).unwrap();
        let (to_bob, _) = fixture.exchange().await;
        assert_eq!(to_bob, vec![KIND_REINIT_KEY_PACKAGE_REQUEST]);

        // Bob's offer is scheduled inside [requested_at + 5, requested_at + 60]
        // without changing retry_while_owed.
        let due = fixture.bob.runtime.maintenance_due(&[]).unwrap();
        let offer_due = Timestamp(requested_at + delay);
        assert_eq!(due.at, Some(offer_due), "entropy draw {draw}");
        assert_eq!(
            due.retry_while_owed, before_due.retry_while_owed,
            "future ReInit offer jitter must not newly mark maintenance immediately owed (before={before_due:?}, after={due:?})"
        );

        // Before the sampled deadline, Bob must not send kind 463.
        let (_, to_alice) = fixture.exchange_at(requested_at).await;
        assert!(to_alice.is_empty(), "offer must not fire at 0 s");

        let (_, to_alice) = fixture.exchange_at(offer_due.0 - 1).await;
        assert!(to_alice.is_empty(), "offer must not fire 1 s early");

        // At the sampled deadline, Bob sends kind 463.
        let (_, to_alice) = fixture.exchange_at(offer_due.0).await;
        assert_eq!(to_alice, vec![KIND_REINIT_KEY_PACKAGE_OFFER]);
    }

    /// Alice's request `request_id` for offers, sent outside her schedule.
    async fn send_request(fixture: &mut ReInitFixture, request_id: &str) {
        let alice = fixture.alice.runtime.session().self_id();
        let content = cgka_engine::reinit::ReInitKeyPackageRequestV1::new(
            REINIT_PQ_SUITE,
            request_id.repeat(64),
        )
        .unwrap()
        .encode()
        .unwrap();
        let payload = cgka_traits::MarmotAppEvent::new(
            hex::encode(alice.as_slice()),
            fixture.wall.now().0,
            KIND_REINIT_KEY_PACKAGE_REQUEST,
            Vec::new(),
            content,
        )
        .encode()
        .unwrap();
        fixture
            .alice
            .runtime
            .send(SendIntent::AppMessage {
                group_id: fixture.group_id.clone(),
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .await
            .unwrap();
        let (to_bob, _) = fixture.exchange().await;
        assert_eq!(to_bob, [KIND_REINIT_KEY_PACKAGE_REQUEST]);
    }

    /// A repeated request does not push Bob's answer back; a new one starts a
    /// new wait.
    #[tokio::test]
    async fn a_repeated_request_keeps_the_time_its_answer_is_due() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        fixture.recheck_at(REINIT_START).await;
        fixture.exchange().await;
        fixture.bob.runtime = fixture.bob.runtime.with_maintenance_sources(
            fixture.wall.clone(),
            fixture.monotonic.clone(),
            Arc::new(ReInitFixedRandom(0)),
        );
        for (request_id, asked_at, answer_due) in [("1", 0, 5), ("1", 2, 5), ("2", 3, 8)] {
            fixture.wall.set(REINIT_START + asked_at);
            send_request(&mut fixture, request_id).await;
            assert_eq!(
                fixture.bob.runtime.maintenance_due(&[]).unwrap().at,
                Some(Timestamp(REINIT_START + answer_due)),
                "request {request_id} at {asked_at} s"
            );
        }
    }

    /// Bob cannot send while his own Commit is unpublished. His answer waits
    /// for it, on the 15-second retry.
    #[tokio::test]
    async fn an_answer_due_during_an_unpublished_commit_goes_out_after_it() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let group_id = fixture.group_id.clone();
        fixture.recheck_at(REINIT_START).await;
        fixture.exchange().await;
        send_request(&mut fixture, "1").await;
        let session = fixture.bob.runtime.session_mut();
        let update = session
            .send(SendIntent::SelfUpdate { group_id })
            .await
            .unwrap();
        let Some(PublishWork::GroupEvolution { pending, .. }) =
            update.publish.into_iter().next()
        else {
            panic!("expected Bob's Commit");
        };

        let (_, to_alice) = fixture.exchange_at(REINIT_START + 60).await;
        assert!(to_alice.is_empty(), "{to_alice:?}");
        // A time already past would wake him again at once, in a loop.
        let due = fixture.bob.runtime.maintenance_due(&[]).unwrap();
        assert!(due.retry_while_owed);
        assert!(due.at.is_none_or(|at| at > fixture.wall.now()), "{due:?}");
        let session = fixture.bob.runtime.session_mut();
        session.publish_failed(pending).await.unwrap();
        let (_, to_alice) = fixture.exchange_at(REINIT_START + 61).await;
        assert_eq!(to_alice, [KIND_REINIT_KEY_PACKAGE_OFFER]);
    }

    /// A removed member can no longer answer. Its device drops the owed answer
    /// instead of retrying it every 15 seconds for good.
    #[tokio::test]
    async fn an_answer_a_removed_member_owes_is_dropped() {
        let mut fixture = ReInitFixture::ready_direct_message().await;
        let group_id = fixture.group_id.clone();
        fixture.recheck_at(REINIT_START).await;
        fixture.exchange().await;
        send_request(&mut fixture, "1").await;
        let answer_due = fixture.bob.runtime.maintenance_due(&[]).unwrap().at;
        assert!(answer_due.is_some());

        let bob = fixture.bob.runtime.session().self_id();
        fixture
            .alice
            .runtime
            .send(SendIntent::RemoveMembers {
                group_id: group_id.clone(),
                members: vec![bob],
            })
            .await
            .unwrap();
        fixture.exchange().await;
        fixture.bob.settle(&group_id).await;
        assert!(fixture.bob.runtime.group_record(&group_id).unwrap().removed);
        assert_eq!(
            fixture.bob.runtime.maintenance_due(&[]).unwrap().at,
            answer_due
        );

        let (_, to_alice) = fixture.exchange_at(REINIT_START + 60).await;
        assert!(to_alice.is_empty(), "{to_alice:?}");
        // Read before the answer's time, when only its schedule names one.
        fixture.wall.set(REINIT_START);
        assert_eq!(fixture.bob.runtime.maintenance_due(&[]).unwrap().at, None);
    }
}

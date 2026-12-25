// Automatic account-devices activation (account-devices-v1.md, "Activation in
// an existing group"; marmot#528). An admin's device whose host turns it on
// activates `marmot.group.account-devices.v1` in an existing group once every
// leaf advertises it, after a random delay, with no user request.

/// Every random delay in these tests, the leaf refresh's included.
const ACTIVATION_DELAY_SECS: u64 = 5 * 60;
const ACTIVATION_START: u64 = 100_000;
const ACTIVATION_RELAY: &str = "wss://activation.example";
const ACTIVATION_DEAD_RELAY: &str = "wss://activation-dead.example";

/// Every draw returns `self.0`, so every random delay is known.
struct FixedRandom(u64);

impl EntropySource for FixedRandom {
    fn fill_bytes(&self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            chunk.copy_from_slice(&self.0.to_le_bytes()[..chunk.len()]);
        }
    }
}

struct ActivationFixture {
    _dir: tempfile::TempDir,
    bob: AccountDeviceSession,
    /// Bob's convergence clock, so his settlement window passes without a
    /// real-time wait.
    bob_clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
    group_id: GroupId,
    wall: Arc<TestWallClock>,
    monotonic: Arc<TestMonotonicClock>,
    adapter: RecordingAdapter,
    runtime: AdvertisingRuntime,
}

impl ActivationFixture {
    /// Alice made a group with Bob before her build advertised
    /// account-devices; her upgraded device refreshes its leaf, after which
    /// the group is eligible. The wall clock is then at the refresh.
    async fn eligible() -> Self {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("automatic account-devices activation");
        let alice_database = dir.path().join("alice.sqlite");
        let bob_clock = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
            0,
            unix_now() * 1_000,
        ));
        let mut bob = AccountDeviceSession::open(
            account_devices_config(dir.path().join("bob.sqlite"), &key, b"bob", true)
                .convergence_clock_for_test(bob_clock.clone()),
        )
        .unwrap();
        let mut alice = account_devices_session(&alice_database, &key, b"alice", false);
        let bob_kp = bob.fresh_key_package().await.unwrap();
        let welcome = welcome_for_key_package(&mut alice, &bob.self_id(), bob_kp, "chat").await;
        let joined = bob.ingest(welcome).await.unwrap();
        assert_eq!(joined.outcome, cgka_traits::IngestOutcome::Processed);
        let group_id = joined_group(&joined);
        drop(alice);

        let wall = Arc::new(TestWallClock::new(ACTIVATION_START));
        let monotonic = Arc::new(TestMonotonicClock::default());
        let adapter = RecordingAdapter::default();
        let routing = one_ack_routing(
            &group_id,
            vec![
                TransportEndpoint(ACTIVATION_RELAY.into()),
                TransportEndpoint(ACTIVATION_DEAD_RELAY.into()),
            ],
        );
        let mut runtime = AccountDeviceRuntime::new(
            account_devices_session(&alice_database, &key, b"alice", true),
            adapter.clone(),
            routing,
            RecordingKeyPackages::default(),
        )
        .with_maintenance_sources(
            wall.clone(),
            monotonic.clone(),
            Arc::new(FixedRandom(ACTIVATION_DELAY_SECS * 1_000)),
        )
        .with_maintenance_timing(MaintenanceTiming {
            account_devices_activation_delay_max: Duration::from_secs(2 * ACTIVATION_DELAY_SECS),
            ..MaintenanceTiming::immediate()
        });

        // Alice's own leaf holds the group back: her device refreshes it.
        runtime.run_due_maintenance().await.unwrap();
        wall.set(ACTIVATION_START + ACTIVATION_DELAY_SECS);
        runtime.run_due_maintenance().await.unwrap();
        let fixture = Self {
            _dir: dir,
            bob,
            bob_clock,
            group_id,
            wall,
            monotonic,
            adapter,
            runtime,
        };
        assert_eq!(fixture.commits().len(), 1, "the leaf refresh");
        assert_eq!(
            fixture
                .runtime
                .account_devices_activation_refusal(&fixture.group_id)
                .unwrap(),
            None,
            "every leaf now advertises account-devices"
        );
        fixture
    }

    /// Each distinct Commit Alice published, in order.
    fn commits(&self) -> Vec<TransportMessage> {
        let mut commits: Vec<TransportMessage> = Vec::new();
        for message in group_publications(&self.adapter) {
            if !commits.iter().any(|commit| commit.id == message.id) {
                commits.push(message);
            }
        }
        commits
    }

    /// Advance past the component recheck and run one maintenance pass at
    /// `wall`.
    async fn recheck_at(&mut self, wall: u64) {
        let elapsed = self.monotonic.elapsed() + Duration::from_secs(10 * 60);
        self.monotonic
            .set_millis(u64::try_from(elapsed.as_millis()).unwrap());
        self.run_at(wall).await;
    }

    async fn run_at(&mut self, wall: u64) {
        self.wall.set(wall);
        self.runtime.run_due_maintenance().await.unwrap();
    }

    fn requires(&self, record: cgka_traits::group::Group) -> bool {
        record
            .required_capabilities
            .app_components
            .contains(cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID)
    }
}

/// An admin's device commits the activation only after its random delay, and
/// only while its host turns automatic activation on. Bob accepts it.
#[tokio::test]
async fn an_admin_device_activates_account_devices_after_its_delay_once_every_leaf_supports_it() {
    let mut fixture = ActivationFixture::eligible().await;
    let group_id = fixture.group_id.clone();
    assert!(
        !fixture.runtime.account_devices_auto_activation(),
        "off by default"
    );

    // Eligible, but the host has not turned automatic activation on.
    fixture
        .recheck_at(ACTIVATION_START + 4 * ACTIVATION_DELAY_SECS)
        .await;
    assert_eq!(fixture.commits().len(), 1);

    // Turned on, the next eligibility read draws the delay and sends nothing.
    fixture.runtime.set_account_devices_auto_activation(true);
    let noticed = ACTIVATION_START + 5 * ACTIVATION_DELAY_SECS;
    fixture.recheck_at(noticed).await;
    assert_eq!(fixture.commits().len(), 1);
    assert!(
        fixture
            .runtime
            .maintenance_due(&[])
            .unwrap()
            .at
            .is_some_and(|at| at <= Timestamp(noticed + ACTIVATION_DELAY_SECS)),
        "maintenance wakes for the due activation"
    );
    fixture.run_at(noticed + ACTIVATION_DELAY_SECS - 1).await;
    assert_eq!(fixture.commits().len(), 1);
    let record = fixture.runtime.session().group_record(&group_id).unwrap();
    assert!(!fixture.requires(record));

    // When the delay ends, one Commit activates it.
    fixture.run_at(noticed + ACTIVATION_DELAY_SECS).await;
    let commits = fixture.commits();
    assert_eq!(commits.len(), 2);
    let record = fixture.runtime.session().group_record(&group_id).unwrap();
    assert!(fixture.requires(record));
    assert_eq!(
        fixture
            .runtime
            .account_devices_activation_refusal(&group_id)
            .unwrap(),
        Some(cgka_traits::error::AccountDevicesActivationRefusal::AlreadyRequired)
    );

    // Bob accepts the refresh and the activation.
    for commit in commits {
        ingest_device_commit(&mut fixture.bob, commit).await;
    }
    fixture
        .bob_clock
        .advance_ms(cgka_engine::canonicalization::V1_SETTLEMENT_QUIESCENCE_MS + 1);
    fixture.bob.advance_convergence(&group_id).await.unwrap();
    assert_eq!(
        fixture.bob.epoch(&group_id).unwrap(),
        fixture.runtime.session().epoch(&group_id).unwrap()
    );
    let record = fixture.bob.group_record(&group_id).unwrap();
    assert!(fixture.requires(record));
}

/// A group being disbanded takes no activation, so one that is due there must
/// not wake maintenance until the disband ends.
#[tokio::test]
async fn a_due_activation_does_not_wake_maintenance_while_its_group_is_disbanding() {
    let mut fixture = ActivationFixture::eligible().await;
    fixture.runtime.set_account_devices_auto_activation(true);
    let noticed = ACTIVATION_START + 2 * ACTIVATION_DELAY_SECS;
    fixture.recheck_at(noticed).await;
    fixture
        .runtime
        .session_mut()
        .send(SendIntent::Disband {
            group_id: fixture.group_id.clone(),
        })
        .await
        .unwrap();

    let due_at = noticed + ACTIVATION_DELAY_SECS;
    fixture.run_at(due_at).await;
    let due = fixture.runtime.maintenance_due(&[]).unwrap();
    assert!(!due.retry_while_owed, "{due:?}");
    assert!(due.at.is_none_or(|at| at.0 > due_at), "{due:?}");
}

/// An activation that stays pending past a component recheck and is then
/// given up is not sent again at once: the group, eligible and free again,
/// waits a full new delay first.
#[tokio::test]
async fn an_activation_given_up_after_a_long_wait_waits_a_new_delay() {
    let mut fixture = ActivationFixture::eligible().await;
    let group_id = fixture.group_id.clone();
    let relay = TransportEndpoint(ACTIVATION_RELAY.into());
    fixture.runtime.set_account_devices_auto_activation(true);
    let noticed = ACTIVATION_START + 2 * ACTIVATION_DELAY_SECS;
    fixture.recheck_at(noticed).await;

    // The activation reaches no relay: one refuses it and one is unreachable,
    // so it stays pending.
    fixture
        .adapter
        .script_failures(relay.clone(), vec![blocked(&relay)]);
    fixture
        .adapter
        .unavailable(vec![TransportEndpoint(ACTIVATION_DEAD_RELAY.into())]);
    fixture
        .adapter
        .answer_read_backs(relay.clone(), TransportReadBack::NotFound);
    let sent_at = noticed + ACTIVATION_DELAY_SECS;
    fixture.run_at(sent_at).await;
    assert_eq!(fixture.commits().len(), 2);
    assert!(fixture.runtime.pending_commit(&group_id).unwrap().is_some());

    // A recheck while it is pending draws no new delay. Once it is given up,
    // the next pass sends nothing.
    fixture.recheck_at(sent_at + 60).await;
    fixture.wall.set(sent_at + READ_BACK_BOUND_SECS);
    let resumed = fixture.runtime.resume_outbound_fanouts().await.unwrap();
    assert_one_rollback(&resumed.pending);
    let given_up = fixture.adapter.publishes().len();
    fixture.run_at(sent_at + READ_BACK_BOUND_SECS).await;
    assert_eq!(fixture.adapter.publishes().len(), given_up);

    // The next recheck notices the group again and waits the delay. The
    // activation it then sends is the same deterministic Commit again, so
    // count publishes rather than distinct Commits.
    let noticed_again = sent_at + READ_BACK_BOUND_SECS + 60;
    fixture.recheck_at(noticed_again).await;
    fixture
        .run_at(noticed_again + ACTIVATION_DELAY_SECS - 1)
        .await;
    assert_eq!(fixture.adapter.publishes().len(), given_up);
    fixture.run_at(noticed_again + ACTIVATION_DELAY_SECS).await;
    assert!(fixture.adapter.publishes().len() > given_up);
    let record = fixture.runtime.session().group_record(&group_id).unwrap();
    assert!(fixture.requires(record));
}

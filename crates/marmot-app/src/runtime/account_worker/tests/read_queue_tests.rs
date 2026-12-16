//! Which host reads the account worker answers while it is inside a long
//! unit, and which wait for the unit to end (mdk#3273 PR 0). These tests pin
//! today's behaviour: a change of the read-path plan that moves a read changes
//! its row here on purpose.
//!
//! Every read the worker still answers goes down the account's real lane, in
//! one FIFO, while a barrier or a held relay publish keeps the worker inside
//! the unit. The unit's `read_queue_behind_<unit>` series must count each of
//! them. The reads that answer from A, the published read state (PRs 3, 4
//! and 8), go through their host wrappers instead: each must answer while the
//! unit is still held, and none may count in a queue series.

use futures::future::{BoxFuture, join_all};
use marmot_observability::{PerformanceRecorder, RuntimePerformanceSnapshot};

use super::*;
use crate::AccountManager;

const SETTLE: Duration = Duration::from_secs(10);

/// What a unit that holds the client while it answers some commands
/// (startup sync, an explicit catch-up, a convergence pass) does with a read
/// today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InHeldUnit {
    /// A hydration request for groups the version of A published before the
    /// unit shows hydrated: acknowledged at once from that version.
    Acknowledged,
    /// Answered `NotReady` at once; the conversation window retries it.
    NotReady,
    /// Waits in the worker's FIFO until the unit ends.
    Waits,
}

struct Probe {
    read: &'static str,
    in_held_unit: InHeldUnit,
    response: Box<dyn Pending>,
}

/// A read's response, of whatever type.
trait Pending: Send {
    /// Whether the worker has answered the read yet.
    fn answered(&mut self) -> bool;
    /// Resolves once the worker answers the read.
    fn answer(self: Box<Self>) -> BoxFuture<'static, ()>;
}

struct PendingResponse<T> {
    response: oneshot::Receiver<T>,
    answered: bool,
}

impl<T: Send + 'static> Pending for PendingResponse<T> {
    fn answered(&mut self) -> bool {
        if !self.answered {
            match self.response.try_recv() {
                Ok(_) => self.answered = true,
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => {
                    panic!("the worker dropped a host read unanswered")
                }
            }
        }
        self.answered
    }

    fn answer(self: Box<Self>) -> BoxFuture<'static, ()> {
        let PendingResponse { response, answered } = *self;
        Box::pin(async move {
            if !answered {
                response
                    .await
                    .expect("the worker dropped a host read unanswered");
            }
        })
    }
}

/// One command per read the worker answers, each replying through `lane`.
/// The probes all record under one class: the class a host wrapper picks is
/// not what these tests pin, the unit series is.
fn host_reads(
    lane: &WorkerLane,
    telemetry: &PerformanceRecorder,
    group: &GroupId,
) -> Vec<(Probe, AccountWorkerCommand)> {
    macro_rules! reads {
        ($($in_unit:ident $variant:ident { $($field:ident: $value:expr),* $(,)? })+) => {
            vec![$({
                let (respond, response) = lane.read_reply(telemetry, ReadClass::R1);
                (
                    Probe {
                        read: stringify!($variant),
                        in_held_unit: InHeldUnit::$in_unit,
                        response: Box::new(PendingResponse { response, answered: false }),
                    },
                    AccountWorkerCommand::$variant { $($field: $value,)* respond },
                )
            }),+]
        };
    }
    let group_id = || group.clone();
    reads! {
        Acknowledged HydrateGroups { group_ids: vec![group_id()] }
        NotReady CaptureConversation {
            queued: None,
            group_id: group_id(),
            query: Default::default(),
            store_epoch: Vec::new(),
            observer: None,
        }
        Waits HistoryImportProvenance { group_id: group_id(), event_id: "00".repeat(32) }
        Waits PendingWelcomeDeliveries {}
        Waits AccountDevicesActivation { group_id: group_id() }
        Waits GroupPushDebugInfo { group_id: group_id() }
        Waits ExporterSecret { group_id: group_id(), label: "probe".into(), length: 32 }
        Waits SafeExportSecret { group_id: group_id(), component_id: 0 }
        Waits LinkedDevices {}
        Waits UnrecognizedSignIns {}
        Waits RemovedDeviceLeftoverChats {}
        Waits CompromiseWarning {}
        Waits PeerPqKeyAlerts {}
        Waits KeyPackageRefreshOverdue {}
        Waits BackupSettings {}
        Waits ChatsClosedToLinkedDevices {}
        Waits DeviceSecurityStatus {}
        Waits BackupHistoryAvailability { group_id: group_id() }
        Waits BuildMediaImetaTag {
            group_id: group_id(),
            reference: Box::new(MediaAttachmentReference {
                locators: Vec::new(),
                ciphertext_sha256: "00".repeat(32),
                plaintext_sha256: "00".repeat(32),
                nonce_hex: "00".repeat(12),
                file_name: "probe.png".into(),
                media_type: "image/png".into(),
                version: "probe".into(),
                source_epoch: 0,
                source_epoch_identity: None,
                dim: None,
                thumbhash: None,
            }),
        }
    }
}

/// The reads that answer from A (mdk#3273 PRs 3, 4, 5 and 8), each through its
/// host wrapper while `behind` holds the worker: every one answers before the
/// unit ends, and none queues on the worker, so neither its class's series
/// nor the unit's counts it. The group reads find their group hydrated, so
/// they send no hydration request.
async fn reads_from_published_state(
    accounts: &AccountManager,
    account: &str,
    telemetry: &PerformanceRecorder,
    group: &GroupId,
    behind: RuntimeOp,
) {
    let queued = || {
        [
            behind,
            RuntimeOp::ReadQueueR1,
            RuntimeOp::ReadQueueR2,
            RuntimeOp::ReadQueueR3,
            RuntimeOp::ReadQueueR4,
            RuntimeOp::ReadQueueR7,
            RuntimeOp::ReadQueueR9,
        ]
        .map(|operation| sample(telemetry, operation).started)
    };
    let before = queued();
    // Each read answers within the settle bound, named if it does not.
    macro_rules! answers {
        ($read:literal, $call:expr) => {
            timeout(SETTLE, $call)
                .await
                .unwrap_or_else(|_| panic!("a held {behind:?} keeps {} waiting", $read))
        };
    }
    answers!("quarantined_groups", accounts.quarantined_groups(account)).unwrap();
    answers!(
        "group_commit_delivery",
        accounts.group_commit_delivery(account, group)
    )
    .unwrap();
    answers!(
        "maintenance_status",
        accounts.maintenance_status(account, group)
    )
    .unwrap();
    answers!(
        "key_package_maintenance_status",
        accounts.key_package_maintenance_status(account)
    )
    .unwrap();
    answers!(
        "diagnostic_key_package_maintenance_status",
        accounts.diagnostic_key_package_maintenance_status(account)
    )
    .unwrap()
    .expect("the worker is running");
    answers!(
        "durably_owned_key_packages",
        accounts.durably_owned_key_packages(account)
    )
    .unwrap();
    answers!(
        "periodic_maintenance_policy",
        accounts.periodic_maintenance_policy(account)
    )
    .unwrap();
    answers!(
        "backup_restore_status",
        accounts.backup_restore_status(account)
    )
    .unwrap();
    answers!(
        "watch_backup_restore",
        accounts.watch_backup_restore(account)
    )
    .unwrap();
    let profile_loads = || telemetry.snapshot().account_profile_load.attempts;
    let loads_before = profile_loads();
    answers!("group_members", accounts.group_members(account, group)).unwrap();
    assert_eq!(
        profile_loads(),
        loads_before + 1,
        "a member read records the profile load it names members by"
    );
    answers!(
        "group_member_ids_page",
        accounts.group_member_ids_page(account, std::slice::from_ref(group))
    )
    .unwrap();
    answers!("group_mls_state", accounts.group_mls_state(account, group)).unwrap();
    answers!(
        "diagnostic_group_mls_state",
        accounts.diagnostic_group_mls_state(account, group)
    )
    .unwrap()
    .expect("the worker is running");
    answers!("group_roster", accounts.group_roster(account, group)).unwrap();
    answers!("group_co_members", accounts.group_co_members(account)).unwrap();
    answers!(
        "group_app_component",
        accounts.group_app_component(
            account,
            group,
            cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START
        )
    )
    .unwrap();
    assert!(matches!(
        answers!(
            "group_app_component in protocol space",
            accounts.group_app_component(account, group, 0)
        ),
        Err(AppError::InvalidAppComponent(_))
    ));
    answers!(
        "prepared_group_images",
        accounts.prepared_group_images(account)
    )
    .unwrap();
    assert!(matches!(
        answers!(
            "prepared_group_image_status",
            accounts.prepared_group_image_status(account, "probe".into())
        ),
        Err(AppError::InvalidEncryptedMedia(message))
            if message == "prepared group image upload was not found"
    ));
    answers!("started_fresh", accounts.started_fresh(account)).unwrap();
    answers!(
        "chat_history_imports",
        accounts.chat_history_imports(account)
    )
    .unwrap();
    answers!("history_notices", accounts.history_notices(account)).unwrap();
    answers!(
        "account_recovery_status",
        accounts.account_recovery_status(account)
    )
    .unwrap();
    answers!(
        "group_recovery_status",
        accounts.group_recovery_status(account, group)
    )
    .unwrap();
    assert_eq!(queued(), before, "a read of A queued on the worker");
}

/// `GroupRecoveryStatus` answers from A only for a group in the version's
/// mirror (mdk#3273 PR 8, decision 1). A locally deleted group keeps its
/// MLS state outside the mirror, and an unknown id is in neither: both go to
/// the worker's command, which answers them as before A: a status for the
/// deleted group, and for the unknown id the engine's failure to find its
/// record. A mirror group's read never queues on the worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_status_outside_the_mirror_is_answered_by_the_worker() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let mut groups = Vec::new();
    for name in ["kept", "deleted"] {
        let created = client.create_group(name, &[]).await.unwrap();
        groups.push(created.operation.expect("eligible fixture members"));
    }
    drop(client);
    let [kept, deleted] = <[GroupId; 2]>::try_from(groups).unwrap();
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let telemetry = runtime.shared_services().observer.performance().clone();
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    assert!(runtime.delete_group_local("alice", &deleted).await.unwrap());
    let queued = || sample(&telemetry, RuntimeOp::ReadQueueR9).started;
    let before = queued();

    let status = runtime.group_recovery_status("alice", &kept).await.unwrap();
    assert_eq!(status.group_id_hex, hex::encode(kept.as_slice()));
    assert_eq!(
        queued(),
        before,
        "a mirror group's read queued on the worker"
    );

    let status = runtime
        .group_recovery_status("alice", &deleted)
        .await
        .unwrap();
    assert_eq!(status.group_id_hex, hex::encode(deleted.as_slice()));
    assert_eq!(queued(), before + 1, "the worker answers a deleted group");

    let unknown = runtime
        .group_recovery_status("alice", &GroupId::new(vec![0xa5; 16]))
        .await
        .unwrap_err();
    assert!(
        matches!(
            unknown.as_engine_error(),
            Some(cgka_traits::error::EngineError::Storage(
                cgka_traits::StorageError::NotFound
            ))
        ),
        "{unknown:?}"
    );
    assert_eq!(queued(), before + 2, "the worker answers an unknown id");
    runtime.shutdown_and_close().await.unwrap();
}

/// A member read whose profile load fails answers that failure on the
/// caller's task while `behind` holds the worker: the failure is the
/// caller's, not A's, so it never falls back to the worker's command.
/// A corrupt directory profile fails the load with a JSON error, one that
/// `reissue` has no copy of; the profile is put back before this returns.
async fn profile_failures_answer_from_published_state(
    app: &MarmotApp,
    accounts: &AccountManager,
    account: &marmot_account::AccountSummary,
    telemetry: &PerformanceRecorder,
    group: &GroupId,
    behind: RuntimeOp,
) {
    let put_profile = |profile_json: Option<&str>| {
        app.shared_storage()
            .unwrap()
            .put_public_directory_user(&storage_sqlite::PublicDirectoryUserRecord {
                account_id_hex: account.account_id_hex.clone(),
                npub: String::new(),
                profile_json: profile_json.map(Into::into),
                relay_lists_json: serde_json::to_string(&crate::AccountRelayListStatus::empty())
                    .unwrap(),
                key_package_json: None,
                event_id_hex: None,
                event_kind: None,
                event_created_at: None,
                follows: Vec::new(),
                follows_created_at: 0,
            })
            .unwrap();
    };
    put_profile(Some("{"));
    assert!(app.profiles_by_id().is_err(), "the profile load fails");
    let queued =
        || [behind, RuntimeOp::ReadQueueR3].map(|operation| sample(telemetry, operation).started);
    let before = queued();
    let members = timeout(SETTLE, accounts.group_members(&account.label, group))
        .await
        .unwrap_or_else(|_| panic!("a held {behind:?} keeps a failed member read waiting"));
    assert!(
        matches!(members, Err(AppError::Json(_))),
        "group_members answers the profile failure: {members:?}"
    );
    let roster = timeout(SETTLE, accounts.group_roster(&account.label, group))
        .await
        .unwrap_or_else(|_| panic!("a held {behind:?} keeps a failed roster read waiting"));
    assert!(
        matches!(roster, Err(AppError::Json(_))),
        "group_roster answers the profile failure: {roster:?}"
    );
    assert_eq!(
        queued(),
        before,
        "a failed member read queued on the worker"
    );
    put_profile(None);
    assert!(app.profiles_by_id().is_ok(), "the profile load recovers");
}

fn sample(telemetry: &PerformanceRecorder, operation: RuntimeOp) -> RuntimePerformanceSnapshot {
    telemetry
        .snapshot()
        .runtime_operations
        .into_iter()
        .find(|sample| sample.operation == operation)
        .unwrap()
}

/// The probes sent while one unit was held, and its series before them.
struct HeldUnit {
    behind: RuntimeOp,
    before: RuntimePerformanceSnapshot,
    probes: Vec<Probe>,
    /// Reads waiting in the unit's series before `before` was sampled,
    /// answered with the probes once the unit ends.
    earlier: u64,
}

impl HeldUnit {
    /// Once the unit ends, the worker answers every read, and the unit's
    /// series has nothing left in flight.
    async fn all_answered(self, telemetry: &PerformanceRecorder) {
        let total = self.probes.len() as u64;
        timeout(
            SETTLE,
            join_all(self.probes.into_iter().map(|probe| probe.response.answer())),
        )
        .await
        .unwrap_or_else(|_| panic!("every read is answered once {:?} ends", self.behind));
        let after = sample(telemetry, self.behind);
        assert_eq!(
            after.completed - self.before.completed,
            total + self.earlier
        );
        assert_eq!(after.cancelled, self.before.cancelled);
        assert_eq!(after.in_flight, 0);
    }
}

/// Sends every probe down `lane` while the worker is held inside a unit
/// that answers some commands, then a fence whose answer proves the worker
/// took up each probe before it.
/// Checks which reads the unit answered and what its series counted.
async fn probe_held_unit(
    lane: &WorkerLane,
    telemetry: &PerformanceRecorder,
    group: &GroupId,
    behind: RuntimeOp,
) -> HeldUnit {
    let before = sample(telemetry, behind);
    let mut probes = Vec::new();
    for (probe, command) in host_reads(lane, telemetry, group) {
        lane.commands.send(command).await.unwrap();
        probes.push(probe);
    }
    held_unit_took_queued_commands(&lane.commands).await;

    let answered = probes
        .iter_mut()
        .map(|probe| (probe.read, probe.response.answered()))
        .collect::<Vec<_>>();
    let expected = probes
        .iter()
        .map(|probe| (probe.read, probe.in_held_unit != InHeldUnit::Waits))
        .collect::<Vec<_>>();
    assert_eq!(answered, expected, "the reads a held {behind:?} answers");

    let total = probes.len() as u64;
    let waiting = expected.iter().filter(|(_, answered)| !answered).count() as u64;
    let held = sample(telemetry, behind);
    assert_eq!(held.started - before.started, total);
    assert_eq!(held.completed - before.completed, total - waiting);
    assert_eq!(held.not_ready - before.not_ready, 1);
    assert_eq!(held.in_flight - before.in_flight, waiting);
    HeldUnit {
        behind,
        before,
        probes,
        earlier: 0,
    }
}

/// Startup sync, an explicit catch-up and a send, each held in turn on one
/// account. Startup sync and the catch-up acknowledge the hydration request
/// from A and answer the conversation capture with `NotReady`; every other
/// read the worker answers waits for the unit to end. A send answers nothing: the
/// worker takes no command until its relays answer, so the lane fills and a
/// ninth read cannot even be admitted. The reads of A answer through each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_reads_wait_behind_held_worker_units() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let group = {
        let mut client = app.client("alice").await.unwrap();
        client
            .create_group("held reads", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    };
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let telemetry = runtime.shared_services().observer.performance().clone();

    let startup = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(SETTLE, startup.wait())
        .await
        .expect("the worker reaches startup sync");
    let lane = runtime.accounts().worker_lane("alice").await.unwrap();
    let held = probe_held_unit(
        &lane,
        &telemetry,
        &group,
        RuntimeOp::ReadQueueBehindStartupSync,
    )
    .await;
    reads_from_published_state(
        &runtime.accounts(),
        "alice",
        &telemetry,
        &group,
        RuntimeOp::ReadQueueBehindStartupSync,
    )
    .await;
    startup.wait().await;
    held.all_answered(&telemetry).await;

    let catch_up = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(&account.account_id_hex, catch_up.clone());
    let catching_up = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.catch_up_accounts().await }
    });
    timeout(SETTLE, catch_up.wait())
        .await
        .expect("the explicit catch-up reaches its hold");
    // A host read through its public wrapper records its class, and the
    // unit it waits behind once that ends: an exporter secret, which stays
    // on the worker.
    let class_before = sample(&telemetry, RuntimeOp::ReadQueueR5);
    let unit_before = sample(&telemetry, RuntimeOp::ReadQueueBehindCatchUp);
    let wrapped = tokio::spawn({
        let accounts = runtime.accounts();
        let group = group.clone();
        async move {
            accounts
                .exporter_secret(
                    "alice",
                    &group,
                    cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY,
                    32,
                )
                .await
        }
    });
    timeout(SETTLE, async {
        while sample(&telemetry, RuntimeOp::ReadQueueBehindCatchUp).in_flight
            == unit_before.in_flight
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the wrapped read waits behind the held catch-up");
    let mut held =
        probe_held_unit(&lane, &telemetry, &group, RuntimeOp::ReadQueueBehindCatchUp).await;
    held.earlier = 1;
    reads_from_published_state(
        &runtime.accounts(),
        "alice",
        &telemetry,
        &group,
        RuntimeOp::ReadQueueBehindCatchUp,
    )
    .await;
    catch_up.wait().await;
    timeout(SETTLE, catching_up)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    timeout(SETTLE, wrapped).await.unwrap().unwrap().unwrap();
    let class_after = sample(&telemetry, RuntimeOp::ReadQueueR5);
    assert_eq!(class_after.successes - class_before.successes, 1);
    // The unit's series counts it with the probes.
    held.all_answered(&telemetry).await;

    relay.block_next_publish();
    let sending = tokio::spawn({
        let runtime = runtime.clone();
        let group = group.clone();
        async move {
            runtime
                .send_message("alice", &group, b"held send".to_vec())
                .await
        }
    });
    timeout(SETTLE, relay.wait_for_blocked_publish())
        .await
        .expect("the send reaches its relays");
    assert_eq!(sample(&telemetry, RuntimeOp::SendExecution).in_flight, 1);
    let before = sample(&telemetry, RuntimeOp::ReadQueueBehindSend);
    let mut probes = Vec::new();
    let mut unadmitted = Vec::new();
    for (probe, command) in host_reads(&lane, &telemetry, &group) {
        probes.push(probe);
        match lane.commands.try_send(command) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(command)) => unadmitted.push(command),
            Err(mpsc::error::TrySendError::Closed(_)) => panic!("the worker stopped"),
        }
    }
    assert_eq!(
        probes.len() - unadmitted.len(),
        lane.commands.max_capacity(),
        "a send awaiting its relays takes no command, so only the lane's slots admit"
    );
    let answered = probes
        .iter_mut()
        .filter_map(|probe| probe.response.answered().then_some(probe.read))
        .collect::<Vec<_>>();
    assert!(answered.is_empty(), "a held send answered {answered:?}");
    let held = sample(&telemetry, RuntimeOp::ReadQueueBehindSend);
    assert_eq!(held.started - before.started, probes.len() as u64);
    assert_eq!(held.in_flight - before.in_flight, probes.len() as u64);
    // The reads of A answer although the lane is full, and so does a member
    // read whose profile load fails.
    reads_from_published_state(
        &runtime.accounts(),
        "alice",
        &telemetry,
        &group,
        RuntimeOp::ReadQueueBehindSend,
    )
    .await;
    profile_failures_answer_from_published_state(
        &app,
        &runtime.accounts(),
        &account,
        &telemetry,
        &group,
        RuntimeOp::ReadQueueBehindSend,
    )
    .await;
    // The rest wait for a slot, as a host read would.
    let admitting = tokio::spawn({
        let commands = lane.commands.clone();
        async move {
            for command in unadmitted {
                commands.send(command).await.unwrap();
            }
        }
    });
    relay.release_publish();
    timeout(SETTLE, sending)
        .await
        .expect("the released send finishes")
        .unwrap()
        .unwrap();
    timeout(SETTLE, admitting).await.unwrap().unwrap();
    HeldUnit {
        behind: RuntimeOp::ReadQueueBehindSend,
        before,
        probes,
        earlier: 0,
    }
    .all_answered(&telemetry)
    .await;
    runtime.shutdown_and_close().await.unwrap();
}

/// A scheduled convergence pass answers the same reads as startup sync and an
/// explicit catch-up; every other read the worker answers waits for the pass
/// to end, and the reads of A answer through it.
// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
#[cfg(feature = "test-policy-overrides")]
async fn host_reads_wait_behind_a_held_convergence_pass() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(100)
            .with_dev_scheduled_convergence_delay_ms(60_000),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    crate::tests::remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let telemetry = runtime.shared_services().observer.performance().clone();
    runtime.reconcile_accounts().await.unwrap();
    runtime.publish_key_package("bob").await.unwrap();
    let group = runtime
        .create_group(
            "alice",
            "held reads",
            std::slice::from_ref(&bob.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    // The create's Welcome wave runs beside the worker (mdk#3466): Bob must
    // hold the group before its commit reaches him.
    timeout(Duration::from_secs(10), runtime.drain_in_flight_work())
        .await
        .expect("the create's Welcome wave settles")
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    runtime.accept_group_invite("bob", &group).await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    runtime
        .update_group_profile("alice", &group, Some("changed".into()), None)
        .await
        .unwrap();
    // Bob's inbound commit arms a durable pass.
    use cgka_traits::storage::ConvergencePassStorage;
    let storage = app.account_storage("bob").unwrap();
    timeout(Duration::from_secs(30), async {
        while storage.convergence_pass(&group).unwrap().is_none() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the inbound commit arms a convergence pass");
    // Only Bob's worker is held; Alice's publications are done.
    runtime
        .accounts()
        .workers
        .lock()
        .await
        .remove(&alice.account_id_hex)
        .unwrap()
        .shutdown()
        .await;
    let lane = runtime.accounts().worker_lane("bob").await.unwrap();
    let pass = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_scheduled_convergence_barrier(pass.clone());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(120)).await;
    tokio::time::resume();
    timeout(Duration::from_secs(30), pass.wait())
        .await
        .expect("the due pass reaches its hold");
    let held = probe_held_unit(
        &lane,
        &telemetry,
        &group,
        RuntimeOp::ReadQueueBehindConvergence,
    )
    .await;
    reads_from_published_state(
        &runtime.accounts(),
        "bob",
        &telemetry,
        &group,
        RuntimeOp::ReadQueueBehindConvergence,
    )
    .await;
    pass.wait().await;
    held.all_answered(&telemetry).await;
    runtime.shutdown_and_close().await.unwrap();
}

//! Settled-worker regression tests for post-commit storage-work wakes
//! (mdk#2923, mdk#3265).
//!
//! Each test settles a real account worker until its startup passes and
//! housekeeping have armed their hourly floors, then performs a storage write
//! that previously relied on the 15 s watchdog tick (`attachment_worker_demand`
//! insert/update or off-pass `media_files` / `attachment_partial` delete) and
//! proves the worker wakes and handles it before any 15 s watchdog tick fires,
//! with zero `WatchdogMissedWakeAttachmentPass` / `WatchdogMissedWakeHousekeeping`.

use super::*;
use crate::media::file_transfer::MediaFileTransferControl;
use crate::runtime::draft_files::MessageDraftAttachmentFileRequest;
use crate::tests::ScriptedPushRelayClient;
use crate::{AppMessageProjection, MarmotAppRuntime};
use media_store::{Category, MediaCatalog as _};
use storage_sqlite::{
    AttachmentKeepMedia, AttachmentPartialIdentity, AvatarImage, AvatarImageFormat,
    HistoryImportProvenance, ImportedAppEvent, SqliteMediaCatalog,
};

fn runtime_op_snapshot(
    runtime: &MarmotAppRuntime,
    operation: RuntimeOp,
) -> crate::RuntimePerformanceSnapshot {
    runtime
        .app_performance_snapshot()
        .runtime_operations
        .into_iter()
        .find(|snapshot| snapshot.operation == operation)
        .expect("every runtime operation is exported")
}

fn op_count(runtime: &MarmotAppRuntime, operation: RuntimeOp) -> u64 {
    runtime_op_snapshot(runtime, operation).completed
}

const BLOCKING_WORK_WALL_DEADLINE: Duration = Duration::from_secs(30);

fn any_housekeeping_in_flight(runtime: &MarmotAppRuntime) -> bool {
    [
        RuntimeOp::WorkerAttachmentPass,
        RuntimeOp::WorkerPresentationPass,
        RuntimeOp::WorkerMaintenanceCompaction,
        RuntimeOp::WorkerMaintenanceHousekeepingBatch,
        RuntimeOp::WorkerMediaSweep,
        RuntimeOp::WorkerUploadPromotion,
    ]
    .into_iter()
    .any(|op| runtime_op_snapshot(runtime, op).in_flight > 0)
}

struct SettledWorkerFixture {
    _dir: tempfile::TempDir,
    app: MarmotApp,
    runtime: MarmotAppRuntime,
    group: GroupId,
    group_id_hex: String,
    upload_epoch_identity: String,
}

impl SettledWorkerFixture {
    async fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::white_noise()
                .with_device_groups(false)
                .with_allow_loopback_relay_endpoints(true),
        )
        .with_test_relay_client(relay);
        app.account_home()
            .create_account("alice")
            .expect("create alice");

        let mut seed_client = app.client("alice").await.expect("open seed client");
        let group = seed_client
            .create_group("storage-work wake chat", &[])
            .await
            .expect("create group")
            .operation
            .expect("created group id");
        let group_id_hex = hex::encode(group.as_slice());
        let upload_epoch_identity = hex::encode(
            seed_client
                .runtime
                .epoch_pin(&group)
                .expect("epoch pin")
                .identity,
        );
        drop(seed_client);

        let runtime = MarmotAppRuntime::new(app.clone());
        runtime
            .reconcile_accounts()
            .await
            .expect("reconcile alice worker");
        crate::worker_fences::worker_startup_finished(&runtime, "alice")
            .await
            .expect("alice finishes startup");

        let fixture = Self {
            _dir: dir,
            app,
            runtime,
            group,
            group_id_hex,
            upload_epoch_identity,
        };
        fixture.settle_until_idle().await;
        fixture
    }

    /// Waits for any in-flight `spawn_blocking` housekeeping / media-sweep work
    /// to finish without advancing paused Tokio virtual time.
    async fn wait_until_blocking_idle(&self) {
        let deadline = std::time::Instant::now() + BLOCKING_WORK_WALL_DEADLINE;
        loop {
            tokio::task::yield_now().await;
            if !any_housekeeping_in_flight(&self.runtime) {
                // Give a just-woken worker turn one more poll to spawn any
                // chained follow-up blocking work before declaring idle.
                tokio::task::yield_now().await;
                if !any_housekeeping_in_flight(&self.runtime) {
                    return;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "blocking housekeeping or media sweep did not finish within {} s",
                BLOCKING_WORK_WALL_DEADLINE.as_secs()
            );
            std::thread::yield_now();
        }
    }

    /// Waits until `ready()` holds, advancing paused virtual time in `step`
    /// increments (at most `max_steps`) only while no blocking housekeeping or
    /// media-sweep work is in flight.
    async fn wait_with_paused_steps(
        &self,
        what: &str,
        step: Duration,
        max_steps: u32,
        mut ready: impl FnMut() -> bool,
    ) -> bool {
        let wall_deadline = std::time::Instant::now() + BLOCKING_WORK_WALL_DEADLINE;
        let mut virtual_steps = 0_u32;
        loop {
            tokio::task::yield_now().await;
            if ready() {
                return true;
            }
            assert!(
                std::time::Instant::now() < wall_deadline,
                "{what} timed out after {} s waiting on in-flight blocking work",
                BLOCKING_WORK_WALL_DEADLINE.as_secs()
            );
            if any_housekeeping_in_flight(&self.runtime) {
                std::thread::yield_now();
                continue;
            }
            if virtual_steps >= max_steps {
                return false;
            }
            virtual_steps += 1;
            tokio::time::advance(step).await;
        }
    }

    /// Runs startup passes/housekeeping across paused 15 s ticks until two
    /// consecutive ticks run neither `AttachmentPass` nor `Housekeeping`.
    async fn settle_until_idle(&self) {
        let activity = || {
            (
                op_count(&self.runtime, RuntimeOp::WorkerAttachmentPass),
                op_count(&self.runtime, RuntimeOp::WorkerMediaSweep),
                op_count(&self.runtime, RuntimeOp::WorkerMaintenanceCompaction),
                op_count(&self.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch),
            )
        };
        // Wait for initial startup attachment pass and housekeeping batch.
        assert!(
            self.wait_with_paused_steps(
                "startup attachment pass and housekeeping batch",
                Duration::from_millis(25),
                200,
                || {
                    op_count(&self.runtime, RuntimeOp::WorkerAttachmentPass) > 0
                        && op_count(&self.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch)
                            > 0
                        && !any_housekeeping_in_flight(&self.runtime)
                },
            )
            .await,
            "startup attachment pass and housekeeping batch must complete"
        );
        let mut quiet = 0;
        for _ in 0..12 {
            self.wait_until_blocking_idle().await;
            let before = activity();
            let ticks_before = op_count(&self.runtime, RuntimeOp::WorkerMaintenance);
            tokio::time::advance(Duration::from_secs(15)).await;
            assert!(
                self.wait_with_paused_steps(
                    "15 s maintenance watchdog tick",
                    Duration::from_millis(10),
                    50,
                    || op_count(&self.runtime, RuntimeOp::WorkerMaintenance) > ticks_before,
                )
                .await,
                "15 s maintenance watchdog tick must fire"
            );
            self.wait_until_blocking_idle().await;
            quiet = if activity() == before { quiet + 1 } else { 0 };
            if quiet == 2 {
                break;
            }
        }
        assert_eq!(quiet, 2, "worker must settle to hourly idle floors");
        // Advance slightly past the just-completed 15 s watchdog tick so the
        // next tick is ~14 s away when the test runs its action.
        tokio::time::advance(Duration::from_millis(500)).await;
        self.wait_until_blocking_idle().await;
        assert_eq!(
            op_count(&self.runtime, RuntimeOp::WatchdogMissedWakeAttachmentPass),
            0,
            "startup settle must not miss attachment wakes"
        );
        assert_eq!(
            op_count(&self.runtime, RuntimeOp::WatchdogMissedWakeHousekeeping),
            0,
            "startup settle must not miss housekeeping wakes: runs={:?}",
            HOUSEKEEPING_RUNS.lock().unwrap()
        );
    }

    /// Waits until `ready()` holds without advancing paused virtual time across
    /// in-flight blocking work, asserting zero 15 s watchdog ticks fired in the
    /// meantime.
    async fn wait_before_watchdog(&self, what: &str, mut ready: impl FnMut() -> bool) {
        let ticks_before = op_count(&self.runtime, RuntimeOp::WorkerMaintenance);
        if self
            .wait_with_paused_steps(what, Duration::from_millis(20), 100, &mut ready)
            .await
        {
            assert_eq!(
                op_count(&self.runtime, RuntimeOp::WorkerMaintenance),
                ticks_before,
                "{what} must wake before any 15 s watchdog tick fires"
            );
            return;
        }
        panic!(
            "{what} did not wake within 2 s (ticks before={ticks_before}, now={})",
            op_count(&self.runtime, RuntimeOp::WorkerMaintenance)
        );
    }
}

fn sample_imeta_tag(bytes: &[u8]) -> (crate::MediaAttachmentReference, Vec<String>) {
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(bytes);
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    let tag = vec![
        "imeta".into(),
        format!("v {}", reference.version),
        format!("locator blossom-v1 {}", reference.locators[0].value),
        format!("ciphertext_sha256 {}", reference.ciphertext_sha256),
        format!("plaintext_sha256 {}", reference.plaintext_sha256),
        format!("nonce {}", reference.nonce_hex),
        format!("m {}", reference.media_type),
        format!("filename {}", reference.file_name),
    ];
    (reference, tag)
}

/// Receiving a plain message with an attachment in an already-mirrored chat
/// (`direction = "received"`, `NativeAutomatic` mode) inserts into
/// `attachment_worker_demand` via SQLite trigger and must wake the settled
/// worker's `AttachmentPass` immediately without relying on the 15 s watchdog.
#[tokio::test(start_paused = true)]
async fn native_automatic_received_attachment_wakes_settled_worker_without_watchdog() {
    let f = SettledWorkerFixture::start().await;
    let storage = f.app.account_storage("alice").expect("alice storage");
    let app_storage = storage.app_storage();

    let pass_before = op_count(&f.runtime, RuntimeOp::WorkerAttachmentPass);
    let (_, tag) = sample_imeta_tag(b"received attachment in existing chat");
    let msg_id = "aa".repeat(32);
    let src_id = "bb".repeat(32);

    f.app
        .record_account_app_event(
            "alice",
            &AppMessageProjection {
                group_id_hex: f.group_id_hex.clone(),
                message_id_hex: msg_id.clone(),
                source_message_id_hex: Some(src_id),
                source_epoch: Some(0),
                direction: "received".into(),
                sender: "33".repeat(32),
                plaintext: String::new(),
                kind: 9,
                tags: vec![tag],
                recorded_at: Some(crate::unix_now_seconds()),
                retention: None,
                origin_commit_id: None,
                authority: None,
                moderation_grant: false,
            },
        )
        .expect("record received attachment message");

    f.wait_before_watchdog("received attachment demand", || {
        op_count(&f.runtime, RuntimeOp::WorkerAttachmentPass) > pass_before
            && app_storage
                .attachment_worker_demands(16)
                .expect("read demands")
                .is_empty()
    })
    .await;
    f.wait_until_blocking_idle().await;

    // Cross a 15 s watchdog tick and confirm zero missed attachment wakes.
    tokio::time::sleep(Duration::from_secs(16)).await;
    f.wait_until_blocking_idle().await;
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WatchdogMissedWakeAttachmentPass),
        0,
        "received attachment in existing chat must not trip WatchdogMissedWakeAttachmentPass"
    );

    drop(app_storage);
    drop(storage);
    f.runtime.shutdown_and_close().await.unwrap();
}

/// Importing sibling history with an attachment (`import_account_app_events`)
/// inserts into `attachment_worker_demand` via SQLite trigger and must wake the
/// settled worker's `AttachmentPass` without relying on the 15 s watchdog.
#[tokio::test(start_paused = true)]
async fn history_import_attachment_wakes_settled_worker_without_watchdog() {
    let f = SettledWorkerFixture::start().await;
    let storage = f.app.account_storage("alice").expect("alice storage");
    let app_storage = storage.app_storage();

    let pass_before = op_count(&f.runtime, RuntimeOp::WorkerAttachmentPass);
    let (_, tag) = sample_imeta_tag(b"imported history attachment");
    let imported = ImportedAppEvent {
        message_id_hex: "cc".repeat(32),
        source_epoch: 0,
        sender: "44".repeat(32),
        plaintext: String::new(),
        kind: 9,
        tags: vec![tag],
        created_at: crate::unix_now_seconds(),
        retention: None,
        moderation_grant: None,
        file_keys: Vec::new(),
    };
    let (count, _, _) = f
        .app
        .import_account_app_events(
            "alice",
            &f.group_id_hex,
            &HistoryImportProvenance::Device([7u8; 32]),
            &[imported],
            &[],
        )
        .expect("import history event with attachment");
    assert_eq!(count, 1);

    f.wait_before_watchdog("imported history attachment demand", || {
        op_count(&f.runtime, RuntimeOp::WorkerAttachmentPass) > pass_before
            && app_storage
                .attachment_worker_demands(16)
                .expect("read demands")
                .is_empty()
    })
    .await;
    f.wait_until_blocking_idle().await;

    tokio::time::sleep(Duration::from_secs(16)).await;
    f.wait_until_blocking_idle().await;
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WatchdogMissedWakeAttachmentPass),
        0,
        "history import attachment must not trip WatchdogMissedWakeAttachmentPass"
    );

    drop(app_storage);
    drop(storage);
    f.runtime.shutdown_and_close().await.unwrap();
}

/// Trigger-driven off-pass deletes from `media_files` (`clear_avatar_cache`,
/// clearing a file-backed draft) and `attachment_partial` (partial-only scrub)
/// must each wake settled hourly `Housekeeping` and `AttachmentPass`
/// (`WorkerMediaSweep`) promptly without relying on the 15 s watchdog.
#[tokio::test(start_paused = true)]
async fn off_pass_media_deletions_wake_housekeeping_and_media_sweep_without_watchdog() {
    let f = SettledWorkerFixture::start().await;
    let storage = f.app.account_storage("alice").expect("alice storage");
    let app_storage = storage.app_storage();
    let media = f
        .app
        .account_media_store("alice", &storage)
        .expect("media store");

    // --- Case 1: clear_avatar_cache (avatar_assets -> avatar_file_refs -> media_files) ---
    let now = crate::unix_now_seconds();
    let avatar_ref = app_storage
        .request_avatar_acquisition(
            "chat:wake-avatar",
            &crate::SelectedAvatar::RemoteImage {
                url: "https://example.com/avatar.png".into(),
                cache_key: "wake-avatar".into(),
            },
            true,
        )
        .expect("request avatar")
        .expect("avatar asset ref");
    let avatar_job = app_storage
        .claim_avatar_acquisition(now)
        .expect("claim avatar")
        .expect("claimed avatar");
    let avatar_img =
        AvatarImage::new(vec![0x5a; 2048], AvatarImageFormat::Png, 16, 16).expect("avatar image");
    let stored = crate::media::avatar_files::store_acquired(
        &app_storage,
        &media,
        0,
        &|| Ok(u64::MAX / 2),
        &avatar_job,
        &avatar_img,
        None,
    )
    .expect("store file-backed avatar");
    assert_eq!(stored, crate::media::avatar_files::StoredAvatar::Stored);
    let avatar_file_id = app_storage
        .read_avatar(&avatar_ref, now)
        .expect("read avatar")
        .file
        .expect("file-backed avatar")
        .id;
    assert!(media.path(&avatar_file_id).exists());

    // Settle after seeding the avatar.
    f.settle_until_idle().await;
    let batch_before = op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch);
    let sweep_before = op_count(&f.runtime, RuntimeOp::WorkerMediaSweep);

    f.runtime
        .clear_avatar_cache("alice")
        .await
        .expect("clear avatar cache");

    f.wait_before_watchdog("clear_avatar_cache housekeeping + media sweep", || {
        op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch) > batch_before
            && op_count(&f.runtime, RuntimeOp::WorkerMediaSweep) > sweep_before
            && !media.path(&avatar_file_id).exists()
    })
    .await;
    f.wait_until_blocking_idle().await;

    // --- Case 2: clearing a file-backed draft (message_draft_attachments -> media_files) ---
    let source_path = f._dir.path().join("draft-payload.bin");
    fs_private::write_private(&source_path, &vec![0x42u8; 4096]).expect("write draft source file");
    let initial_draft = f
        .runtime
        .selected_message_draft("alice", &f.group_id_hex)
        .expect("selected draft");
    let staged_draft = f
        .runtime
        .stage_message_draft_attachment_file(
            "alice",
            initial_draft.revision,
            MessageDraftAttachmentFileRequest {
                id: "draft-att-1".into(),
                source_path: source_path.to_string_lossy().into_owned(),
                expected_size: Some(4096),
                file_name: "draft-payload.bin".into(),
                media_type: "application/octet-stream".into(),
                dim: None,
                thumbhash: None,
                duration_seconds: None,
                waveform_samples: Vec::new(),
            },
            Arc::new(MediaFileTransferControl::default()),
        )
        .await
        .expect("stage file-backed draft attachment");

    f.settle_until_idle().await;
    let batch_before = op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch);
    let sweep_before = op_count(&f.runtime, RuntimeOp::WorkerMediaSweep);

    f.runtime
        .clear_message_draft_if_revision("alice", &staged_draft.revision)
        .expect("clear file-backed draft");

    f.wait_before_watchdog("file-backed draft clear housekeeping + media sweep", || {
        op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch) > batch_before
            && op_count(&f.runtime, RuntimeOp::WorkerMediaSweep) > sweep_before
    })
    .await;
    f.wait_until_blocking_idle().await;

    // --- Case 3: partial-only scrub (attachment_partial DELETE, no media_files row) ---
    let (att_ref, tag) = sample_imeta_tag(b"partial-only scrub attachment");
    let msg_id = "dd".repeat(32);
    let src_id = "ee".repeat(32);
    let ctrl_id = "ff".repeat(32);
    let now = crate::unix_now_seconds();
    app_storage
        .record_app_event(&storage_sqlite::StoredAppEvent {
            group_id_hex: f.group_id_hex.clone(),
            message_id_hex: msg_id.clone(),
            source_message_id_hex: Some(src_id.clone()),
            source_epoch: Some(0),
            direction: "received".into(),
            sender: "55".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![tag],
            recorded_at: now,
            received_at: now,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .expect("record event for partial scrub");
    let demand = app_storage
        .attachment_worker_demands(16)
        .expect("demands")
        .into_iter()
        .find(|d| d.entry.message_id_hex == msg_id)
        .expect("demand for partial scrub");
    let digest = crate::media::media_hash_from_reference(&att_ref).expect("digest");
    app_storage
        .request_automatic_acquisition(&demand.group_id_hex, &demand.entry, digest, now)
        .expect("request acquisition");
    app_storage
        .acknowledge_attachment_worker_demand(&demand)
        .expect("ack demand");
    let asset = app_storage
        .due_attachment_acquisitions(now, 16)
        .expect("due acquisitions")
        .into_iter()
        .find(|a| {
            app_storage
                .prepare_attachment_acquisition(a, now)
                .ok()
                .flatten()
                .is_some_and(|s| s.message_id_hex == msg_id)
        })
        .expect("due asset");
    let job = app_storage
        .claim_attachment_acquisition(&asset, now, now + 600)
        .expect("claim")
        .expect("claimed job");
    let identity = AttachmentPartialIdentity {
        ciphertext_digest: [0x11; 32],
        locator_digest: [0x22; 32],
        etag: "\"partial-scrub\"".into(),
        total: 1024,
    };
    let target = app_storage.attachment_checkpoint(&job, identity, crate::unix_now_seconds);
    let media = f
        .app
        .account_media_store("alice", &storage)
        .expect("media store");
    assert!(
        media
            .checkpoint_append(&target, 0, &[0u8; 64])
            .expect("insert attachment_partial row")
    );

    // Settle after seeding the partial checkpoint so the subsequent peer-delete
    // cascade (`message_timeline` -> `attachment_acquisition` -> `attachment_partial`,
    // with zero `media_files` rows) fires against an idle hourly worker.
    f.settle_until_idle().await;
    let cleanup_before = app_storage
        .media_cleanup_epoch()
        .expect("cleanup epoch before");
    let sw_before = f.app.storage_work_media_cleanup("alice");
    let batch_before = op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch);
    let sweep_before = op_count(&f.runtime, RuntimeOp::WorkerMediaSweep);

    // Record a peer delete targeting msg_id; `attachment_acquisition_source_UPDATE`
    // deletes `attachment_acquisition`, cascading to `attachment_partial` (no `media_files` row).
    app_storage
        .record_app_event(&storage_sqlite::StoredAppEvent {
            group_id_hex: f.group_id_hex.clone(),
            message_id_hex: ctrl_id.clone(),
            source_message_id_hex: Some("fe".repeat(32)),
            source_epoch: Some(1),
            direction: "received".into(),
            sender: "55".repeat(32),
            plaintext: String::new(),
            kind: 5,
            tags: vec![vec!["e".into(), msg_id.clone()]],
            recorded_at: now + 1,
            received_at: now + 1,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .expect("record delete control event");
    let cleanup_after = app_storage
        .media_cleanup_epoch()
        .expect("cleanup epoch after");
    let sw_after = f.app.storage_work_media_cleanup("alice");
    assert!(
        cleanup_after > cleanup_before && sw_after > sw_before,
        "partial-only peer delete must increment media_cleanup_epoch ({cleanup_before}->{cleanup_after}) \
         and storage_work ({sw_before}->{sw_after})"
    );

    f.wait_before_watchdog("partial-only delete housekeeping + media sweep", || {
        op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch) > batch_before
            && op_count(&f.runtime, RuntimeOp::WorkerMediaSweep) > sweep_before
    })
    .await;
    f.wait_until_blocking_idle().await;

    // Cross a 15 s watchdog tick and confirm zero missed wakes across all three cases.
    tokio::time::sleep(Duration::from_secs(16)).await;
    f.wait_until_blocking_idle().await;
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WatchdogMissedWakeHousekeeping),
        0,
        "off-pass media deletions must not trip WatchdogMissedWakeHousekeeping"
    );
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WatchdogMissedWakeAttachmentPass),
        0,
        "off-pass media deletions must not trip WatchdogMissedWakeAttachmentPass"
    );

    drop(app_storage);
    drop(storage);
    f.runtime.shutdown_and_close().await.unwrap();
}

/// Self-cleanup performed inside housekeeping / media sweep must settle back to
/// idle with zero spin loops, and `pause_maintenance` must keep gating
/// `Job::Housekeeping` even when off-pass media deletions commit.
#[tokio::test(start_paused = true)]
async fn self_cleanup_settles_without_spin_loop_and_pause_maintenance_gates_housekeeping() {
    let f = SettledWorkerFixture::start().await;
    let storage = f.app.account_storage("alice").expect("alice storage");
    let app_storage = storage.app_storage();

    // Trigger an abandoned-pending delete inside `media_files`, wait for the
    // wake to run housekeeping + media sweep, then prove multiple idle 15 s
    // ticks do NOT spin or re-trigger either job.
    let catalog = SqliteMediaCatalog::new(app_storage.clone());
    let file_id = media_store::FileId([0x88; 16]);
    catalog
        .insert_pending(&media_store::NewFile {
            id: file_id,
            key: media_store::FileKey::from_bytes([0x33; 32]),
            category: Category::Retained,
            byte_len: 16,
            digest: [0x44; 32],
            created_at: 1,
        })
        .expect("insert pending");

    let batch_before = op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch);
    let sweep_before = op_count(&f.runtime, RuntimeOp::WorkerMediaSweep);
    assert!(catalog.abandon_pending(file_id).expect("abandon pending"));

    f.wait_before_watchdog("abandoned media cleanup wake", || {
        op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch) > batch_before
            && op_count(&f.runtime, RuntimeOp::WorkerMediaSweep) > sweep_before
    })
    .await;
    f.wait_until_blocking_idle().await;

    // One 15 s tick lets AttachmentPass's media_sweep completion poll settle back to 1 h.
    tokio::time::sleep(Duration::from_secs(16)).await;
    f.wait_until_blocking_idle().await;

    let idle_snapshot = || {
        (
            op_count(&f.runtime, RuntimeOp::WorkerAttachmentPass),
            op_count(&f.runtime, RuntimeOp::WorkerMediaSweep),
            op_count(&f.runtime, RuntimeOp::WorkerMaintenanceCompaction),
            op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch),
        )
    };
    let settled = idle_snapshot();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(15)).await;
        f.wait_until_blocking_idle().await;
        assert_eq!(
            idle_snapshot(),
            settled,
            "settled worker must not spin in a self-wake loop after media cleanup"
        );
    }

    // Now pause maintenance and commit another media delete: Housekeeping must
    // stay gated while paused and must NOT trip WatchdogMissedWakeHousekeeping,
    // then run promptly once maintenance resumes.
    f.runtime.pause_maintenance("alice").await.expect("pause");
    let compaction_paused = op_count(&f.runtime, RuntimeOp::WorkerMaintenanceCompaction);
    let batch_paused = op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch);
    let file_id_2 = media_store::FileId([0x99; 16]);
    catalog
        .insert_pending(&media_store::NewFile {
            id: file_id_2,
            key: media_store::FileKey::from_bytes([0x55; 32]),
            category: Category::Retained,
            byte_len: 16,
            digest: [0x66; 32],
            created_at: 2,
        })
        .expect("insert second pending");
    assert!(
        catalog
            .abandon_pending(file_id_2)
            .expect("abandon second pending")
    );

    // Set keep-media forever so hourly keep-media isn't the trigger.
    app_storage
        .set_attachment_keep_media(AttachmentKeepMedia::Forever)
        .expect("keep media forever");

    tokio::time::sleep(Duration::from_secs(16)).await;
    f.wait_until_blocking_idle().await;
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WorkerMaintenanceCompaction),
        compaction_paused,
        "pause_maintenance must keep compaction gated across media-cleanup wakes"
    );
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch),
        batch_paused,
        "pause_maintenance must keep housekeeping reclaim gated across media-cleanup wakes"
    );
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WatchdogMissedWakeHousekeeping),
        0,
        "paused media-cleanup wake must not trip WatchdogMissedWakeHousekeeping"
    );

    // Resuming maintenance must promptly run housekeeping for the deferred delete.
    f.runtime.resume_maintenance("alice").await.expect("resume");
    f.wait_before_watchdog("resume_maintenance deferred media cleanup", || {
        op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch) > batch_paused
    })
    .await;
    f.wait_until_blocking_idle().await;
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WatchdogMissedWakeHousekeeping),
        0
    );

    drop(app_storage);
    drop(storage);
    f.runtime.shutdown_and_close().await.unwrap();
}

/// Confirming a sent message that consumes a file-backed draft deletes the
/// draft's `media_files` row on the engine's separate SQLite connection
/// (`engine_storage`, leaving `account_storage.media_cleanup_epoch()`
/// unchanged). The observer registered on `engine_storage` must advance the
/// account's post-commit `storage_work_media_cleanup` counter and run both
/// `WorkerMaintenanceHousekeepingBatch` and `WorkerMediaSweep` promptly before
/// any 15 s watchdog tick.
#[tokio::test(start_paused = true)]
async fn engine_storage_draft_confirm_delete_wakes_housekeeping_and_media_sweep_without_watchdog() {
    let f = SettledWorkerFixture::start().await;
    let storage = f.app.account_storage("alice").expect("alice storage");
    let app_storage = storage.app_storage();

    // Stage a file-backed draft attachment and save non-empty draft text.
    let payload = vec![0x55u8; 4096];
    let (mut attachment_ref, _) = sample_imeta_tag(&payload);
    attachment_ref.source_epoch = 0;
    attachment_ref.source_epoch_identity = Some(f.upload_epoch_identity.clone());
    attachment_ref.file_name = "engine-draft-payload.bin".into();
    attachment_ref.media_type = "application/octet-stream".into();
    let source_path = f._dir.path().join("engine-draft-payload.bin");
    fs_private::write_private(&source_path, &payload).expect("write draft file");
    let initial_draft = f
        .runtime
        .selected_message_draft("alice", &f.group_id_hex)
        .expect("selected draft");
    let staged = f
        .runtime
        .stage_message_draft_attachment_file(
            "alice",
            initial_draft.revision,
            MessageDraftAttachmentFileRequest {
                id: "engine-draft-att".into(),
                source_path: source_path.to_string_lossy().into_owned(),
                expected_size: Some(payload.len() as u64),
                file_name: "engine-draft-payload.bin".into(),
                media_type: "application/octet-stream".into(),
                dim: None,
                thumbhash: None,
                duration_seconds: None,
                waveform_samples: Vec::new(),
            },
            Arc::new(MediaFileTransferControl::default()),
        )
        .await
        .expect("stage file-backed draft attachment");
    let saved = f
        .runtime
        .save_message_draft_inputs_if_revision(
            "alice",
            &staged.revision,
            "confirming draft on engine_storage",
            None,
            vec![crate::MessageDraftAttachmentInput::Retained(
                "engine-draft-att".into(),
            )],
        )
        .expect("save draft text keeping staged file attachment");
    assert_eq!(
        app_storage
            .message_draft_attachment_files(&f.group_id_hex)
            .expect("draft files")
            .len(),
        1
    );

    f.settle_until_idle().await;
    let app_epoch_before = app_storage.media_cleanup_epoch().expect("app epoch before");
    let sw_before = f.app.storage_work_media_cleanup("alice");
    let batch_before = op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch);
    let sweep_before = op_count(&f.runtime, RuntimeOp::WorkerMediaSweep);

    // Sending the draft confirms it inside the engine's own `engine_storage`
    // transaction (`accept_confirmed_event`), deleting `message_drafts` ->
    // `message_draft_attachments` -> `media_files` on `engine_storage` alone.
    f.runtime
        .send_message_draft("alice", &f.group, saved.revision, vec![attachment_ref])
        .await
        .expect("send message draft");

    assert_eq!(
        app_storage.media_cleanup_epoch().expect("app epoch after"),
        app_epoch_before,
        "draft-confirm media_files delete ran on engine_storage, not account_storage"
    );
    assert!(
        f.app.storage_work_media_cleanup("alice") > sw_before,
        "engine_storage observer must advance per-account storage_work_media_cleanup"
    );

    f.wait_before_watchdog(
        "engine_storage draft-confirm housekeeping + media sweep",
        || {
            op_count(&f.runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch) > batch_before
                && op_count(&f.runtime, RuntimeOp::WorkerMediaSweep) > sweep_before
        },
    )
    .await;
    f.wait_until_blocking_idle().await;

    tokio::time::sleep(Duration::from_secs(16)).await;
    f.wait_until_blocking_idle().await;
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WatchdogMissedWakeHousekeeping),
        0
    );
    assert_eq!(
        op_count(&f.runtime, RuntimeOp::WatchdogMissedWakeAttachmentPass),
        0
    );

    drop(app_storage);
    drop(storage);
    f.runtime.shutdown_and_close().await.unwrap();
}

/// On a `CursorPersistence::Frozen` runtime (e.g. an iOS NSE wake process),
/// post-commit storage-work notifications for `attachment_worker_demand` and
/// `media_files` deletions must not wake `AttachmentPass` or `Housekeeping`
/// turns (mdk#2923, mdk#3265).
#[tokio::test(start_paused = true)]
async fn frozen_worker_ignores_storage_work_wakes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise()
            .with_device_groups(false)
            .with_allow_loopback_relay_endpoints(true)
            .with_cursor_persistence(crate::CursorPersistence::Frozen),
    )
    .with_test_relay_client(relay);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let mut seed_client = app.client("alice").await.expect("open seed client");
    let group = seed_client
        .create_group("frozen storage-work chat", &[])
        .await
        .expect("create group")
        .operation
        .expect("created group id");
    let group_id_hex = hex::encode(group.as_slice());
    drop(seed_client);

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime
        .reconcile_accounts()
        .await
        .expect("reconcile frozen alice worker");
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .expect("frozen alice finishes startup");

    // Wait for the initial startup scheduled AttachmentPass and Housekeeping
    // turns to finish before sampling baselines so delayed startup spans
    // cannot land after the baseline (command fences have higher priority than
    // scheduled jobs in the biased worker select!).
    for _ in 0..64 {
        if op_count(&runtime, RuntimeOp::WorkerAttachmentPass) > 0
            && op_count(&runtime, RuntimeOp::WorkerMaintenanceCompaction) > 0
            && !any_housekeeping_in_flight(&runtime)
        {
            break;
        }
        tokio::time::sleep_until(tokio::time::Instant::now() + Duration::from_millis(25)).await;
    }
    assert!(
        op_count(&runtime, RuntimeOp::WorkerAttachmentPass) > 0
            && op_count(&runtime, RuntimeOp::WorkerMaintenanceCompaction) > 0,
        "startup scheduled AttachmentPass and Housekeeping must finish before sampling baselines"
    );
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .expect("frozen worker settles");

    let storage = app.account_storage("alice").expect("alice storage");
    let app_storage = storage.app_storage();

    // Seed a pending media file first so we can delete it after recording
    // baselines.
    let catalog = SqliteMediaCatalog::new(app_storage.clone());
    let file_id = media_store::FileId([0x77; 16]);
    catalog
        .insert_pending(&media_store::NewFile {
            id: file_id,
            key: media_store::FileKey::from_bytes([0x11; 32]),
            category: Category::Retained,
            byte_len: 16,
            digest: [0x22; 32],
            created_at: 1,
        })
        .expect("insert pending media file");
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .expect("worker round trip before mutations");

    let storage_work_rx = app.subscribe_storage_work("alice");
    let pass_before = op_count(&runtime, RuntimeOp::WorkerAttachmentPass);
    let compact_before = op_count(&runtime, RuntimeOp::WorkerMaintenanceCompaction);
    let batch_before = op_count(&runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch);
    let demand_before = storage_work_rx.borrow().attachment_demand;
    let cleanup_before = storage_work_rx.borrow().media_cleanup;

    // 1. Trigger a `media_files` deletion (media cleanup wake).
    assert!(catalog.abandon_pending(file_id).expect("abandon pending"));
    assert!(
        storage_work_rx.borrow().media_cleanup > cleanup_before,
        "abandoning a pending file must advance storage_work media_cleanup"
    );

    // 2. Trigger an `attachment_worker_demand` insert (attachment demand wake).
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"frozen-demand");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    let tag = vec![
        "imeta".into(),
        format!("v {}", reference.version),
        format!("locator blossom-v1 {}", reference.locators[0].value),
        format!("ciphertext_sha256 {}", reference.ciphertext_sha256),
        format!("plaintext_sha256 {}", reference.plaintext_sha256),
        format!("nonce {}", reference.nonce_hex),
        format!("m {}", reference.media_type),
        format!("filename {}", reference.file_name),
    ];
    app.record_account_app_event(
        "alice",
        &AppMessageProjection {
            group_id_hex,
            message_id_hex: "dd".repeat(32),
            source_message_id_hex: Some("ee".repeat(32)),
            source_epoch: Some(0),
            direction: "received".into(),
            sender: "33".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![tag],
            recorded_at: Some(crate::unix_now_seconds()),
            retention: None,
            origin_commit_id: None,
            authority: None,
            moderation_grant: false,
        },
    )
    .expect("record received attachment message");
    assert!(
        storage_work_rx.borrow().attachment_demand > demand_before,
        "recording a received attachment must advance storage_work attachment_demand"
    );

    // Give the worker several paused timer barriers + round trips: neither
    // AttachmentPass nor Housekeeping/Compaction may run on a Frozen worker.
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(15)).await;
        tokio::time::sleep_until(tokio::time::Instant::now() + Duration::from_millis(1)).await;
        tokio::time::sleep_until(tokio::time::Instant::now() + Duration::from_millis(1)).await;
        crate::worker_fences::worker_round_trip(&runtime, "alice")
            .await
            .expect("frozen worker round trip");
    }

    assert_eq!(
        op_count(&runtime, RuntimeOp::WorkerAttachmentPass),
        pass_before,
        "Frozen worker must ignore attachment_worker_demand storage-work wakes"
    );
    assert_eq!(
        op_count(&runtime, RuntimeOp::WorkerMaintenanceCompaction),
        compact_before,
        "Frozen worker must ignore media_cleanup storage-work wakes for compaction"
    );
    assert_eq!(
        op_count(&runtime, RuntimeOp::WorkerMaintenanceHousekeepingBatch),
        batch_before,
        "Frozen worker must not run housekeeping batches after storage-work wakes"
    );

    drop(app_storage);
    drop(storage);
    runtime.shutdown_and_close().await.unwrap();
}

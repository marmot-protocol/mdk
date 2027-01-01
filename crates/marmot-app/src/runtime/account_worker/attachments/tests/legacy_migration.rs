//! The maintenance tick's legacy body migration (mdk#2314 step 6): one batch
//! on the blocking pool, with the account's policy and free space, waking
//! attachment observers with a state change when it finishes.
use super::*;
use crate::media::attachment_resume::test_free_space;

/// One maintenance batch moves a legacy body into the media store, still
/// readable, and wakes observers with a state change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_maintenance_batch_moves_a_legacy_body_and_wakes_observers() {
    let (dir, client, storage, _reference) = offline_fixture().await;
    test_free_space::set(dir.path(), 1 << 40);
    let plaintext = b"retained worker bytes";
    let now = crate::unix_now_seconds();
    admit_demands(&storage.app_storage(), now, false).unwrap();
    let asset = storage
        .app_storage()
        .due_attachment_acquisitions(now, 1)
        .unwrap()
        .remove(0);
    let job = storage
        .app_storage()
        .claim_attachment_acquisition(&asset, now, now + 60)
        .unwrap()
        .unwrap();
    assert_eq!(
        storage
            .app_storage()
            .complete_attachment_acquisition(&job, plaintext, now, u64::MAX / 2)
            .unwrap(),
        storage_sqlite::AttachmentPublishResult::Published
    );
    let shared = RuntimeSharedServices::default();
    let observer = shared.attachment_updates.subscribe();
    let mut admission = Admission::default();

    spawn_legacy_migration(&client, &shared, &mut admission, false);
    admission.legacy_migration.take().unwrap().await.unwrap();

    assert!(
        observer.has_changed().unwrap(),
        "completion wakes observers"
    );
    assert!(*observer.borrow() > 0, "as a state change");
    assert_eq!(storage.app_storage().legacy_attachment_bytes().unwrap(), 0);
    let read = read_retained(&storage, &client.app, "alice", &asset, now, 0, 1024)
        .unwrap()
        .unwrap();
    assert_eq!(read.as_slice(), plaintext);
    assert!(matches!(
        storage
            .app_storage()
            .retained_attachment_read(&asset, now, 0, 16)
            .unwrap(),
        Some(storage_sqlite::RetainedAttachmentRead::MediaFile(_))
    ));
    test_free_space::clear(dir.path());
}

/// The maintenance tick's compaction runs once per worker ownership, awaited
/// off the worker's async thread, and wakes observers with a state change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_maintenance_tick_compacts_the_database_once() {
    let (dir, client, storage, _reference) = offline_fixture().await;
    test_free_space::set(dir.path(), 1 << 40);
    storage
        .app_storage()
        .make_non_incremental_for_test()
        .unwrap();
    {
        // Free pages inside the database, as moved or removed bodies leave.
        let conn = super::retention_fault_connection(&client.app);
        conn.execute_batch(
            "CREATE TABLE compaction_filler(body BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1000)
             INSERT INTO compaction_filler SELECT randomblob(4000) FROM n;
             DROP TABLE compaction_filler;",
        )
        .unwrap();
    }
    let before = storage.app_storage().database_space().unwrap();
    assert!(!before.incremental);
    assert!(before.free_bytes() >= 3_000_000);
    let shared = RuntimeSharedServices::default();
    let observer = shared.attachment_updates.subscribe();
    let mut admission = Admission::default();

    maintenance_tick(&client, &shared, &mut admission).await;
    assert!(admission.compaction_attempted);
    assert!(observer.has_changed().unwrap(), "observers hear of it");
    assert!(*observer.borrow() > 0, "as a state change");
    let after = storage.app_storage().database_space().unwrap();
    assert!(after.incremental);
    assert!(after.file_bytes() < before.file_bytes());
    test_free_space::clear(dir.path());
}

/// A compaction that rolls back (here: another connection holds the write
/// lock) leaves the database as it was and is not tried again on the next
/// tick, only once its spacing has passed, where it completes. It does not
/// use up the worker's one attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rolled_back_compaction_is_tried_again_later() {
    let (dir, client, storage, _reference) = offline_fixture().await;
    test_free_space::set(dir.path(), 1 << 40);
    storage
        .app_storage()
        .make_non_incremental_for_test()
        .unwrap();
    let writer = super::retention_fault_connection(&client.app);
    writer
        .execute_batch(
            "CREATE TABLE compaction_filler(body BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1000)
             INSERT INTO compaction_filler SELECT randomblob(4000) FROM n;
             DROP TABLE compaction_filler;",
        )
        .unwrap();
    let shared = RuntimeSharedServices::default();
    let mut admission = Admission::default();

    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    maintenance_tick(&client, &shared, &mut admission).await;
    assert!(!admission.compaction_attempted);
    assert_eq!(admission.compaction_rollbacks, 1);
    assert!(!storage.app_storage().database_space().unwrap().incremental);

    writer.execute_batch("COMMIT").unwrap();
    maintenance_tick(&client, &shared, &mut admission).await;
    assert!(
        !storage.app_storage().database_space().unwrap().incremental,
        "not before its spacing has passed"
    );
    let past = tokio::time::Instant::now() - Duration::from_secs(1);
    admission.compaction_retry_at = Some(past);
    admission.latches.recheck_due = Some(past);
    maintenance_tick(&client, &shared, &mut admission).await;
    assert!(admission.compaction_attempted);
    assert!(storage.app_storage().database_space().unwrap().incremental);
    test_free_space::clear(dir.path());
}

/// The compaction check runs on every batch while a migration is owed, not
/// only on the hourly recheck: the batch that moves a legacy body frees its
/// pages, then sees them, so the compaction follows on that tick instead of
/// up to an hour later (mdk#2923).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tick_that_finishes_the_migration_flags_the_compaction() {
    use std::sync::atomic::Ordering;
    let body = vec![7u8; 4 << 20];
    let (dir, client, storage, _reference) = offline_fixture_with(&body).await;
    let app_storage = storage.app_storage();
    app_storage.make_non_incremental_for_test().unwrap();
    // A legacy body large enough that moving it leaves the database
    // mostly free pages.
    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, false).unwrap();
    let asset = app_storage
        .due_attachment_acquisitions(now, 1)
        .unwrap()
        .remove(0);
    let job = app_storage
        .claim_attachment_acquisition(&asset, now, now + 60)
        .unwrap()
        .unwrap();
    assert_eq!(
        app_storage
            .complete_attachment_acquisition(&job, &body, now, u64::MAX / 2)
            .unwrap(),
        storage_sqlite::AttachmentPublishResult::Published
    );
    let shared = RuntimeSharedServices::default();
    let mut admission = Admission::default();

    // No free space: the migration pauses, so the first check is not due.
    test_free_space::set(dir.path(), 0);
    maintenance_tick(&client, &shared, &mut admission).await;
    assert!(app_storage.legacy_attachment_bytes().unwrap() > 0);
    assert!(!admission.compaction_due.load(Ordering::Acquire));
    assert!(!app_storage.database_space().unwrap().incremental);
    assert!(
        admission
            .latches
            .recheck_due
            .is_some_and(|due| due > tokio::time::Instant::now()),
        "the hourly recheck is not due on the next tick"
    );

    test_free_space::set(dir.path(), 1 << 40);
    maintenance_tick(&client, &shared, &mut admission).await;
    assert_eq!(app_storage.legacy_attachment_bytes().unwrap(), 0);
    assert!(admission.latches.legacy_bodies_done.load(Ordering::Acquire));
    assert!(admission.compaction_attempted, "flagged and compacted");
    assert!(app_storage.database_space().unwrap().incremental);
    test_free_space::clear(dir.path());
}

/// A rolled-back compaction waits 1 minute before its next attempt, then 10
/// minutes; the third rollback ends the attempts for this worker (mdk#2923).
#[test]
fn compaction_rollbacks_are_spaced_1_min_then_10_min() {
    use crate::media::storage_compaction::CompactionAttempt;
    let mut admission = Admission::default();
    let waits = |admission: &Admission| {
        admission
            .compaction_retry_at
            .unwrap()
            .duration_since(tokio::time::Instant::now())
    };
    admission.record_compaction(CompactionAttempt::NotDue);
    assert!(!admission.compaction_attempted);
    admission.record_compaction(CompactionAttempt::RolledBack);
    assert!(!admission.compaction_attempted);
    assert!((Duration::from_secs(59)..=Duration::from_secs(60)).contains(&waits(&admission)));
    assert_eq!(admission.latches.recheck_due, admission.compaction_retry_at);
    admission.record_compaction(CompactionAttempt::RolledBack);
    assert!(!admission.compaction_attempted);
    assert!((Duration::from_secs(599)..=Duration::from_secs(600)).contains(&waits(&admission)));
    let last = admission.compaction_retry_at;
    admission.record_compaction(CompactionAttempt::RolledBack);
    assert!(
        admission.compaction_attempted,
        "the third ends the attempts"
    );
    assert_eq!(admission.compaction_retry_at, last);

    let mut fresh = Admission::default();
    fresh.record_compaction(CompactionAttempt::Done);
    assert!(
        fresh.compaction_attempted,
        "a completed one is not repeated"
    );
}

/// One maintenance tick's storage work, as the worker runs it: the
/// maintenance task (migration batch, reclaim, compaction check), then the
/// compaction the worker waits for only when the task found it due.
async fn maintenance_tick(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    admission: &mut Admission,
) {
    spawn_legacy_migration(client, shared, admission, false);
    if let Some(task) = admission.legacy_migration.take() {
        task.await.unwrap();
    }
    compact_if_due(client, shared, admission).await;
}

/// A new account database is incremental: the maintenance task never finds
/// a compaction due, so the worker never waits for one.
#[test]
fn a_tick_with_nothing_to_compact_does_not_make_the_worker_wait() {
    one_blocking_thread_runtime().block_on(async {
        let (dir, client, storage, _reference) = offline_fixture().await;
        test_free_space::set(dir.path(), 1 << 40);
        assert!(storage.app_storage().database_space().unwrap().incremental);
        let shared = RuntimeSharedServices::default();
        let mut admission = Admission::default();
        spawn_legacy_migration(&client, &shared, &mut admission, false);
        admission.legacy_migration.take().unwrap().await.unwrap();
        let release = hold_blocking_thread().await;
        assert!(
            futures::poll!(Box::pin(compact_if_due(&client, &shared, &mut admission))).is_ready()
        );
        release.send(()).unwrap();
        assert!(
            !admission
                .compaction_due
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert!(!admission.compaction_attempted);
        assert_eq!(admission.compaction_rollbacks, 0);
        test_free_space::clear(dir.path());
    });
}

/// The worker never compacts on its own: without the maintenance task's due
/// flag it does not wait on the blocking pool, even for a database that
/// would qualify. The next full tick raises the flag and compacts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_worker_compacts_only_when_the_maintenance_task_flags_it() {
    let (dir, client, storage, _reference) = offline_fixture().await;
    test_free_space::set(dir.path(), 1 << 40);
    storage
        .app_storage()
        .make_non_incremental_for_test()
        .unwrap();
    {
        let conn = super::retention_fault_connection(&client.app);
        conn.execute_batch(
            "CREATE TABLE compaction_filler(body BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1000)
             INSERT INTO compaction_filler SELECT randomblob(4000) FROM n;
             DROP TABLE compaction_filler;",
        )
        .unwrap();
    }
    let shared = RuntimeSharedServices::default();
    let mut admission = Admission::default();

    compact_if_due(&client, &shared, &mut admission).await;
    assert!(
        !storage.app_storage().database_space().unwrap().incremental,
        "no flag, no compaction"
    );
    assert!(!admission.compaction_attempted);

    maintenance_tick(&client, &shared, &mut admission).await;
    assert!(storage.app_storage().database_space().unwrap().incremental);
    assert!(admission.compaction_attempted);
    test_free_space::clear(dir.path());
}

/// The housekeeping job's schedule and the watchdog read one answer: owed on
/// a fresh worker, and nothing at all with cursors frozen, where the batch
/// never runs, so a frozen worker's watchdog counts no miss on every tick
/// (mdk#2923 step B). Likewise, a post-commit media-cleanup signal must not
/// arm 15 s `AttachmentPass` polling on a frozen-cursor runtime where transfer
/// passes never run `spawn_media_sweep`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn housekeeping_owes_nothing_where_its_batch_cannot_run() {
    use media_store::MediaCatalog as _;
    let (_dir, mut client, storage, _reference) = offline_fixture().await;
    let admission = Admission::default();
    assert!(housekeeping_owed_now(&client, &admission, false));
    assert!(next_housekeeping_at(&client, &admission, false).is_some());

    client.app.inner_mut().config.cursor_persistence = crate::CursorPersistence::Frozen;
    assert!(!housekeeping_owed_now(&client, &admission, false));
    assert_eq!(next_housekeeping_at(&client, &admission, false), None);

    // Trigger a post-commit media_cleanup increment on the frozen account and
    // confirm `next_pass_at` stays on the hourly floor rather than polling
    // every 15 s.
    let catalog = storage_sqlite::SqliteMediaCatalog::new(storage.app_storage());
    let id = media_store::FileId([0x44; 16]);
    catalog
        .insert_pending(&media_store::NewFile {
            id,
            key: media_store::FileKey::from_bytes([2; 32]),
            category: Category::Retained,
            byte_len: 1,
            digest: [3; 32],
            created_at: 1,
        })
        .unwrap();
    assert!(catalog.abandon_pending(id).unwrap());
    assert!(client.app.storage_work_media_cleanup(&client.state.label) > 0);
    let before = TokioInstant::now();
    let (at, _wall) = next_pass_at(&client, &admission);
    assert!(
        at >= before + HOUSEKEEPING_RECHECK_INTERVAL - Duration::from_secs(1),
        "frozen-cursor runtime must stay on the hourly floor after media_cleanup"
    );
}

/// A leftover `attachment_worker_demand` row (`pending_now`) keeps
/// `next_pass_at` within `RETRY_WHILE_OWED` (15 s) for a non-frozen,
/// automatic, app-managed client even when sweep latches are settled, while a
/// `HostManaged` client stays on the hourly idle floor (mdk#2923, mdk#3265).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_pass_at_retries_leftover_pending_now_demand_for_app_managed_only() {
    use crate::runtime::account_worker::schedule::RETRY_WHILE_OWED;
    let (_dir, mut client, storage, _reference) = offline_fixture().await;
    let schedule = storage
        .app_storage()
        .attachment_work_schedule(true)
        .expect("schedule");
    assert!(
        schedule.pending_now && !schedule.polling && schedule.next_at.is_none(),
        "fixture must expose a pure pending_now demand with no timed row or polling flag"
    );

    let mut admission = Admission::default();
    admission.latches.sweep_storage_work_seen =
        client.app.storage_work_media_cleanup(&client.state.label);

    // App-managed (`NativeAutomatic`) non-frozen client retries within 15 s.
    let before = TokioInstant::now();
    let (at, wall) = next_pass_at(&client, &admission);
    assert_eq!(wall, None);
    assert!(
        at <= before + RETRY_WHILE_OWED + Duration::from_secs(1),
        "leftover pending_now demand must arm 15 s retry for app-managed client"
    );

    // Host-managed client leaves automatic demand to the host and stays on the
    // hourly idle floor.
    client.app.inner_mut().config.attachment_acquisition_mode =
        crate::AttachmentAcquisitionMode::HostManaged;
    let before = TokioInstant::now();
    let (at, wall) = next_pass_at(&client, &admission);
    assert_eq!(wall, None);
    assert!(
        at >= before + HOUSEKEEPING_RECHECK_INTERVAL - Duration::from_secs(1),
        "HostManaged client must stay on the hourly floor despite pending_now demand"
    );
}

/// A media row deleted outside the attachment pass, here an abandoned
/// upload, wakes no job. The housekeeping schedule still owes reclaim a look
/// within 15 s, not at its hourly recheck.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_media_deletion_outside_the_pass_brings_housekeeping_back_within_15_s() {
    use crate::runtime::account_worker::schedule::RETRY_WHILE_OWED;
    use media_store::MediaCatalog as _;
    use std::sync::atomic::Ordering;
    let (_dir, client, storage, _reference) = offline_fixture().await;
    let mut admission = Admission::default();
    let latches = &mut admission.latches;
    latches.legacy_bodies_done.store(true, Ordering::Release);
    latches.database_avatars_done.store(true, Ordering::Release);
    admission.startup_wal_settled.store(true, Ordering::Release);
    let later = TokioInstant::now() + Duration::from_secs(3600);
    admission.keep_media_due = Some(later);
    admission.latches.recheck_due = Some(later);
    admission.latches.batch_cleanup_seen =
        Some(storage.app_storage().media_cleanup_epoch().unwrap());
    assert!(
        !housekeeping_owed_now(&client, &admission, false),
        "settled"
    );
    assert_eq!(
        next_housekeeping_at(&client, &admission, false),
        Some(later)
    );

    let catalog = storage_sqlite::SqliteMediaCatalog::new(storage.app_storage());
    let id = media_store::FileId([9; 16]);
    catalog
        .insert_pending(&media_store::NewFile {
            id,
            key: media_store::FileKey::from_bytes([1; 32]),
            category: Category::Retained,
            byte_len: 1,
            digest: [2; 32],
            created_at: 1,
        })
        .unwrap();
    assert!(catalog.abandon_pending(id).unwrap());
    assert!(
        housekeeping_owed_now(&client, &admission, false),
        "reclaim owed"
    );
    let at = next_housekeeping_at(&client, &admission, false).expect("scheduled");
    assert!(
        at <= TokioInstant::now() + RETRY_WHILE_OWED,
        "a look within 15 s"
    );
}

/// A housekeeping batch queued before `pause_maintenance()` must re-read the
/// live pause signal once the blocking pool starts it: keep-media retention
/// still runs, while legacy body migration, avatar migration, page reclamation,
/// and compaction checks are skipped until maintenance resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_housekeeping_batch_runs_only_retention_when_paused_before_starting() {
    use std::sync::atomic::Ordering;

    let (dir, mut client, storage, _reference) = offline_fixture().await;
    test_free_space::set(dir.path(), 1 << 40);
    let app_storage = storage.app_storage();
    app_storage.make_non_incremental_for_test().unwrap();
    {
        let conn = super::retention_fault_connection(&client.app);
        conn.execute_batch(
            "CREATE TABLE compaction_filler(body BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1000)
             INSERT INTO compaction_filler SELECT randomblob(4000) FROM n;
             DROP TABLE compaction_filler;",
        )
        .unwrap();
    }

    // Seed one expired retained attachment (subject to keep-media retention)
    // and one fresh legacy DB body (subject to optional migration).
    let now = crate::unix_now_seconds();
    let group_id_hex = "ab".repeat(16);
    let seed_retained = |msg_id_hex: &str, src_id_hex: &str, received_at: u64, bytes: &[u8]| {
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
        app_storage
            .record_app_event(&storage_sqlite::StoredAppEvent {
                group_id_hex: group_id_hex.clone(),
                message_id_hex: msg_id_hex.to_owned(),
                source_message_id_hex: Some(src_id_hex.to_owned()),
                source_epoch: Some(0),
                direction: "received".into(),
                sender: "33".repeat(32),
                plaintext: String::new(),
                kind: 9,
                tags: vec![tag],
                recorded_at: received_at,
                received_at,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        let demands = app_storage.attachment_worker_demands(16).unwrap();
        let demand = demands
            .into_iter()
            .find(|demand| demand.entry.message_id_hex == msg_id_hex)
            .expect("recorded app event produces an attachment worker demand");
        let digest = crate::media::media_hash_from_reference(&reference).unwrap();
        app_storage
            .request_automatic_acquisition(&demand.group_id_hex, &demand.entry, digest, received_at)
            .unwrap();
        app_storage
            .acknowledge_attachment_worker_demand(&demand)
            .unwrap();
        let asset = app_storage
            .due_attachment_acquisitions(received_at, 1)
            .unwrap()
            .remove(0);
        let job = app_storage
            .claim_attachment_acquisition(&asset, received_at, received_at + 60)
            .unwrap()
            .expect("seeded acquisition must be claimable");
        assert_eq!(
            app_storage
                .complete_attachment_acquisition(&job, bytes, received_at, u64::MAX / 2)
                .unwrap(),
            storage_sqlite::AttachmentPublishResult::Published
        );
    };

    let expired_msg = "11".repeat(32);
    let expired_src = "22".repeat(32);
    let fresh_msg = "44".repeat(32);
    let fresh_src = "55".repeat(32);
    seed_retained(&expired_msg, &expired_src, 10, b"expired attachment bytes");
    seed_retained(
        &fresh_msg,
        &fresh_src,
        now,
        b"fresh legacy attachment bytes",
    );
    app_storage
        .set_attachment_keep_media(storage_sqlite::AttachmentKeepMedia::ThirtyDays)
        .unwrap();

    let shared = RuntimeSharedServices::default();
    let mut admission = Admission::default();
    let (gate, mut gate_guard) = HousekeepingBlockingGate::new();
    admission.housekeeping_start_gate = Some(gate);

    // Queue housekeeping while maintenance is unpaused, hold it before it
    // starts, then pause maintenance before releasing the blocking task.
    spawn_legacy_migration(&client, &shared, &mut admission, false);
    let mut task = admission
        .legacy_migration
        .take()
        .expect("housekeeping batch spawned");
    gate_guard.wait_until_arrived_or_exit(&mut task).await;

    client.pause_maintenance();
    gate_guard.release();
    task.await.unwrap();

    assert_eq!(
        app_storage
            .attachment_transfer_status(&group_id_hex, &expired_msg, &expired_src, 0, now, true)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::CleanedBySetting,
        "keep-media retention sweep must still run when paused"
    );
    assert_eq!(
        app_storage
            .attachment_transfer_status(&group_id_hex, &fresh_msg, &fresh_src, 0, now, true)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::Ready,
        "fresh retained attachment must stay Ready"
    );
    assert!(
        app_storage.legacy_attachment_bytes().unwrap() > 0,
        "legacy body migration must not run after pause"
    );
    assert!(
        !HousekeepingLatches::done(&admission.latches.legacy_bodies_done),
        "legacy body latch must stay unsettled after pause"
    );
    assert!(
        !HousekeepingLatches::done(&admission.latches.database_avatars_done),
        "avatar migration latch must stay unsettled after pause"
    );
    assert!(
        !admission.startup_wal_settled.load(Ordering::Acquire),
        "WAL/page reclaim must not run after pause"
    );
    assert!(
        !admission.compaction_due.load(Ordering::Acquire)
            && !HousekeepingLatches::done(&admission.latches.compaction_settled),
        "compaction check must not run after pause"
    );
    assert!(
        admission.latches.paused_interrupted.load(Ordering::Acquire),
        "interrupted housekeeping must flag immediate recheck on resume"
    );

    // Resuming maintenance must immediately schedule and complete the skipped
    // optional housekeeping phases.
    client.resume_maintenance();
    admission.housekeeping_start_gate = None;
    assert!(housekeeping_owed_now(&client, &admission, false));
    spawn_legacy_migration(&client, &shared, &mut admission, false);
    admission.legacy_migration.take().unwrap().await.unwrap();

    assert_eq!(
        app_storage.legacy_attachment_bytes().unwrap(),
        0,
        "resuming maintenance must migrate the deferred legacy body"
    );
    assert!(admission.startup_wal_settled.load(Ordering::Acquire));
    assert!(admission.compaction_due.load(Ordering::Acquire));
    test_free_space::clear(dir.path());
}

/// If `pause_maintenance()` is acknowledged while housekeeping is reading the
/// attachment download policy from SQLite, the batch must recheck the live
/// pause watch immediately after the read and skip legacy body migration,
/// avatar migration, page reclamation, and compaction checks until resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_housekeeping_batch_skips_legacy_migration_when_paused_during_policy_read() {
    use std::sync::atomic::Ordering;

    let (dir, mut client, storage, _reference) = offline_fixture().await;
    test_free_space::set(dir.path(), 1 << 40);
    let now = crate::unix_now_seconds();
    admit_demands(&storage.app_storage(), now, false).unwrap();
    let asset = storage
        .app_storage()
        .due_attachment_acquisitions(now, 1)
        .unwrap()
        .remove(0);
    let job = storage
        .app_storage()
        .claim_attachment_acquisition(&asset, now, now + 60)
        .unwrap()
        .unwrap();
    assert_eq!(
        storage
            .app_storage()
            .complete_attachment_acquisition(&job, b"retained worker bytes", now, u64::MAX / 2)
            .unwrap(),
        storage_sqlite::AttachmentPublishResult::Published
    );

    let shared = RuntimeSharedServices::default();
    let mut admission = Admission::default();
    let (gate, mut gate_guard) = HousekeepingBlockingGate::new();
    admission.housekeeping_post_policy_gate = Some(gate);

    spawn_legacy_migration(&client, &shared, &mut admission, false);
    let mut task = admission
        .legacy_migration
        .take()
        .expect("housekeeping batch spawned");
    gate_guard.wait_until_arrived_or_exit(&mut task).await;

    client.pause_maintenance();
    gate_guard.release();
    task.await.unwrap();

    assert!(
        storage.app_storage().legacy_attachment_bytes().unwrap() > 0,
        "legacy body migration must not start when pause arrives during the policy read"
    );
    assert!(!HousekeepingLatches::done(
        &admission.latches.legacy_bodies_done
    ));
    assert!(!admission.startup_wal_settled.load(Ordering::Acquire));
    assert!(admission.latches.paused_interrupted.load(Ordering::Acquire));

    client.resume_maintenance();
    admission.housekeeping_post_policy_gate = None;
    spawn_legacy_migration(&client, &shared, &mut admission, false);
    admission.legacy_migration.take().unwrap().await.unwrap();
    assert_eq!(
        storage.app_storage().legacy_attachment_bytes().unwrap(),
        0,
        "resuming maintenance must migrate the deferred legacy body"
    );
    test_free_space::clear(dir.path());

    // Client replacement: if the originating session is dropped on reconnect
    // while a housekeeping batch is queued/in-flight (without calling
    // `pause_maintenance()` on the old client), closure of its pause watch
    // must interrupt optional migration so a pause acknowledged on the
    // replacement session cannot be bypassed.
    let (dir2, client2, storage2, _reference2) = offline_fixture().await;
    test_free_space::set(dir2.path(), 1 << 40);
    let now2 = crate::unix_now_seconds();
    admit_demands(&storage2.app_storage(), now2, false).unwrap();
    let asset2 = storage2
        .app_storage()
        .due_attachment_acquisitions(now2, 1)
        .unwrap()
        .remove(0);
    let job2 = storage2
        .app_storage()
        .claim_attachment_acquisition(&asset2, now2, now2 + 60)
        .unwrap()
        .unwrap();
    assert_eq!(
        storage2
            .app_storage()
            .complete_attachment_acquisition(&job2, b"retained worker bytes", now2, u64::MAX / 2)
            .unwrap(),
        storage_sqlite::AttachmentPublishResult::Published
    );
    let mut admission2 = Admission::default();
    let (gate2, mut gate_guard2) = HousekeepingBlockingGate::new();
    admission2.housekeeping_post_policy_gate = Some(gate2);
    spawn_legacy_migration(&client2, &shared, &mut admission2, false);
    let mut task2 = admission2
        .legacy_migration
        .take()
        .expect("housekeeping batch spawned");
    gate_guard2.wait_until_arrived_or_exit(&mut task2).await;

    // Drop the originating client (simulating reconnect replacing the session)
    // before releasing the gate.
    drop(client2);
    gate_guard2.release();
    task2.await.unwrap();

    assert!(
        storage2.app_storage().legacy_attachment_bytes().unwrap() > 0,
        "dropping the originating session on reconnect must interrupt queued optional migration"
    );
    assert!(!HousekeepingLatches::done(
        &admission2.latches.legacy_bodies_done
    ));
    assert!(
        admission2
            .latches
            .paused_interrupted
            .load(Ordering::Acquire)
    );
    test_free_space::clear(dir2.path());
}

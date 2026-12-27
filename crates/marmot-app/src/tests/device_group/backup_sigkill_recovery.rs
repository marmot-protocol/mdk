//! Real OS subprocess `SIGKILL` crash-recovery tests for the backup writer
//! ledger/monotonicity/condemnation invariants and manual backup restore
//! (mdk#3809).

use std::path::{Path, PathBuf};

use super::super::history_delivery::add_laptop;
use super::*;
use crate::tests::sigkill_child::{SigkillChild, signal_ready_and_block};
use crate::{BackupRestorePhase, BackupRestoreWords, HistoryImportProvenance};

const CHILD_CASE_ENV: &str = "MDK_BACKUP_SIGKILL_CASE";
const CHILD_DIR_ENV: &str = "MDK_BACKUP_SIGKILL_DIR";
const CHILD_BLOSSOM_ENV: &str = "MDK_BACKUP_SIGKILL_BLOSSOM";
const CHILD_WORDS_ENV: &str = "MDK_BACKUP_SIGKILL_WORDS";
const CHILD_TEST_NAME: &str =
    "tests::device_group::backup_writer::sigkill_recovery::backup_sigkill_child";
const POINTER_FILE: &str = "sigkill_pointer_event.json";

fn backup_app_at_path(
    dir: &Path,
    relay: Arc<ScriptedPushRelayClient>,
    blossom_url: String,
) -> MarmotApp {
    let deployment = MarmotDeployment {
        new_group_media_endpoints: vec![blossom_url],
        ..MarmotDeployment::white_noise()
    };
    MarmotApp::with_relay_and_config(dir, "wss://relay.example", device_group_config(deployment))
        .with_test_relay_client(relay)
}

fn first_message_id(client: &AppClient, chat: &GroupId) -> String {
    client
        .export_chat_history(chat, None, HISTORY_BUNDLE_MAX_PLAINTEXT)
        .unwrap()
        .unwrap()
        .bundle
        .events[0]
        .event
        .id
        .clone()
}

async fn run_manual_restore(client: &mut AppClient, words: &Words) -> crate::BackupRestoreStatus {
    client
        .begin_backup_restore(BackupRestoreWords::new(words.phrase.clone()))
        .unwrap();
    while let Some(work) = client.prepare_backup_restore().unwrap() {
        client.finish_backup_restore(work.run().await);
    }
    client.backup_restore_status()
}

fn assert_dir_contains_no_secret_bytes(root: &Path, needles: &[(&str, &[u8])]) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let bytes = std::fs::read(&path).unwrap();
                for (label, needle) in needles {
                    assert!(
                        !bytes.windows(needle.len()).any(|window| window == *needle),
                        "file {path:?} must not persist backup restore {label}"
                    );
                }
            }
        }
    }
}

fn assert_account_db_contains_no_secret_bytes(app: &MarmotApp, needles: &[(&str, &[u8])]) {
    let path = app.account_storage_path("alice");
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &path, SqlcipherDatabaseKind::Session)
        .unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &conn,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for table in tables {
        let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let cols = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for col in 0..cols {
                let raw = match row.get_ref_unwrap(col) {
                    rusqlite::types::ValueRef::Text(bytes)
                    | rusqlite::types::ValueRef::Blob(bytes) => bytes,
                    _ => continue,
                };
                for (label, needle) in needles {
                    assert!(
                        !raw.windows(needle.len()).any(|window| window == *needle),
                        "decrypted table {table} must not persist backup restore {label}"
                    );
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "spawned by backup writer and restore sigkill recovery tests"]
async fn backup_sigkill_child() {
    let Ok(case) = std::env::var(CHILD_CASE_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var_os(CHILD_DIR_ENV).expect("child dir env"));
    let blossom_url = std::env::var(CHILD_BLOSSOM_ENV).expect("child blossom url env");
    let relay = Arc::new(ScriptedPushRelayClient::default());

    match case.as_str() {
        "writer_mid_upload" => {
            let app = backup_app_at_path(&dir, relay, blossom_url);
            let mut client = boxed(|| app.client("alice")).await.unwrap();
            let pass = client
                .prepare_backup_pass()
                .unwrap()
                .expect("a due backup pass");
            // Parent holds the second PUT (head blob) on LocalBlossom and
            // sends SIGKILL while this HTTP upload is in flight.
            let _ = pass.run().await;
            panic!("writer_mid_upload child was not killed");
        }
        "writer_after_pointer_publish" => {
            let pointer_path = dir.join(POINTER_FILE);
            // Pause right after the relay accepts the signed backup pointer
            // (which already persisted `replaceable_record_floors`) and BEFORE
            // `publish_backup_pointer` returns to `settle_backup_pass`, so
            // neither `finish_backup_run` nor `finish_backup_pass`'s error or
            // schedule-update path ever executes.
            *relay.on_published.lock().unwrap() = Some(Box::new(move |event| {
                if event.kind == KIND_BACKUP_POINTER {
                    std::fs::write(&pointer_path, serde_json::to_vec(event).unwrap()).unwrap();
                    signal_ready_and_block("writer_after_pointer_publish");
                }
            }));
            let app = backup_app_at_path(&dir, relay, blossom_url);
            let mut client = boxed(|| app.client("alice")).await.unwrap();
            let pass = client
                .prepare_backup_pass()
                .unwrap()
                .expect("a due backup pass");
            let outcome = pass.run().await;
            let _ = client.finish_backup_pass(outcome).await;
            panic!("writer_after_pointer_publish child was not killed");
        }
        "restore_mid_blobs" => {
            let pointer_bytes = std::fs::read(dir.join(POINTER_FILE)).unwrap();
            let pointer_event: NostrTransportEvent =
                serde_json::from_slice(&pointer_bytes).unwrap();
            relay.published_events.lock().unwrap().push(pointer_event);

            let app = backup_app_at_path(&dir, relay, blossom_url);
            let mut client = boxed(|| app.client("alice")).await.unwrap();
            let phrase = std::env::var(CHILD_WORDS_ENV).expect("child words env");
            client
                .begin_backup_restore(BackupRestoreWords::new(phrase))
                .unwrap();
            // Runs discover -> head (persists catalog) -> 1st blob (commits
            // atomically) -> 2nd blob GET (held by parent LocalBlossom until
            // parent sends SIGKILL).
            while let Some(work) = client.prepare_backup_restore().unwrap() {
                client.finish_backup_restore(work.run().await);
            }
            panic!("restore_mid_blobs child was not killed");
        }
        other => panic!("unknown backup sigkill case: {other}"),
    }
}

/// Real OS `SIGKILL` mid-backup write (after the chat bundle is recorded in
/// `backup_run_blobs` and uploaded to Blossom, while the head blob upload is
/// in flight and before `record_backup_run_head` commits) leaves an unfinished
/// run that cold reopen abandons and condemns, cleaning up every orphaned blob
/// (including the in-flight upload that finished storing on the server) without
/// corrupting the ledger or the next published backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigkill_mid_backup_write_abandons_incomplete_run_and_condemns_orphaned_blobs() {
    let blossom = local_blossom();
    let (devices, chat, words) = lone_writer(&blossom).await;
    let Devices {
        _dirs,
        relay,
        phone_app,
        phone,
        ..
    } = devices;
    let phone_dir = &_dirs[0];
    drop(phone);
    phone_app.close_storage().unwrap();

    let mut first_upload = blossom.hold_upload();
    let mut second_upload = blossom.hold_upload();
    let dir_str = phone_dir.path().to_str().expect("utf-8 tempdir path");
    let child = SigkillChild::spawn(
        CHILD_TEST_NAME,
        &[
            (CHILD_CASE_ENV, "writer_mid_upload"),
            (CHILD_DIR_ENV, dir_str),
            (CHILD_BLOSSOM_ENV, &blossom.url),
        ],
    );
    // Let the first blob (chat bundle) commit to LocalBlossom, then kill the
    // child while the second blob (head) is actively in flight.
    child
        .kill_when_notified(async {
            first_upload.entered().await;
            first_upload.release();
            second_upload.entered().await;
        })
        .await;
    // Release the in-flight server handler and wait until the server finishes
    // storing the second blob, modeling a server that persisted the in-flight
    // PUT even though the client died before receiving 200 OK or recording the
    // head row.
    second_upload.release_and_wait_stored().await;

    let orphaned_on_server = held(&blossom);
    assert_eq!(
        orphaned_on_server.len(),
        2,
        "both uploaded blobs from the killed run must be present on Blossom"
    );

    let reopened_app = backup_app_at_path(phone_dir.path(), relay.clone(), blossom.url.clone());
    let ledger = alice_storage(&reopened_app);
    let runs_before = ledger.backup_runs().unwrap();
    assert_eq!(
        runs_before.len(),
        1,
        "unfinished backup run must survive SIGKILL into reopen"
    );
    assert!(
        runs_before[0].head.is_none(),
        "killed mid-write run must have no recorded head"
    );

    let mut reopened = boxed(|| reopened_app.client("alice")).await.unwrap();
    assert_eq!(reopened.drive_backup_pass().await, None);
    assert!(
        ledger.backup_runs().unwrap().is_empty(),
        "recovery pass must abandon the crashed run and finish the new backup"
    );
    let listed = pointer(&relay, &words.public);
    assert_eq!(listed.len(), 1);
    let live_blobs = blobs_of(&blossom, &listed[0], &words.public);
    let condemned_after = condemned(&reopened, &words.public);
    assert_eq!(
        condemned_after, orphaned_on_server,
        "both orphaned blobs stored on Blossom must be condemned"
    );
    assert!(
        orphaned_on_server.is_disjoint(&live_blobs),
        "fresh backup must not reuse the killed run's orphaned blobs"
    );

    // Run condemned-blob cleanup and verify the server holds only the live backup.
    deletes_due_now(&reopened, &words.public);
    assert_eq!(reopened.drive_backup_pass().await, None);
    assert!(condemned(&reopened, &words.public).is_empty());
    assert_eq!(held(&blossom), live_blobs);

    let (head, index) = read_backup(&blossom, &listed[0], &words.public);
    let archive_key =
        ArchiveKey::from_opened(head.version, &opened_archive_key(&head, &words)).unwrap();
    let blobs = blossom.blobs.lock().unwrap().clone();
    let exported = reopened
        .export_chat_history(&chat, None, HISTORY_BUNDLE_MAX_PLAINTEXT)
        .unwrap()
        .unwrap()
        .bundle;
    let opened = index
        .blobs()
        .map(|(number, chat_entry, blob)| {
            open_backup_bundle(&archive_key, number, chat_entry, blob, &blobs[&blob.sha256])
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(opened, vec![exported]);
}

/// Real OS `SIGKILL` right after the backup pointer is signed (persisting the
/// replaceable-record floor) and accepted by a relay, before
/// `finish_backup_run` or schedule update runs, reconciles on cold reopen
/// using the untouched persisted schedule without re-uploading or condemning
/// live blobs, and enforces pointer timestamp monotonicity via the surviving
/// floor even when a relay does not return the pre-crash pointer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigkill_after_pointer_publish_before_finish_backup_run_preserves_monotonicity_and_ledger()
{
    let blossom = local_blossom();
    let (devices, _chat, words) = lone_writer(&blossom).await;
    let Devices {
        _dirs,
        relay,
        phone_app,
        phone,
        ..
    } = devices;
    let phone_dir = &_dirs[0];
    drop(phone);
    phone_app.close_storage().unwrap();

    let dir_str = phone_dir.path().to_str().expect("utf-8 tempdir path");
    let child = SigkillChild::spawn(
        CHILD_TEST_NAME,
        &[
            (CHILD_CASE_ENV, "writer_after_pointer_publish"),
            (CHILD_DIR_ENV, dir_str),
            (CHILD_BLOSSOM_ENV, &blossom.url),
        ],
    );
    let payload = child.kill_when_ready();
    assert_eq!(payload, "writer_after_pointer_publish");

    let first_event: NostrTransportEvent =
        serde_json::from_slice(&std::fs::read(phone_dir.path().join(POINTER_FILE)).unwrap())
            .unwrap();
    relay
        .published_events
        .lock()
        .unwrap()
        .push(first_event.clone());
    let first_listed = pointer(&relay, &words.public);
    assert_eq!(first_listed.len(), 1);
    let first_blobs = blobs_of(&blossom, &first_listed[0], &words.public);
    assert_eq!(held(&blossom), first_blobs);

    let reopened_app = backup_app_at_path(phone_dir.path(), relay.clone(), blossom.url.clone());
    let ledger = alice_storage(&reopened_app);
    let runs_before = ledger.backup_runs().unwrap();
    assert_eq!(
        runs_before.len(),
        1,
        "run row must still exist when SIGKILL hit before finish_backup_run"
    );
    assert!(runs_before[0].head.is_some());
    assert_eq!(hex::encode(runs_before[0].backup_id), first_listed[0].id);
    assert_eq!(
        ledger.backup_schedule().unwrap(),
        BackupSchedule::default(),
        "genuine SIGKILL before finish_backup_pass must leave the pre-crash schedule untouched"
    );

    let account_id = account_id_hex(&reopened_app);
    let persisted_floor = reopened_app
        .replaceable_identity_floor("alice", &account_id, KIND_BACKUP_POINTER)
        .unwrap();
    assert!(
        persisted_floor >= first_event.created_at,
        "persisted replaceable-record floor must survive SIGKILL"
    );

    // Run recovery directly against the untouched persisted schedule (no `due_now`).
    let mut reopened = boxed(|| reopened_app.client("alice")).await.unwrap();
    let uploads_before = blossom.uploaders.lock().unwrap().len();
    assert_eq!(reopened.drive_backup_pass().await, None);
    assert!(
        ledger.backup_runs().unwrap().is_empty(),
        "already-listed run must be retired from backup_runs on recovery pass"
    );
    assert_eq!(
        ledger.backup_schedule().unwrap().failed_passes,
        0,
        "recovery pass must settle with zero failed passes"
    );
    assert_eq!(
        pointers_published(&relay),
        1,
        "recovery pass must not republish an already-listed backup"
    );
    assert_eq!(
        blossom.uploaders.lock().unwrap().len(),
        uploads_before,
        "recovery pass must not upload duplicate blobs"
    );
    assert!(
        condemned(&reopened, &words.public).is_empty(),
        "listed backup blobs must never be condemned"
    );
    assert_eq!(held(&blossom), first_blobs);

    // Prove the persisted replaceable-record floor itself enforces strict
    // monotonicity after SIGKILL: clear the relay so discovery returns no
    // pointer (`replaces == 0`), then publish the next backup and verify its
    // timestamp still postdates `first_event.created_at`.
    relay.published_events.lock().unwrap().clear();
    due_now(&reopened);
    assert_eq!(reopened.drive_backup_pass().await, None);
    let second_event = pointer_event(&relay, &words.public).expect("second pointer published");
    assert!(
        second_event.created_at > first_event.created_at,
        "persisted replaceable-record floor must keep replacement pointer strictly monotonic even when relay returned no prior pointer"
    );
    let second_listed = pointer(&relay, &words.public);
    assert_eq!(second_listed.len(), 1);
    let (head, _) = read_backup(&blossom, &second_listed[0], &words.public);
    assert!(ArchiveKey::from_opened(head.version, &opened_archive_key(&head, &words)).is_some());
}

/// Real OS `SIGKILL` mid-backup restore (after discovering the pointer,
/// persisting the private catalog, and atomically importing the first chat's
/// bundle, while the second chat's blob GET is in flight) fails closed to
/// `Idle` with no persisted recovery words or entropy on cold reopen, preserves
/// the committed first chat without partial corruption, and cleanly imports the
/// remaining chat on manual retry without duplicating messages.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigkill_mid_backup_restore_preserves_partial_progress_and_resumes_cleanly() {
    let blossom = local_blossom();
    let (mut devices, one, words) = lone_writer(&blossom).await;
    let two = create_chat(&mut devices.phone, "second chat", &[]).await;
    send_text(&mut devices.phone, &two, "second chat history").await;

    let msg_one = first_message_id(&devices.phone, &one);
    let msg_two = first_message_id(&devices.phone, &two);
    let expected_text = |chat: &GroupId| {
        if chat == &one {
            (&msg_one, "before the backup")
        } else {
            (&msg_two, "second chat history")
        }
    };

    assert_eq!(devices.phone.drive_backup_pass().await, None);
    let listed = pointer(&devices.relay, &words.public);
    assert_eq!(listed.len(), 1);
    let (_, index) = read_backup(&blossom, &listed[0], &words.public);
    let ordered: Vec<(GroupId, String)> = index
        .blobs()
        .map(|(_, chat_entry, blob)| {
            (
                GroupId::new(hex::decode(&chat_entry.chat).unwrap()),
                blob.sha256.clone(),
            )
        })
        .collect();
    assert_eq!(ordered.len(), 2);

    add_laptop(&mut devices, &one).await;
    add_laptop(&mut devices, &two).await;

    let pointer_ev = pointer_event(&devices.relay, &words.public).unwrap();
    let Devices {
        _dirs,
        relay,
        laptop_app,
        laptop,
        ..
    } = devices;
    let laptop_dir = &_dirs[1];
    let reader_before = alice_storage(&laptop_app);
    assert!(
        reader_before
            .timeline_message(&hex::encode(one.as_slice()), &msg_one)
            .unwrap()
            .is_none()
    );
    assert!(
        reader_before
            .timeline_message(&hex::encode(two.as_slice()), &msg_two)
            .unwrap()
            .is_none()
    );
    drop(reader_before);
    drop(laptop);
    laptop_app.close_storage().unwrap();

    std::fs::write(
        laptop_dir.path().join(POINTER_FILE),
        serde_json::to_vec(&pointer_ev).unwrap(),
    )
    .unwrap();

    // Hold the second chat's blob GET so the first chat's bundle commits
    // atomically to SQLCipher before OS SIGKILL hits.
    let mut hold_second = blossom.hold_get(&ordered[1].1);
    let dir_str = laptop_dir.path().to_str().expect("utf-8 tempdir path");
    let child = SigkillChild::spawn(
        CHILD_TEST_NAME,
        &[
            (CHILD_CASE_ENV, "restore_mid_blobs"),
            (CHILD_DIR_ENV, dir_str),
            (CHILD_BLOSSOM_ENV, &blossom.url),
            (CHILD_WORDS_ENV, &words.phrase),
        ],
    );
    child.kill_when_notified(hold_second.entered()).await;
    hold_second.release();

    let secret_needles: [(&str, &[u8]); 2] = [
        ("recovery phrase", words.phrase.as_bytes()),
        ("recovery entropy", words.entropy.as_slice()),
    ];
    assert_dir_contains_no_secret_bytes(laptop_dir.path(), &secret_needles);

    let reopened_app = backup_app_at_path(laptop_dir.path(), relay, blossom.url.clone());
    assert_account_db_contains_no_secret_bytes(&reopened_app, &secret_needles);

    let mut reopened = boxed(|| reopened_app.client("alice")).await.unwrap();
    assert_eq!(
        reopened.backup_restore_status().phase,
        BackupRestorePhase::Idle,
        "reopened process must fail closed with no resumed restore job"
    );
    assert!(reopened.prepare_backup_restore().unwrap().is_none());

    let storage = alice_storage(&reopened_app);
    let (first_chat, second_chat) = (&ordered[0].0, &ordered[1].0);
    let (first_id, first_text) = expected_text(first_chat);
    let (second_id, second_text) = expected_text(second_chat);

    let first_row = storage
        .timeline_message(&hex::encode(first_chat.as_slice()), first_id)
        .unwrap()
        .expect("first chat's committed bundle must survive SIGKILL");
    assert_eq!(first_row.plaintext, first_text);
    assert!(matches!(
        storage
            .app_event_import_provenance(&hex::encode(first_chat.as_slice()), first_id)
            .unwrap(),
        Some(HistoryImportProvenance::Backup(_))
    ));
    assert!(
        storage
            .timeline_message(&hex::encode(second_chat.as_slice()), second_id)
            .unwrap()
            .is_none(),
        "interrupted second chat must have no partial/torn rows after SIGKILL"
    );
    assert_eq!(
        reopened
            .backup_history_availability(first_chat)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        reopened
            .backup_history_availability(second_chat)
            .unwrap()
            .len(),
        1
    );

    // Manual retry completes idempotently: imports the remaining chat without
    // duplicating the first chat's already-committed history.
    let status = run_manual_restore(&mut reopened, &words).await;
    assert_eq!(status.phase, BackupRestorePhase::Complete);
    assert_eq!(
        status.imported_events, 1,
        "manual retry must import only the missing second chat's message"
    );

    let second_row = storage
        .timeline_message(&hex::encode(second_chat.as_slice()), second_id)
        .unwrap()
        .expect("second chat must be restored on manual retry");
    assert_eq!(second_row.plaintext, second_text);
    assert!(matches!(
        storage
            .app_event_import_provenance(&hex::encode(second_chat.as_slice()), second_id)
            .unwrap(),
        Some(HistoryImportProvenance::Backup(_))
    ));

    let first_timeline = reopened_app
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(first_chat.as_slice())),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        first_timeline.messages.len(),
        1,
        "first chat must not contain duplicate messages after retry"
    );
    let second_timeline = reopened_app
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(second_chat.as_slice())),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(second_timeline.messages.len(), 1);
}

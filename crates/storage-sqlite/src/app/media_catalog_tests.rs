use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Cursor;
use std::path::PathBuf;

use media_store::conformance::{self, Harness};
use media_store::{
    CheckpointTarget, MEDIA_DIRECTORY, MediaStore, PromoteTarget, PublishOutcome, StageTarget,
};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    AttachmentAcquisition, AttachmentAssetRef, AttachmentDemand, AttachmentHistoryEntry,
    AttachmentPartialIdentity, SqlCipherKey, SqliteAccountStorage, StoredAppEvent,
};

const GROUP: &str = "abababababababababababababababab";
const NOW: u64 = 1_000;

struct SqliteHarness {
    dir: tempfile::TempDir,
    /// The file-backed database's key; `None` for an in-memory one.
    key: Option<SqlCipherKey>,
    storage: SqliteAccountStorage,
    slots: RefCell<HashMap<u32, (Vec<u8>, AttachmentAssetRef)>>,
    /// Each slot's claimed download attempt, for its checkpoint target.
    jobs: RefCell<HashMap<u32, AttachmentAcquisition>>,
    /// Each staging slot's sent message and outgoing upload token.
    uploads: RefCell<HashMap<u32, (String, Vec<u8>)>>,
}

impl SqliteHarness {
    /// An encrypted account database file, for the cases that restart.
    fn file() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x6b; 32]);
        let storage =
            SqliteAccountStorage::open_encrypted(dir.path().join("session.sqlite"), &key).unwrap();
        Self::with_storage(dir, Some(key), storage)
    }

    /// An in-memory account database beside a media root on disk, for the
    /// cases that never restart.
    fn memory() -> Self {
        Self::with_storage(
            tempfile::tempdir().unwrap(),
            None,
            SqliteAccountStorage::in_memory().unwrap(),
        )
    }

    fn with_storage(
        dir: tempfile::TempDir,
        key: Option<SqlCipherKey>,
        storage: SqliteAccountStorage,
    ) -> Self {
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)",
                [GROUP],
            )
            .unwrap();
        Self {
            dir,
            key,
            storage,
            slots: RefCell::new(HashMap::new()),
            jobs: RefCell::new(HashMap::new()),
            uploads: RefCell::new(HashMap::new()),
        }
    }

    fn record_image(&self, message: &str, digest: [u8; 32], direction: &str) -> Vec<String> {
        let tag = vec![
            "imeta".to_owned(),
            "m image/png".to_owned(),
            format!("x {}", hex::encode(digest)),
        ];
        self.storage
            .app_storage()
            .record_app_event(&StoredAppEvent {
                group_id_hex: GROUP.into(),
                message_id_hex: message.to_owned(),
                source_message_id_hex: Some(message.to_owned()),
                source_epoch: Some(1),
                direction: direction.into(),
                sender: "author".into(),
                plaintext: String::new(),
                kind: 9,
                tags: vec![tag.clone()],
                recorded_at: NOW,
                received_at: NOW,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        tag
    }

    /// A real attachment slot (acquisition token) per test slot number.
    fn token(&self, slot: u32) -> Vec<u8> {
        if let Some((token, _)) = self.slots.borrow().get(&slot) {
            return token.clone();
        }
        let message = format!("{:064x}", slot + 1);
        let digest = [9; 32];
        let tag = self.record_image(&message, digest, "received");
        let entry = AttachmentHistoryEntry {
            reaction_artwork: false,
            emoji_tags: Vec::new(),
            message_id_hex: message.clone(),
            attachment_index: 0,
            source_message_id_hex: message.clone(),
            source_epoch: Some(1),
            sender: "author".into(),
            timeline_at: NOW,
            received_at: NOW,
            slot: serde_json::to_value(&tag).unwrap(),
        };
        let AttachmentDemand::Requested(asset) = self
            .storage
            .app_storage()
            .request_attachment_acquisition(GROUP, &entry, digest, NOW)
            .unwrap()
        else {
            panic!("the slot's acquisition is requested");
        };
        let token: Vec<u8> = self
            .storage
            .lock()
            .unwrap()
            .query_row(
                "SELECT token FROM attachment_acquisition WHERE message_id_hex=?1",
                [&message],
                |r| r.get(0),
            )
            .unwrap();
        self.slots.borrow_mut().insert(slot, (token.clone(), asset));
        token
    }

    /// `slot`'s claimed download attempt, claiming it on first use.
    fn job(&self, slot: u32) -> AttachmentAcquisition {
        if let Some(job) = self.jobs.borrow().get(&slot) {
            return job.clone();
        }
        self.token(slot);
        let asset = self.slots.borrow()[&slot].1.clone();
        let job = self
            .storage
            .app_storage()
            .claim_attachment_acquisition(&asset, NOW, NOW + 1_000)
            .unwrap()
            .expect("the slot's download is claimed");
        self.jobs.borrow_mut().insert(slot, job.clone());
        job
    }

    /// A sent message for staging slot `slot` and an outgoing upload bound
    /// to its attachment's source descriptor, created on first use.
    fn upload(&self, slot: u32) -> (String, Vec<u8>) {
        if let Some(upload) = self.uploads.borrow().get(&slot) {
            return upload.clone();
        }
        let message = format!("{:064x}", slot + 0x1000);
        let tag = self.record_image(&message, [8; 32], "sent");
        let token = self
            .storage
            .app_storage()
            .reserve_attachment_upload(GROUP, 1, NOW)
            .unwrap()
            .expect("an upload slot is free");
        self.storage
            .lock()
            .unwrap()
            .execute(
                "UPDATE outgoing_attachment_uploads SET slot_json=?2 WHERE token=?1",
                rusqlite::params![token, serde_json::to_string(&tag).unwrap()],
            )
            .unwrap();
        self.uploads
            .borrow_mut()
            .insert(slot, (message.clone(), token.clone()));
        (message, token)
    }

    fn sql(&self, sql: &str, param: &[u8]) {
        self.storage.lock().unwrap().execute(sql, [param]).unwrap();
    }
}

impl Harness for SqliteHarness {
    type Catalog = SqliteMediaCatalog;

    fn root(&self) -> PathBuf {
        self.dir.path().join(MEDIA_DIRECTORY)
    }

    fn catalog(&self) -> SqliteMediaCatalog {
        SqliteMediaCatalog::new(self.storage.app_storage())
    }

    fn target(&self, slot: u32) -> Box<dyn PublishTarget + '_> {
        Box::new(SlotPublication::new(
            self.storage.app_storage(),
            self.token(slot),
        ))
    }

    /// Deleting the acquisition, as removal and source invalidation do.
    fn supersede(&self, slot: u32) {
        self.sql(
            "DELETE FROM attachment_acquisition WHERE token=?1",
            &self.token(slot),
        );
    }

    /// The user's explicit removal: its acquisition goes, the reference
    /// cascades, and the removal reports the files it released.
    fn release(&self, slot: u32) -> Vec<FileId> {
        self.token(slot);
        let asset = self.slots.borrow()[&slot].1.clone();
        self.storage
            .app_storage()
            .remove_attachment_reference_releasing(&asset)
            .unwrap()
            .expect("the slot is removed")
    }

    fn delete_row(&self, id: FileId) {
        self.sql("DELETE FROM media_files WHERE id=?1", id.as_bytes());
    }

    fn reset(&self) {
        self.storage
            .lock()
            .unwrap()
            .execute(
                "UPDATE chat_presentation_meta SET store_epoch=randomblob(16) WHERE id=1",
                [],
            )
            .unwrap();
    }

    fn restart(&mut self) {
        let key = self
            .key
            .as_ref()
            .expect("an in-memory harness cannot restart: list the case under `FILE_CASES`");
        self.storage.close().unwrap();
        self.storage =
            SqliteAccountStorage::open_encrypted(self.dir.path().join("session.sqlite"), key)
                .unwrap();
    }

    fn checkpoint(&self, slot: u32) -> Box<dyn CheckpointTarget + '_> {
        let identity = AttachmentPartialIdentity {
            ciphertext_digest: [1; 32],
            locator_digest: [2; 32],
            etag: "\"tag\"".into(),
            total: 100,
        };
        Box::new(self.storage.app_storage().attachment_checkpoint(
            &self.job(slot),
            identity,
            || NOW,
        ))
    }

    /// A worker restart requeues the claimed job; claiming it again starts
    /// a newer attempt and fences the old one.
    fn supersede_checkpoint(&self, slot: u32) {
        self.job(slot);
        self.jobs.borrow_mut().remove(&slot);
        self.storage
            .app_storage()
            .resume_attachment_acquisitions(NOW, 64)
            .unwrap();
        self.job(slot);
    }

    fn end_checkpoint(&self, slot: u32) {
        self.sql(
            "DELETE FROM attachment_partial WHERE token=?1",
            &self.token(slot),
        );
    }

    fn stage_target(&self, slot: u32) -> Box<dyn StageTarget + '_> {
        Box::new(
            self.storage
                .app_storage()
                .attachment_upload_stage(&self.upload(slot).1),
        )
    }

    fn promote_target(&self, slot: u32) -> Box<dyn PromoteTarget + '_> {
        let (message, token) = self.upload(slot);
        Box::new(self.storage.app_storage().attachment_upload_promotion(
            GROUP,
            &message,
            &token,
            || NOW,
        ))
    }

    /// Expiry, an abandoned send or group deletion: the upload row goes.
    fn end_stage_owner(&self, slot: u32) {
        self.sql(
            "DELETE FROM outgoing_attachment_uploads WHERE token=?1",
            &self.upload(slot).1,
        );
    }
}

/// One test per case of media-store's catalog conformance suite, so the
/// cases run in parallel: the cases that restart on an encrypted file, the
/// rest on an in-memory database. An in-memory harness panics on `restart`.
mod catalog_conformance {
    use super::*;

    macro_rules! cases {
        ($list:ident, $harness:ident: $($case:ident,)+) => {
            const $list: &[&str] = &[$(stringify!($case)),+];
            $(
                #[test]
                fn $case() {
                    conformance::$case(SqliteHarness::$harness());
                }
            )+
        };
    }

    cases!(FILE_CASES, file:
        crash_before_the_file_drops_the_pending_row,
        crash_mid_write_drops_the_row_and_the_partial_file,
        crash_before_the_ready_commit_drops_the_complete_file,
        crash_after_the_ready_commit_keeps_the_file,
        crash_between_key_deletion_and_unlink_unlinks_the_orphan,
        staged_files_survive_restarts_until_promoted,
        a_crash_before_the_staged_commit_leaves_nothing,
    );

    cases!(MEMORY_CASES, memory:
        publish_reads_back_and_reuses_identical_content,
        missing_ready_files_become_lost,
        reuse_skips_a_twin_whose_file_is_gone,
        ready_commit_keeps_its_file_when_the_twin_is_gone,
        a_failed_presence_check_leaves_the_twin_untouched,
        a_torn_twin_is_lost_and_the_new_body_kept,
        the_last_reference_releases_the_file,
        supersession_during_the_write_keeps_nothing,
        reset_during_the_write_keeps_nothing,
        the_sweep_leaves_live_publishes_alone,
        checkpoints_append_restore_and_clear,
        a_new_checkpoint_replaces_the_old_file,
        a_fenced_attempt_cannot_change_the_checkpoint,
        a_crash_between_append_and_record_is_cut_off,
        a_missing_or_short_wire_file_discards_the_checkpoint,
        wire_checkpoints_live_exactly_as_long_as_their_rows,
        a_checkpoint_reader_reads_the_recorded_bytes_and_outlives_its_row,
        a_refused_staged_commit_leaves_nothing,
        an_ended_owner_releases_its_staged_file,
        releasing_a_staged_file_deletes_its_key_then_the_file,
        promotion_attaches_a_present_twin_instead,
        promotion_skips_a_twin_whose_file_is_gone,
        a_missing_staged_file_is_lost_and_never_promoted,
    );

    /// The split runs exactly the cases `run_all` runs, read from its source,
    /// so a case added to the suite cannot go unrun here. Every statement of
    /// `run_all` must read as a case call, however it is wrapped, or the
    /// guard fails rather than skip it.
    #[test]
    fn the_split_runs_every_case_of_the_suite() {
        let source = include_str!("../../../media-store/src/conformance.rs");
        let body = source
            .split_once("pub fn run_all")
            .and_then(|(_, rest)| rest.split_once('{'))
            .and_then(|(_, rest)| rest.split_once("\n}\n"))
            .expect("media-store's `conformance::run_all`")
            .0;
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let mut suite: Vec<&str> = compact
            .split(';')
            .filter(|statement| !statement.is_empty())
            .map(|statement| {
                statement
                    .strip_suffix("(make())")
                    .or_else(|| statement.strip_suffix("(make(),)"))
                    .unwrap_or_else(|| panic!("`run_all` runs `{statement}`, not a case call"))
            })
            .collect();
        suite.sort_unstable();
        let mut split: Vec<&str> = FILE_CASES.iter().chain(MEMORY_CASES).copied().collect();
        split.sort_unstable();
        assert!(!suite.is_empty(), "no cases found in `run_all`");
        assert_eq!(
            split, suite,
            "list each case of `run_all` under `FILE_CASES` (it restarts) or `MEMORY_CASES`"
        );
    }
}

fn publish(
    harness: &SqliteHarness,
    store: &MediaStore<SqliteMediaCatalog>,
    slot: u32,
    body: &[u8],
) -> FileId {
    match store
        .publish(
            harness.target(slot).as_ref(),
            Category::Retained,
            &mut Cursor::new(body),
            body.len() as u64,
            Sha256::digest(body).into(),
            NOW,
            &|| false,
        )
        .unwrap()
    {
        PublishOutcome::Published(id) => id,
        other => panic!("expected a new file, got {other:?}"),
    }
}

#[test]
fn superseded_slot_refuses_a_present_existing_twin_without_changing_it() {
    let harness = SqliteHarness::memory();
    let store = MediaStore::new(harness.root(), harness.catalog());
    let bytes = b"existing retained twin";
    let twin = publish(&harness, &store, 0, bytes);
    let target = harness.target(1);
    harness.supersede(1);
    let present = |id, length| {
        assert_eq!(id, twin);
        assert_eq!(length, bytes.len() as u64);
        Ok(FilePresence::Present)
    };
    assert_eq!(
        target
            .commit_existing(Category::Retained, &Sha256::digest(bytes).into(), &present)
            .unwrap(),
        ExistingOutcome::Superseded
    );
    assert!(harness.catalog().ready_file(twin).unwrap().is_some());
    let mut recovered = vec![0; bytes.len()];
    assert_eq!(
        store.read_at(&twin, 0, &mut recovered).unwrap(),
        Some(bytes.len())
    );
    assert_eq!(recovered, bytes);
}

#[test]
fn references_require_ready_files_and_repointing_releases_the_old_file() {
    let harness = SqliteHarness::memory();
    let store = MediaStore::new(harness.root(), harness.catalog());
    let token = harness.token(9);
    let pending = FileId([3; 16]);
    harness
        .catalog()
        .insert_pending(&NewFile {
            id: pending,
            key: media_store::FileKey::from_bytes([1; 32]),
            category: Category::Retained,
            byte_len: 1,
            digest: [2; 32],
            created_at: NOW,
        })
        .unwrap();
    let refused = harness.storage.connection.with_transaction(|| {
        let conn = harness.storage.lock()?;
        attach_slot(&conn, &token, pending)
    });
    assert!(
        matches!(&refused, Err(StorageError::Backend(m))
            if m.contains("media file reference requires a ready file")),
        "{refused:?}"
    );

    let old = publish(&harness, &store, 9, b"old");
    let new = publish(&harness, &store, 9, b"new");
    // The second publish re-pointed slot 9, releasing the old file's key.
    assert_eq!(store.file_state(&old).unwrap(), None);
    assert_eq!(store.file_state(&new).unwrap(), Some(FileState::Ready));
}

fn count(harness: &SqliteHarness, sql: &str, params: impl rusqlite::Params) -> i64 {
    harness
        .storage
        .lock()
        .unwrap()
        .query_row(sql, params, |r| r.get(0))
        .unwrap()
}

fn read(store: &MediaStore<SqliteMediaCatalog>, id: &FileId, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    assert_eq!(store.read_at(id, 0, &mut out).unwrap(), Some(len));
    out
}

/// Reads `content`, running `during` once before the first byte.
struct During<'a> {
    during: Option<Box<dyn FnOnce() + 'a>>,
    content: Cursor<Vec<u8>>,
}

impl std::io::Read for During<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if let Some(during) = self.during.take() {
            during();
        }
        self.content.read(out)
    }
}

/// Another publication of the same content became ready while this one
/// wrote its file. The ready commit drops its own row and attaches that
/// twin, whose key the other slot still needs, rather than marking it lost.
#[test]
fn a_twin_ready_before_the_commit_is_attached_not_lost() {
    let harness = SqliteHarness::memory();
    let store = MediaStore::new(harness.root(), harness.catalog());
    let body = b"the same picture, sent twice".to_vec();
    let twin = std::cell::Cell::new(None);
    let mut reader = During {
        during: Some(Box::new(|| {
            twin.set(Some(publish(&harness, &store, 1, &body)));
        })),
        content: Cursor::new(body.clone()),
    };
    let outcome = store
        .publish(
            harness.target(0).as_ref(),
            Category::Retained,
            &mut reader,
            body.len() as u64,
            Sha256::digest(&body).into(),
            NOW,
            &|| false,
        )
        .unwrap();
    let twin = twin.get().expect("the twin was published during the write");
    assert_eq!(outcome, PublishOutcome::Existing(twin));
    assert_eq!(store.file_state(&twin).unwrap(), Some(FileState::Ready));
    assert_eq!(count(&harness, "SELECT count(*) FROM media_files", []), 1);
    assert_eq!(
        count(
            &harness,
            "SELECT count(*) FROM media_file_refs WHERE file_id=?1",
            [twin.as_bytes().as_slice()]
        ),
        2,
        "both slots reference the twin"
    );
    assert_eq!(read(&store, &twin, body.len()), body);
}

/// A ready file found missing is marked lost, and its key is wiped with it.
#[test]
fn a_lost_file_keeps_no_key() {
    let harness = SqliteHarness::memory();
    let store = MediaStore::new(harness.root(), harness.catalog());
    let id = publish(&harness, &store, 9, b"gone");
    std::fs::remove_file(store.path(&id)).unwrap();
    assert_eq!(store.read_at(&id, 0, &mut [0; 4]).unwrap(), None);
    let (state, key): (i64, Vec<u8>) = harness
        .storage
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,file_key FROM media_files WHERE id=?1",
            [id.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((state, key), (STATE_LOST, vec![0; 32]));
}

/// Publishing a slot's current content again reuses the file and leaves the
/// slot's reference in place: dropping and re-adding it would release the
/// file before the new reference could point at it.
#[test]
fn republishing_a_slots_content_keeps_its_reference() {
    let harness = SqliteHarness::memory();
    let store = MediaStore::new(harness.root(), harness.catalog());
    let id = publish(&harness, &store, 9, b"same");
    let again = store
        .publish(
            harness.target(9).as_ref(),
            Category::Retained,
            &mut Cursor::new(b"same"),
            4,
            Sha256::digest(b"same").into(),
            NOW,
            &|| false,
        )
        .unwrap();
    assert_eq!(again, PublishOutcome::Existing(id));
    assert_eq!(store.file_state(&id).unwrap(), Some(FileState::Ready));
    assert_eq!(read(&store, &id, 4), b"same");
}

/// Regression for #3798: `page` must clamp limits above `i64::MAX` instead of
/// wrapping `usize::MAX as i64` into SQLite's unbounded `LIMIT -1`.
#[test]
fn page_clamps_usize_max_limit_instead_of_negative_sqlite_limit() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::RefCell;

    thread_local! {
        static TRACED_SQL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }
    fn record_media_files_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(stmt, _) = event
            && let Some(expanded) = stmt.expanded_sql()
            && expanded.contains("FROM media_files")
        {
            TRACED_SQL.with_borrow_mut(|sqls| sqls.push(expanded));
        }
    }

    let harness = SqliteHarness::memory();
    let store = MediaStore::new(harness.root(), harness.catalog());
    let id = publish(&harness, &store, 0, b"bounded");

    TRACED_SQL.with_borrow_mut(Vec::clear);
    harness
        .storage
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(record_media_files_sql),
        )
        .unwrap();

    let rows = harness.catalog().page(None, usize::MAX).unwrap();
    harness
        .storage
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
    assert_eq!(rows, vec![(id, FileState::Ready)]);
    let sqls = TRACED_SQL.with_borrow(Clone::clone);
    let expected_limit = format!("LIMIT {}", i64::try_from(usize::MAX).unwrap_or(i64::MAX));
    assert!(
        sqls.iter().any(|sql| sql.ends_with(&expected_limit)),
        "expected clamped non-negative LIMIT ({expected_limit}), traced: {sqls:?}"
    );
    assert!(
        sqls.iter().all(|sql| !sql.contains("LIMIT -")),
        "page must never issue a negative SQLite LIMIT: {sqls:?}"
    );
    assert!(harness.catalog().page(None, 0).unwrap().is_empty());
}

/// Regression for #3798: catalog operations retry transient `SQLITE_BUSY`
/// contention and preserve busy classification across `media_storage_error`.
#[test]
fn catalog_operations_retry_on_busy_and_preserve_busy_classification() {
    use crate::protocol::storage::write_contention::{Release, SharedDatabase};

    let db = SharedDatabase::new();
    let store = db.open();
    let catalog = SqliteMediaCatalog::new(store.app_storage());
    let file = NewFile {
        id: FileId([0x77; 16]),
        key: media_store::FileKey::from_bytes([0x88; 32]),
        category: Category::Retained,
        byte_len: 12,
        digest: [0x99; 32],
        created_at: NOW,
    };

    let hold = db.hold_write_lock(Release::AfterAFailedAttempt, |_| {});
    catalog
        .insert_pending(&file)
        .expect("insert_pending should retry past transient SQLITE_BUSY");
    hold.join();
    assert_eq!(
        catalog.file_state(file.id).unwrap(),
        Some(FileState::Pending)
    );

    let mapped_catalog = catalog_error(StorageError::Busy("database is locked".into()));
    let roundtripped = media_storage_error(media_store::MediaError::from(mapped_catalog));
    assert!(
        matches!(&roundtripped, StorageError::Busy(detail) if !detail.contains("database is locked")),
        "busy classification must survive media_storage_error without leaking raw SQLite text: {roundtripped:?}"
    );
    assert!(roundtripped.is_transient());
}

/// Real OS subprocess `SIGKILL` crash-recovery tests for `MediaStore` +
/// file-backed SQLCipher `SqliteMediaCatalog` (mdk#3809).
mod sigkill_crash_recovery {
    use std::io::{BufRead as _, BufReader, Cursor, Read as _, Write as _};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use media_store::{Category, FileId, FileState, MEDIA_DIRECTORY, MediaCatalog, MediaStore};

    use super::*;

    const CHILD_CASE_ENV: &str = "MDK_MEDIA_SIGKILL_CASE";
    const CHILD_DIR_ENV: &str = "MDK_MEDIA_SIGKILL_DIR";
    const READY_PREFIX: &str = "MDK_MEDIA_SIGKILL_READY:";
    const SIGKILL_DB_KEY: [u8; 32] = [0x5c; 32];
    const READY_TIMEOUT: Duration = Duration::from_secs(120);

    fn deterministic_body(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
            .collect()
    }

    fn digest(body: &[u8]) -> [u8; 32] {
        Sha256::digest(body).into()
    }

    fn open_storage(dir: &Path) -> SqliteAccountStorage {
        let key = SqlCipherKey::raw(SIGKILL_DB_KEY);
        let storage = SqliteAccountStorage::open_encrypted(dir.join("session.sqlite"), &key)
            .expect("open encrypted session sqlite");
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)",
                [GROUP],
            )
            .unwrap();
        storage
    }

    fn open_store(dir: &Path) -> (SqliteAccountStorage, MediaStore<SqliteMediaCatalog>) {
        let storage = open_storage(dir);
        let store = MediaStore::new(
            dir.join(MEDIA_DIRECTORY),
            SqliteMediaCatalog::new(storage.app_storage()),
        );
        (storage, store)
    }

    fn register_slot(storage: &SqliteAccountStorage, slot: u32) -> (Vec<u8>, AttachmentAssetRef) {
        let message = format!("{:064x}", slot + 100);
        let tag = vec![
            "imeta".to_owned(),
            "m image/png".to_owned(),
            format!("x {}", hex::encode([slot as u8; 32])),
        ];
        storage
            .app_storage()
            .record_app_event(&StoredAppEvent {
                group_id_hex: GROUP.into(),
                message_id_hex: message.clone(),
                source_message_id_hex: Some(message.clone()),
                source_epoch: Some(1),
                direction: "received".into(),
                sender: "author".into(),
                plaintext: String::new(),
                kind: 9,
                tags: vec![tag.clone()],
                recorded_at: NOW,
                received_at: NOW,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        let entry = AttachmentHistoryEntry {
            reaction_artwork: false,
            emoji_tags: Vec::new(),
            message_id_hex: message.clone(),
            attachment_index: 0,
            source_message_id_hex: message.clone(),
            source_epoch: Some(1),
            sender: "author".into(),
            timeline_at: NOW,
            received_at: NOW,
            slot: serde_json::to_value(&tag).unwrap(),
        };
        let AttachmentDemand::Requested(asset) = storage
            .app_storage()
            .request_attachment_acquisition(GROUP, &entry, [slot as u8; 32], NOW)
            .unwrap()
        else {
            panic!("expected requested attachment acquisition");
        };
        let token = slot_token(storage, slot);
        (token, asset)
    }

    fn slot_token(storage: &SqliteAccountStorage, slot: u32) -> Vec<u8> {
        let message = format!("{:064x}", slot + 100);
        storage
            .lock()
            .unwrap()
            .query_row(
                "SELECT token FROM attachment_acquisition WHERE message_id_hex=?1",
                [&message],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn files_on_disk(root: &Path) -> usize {
        let Ok(shards) = std::fs::read_dir(root) else {
            return 0;
        };
        shards
            .filter_map(|shard| std::fs::read_dir(shard.ok()?.path()).ok())
            .map(|files| files.count())
            .sum()
    }

    fn sweep_all(store: &MediaStore<SqliteMediaCatalog>) -> (u64, u64, u64) {
        let (mut pending, mut orphans, mut lost) = (0, 0, 0);
        for _ in 0..10_000 {
            let batch = store.sweep(4).unwrap();
            pending += batch.pending_removed;
            orphans += batch.orphans_unlinked;
            lost += batch.lost_marked;
            if batch.complete {
                return (pending, orphans, lost);
            }
        }
        panic!("sweep did not complete");
    }

    fn read_all(store: &MediaStore<SqliteMediaCatalog>, id: &FileId) -> Option<Vec<u8>> {
        let mut reader = store.open_reader(id).unwrap()?;
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        Some(out)
    }

    fn parse_file_id(hex_str: &str) -> FileId {
        let bytes: [u8; 16] = hex::decode(hex_str)
            .expect("valid file id hex")
            .try_into()
            .expect("16-byte file id");
        FileId(bytes)
    }

    fn signal_ready_and_block(payload: &str) -> ! {
        let mut stdout = std::io::stdout().lock();
        // Leading newline ensures the marker starts on its own line even when
        // libtest runs single-threaded (`test <name> ... ` has no newline).
        writeln!(stdout, "\n{READY_PREFIX}{payload}").expect("write ready marker");
        stdout.flush().expect("flush ready marker");
        drop(stdout);
        // Block on piped stdin kept open by parent until OS SIGKILL arrives.
        // If stdin hits EOF (parent died), exit immediately so no orphan lingers.
        let mut buf = [0_u8; 1];
        let _ = std::io::stdin().read(&mut buf);
        std::process::exit(99);
    }

    fn spawn_and_kill_when_ready(case: &str, dir: &Path) -> String {
        let mut child = Command::new(std::env::current_exe().expect("current test executable"))
            .args([
                "--ignored",
                "--exact",
                "app::media_catalog::tests::sigkill_crash_recovery::media_store_sigkill_child",
                "--nocapture",
            ])
            .env(CHILD_CASE_ENV, case)
            .env(CHILD_DIR_ENV, dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn media-store sigkill child");
        // Keep stdin open until after `child.kill()` so the child stays blocked.
        let _stdin = child.stdin.take().expect("child stdin");
        let stdout = child.stdout.take().expect("child stdout");
        let (line_tx, lines) = mpsc::channel();
        let stdout_reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if line_tx.send(line).is_err() {
                    return;
                }
            }
        });
        let mut stderr = child.stderr.take().expect("child stderr");
        let stderr_reader = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });

        let deadline = Instant::now() + READY_TIMEOUT;
        let mut seen_stdout = Vec::new();
        let ready_payload = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match lines.recv_timeout(remaining) {
                Ok(Ok(line)) => {
                    if let Some(payload) = line.strip_prefix(READY_PREFIX) {
                        break Ok(payload.to_owned());
                    }
                    seen_stdout.push(line);
                }
                Ok(Err(error)) => break Err(format!("reading child stdout failed: {error}")),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err("child closed stdout before signalling ready".to_owned());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    break Err(format!(
                        "timed out after {READY_TIMEOUT:?} waiting for ready"
                    ));
                }
            }
        };

        match ready_payload {
            Ok(payload) => {
                child.kill().expect("SIGKILL child process");
                let status = child.wait().expect("reap killed child");
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                assert!(
                    !status.success(),
                    "{case}: killed child must not exit cleanly: {status:?}"
                );
                #[cfg(unix)]
                assert!(
                    status.code().is_none(),
                    "{case}: expected signal termination (SIGKILL), got {status:?}"
                );
                payload
            }
            Err(reason) => {
                let _ = child.kill();
                let status = child.wait();
                let _ = stdout_reader.join();
                let stderr = stderr_reader.join().unwrap_or_default();
                panic!(
                    "media-store sigkill child ({case}) failed: {reason}\nstatus: {status:?}\nstdout:\n{}\nstderr:\n{stderr}",
                    seen_stdout.join("\n")
                );
            }
        }
    }

    /// Streams `content`, pausing after at least one full 64 KiB encrypted
    /// segment has been written to the OS file (before `finish()`, `sync_file`,
    /// or `commit_ready`).
    struct MidWriteSigkillReader {
        content: Cursor<Vec<u8>>,
        pause_after: usize,
        delivered: usize,
    }

    impl std::io::Read for MidWriteSigkillReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.delivered >= self.pause_after {
                signal_ready_and_block("mid_write");
            }
            let max = out.len().min(32 * 1024);
            let n = self.content.read(&mut out[..max])?;
            self.delivered += n;
            Ok(n)
        }
    }

    struct Unread;

    impl std::io::Read for Unread {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("reused ready file must not read body")
        }
    }

    #[test]
    #[ignore = "spawned by media_catalog sigkill crash tests"]
    fn media_store_sigkill_child() {
        let Ok(case) = std::env::var(CHILD_CASE_ENV) else {
            return;
        };
        let dir = PathBuf::from(std::env::var_os(CHILD_DIR_ENV).expect("child dir env"));
        let (storage, store) = open_store(&dir);
        match case.as_str() {
            "mid_write" => {
                let body = deterministic_body(200_000, 11);
                let (token, _) = register_slot(&storage, 0);
                let target = SlotPublication::new(storage.app_storage(), token);
                // 96 KiB exceeds the 64 KiB segment buffer so header + segment 0
                // are flushed to the on-disk file before the child pauses.
                let mut reader = MidWriteSigkillReader {
                    content: Cursor::new(body.clone()),
                    pause_after: 96 * 1024,
                    delivered: 0,
                };
                let _ = store.publish(
                    &target,
                    Category::Retained,
                    &mut reader,
                    body.len() as u64,
                    digest(&body),
                    NOW,
                    &|| false,
                );
                panic!("mid_write child was not killed");
            }
            "after_commit_ready" => {
                let body = deterministic_body(150_000, 22);
                let (token, _) = register_slot(&storage, 0);
                let target = SlotPublication::new(storage.app_storage(), token);
                let PublishOutcome::Published(id) = store
                    .publish(
                        &target,
                        Category::Retained,
                        &mut Cursor::new(&body),
                        body.len() as u64,
                        digest(&body),
                        NOW,
                        &|| false,
                    )
                    .unwrap()
                else {
                    panic!("expected new published file");
                };
                // Keep both a live reader and unclosed SQLCipher WAL handle open.
                let _live_reader = store.open_reader(&id).unwrap().unwrap();
                signal_ready_and_block(&hex::encode(id.as_bytes()));
            }
            "between_row_removal_and_unlink" => {
                let kept_body = deterministic_body(80_000, 33);
                let victim_body = deterministic_body(90_000, 44);
                let (kept_token, _) = register_slot(&storage, 0);
                let (victim_token, victim_asset) = register_slot(&storage, 1);
                let kept_target = SlotPublication::new(storage.app_storage(), kept_token);
                let victim_target = SlotPublication::new(storage.app_storage(), victim_token);
                let PublishOutcome::Published(kept_id) = store
                    .publish(
                        &kept_target,
                        Category::Retained,
                        &mut Cursor::new(&kept_body),
                        kept_body.len() as u64,
                        digest(&kept_body),
                        NOW,
                        &|| false,
                    )
                    .unwrap()
                else {
                    panic!("expected published kept file");
                };
                let PublishOutcome::Published(victim_id) = store
                    .publish(
                        &victim_target,
                        Category::Retained,
                        &mut Cursor::new(&victim_body),
                        victim_body.len() as u64,
                        digest(&victim_body),
                        NOW,
                        &|| false,
                    )
                    .unwrap()
                else {
                    panic!("expected published victim file");
                };
                let released = storage
                    .app_storage()
                    .remove_attachment_reference_releasing(&victim_asset)
                    .unwrap()
                    .expect("victim slot removed");
                assert_eq!(released, vec![victim_id]);
                // Crash right before `store.unlink_released(&released)`.
                signal_ready_and_block(&format!(
                    "{}:{}",
                    hex::encode(kept_id.as_bytes()),
                    hex::encode(victim_id.as_bytes())
                ));
            }
            other => panic!("unknown media-store sigkill case: {other}"),
        }
    }

    #[test]
    fn sigkill_mid_write_before_commit_ready_reopens_and_sweeps_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let payload = spawn_and_kill_when_ready("mid_write", dir.path());
        assert_eq!(payload, "mid_write");

        let (storage, store) = open_store(dir.path());
        let rows = store.catalog().page(None, 10).unwrap();
        assert_eq!(
            rows.len(),
            1,
            "pending row must survive SIGKILL into reopen"
        );
        let (pending_id, state) = rows[0];
        assert_eq!(state, FileState::Pending);
        let partial_len = std::fs::metadata(store.path(&pending_id))
            .expect("partial encrypted file must exist on disk after mid-write SIGKILL")
            .len();
        assert!(
            partial_len > 0,
            "partial encrypted file must contain flushed ciphertext bytes"
        );
        assert!(
            store.open_reader(&pending_id).unwrap().is_none(),
            "pending file must never be adopted after SIGKILL"
        );

        assert_eq!(sweep_all(&store), (1, 0, 0));
        assert!(store.catalog().page(None, 10).unwrap().is_empty());
        assert_eq!(files_on_disk(&dir.path().join(MEDIA_DIRECTORY)), 0);
        assert_eq!(sweep_all(&store), (0, 0, 0));

        // Re-publishing the same slot completes cleanly after crash recovery.
        let body = deterministic_body(200_000, 11);
        let target = SlotPublication::new(storage.app_storage(), slot_token(&storage, 0));
        let PublishOutcome::Published(fresh_id) = store
            .publish(
                &target,
                Category::Retained,
                &mut Cursor::new(&body),
                body.len() as u64,
                digest(&body),
                NOW,
                &|| false,
            )
            .unwrap()
        else {
            panic!("expected fresh publish after mid-write sweep");
        };
        assert!(store.verify(&fresh_id, &digest(&body)).unwrap());
        assert_eq!(
            read_all(&store, &fresh_id).as_deref(),
            Some(body.as_slice())
        );
    }

    #[test]
    fn sigkill_after_commit_ready_survives_reopen_and_decrypts_identically() {
        let dir = tempfile::tempdir().unwrap();
        let id = parse_file_id(&spawn_and_kill_when_ready("after_commit_ready", dir.path()));
        let body = deterministic_body(150_000, 22);

        let (storage, store) = open_store(dir.path());
        assert_eq!(store.file_state(&id).unwrap(), Some(FileState::Ready));
        assert_eq!(sweep_all(&store), (0, 0, 0));
        assert!(store.verify(&id, &digest(&body)).unwrap());
        assert_eq!(read_all(&store, &id).as_deref(), Some(body.as_slice()));

        // A second slot with identical content reuses the surviving ready file.
        let (slot1_token, _) = register_slot(&storage, 1);
        let target = SlotPublication::new(storage.app_storage(), slot1_token);
        let reused = store
            .publish(
                &target,
                Category::Retained,
                &mut Unread,
                body.len() as u64,
                digest(&body),
                NOW,
                &|| false,
            )
            .unwrap();
        assert_eq!(reused, PublishOutcome::Existing(id));
        assert_eq!(files_on_disk(&dir.path().join(MEDIA_DIRECTORY)), 1);
    }

    #[test]
    fn sigkill_between_row_removal_and_file_unlink_sweeps_orphan_and_preserves_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let payload = spawn_and_kill_when_ready("between_row_removal_and_unlink", dir.path());
        let (kept_hex, victim_hex) = payload
            .split_once(':')
            .expect("payload must contain kept:victim ids");
        let kept_id = parse_file_id(kept_hex);
        let victim_id = parse_file_id(victim_hex);
        let kept_body = deterministic_body(80_000, 33);

        let (_storage, store) = open_store(dir.path());
        assert_eq!(
            store.file_state(&victim_id).unwrap(),
            None,
            "victim row/key must already be deleted before SIGKILL"
        );
        assert!(
            store.path(&victim_id).exists(),
            "orphan victim file must remain on disk until post-crash sweep"
        );
        assert_eq!(store.file_state(&kept_id).unwrap(), Some(FileState::Ready));

        assert_eq!(sweep_all(&store), (0, 1, 0));
        assert!(
            !store.path(&victim_id).exists(),
            "post-crash sweep must unlink the orphan victim file"
        );
        assert_eq!(files_on_disk(&dir.path().join(MEDIA_DIRECTORY)), 1);
        assert_eq!(
            store.catalog().page(None, 10).unwrap(),
            vec![(kept_id, FileState::Ready)]
        );
        assert!(store.verify(&kept_id, &digest(&kept_body)).unwrap());
        assert_eq!(
            read_all(&store, &kept_id).as_deref(),
            Some(kept_body.as_slice())
        );
    }
}

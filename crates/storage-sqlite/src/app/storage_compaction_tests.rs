use super::*;
use crate::{SqlCipherKey, SqliteAccountStorage};

const FILLER_ROWS: i64 = 2_000;
const FILLER_BYTES: i64 = 4_000;

fn key() -> SqlCipherKey {
    SqlCipherKey::raw([0x5c; 32])
}

struct Fixture {
    dir: tempfile::TempDir,
    store: SqliteAccountStorage,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteAccountStorage::open_encrypted(dir.path().join("session.sqlite"), &key())
            .unwrap();
        // The layout accounts created before incremental mode have.
        store.app_storage().make_non_incremental_for_test().unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE compaction_filler(id INTEGER PRIMARY KEY, body BLOB NOT NULL);
                 CREATE TABLE compaction_marker(value TEXT NOT NULL);
                 INSERT INTO compaction_marker VALUES('kept');",
            )
            .unwrap();
        Self { dir, store }
    }

    /// About 8 MB of rows, then deleted: free pages inside the file.
    fn fill_and_delete(&self) {
        let conn = self.store.lock().unwrap();
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
             INSERT INTO compaction_filler(body) SELECT randomblob(?2) FROM n",
            rusqlite::params![FILLER_ROWS, FILLER_BYTES],
        )
        .unwrap();
        conn.execute("DELETE FROM compaction_filler", []).unwrap();
        let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }

    fn space(&self) -> DatabaseSpace {
        self.store.app_storage().database_space().unwrap()
    }

    fn file_len(&self) -> u64 {
        std::fs::metadata(self.dir.path().join("session.sqlite"))
            .unwrap()
            .len()
    }

    fn marker(&self) -> String {
        self.store
            .lock()
            .unwrap()
            .query_row("SELECT value FROM compaction_marker", [], |r| r.get(0))
            .unwrap()
    }
}

/// A populated database with free pages shrinks on disk, keeps its rows, and
/// switches to incremental mode, after which freed pages return in bounded
/// steps without another full copy.
#[test]
fn compaction_shrinks_the_file_and_then_reclaims_incrementally() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    fixture.fill_and_delete();
    let before = fixture.space();
    assert!(!before.incremental);
    assert!(before.free_bytes() > 6_000_000, "{before:?}");
    assert_eq!(
        app.reclaim_free_pages(u64::MAX).unwrap(),
        PageReclaim::default(),
        "not before compaction"
    );
    let file_before = fixture.file_len();

    assert!(app.compact_database().unwrap(), "the WAL was truncated");
    let after = fixture.space();
    assert!(after.incremental);
    assert_eq!(after.free_pages, 0);
    assert!(
        fixture.file_len() + 6_000_000 < file_before,
        "the file shrank on disk"
    );
    assert_eq!(fixture.marker(), "kept");

    fixture.fill_and_delete();
    let freed = fixture.space().free_pages;
    assert!(freed > 1_000);
    let file_bloated = fixture.file_len();
    assert_eq!(app.reclaim_free_pages(100).unwrap().pages, 100, "bounded");
    let rest = app.reclaim_free_pages(u64::MAX).unwrap();
    assert_eq!(
        rest,
        PageReclaim {
            pages: freed - 100,
            truncated: true
        }
    );
    assert_eq!(fixture.space().free_pages, 0);
    // The reclaim's own truncate shrank the file: no extra checkpoint here.
    assert!(fixture.file_len() + 6_000_000 < file_bloated);
    assert_eq!(fixture.marker(), "kept");
}

/// Compaction never runs inside a caller's transaction.
#[test]
fn compaction_is_refused_inside_a_transaction() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let result: StorageResult<bool> = app.connection.with_transaction(|| app.compact_database());
    // The guard's own refusal: without it the `VACUUM` fails inside the
    // transaction anyway, with SQLite's message.
    assert!(
        matches!(&result, Err(StorageError::Backend(m))
            if m == "database compaction cannot run inside a transaction"),
        "{result:?}"
    );
    assert!(!fixture.space().incremental);
}

/// A close (a host about to suspend) does not wait out a compaction, even one
/// that begins after the compaction checked for a close and before its
/// `VACUUM` starts: the copy polls the close latch, stops, and rolls back.
/// The reopened database is as it was, and compacts later.
#[test]
fn a_close_stops_a_compaction_that_has_not_started_copying() {
    let fixture = Fixture::new();
    fixture.fill_and_delete();
    let before = fixture.space();
    let (paused_tx, paused_rx) = std::sync::mpsc::channel::<()>();
    let app = fixture.store.app_storage();
    let compacting = std::thread::spawn(move || {
        let probe = app.clone();
        app.compact_database_pausing_for_test(&|| {
            let _ = paused_tx.send(());
            while !probe.is_closing_for_test() {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        })
    });
    paused_rx.recv().unwrap();
    fixture.store.closer().begin_close();
    let closing = std::time::Instant::now();
    // The interrupted `VACUUM`, not the earlier closing check, must still
    // classify as `StorageError::Closed`.
    let stopped = compacting.join().unwrap();
    assert!(
        matches!(&stopped, Err(StorageError::Closed(_))),
        "close-interrupted compaction must classify as Closed: {stopped:?}"
    );
    fixture.store.close().unwrap();
    assert!(closing.elapsed() < std::time::Duration::from_secs(5));

    let reopened =
        SqliteAccountStorage::open_encrypted(fixture.dir.path().join("session.sqlite"), &key())
            .unwrap();
    let app = reopened.app_storage();
    let space = app.database_space().unwrap();
    assert!(!space.incremental);
    assert_eq!(space.free_pages, before.free_pages);
    let marker = || -> String {
        reopened
            .lock()
            .unwrap()
            .query_row("SELECT value FROM compaction_marker", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(marker(), "kept");
    assert!(app.compact_database().unwrap());
    assert!(app.database_space().unwrap().incremental);
    assert_eq!(marker(), "kept");
}

/// A reader on another connection (the account engine's) that holds an older
/// snapshot blocks the truncate after the VACUUM without failing it: the
/// compaction commits, reports the WAL untruncated, and a later truncate
/// finishes the job once the reader is gone.
#[test]
fn a_reader_blocks_the_truncate_and_a_later_one_finishes_it() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    fixture.fill_and_delete();
    let file_before = fixture.file_len();
    let path = fixture.dir.path().join("session.sqlite");
    let reader = rusqlite::Connection::open(&path).unwrap();
    crate::open_hardened_sqlcipher(&reader, &key(), crate::SqlCipherHardening::cipher_only())
        .unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM compaction_marker", [], |r| r.get(0))
        .unwrap();

    assert!(
        !app.compact_database().unwrap(),
        "the reader blocked the truncate"
    );
    assert!(app.wal_truncate_pending());
    assert!(
        fixture.space().incremental,
        "the compaction itself committed"
    );
    let wal = || {
        std::fs::metadata(fixture.dir.path().join("session.sqlite-wal"))
            .map(|m| m.len())
            .unwrap_or(0)
    };
    assert!(wal() > 0);
    assert!(!app.truncate_wal().unwrap(), "still held");

    assert!(app.wal_truncate_pending());
    reader.execute_batch("COMMIT").unwrap();
    assert!(app.truncate_wal().unwrap());
    assert!(!app.wal_truncate_pending());
    assert_eq!(wal(), 0);
    assert!(fixture.file_len() + 6_000_000 < file_before);
    assert_eq!(fixture.marker(), "kept");
}

/// A new account database starts incremental: it never needs the one-time
/// compaction, and freed pages return without it.
#[test]
fn a_new_database_starts_incremental() {
    let dir = tempfile::tempdir().unwrap();
    let key = key();
    let path = dir.path().join("session.sqlite");
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert!(store.app_storage().database_space().unwrap().incremental);
    store.close().unwrap();
    // Reopening an existing database keeps its mode and never rewrites it.
    let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    reopened
        .app_storage()
        .make_non_incremental_for_test()
        .unwrap();
    reopened.close().unwrap();
    let again = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert!(!again.app_storage().database_space().unwrap().incremental);
}

/// Regression for #3798: a failed `VACUUM` must not reset `auto_vacuum` to
/// `NONE` on an already-incremental database, and leaves a non-incremental
/// database's on-disk header unchanged.
#[test]
fn failed_compaction_does_not_reset_auto_vacuum_to_none() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("session.sqlite");
    let key = key();
    let store = SqliteAccountStorage::open_encrypted_with_options(
        &path,
        &key,
        crate::SqliteStorageOptions {
            busy_timeout_ms: 0,
            ..crate::SqliteStorageOptions::default()
        },
    )
    .unwrap();
    let app = store.app_storage();
    assert!(app.database_space().unwrap().incremental);

    let blocker = rusqlite::Connection::open(&path).unwrap();
    crate::open_hardened_sqlcipher(&blocker, &key, crate::SqlCipherHardening::cipher_only())
        .unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();

    // Already incremental -> failed VACUUM must not stage a pending
    // `auto_vacuum = NONE` switch that a subsequent `VACUUM` would commit.
    let err = app.compact_database().unwrap_err();
    assert!(matches!(err, StorageError::Busy(_)), "{err:?}");
    blocker.execute_batch("ROLLBACK;").unwrap();
    store.lock().unwrap().vacuum().unwrap();
    assert!(
        app.database_space().unwrap().incremental,
        "failed compact_database must not downgrade an incremental database to auto_vacuum=NONE"
    );

    // Non-incremental -> failed VACUUM leaves the on-disk mode non-incremental.
    app.make_non_incremental_for_test().unwrap();
    assert!(!app.database_space().unwrap().incremental);
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let err = app.compact_database().unwrap_err();
    assert!(matches!(err, StorageError::Busy(_)), "{err:?}");
    blocker.execute_batch("ROLLBACK;").unwrap();
    drop(blocker);
    store.close().unwrap();

    let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert!(
        !reopened.app_storage().database_space().unwrap().incremental,
        "failed compact_database must not rewrite a non-incremental header on disk"
    );
}

/// Regression for PR #3818 review: on an existing `auto_vacuum = FULL`
/// database, a failed `compact_database` (e.g. `VACUUM` blocked by a competing
/// writer) must leave the on-disk mode as `FULL` rather than persisting
/// `INCREMENTAL` before `VACUUM` succeeds.
#[test]
fn failed_compaction_preserves_full_auto_vacuum_mode_under_write_contention() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("full-mode-contention.sqlite");
    let key = key();
    let store = SqliteAccountStorage::open_encrypted_with_options(
        &path,
        &key,
        crate::SqliteStorageOptions {
            busy_timeout_ms: 0,
            ..crate::SqliteStorageOptions::default()
        },
    )
    .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute_batch("PRAGMA auto_vacuum = FULL; VACUUM;")
            .unwrap();
        let mode: i64 = conn
            .query_row("SELECT auto_vacuum FROM pragma_auto_vacuum()", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(mode, 1, "fixture should start in auto_vacuum=FULL");
    }
    let app = store.app_storage();
    assert!(!app.database_space().unwrap().incremental);

    thread_local! {
        static BLOCKER: std::cell::RefCell<Option<rusqlite::Connection>> =
            const { std::cell::RefCell::new(None) };
        static FIRED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    fn lock_before_vacuum(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
            && sql.eq_ignore_ascii_case("VACUUM")
            && !FIRED.replace(true)
        {
            BLOCKER.with_borrow(|blocker| {
                if let Some(conn) = blocker {
                    conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
                }
            });
        }
    }

    let blocker = rusqlite::Connection::open(&path).unwrap();
    crate::open_hardened_sqlcipher(&blocker, &key, crate::SqlCipherHardening::cipher_only())
        .unwrap();
    FIRED.set(false);
    BLOCKER.set(Some(blocker));
    // Acquire the competing write lock right as `VACUUM` begins (after any
    // preceding `PRAGMA auto_vacuum=INCREMENTAL` would already have committed
    // to a `FULL` database header on disk).
    store
        .lock()
        .unwrap()
        .trace_v2(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(lock_before_vacuum),
        )
        .unwrap();

    let err = app.compact_database().unwrap_err();
    assert!(matches!(err, StorageError::Busy(_)), "{err:?}");
    assert!(FIRED.get(), "trace hook must have fired before VACUUM");
    store
        .lock()
        .unwrap()
        .trace_v2(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
    let blocker = BLOCKER.take().unwrap();
    blocker.execute_batch("ROLLBACK;").unwrap();
    drop(blocker);
    store.close().unwrap();

    let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let reopened_mode: i64 = reopened
        .lock()
        .unwrap()
        .query_row("SELECT auto_vacuum FROM pragma_auto_vacuum()", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        reopened_mode, 1,
        "failed compact_database on FULL database must not persist INCREMENTAL on disk"
    );
    assert!(!reopened.app_storage().database_space().unwrap().incremental);

    // Once uncontended, compaction transitions FULL -> INCREMENTAL cleanly.
    assert!(reopened.app_storage().compact_database().unwrap());
    assert!(reopened.app_storage().database_space().unwrap().incremental);
    reopened.close().unwrap();

    let after_success = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert!(
        after_success
            .app_storage()
            .database_space()
            .unwrap()
            .incremental
    );
}

/// After a write burst pushes `session.sqlite-wal` past `journal_size_limit`
/// (4 MiB), a pinned reader blocks reclamation without causing errors or stalls,
/// and once the reader finishes, subsequent WAL-reset commits shrink the live
/// `-wal` back to the 4 MiB cap without closing the database (mdk#4414).
#[test]
fn wal_journal_size_limit_trims_after_burst_and_respects_pinned_reader() {
    const LIMIT: u64 = 4 * 1024 * 1024;
    let fixture = Fixture::new();
    let path = fixture.dir.path().join("session.sqlite");
    let wal_len = || {
        std::fs::symlink_metadata(fixture.dir.path().join("session.sqlite-wal"))
            .map(|meta| meta.len())
            .unwrap_or(0)
    };

    let reader = rusqlite::Connection::open(&path).unwrap();
    crate::open_hardened_sqlcipher(&reader, &key(), crate::SqlCipherHardening::cipher_only())
        .unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM compaction_marker", [], |r| r.get(0))
        .unwrap();

    // ~6 MiB burst while a reader pins an older snapshot.
    {
        let conn = fixture.store.lock().unwrap();
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
             INSERT INTO compaction_filler(body) SELECT randomblob(?2) FROM n",
            rusqlite::params![1_600_i64, FILLER_BYTES],
        )
        .unwrap();
    }
    let burst_len = wal_len();
    assert!(
        burst_len > LIMIT,
        "burst should exceed 4 MiB cap (got {burst_len})"
    );

    // Follow-up write while pinned must succeed without erroring, and cannot
    // reclaim past the pinned snapshot.
    fixture
        .store
        .lock()
        .unwrap()
        .execute("INSERT INTO compaction_marker VALUES('pinned')", [])
        .unwrap();
    assert!(wal_len() > LIMIT, "WAL stays pinned while reader is open");

    reader.execute_batch("COMMIT").unwrap();

    // First write completes the PASSIVE autocheckpoint; second restarts the WAL
    // at frame 0 and triggers SQLite's `journal_size_limit` truncation on commit.
    for tag in ["after-1", "after-2"] {
        fixture
            .store
            .lock()
            .unwrap()
            .execute("INSERT INTO compaction_marker VALUES(?1)", [tag])
            .unwrap();
    }
    let trimmed_len = wal_len();
    assert!(
        trimmed_len <= LIMIT,
        "live WAL should shrink to <= {LIMIT} bytes after reader releases (got {trimmed_len}, burst was {burst_len})"
    );
}

/// `truncate_wal_if_oversized` leaves in-memory and small (<= 4 MiB) WALs alone,
/// truncates an unpinned idle burst (> 4 MiB) to zero, and defers without
/// blocking or erroring when a reader pins the burst (mdk#4414).
#[test]
fn truncate_wal_if_oversized_skips_small_wal_and_truncates_idle_burst() {
    const LIMIT: u64 = 4 * 1024 * 1024;
    let memory = SqliteAccountStorage::in_memory().unwrap();
    assert!(memory.app_storage().truncate_wal_if_oversized().unwrap());
    assert!(!memory.app_storage().wal_truncate_pending());

    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let path = fixture.dir.path().join("session.sqlite");
    let wal_len = || {
        std::fs::symlink_metadata(fixture.dir.path().join("session.sqlite-wal"))
            .map(|meta| meta.len())
            .unwrap_or(0)
    };
    assert!(app.truncate_wal().unwrap());
    assert_eq!(wal_len(), 0);

    // Small write (<= 4 MiB): skipped, no checkpoint or pending flag.
    fixture
        .store
        .lock()
        .unwrap()
        .execute("INSERT INTO compaction_marker VALUES('small')", [])
        .unwrap();
    let small_len = wal_len();
    assert!(small_len > 0 && small_len <= LIMIT);
    assert!(app.truncate_wal_if_oversized().unwrap());
    assert_eq!(wal_len(), small_len, "small WAL must not be truncated");
    assert!(!app.wal_truncate_pending());

    // Oversized burst (> 4 MiB) while a reader pins the snapshot: deferred
    // immediately without error, and marks `wal_truncate_pending`.
    let reader = rusqlite::Connection::open(&path).unwrap();
    crate::open_hardened_sqlcipher(&reader, &key(), crate::SqlCipherHardening::cipher_only())
        .unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM compaction_marker", [], |r| r.get(0))
        .unwrap();
    fixture
        .store
        .lock()
        .unwrap()
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
             INSERT INTO compaction_filler(body) SELECT randomblob(?2) FROM n",
            rusqlite::params![1_600_i64, FILLER_BYTES],
        )
        .unwrap();
    assert!(wal_len() > LIMIT);
    assert!(!app.truncate_wal_if_oversized().unwrap());
    assert!(app.wal_truncate_pending());
    assert!(wal_len() > LIMIT);

    // Once the reader finishes, an idle truncate shrinks the WAL to zero.
    reader.execute_batch("COMMIT").unwrap();
    assert!(app.truncate_wal_if_oversized().unwrap());
    assert!(!app.wal_truncate_pending());
    assert_eq!(wal_len(), 0);
}

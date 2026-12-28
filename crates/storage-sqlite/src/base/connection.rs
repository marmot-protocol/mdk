use crate::{
    SqliteResultExt,
    base::{migrations, process_setup},
};
use cgka_traits::storage::{StorageError, StorageResult};
use std::collections::HashMap;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "android", test))]
use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, OnceLock, Weak};
use std::thread::ThreadId;
use std::time::Duration;
use zeroize::Zeroizing;

/// Closed storage boundaries. Observers must only aggregate timings; they must
/// not access storage or block on I/O, since a connection may still be held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqliteTimingOperation {
    ConnectionWait,
    ReadOnlyConnectionWait,
    Transaction,
    WriteBegin,
}
pub type SqliteTimingObserver = Arc<dyn Fn(SqliteTimingOperation, Duration, bool) + Send + Sync>;

/// Maximum number of attempts a write operation makes before giving up and
/// surfacing the transient `Busy` error. The connection already sets
/// `PRAGMA busy_timeout`, so each attempt blocks for that long inside SQLite
/// before returning `SQLITE_BUSY`; this retry loop adds a second, coarser layer
/// so brief contention from a concurrent writer (a background sync, projection
/// rebuild, retention prune, or a WAL checkpoint racing the send path)
/// self-resolves instead of bubbling to the user as "Send failed". See issue
/// #484.
const BUSY_MAX_ATTEMPTS: u32 = 6;

/// Base backoff between busy retries. Backoff grows exponentially per attempt
/// (capped at [`BUSY_BACKOFF_CAP`]) with no jitter — the in-process write mutex
/// already serialises this connection's writers, so contention here is with a
/// *separate* connection/process and a deterministic backoff is sufficient.
const BUSY_BACKOFF_BASE: Duration = Duration::from_millis(20);

/// Upper bound on a single busy-retry backoff sleep.
const BUSY_BACKOFF_CAP: Duration = Duration::from_millis(250);

/// SQLite's default WAL autocheckpoint threshold, pinned explicitly so account
/// connections stay independent of build-time overrides. At the 4 KiB page
/// size, 1,000 frames plus headers is ~3.93 MiB — enough to coalesce hot pages
/// across several 50-member PQ commits without extra checkpoint `fsync`s
/// (mdk#4414).
const DEFAULT_WAL_AUTOCHECKPOINT_PAGES: i64 = 1_000;

/// Upper bound on the retained `-wal` sidecar after a checkpoint reset. Covers
/// a full [`DEFAULT_WAL_AUTOCHECKPOINT_PAGES`] cycle in place
/// (`32 + 1000 * 4120 = 4,120,032 <= 4 MiB`), avoiding `ftruncate` and
/// extent-reallocation churn during steady-state writes while trimming
/// post-burst or reader-pinned spikes back to 4 MiB on the next commit that
/// restarts the WAL (mdk#4414).
pub(crate) const DEFAULT_WAL_JOURNAL_SIZE_LIMIT_BYTES: i64 = 4 * 1024 * 1024;

/// Android imposes a finite process-wide `mlock` budget (64 KiB on API 34+),
/// so SQLCipher's enhanced whole-library memory locking is necessarily best
/// effort there. SQLCipher 4.17 keeps allocation failures below its default
/// log level; retain one bounded MDK-owned diagnostic instead.
#[cfg(target_os = "android")]
static SQLCIPHER_PLATFORM_LIMIT_REPORTED: Once = Once::new();

#[cfg(any(target_os = "android", test))]
fn report_sqlcipher_platform_limit_once(report_once: &Once) {
    report_once.call_once(|| {
        tracing::warn!(
            target: "storage_sqlite::base::connection",
            method = "configure_cipher_memory_security",
            configured = true,
            lock_posture = "platform_limited",
            "SQLCipher memory locking is best effort on Android"
        );
    });
}

/// An error that may represent transient SQLite lock contention worth retrying.
/// Implemented for the two storage error types so [`retry_on_busy`] can drive a
/// retry loop without knowing which one a call site uses.
pub(crate) trait TransientError {
    /// Whether this error is transient lock contention (`SQLITE_BUSY` /
    /// `SQLITE_LOCKED`) rather than a durable failure.
    fn is_busy(&self) -> bool;
}

impl TransientError for StorageError {
    fn is_busy(&self) -> bool {
        matches!(self, StorageError::Busy(_))
    }
}

/// Retry an operation with capped exponential backoff while it fails with
/// transient lock contention. `op` MUST be safe to invoke again. Most callers
/// pass a complete, idempotent storage operation (a single autocommit statement
/// or an entire transaction), never one statement from the middle of a larger
/// transaction. Transaction-boundary callers are the deliberate exception:
/// they retry only `COMMIT` or `ROLLBACK` in place while retaining transaction
/// ownership, without re-running the transaction closure. After
/// [`BUSY_MAX_ATTEMPTS`] the last transient error is returned unchanged so
/// callers still see a `Busy` (transient) classification.
pub(crate) fn retry_on_busy<T, E, F>(mut op: F) -> Result<T, E>
where
    E: TransientError,
    F: FnMut() -> Result<T, E>,
{
    let mut attempt: u32 = 0;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(err) if err.is_busy() && attempt + 1 < BUSY_MAX_ATTEMPTS => {
                let backoff = busy_backoff(attempt);
                attempt += 1;
                std::thread::sleep(backoff);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Exponential backoff for busy retry `attempt` (0-indexed), capped at
/// [`BUSY_BACKOFF_CAP`].
fn busy_backoff(attempt: u32) -> Duration {
    let scaled = BUSY_BACKOFF_BASE
        .checked_mul(1u32 << attempt.min(8))
        .unwrap_or(BUSY_BACKOFF_CAP);
    scaled.min(BUSY_BACKOFF_CAP)
}

/// Message carried by every [`StorageError::Closed`] this module raises.
const CLOSED_DETAIL: &str = "sqlite account storage is closed";

/// What the rest of a transaction gets once SQLite rolled it back by itself.
fn rolled_back_by_sqlite() -> StorageError {
    StorageError::Backend(
        "sqlite rolled the transaction back after an earlier failure; the rest of it cannot run"
            .to_string(),
    )
}

/// Coarse, privacy-safe label for a `rusqlite::Error`, for `tracing` fields.
/// The full error text can carry SQL, so only the classification is logged.
fn sqlite_error_kind(error: &rusqlite::Error) -> &'static str {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy) => "busy",
        Some(rusqlite::ErrorCode::DatabaseLocked) => "locked",
        Some(_) => "sqlite",
        None => "rusqlite",
    }
}

/// Borrowed access to the live `rusqlite::Connection` behind a
/// [`CloseableConnection`].
///
/// The connection lives in an `Option` so a close can take it out and close it
/// for real while other handles are still alive. Every path that hands out a
/// guard has already checked, *while holding the same mutex the guard holds*,
/// that the slot is occupied, so the deref is infallible for the guard's
/// lifetime.
pub struct ConnectionGuard<'a> {
    guard: Option<MutexGuard<'a, Option<rusqlite::Connection>>>,
    hooks: &'a OnceLock<ConnectionHooks>,
}

/// Callback returned by [`ReleaseHook`] to run immediately after the
/// connection mutex is unlocked.
pub(crate) type PostReleaseCallback = Box<dyn FnOnce()>;

/// Hook run while the connection is still held just before a [`ConnectionGuard`]
/// releases it.
pub(crate) type ReleaseHook =
    Box<dyn Fn(&rusqlite::Connection) -> Option<PostReleaseCallback> + Send + Sync>;

/// What a connection runs on the side of its work; see
/// [`CloseableConnection::set_hooks`]. Each runs with the connection still
/// held and must not lock it.
pub(crate) struct ConnectionHooks {
    /// Each time a guard releases the connection (with the connection still
    /// held). May return a post-release callback that runs immediately after
    /// the connection mutex is unlocked.
    pub(crate) release: ReleaseHook,
    /// For each [`HooklessMove`] the connection makes, before any check on
    /// another connection can see it: just before a truncate, just after a
    /// `VACUUM` (with the guard still held), and in a drop before the
    /// connection is marked released.
    pub(crate) hookless_move: Box<dyn Fn(HooklessMove) + Send + Sync>,
}

/// A change of the database file that moves every other connection's
/// `PRAGMA data_version` without SQLite calling the commit hook. Only this
/// module makes one, and it notes each ([`ConnectionHooks::hookless_move`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HooklessMove {
    /// A `wal_checkpoint(TRUNCATE)`: it rewrites the WAL header even when the
    /// WAL is empty, changing no row. A close runs one too.
    WalTruncate,
    /// A `VACUUM`: it commits its copy of the database below the commit hook.
    /// Noted after the copy (see [`ConnectionGuard::vacuum`]).
    Vacuum,
    /// The rollback of a transaction a dropped connection left open, which
    /// fires no rollback hook (rusqlite removes hooks before closing). If the
    /// transaction spilled into a fully checkpointed WAL, it reset the WAL
    /// header. Noted once the last handle is gone, before the connection is
    /// marked released: until then its registration stays alive
    /// ([`WeakSharedConnection::is_alive`]), and a check another connection
    /// runs waits for a later read. Only a failed `ROLLBACK` leaves a
    /// transaction open for a drop.
    Rollback,
}

impl Drop for ConnectionGuard<'_> {
    fn drop(&mut self) {
        let after_unlock = self
            .hooks
            .get()
            .zip(self.guard.as_ref().and_then(|guard| guard.as_ref()))
            .and_then(|(hooks, connection)| (hooks.release)(connection));
        drop(self.guard.take());
        if let Some(callback) = after_unlock {
            callback();
        }
    }
}

impl ConnectionGuard<'_> {
    /// `PRAGMA wal_checkpoint(TRUNCATE)`, and its row: (busy, frames in the
    /// WAL, frames checkpointed). The one way this crate truncates the WAL
    /// outside a close (`only_the_connection_truncates_or_vacuums`).
    pub(crate) fn checkpoint_truncate(&self) -> rusqlite::Result<(i64, i64, i64)> {
        self.note(HooklessMove::WalTruncate);
        checkpoint_truncate(self)
    }

    /// `VACUUM`. The one way this crate vacuums.
    ///
    /// Noted once it returns, failed or not: the note moves every group, and
    /// a reader that sampled the moved count while the copy was still running
    /// would cache rows the copy then renumbers. The guard is still held, so
    /// no check on another connection concludes in between.
    pub(crate) fn vacuum(&self) -> rusqlite::Result<()> {
        let vacuumed = self.execute_batch("VACUUM");
        self.note(HooklessMove::Vacuum);
        vacuumed
    }

    fn note(&self, change: HooklessMove) {
        if let Some(hooks) = self.hooks.get() {
            (hooks.hookless_move)(change);
        }
    }
}

fn checkpoint_truncate(connection: &rusqlite::Connection) -> rusqlite::Result<(i64, i64, i64)> {
    connection.query_row_cached("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    })
}

impl Deref for ConnectionGuard<'_> {
    type Target = rusqlite::Connection;

    fn deref(&self) -> &Self::Target {
        self.guard
            .as_ref()
            .and_then(|guard| guard.as_ref())
            .expect("connection guard outlived its checked slot")
    }
}

impl DerefMut for ConnectionGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard
            .as_mut()
            .and_then(|guard| guard.as_mut())
            .expect("connection guard outlived its checked slot")
    }
}

/// A `rusqlite::Connection` that can be closed on demand, even while other
/// handles to it survive.
///
/// Dropping handles is not a usable close for a shared connection: it lives
/// behind an `Arc` reachable from the engine, the OpenMLS adapter, and app
/// projections at once, so a host has no way to observe or await the last clone
/// going away. And in WAL mode an open connection holds a persistent lock on
/// its `-shm` sidecar for its whole lifetime — on iOS a process suspended while
/// holding a lock in a shared App Group container is killed with `0xdead10cc`.
/// Hosts therefore need an operation that ends the connection at a known
/// instant and can be awaited.
///
/// This type is that operation. It is the shared building block for every
/// closeable SQLite handle in the workspace, including databases opened outside
/// the [`SqliteAccountStorage`] aggregate (the app's shared cache and directory
/// caches), so the checkpoint-then-close ordering and the closed-state contract
/// live in one place.
pub struct CloseableConnection {
    slot: Mutex<Option<rusqlite::Connection>>,
    /// Published before [`Self::close`] waits for the connection mutex. New
    /// operations must stop being admitted as soon as closing begins; otherwise
    /// racing callers could repeatedly acquire `slot` ahead of the closer and
    /// extend the host's suspension-critical teardown indefinitely.
    closed: AtomicBool,
    /// Marked once the connection itself is gone, closed by [`Self::close`] or
    /// by dropping the last handle, so a [`DatabaseCloser`] can wait out a
    /// drop that is still closing it on another thread.
    released: Arc<ConnectionRelease>,
    /// Detail carried by the [`StorageError::Closed`] this connection raises,
    /// naming which database is closed.
    closed_detail: &'static str,
    /// Read-only companion WAL connections skip the closing WAL truncate: only
    /// the read-write owner checkpoints once the read-only companion closes.
    skip_checkpoint_on_close: bool,
    /// Per-database-file leaf lock that serializes SQLite closes for the same
    /// file (`CloseableConnection::close` and `Drop`). Without it, two
    /// connections closing concurrently both fail SQLite's non-blocking
    /// `sqlite3WalClose` `SQLITE_LOCK_EXCLUSIVE` attempt on the database file
    /// and leave `-wal`/`-shm` uncheckpointed on disk after every handle is
    /// gone (mdk#5311). `None` for in-memory and temporary databases.
    close_lock: Option<Arc<Mutex<()>>>,
    hooks: OnceLock<ConnectionHooks>,
}

/// What identifies a database file. On Unix, its device and inode via
/// `stat(2)` (opening no file descriptor, so POSIX locks are undisturbed), so
/// every path to one file (a hard link, a symlink, another spelling of the
/// name) shares one entry. Elsewhere, its canonical path.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum FileKey {
    #[cfg(unix)]
    Inode {
        device: u64,
        inode: u64,
    },
    Path(PathBuf),
}

impl FileKey {
    pub(crate) fn of(path: &Path) -> Self {
        // `metadata` stats the path; it opens no descriptor, so it cannot
        // drop this process's POSIX locks on the database.
        #[cfg(unix)]
        if let Ok(metadata) = std::fs::metadata(path) {
            use std::os::unix::fs::MetadataExt;
            return Self::Inode {
                device: metadata.dev(),
                inode: metadata.ino(),
            };
        }
        Self::Path(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
    }
}

static CLOSE_LOCKS: LazyLock<Mutex<HashMap<FileKey, Weak<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn close_lock_for_connection(connection: &rusqlite::Connection) -> Option<Arc<Mutex<()>>> {
    let path = connection.path().filter(|path| !path.is_empty())?;
    let key = FileKey::of(Path::new(path));
    let mut locks = lock_unpoisoned(&CLOSE_LOCKS);
    if let Some(existing) = locks.get(&key).and_then(Weak::upgrade) {
        return Some(existing);
    }
    locks.retain(|_, entry| entry.strong_count() > 0);
    let lock = Arc::new(Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    Some(lock)
}

impl fmt::Debug for CloseableConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloseableConnection")
            .field("closed", &self.closed)
            .field("closed_detail", &self.closed_detail)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct ConnectionRelease {
    released: Mutex<bool>,
    changed: Condvar,
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl ConnectionRelease {
    fn mark(&self) {
        *lock_unpoisoned(&self.released) = true;
        self.changed.notify_all();
    }

    fn is_marked(&self) -> bool {
        *lock_unpoisoned(&self.released)
    }

    fn wait(&self) {
        let mut released = lock_unpoisoned(&self.released);
        while !*released {
            released = self
                .changed
                .wait(released)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }
}

impl CloseableConnection {
    /// Take ownership of `connection`. `closed_detail` names this database in
    /// the [`StorageError::Closed`] raised after a close.
    #[must_use]
    pub fn new(connection: rusqlite::Connection, closed_detail: &'static str) -> Self {
        Self::new_with_close_mode(connection, closed_detail, false)
    }

    #[must_use]
    pub(crate) fn new_read_only(
        connection: rusqlite::Connection,
        closed_detail: &'static str,
    ) -> Self {
        Self::new_with_close_mode(connection, closed_detail, true)
    }

    fn new_with_close_mode(
        connection: rusqlite::Connection,
        closed_detail: &'static str,
        skip_checkpoint_on_close: bool,
    ) -> Self {
        let close_lock = close_lock_for_connection(&connection);
        Self {
            slot: Mutex::new(Some(connection)),
            closed: AtomicBool::new(false),
            released: Arc::default(),
            closed_detail,
            skip_checkpoint_on_close,
            close_lock,
            hooks: OnceLock::new(),
        }
    }

    /// Run `hooks.release` with the connection still held each time a guard
    /// on it is released, on the releasing thread, and `hooks.hookless_move`
    /// before each [`HooklessMove`] it makes, its close's checkpoint
    /// included. Set once; a second set is refused. The hooks must not lock
    /// this connection.
    pub(crate) fn set_hooks(&self, hooks: ConnectionHooks) -> StorageResult<()> {
        self.hooks
            .set(hooks)
            .map_err(|_| StorageError::Backend("connection hooks already set".into()))
    }

    /// Borrow the connection if no thread holds it right now, without
    /// waiting: `Ok(None)` when one does. Unlike [`Self::lock`] it also
    /// borrows a connection whose close has begun but not taken it yet: a
    /// guard taken before the close began may still be committing through
    /// it, so a caller that must see every commit's release waits for that
    /// guard instead of skipping the connection. Fails with
    /// [`StorageError::Closed`] once the close has taken the connection,
    /// which it does only after every guard on it was released.
    pub(crate) fn try_lock_until_taken(&self) -> StorageResult<Option<ConnectionGuard<'_>>> {
        let guard = match self.slot.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
        };
        if guard.is_none() {
            return Err(StorageError::Closed(self.closed_detail.to_string()));
        }
        Ok(Some(ConnectionGuard {
            guard: Some(guard),
            hooks: &self.hooks,
        }))
    }

    /// Borrow the connection if it is neither busy nor closing: `Ok(None)` when
    /// another thread currently holds `slot`, or [`StorageError::Closed`] once
    /// [`Self::begin_close`] or [`Self::close`] has begun.
    pub(crate) fn try_lock(&self) -> StorageResult<Option<ConnectionGuard<'_>>> {
        if self.is_closed() {
            return Err(StorageError::Closed(self.closed_detail.to_string()));
        }
        let guard = match self.slot.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
        };
        if self.is_closed() || guard.is_none() {
            return Err(StorageError::Closed(self.closed_detail.to_string()));
        }
        Ok(Some(ConnectionGuard {
            guard: Some(guard),
            hooks: &self.hooks,
        }))
    }

    /// Borrow the connection, or fail with [`StorageError::Closed`] if it has
    /// been closed or is currently closing.
    pub fn lock(&self) -> StorageResult<ConnectionGuard<'_>> {
        if self.is_closed() {
            return Err(StorageError::Closed(self.closed_detail.to_string()));
        }
        let guard = lock_unpoisoned(&self.slot);
        // `close` may have published after the optimistic check but before this
        // mutex acquisition. Recheck under the mutex so a caller that queued
        // behind the closer cannot start fresh work during teardown.
        if self.is_closed() || guard.is_none() {
            return Err(StorageError::Closed(self.closed_detail.to_string()));
        }
        Ok(ConnectionGuard {
            guard: Some(guard),
            hooks: &self.hooks,
        })
    }

    /// Lock the underlying connection even after [`Self::begin_close`] flipped
    /// `closed`, provided [`Self::close`] has not yet taken the slot. Used only
    /// by the owning thread of an active `with_secure_delete_transaction` while
    /// [`SharedConnection::close`] waits for that transaction to commit and
    /// finish its deferred WAL checkpoint.
    pub(crate) fn lock_while_closing(&self) -> StorageResult<ConnectionGuard<'_>> {
        let guard = lock_unpoisoned(&self.slot);
        if guard.is_none() {
            return Err(StorageError::Closed(self.closed_detail.to_string()));
        }
        Ok(ConnectionGuard {
            guard: Some(guard),
            hooks: &self.hooks,
        })
    }

    /// Whether [`Self::close`] has started. Nonblocking.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Checkpoint the WAL and close the connection, releasing every file lock
    /// it holds on the database and its `-wal`/`-shm` sidecars.
    ///
    /// Idempotent: a second call finds an empty slot and returns `Ok(())`.
    /// Blocking only for as long as the statement currently executing on
    /// another thread; SQLite rolls back any transaction still open on that
    /// connection as part of closing, so a half-applied transaction is not a
    /// reachable outcome.
    ///
    /// A failed checkpoint is logged and does not block the close: leaving a
    /// larger `-wal` behind costs the next open a replay, whereas leaving the
    /// connection open costs the host its process.
    pub fn close(&self) -> StorageResult<()> {
        // Close admission before waiting for the currently executing operation.
        // Do not return early when this was already set: concurrent close
        // callers still have to serialize on `slot` so every return truthfully
        // means the connection has been taken and closed.
        self.closed.store(true, Ordering::Release);
        let mut slot = lock_unpoisoned(&self.slot);
        let Some(connection) = slot.take() else {
            return Ok(());
        };
        let result = Self::close_taken(
            connection,
            self.hooks.get(),
            self.skip_checkpoint_on_close,
            self.close_lock.as_deref(),
        );
        self.released.mark();
        result
    }

    /// Starts a close without waiting: admits no new operations, and a long
    /// statement that polls the latch (a compaction) stops and rolls back. A
    /// later [`Self::close`] finishes the job. Lets an owner tearing down
    /// several resources free the ones blocked behind this connection before
    /// it waits on any of them.
    pub fn begin_close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn close_taken(
        mut connection: rusqlite::Connection,
        hooks: Option<&ConnectionHooks>,
        skip_checkpoint_on_close: bool,
        close_lock: Option<&Mutex<()>>,
    ) -> StorageResult<()> {
        if !skip_checkpoint_on_close {
            // Noted before TRUNCATE: TRUNCATE moves every other connection's
            // `data_version`, and so may the rollback of a transaction the
            // close finds open, which fires no rollback hook (we clear hooks
            // before closing).
            if let Some(hooks) = hooks {
                (hooks.hookless_move)(HooklessMove::WalTruncate);
            }
            // TRUNCATE folds the WAL back into the main database and resets the
            // file to zero length, so the next open starts from a clean sidecar
            // rather than replaying this session's log. A failure is not fatal.
            // Run before acquiring `close_lock` so a peer connection closing or
            // dropping an uncommitted write transaction can roll back and
            // release SQLite's write lock instead of waiting out this
            // checkpoint's busy timeout.
            if let Err(error) = checkpoint_truncate(&connection) {
                tracing::debug!(
                    target: "storage_sqlite::base::connection",
                    method = "close",
                    error_kind = sqlite_error_kind(&error),
                    "wal checkpoint before close failed; closing anyway",
                );
            }
        }

        clear_hooks_before_close(&mut connection);
        // Serialize only the final SQLite close per database file so concurrent
        // closes/drops cannot both fail `sqlite3WalClose`'s non-blocking
        // `SQLITE_LOCK_EXCLUSIVE` attempt on the database file (mdk#5311).
        let _close_guard = close_lock.map(lock_unpoisoned);
        match connection.close() {
            Ok(()) => Ok(()),
            Err((connection, error)) => {
                // `close` handing the connection back means SQLite still had
                // work attached to it. Drop it regardless: rusqlite's `Drop`
                // uses `sqlite3_close_v2`, which detaches the handle and frees
                // it once that work finishes, so the file locks still go away.
                drop(connection);
                Err(StorageError::Backend(format!(
                    "closing sqlite connection: {error}"
                )))
            }
        }
    }
}

/// Clear closure hooks stored in SQLite `sqlite3_set_clientdata` before
/// closing or dropping a connection.
///
/// `rusqlite 0.41` attaches `rollback_hook`/`commit_hook`/`progress_handler`/
/// `trace_v2` closures via `sqlite3_set_clientdata`, whose destructors SQLite
/// runs in `sqlite3Close` before `sqlite3LeaveMutexAndCloseZombie` rolls back
/// any open transaction via `sqlite3RollbackAll`.
fn clear_hooks_before_close(connection: &mut rusqlite::Connection) {
    let _ = connection.rollback_hook(None::<fn()>);
    let _ = connection.commit_hook(None::<fn() -> bool>);
    let _ = connection.progress_handler(0, None::<fn() -> bool>);
    let _ = connection.trace_v2(
        rusqlite::trace::TraceEventCodes::empty(),
        None::<fn(rusqlite::trace::TraceEvent<'_>)>,
    );
}

/// rusqlite's default statement cache holds 16 entries; this crate issues
/// well over a hundred distinct statement texts on the engine paths alone.
pub(crate) const PREPARED_STATEMENT_CACHE_CAPACITY: usize = 256;

/// Size `connection`'s prepared-statement cache and enable SQLite's Query
/// Planner Stability Guarantee so cached equality queries do not recompile on
/// every rebind.
///
/// Starting in SQLite `3.54.1`, equality predicates (`col = ?`) set
/// `Vdbe.expmask` + `smimask` when QPSG is off, and `sqlite3_clear_bindings`
/// (run on `CachedStatement` drop) expires any statement with `expmask != 0`.
pub fn configure_statement_cache(
    connection: &rusqlite::Connection,
    capacity: usize,
) -> StorageResult<()> {
    connection.set_prepared_statement_cache_capacity(capacity);
    connection
        .set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG,
            true,
        )
        .storage()?;
    Ok(())
}

/// Canonicalize a hex-encoded group id to lowercase ASCII at the storage boundary.
///
/// Allocates only when the input contains an ASCII uppercase byte, keeping the
/// normal lowercase production path zero-copy.
#[inline]
pub(crate) fn canonical_group_id_hex(group_id_hex: &str) -> std::borrow::Cow<'_, str> {
    if group_id_hex.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(group_id_hex.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(group_id_hex)
    }
}

/// Optional counterpart to [`canonical_group_id_hex`].
#[inline]
pub(crate) fn canonical_group_id_hex_opt(
    group_id_hex: Option<&str>,
) -> Option<std::borrow::Cow<'_, str>> {
    group_id_hex.map(canonical_group_id_hex)
}

/// `Connection::execute` / `Connection::query_row` compile the SQL text on
/// every call. Every statement this crate issues has a fixed text, so route
/// the hot paths through the connection's prepared-statement cache instead.
pub(crate) trait CachedSql {
    fn execute_cached<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize>;

    fn query_row_cached<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>;
}

impl CachedSql for rusqlite::Connection {
    fn execute_cached<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.prepare_cached(sql)?.execute(params)
    }

    fn query_row_cached<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        self.prepare_cached(sql)?.query_row(params, f)
    }
}

#[derive(Clone)]
pub(crate) struct SharedConnection {
    inner: Arc<SharedConnectionInner>,
}

impl SharedConnection {
    /// Whether both handles are clones of one opened connection.
    pub(crate) fn same_as(&self, other: &SharedConnection) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// See [`SharedConnectionInner::serial`].
    pub(crate) fn serial(&self) -> u64 {
        self.inner.serial
    }

    /// See [`CloseableConnection::set_hooks`].
    pub(crate) fn set_hooks(&self, hooks: ConnectionHooks) -> StorageResult<()> {
        self.inner.connection.set_hooks(hooks)
    }

    /// [`CloseableConnection::try_lock_until_taken`]: the connection if no
    /// thread holds it right now, even while it is closing. Unlike
    /// [`Self::lock`] it ignores the transaction slot, so a transaction
    /// another thread owns may be open on what it returns.
    pub(crate) fn try_lock_idle(&self) -> StorageResult<Option<ConnectionGuard<'_>>> {
        self.inner.connection.try_lock_until_taken()
    }

    /// A reference that does not keep the connection open.
    pub(crate) fn downgrade(&self) -> WeakSharedConnection {
        WeakSharedConnection {
            inner: Arc::downgrade(&self.inner),
            released: Arc::clone(&self.inner.connection.released),
        }
    }
}

/// A [`SharedConnection`] that does not keep it open.
#[derive(Clone)]
pub(crate) struct WeakSharedConnection {
    inner: std::sync::Weak<SharedConnectionInner>,
    released: Arc<ConnectionRelease>,
}

impl WeakSharedConnection {
    /// `None` once the last handle is gone, even while its drop is still
    /// closing the connection (see [`Self::is_alive`]).
    pub(crate) fn upgrade(&self) -> Option<SharedConnection> {
        self.inner.upgrade().map(|inner| SharedConnection { inner })
    }

    /// The connection is still open: true until a close, or the drop of its
    /// last handle, has closed it. A drop runs its [`HooklessMove`] note
    /// first, so a connection that is no longer alive has nothing left to
    /// note.
    pub(crate) fn is_alive(&self) -> bool {
        !self.released.is_marked()
    }

    /// Some handle still holds the connection.
    #[cfg(test)]
    pub(crate) fn has_handles(&self) -> bool {
        self.inner.strong_count() > 0
    }
}

/// The next [`SharedConnectionInner::serial`].
static NEXT_CONNECTION_SERIAL: AtomicU64 = AtomicU64::new(1);

struct ReadOnlyConnection {
    connection: CloseableConnection,
    synced_device_labels_revision: AtomicU64,
}

#[derive(Default)]
struct DeviceLabelsSnapshot {
    revision: u64,
    labels: Vec<(Vec<u8>, String)>,
}

struct SharedConnectionInner {
    timing: Mutex<Option<SqliteTimingObserver>>,
    timing_enabled: AtomicBool,
    // FIELD DROP ORDER INVARIANT: `read_only` MUST precede `connection` so an
    // implicit last-handle drop closes the WAL read-only companion (releasing
    // its `-shm` read mark) before `connection` closes and marks `released`.
    read_only: Option<ReadOnlyConnection>,
    connection: CloseableConnection,
    device_labels: Mutex<DeviceLabelsSnapshot>,
    device_labels_revision: AtomicU64,
    next_device_labels_seq: AtomicU64,
    /// Set before the connection is taken so threads parked on
    /// [`SharedConnectionInner::transaction_released`] wake up and bail out
    /// rather than waiting for a transaction owner that will never run again.
    closed: AtomicBool,
    transaction_owner: Mutex<Option<ThreadId>>,
    transaction_unusable: Mutex<Option<String>>,
    transaction_released: Condvar,
    /// Owning thread of an in-flight `with_secure_delete_transaction`.
    /// [`SharedConnection::close`] waits for this to clear before taking the
    /// read-write handle so an already-started local forget commits and runs
    /// its deferred WAL checkpoint instead of being rolled back mid-wipe.
    secure_delete_owner: Mutex<Option<ThreadId>>,
    secure_delete_released: Condvar,
    /// Threads parked on `transaction_released` right now, so a test can wait
    /// until its threads are parked instead of guessing a delay.
    #[cfg(test)]
    transaction_waiters: std::sync::atomic::AtomicUsize,
    post_commit: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
    /// Bumped before every write to `openmls_values` and on every rollback;
    /// see `StorageProvider::mls_write_generation`.
    openmls_writes: AtomicU64,
    /// Bumped on every local `cgka_messages` write or snapshot restore/rollback
    /// so read-only due checks can skip redundant scans when no message changed.
    cgka_message_writes: AtomicU64,
    /// Bumped with `openmls_writes` on every write no single group's
    /// OpenMLS rows own (rollbacks, restores, wipes, raw deletes): it moves
    /// every group's `StorageProvider::mls_group_write_generation`.
    openmls_global_invalidations: AtomicU64,
    /// Writes to each group's OpenMLS rows, keyed by their `group_key`
    /// column. An entry is never removed, so a count never repeats.
    openmls_group_writes: Mutex<HashMap<Vec<u8>, u64>>,
    /// Cached `(PRAGMA data_version, foreign_openmls_epoch)` so idle calls to
    /// `mls_write_generation` / `past_peel_context_generation` avoid querying
    /// `cgka_openmls_write_epoch` when no other connection has committed.
    openmls_foreign_epoch_cache: Mutex<Option<(i64, u64)>>,
    /// Cached `(PRAGMA data_version, unattributed_chat_list_writes, foreign_app_epoch)`
    /// so idle calls to `SqliteAppStorage::foreign_app_write_epoch` avoid
    /// querying `app_chat_list_write_epoch` when no other connection has
    /// committed (mdk#4517).
    app_foreign_epoch_cache: Mutex<Option<(i64, u64, u64)>>,
    /// A WAL truncate after a compaction or page reclaim found a reader on
    /// another connection and did not finish. Only changed with this
    /// connection locked, by the attempt it describes.
    wal_truncate_pending: AtomicBool,
    /// Unique to this opened handle within the process, never reused: what
    /// state derived from this database's data is keyed to (mdk#2923).
    serial: u64,
    /// See [`SharedConnection::set_snapshot_restore_fault`].
    #[cfg(any(test, feature = "test-support"))]
    snapshot_restore_fault: Mutex<Option<SnapshotFault>>,
    /// See [`SharedConnection::set_snapshot_release_fault`].
    #[cfg(any(test, feature = "test-support"))]
    snapshot_release_fault: Mutex<Option<SnapshotFault>>,
}

/// Test support: run before every snapshot restore or release on a database,
/// with the group, the snapshot name, and whether the operation runs inside an
/// open transaction. An error it returns fails that operation before it writes
/// anything; it may also panic. See
/// [`crate::SqliteAccountStorage::fail_snapshot_restores_for_test`] and
/// [`crate::SqliteAccountStorage::fail_snapshot_releases_for_test`].
#[cfg(any(test, feature = "test-support"))]
pub type SnapshotFault =
    Arc<dyn Fn(&cgka_traits::types::GroupId, &str, bool) -> StorageResult<()> + Send + Sync>;

impl fmt::Debug for SharedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedConnection").finish_non_exhaustive()
    }
}

impl SharedConnection {
    fn new(connection: rusqlite::Connection) -> Self {
        Self::new_with_read_only(connection, None)
    }

    /// Open a throwaway unencrypted in-memory SQLite connection for read-only
    /// snapshot materialization inside speculative probes. Never touches disk
    /// or process-global SQLCipher settings.
    pub(crate) fn open_ephemeral_in_memory() -> StorageResult<Self> {
        let connection = process_setup::open_sqlite_in_memory().storage()?;
        connection
            .execute_batch(
                "PRAGMA journal_mode = MEMORY;
                 PRAGMA synchronous = OFF;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA secure_delete = ON;",
            )
            .storage()?;
        Ok(Self::new(connection))
    }

    fn new_with_read_only(
        connection: rusqlite::Connection,
        read_only: Option<rusqlite::Connection>,
    ) -> Self {
        Self {
            inner: Arc::new(SharedConnectionInner {
                timing: Mutex::new(None),
                timing_enabled: AtomicBool::new(false),
                read_only: read_only.map(|ro| ReadOnlyConnection {
                    connection: CloseableConnection::new_read_only(ro, CLOSED_DETAIL),
                    synced_device_labels_revision: AtomicU64::new(0),
                }),
                connection: CloseableConnection::new(connection, CLOSED_DETAIL),
                device_labels: Mutex::new(DeviceLabelsSnapshot::default()),
                device_labels_revision: AtomicU64::new(0),
                next_device_labels_seq: AtomicU64::new(1),
                closed: AtomicBool::new(false),
                transaction_owner: Mutex::new(None),
                transaction_unusable: Mutex::new(None),
                transaction_released: Condvar::new(),
                secure_delete_owner: Mutex::new(None),
                secure_delete_released: Condvar::new(),
                #[cfg(test)]
                transaction_waiters: std::sync::atomic::AtomicUsize::new(0),
                post_commit: Mutex::new(Vec::new()),
                openmls_writes: AtomicU64::new(0),
                cgka_message_writes: AtomicU64::new(0),
                openmls_global_invalidations: AtomicU64::new(0),
                openmls_group_writes: Mutex::new(HashMap::new()),
                openmls_foreign_epoch_cache: Mutex::new(None),
                app_foreign_epoch_cache: Mutex::new(None),
                wal_truncate_pending: AtomicBool::new(false),
                serial: NEXT_CONNECTION_SERIAL.fetch_add(1, Ordering::Relaxed),
                #[cfg(any(test, feature = "test-support"))]
                snapshot_restore_fault: Mutex::new(None),
                #[cfg(any(test, feature = "test-support"))]
                snapshot_release_fault: Mutex::new(None),
            }),
        }
    }

    fn start_timing(&self) -> Option<(SqliteTimingObserver, std::time::Instant)> {
        if !self.inner.timing_enabled.load(Ordering::Acquire) {
            return None;
        }
        lock_unpoisoned(&self.inner.timing)
            .clone()
            .map(|observer| (observer, std::time::Instant::now()))
    }

    fn is_current_thread_secure_delete_owner(&self) -> bool {
        let current = std::thread::current().id();
        lock_unpoisoned(&self.inner.secure_delete_owner)
            .as_ref()
            .is_some_and(|owner| owner == &current)
    }

    fn lock_rw_connection(&self) -> StorageResult<ConnectionGuard<'_>> {
        if self.is_current_thread_secure_delete_owner() {
            self.inner.connection.lock_while_closing()
        } else {
            self.inner.connection.lock()
        }
    }

    pub(crate) fn lock(&self) -> StorageResult<ConnectionGuard<'_>> {
        let timing = self.start_timing();
        let result = (|| {
            let current = std::thread::current().id();
            loop {
                self.wait_for_transaction_slot(current)?;
                let connection = self.lock_rw_connection()?;
                if let Some(connection) = self.outside_other_transactions(connection)? {
                    return Ok(connection);
                }
            }
        })();
        if let Some((observer, started)) = timing {
            observer(
                SqliteTimingOperation::ConnectionWait,
                started.elapsed(),
                result.is_ok(),
            );
        }
        result
    }

    /// `connection`, the read-write one, unless another thread's transaction is
    /// open on it.
    fn outside_other_transactions<'a>(
        &self,
        connection: ConnectionGuard<'a>,
    ) -> StorageResult<Option<ConnectionGuard<'a>>> {
        let owner = lock_unpoisoned(&self.inner.transaction_owner);
        if let Some(err) = self.unusable_error() {
            return Err(err);
        }
        match owner.as_ref() {
            Some(owner) if *owner != std::thread::current().id() => Ok(None),
            // This thread's transaction, unless SQLite rolled it back.
            Some(_) if connection.is_autocommit() => Err(rolled_back_by_sqlite()),
            _ => Ok(Some(connection)),
        }
    }

    /// [`Self::lock_read_only`] for a caller that must not wait for another
    /// thread, however long it reads or writes: the read-write connection when
    /// the companion is taken, and [`StorageError::Busy`] when both are.
    pub(crate) fn try_lock_read_only(&self) -> StorageResult<ConnectionGuard<'_>> {
        if let Some(ro) = &self.inner.read_only
            && !self.is_current_thread_transaction_owner()
            && let Ok(Some(guard)) = ro.connection.try_lock()
            && let Ok(guard) = sync_ro_device_labels(ro, guard, &self.inner.device_labels)
        {
            return match self.unusable_error() {
                Some(err) => Err(err),
                None => Ok(guard),
            };
        }
        self.try_lock()
    }

    /// [`Self::lock`] for a caller that must not wait for another thread:
    /// [`StorageError::Busy`] while one uses the connection or has a write
    /// transaction open.
    pub(crate) fn try_lock(&self) -> StorageResult<ConnectionGuard<'_>> {
        let free = match self.inner.connection.try_lock()? {
            Some(connection) => self.outside_other_transactions(connection)?,
            None => None,
        };
        free.ok_or_else(|| StorageError::Busy("another thread uses the connection".to_owned()))
    }

    /// Borrow the dedicated WAL read-only companion when present, without
    /// waiting on the read-write mutex or another thread's write transaction.
    ///
    /// Same-thread callers inside an open transaction on the read-write
    /// connection, in-memory stores, and `DELETE`-journal databases fall back to
    /// [`Self::lock`] so uncommitted writes stay visible on the caller's thread.
    pub(crate) fn lock_read_only(&self) -> StorageResult<ConnectionGuard<'_>> {
        if let Some(err) = self.unusable_error() {
            return Err(err);
        }
        if self.is_current_thread_transaction_owner()
            || self.is_current_thread_secure_delete_owner()
        {
            return self.lock();
        }
        let Some(ro) = &self.inner.read_only else {
            return self.lock();
        };
        if ro.connection.is_closed() {
            return if let Some(err) = self.unusable_error() {
                Err(err)
            } else {
                self.lock()
            };
        }
        let timing = self.start_timing();
        let mut fell_back = false;
        let result = match ro.connection.lock() {
            Ok(guard) => {
                if let Some(err) = self.unusable_error() {
                    Err(err)
                } else if ro.synced_device_labels_revision.load(Ordering::Acquire)
                    != self.inner.device_labels_revision.load(Ordering::Acquire)
                {
                    match sync_ro_device_labels(ro, guard, &self.inner.device_labels) {
                        Ok(guard) => Ok(guard),
                        Err(_) if ro.connection.is_closed() && self.unusable_error().is_none() => {
                            fell_back = true;
                            self.lock()
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    Ok(guard)
                }
            }
            Err(StorageError::Closed(_)) if self.unusable_error().is_none() => {
                fell_back = true;
                self.lock()
            }
            Err(err) => Err(err),
        };
        if !fell_back && let Some((observer, started)) = timing {
            observer(
                SqliteTimingOperation::ReadOnlyConnectionWait,
                started.elapsed(),
                result.is_ok(),
            );
        }
        result
    }

    pub(crate) fn next_device_labels_seq(&self) -> u64 {
        self.inner
            .next_device_labels_seq
            .fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn publish_device_labels(&self, seq: u64, labels: Vec<(Vec<u8>, String)>) {
        let Some(ro) = &self.inner.read_only else {
            return;
        };
        let updated = {
            let mut state = lock_unpoisoned(&self.inner.device_labels);
            if seq > state.revision {
                state.revision = seq;
                state.labels = labels;
                self.inner
                    .device_labels_revision
                    .store(seq, Ordering::Release);
                true
            } else {
                false
            }
        };
        if updated && let Ok(Some(guard)) = ro.connection.try_lock() {
            let _ = sync_ro_device_labels(ro, guard, &self.inner.device_labels);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn trace_v2_for_test(
        &self,
        mask: rusqlite::trace::TraceEventCodes,
        callback: Option<fn(rusqlite::trace::TraceEvent<'_>)>,
    ) -> StorageResult<()> {
        self.lock()?.trace_v2(mask, callback).storage()?;
        if let Some(ro) = &self.inner.read_only {
            ro.connection.lock()?.trace_v2(mask, callback).storage()?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn flush_prepared_statement_cache_for_test(&self) -> StorageResult<()> {
        self.lock()?.flush_prepared_statement_cache();
        if let Some(ro) = &self.inner.read_only {
            ro.connection.lock()?.flush_prepared_statement_cache();
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    /// The read-only companion's own lock, with none of
    /// [`Self::lock_read_only`]'s fallbacks to the primary connection: a
    /// caller that already holds the primary lock would wait on itself there.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn lock_read_only_companion_for_test(
        &self,
    ) -> Option<StorageResult<ConnectionGuard<'_>>> {
        self.inner.read_only.as_ref().map(|ro| ro.connection.lock())
    }

    #[cfg(test)]
    pub(crate) fn has_read_only_companion(&self) -> bool {
        self.inner.read_only.is_some()
    }

    #[cfg(test)]
    pub(crate) fn transaction_waiters(&self) -> usize {
        self.inner.transaction_waiters.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn close_read_only_for_test(&self) -> StorageResult<()> {
        self.inner
            .read_only
            .as_ref()
            .map_or(Ok(()), |ro| ro.connection.close())
    }

    /// Whether [`Self::close`] has run (or is running) on this connection.
    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    /// Checkpoint the WAL and close the underlying `rusqlite::Connection`,
    /// releasing every database file lock it holds.
    ///
    /// This is the only way to guarantee the `-wal`/`-shm` sidecars are
    /// unlocked: in WAL mode an open connection holds a persistent shared lock
    /// on `-shm` for its entire lifetime, and dropping one `SharedConnection`
    /// clone does nothing while other clones survive somewhere in the process.
    /// Hosts that must be lock-free at a known instant — notably iOS apps
    /// facing the `0xdead10cc` suspension kill for holding a lock in a shared
    /// App Group container — call this and await it.
    ///
    /// Behavior:
    /// - Idempotent. The second and later calls see an empty slot and return
    ///   `Ok(())`.
    /// - Terminal. Surviving clones (including the OpenMLS adapter's) fail with
    ///   [`StorageError::Closed`]; nothing reopens. Callers construct a fresh
    ///   [`SqliteAccountStorage`] to use the database again.
    /// - Safe under concurrent work. Acquiring the connection mutex waits out
    ///   whatever statement is executing; an open transaction owned by another
    ///   thread is rolled back by SQLite as part of closing, and that thread's
    ///   next call fails with [`StorageError::Closed`]. Partial application is
    ///   therefore impossible — a transaction either committed before the close
    ///   or was discarded whole.
    ///
    /// A failed checkpoint is logged and does not prevent the close: leaving a
    /// larger `-wal` behind costs the next open a replay, whereas leaving the
    /// connection open costs the host its process.
    pub(crate) fn close(&self) -> StorageResult<()> {
        // Publish "closed" before taking either connection so anyone parked in
        // `wait_for_transaction_slot` wakes to an error, in-progress
        // compactions stop, and neither connection admits new operations.
        self.begin_close();
        // Close the read-only companion first (without checkpointing) so its
        // `-shm` read mark is released before the read-write owner runs its
        // closing `wal_checkpoint(TRUNCATE)`.
        let ro_result = self
            .inner
            .read_only
            .as_ref()
            .map_or(Ok(()), |ro| ro.connection.close());
        // Wait for any already-started secure-delete transaction on another
        // thread to commit and finish its deferred post-commit checkpoint
        // before taking the read-write handle.
        {
            let current = std::thread::current().id();
            let mut sd_owner = lock_unpoisoned(&self.inner.secure_delete_owner);
            while sd_owner.is_some_and(|owner| owner != current) {
                sd_owner = self
                    .inner
                    .secure_delete_released
                    .wait(sd_owner)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
        let rw_result = self.inner.connection.close();
        ro_result.and(rw_result)
    }

    /// [`CloseableConnection::begin_close`] for this connection, also waking
    /// threads parked for its transaction slot.
    pub(crate) fn begin_close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        if let Some(ro) = &self.inner.read_only {
            ro.connection.begin_close();
        }
        self.inner.connection.begin_close();
        self.wake_transaction_waiters();
    }

    /// A check a long statement's progress handler can poll: `true` once a
    /// close of this connection has begun, at any point while it runs. Holds
    /// only a weak reference, so it never keeps the connection alive.
    pub(crate) fn closing_probe(&self) -> impl Fn() -> bool + Send + 'static {
        let inner = Arc::downgrade(&self.inner);
        move || {
            inner.upgrade().is_none_or(|inner| {
                inner.closed.load(Ordering::Acquire) || inner.connection.is_closed()
            })
        }
    }

    /// Whether an earlier WAL truncate is still owed. Nonblocking.
    pub(crate) fn wal_truncate_pending(&self) -> bool {
        self.inner.wal_truncate_pending.load(Ordering::Acquire)
    }

    /// Records a truncate attempt's result. Call only with this connection
    /// locked, from the attempt itself, so a stale result never overwrites a
    /// newer one.
    pub(crate) fn record_wal_truncate(&self, truncated: bool) {
        self.inner
            .wal_truncate_pending
            .store(!truncated, Ordering::Release);
    }

    /// Whether a close has started. Nonblocking.
    pub(crate) fn is_closing(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire) || self.inner.connection.is_closed()
    }

    fn wake_transaction_waiters(&self) {
        let _owner = lock_unpoisoned(&self.inner.transaction_owner);
        self.inner.transaction_released.notify_all();
    }

    /// Record a write to the OpenMLS store while holding the connection lock,
    /// before mutation so a partial failure invalidates cached objects too.
    /// Moves every group's generation: use it for a write that is not
    /// confined to one group's OpenMLS rows (a rollback, a restore, a wipe).
    pub(crate) fn note_openmls_write(&self) {
        self.inner.openmls_writes.fetch_add(1, Ordering::Relaxed);
        self.inner
            .openmls_global_invalidations
            .fetch_add(1, Ordering::Relaxed);
    }

    /// [`Self::note_openmls_write`] for a write confined to the OpenMLS rows
    /// whose `group_key` column is `group_key`: it moves only that group's
    /// generation (and the connection-wide one).
    pub(crate) fn note_openmls_group_write(&self, group_key: &[u8]) {
        self.inner.openmls_writes.fetch_add(1, Ordering::Relaxed);
        let mut writes = lock_unpoisoned(&self.inner.openmls_group_writes);
        match writes.get_mut(group_key) {
            Some(count) => *count = count.wrapping_add(1),
            None => {
                writes.insert(group_key.to_vec(), 1);
            }
        }
    }

    /// [`Self::note_openmls_write`] for a write that leaves every group's
    /// loadable OpenMLS state as it was: a row no group owns (a KeyPackage,
    /// a signature or encryption key pair, a PSK), or a retained snapshot
    /// or checkpoint. Moves only the connection-wide generation.
    pub(crate) fn note_openmls_write_keeping_group_state(&self) {
        self.inner.openmls_writes.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn openmls_write_generation(&self) -> u64 {
        self.inner.openmls_writes.load(Ordering::Relaxed)
    }

    pub(crate) fn note_cgka_message_write(&self) {
        self.inner
            .cgka_message_writes
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn cgka_message_write_generation(&self) -> u64 {
        self.inner.cgka_message_writes.load(Ordering::Relaxed)
    }

    /// The writes that can have changed the group's loadable OpenMLS state
    /// on this connection: its own writes plus every global invalidation.
    /// Both only grow, so their wrapping sum moves whenever either does.
    pub(crate) fn openmls_group_write_generation(&self, group_key: &[u8]) -> u64 {
        let writes = lock_unpoisoned(&self.inner.openmls_group_writes);
        let own = writes.get(group_key).copied().unwrap_or(0);
        self.inner
            .openmls_global_invalidations
            .load(Ordering::Relaxed)
            .wrapping_add(own)
    }

    pub(crate) fn cached_openmls_foreign_epoch(&self, data_version: i64) -> Option<u64> {
        let cache = lock_unpoisoned(&self.inner.openmls_foreign_epoch_cache);
        cache
            .filter(|(cached_version, _)| *cached_version == data_version)
            .map(|(_, epoch)| epoch)
    }

    pub(crate) fn cache_openmls_foreign_epoch(&self, data_version: i64, epoch: u64) {
        *lock_unpoisoned(&self.inner.openmls_foreign_epoch_cache) = Some((data_version, epoch));
    }

    pub(crate) fn cached_app_foreign_epoch(
        &self,
        data_version: i64,
        unattributed: u64,
    ) -> Option<u64> {
        let cache = lock_unpoisoned(&self.inner.app_foreign_epoch_cache);
        cache
            .filter(|(cached_version, cached_unattributed, _)| {
                *cached_version == data_version && *cached_unattributed == unattributed
            })
            .map(|(_, _, epoch)| epoch)
    }

    pub(crate) fn cache_app_foreign_epoch(&self, data_version: i64, unattributed: u64, epoch: u64) {
        *lock_unpoisoned(&self.inner.app_foreign_epoch_cache) =
            Some((data_version, unattributed, epoch));
    }

    /// Install or remove the test fault every snapshot restore runs first.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn set_snapshot_restore_fault(&self, fault: Option<SnapshotFault>) {
        *lock_unpoisoned(&self.inner.snapshot_restore_fault) = fault;
    }

    /// Install or remove the test fault every snapshot release runs first.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn set_snapshot_release_fault(&self, fault: Option<SnapshotFault>) {
        *lock_unpoisoned(&self.inner.snapshot_release_fault) = fault;
    }

    /// Run the installed test fault, if any, for a restore of `name`.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn snapshot_restore_fault(
        &self,
        group_id: &cgka_traits::types::GroupId,
        name: &str,
    ) -> StorageResult<()> {
        self.run_snapshot_fault(&self.inner.snapshot_restore_fault, group_id, name)
    }

    /// Run the installed test fault, if any, for a release of `name`.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn snapshot_release_fault(
        &self,
        group_id: &cgka_traits::types::GroupId,
        name: &str,
    ) -> StorageResult<()> {
        self.run_snapshot_fault(&self.inner.snapshot_release_fault, group_id, name)
    }

    /// The lock is released first, so the fault may panic or install another.
    #[cfg(any(test, feature = "test-support"))]
    fn run_snapshot_fault(
        &self,
        slot: &Mutex<Option<SnapshotFault>>,
        group_id: &cgka_traits::types::GroupId,
        name: &str,
    ) -> StorageResult<()> {
        let fault = lock_unpoisoned(slot).clone();
        fault.map_or(Ok(()), |fault| {
            fault(group_id, name, self.is_current_thread_transaction_owner())
        })
    }

    pub(crate) fn is_current_thread_transaction_owner(&self) -> bool {
        let current = std::thread::current().id();
        let owner = lock_unpoisoned(&self.inner.transaction_owner);
        owner.as_ref().is_some_and(|owner| owner == &current)
    }

    /// Run a wakeup after the owning transaction commits, or immediately when
    /// called outside a transaction. Callers register only after their local
    /// savepoint succeeds. Rollback, panic, and failed commits discard wakeups.
    pub(crate) fn after_commit(&self, callback: impl FnOnce() + Send + 'static) {
        let owner = lock_unpoisoned(&self.inner.transaction_owner);
        if owner.as_ref() == Some(&std::thread::current().id()) {
            lock_unpoisoned(&self.inner.post_commit).push(Box::new(callback));
            return;
        }
        drop(owner);
        callback();
    }

    fn take_post_commit(&self) -> Vec<Box<dyn FnOnce() + Send>> {
        std::mem::take(&mut *lock_unpoisoned(&self.inner.post_commit))
    }

    /// Run a read-only closure on [`Self::lock_read_only`].
    pub(crate) fn with_read_only<T, E>(
        &self,
        read: impl FnOnce(&rusqlite::Connection) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        let conn = self.lock_read_only()?;
        read(&conn)
    }

    /// Compose pure UI reads on [`Self::lock_read_only`] under one deferred
    /// WAL snapshot, falling back to [`Self::with_deferred_read`] for
    /// same-thread transaction owners, in-memory stores, and `DELETE`-journal
    /// databases.
    pub(crate) fn with_deferred_read_only<T, E>(
        &self,
        read: impl FnOnce(&rusqlite::Connection) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        Self::read_snapshot(self.lock_read_only()?, read)
    }

    /// Compose reads on one locked connection and one deferred snapshot. `lock`
    /// waits for any other thread's transaction owner, so an existing transaction
    /// here belongs to this thread and stays caller-owned, including on error.
    /// The callback must use the supplied connection, not re-enter storage APIs.
    pub(crate) fn with_deferred_read<T, E>(
        &self,
        read: impl FnOnce(&rusqlite::Connection) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        Self::read_snapshot(self.lock()?, read)
    }

    fn read_snapshot<T, E: From<StorageError>>(
        conn: ConnectionGuard<'_>,
        read: impl FnOnce(&rusqlite::Connection) -> Result<T, E>,
    ) -> Result<T, E> {
        if !conn.is_autocommit() {
            return read(&conn);
        }
        let tx = conn.unchecked_transaction().storage()?;
        let value = read(&conn)?;
        tx.commit().storage()?;
        Ok(value)
    }

    /// One attempt for disposable cache writes. Keep both locks through
    /// cleanup so no caller can join this transaction or inherit its timeout.
    /// The callback may only use the supplied connection.
    pub(crate) fn try_cache_write(
        &self,
        write: impl FnOnce(&rusqlite::Connection) -> StorageResult<()>,
    ) {
        let Ok(Some(mut conn)) = self.inner.connection.try_lock() else {
            return;
        };
        let Ok(owner) = self.inner.transaction_owner.try_lock() else {
            return;
        };
        if owner.is_some() || self.unusable_error().is_some() || !conn.is_autocommit() {
            return;
        }
        let Ok(ms) = conn.query_row("PRAGMA busy_timeout", [], |row| row.get::<_, u32>(0)) else {
            return;
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            conn.busy_timeout(Duration::ZERO).storage()?;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .storage()?;
            write(&tx)?;
            tx.commit().storage()
        }));
        // rusqlite rolls back on drop, including after a failed commit or
        // panic. Refuse all later work if that left a transaction open.
        let restored = conn.busy_timeout(Duration::from_millis(ms.into()));
        if !conn.is_autocommit() || restored.is_err() {
            *lock_unpoisoned(&self.inner.transaction_unusable) =
                Some("sqlite cache write cleanup failed, connection marked unusable".into());
        }
        drop(owner);
        drop(conn);
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }

    pub(crate) fn with_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce() -> Result<T, E>,
    {
        self.with_transaction_mode(false, f)
    }

    pub(crate) fn with_secure_delete_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce() -> Result<T, E>,
    {
        self.with_transaction_mode_inner(false, true, f)
    }

    pub(crate) fn with_transaction_mode<T, E, F>(&self, deferred: bool, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce() -> Result<T, E>,
    {
        self.with_transaction_mode_inner(deferred, false, f)
    }

    fn with_transaction_mode_inner<T, E, F>(
        &self,
        deferred: bool,
        secure_delete: bool,
        f: F,
    ) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce() -> Result<T, E>,
    {
        let timing = self.start_timing();
        let result = (|| {
            let current = std::thread::current().id();
            let mut owner = lock_unpoisoned(&self.inner.transaction_owner);
            while owner.as_ref().is_some_and(|owner| owner != &current) {
                if let Some(err) = self.unusable_error() {
                    return Err(E::from(err));
                }
                owner = self.wait_for_transaction_release(owner);
            }
            if let Some(err) = self.unusable_error() {
                return Err(E::from(err));
            }

            // Nested transaction on the same thread: the outer SQL transaction is
            // already active and owns rollback/commit.
            if owner.as_ref().is_some_and(|owner| owner == &current) {
                drop(owner);
                let conn = self.lock_rw_connection()?;
                if conn.is_autocommit() {
                    return Err(E::from(rolled_back_by_sqlite()));
                }
                if secure_delete {
                    let current_sd: i64 = conn
                        .query_row_cached("PRAGMA secure_delete", [], |row| row.get(0))
                        .storage()?;
                    if current_sd == 0 {
                        return Err(E::from(StorageError::Backend(
                            "secure-delete transaction cannot nest inside a non-secure-delete transaction"
                                .into(),
                        )));
                    }
                }
                drop(conn);
                return f();
            }

            *owner = Some(current);
            drop(owner);

            struct SecureDeleteOwnerGuard<'a>(&'a SharedConnection);
            impl Drop for SecureDeleteOwnerGuard<'_> {
                fn drop(&mut self) {
                    *lock_unpoisoned(&self.0.inner.secure_delete_owner) = None;
                    self.0.inner.secure_delete_released.notify_all();
                }
            }

            let _secure_delete_guard = if secure_delete {
                // Serialize against `SharedConnection::close()`: `close()` sets
                // `closed = true` before locking `secure_delete_owner`, and we
                // check `closed` while holding `secure_delete_owner`. Thus
                // either we bail with `Closed` before starting work, or
                // `close()` sees `Some(current)` and waits for us to finish.
                let mut sd_owner = lock_unpoisoned(&self.inner.secure_delete_owner);
                if self.inner.closed.load(Ordering::Acquire) {
                    drop(sd_owner);
                    self.clear_transaction_owner();
                    return Err(E::from(StorageError::Closed(CLOSED_DETAIL.to_owned())));
                }
                *sd_owner = Some(current);
                drop(sd_owner);
                Some(SecureDeleteOwnerGuard(self))
            } else {
                None
            };

            let saved_secure_delete = if secure_delete {
                let setup = (|| -> StorageResult<i64> {
                    let conn = self.lock_rw_connection()?;
                    let original: i64 = conn
                        .query_row_cached("PRAGMA secure_delete", [], |row| row.get(0))
                        .storage()?;
                    conn.execute_batch("PRAGMA secure_delete = ON;").storage()?;
                    Ok(original)
                })();
                match setup {
                    Ok(original) => Some(original),
                    Err(err) => {
                        self.clear_transaction_owner();
                        return Err(E::from(err));
                    }
                }
            } else {
                None
            };

            let restore_secure_delete = |committed: bool| {
                if let Some(original) = saved_secure_delete {
                    let restore = self.lock_rw_connection().and_then(|conn| {
                        conn.execute_batch(&format!("PRAGMA secure_delete = {original};"))
                            .storage()
                    });
                    if committed && restore.is_err() {
                        tracing::warn!(
                            target: "storage_sqlite::base::connection",
                            method = "with_transaction_mode_inner",
                            "secure-delete pragma restoration failed after committed transaction"
                        );
                    }
                }
            };

            if let Err(err) = self.begin_with_retry(deferred) {
                restore_secure_delete(false);
                self.clear_transaction_owner();
                return Err(E::from(err));
            }

            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            // A nested savepoint whose rollback failed latched the connection
            // unusable mid-transaction. The callback may have caught that
            // error, but its abandoned writes are still open: never commit.
            let result = match (result, self.transaction_unusable_error()) {
                (Ok(Ok(_)), Some(err)) => {
                    let _ = self.rollback_boundary_with_retry();
                    restore_secure_delete(false);
                    return Err(E::from(err));
                }
                (result, _) => result,
            };
            match result {
                Ok(Ok(value)) => match self.execute_transaction_boundary_with_retry("COMMIT") {
                    Ok(()) => {
                        let callbacks = self.take_post_commit();
                        restore_secure_delete(true);
                        self.clear_transaction_owner();
                        for callback in callbacks {
                            callback();
                        }
                        Ok(value)
                    }
                    Err(commit_err) => match self.rollback_boundary_with_retry() {
                        Ok(()) => {
                            restore_secure_delete(false);
                            self.clear_transaction_owner();
                            Err(E::from(commit_err))
                        }
                        Err(rollback_err) => Err(E::from(self.mark_transaction_unusable(format!(
                            "sqlite transaction COMMIT failed ({commit_err}); ROLLBACK after failed COMMIT also failed ({rollback_err}); connection marked unusable",
                        )))),
                    },
                },
                Ok(Err(err)) => match self.rollback_boundary_with_retry() {
                    Ok(()) => {
                        restore_secure_delete(false);
                        self.clear_transaction_owner();
                        Err(err)
                    }
                    Err(rollback_err) => Err(E::from(self.mark_transaction_unusable(format!(
                        "sqlite transaction ROLLBACK failed after callback error ({rollback_err}); connection marked unusable",
                    )))),
                },
                Err(payload) => match self.rollback_boundary_with_retry() {
                    Ok(()) => {
                        restore_secure_delete(false);
                        self.clear_transaction_owner();
                        std::panic::resume_unwind(payload);
                    }
                    Err(rollback_err) => {
                        let _ = self.mark_transaction_unusable(format!(
                            "sqlite transaction ROLLBACK failed during panic cleanup ({rollback_err}); connection marked unusable",
                        ));
                        std::panic::resume_unwind(payload);
                    }
                },
            }
        })();
        if let Some((observer, started)) = timing {
            observer(
                SqliteTimingOperation::Transaction,
                started.elapsed(),
                result.is_ok(),
            );
        }
        result
    }

    /// Run `f` as a nested unit of the current transaction, or of a new one
    /// when none is open. Nested [`Self::with_transaction`] calls flatten, so
    /// their errors roll back only at the outermost boundary; this rolls `f`
    /// back on its own. On `Err` or panic, `ROLLBACK TO` undoes every write
    /// `f` made, drops the wakeups it registered and invalidates cached
    /// OpenMLS objects, and the caller's transaction stays open and usable,
    /// unless SQLite rolled the whole transaction back by itself (see
    /// [`Self::rollback_boundary_with_retry`]): then `f`'s error comes back
    /// and the rest of the caller's transaction fails.
    pub(crate) fn with_savepoint<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce() -> Result<T, E>,
    {
        self.with_transaction(|| {
            self.execute_transaction_boundary_with_retry("SAVEPOINT mdk_savepoint")?;
            let wakeups = lock_unpoisoned(&self.inner.post_commit).len();
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
                Ok(Ok(value)) => {
                    match self.execute_transaction_boundary_with_retry("RELEASE mdk_savepoint") {
                        Ok(()) => Ok(value),
                        Err(release_err) => {
                            self.rollback_to_savepoint(wakeups)?;
                            Err(E::from(release_err))
                        }
                    }
                }
                Ok(Err(err)) => {
                    self.rollback_to_savepoint(wakeups)?;
                    Err(err)
                }
                Err(payload) => {
                    let _ = self.rollback_to_savepoint(wakeups);
                    std::panic::resume_unwind(payload);
                }
            }
        })
    }

    /// Undo and close the innermost `mdk_savepoint`. A failure leaves the
    /// unit's writes open in a transaction a caller catching the error could
    /// otherwise commit, so it marks the connection unusable, as a failed
    /// `ROLLBACK` does, and the outermost transaction then rolls back instead
    /// of committing. A closed connection already rolled everything back, and
    /// so did SQLite when no transaction is open: the savepoint went with it.
    fn rollback_to_savepoint(&self, wakeups: usize) -> StorageResult<()> {
        lock_unpoisoned(&self.inner.post_commit).truncate(wakeups);
        match self
            .execute_transaction_boundary_with_retry("ROLLBACK TO mdk_savepoint")
            .and_then(|()| self.execute_transaction_boundary_with_retry("RELEASE mdk_savepoint"))
        {
            Ok(()) => Ok(()),
            Err(err @ StorageError::Closed(_)) => Err(err),
            Err(_) if !self.transaction_is_open() => Ok(()),
            Err(err) => Err(self.mark_transaction_unusable(format!(
                "sqlite ROLLBACK TO SAVEPOINT failed ({err}); connection marked unusable",
            ))),
        }
    }

    fn wait_for_transaction_slot(&self, current: ThreadId) -> StorageResult<()> {
        let mut owner = lock_unpoisoned(&self.inner.transaction_owner);
        loop {
            if let Some(err) = self.unusable_error() {
                return Err(err);
            }
            if !owner.as_ref().is_some_and(|owner| owner != &current) {
                return Ok(());
            }
            owner = self.wait_for_transaction_release(owner);
        }
    }

    /// Parks until the transaction slot is released or a close wakes it.
    fn wait_for_transaction_release<'a>(
        &self,
        owner: MutexGuard<'a, Option<ThreadId>>,
    ) -> MutexGuard<'a, Option<ThreadId>> {
        #[cfg(test)]
        self.inner
            .transaction_waiters
            .fetch_add(1, Ordering::SeqCst);
        let owner = self
            .inner
            .transaction_released
            .wait(owner)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(test)]
        self.inner
            .transaction_waiters
            .fetch_sub(1, Ordering::SeqCst);
        owner
    }

    /// Finish the active transaction without releasing its in-process owner.
    ///
    /// SQLite leaves a transaction active when `COMMIT` returns
    /// `SQLITE_BUSY`, so retrying that boundary in place is safe and avoids
    /// re-running the arbitrary transaction closure. `ROLLBACK` uses the same
    /// bounded policy so a transient boundary failure cannot strand a usable
    /// connection. Ownership is cleared only by the caller after a boundary
    /// succeeds; an exhausted rollback instead marks the connection unusable.
    ///
    /// A boundary that lands after [`Self::close`] took the connection is not
    /// a fault: closing rolls the open transaction back inside SQLite. So a
    /// `ROLLBACK` against a closed connection reports success — the rollback it
    /// asked for has already happened — while a `COMMIT` reports
    /// [`StorageError::Closed`], because that work was discarded. Reporting the
    /// rollback as a failure instead would latch the connection "unusable" and
    /// turn an orderly host suspension into a corruption-shaped error.
    /// `ROLLBACK` discards OpenMLS writes the transaction made, so it counts
    /// as a write for cache-validation purposes.
    ///
    /// SQLite also rolls a transaction back by itself: after `SQLITE_FULL`,
    /// an I/O error or out of memory in a statement with no statement journal,
    /// a trigger's `RAISE(ROLLBACK)`, and a `COMMIT` that fails for any reason
    /// but busy. The `ROLLBACK` here then fails with "no transaction is
    /// active". With no transaction open nothing is left to undo, so that also
    /// reports success, and the caller returns the failure's own error, a full
    /// disk as [`StorageError::Capacity`]. Only a `ROLLBACK` that fails with
    /// the transaction still open is an error. Until this boundary releases
    /// the transaction, [`Self::lock`] and nested transactions refuse the
    /// rest of it, whose writes would otherwise commit one by one.
    fn rollback_boundary_with_retry(&self) -> StorageResult<()> {
        self.execute_transaction_boundary_with_retry("ROLLBACK")
            .or_else(|error| {
                if self.transaction_is_open() {
                    Err(error)
                } else {
                    Ok(())
                }
            })
    }

    /// Whether SQLite still has a transaction open on the connection. A
    /// closed connection has none: closing rolled it back.
    fn transaction_is_open(&self) -> bool {
        self.lock_rw_connection()
            .is_ok_and(|conn| !conn.is_autocommit())
    }

    fn execute_transaction_boundary_with_retry(&self, sql: &str) -> StorageResult<()> {
        retry_transaction_boundary(sql, || {
            let Ok(conn) = self.lock_rw_connection() else {
                return Err(BoundaryOutcome::Closed);
            };
            if matches!(sql, "ROLLBACK" | "ROLLBACK TO mdk_savepoint") {
                self.note_openmls_write();
                self.note_cgka_message_write();
            }
            conn.execute_cached(sql, [])
                .map(|_| ())
                .map_err(BoundaryOutcome::Sqlite)
        })
    }

    /// Run `BEGIN IMMEDIATE`, retrying with capped exponential backoff on
    /// transient lock contention. `BEGIN IMMEDIATE` eagerly acquires the SQLite
    /// write lock, so it is the dominant `SQLITE_BUSY` surface when a separate
    /// connection/process is mid-write (background sync, projection rebuild,
    /// retention prune, or WAL checkpoint). No transaction work has run yet at
    /// this point, so retrying the BEGIN has no side effects. A busy failure
    /// that survives all attempts is surfaced as the transient
    /// [`StorageError::Busy`] so callers can tell it apart from a fatal backend
    /// fault (issue #484).
    fn begin_with_retry(&self, deferred: bool) -> StorageResult<()> {
        let (sql, timing) = if deferred {
            ("BEGIN DEFERRED", None)
        } else {
            ("BEGIN IMMEDIATE", self.start_timing())
        };
        let result = retry_on_busy(|| {
            self.inner
                .connection
                .lock()?
                .execute_cached(sql, [])
                .map(|_| ())
                .map_err(crate::base::codec::map_sqlite_error)
        });
        if let Some((observer, started)) = timing {
            observer(
                SqliteTimingOperation::WriteBegin,
                started.elapsed(),
                result.is_ok(),
            );
        }
        result
    }

    /// Called only while this thread owns the transaction, including nested
    /// reads inside a write transaction. Restore the caller's connection mode
    /// before returning or unwinding, without committing its transaction.
    pub(crate) fn with_query_only<T, E>(&self, read: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        let previous: bool = {
            let conn = self.lock()?;
            let previous = conn
                .pragma_query_value(None, "query_only", |row| row.get(0))
                .storage()?;
            conn.pragma_update(None, "query_only", true).storage()?;
            previous
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(read));
        // Not `lock`: it refuses a transaction SQLite rolled back during the
        // read, and the mode must be restored all the same.
        let restored = self
            .inner
            .connection
            .lock()
            .and_then(|conn| conn.pragma_update(None, "query_only", previous).storage());
        // A mode-restore failure must never leave a surviving connection with
        // an unexpected access mode. Closed handles are already terminal.
        if restored.is_err() {
            let _ = self.close();
        }
        match result {
            Ok(result) => {
                restored?;
                result
            }
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    /// The reason this connection can no longer serve work, if any. Closing
    /// takes precedence over a latched transaction fault: once the host has
    /// closed the store, "closed" is the accurate and more actionable answer.
    fn unusable_error(&self) -> Option<StorageError> {
        if self.is_closed() && !self.is_current_thread_secure_delete_owner() {
            return Some(StorageError::Closed(CLOSED_DETAIL.to_string()));
        }
        self.transaction_unusable_error()
    }

    fn transaction_unusable_error(&self) -> Option<StorageError> {
        let unusable = lock_unpoisoned(&self.inner.transaction_unusable);
        unusable
            .as_ref()
            .map(|reason| StorageError::Backend(reason.clone()))
    }

    fn clear_transaction_owner(&self) {
        let mut owner = lock_unpoisoned(&self.inner.transaction_owner);
        self.take_post_commit();
        *owner = None;
        self.inner.transaction_released.notify_all();
    }

    fn mark_transaction_unusable(&self, reason: String) -> StorageError {
        let mut owner = lock_unpoisoned(&self.inner.transaction_owner);
        let mut unusable = lock_unpoisoned(&self.inner.transaction_unusable);
        if unusable.is_none() {
            *unusable = Some(reason.clone());
        }
        self.take_post_commit();
        *owner = None;
        drop(unusable);
        drop(owner);
        self.inner.transaction_released.notify_all();
        StorageError::Backend(reason)
    }
}

/// Why a transaction-boundary statement did not execute.
enum BoundaryOutcome {
    /// SQLite ran the statement and rejected it.
    Sqlite(rusqlite::Error),
    /// The connection was closed before the statement could run.
    Closed,
}

fn retry_transaction_boundary<F>(sql: &str, mut execute: F) -> StorageResult<()>
where
    F: FnMut() -> Result<(), BoundaryOutcome>,
{
    retry_on_busy(|| {
        execute().map_err(|outcome| match outcome {
            // Closing the connection rolled the transaction back inside
            // SQLite, so the rollback this boundary wanted is already done.
            // A commit, by contrast, genuinely did not happen.
            BoundaryOutcome::Closed if sql == "ROLLBACK" => {
                BoundaryClosedOrError::RolledBackByClose
            }
            BoundaryOutcome::Closed => BoundaryClosedOrError::Error(StorageError::Closed(format!(
                "sqlite transaction {sql}: {CLOSED_DETAIL}"
            ))),
            BoundaryOutcome::Sqlite(error) => {
                BoundaryClosedOrError::Error(match crate::base::codec::map_sqlite_error(error) {
                    StorageError::Busy(detail) => {
                        StorageError::Busy(format!("sqlite transaction {sql}: {detail}"))
                    }
                    StorageError::Backend(detail) => {
                        StorageError::Backend(format!("sqlite transaction {sql}: {detail}"))
                    }
                    StorageError::Corruption(detail) => {
                        StorageError::Corruption(format!("sqlite transaction {sql}: {detail}"))
                    }
                    StorageError::Capacity(detail) => {
                        StorageError::Capacity(format!("sqlite transaction {sql}: {detail}"))
                    }
                    other => StorageError::Backend(format!("sqlite transaction {sql}: {other}")),
                })
            }
        })
    })
    .or_else(|outcome| match outcome {
        BoundaryClosedOrError::RolledBackByClose => Ok(()),
        BoundaryClosedOrError::Error(error) => Err(error),
    })
}

/// [`retry_transaction_boundary`]'s internal error, distinguishing the
/// "already rolled back by close" success-in-disguise from a real failure.
enum BoundaryClosedOrError {
    RolledBackByClose,
    Error(StorageError),
}

impl TransientError for BoundaryClosedOrError {
    fn is_busy(&self) -> bool {
        matches!(self, Self::Error(error) if error.is_busy())
    }
}

/// A redacted, zeroizing SQLCipher passphrase or explicitly typed raw key.
pub struct SqlCipherKey(Zeroizing<String>);

impl SqlCipherKey {
    /// Construct a passphrase, retaining SQLCipher's password derivation.
    ///
    /// # Errors
    ///
    /// Rejects empty passphrases and SQLCipher's raw-key presentations. Use
    /// [`Self::raw`] for already-derived, high-entropy key bytes instead.
    pub fn new(key: impl Into<String>) -> StorageResult<Self> {
        let key = Zeroizing::new(key.into());
        if key.is_empty() {
            return Err(StorageError::Backend(
                "SQLCipher key must not be empty".to_string(),
            ));
        }
        // Match SQLCipher's raw AES-256 key forms: key, key + salt, or
        // key + HMAC key + salt. PRAGMA values are quoted strings, so neither
        // SQLite nor SQLCipher strips whitespace from this passphrase.
        let bytes = key.as_bytes();
        if matches!(bytes.len(), 67 | 99 | 163)
            && matches!(bytes[0], b'x' | b'X')
            && bytes[1] == b'\''
            && bytes[bytes.len() - 1] == b'\''
            && bytes[2..bytes.len() - 1].iter().all(u8::is_ascii_hexdigit)
        {
            return Err(StorageError::Backend(
                "SQLCipher raw keys require SqlCipherKey::raw".to_string(),
            ));
        }
        Ok(Self(key))
    }

    /// Construct a raw AES-256 key without SQLCipher's password derivation.
    ///
    /// The caller must supply 32 bytes of cryptographic entropy, from a secure
    /// random generator or a suitable key derivation function, not a password
    /// padded or truncated to 32 bytes. SQLCipher's separate HMAC-key derivation
    /// and all cipher hardening defaults remain unchanged.
    #[must_use]
    pub fn raw(key: [u8; 32]) -> Self {
        let key = Zeroizing::new(key);
        let mut rendered = Zeroizing::new(String::with_capacity(67));
        rendered.push_str("x'");
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in key.iter() {
            rendered.push(char::from(HEX[usize::from(byte >> 4)]));
            rendered.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        rendered.push('\'');
        Self(rendered)
    }

    /// Borrow the secret PRAGMA value; never log or otherwise expose it.
    pub fn as_secret_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SqlCipherKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SqlCipherKey").field(&"<redacted>").finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqliteStorageOptions {
    pub busy_timeout_ms: u64,
    pub journal_mode: SqliteJournalMode,
    pub synchronous: SqliteSynchronous,
    pub secure_delete: bool,
    pub temp_store_memory: bool,
    pub trusted_schema: bool,
    /// Enable SQLCipher's process-global enhanced memory allocator. Once any
    /// connection enables it, it remains enabled for every SQLite connection
    /// in the process. Android receives a once-per-process diagnostic because
    /// its finite `mlock` budget makes page locking best effort.
    pub cipher_memory_security: bool,
    /// Pin `PRAGMA cipher_compatibility` (`1..=4`) after `PRAGMA key` and
    /// before the first page read, with no silent format fallback. Unsupported
    /// values outside `1..=4` are rejected before keying. Defaults to `4`
    /// (unchanged on disk); callers that previously created a database with a
    /// non-default value on an earlier build wrote a SQLCipher v4 file and must
    /// reopen it with `4` (or migrate/rekey offline).
    pub cipher_compatibility: u8,
}

impl Default for SqliteStorageOptions {
    fn default() -> Self {
        Self {
            busy_timeout_ms: 5_000,
            journal_mode: SqliteJournalMode::Wal,
            synchronous: SqliteSynchronous::Full,
            secure_delete: true,
            temp_store_memory: true,
            trusted_schema: false,
            cipher_memory_security: true,
            cipher_compatibility: 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqliteJournalMode {
    Wal,
    Delete,
}

impl SqliteJournalMode {
    fn as_pragma(self) -> &'static str {
        match self {
            Self::Wal => "WAL",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqliteSynchronous {
    Full,
    Normal,
}

impl SqliteSynchronous {
    fn as_pragma(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::Normal => "NORMAL",
        }
    }
}

/// An account database opened, keyed and migrated, before a handle wraps it.
pub(crate) struct OpenedAccount {
    pub(crate) connection: SharedConnection,
    pub(crate) migrations_applied: usize,
    pub(crate) migration_duration: Duration,
}

/// Open an in-memory account database with `options` and every migration.
pub(crate) fn open_account_in_memory(
    options: SqliteStorageOptions,
) -> StorageResult<OpenedAccount> {
    let connection = process_setup::open_sqlite_in_memory().storage()?;
    apply_pre_key_pragmas(&connection, &options)?;
    finish_account_open(connection, options, None)
}

fn sync_ro_device_labels<'a>(
    ro: &ReadOnlyConnection,
    guard: ConnectionGuard<'a>,
    snapshot_slot: &Mutex<DeviceLabelsSnapshot>,
) -> StorageResult<ConnectionGuard<'a>> {
    let (target_revision, labels) = {
        let snapshot = lock_unpoisoned(snapshot_slot);
        if ro.synced_device_labels_revision.load(Ordering::Acquire) == snapshot.revision {
            return Ok(guard);
        }
        (snapshot.revision, snapshot.labels.clone())
    };
    guard.pragma_update(None, "query_only", false).storage()?;
    let written = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let tx = guard.unchecked_transaction().storage()?;
        tx.execute_cached("DELETE FROM temp.device_labels", [])
            .storage()?;
        for (slot, label) in &labels {
            tx.execute_cached(
                "INSERT OR REPLACE INTO temp.device_labels (slot, label) VALUES (?1, ?2)",
                rusqlite::params![slot.as_slice(), label],
            )
            .storage()?;
        }
        tx.commit().storage()
    }));
    let restored = guard.pragma_update(None, "query_only", true).storage();
    if let Err(restore_err) = restored {
        // Drop the guard before closing `ro.connection` so `close()` does not
        // self-deadlock on the same slot mutex.
        drop(guard);
        let _ = ro.connection.close();
        return match written {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(_) => Err(restore_err),
        };
    }
    match written {
        Ok(Ok(())) => {
            ro.synced_device_labels_revision
                .store(target_revision, Ordering::Release);
            Ok(guard)
        }
        Ok(Err(err)) => Err(err),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Create private database files before opening and observing the unpublished connection.
pub(crate) fn open_account_encrypted(
    path: &Path,
    key: &SqlCipherKey,
    options: SqliteStorageOptions,
    observer: Option<&dyn Fn(crate::StorageOpenProgress)>,
) -> StorageResult<OpenedAccount> {
    validate_cipher_compatibility(options.cipher_compatibility)?;
    ensure_private_db_files(path)?;
    let connection = process_setup::open_sqlite(path).storage()?;
    configure_and_key_sqlcipher(&connection, key, &options, observer)?;
    let (connection, is_wal, migrations_applied, migration_duration) =
        finish_account_open_parts(connection, options.clone(), observer)?;
    let read_only = if options.journal_mode == SqliteJournalMode::Wal && is_wal {
        Some(open_read_only_companion(path, key, &options)?)
    } else {
        None
    };
    Ok(OpenedAccount {
        connection: SharedConnection::new_with_read_only(connection, read_only),
        migrations_applied,
        migration_duration,
    })
}

/// Open the dedicated read-only WAL companion on an already-prepared file.
///
/// Must NEVER call `ensure_private_db_files` or touch the database/sidecars via
/// `std::fs`: opening and closing an extra descriptor drops POSIX `fcntl` locks
/// held by the live read-write connection.
fn open_read_only_companion(
    path: &Path,
    key: &SqlCipherKey,
    options: &SqliteStorageOptions,
) -> StorageResult<rusqlite::Connection> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let ro = process_setup::open_sqlite_with_flags(path, flags).storage()?;
    configure_and_key_sqlcipher(&ro, key, options, None)?;
    ro.pragma_update(None, "trusted_schema", options.trusted_schema)
        .storage()?;
    if options.temp_store_memory {
        ro.pragma_update(None, "temp_store", "MEMORY").storage()?;
    }
    register_connection_functions(&ro)?;
    configure_statement_cache(&ro, PREPARED_STATEMENT_CACHE_CAPACITY)?;
    create_device_labels_table(&ro)?;
    // Set `query_only = ON` after creating `temp.device_labels` because SQLite
    // blocks even `TEMP` DDL while `query_only` is active.
    ro.pragma_update(None, "query_only", true).storage()?;
    Ok(ro)
}

/// Apply pre-key pragmas, key the connection, and pin `cipher_compatibility`,
/// reporting each boundary before it can block.
#[cfg(test)]
pub(crate) fn open_account_unkeyed(
    connection: rusqlite::Connection,
    key: &SqlCipherKey,
    options: SqliteStorageOptions,
    observer: Option<&dyn Fn(crate::StorageOpenProgress)>,
) -> StorageResult<OpenedAccount> {
    configure_and_key_sqlcipher(&connection, key, &options, observer)?;
    finish_account_open(connection, options, observer)
}

/// Apply operational settings and all pending migrations before sharing a closeable connection.
pub(crate) fn finish_account_open(
    connection: rusqlite::Connection,
    options: SqliteStorageOptions,
    observer: Option<&dyn Fn(crate::StorageOpenProgress)>,
) -> StorageResult<OpenedAccount> {
    let (connection, _is_wal, migrations_applied, migration_duration) =
        finish_account_open_parts(connection, options, observer)?;
    Ok(OpenedAccount {
        connection: SharedConnection::new(connection),
        migrations_applied,
        migration_duration,
    })
}

fn finish_account_open_parts(
    mut connection: rusqlite::Connection,
    options: SqliteStorageOptions,
    observer: Option<&dyn Fn(crate::StorageOpenProgress)>,
) -> StorageResult<(rusqlite::Connection, bool, usize, Duration)> {
    crate::base::open_progress::observe(
        observer,
        crate::StorageOpenProgress::Phase(crate::StorageOpenPhase::OperationalPragmas),
    );
    // A database with no schema yet starts in incremental auto-vacuum mode,
    // so freed pages can go back to the filesystem without the one-time
    // compaction older databases need (mdk#2314 step 6). The mode can only
    // be chosen before the first table exists, and before WAL mode writes
    // the file header: so ahead of the operational pragmas.
    let fresh: bool = connection
        .query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM sqlite_master)",
            [],
            |row| row.get(0),
        )
        .storage()?;
    if fresh {
        connection
            .execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")
            .storage()?;
    }
    let is_wal = apply_operational_pragmas(&connection, &options)?;
    register_connection_functions(&connection)?;
    configure_statement_cache(&connection, PREPARED_STATEMENT_CACHE_CAPACITY)?;
    let migration_started = std::time::Instant::now();
    let migrations_applied = migrations::run_all_observed(&mut connection, observer)?;
    let migration_duration = migration_started.elapsed();
    create_connection_tables(&connection)?;
    Ok((connection, is_wal, migrations_applied, migration_duration))
}

fn register_connection_functions(connection: &rusqlite::Connection) -> StorageResult<()> {
    rusqlite::vtab::array::load_module(connection).storage()?;
    crate::base::text_search::register_search_functions(connection).storage()?;
    crate::base::agent_threads::register_agent_thread_functions(connection).storage()?;
    crate::base::event_version::register_event_version_function(connection).storage()?;
    crate::base::polls::register_poll_functions(connection).storage()
}

fn create_device_labels_table(connection: &rusqlite::Connection) -> StorageResult<()> {
    connection
        .execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS device_labels (
                 slot BLOB PRIMARY KEY NOT NULL,
                 label TEXT NOT NULL
             ) WITHOUT ROWID;",
        )
        .storage()
}

/// Tables that live only as long as the connection: TEMP, so nothing is
/// stored and, with `temp_store = MEMORY`, nothing reaches a file.
/// `device_labels` holds the device names imported chat history resolves its
/// source against, by roster slot (mdk#2628 4.2d). The media cleanup count
/// lives in `cross` because it watches app tables.
fn create_connection_tables(connection: &rusqlite::Connection) -> StorageResult<()> {
    create_device_labels_table(connection)?;
    crate::cross::media_cleanup::create_media_cleanup_epoch(connection)
}

impl SharedConnection {
    /// Set an aggregate-only observer shared by all clones. No identities or SQL
    /// are passed. Install once per runtime; `None` disables observation.
    pub(crate) fn set_timing_observer(&self, observer: Option<SqliteTimingObserver>) {
        let mut slot = lock_unpoisoned(&self.inner.timing);
        *slot = observer;
        self.inner
            .timing_enabled
            .store(slot.is_some(), Ordering::Release);
    }

    /// A [`DatabaseCloser`] for this connection, shared by every clone.
    pub(crate) fn closer(&self) -> DatabaseCloser {
        DatabaseCloser {
            target: CloserTarget::Account(Arc::downgrade(&self.inner)),
            release: self.inner.connection.released.clone(),
        }
    }
}

/// Closes a database without holding it open.
///
/// An owner that must close every live connection at a known instant (a host
/// about to be suspended) keeps one of these per connection instead of a
/// handle. It holds only a weak reference, so it never keeps a connection
/// whose handles have all dropped alive, or its file locks held.
#[derive(Clone, Debug)]
pub struct DatabaseCloser {
    target: CloserTarget,
    release: Arc<ConnectionRelease>,
}

#[derive(Clone, Debug)]
enum CloserTarget {
    Account(std::sync::Weak<SharedConnectionInner>),
    Connection(std::sync::Weak<CloseableConnection>),
}

impl DatabaseCloser {
    /// Close the database if any handle to it is still alive, with the same
    /// terminal contract as that handle's own `close`.
    ///
    /// When every handle has already dropped, dropping the last one closes
    /// the connection, possibly still in progress on another thread. This
    /// waits for that to finish, so a return always means the connection is
    /// gone.
    pub fn close(&self) -> StorageResult<()> {
        let result = match &self.target {
            CloserTarget::Account(inner) => inner
                .upgrade()
                .map_or(Ok(()), |inner| SharedConnection { inner }.close()),
            CloserTarget::Connection(connection) => connection
                .upgrade()
                .map_or(Ok(()), |connection| connection.close()),
        };
        self.release.wait();
        result
    }

    /// Starts closing the database without waiting (see
    /// [`CloseableConnection::begin_close`]); [`Self::close`] finishes it.
    pub fn begin_close(&self) {
        match &self.target {
            CloserTarget::Account(inner) => {
                if let Some(inner) = inner.upgrade() {
                    SharedConnection { inner }.begin_close();
                }
            }
            CloserTarget::Connection(connection) => {
                if let Some(connection) = connection.upgrade() {
                    connection.begin_close();
                }
            }
        }
    }

    /// Whether the connection is gone, closed or dropped with its last
    /// handle, leaving nothing to close. Nonblocking, and takes no reference,
    /// so it cannot extend the connection's life.
    #[must_use]
    pub fn is_released(&self) -> bool {
        self.release.is_marked()
    }
}

impl CloseableConnection {
    /// A [`DatabaseCloser`] for this shared connection.
    #[must_use]
    pub fn closer(self: &Arc<Self>) -> DatabaseCloser {
        DatabaseCloser {
            target: CloserTarget::Connection(Arc::downgrade(self)),
            release: self.released.clone(),
        }
    }
}

impl Drop for CloseableConnection {
    fn drop(&mut self) {
        let connection = self
            .slot
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(mut connection) = connection {
            if let Some(hooks) = self.hooks.get()
                && !connection.is_autocommit()
            {
                (hooks.hookless_move)(HooklessMove::Rollback);
            }
            // Clear clientdata hooks before closing so SQLite does not destroy
            // `rollback_hook` closure data ahead of `sqlite3RollbackAll`.
            clear_hooks_before_close(&mut connection);
            // Serialize file-backed closes under `close_lock` so two concurrent
            // drops/closes do not both fail `sqlite3WalClose`'s non-blocking
            // `SQLITE_LOCK_EXCLUSIVE` attempt on the database file and leave
            // `-wal`/`-shm` behind (mdk#5311).
            let _close_guard = self.close_lock.as_deref().map(lock_unpoisoned);
            // Close before marking, so a closer that is waiting returns only once
            // the database file is closed, and a registration
            // ([`WeakSharedConnection::is_alive`]) reads as gone only after the
            // note above.
            drop(connection);
        }
        self.released.mark();
    }
}

/// Make a database file owner-only before SQLite can create it at the process
/// umask; see `fs_private::ensure_private_db_files` for the sidecar rules.
pub(crate) fn ensure_private_db_files(path: &Path) -> StorageResult<()> {
    fs_private::ensure_private_db_files(path).map_err(|err| StorageError::Backend(err.to_string()))
}

fn validate_cipher_compatibility(cipher_compatibility: u8) -> StorageResult<()> {
    if !(1..=4).contains(&cipher_compatibility) {
        return Err(StorageError::Backend(format!(
            "unsupported SQLCipher cipher_compatibility {cipher_compatibility}; expected 1..=4"
        )));
    }
    Ok(())
}

fn configure_and_key_sqlcipher(
    connection: &rusqlite::Connection,
    key: &SqlCipherKey,
    options: &SqliteStorageOptions,
    observer: Option<&dyn Fn(crate::StorageOpenProgress)>,
) -> StorageResult<()> {
    validate_cipher_compatibility(options.cipher_compatibility)?;
    crate::base::open_progress::observe(
        observer,
        crate::StorageOpenProgress::Phase(crate::StorageOpenPhase::CipherConfiguration),
    );
    apply_pre_key_pragmas(connection, options)?;
    crate::base::open_progress::observe(
        observer,
        crate::StorageOpenProgress::Phase(crate::StorageOpenPhase::CipherKeyApplication),
    );
    apply_sqlcipher_key(connection, key, options.cipher_compatibility)
}

fn apply_sqlcipher_key(
    connection: &rusqlite::Connection,
    key: &SqlCipherKey,
    cipher_compatibility: u8,
) -> StorageResult<()> {
    sqlcipher_crypto::ensure_linked();
    connection
        .pragma_update(None, "key", key.as_secret_str())
        .storage()?;
    // Per-connection `PRAGMA cipher_compatibility` requires an active codec
    // context, which SQLCipher only creates in `PRAGMA key`. Issue it after
    // `PRAGMA key` and before the first page read (`sqlite_master` probe).
    connection
        .pragma_update(
            None,
            "cipher_compatibility",
            i64::from(cipher_compatibility),
        )
        .storage()?;
    let _: i64 = connection
        .query_row_cached("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
        .storage()?;
    Ok(())
}

/// This crate's own unit tests start relaxed. Dependents built with
/// `test-support` start on the defaults until a test relaxes them.
#[cfg(any(test, feature = "test-support"))]
static TEST_PROCESS_STORAGE_RELAXED: AtomicBool = AtomicBool::new(cfg!(test));

/// Set to `"1"` or `"true"` in test processes to disable test-only storage
/// relaxation (`relax_storage_for_test_process()` and `in_memory_for_test()`'s
/// disabled `cipher_memory_security`), keeping production
/// `cipher_memory_security=ON` and `synchronous=FULL` active across storage,
/// session, and app suites.
#[cfg(any(test, feature = "test-support"))]
const STRICT_STORAGE_TEST_ENV: &str = "MDK_STRICT_STORAGE_DEFAULTS";

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn strict_storage_test_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var(STRICT_STORAGE_TEST_ENV)
            .ok()
            .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
    })
}

/// Skip SQLCipher's memory security and full fsync for every database this
/// process opens from now on, whatever options the open passes. Test support
/// only: call it before the process opens its first database, since SQLCipher
/// keeps memory security on once any connection has enabled it.
///
/// Memory security is a process-wide allocator that makes every SQLite
/// allocation a `mlock` and every free a scrub and `munlock`. Together with a
/// full fsync per commit it was most of the workspace test lane's run time
/// (mdk#2738). Neither changes what a test observes, except a test of those
/// settings: the tests that pin them never call this.
#[cfg(any(test, feature = "test-support"))]
pub fn relax_storage_for_test_process() {
    TEST_PROCESS_STORAGE_RELAXED.store(true, Ordering::Release);
}

/// Return this test process to SQLCipher's memory security and full fsync.
/// This crate's unit tests start relaxed, so the tests that pin the production
/// settings call this before opening anything. Under `cargo test`, whose tests
/// share one process, it also returns the tests still running to the
/// defaults, which only slows them.
#[cfg(test)]
pub(crate) fn use_production_storage_for_test_process() {
    TEST_PROCESS_STORAGE_RELAXED.store(false, Ordering::Release);
}

fn test_process_storage_relaxed() -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        !strict_storage_test_enabled() && TEST_PROCESS_STORAGE_RELAXED.load(Ordering::Acquire)
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        false
    }
}

pub(crate) fn apply_pre_key_pragmas(
    connection: &rusqlite::Connection,
    options: &SqliteStorageOptions,
) -> StorageResult<()> {
    if options.cipher_memory_security && !test_process_storage_relaxed() {
        connection
            .execute_batch("PRAGMA cipher_memory_security = ON;")
            .storage()?;
        #[cfg(target_os = "android")]
        report_sqlcipher_platform_limit_once(&SQLCIPHER_PLATFORM_LIMIT_REPORTED);
    }
    connection
        .busy_timeout(Duration::from_millis(options.busy_timeout_ms))
        .storage()?;
    Ok(())
}

fn apply_operational_pragmas(
    connection: &rusqlite::Connection,
    options: &SqliteStorageOptions,
) -> StorageResult<bool> {
    connection
        .pragma_update(None, "foreign_keys", true)
        .storage()?;
    connection
        .pragma_update(None, "secure_delete", options.secure_delete)
        .storage()?;
    connection
        .pragma_update(None, "trusted_schema", options.trusted_schema)
        .storage()?;
    if options.temp_store_memory {
        connection
            .pragma_update(None, "temp_store", "MEMORY")
            .storage()?;
    }
    let synchronous = if test_process_storage_relaxed() {
        SqliteSynchronous::Normal
    } else {
        options.synchronous
    };
    connection
        .pragma_update(None, "synchronous", synchronous.as_pragma())
        .storage()?;
    let journal_mode = format!("PRAGMA journal_mode = {}", options.journal_mode.as_pragma());
    let actual_mode: String = connection
        .query_row(&journal_mode, [], |row| row.get(0))
        .storage()?;
    let is_wal = actual_mode.eq_ignore_ascii_case("wal");
    if is_wal {
        connection
            .pragma_update(None, "wal_autocheckpoint", DEFAULT_WAL_AUTOCHECKPOINT_PAGES)
            .storage()?;
        connection
            .pragma_update(
                None,
                "journal_size_limit",
                DEFAULT_WAL_JOURNAL_SIZE_LIMIT_BYTES,
            )
            .storage()?;
    }
    Ok(is_wal)
}

/// SQLCipher hardening for connections opened *outside* the account-storage
/// aggregate (the app's directory cache and key-rotation paths). It mirrors the
/// hardening [`SqliteAccountStorage`] applies so every SQLCipher database the
/// workspace opens enables `cipher_memory_security` and `busy_timeout` before
/// keying, pins `cipher_compatibility` after `PRAGMA key` and before the first
/// page read, and optionally scrubs deleted rows and keeps temp state in memory.
///
/// The cipher fields default to the same values as [`SqliteStorageOptions`] so
/// the two hardening paths cannot silently drift apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlCipherHardening {
    /// Pin `cipher_compatibility` (`1..=4`) after `PRAGMA key` so a future
    /// SQLCipher default-compat bump cannot silently change the on-disk format
    /// these databases require. Unsupported values outside `1..=4` are rejected
    /// before keying, and supported values are enforced fail-closed with no
    /// silent fallback; default `4` databases are unchanged, while databases
    /// created with a non-default value on an earlier build are SQLCipher v4 on
    /// disk and must be reopened with `4` (or migrated/rekeyed offline).
    pub cipher_compatibility: u8,
    /// Enable `cipher_memory_security` so key/page material is wiped from the
    /// SQLCipher heap.
    pub cipher_memory_security: bool,
    /// Scrub deleted rows on this connection (`secure_delete`).
    pub secure_delete: bool,
    /// Keep temporary tables/indexes in memory (`temp_store = MEMORY`).
    pub temp_store_memory: bool,
}

impl SqlCipherHardening {
    /// Cipher hardening only: pin `cipher_compatibility` and enable
    /// `cipher_memory_security`, without row scrubbing or temp-store changes.
    /// Suitable for short-lived migration/rekey opens.
    pub fn cipher_only() -> Self {
        let defaults = SqliteStorageOptions::default();
        Self {
            cipher_compatibility: defaults.cipher_compatibility,
            cipher_memory_security: defaults.cipher_memory_security,
            secure_delete: false,
            temp_store_memory: false,
        }
    }

    /// Full hardening for a long-lived encrypted cache: cipher hardening plus
    /// `secure_delete` and `temp_store = MEMORY`.
    pub fn live_cache() -> Self {
        Self {
            secure_delete: true,
            temp_store_memory: true,
            ..Self::cipher_only()
        }
    }
}

/// Apply SQLCipher hardening to `connection` and key it, in the order the
/// PRAGMAs require to take effect: `cipher_memory_security` and `busy_timeout`
/// are set **before** `PRAGMA key`, `cipher_compatibility` is set **after**
/// `PRAGMA key` and before the `sqlite_master` probe, and then the privacy
/// PRAGMAs (`secure_delete`, `temp_store`) are applied after keying.
///
/// Setting `busy_timeout` applies `SqliteStorageOptions::default().busy_timeout_ms`
/// (5,000 ms) and replaces any timeout or custom busy handler previously
/// installed on `connection`; callers that need a different timeout or busy
/// handler should install it afterwards.
///
/// This is the shared entry point for SQLCipher databases opened outside
/// [`SqliteAccountStorage`]. The cipher-pragma ordering invariant is exercised
/// by `public_hardened_open_orders_cipher_pragmas_around_keying`.
pub fn open_hardened_sqlcipher(
    connection: &rusqlite::Connection,
    key: &SqlCipherKey,
    hardening: SqlCipherHardening,
) -> StorageResult<()> {
    // Reuse the account-storage SQLCipher setup path so the pragma ordering
    // lives in exactly one place.
    let cipher_options = SqliteStorageOptions {
        cipher_compatibility: hardening.cipher_compatibility,
        cipher_memory_security: hardening.cipher_memory_security,
        ..SqliteStorageOptions::default()
    };
    configure_and_key_sqlcipher(connection, key, &cipher_options, None)?;
    if hardening.secure_delete {
        connection
            .pragma_update(None, "secure_delete", true)
            .storage()?;
    }
    if hardening.temp_store_memory {
        connection
            .pragma_update(None, "temp_store", "MEMORY")
            .storage()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;
    use crate::base::test_support::{TestGroupState, gid, mid, sample_group, sample_message};
    use cgka_traits::storage::{GroupStorage, MessageStorage, StorageProvider};
    use cgka_traits::types::EpochId;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
        mpsc,
    };
    use tracing::{Event, Subscriber, field::Visit};
    use tracing_subscriber::{Layer, layer::Context, prelude::*};

    #[test]
    fn disabled_timing_skips_observer_lock_and_can_be_reenabled() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let events = Arc::new(AtomicU32::new(0));
        let output = events.clone();
        let observer: SqliteTimingObserver = Arc::new(move |_, _, _| {
            output.fetch_add(1, Ordering::Relaxed);
        });
        for enabled in [false, true, false, true] {
            store.set_timing_observer(enabled.then(|| observer.clone()));
            if !enabled {
                // On another thread, so a check that takes the held lock
                // blocks there instead of relocking it on this one.
                let guard = store.connection.inner.timing.lock().unwrap();
                let connection = store.connection.clone();
                let (skipped_tx, skipped_rx) = mpsc::channel();
                let probe = std::thread::spawn(move || {
                    let _ = skipped_tx.send(connection.start_timing().is_none());
                });
                let skipped = skipped_rx.recv_timeout(Duration::from_secs(5));
                drop(guard);
                probe.join().unwrap();
                assert_eq!(
                    skipped,
                    Ok(true),
                    "a disabled observer must not take the timing lock"
                );
            }
            drop(store.lock().unwrap());
        }
        assert_eq!(events.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn timing_observer_preserves_transaction_rollback_and_closed_errors() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch("CREATE TABLE timing_test(value INTEGER)")
            .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let output = events.clone();
        store.set_timing_observer(Some(Arc::new(move |operation, _duration, success| {
            output.lock().unwrap().push((operation, success));
        })));
        let result: StorageResult<()> = store.with_transaction(|s| {
            s.lock()?
                .execute("INSERT INTO timing_test VALUES(1)", [])
                .storage()?;
            Err(StorageError::Backend("deliberate rollback".into()))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(detail)) if detail == "deliberate rollback"),
            "{result:?}"
        );
        let count: i64 = store
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM timing_test", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        store.close().unwrap();
        assert!(matches!(store.lock(), Err(StorageError::Closed(_))));
        let events = events.lock().unwrap();
        assert!(events.contains(&(SqliteTimingOperation::WriteBegin, true)));
        assert!(events.contains(&(SqliteTimingOperation::Transaction, false)));
        assert!(events.contains(&(SqliteTimingOperation::ConnectionWait, false)));
    }

    #[test]
    fn read_snapshot_pins_foreign_writes_and_mls_generation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("read-snapshot.db");
        let key = SqlCipherKey::raw([0x42; 32]);
        let reader = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let writer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        reader
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE capture_test(value INTEGER); INSERT INTO capture_test VALUES(1)",
            )
            .unwrap();
        let value = |s: &SqliteAccountStorage| -> StorageResult<i64> {
            s.lock()?
                .query_row("SELECT value FROM capture_test", [], |r| r.get(0))
                .storage()
        };
        let generation = reader.mls_write_generation().unwrap();
        reader
            .with_read_snapshot(|s| -> StorageResult<()> {
                assert_eq!(value(s)?, 1);
                writer
                    .lock()?
                    .execute("UPDATE capture_test SET value=2", [])
                    .storage()?;
                writer.put_group(&crate::base::test_support::sample_group(
                    crate::base::test_support::gid(1),
                    1,
                    1,
                ))?;
                s.with_read_snapshot(|nested| -> StorageResult<()> {
                    assert_eq!(value(nested)?, 1);
                    assert_eq!(nested.mls_write_generation(), Some(generation));
                    let error = nested
                        .lock()?
                        .execute("UPDATE capture_test SET value=3", [])
                        .unwrap_err();
                    assert_eq!(
                        error.sqlite_error_code(),
                        Some(rusqlite::ErrorCode::ReadOnly)
                    );
                    Ok(())
                })
            })
            .unwrap();
        assert_eq!(value(&reader).unwrap(), 2);
        assert_ne!(reader.mls_write_generation(), Some(generation));
    }

    #[test]
    fn read_snapshot_restores_mode_and_preserves_outer_transaction_on_all_exits() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch("CREATE TABLE capture_test(value INTEGER)")
            .unwrap();
        let assert_readonly = |s: &SqliteAccountStorage| -> StorageResult<()> {
            // Even nested write transactions must not upgrade the read capture.
            s.with_transaction(|nested| -> StorageResult<()> {
                let error = nested
                    .lock()?
                    .execute("INSERT INTO capture_test VALUES(99)", [])
                    .unwrap_err();
                assert_eq!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::ReadOnly)
                );
                Ok(())
            })
        };
        let query_only = |s: &SqliteAccountStorage| -> bool {
            s.lock()
                .unwrap()
                .pragma_query_value(None, "query_only", |r| r.get(0))
                .unwrap()
        };
        store.with_read_snapshot(assert_readonly).unwrap();
        assert!(!query_only(&store), "the snapshot must restore writes");
        let result: StorageResult<()> = store.with_transaction(|outer| {
            outer
                .lock()?
                .execute("INSERT INTO capture_test VALUES(1)", [])
                .storage()?;
            outer.with_read_snapshot(assert_readonly)?;
            let failed: StorageResult<()> = outer.with_read_snapshot(|s| {
                assert_readonly(s)?;
                Err(StorageError::Backend("fixture error".into()))
            });
            assert!(
                matches!(&failed, Err(StorageError::Backend(detail)) if detail == "fixture error"),
                "{failed:?}"
            );
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _: StorageResult<()> = outer.with_read_snapshot(|s| {
                    assert_readonly(s)?;
                    panic!("fixture panic")
                });
            }));
            assert_eq!(
                panicked.unwrap_err().downcast_ref::<&str>(),
                Some(&"fixture panic")
            );
            outer
                .lock()?
                .execute("INSERT INTO capture_test VALUES(2)", [])
                .storage()?;
            Err(StorageError::Backend("rollback outer".into()))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(detail)) if detail == "rollback outer"),
            "every snapshot exit must leave the outer transaction writable: {result:?}"
        );
        store
            .with_transaction(|s| {
                s.lock()?
                    .execute("INSERT INTO capture_test VALUES(3)", [])
                    .storage()
            })
            .unwrap();
        let values: Vec<i64> = store
            .lock()
            .unwrap()
            .prepare("SELECT value FROM capture_test")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            values,
            [3],
            "read capture must not commit the caller's writes"
        );
        store
            .lock()
            .unwrap()
            .execute_batch("PRAGMA query_only=ON")
            .unwrap();
        store.with_read_snapshot(assert_readonly).unwrap();
        assert!(
            query_only(&store),
            "preserve the caller's already-read-only mode"
        );
        store.close().unwrap();
        assert!(matches!(
            store.with_read_snapshot(|_| Ok::<_, StorageError>(())),
            Err(StorageError::Closed(_))
        ));
    }

    static TRACE_TEST_LOCK: Mutex<()> = Mutex::new(());
    static TRACED_SQLCIPHER_SETUP: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

    #[derive(Clone)]
    struct PlatformLimitLayer {
        events: Arc<Mutex<Vec<Vec<String>>>>,
    }

    #[derive(Default)]
    struct PlatformLimitVisitor {
        fields: Vec<String>,
    }

    impl Visit for PlatformLimitVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }

    impl<S> Layer<S> for PlatformLimitLayer
    where
        S: Subscriber,
    {
        fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
            if event.metadata().target() == "storage_sqlite::base::connection"
                && event.metadata().level() == &tracing::Level::WARN
            {
                let mut visitor = PlatformLimitVisitor::default();
                event.record(&mut visitor);
                self.events.lock().unwrap().push(visitor.fields);
            }
        }
    }

    fn delete_journal_options() -> SqliteStorageOptions {
        SqliteStorageOptions {
            busy_timeout_ms: 0,
            journal_mode: SqliteJournalMode::Delete,
            ..SqliteStorageOptions::default()
        }
    }

    fn open_delete_journal_store(path: &Path) -> SqliteAccountStorage {
        SqliteAccountStorage::open_encrypted_with_options(
            path,
            &SqlCipherKey::raw([0xde; 32]),
            delete_journal_options(),
        )
        .unwrap()
    }

    /// A writer, and a second connection to the same rollback-journal file
    /// that holds a read transaction open, so the writer's `COMMIT` is busy
    /// until `reader` commits.
    fn writer_with_a_reading_connection(
        dir: &tempfile::TempDir,
    ) -> (SqliteAccountStorage, SqliteAccountStorage) {
        let path = dir.path().join("contended-commit.sqlite");
        let writer = open_delete_journal_store(&path);
        writer
            .lock()
            .unwrap()
            .execute_batch("CREATE TABLE boundary_probe (value INTEGER NOT NULL)")
            .unwrap();
        let reader = open_delete_journal_store(&path);
        let conn = reader.lock().unwrap();
        conn.execute_batch("BEGIN").unwrap();
        let _: i64 = conn
            .query_row("SELECT COUNT(*) FROM boundary_probe", [], |row| row.get(0))
            .unwrap();
        drop(conn);
        (writer, reader)
    }

    /// Waits until `count` threads are parked for the connection's
    /// transaction slot, and fails rather than waiting forever.
    fn wait_until_parked(connection: &SharedConnection, count: usize) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while connection.inner.transaction_waiters.load(Ordering::SeqCst) < count {
            assert!(
                std::time::Instant::now() < deadline,
                "{count} thread(s) never parked for the transaction slot"
            );
            std::thread::yield_now();
        }
    }

    fn insert_boundary_probe(storage: &SqliteAccountStorage, value: i64) -> StorageResult<()> {
        storage
            .lock()?
            .execute("INSERT INTO boundary_probe (value) VALUES (?1)", [value])
            .storage()
            .map(drop)
    }

    fn sqlite_failure(primary: std::os::raw::c_int) -> rusqlite::Error {
        rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(primary), None)
    }

    fn trace_sqlcipher_setup(sql: &str) {
        let sql = sql.to_ascii_lowercase();
        let setup_step = if sql.contains("cipher_compatibility") {
            Some("cipher_compatibility")
        } else if sql.contains("cipher_memory_security") {
            Some("cipher_memory_security")
        } else if sql.contains("pragma key") || sql.contains("pragma \"key\"") {
            Some("key")
        } else if sql.contains("sqlite_master") {
            Some("key_probe")
        } else {
            None
        };

        if let Some(setup_step) = setup_step {
            TRACED_SQLCIPHER_SETUP.lock().unwrap().push(setup_step);
        }
    }

    fn trace_sqlcipher_setup_event(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, sql) = event {
            trace_sqlcipher_setup(sql);
        }
    }

    #[test]
    fn android_memory_lock_platform_limit_is_reported_once() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(PlatformLimitLayer {
            events: Arc::clone(&events),
        });
        let report_once = Once::new();

        tracing::subscriber::with_default(subscriber, || {
            report_sqlcipher_platform_limit_once(&report_once);
            report_sqlcipher_platform_limit_once(&report_once);
        });

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(
            events[0]
                .iter()
                .any(|field| field == "method=\"configure_cipher_memory_security\"")
        );
        assert!(events[0].iter().any(|field| field == "configured=true"));
        assert!(
            events[0]
                .iter()
                .any(|field| field == "lock_posture=\"platform_limited\"")
        );
    }

    #[test]
    fn bundled_sqlcipher_contains_android_mlock_warning_fix() {
        fn version_tuple(value: &str) -> (u64, u64, u64) {
            let numeric = value.split_ascii_whitespace().next().unwrap_or(value);
            let mut components = numeric.split('.').map(|part| {
                part.parse::<u64>()
                    .unwrap_or_else(|_| panic!("invalid runtime version {value:?}"))
            });
            (
                components.next().unwrap_or(0),
                components.next().unwrap_or(0),
                components.next().unwrap_or(0),
            )
        }

        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let sqlite_version: String = connection
            .query_row("SELECT sqlite_version()", [], |row| row.get(0))
            .unwrap();
        let sqlcipher_version: String = connection
            .query_row("PRAGMA cipher_version", [], |row| row.get(0))
            .unwrap();

        assert!(
            version_tuple(&sqlite_version) >= (3, 51, 3),
            "SQLite {sqlite_version} predates the WAL-reset corruption fix"
        );
        assert!(
            version_tuple(&sqlcipher_version) >= (4, 17, 0),
            "SQLCipher {sqlcipher_version} predates the Android mlock warning fix"
        );
    }

    #[test]
    fn sqlcipher_key_debug_redacts_secret_material() {
        for key in [
            SqlCipherKey::new("debug-visible secret").unwrap(),
            SqlCipherKey::raw([0xab; 32]),
        ] {
            assert!(!format!("{key:?}").contains(key.as_secret_str()));
        }
    }

    #[test]
    fn passphrase_rejects_raw_keys() {
        assert!(SqlCipherKey::new("").is_err());
        for hex_len in [64, 96, 160] {
            for prefix in ["x", "X"] {
                for digit in ["a", "A"] {
                    let presentation = format!("{prefix}'{}'", digit.repeat(hex_len));
                    let error = SqlCipherKey::new(&presentation).unwrap_err();
                    assert!(!format!("{error:?}").contains(&presentation));
                }
            }
        }
    }

    #[test]
    fn connection_lock_recovers_from_poisoned_guard() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store.connection.lock().unwrap();
            panic!("poison sqlite connection lock");
        }));

        let conn = store.lock().unwrap();

        assert_eq!(pragma_i64(&conn, "foreign_keys"), 1);
    }

    fn count_commits(store: &SqliteAccountStorage, counter: &Arc<AtomicU32>) {
        let counter = counter.clone();
        store.after_commit(Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
    }

    #[test]
    fn failed_savepoint_undoes_only_its_own_work_inside_a_committing_transaction() {
        use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;

        let store = SqliteAccountStorage::in_memory().unwrap();
        let mls_id = openmls::group::GroupId::from_slice(gid(1).as_slice());
        let outer_wakeup = Arc::new(AtomicU32::new(0));
        let savepoint_wakeup = Arc::new(AtomicU32::new(0));
        let mut generation_inside = None;

        store
            .with_transaction(|outer| -> StorageResult<()> {
                outer.put_group(&sample_group(gid(1), 1, 1))?;
                let failed: StorageResult<()> =
                    outer.with_savepoint(|inner| {
                        inner.put_group(&sample_group(gid(1), 2, 2))?;
                        inner.put_message(&sample_message(mid(1), gid(1), 2))?;
                        inner
                            .mls_storage()
                            .write_group_state(&mls_id, &TestGroupState(b"partial".to_vec()))
                            .map_err(|e| StorageError::Backend(e.to_string()))?;
                        count_commits(inner, &savepoint_wakeup);
                        generation_inside = inner.mls_write_generation();
                        Err(StorageError::Backend("abandon the unit".into()))
                    });
                assert!(
                    matches!(&failed, Err(StorageError::Backend(detail)) if detail == "abandon the unit"),
                    "{failed:?}"
                );
                assert_ne!(
                    outer.mls_write_generation(),
                    generation_inside,
                    "a group cached inside the abandoned unit must not be reused"
                );
                assert_eq!(outer.get_group(&gid(1))?.epoch, EpochId(1));
                count_commits(outer, &outer_wakeup);
                assert_eq!(outer_wakeup.load(Ordering::SeqCst), 0);
                outer.put_group(&sample_group(gid(2), 1, 1))
            })
            .unwrap();

        assert_eq!(store.get_group(&gid(1)).unwrap().epoch, EpochId(1));
        assert!(store.get_group(&gid(2)).is_ok());
        assert!(matches!(
            store.get_message(&mid(1)),
            Err(StorageError::NotFound)
        ));
        let partial: Option<TestGroupState> = store.mls_storage().group_state(&mls_id).unwrap();
        assert_eq!(partial, None);
        assert_eq!(outer_wakeup.load(Ordering::SeqCst), 1);
        assert_eq!(
            savepoint_wakeup.load(Ordering::SeqCst),
            0,
            "a wakeup registered by the abandoned unit must not fire"
        );
    }

    #[test]
    fn savepoint_commits_alone_and_nests() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .with_savepoint(|outer| -> StorageResult<()> {
                outer.put_group(&sample_group(gid(1), 1, 1))?;
                let inner: StorageResult<()> =
                    outer.with_savepoint(|inner| {
                        inner.put_group(&sample_group(gid(2), 1, 1))?;
                        Err(StorageError::Backend("abandon the inner unit".into()))
                    });
                assert!(matches!(&inner, Err(StorageError::Backend(detail)) if detail == "abandon the inner unit"), "{inner:?}");
                outer.with_savepoint(|inner| {
                    inner.put_group(&sample_group(gid(3), 1, 1))
                })
            })
            .unwrap();
        assert!(!store.connection.is_current_thread_transaction_owner());
        assert!(store.get_group(&gid(1)).is_ok());
        assert!(matches!(
            store.get_group(&gid(2)),
            Err(StorageError::NotFound)
        ));
        assert!(store.get_group(&gid(3)).is_ok());

        let failed: StorageResult<()> = store.with_savepoint(|storage| {
            storage.put_group(&sample_group(gid(4), 1, 1))?;
            Err(StorageError::Backend("abandon the unit".into()))
        });
        assert!(
            matches!(&failed, Err(StorageError::Backend(detail)) if detail == "abandon the unit"),
            "{failed:?}"
        );
        assert!(!store.connection.is_current_thread_transaction_owner());
        assert!(matches!(
            store.get_group(&gid(4)),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn savepoint_undoes_a_panic_the_caller_catches_before_committing() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let observed = Arc::new(AtomicU32::new(0));
        store
            .with_transaction(|outer| -> StorageResult<()> {
                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _: StorageResult<()> = outer.with_savepoint(|inner| {
                        inner.put_group(&sample_group(gid(1), 1, 1))?;
                        count_commits(inner, &observed);
                        panic!("abandon the unit by panicking");
                    });
                }));
                assert!(panic.is_err());
                outer.put_group(&sample_group(gid(2), 1, 1))
            })
            .unwrap();
        assert!(store.get_group(&gid(1)).is_err());
        assert!(store.get_group(&gid(2)).is_ok());
        assert_eq!(observed.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn abandoned_cache_write_blocks_reuse_if_rollback_fails() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Transaction {
                    operation: TransactionOperation::Rollback,
                } => Authorization::Deny,
                _ => Authorization::Allow,
            }))
            .unwrap();
        store.connection.try_cache_write(|conn| {
            conn.execute_batch("CREATE TABLE abandoned(value INTEGER)")
                .storage()?;
            Err(StorageError::Backend("abandon write".into()))
        });
        assert!(
            matches!(store.lock(), Err(StorageError::Backend(detail)) if detail.contains("cache write cleanup failed"))
        );
    }

    #[test]
    fn failed_savepoint_rollback_blocks_a_catching_caller_from_committing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("savepoint-rollback-failure.db");
        let key = SqlCipherKey::raw([0x42; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let latched = |result: &StorageResult<()>| {
            matches!(result, Err(StorageError::Backend(detail))
                if detail.starts_with("sqlite ROLLBACK TO SAVEPOINT failed"))
        };

        let committed = store.with_transaction(|outer| -> StorageResult<()> {
            let failed: StorageResult<()> = outer.with_savepoint(|inner| {
                inner.put_group(&sample_group(gid(1), 1, 1))?;
                // Releasing early makes `ROLLBACK TO` fail while the
                // transaction, and the write above, stay open.
                inner
                    .lock()?
                    .execute_batch("RELEASE mdk_savepoint")
                    .storage()?;
                Err(StorageError::Backend("abandon the unit".into()))
            });
            assert!(latched(&failed), "{failed:?}");
            Ok(())
        });

        assert!(
            latched(&committed),
            "a failed savepoint rollback must fail the enclosing commit: {committed:?}"
        );
        drop(store);
        let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert!(
            matches!(reopened.get_group(&gid(1)), Err(StorageError::NotFound)),
            "the abandoned unit's write must not persist"
        );
    }

    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct TestLeafNode(Vec<u8>);

    impl openmls_traits::storage::Entity<{ openmls_traits::storage::CURRENT_VERSION }>
        for TestLeafNode
    {
    }
    impl openmls_traits::storage::traits::LeafNode<{ openmls_traits::storage::CURRENT_VERSION }>
        for TestLeafNode
    {
    }

    /// OpenMLS writes join the caller's transaction instead of opening their
    /// own (#421): they commit with it, and roll back with it.
    #[test]
    fn openmls_writes_commit_and_roll_back_with_the_callers_transaction() {
        use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;

        let store = SqliteAccountStorage::in_memory().unwrap();
        let committed = openmls::group::GroupId::from_slice(b"transaction-list-mutation");
        store
            .with_transaction(|storage| {
                storage
                    .mls_storage()
                    .append_own_leaf_node(&committed, &TestLeafNode(b"leaf".to_vec()))
                    .map_err(|e| StorageError::Backend(e.to_string()))
            })
            .unwrap();
        let leaves: Vec<TestLeafNode> = store.mls_storage().own_leaf_nodes(&committed).unwrap();
        assert_eq!(leaves, vec![TestLeafNode(b"leaf".to_vec())]);

        let rolled_back = openmls::group::GroupId::from_slice(b"transaction-rollback");
        let result: StorageResult<()> = store.with_transaction(|storage| {
            let mls = storage.mls_storage();
            mls.write_group_state(&rolled_back, &TestGroupState(b"partial".to_vec()))
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            mls.append_own_leaf_node(&rolled_back, &TestLeafNode(b"leaf".to_vec()))
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            Err(StorageError::Backend("force rollback".to_string()))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(detail)) if detail == "force rollback"),
            "{result:?}"
        );
        let persisted: Option<TestGroupState> =
            store.mls_storage().group_state(&rolled_back).unwrap();
        assert_eq!(persisted, None);
        let leaves: Vec<TestLeafNode> = store.mls_storage().own_leaf_nodes(&rolled_back).unwrap();
        assert!(leaves.is_empty(), "{leaves:?}");
    }

    #[test]
    fn connection_lock_rechecks_transaction_owner_after_acquiring_connection() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let shared = store.connection.clone();
        let connection_guard = shared.inner.connection.lock().unwrap();
        *lock_unpoisoned(&shared.inner.transaction_owner) = Some(std::thread::current().id());
        let (lock_returned_tx, lock_returned_rx) = mpsc::channel();
        let worker_connection = shared.clone();
        let worker = std::thread::spawn(move || {
            let _guard = worker_connection.lock().unwrap();
            lock_returned_tx.send(()).unwrap();
        });

        wait_until_parked(&shared, 1);
        shared.clear_transaction_owner();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while shared.inner.transaction_waiters.load(Ordering::SeqCst) != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "worker never left the first owner gate"
            );
            std::thread::yield_now();
        }
        *lock_unpoisoned(&shared.inner.transaction_owner) = Some(std::thread::current().id());
        drop(connection_guard);
        wait_until_parked(&shared, 1);
        assert!(matches!(
            lock_returned_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        shared.clear_transaction_owner();
        lock_returned_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("connection lock should proceed after the transaction owner clears");
        worker.join().unwrap();
    }

    #[test]
    fn cloned_writer_generation() {
        use cgka_traits::storage::GroupStateCheckpointRef;
        use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;

        type Mutation = fn(&SqliteAccountStorage) -> StorageResult<()>;
        let cases: &[(&str, Mutation)] = &[
            ("write OpenMLS value", |s| {
                s.mls_storage()
                    .write_group_state(
                        &openmls::group::GroupId::from_slice(gid(1).as_slice()),
                        &TestGroupState(b"updated".to_vec()),
                    )
                    .map_err(|e| StorageError::Backend(e.to_string()))
            }),
            ("append OpenMLS list", |s| {
                s.mls_storage()
                    .append_own_leaf_node(
                        &openmls::group::GroupId::from_slice(gid(1).as_slice()),
                        &TestLeafNode(b"leaf".to_vec()),
                    )
                    .map_err(|e| StorageError::Backend(e.to_string()))
            }),
            ("delete OpenMLS value", |s| {
                s.mls_storage()
                    .delete_group_state(&openmls::group::GroupId::from_slice(gid(1).as_slice()))
                    .map_err(|e| StorageError::Backend(e.to_string()))
            }),
            ("delete key package", |s| {
                s.mls_storage().delete_stored_key_package_bundle(b"key")
            }),
            ("delete group", |s| s.delete_group(&gid(1))),
            ("create full snapshot", |s| {
                s.create_group_snapshot(&gid(1), "new-full")
            }),
            ("create group-state snapshot", |s| {
                s.create_group_state_snapshot(&gid(1), "new-state")
            }),
            ("release snapshot", |s| {
                s.release_group_snapshot(&gid(1), "full")
            }),
            ("restore full snapshot", |s| {
                s.rollback_group_to_snapshot(&gid(1), "full")
            }),
            ("restore group-state snapshot", |s| {
                s.rollback_group_state_to_snapshot(&gid(1), "state")
            }),
            ("create checkpoint", |s| {
                s.create_group_state_checkpoint(
                    &gid(1),
                    &GroupStateCheckpointRef {
                        id: "new-checkpoint".into(),
                        resulting_epoch: EpochId(1),
                    },
                )
            }),
            ("release checkpoint", |s| {
                s.release_group_state_checkpoint(&gid(1), "checkpoint")
            }),
            ("restore checkpoint", |s| {
                s.restore_group_state_checkpoint(&gid(1), "checkpoint")
            }),
        ];

        for &(name, mutate) in cases {
            let store = SqliteAccountStorage::in_memory().unwrap();
            store.put_group(&sample_group(gid(1), 1, 1)).unwrap();
            store.create_group_snapshot(&gid(1), "full").unwrap();
            store.create_group_state_snapshot(&gid(1), "state").unwrap();
            store
                .create_group_state_checkpoint(
                    &gid(1),
                    &GroupStateCheckpointRef {
                        id: "checkpoint".into(),
                        resulting_epoch: EpochId(1),
                    },
                )
                .unwrap();
            let generation = store.connection.openmls_write_generation();
            let worker = store
                .with_transaction(|owner| -> StorageResult<_> {
                    let clone = owner.clone();
                    let worker = std::thread::spawn(move || mutate(&clone));
                    wait_until_parked(&owner.connection, 1);
                    assert_eq!(
                        owner.connection.openmls_write_generation(),
                        generation,
                        "{name} must not announce a write while waiting for the transaction"
                    );
                    Ok(worker)
                })
                .unwrap();
            worker.join().unwrap().unwrap();
            assert_ne!(
                store.connection.openmls_write_generation(),
                generation,
                "{name} must invalidate a generation captured before it acquired the transaction"
            );
        }
    }

    /// A transaction another thread asks for while this one owns the slot
    /// waits for it to finish, then runs in a transaction of its own: two
    /// threads never share one, and neither fails.
    #[test]
    fn a_second_threads_transaction_waits_for_the_first_to_finish() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch("CREATE TABLE boundary_probe (value INTEGER NOT NULL)")
            .unwrap();
        let (inside_tx, inside_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let first_store = store.clone();
        let first = std::thread::spawn(move || {
            first_store.with_transaction(|storage| {
                insert_boundary_probe(storage, 1)?;
                inside_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok::<_, StorageError>(())
            })
        });
        inside_rx.recv().unwrap();

        let (entered_tx, entered_rx) = mpsc::channel();
        let second_store = store.clone();
        let second = std::thread::spawn(move || {
            second_store.with_transaction(|storage| {
                entered_tx.send(()).unwrap();
                insert_boundary_probe(storage, 2)
            })
        });
        wait_until_parked(&store.connection, 1);

        release_tx.send(()).unwrap();
        first
            .join()
            .unwrap()
            .expect("the first transaction commits");
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the second transaction runs once the first has committed");
        second
            .join()
            .unwrap()
            .expect("the second transaction commits");
        let values: Vec<i64> = store
            .lock()
            .unwrap()
            .prepare("SELECT value FROM boundary_probe ORDER BY value")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(values, [1, 2]);
    }

    #[test]
    fn delete_journal_transient_commit_contention_retries_boundary_not_closure() {
        let dir = tempfile::tempdir().unwrap();
        let (writer, reader) = writer_with_a_reading_connection(&dir);

        let closure_calls = Arc::new(AtomicU32::new(0));
        let worker_calls = closure_calls.clone();
        let worker_store = writer.clone();
        thread_local! {
            static BUSY: std::cell::OnceCell<mpsc::Sender<mpsc::Sender<()>>> = const { std::cell::OnceCell::new() };
        }
        let (busy_tx, busy_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            worker_store.with_transaction(|storage| {
                worker_calls.fetch_add(1, Ordering::SeqCst);
                insert_boundary_probe(storage, 1)?;
                BUSY.with(|signal| signal.set(busy_tx).unwrap());
                storage
                    .lock()?
                    .busy_handler(Some(|_| {
                        BUSY.with(|signal| {
                            let (resume_tx, resume_rx) = mpsc::channel();
                            if signal.get().unwrap().send(resume_tx).is_ok() {
                                let _ = resume_rx.recv_timeout(Duration::from_secs(5));
                            }
                        });
                        false
                    }))
                    .unwrap();
                Ok::<_, StorageError>(())
            })
        });

        let await_busy = || {
            busy_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("SQLite did not report a busy COMMIT")
        };
        let first = await_busy();

        let waiting_store = writer.clone();
        let (lock_acquired_tx, lock_acquired_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let guard = waiting_store.lock().unwrap();
            assert!(
                guard.is_autocommit(),
                "waiter entered the uncommitted transaction"
            );

            lock_acquired_tx.send(()).unwrap();
        });
        let assert_excluded = || {
            assert_eq!(
                *lock_unpoisoned(&writer.connection.inner.transaction_owner),
                Some(worker.thread().id())
            );
            wait_until_parked(&writer.connection, 1);
            assert!(matches!(
                lock_acquired_rx.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));
        };
        assert_excluded();
        first.send(()).unwrap();
        let retry = await_busy();
        assert_excluded();
        reader.lock().unwrap().execute_batch("COMMIT").unwrap();
        retry.send(()).unwrap();
        worker
            .join()
            .unwrap()
            .expect("COMMIT should succeed after reader contention clears");
        lock_acquired_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("connection waiter should proceed after COMMIT finishes");
        waiter.join().unwrap();

        assert_eq!(
            closure_calls.load(Ordering::SeqCst),
            1,
            "busy COMMIT retries must not rerun the transaction closure",
        );
        let persisted: i64 = writer
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM boundary_probe", [], |row| row.get(0))
            .unwrap();
        assert_eq!(persisted, 1);
    }

    #[test]
    fn delete_journal_persistent_commit_contention_returns_busy_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let (writer, reader) = writer_with_a_reading_connection(&dir);

        let mut closure_calls = 0;
        let observed = Arc::new(AtomicU32::new(0));
        let result: StorageResult<()> = writer.with_transaction(|storage| {
            closure_calls += 1;
            insert_boundary_probe(storage, 1)?;
            count_commits(storage, &observed);
            Ok(())
        });

        assert!(
            matches!(result, Err(StorageError::Busy(_))),
            "exhausted COMMIT contention must remain retryable Busy, got {result:?}",
        );
        assert!(
            result
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("sqlite transaction COMMIT"),
            "busy classification should retain transaction-boundary context",
        );
        assert_eq!(
            closure_calls, 1,
            "persistent COMMIT contention must not rerun the closure",
        );
        assert!(
            writer.lock().unwrap().is_autocommit(),
            "failed COMMIT must be rolled back before ownership is released",
        );
        assert_eq!(observed.load(Ordering::SeqCst), 0);

        reader.lock().unwrap().execute_batch("COMMIT").unwrap();
        writer
            .with_transaction(|storage| insert_boundary_probe(storage, 2))
            .expect("connection must remain usable after contended COMMIT rollback");
        let values: i64 = writer
            .lock()
            .unwrap()
            .query_row("SELECT SUM(value) FROM boundary_probe", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(values, 2, "the rolled-back value must not persist");
    }

    #[test]
    fn fatal_commit_failure_rolls_back_and_cleans_up() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(
                "CREATE TABLE deferred_parent (id INTEGER PRIMARY KEY);
                 CREATE TABLE deferred_child (
                     parent_id INTEGER NOT NULL REFERENCES deferred_parent(id) DEFERRABLE INITIALLY DEFERRED
                 );",
            )
            .storage()
            .unwrap();
        }

        let mut closure_calls = 0;
        let observed = Arc::new(AtomicU32::new(0));
        let result: StorageResult<()> = store.with_transaction(|storage| {
            closure_calls += 1;
            let conn = storage.lock()?;
            conn.execute("INSERT INTO deferred_child (parent_id) VALUES (7)", [])
                .storage()?;
            count_commits(storage, &observed);
            Ok(())
        });

        assert!(
            matches!(&result, Err(StorageError::Backend(detail))
                if detail.contains("sqlite transaction COMMIT") && detail.contains("FOREIGN KEY")),
            "deferred constraint failure must remain fatal Backend, got {result:?}",
        );
        assert_eq!(closure_calls, 1, "fatal COMMIT must not rerun the closure");
        let conn = store.lock().unwrap();
        assert!(
            conn.is_autocommit(),
            "failed COMMIT must not leave the connection inside a transaction",
        );
        let child_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM deferred_child", [], |row| row.get(0))
            .storage()
            .unwrap();
        assert_eq!(child_count, 0);
        assert_eq!(observed.load(Ordering::SeqCst), 0);
        drop(conn);
        store
            .with_transaction(|storage| {
                storage
                    .lock()?
                    .execute("INSERT INTO deferred_parent (id) VALUES (7)", [])
                    .storage()?;
                Ok::<_, StorageError>(())
            })
            .expect("connection must remain usable after fatal COMMIT rollback");
    }

    /// `retry_transaction_boundary` (and the `retry_on_busy` loop under it)
    /// retries BUSY and LOCKED in place, gives up after `BUSY_MAX_ATTEMPTS`
    /// with the last `Busy`, returns any other failure at once, and keeps
    /// the boundary in the error.
    #[test]
    fn transaction_boundaries_retry_busy_in_place_and_keep_failure_classes() {
        use rusqlite::ffi::{
            SQLITE_BUSY, SQLITE_CORRUPT, SQLITE_FULL, SQLITE_IOERR, SQLITE_LOCKED,
        };
        // `None` is the class of a boundary that succeeded.
        type Class = Option<fn(String) -> StorageError>;
        let ok: Class = None;
        let busy: Class = Some(StorageError::Busy);
        let backend: Class = Some(StorageError::Backend);
        // A disk-full or corrupt COMMIT reaches the app as such: bindings
        // show storage full, and recovery tells corruption apart.
        let capacity: Class = Some(StorageError::Capacity);
        let corruption: Class = Some(StorageError::Corruption);
        // (boundary, codes it fails with in turn, then succeeds or repeats
        // the last code forever, expected class, expected attempts)
        let rows: [(&str, &[std::os::raw::c_int], bool, Class, u32); 5] = [
            ("ROLLBACK", &[SQLITE_BUSY, SQLITE_LOCKED], true, ok, 3),
            ("ROLLBACK", &[SQLITE_LOCKED], false, busy, BUSY_MAX_ATTEMPTS),
            ("ROLLBACK", &[SQLITE_IOERR], false, backend, 1),
            ("COMMIT", &[SQLITE_FULL], false, capacity, 1),
            ("COMMIT", &[SQLITE_CORRUPT], false, corruption, 1),
        ];
        for (sql, codes, then_succeeds, class, attempts) in rows {
            let mut calls = 0;
            let result = retry_transaction_boundary(sql, || {
                calls += 1;
                match codes.get(calls - 1) {
                    None if then_succeeds => Ok(()),
                    code => Err(BoundaryOutcome::Sqlite(sqlite_failure(
                        *code.unwrap_or(codes.last().unwrap()),
                    ))),
                }
            });
            let case = format!("{sql} failing with {codes:?}: {result:?}");
            match (class, &result) {
                (None, Ok(())) => {}
                (Some(variant), Err(error)) => {
                    assert_eq!(
                        std::mem::discriminant(error),
                        std::mem::discriminant(&variant(String::new())),
                        "{case}"
                    );
                    assert!(
                        error
                            .to_string()
                            .contains(&format!("sqlite transaction {sql}")),
                        "the error keeps the boundary: {case}"
                    );
                }
                _ => panic!("{case}"),
            }
            assert_eq!(calls, attempts as usize, "{case}");
        }
    }

    /// One key kind: both kinds reach the same `apply_sqlcipher_key` call,
    /// which has no branch by key kind.
    #[test]
    fn encrypted_connection_applies_operational_defaults() {
        use_production_storage_for_test_process();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let store =
            SqliteAccountStorage::open_encrypted(&path, &SqlCipherKey::raw([0x42; 32])).unwrap();
        let conn = store.lock().unwrap();

        assert_eq!(pragma_i64(&conn, "busy_timeout"), 5_000);
        assert_eq!(pragma_i64(&conn, "foreign_keys"), 1);
        assert_eq!(pragma_i64(&conn, "secure_delete"), 1);
        assert_eq!(pragma_i64(&conn, "temp_store"), 2);
        assert_eq!(pragma_i64(&conn, "trusted_schema"), 0);
        assert_eq!(pragma_i64(&conn, "synchronous"), 2);
        assert_eq!(pragma_string(&conn, "journal_mode"), "wal");
        assert_eq!(pragma_i64(&conn, "wal_autocheckpoint"), 1_000);
        assert_eq!(pragma_i64(&conn, "journal_size_limit"), 4 * 1024 * 1024);
        assert_eq!(pragma_string(&conn, "cipher_use_hmac"), "1");
        assert_eq!(pragma_string(&conn, "kdf_iter"), "256000");
        assert_eq!(pragma_string(&conn, "cipher_page_size"), "4096");
    }

    /// The load-bearing assertion for the iOS `0xdead10cc` fix: after `close`,
    /// the WAL sidecars are gone and a *fresh* connection can take an exclusive
    /// lock on the database. SQLite only unlinks `-wal`/`-shm` when the last
    /// connection to a database closes, and `locking_mode = EXCLUSIVE` only
    /// takes hold if nothing else holds a lock — together these are the same
    /// property iOS checks when it decides whether to kill a suspended process.
    #[test]
    fn close_releases_wal_locks_and_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw([0x43; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE close_probe (id INTEGER); INSERT INTO close_probe VALUES (1);",
            )
            .unwrap();

        let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
        let shm = std::path::PathBuf::from(format!("{}-shm", path.display()));
        assert!(
            wal.exists() && shm.exists(),
            "WAL sidecars should exist while open"
        );

        // A clone the host cannot reach — exactly the situation that makes
        // dropping handles useless — must not keep the database locked.
        let surviving_clone = store.clone();
        store.close().expect("close should succeed");

        assert!(
            !wal.exists(),
            "-wal must be gone once the last connection closes"
        );
        assert!(
            !shm.exists(),
            "-shm must be gone once the last connection closes"
        );

        let reopened = rusqlite::Connection::open(&path).unwrap();
        apply_sqlcipher_key(
            &reopened,
            &key,
            SqliteStorageOptions::default().cipher_compatibility,
        )
        .unwrap();
        reopened
            .pragma_update(None, "locking_mode", "EXCLUSIVE")
            .unwrap();
        reopened
            .execute_batch("INSERT INTO close_probe VALUES (2);")
            .expect("an exclusive writer must be able to take the database");
        let rows: i64 = reopened
            .query_row("SELECT count(*) FROM close_probe", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            rows, 2,
            "the pre-close write must have been durably committed"
        );

        // The surviving clone is inert, not dangerous.
        assert!(surviving_clone.is_closed());
        assert!(matches!(
            surviving_clone.lock().err(),
            Some(StorageError::Closed(_))
        ));
    }

    /// A closer reaches a connection its owner never held a handle to, and
    /// closes it the same way the handle would.
    #[test]
    fn closer_closes_every_live_handle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw([0x44; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch("CREATE TABLE closer_probe (id INTEGER);")
            .unwrap();
        let closer = store.closer();
        let clone = store.clone();

        assert!(!closer.is_released());
        closer
            .close()
            .expect("closer should close the live connection");
        assert!(closer.is_released());

        assert!(store.is_closed() && clone.is_closed());
        assert!(matches!(clone.lock().err(), Some(StorageError::Closed(_))));
        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
            assert!(!sidecar.exists(), "{suffix} must be gone after close");
        }
        closer.close().expect("closing again is a no-op");
    }

    /// The closer must not be what keeps a connection, and its locks, alive.
    #[test]
    fn closer_does_not_keep_dropped_handles_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw([0x45; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch("CREATE TABLE closer_probe (id INTEGER);")
            .unwrap();
        let account_closer = store.closer();
        let shared = crate::SqliteSharedStorage::open(dir.path().join("shared.sqlite")).unwrap();
        let shared_closer = shared.closer();

        drop(store);
        drop(shared);

        assert!(account_closer.is_released() && shared_closer.is_released());
        account_closer.close().expect("nothing left to close");
        shared_closer.close().expect("nothing left to close");
        let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
        assert!(
            !wal.exists(),
            "dropping the last handle closes the database"
        );
    }

    /// Regression for mdk#5311: closing one connection (`close_storage`) while
    /// another connection to the same WAL database drops on a second thread
    /// (an idle worker exiting on `begin_shutdown`) must not race
    /// `sqlite3WalClose`'s non-blocking `SQLITE_LOCK_EXCLUSIVE` attempt on the
    /// database file and leave `-wal`/`-shm` behind after every connection has
    /// closed.
    #[test]
    fn concurrent_close_and_drop_of_wal_connections_unlinks_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("concurrent-close.sqlite");
        let key = SqlCipherKey::raw([0x46; 32]);
        let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
        let shm = std::path::PathBuf::from(format!("{}-shm", path.display()));

        let seed = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        seed.lock()
            .unwrap()
            .execute_batch("CREATE TABLE concurrent_close_probe (id INTEGER);")
            .unwrap();
        seed.close().unwrap();

        for iteration in 0..40_i64 {
            let app_conn = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
            app_conn
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO concurrent_close_probe VALUES (?1)",
                    [iteration],
                )
                .unwrap();
            let engine_conn = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
            let count: i64 = engine_conn
                .lock()
                .unwrap()
                .query_row("SELECT count(*) FROM concurrent_close_probe", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, iteration + 1);
            assert!(wal.exists() && shm.exists());

            // Cover all four pairings: drop/drop, close/close, close/drop, drop/close.
            let close_app = matches!(iteration % 4, 1 | 2);
            let close_engine = matches!(iteration % 4, 1 | 3);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let worker_barrier = Arc::clone(&barrier);
            let worker = std::thread::spawn(move || {
                worker_barrier.wait();
                if close_engine {
                    engine_conn.close().expect("explicit close must succeed");
                } else {
                    drop(engine_conn);
                }
            });
            barrier.wait();
            if close_app {
                app_conn.close().expect("explicit close must succeed");
            } else {
                drop(app_conn);
            }
            worker.join().unwrap();

            assert!(
                !wal.exists(),
                "iteration {iteration}: -wal outlived concurrent close and drop"
            );
            assert!(
                !shm.exists(),
                "iteration {iteration}: -shm outlived concurrent close and drop"
            );
        }
    }

    /// Regression: closing connection A while connection B holds an uncommitted
    /// write transaction and is then dropped must not serialize B's rollback
    /// behind A's `wal_checkpoint(TRUNCATE)` busy timeout.
    #[test]
    fn close_while_peer_drops_uncommitted_write_transaction_is_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("close-uncommitted-peer.sqlite");
        let key = SqlCipherKey::raw([0x47; 32]);
        let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
        let shm = std::path::PathBuf::from(format!("{}-shm", path.display()));

        let conn_a = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        conn_a
            .lock()
            .unwrap()
            .execute_batch("CREATE TABLE close_busy_probe (id INTEGER);")
            .unwrap();
        let conn_b = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        // Hold a WAL write lock on `conn_b` with an open transaction while
        // dropping its `ConnectionGuard`, matching a worker interrupted mid-tx.
        conn_b
            .lock()
            .unwrap()
            .execute_batch("BEGIN IMMEDIATE; INSERT INTO close_busy_probe VALUES (1);")
            .unwrap();

        thread_local! {
            static CHECKPOINT_BUSY: std::cell::OnceCell<mpsc::Sender<mpsc::Sender<()>>> =
                const { std::cell::OnceCell::new() };
        }
        let (entered_checkpoint_tx, entered_checkpoint_rx) = mpsc::channel();
        let closer = std::thread::spawn(move || {
            CHECKPOINT_BUSY.with(|slot| slot.set(entered_checkpoint_tx).unwrap());
            conn_a
                .lock()
                .unwrap()
                .busy_handler(Some(|retries| {
                    if retries > 0 {
                        return false;
                    }
                    CHECKPOINT_BUSY.with(|slot| {
                        let (resume_tx, resume_rx) = mpsc::channel();
                        if slot.get().is_some_and(|tx| tx.send(resume_tx).is_ok()) {
                            return resume_rx.recv_timeout(Duration::from_secs(5)).is_ok();
                        }
                        false
                    })
                }))
                .unwrap();
            conn_a.close()
        });

        let resume_checkpoint_tx = entered_checkpoint_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("conn_a's closing checkpoint must hit conn_b's write lock");
        let drop_started = std::time::Instant::now();
        // Dropping `conn_b` must complete while `conn_a` is parked inside its
        // closing checkpoint without waiting on `close_lock`.
        drop(conn_b);
        let _ = resume_checkpoint_tx.send(());
        closer
            .join()
            .unwrap()
            .expect("conn_a close must succeed after conn_b drops");
        let elapsed = drop_started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "dropping peer with open write transaction waited on closing checkpoint ({elapsed:?})"
        );
        assert!(!wal.exists(), "-wal should be unlinked after both close");
        assert!(!shm.exists(), "-shm should be unlinked after both close");
    }

    #[test]
    fn close_is_idempotent_and_leaves_every_handle_reporting_closed() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        assert!(!store.is_closed());

        store.close().expect("first close should succeed");
        store.close().expect("second close should be a no-op");
        assert!(store.is_closed());

        assert!(matches!(store.lock().err(), Some(StorageError::Closed(_))));
        // The OpenMLS adapter shares the same connection and must report the
        // same terminal state rather than panicking on a missing connection.
        assert!(matches!(
            store
                .openmls
                .stored_key_package_bundles::<openmls::prelude::KeyPackageBundle>()
                .err(),
            Some(StorageError::Closed(_))
        ));
        assert!(matches!(
            store.openmls.has_stored_key_package_bundles().err(),
            Some(StorageError::Closed(_))
        ));
        // And a real storage operation, not just the raw lock.
        assert!(matches!(
            cgka_traits::storage::GroupStorage::list_groups(&store).err(),
            Some(StorageError::Closed(_))
        ));
    }

    /// Once closing starts, later callers must fail without queueing for the
    /// connection mutex. Otherwise a stream of racing operations can repeatedly
    /// get ahead of the closer and defeat the host's suspension deadline.
    #[test]
    fn close_rejects_new_admissions_while_waiting_for_the_active_operation() {
        let connection = Arc::new(CloseableConnection::new(
            rusqlite::Connection::open_in_memory().unwrap(),
            "admission test connection is closed",
        ));
        let active_operation = connection.lock().unwrap();

        let closing_connection = Arc::clone(&connection);
        let (closed_tx, closed_rx) = mpsc::channel();
        let closer = std::thread::spawn(move || {
            let result = closing_connection.close();
            closed_tx.send(()).unwrap();
            result
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while !connection.is_closed() && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(
            connection.is_closed(),
            "the closer must publish terminal admission before waiting for slot",
        );

        let waiting_connection = Arc::clone(&connection);
        let (admission_tx, admission_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            admission_tx
                .send(waiting_connection.lock().map(|_| ()))
                .unwrap();
        });
        assert!(matches!(
            admission_rx
                .recv_timeout(Duration::from_millis(250))
                .expect("new admission must be rejected without waiting for slot"),
            Err(StorageError::Closed(_)),
        ));
        assert!(
            closed_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "close must still wait for the operation that was active before it began",
        );

        drop(active_operation);
        closer.join().unwrap().unwrap();
        waiter.join().unwrap();
    }

    /// A transaction that is open when the store closes must report the close,
    /// not latch the connection "unusable" with a rollback-failed message. The
    /// rollback it wanted did happen — SQLite performs it as part of closing.
    #[test]
    fn transaction_open_at_close_reports_closed_without_latching_unusable() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let closed_during_callback = store.connection.clone();

        let result: Result<(), StorageError> = store.connection.with_transaction(|| {
            closed_during_callback.close().unwrap();
            Ok(())
        });

        assert!(
            matches!(result, Err(StorageError::Closed(_))),
            "COMMIT against a closed connection must report Closed, got {result:?}",
        );
        assert!(
            store.connection.transaction_unusable_error().is_none(),
            "closing must not latch the transaction-unusable flag",
        );

        // An error path through the same window rolls back and still reports
        // the close rather than a doubled rollback failure.
        let store = SqliteAccountStorage::in_memory().unwrap();
        let closed_during_callback = store.connection.clone();
        let result: Result<(), StorageError> = store.connection.with_transaction(|| {
            closed_during_callback.close().unwrap();
            Err(StorageError::Backend("callback failed".into()))
        });
        assert!(
            matches!(result, Err(StorageError::Backend(detail)) if detail == "callback failed"),
            "the callback's own error must survive the closed rollback",
        );
        assert!(store.connection.transaction_unusable_error().is_none());

        // A savepoint open at the close reports the close too, whether its
        // body failed or succeeded, and latches nothing: its `ROLLBACK TO`
        // (and, on success, its `RELEASE`) found the connection closed.
        for body_fails in [true, false] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let closed_during_unit = store.connection.clone();
            let result: StorageResult<()> = store.connection.with_savepoint(|| {
                closed_during_unit.close().unwrap();
                if body_fails {
                    Err(StorageError::Backend("unit failed".into()))
                } else {
                    Ok(())
                }
            });
            assert!(
                matches!(result, Err(StorageError::Closed(_))),
                "body fails: {body_fails}: {result:?}"
            );
            assert!(
                store.connection.transaction_unusable_error().is_none(),
                "body fails: {body_fails}"
            );
        }
    }

    /// SQLite rolls a transaction back by itself after some failures: a
    /// trigger's `RAISE(ROLLBACK)`, `SQLITE_FULL` (or an I/O error) in a
    /// statement with no statement journal, and a COMMIT that fails for any
    /// reason but busy, a full disk among them. The boundary's own `ROLLBACK`
    /// (or a savepoint's `ROLLBACK TO`) then finds no transaction. The work is
    /// already undone, so that is no fault: the caller gets the failure's own
    /// error and class, and the connection stays usable instead of latching
    /// until the account reopens. Until the outermost boundary, the rest of
    /// the transaction is refused: its writes would commit one by one.
    #[test]
    fn a_transaction_sqlite_rolled_back_itself_keeps_its_error_and_the_connection() {
        fn write(storage: &SqliteAccountStorage, sql: &str) -> StorageResult<()> {
            storage.lock()?.execute_batch(sql).storage()
        }
        fn veto(storage: &SqliteAccountStorage) {
            let vetoed = write(storage, "INSERT INTO auto_rollback_veto VALUES(1)");
            assert!(
                matches!(&vetoed, Err(StorageError::Backend(detail)) if detail.contains("vetoed")),
                "{vetoed:?}"
            );
        }
        fn fill_disk(storage: &SqliteAccountStorage) -> StorageResult<()> {
            write(storage, "PRAGMA max_page_count = 1")?;
            write(
                storage,
                "INSERT INTO auto_rollback VALUES(zeroblob(1048576))",
            )
        }
        type Outcome = std::thread::Result<StorageResult<()>>;
        fn commit_failed(outcome: &Outcome) -> bool {
            matches!(outcome, Ok(Err(StorageError::Backend(detail))) if detail.starts_with("sqlite transaction COMMIT:"))
        }
        // (case, a callback that runs after a write that must not persist,
        // the outcome expected)
        type Case = (
            &'static str,
            fn(&SqliteAccountStorage) -> StorageResult<()>,
            fn(&Outcome) -> bool,
        );
        let cases: [Case; 7] = [
            (
                "a trigger's RAISE(ROLLBACK), then the callback's own error",
                |s| {
                    veto(s);
                    Err(StorageError::Serialization("callback failed".into()))
                },
                |outcome| matches!(outcome, Ok(Err(StorageError::Serialization(detail))) if detail == "callback failed"),
            ),
            (
                "a trigger's RAISE(ROLLBACK), then a panic",
                |s| {
                    veto(s);
                    panic!("callback panicked")
                },
                |outcome| matches!(outcome, Err(payload) if payload.downcast_ref::<&str>() == Some(&"callback panicked")),
            ),
            (
                "SQLITE_FULL in a statement, propagated",
                fill_disk,
                |outcome| matches!(outcome, Ok(Err(StorageError::Capacity(_)))),
            ),
            (
                "SQLITE_FULL in a savepoint, propagated",
                |s| s.connection.with_savepoint(|| fill_disk(s)),
                |outcome| matches!(outcome, Ok(Err(StorageError::Capacity(_)))),
            ),
            (
                "SQLITE_FULL in a savepoint the caller gets past",
                |s| {
                    let unit = s.connection.with_savepoint(|| fill_disk(s));
                    assert!(matches!(unit, Err(StorageError::Capacity(_))), "{unit:?}");
                    // Outside a transaction a write commits at once, and a
                    // savepoint begins a transaction of its own.
                    for refused in [
                        write(s, "INSERT INTO auto_rollback VALUES('torn')"),
                        s.connection.with_savepoint(|| {
                            write(s, "INSERT INTO auto_rollback VALUES('torn')")
                        }),
                    ] {
                        assert!(
                            matches!(&refused, Err(StorageError::Backend(detail)) if detail.starts_with("sqlite rolled the transaction back")),
                            "{refused:?}"
                        );
                    }
                    Ok(())
                },
                commit_failed,
            ),
            (
                // SQLite rolls a read back after an I/O error or out of memory.
                "a read snapshot SQLite rolls back mid-read",
                |s| s.with_read_snapshot(|read| read.lock()?.execute_batch("ROLLBACK").storage()),
                commit_failed,
            ),
            (
                "a COMMIT SQLite rolls back, as it does a disk-full one",
                |s| s.lock()?.commit_hook(Some(|| true)).storage(),
                commit_failed,
            ),
        ];
        for (case, callback, expected) in cases {
            let store = SqliteAccountStorage::in_memory().unwrap();
            write(
                &store,
                "CREATE TABLE auto_rollback(value BLOB);
                 CREATE TABLE auto_rollback_veto(value INTEGER);
                 CREATE TEMP TRIGGER auto_rollback_veto BEFORE INSERT ON auto_rollback_veto
                 BEGIN SELECT RAISE(ROLLBACK, 'vetoed'); END;",
            )
            .unwrap();
            let observed = Arc::new(AtomicU32::new(0));
            let outcome: Outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                store.with_transaction(|s| {
                    write(s, "INSERT INTO auto_rollback VALUES('lost')")?;
                    let observed = observed.clone();
                    s.after_commit(Box::new(move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                    }));
                    callback(s)
                })
            }));
            assert!(expected(&outcome), "{case}: {outcome:?}");
            assert_eq!(observed.load(Ordering::SeqCst), 0, "{case}");
            let latched = store.connection.transaction_unusable_error();
            assert!(
                latched.is_none(),
                "{case}: a rollback SQLite already made must not latch the connection: {latched:?}"
            );
            let mut conn = store.lock().unwrap();
            conn.commit_hook(None::<fn() -> bool>).unwrap();
            conn.execute_batch("PRAGMA max_page_count = 1073741824")
                .unwrap();
            assert!(conn.is_autocommit(), "{case}");
            drop(conn);
            store
                .with_transaction(|s| {
                    write(s, "INSERT INTO auto_rollback VALUES('next')")?;
                    let observed = observed.clone();
                    s.after_commit(Box::new(move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                    }));
                    Ok::<_, StorageError>(())
                })
                .unwrap_or_else(|error| {
                    panic!("{case}: the next transaction must commit: {error}")
                });
            let rows: Vec<String> = store
                .lock()
                .unwrap()
                .prepare("SELECT CAST(value AS TEXT) FROM auto_rollback")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(rows, ["next"], "{case}");
            assert_eq!(observed.load(Ordering::SeqCst), 1, "{case}");
        }
    }

    /// Closing while another thread is parked waiting for the transaction slot
    /// must wake it with an error rather than leave it blocked forever.
    #[test]
    fn close_wakes_threads_waiting_for_the_transaction_slot() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let shared = store.connection.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let holder_connection = shared.clone();
        let holder = std::thread::spawn(move || {
            holder_connection.with_transaction(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok::<_, StorageError>(())
            })
        });
        entered_rx.recv().unwrap();

        let waiter_connection = shared.clone();
        let (woken_tx, woken_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let _ = woken_tx.send(waiter_connection.lock().map(|_| ()));
        });
        let transaction_connection = shared.clone();
        let (transaction_woken_tx, transaction_woken_rx) = mpsc::channel();
        let transaction_waiter = std::thread::spawn(move || {
            let _ = transaction_woken_tx
                .send(transaction_connection.with_transaction(|| Ok::<_, StorageError>(())));
        });

        wait_until_parked(&shared, 2);
        shared.close().unwrap();

        // The holder still holds the slot: only the close can wake a waiter.
        let woken = woken_rx.recv_timeout(Duration::from_secs(5));
        let transaction_woken = transaction_woken_rx.recv_timeout(Duration::from_secs(5));
        release_tx.send(()).unwrap();
        assert!(
            matches!(woken, Ok(Err(StorageError::Closed(_)))),
            "a parked waiter must be woken with Closed before the holder finishes: {woken:?}",
        );
        assert!(
            matches!(transaction_woken, Ok(Err(StorageError::Closed(_)))),
            "a parked transaction must be woken with Closed before the holder finishes: \
             {transaction_woken:?}",
        );
        waiter.join().unwrap();
        transaction_waiter.join().unwrap();
        let _ = holder.join().unwrap();
    }

    /// Closing under a live writer is the case that matters most: a host
    /// suspending in a hurry will not always have quiesced cleanly. The close
    /// must not wait for an open transaction to finish, and every transaction
    /// must be all-or-nothing across the cut: a half-applied multi-table write
    /// would be worse than the crash this whole change exists to avoid. The
    /// close lands between the two inserts of an open transaction.
    #[test]
    fn close_under_a_live_writer_is_prompt_and_leaves_no_torn_transaction() {
        fn write_pair(
            store: &SqliteAccountStorage,
            id: i64,
            between: impl FnOnce(),
        ) -> StorageResult<()> {
            store.connection.with_transaction(|| {
                store
                    .lock()?
                    .execute("INSERT INTO torn_left VALUES (?1)", [id])
                    .storage()?;
                between();
                store
                    .lock()?
                    .execute("INSERT INTO torn_right VALUES (?1)", [id])
                    .storage()?;
                Ok(())
            })
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw([0x46; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE torn_left (id INTEGER); CREATE TABLE torn_right (id INTEGER);",
            )
            .unwrap();
        write_pair(&store, 1, || {}).unwrap();

        let writer_store = store.clone();
        let (half_written_tx, half_written_rx) = mpsc::channel();
        let (closed_tx, closed_rx) = mpsc::channel::<()>();
        let writer = std::thread::spawn(move || {
            write_pair(&writer_store, 2, || {
                half_written_tx.send(()).unwrap();
                closed_rx.recv().unwrap();
            })
        });
        half_written_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the writer opens its second pair");

        // The writer waits for the close, so a close that waited for its
        // transaction would never return.
        let closer_store = store.clone();
        let (close_result_tx, close_result_rx) = mpsc::channel();
        let closer = std::thread::spawn(move || {
            let _ = close_result_tx.send(closer_store.close());
        });
        close_result_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("close must not wait for the open transaction")
            .unwrap();
        closer.join().unwrap();
        closed_tx.send(()).unwrap();
        let interrupted = writer.join().unwrap();
        assert!(
            matches!(interrupted, Err(StorageError::Closed(_))),
            "the writer stops only on the close: {interrupted:?}"
        );

        let reopened = rusqlite::Connection::open(&path).unwrap();
        apply_sqlcipher_key(
            &reopened,
            &key,
            SqliteStorageOptions::default().cipher_compatibility,
        )
        .unwrap();
        let ids = |table: &str| -> Vec<i64> {
            reopened
                .prepare(&format!("SELECT id FROM {table} ORDER BY id"))
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(
            ids("torn_left"),
            [1],
            "the committed pair survives, and the open pair's first insert is rolled back"
        );
        assert_eq!(ids("torn_right"), [1]);
    }

    #[test]
    #[cfg(unix)]
    #[expect(
        clippy::disallowed_methods,
        reason = "simulates database files a build created at the umask before fs-private"
    )]
    fn pre_existing_db_and_sidecar_modes_are_tightened_on_open() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw([0x47; 32]);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        // A WAL write, so SQLite creates the -wal/-shm sidecars itself.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE mode_probe (id INTEGER); INSERT INTO mode_probe VALUES (1);",
            )
            .unwrap();
        assert_eq!(mode(&path), 0o600);
        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
            assert!(sidecar.exists(), "expected {suffix} sidecar to exist");
            assert_eq!(mode(&sidecar), 0o600, "sidecar {suffix} should be 0600");
        }
        drop(store);
        let wal = std::path::PathBuf::from(format!("{}-wal", path.display()));
        // Simulate files left behind by builds that created them at the umask.
        for p in [&path, &wal] {
            if !p.exists() {
                std::fs::write(p, b"").unwrap();
            }
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Assert while the store is open: the -wal sidecar is checkpointed
        // away on clean close.
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&wal), 0o600);
        drop(store);
    }

    #[cfg(unix)]
    const TAKEOVER_PROBE_PATH: &str = "MDK_STORAGE_TEST_TAKEOVER_PROBE_PATH";
    #[cfg(unix)]
    const TAKEOVER_PROBE_EXPECT_FREE: &str = "MDK_STORAGE_TEST_TAKEOVER_EXPECT_FREE";
    #[cfg(unix)]
    const TAKEOVER_PROBE_KEY: [u8; 32] = [0x5a; 32];

    /// Child half of [`reopening_a_live_database_keeps_its_posix_locks`] and
    /// [`read_only_companion_releases_locks_and_truncates_wal_on_close`]: try
    /// to take the database exclusively and write.
    #[test]
    #[cfg(unix)]
    fn exclusive_takeover_probe_child() {
        let Some(path) = std::env::var_os(TAKEOVER_PROBE_PATH) else {
            return;
        };
        let expect_free = std::env::var_os(TAKEOVER_PROBE_EXPECT_FREE).is_some();
        let key = SqlCipherKey::raw(TAKEOVER_PROBE_KEY);
        let connection = rusqlite::Connection::open(path).unwrap();
        configure_and_key_sqlcipher(&connection, &key, &SqliteStorageOptions::default(), None)
            .unwrap();
        connection.busy_timeout(Duration::ZERO).unwrap();
        connection
            .pragma_update(None, "locking_mode", "EXCLUSIVE")
            .unwrap();
        let result =
            connection.execute_batch("CREATE TABLE IF NOT EXISTS takeover_probe (id INTEGER)");
        if expect_free {
            result.expect("a closed database must allow an exclusive writer immediately");
        } else {
            let error = result.expect_err(
                "a database another process holds open must refuse an exclusive writer",
            );
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy),
                "{error}"
            );
        }
    }

    #[cfg(unix)]
    fn run_exclusive_takeover_probe(path: &Path, expect_free: bool, stage: &str) {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "base::connection::tests::exclusive_takeover_probe_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(TAKEOVER_PROBE_PATH, path);
        if expect_free {
            command.env(TAKEOVER_PROBE_EXPECT_FREE, "1");
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stage}:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("1 passed"), "{stage}: the probe must run");
    }

    #[cfg(unix)]
    fn assert_exclusive_takeover_refused(path: &Path, stage: &str) {
        run_exclusive_takeover_probe(path, false, stage);
    }

    #[cfg(unix)]
    fn assert_exclusive_takeover_allowed(path: &Path, stage: &str) {
        run_exclusive_takeover_probe(path, true, stage);
    }

    #[test]
    #[cfg(unix)]
    fn read_only_companion_releases_locks_and_truncates_wal_on_close() {
        static CHECKPOINT_RO_STATE: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        static CHECKED_INNER: Mutex<Option<std::sync::Weak<SharedConnectionInner>>> =
            Mutex::new(None);
        fn trace_rw_checkpoint(event: rusqlite::trace::TraceEvent<'_>) {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
                && sql.contains("wal_checkpoint")
                && let Some(inner) = CHECKED_INNER
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(std::sync::Weak::upgrade)
            {
                let ro_released = inner
                    .read_only
                    .as_ref()
                    .is_some_and(|ro| ro.connection.released.is_marked());
                CHECKPOINT_RO_STATE.store(if ro_released { 1 } else { 2 }, Ordering::Release);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot-ro-close.sqlite");
        let key = SqlCipherKey::raw(TAKEOVER_PROBE_KEY);
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert!(store.connection.has_read_only_companion());
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE ro_close_probe (id INTEGER); INSERT INTO ro_close_probe VALUES (1);",
            )
            .unwrap();
        let count: i64 = store
            .connection
            .with_read_only(|conn| {
                conn.query_row("SELECT count(*) FROM ro_close_probe", [], |r| r.get(0))
                    .storage()
            })
            .unwrap();
        assert_eq!(count, 1);
        assert_exclusive_takeover_refused(&path, "while RW and RO WAL connections are open");

        CHECKPOINT_RO_STATE.store(0, Ordering::Release);
        *CHECKED_INNER.lock().unwrap() = Some(Arc::downgrade(&store.connection.inner));
        store
            .lock()
            .unwrap()
            .trace_v2(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                Some(trace_rw_checkpoint),
            )
            .unwrap();

        let close_result = store.close();
        let _ = CHECKED_INNER.lock().unwrap().take();
        close_result.unwrap();
        assert_eq!(
            CHECKPOINT_RO_STATE.load(Ordering::Acquire),
            1,
            "read-only companion must already be closed when RW runs its closing wal_checkpoint(TRUNCATE)"
        );
        let wal_len = std::fs::metadata(format!("{}-wal", path.display()))
            .map(|m| m.len())
            .unwrap_or(0);
        assert_eq!(
            wal_len, 0,
            "closing RO first must allow closing RW checkpoint to truncate WAL"
        );
        assert_exclusive_takeover_allowed(&path, "after store.close() released both connections");
    }

    /// On POSIX, closing any descriptor on a file drops every `fcntl` lock this
    /// process holds on it, and SQLite never notices. Opening a database that
    /// already has a live connection must therefore not open and close the
    /// database or its sidecars outside SQLite, or another process (the iOS
    /// Notification Service Extension) could take the database exclusively,
    /// checkpoint the WAL or reinitialise `-shm` under the live connection.
    #[test]
    #[cfg(unix)]
    fn reopening_a_live_database_keeps_its_posix_locks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw(TAKEOVER_PROBE_KEY);
        let live = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        // A WAL write so the -wal/-shm sidecars exist and the next open's file
        // preparation reaches them too.
        live.lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE lock_probe (id INTEGER); INSERT INTO lock_probe VALUES (1);",
            )
            .unwrap();
        assert_exclusive_takeover_refused(&path, "one live connection");

        let second = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert_exclusive_takeover_refused(&path, "after a second open of the same database");

        drop(second);
        let rows: i64 = live
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM lock_probe", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
        assert_exclusive_takeover_refused(&path, "after the second connection closed");
        for suffix in ["-wal", "-shm"] {
            let sidecar = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
            assert!(
                sidecar.exists(),
                "{suffix} must survive while a connection is open"
            );
        }
    }

    /// Asserts the traced setup enables `cipher_memory_security` before
    /// `PRAGMA key`, then pins `cipher_compatibility` after `PRAGMA key` and
    /// before the `sqlite_master` probe (SQLCipher ignores per-connection
    /// `cipher_compatibility` before `PRAGMA key` initializes the codec context).
    fn assert_cipher_pragma_order() {
        let statements = TRACED_SQLCIPHER_SETUP.lock().unwrap().clone();
        let position = |step: &str| {
            statements
                .iter()
                .position(|statement| *statement == step)
                .unwrap_or_else(|| panic!("{step} was not traced: {statements:?}"))
        };
        let order = [
            "cipher_memory_security",
            "key",
            "cipher_compatibility",
            "key_probe",
        ]
        .map(position);
        assert!(
            order.is_sorted(),
            "cipher_memory_security must precede key, and cipher_compatibility must follow key before key_probe: {statements:?}"
        );
    }

    fn traced_connection(dir: &tempfile::TempDir, name: &str) -> rusqlite::Connection {
        let mut connection = rusqlite::Connection::open(dir.path().join(name)).unwrap();
        connection
            .trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(trace_sqlcipher_setup_event),
            )
            .unwrap();
        connection
    }

    fn traced_account(dir: &tempfile::TempDir, key: &SqlCipherKey) -> SqliteAccountStorage {
        SqliteAccountStorage::from_unkeyed_encrypted_connection_with_options(
            traced_connection(dir, "marmot.sqlite"),
            key,
            SqliteStorageOptions::default(),
        )
        .unwrap()
    }

    fn traced_hardened(dir: &tempfile::TempDir, key: &SqlCipherKey) -> rusqlite::Connection {
        let connection = traced_connection(dir, "hardened.sqlite");
        open_hardened_sqlcipher(&connection, key, SqlCipherHardening::live_cache()).unwrap();
        connection
    }

    /// One key kind for this and the next test: both kinds reach the same
    /// `apply_sqlcipher_key` call, which has no branch by key kind.
    #[test]
    fn encrypted_connection_orders_cipher_pragmas_around_keying() {
        use_production_storage_for_test_process();
        let _guard = TRACE_TEST_LOCK.lock().unwrap();
        TRACED_SQLCIPHER_SETUP.lock().unwrap().clear();
        let dir = tempfile::tempdir().unwrap();

        let _store = traced_account(&dir, &SqlCipherKey::raw([0x42; 32]));

        assert_cipher_pragma_order();
    }

    #[test]
    fn public_hardened_open_orders_cipher_pragmas_around_keying() {
        use_production_storage_for_test_process();
        let _guard = TRACE_TEST_LOCK.lock().unwrap();
        TRACED_SQLCIPHER_SETUP.lock().unwrap().clear();
        let dir = tempfile::tempdir().unwrap();
        let _connection = traced_hardened(&dir, &SqlCipherKey::raw([0x42; 32]));

        assert_cipher_pragma_order();
    }

    /// Regression for #3798: `PRAGMA cipher_compatibility = 3` only takes
    /// effect when issued after `PRAGMA key` and before the first page read.
    #[test]
    fn cipher_compatibility_3_applies_sqlcipher_v3_kdf_parameters() {
        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x33; 32]);

        let account_options = SqliteStorageOptions {
            cipher_compatibility: 3,
            ..SqliteStorageOptions::default()
        };
        let store = SqliteAccountStorage::open_encrypted_with_options(
            dir.path().join("v3-account.sqlite"),
            &key,
            account_options,
        )
        .unwrap();
        {
            let conn = store.lock().unwrap();
            assert_eq!(pragma_string(&conn, "kdf_iter"), "64000");
            assert_eq!(pragma_string(&conn, "cipher_page_size"), "1024");
        }

        let hardened_conn =
            rusqlite::Connection::open(dir.path().join("v3-hardened.sqlite")).unwrap();
        let hardening = SqlCipherHardening {
            cipher_compatibility: 3,
            ..SqlCipherHardening::live_cache()
        };
        open_hardened_sqlcipher(&hardened_conn, &key, hardening).unwrap();
        assert_eq!(pragma_string(&hardened_conn, "kdf_iter"), "64000");
        assert_eq!(pragma_string(&hardened_conn, "cipher_page_size"), "1024");
    }

    /// Regression for #3798 upgrade compatibility:
    /// - Populated files created under the legacy pre-key pragma sequence with
    ///   default `cipher_compatibility = 4` reopen cleanly with no migration.
    /// - Files created under the legacy pre-key pragma sequence with
    ///   `cipher_compatibility = 3` were written as SQLCipher v4 on disk;
    ///   enforcing `cipher_compatibility = 3` fails closed (no silent fallback),
    ///   and reopening with `cipher_compatibility = 4` recovers the data.
    #[test]
    fn legacy_pre_key_pragma_databases_reopen_for_default_v4_and_fail_closed_for_v3() {
        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x34; 32]);
        let open_legacy = |path: &Path, legacy_compat: i64| {
            let conn = rusqlite::Connection::open(path).unwrap();
            // Old buggy order: `cipher_compatibility` ran before `PRAGMA key`
            // and was silently ignored by SQLCipher, writing a v4 file.
            conn.pragma_update(None, "cipher_compatibility", legacy_compat)
                .unwrap();
            conn.pragma_update(None, "cipher_memory_security", "ON")
                .unwrap();
            conn.pragma_update(None, "key", key.as_secret_str())
                .unwrap();
            let _: i64 = conn
                .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
                .unwrap();
            conn
        };
        let create_with_legacy_order = |path: &Path, legacy_compat| {
            open_legacy(path, legacy_compat)
                .execute_batch(
                    "CREATE TABLE probe (value TEXT NOT NULL);
                 INSERT INTO probe (value) VALUES ('preserved');",
                )
                .unwrap();
        };

        // 1. Default cipher_compatibility = 4 file created with old order
        //    reopens seamlessly through `open_hardened_sqlcipher` and
        //    `SqliteAccountStorage::open_encrypted`.
        let default_v4_path = dir.path().join("legacy-default-v4.sqlite");
        create_with_legacy_order(&default_v4_path, 4);
        let reopened_hardened = rusqlite::Connection::open(&default_v4_path).unwrap();
        open_hardened_sqlcipher(&reopened_hardened, &key, SqlCipherHardening::live_cache())
            .unwrap();
        let value: String = reopened_hardened
            .query_row("SELECT value FROM probe", [], |r| r.get(0))
            .unwrap();
        assert_eq!(value, "preserved");
        drop(reopened_hardened);

        let account_v4_path = dir.path().join("legacy-account-v4.sqlite");
        {
            let conn = open_legacy(&account_v4_path, 4);
            let store = SqliteAccountStorage::from_connection_with_options(
                conn,
                SqliteStorageOptions::default(),
            )
            .unwrap();
            store
                .lock()
                .unwrap()
                .execute_batch(
                    "CREATE TABLE probe (value TEXT NOT NULL);
                     INSERT INTO probe (value) VALUES ('account-preserved');",
                )
                .unwrap();
            store.close().unwrap();
        }
        let reopened_account =
            SqliteAccountStorage::open_encrypted(&account_v4_path, &key).unwrap();
        let account_value: String = reopened_account
            .lock()
            .unwrap()
            .query_row("SELECT value FROM probe", [], |r| r.get(0))
            .unwrap();
        assert_eq!(account_value, "account-preserved");

        // 2. Non-default `cipher_compatibility = 3` file created with old order
        //    is v4 on disk: reopening with `3` must fail closed, and reopening
        //    with `4` recovers all rows.
        let legacy_v3_path = dir.path().join("legacy-v3-written-as-v4.sqlite");
        create_with_legacy_order(&legacy_v3_path, 3);
        let failed_v3 = rusqlite::Connection::open(&legacy_v3_path).unwrap();
        let err = open_hardened_sqlcipher(
            &failed_v3,
            &key,
            SqlCipherHardening {
                cipher_compatibility: 3,
                ..SqlCipherHardening::live_cache()
            },
        )
        .unwrap_err();
        assert!(
            matches!(&err, StorageError::Backend(detail) if detail.contains("file is not a database")),
            "enforcing cipher_compatibility = 3 must fail closed on a v4 file: {err:?}"
        );
        drop(failed_v3);

        let recovered_v4 = rusqlite::Connection::open(&legacy_v3_path).unwrap();
        open_hardened_sqlcipher(&recovered_v4, &key, SqlCipherHardening::live_cache()).unwrap();
        let recovered: String = recovered_v4
            .query_row("SELECT value FROM probe", [], |r| r.get(0))
            .unwrap();
        assert_eq!(recovered, "preserved");
    }

    /// Regression for PR #3818 review: unsupported `cipher_compatibility`
    /// values (outside `1..=4`) must be rejected before keying instead of
    /// silently falling back to SQLCipher v4 defaults.
    #[test]
    fn rejects_out_of_range_cipher_compatibility_before_keying() {
        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x35; 32]);

        for invalid in [0_u8, 5, 255] {
            let account_path = dir.path().join(format!("invalid-account-{invalid}.sqlite"));
            let err = SqliteAccountStorage::open_encrypted_with_options(
                &account_path,
                &key,
                SqliteStorageOptions {
                    cipher_compatibility: invalid,
                    ..SqliteStorageOptions::default()
                },
            )
            .err()
            .expect("unsupported cipher_compatibility must fail");
            assert!(
                matches!(&err, StorageError::Backend(detail) if detail.contains("cipher_compatibility")),
                "account open must reject cipher_compatibility={invalid}: {err:?}"
            );
            assert!(
                !account_path.exists(),
                "invalid cipher_compatibility={invalid} must fail before creating database files"
            );

            let hardened_path = dir
                .path()
                .join(format!("invalid-hardened-{invalid}.sqlite"));
            let conn = rusqlite::Connection::open(&hardened_path).unwrap();
            let err = open_hardened_sqlcipher(
                &conn,
                &key,
                SqlCipherHardening {
                    cipher_compatibility: invalid,
                    ..SqlCipherHardening::live_cache()
                },
            )
            .unwrap_err();
            assert!(
                matches!(&err, StorageError::Backend(detail) if detail.contains("cipher_compatibility")),
                "open_hardened_sqlcipher must reject cipher_compatibility={invalid}: {err:?}"
            );
        }
    }

    /// Regression for #3798: `busy_timeout` is configured before `PRAGMA key`
    /// and the `sqlite_master` probe so startup opens apply the configured
    /// timeout instead of whatever default or prior value the connection had.
    #[test]
    fn public_hardened_open_sets_busy_timeout_before_key_probe() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hardened-busy.sqlite");
        let key = SqlCipherKey::raw([0x51; 32]);
        let wrong_key = SqlCipherKey::raw([0x52; 32]);

        {
            let connection = rusqlite::Connection::open(&path).unwrap();
            connection.busy_timeout(Duration::ZERO).unwrap();
            open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
            assert_eq!(
                pragma_i64(&connection, "busy_timeout"),
                SqliteStorageOptions::default().busy_timeout_ms as i64
            );
            connection
                .execute_batch("CREATE TABLE marker (id INTEGER PRIMARY KEY);")
                .unwrap();
        }

        // Even when the `sqlite_master` probe fails with the wrong key,
        // `busy_timeout` must already have been applied beforehand.
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection.busy_timeout(Duration::ZERO).unwrap();
        let err =
            open_hardened_sqlcipher(&connection, &wrong_key, SqlCipherHardening::live_cache())
                .unwrap_err();
        assert!(
            matches!(&err, StorageError::Backend(detail) if detail.contains("file is not a database")),
            "{err:?}"
        );
        assert_eq!(
            pragma_i64(&connection, "busy_timeout"),
            SqliteStorageOptions::default().busy_timeout_ms as i64
        );
    }

    #[test]
    fn public_hardened_open_applies_requested_privacy_pragmas() {
        let key = SqlCipherKey::raw([0x42; 32]);
        let dir = tempfile::tempdir().unwrap();
        let connection = rusqlite::Connection::open(dir.path().join("hardened.sqlite")).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
        assert_eq!(pragma_i64(&connection, "secure_delete"), 1);
        assert_eq!(pragma_i64(&connection, "temp_store"), 2);
        drop(connection);

        // cipher_only() must not switch temp_store to MEMORY. (secure_delete is
        // left at the SQLCipher compile-time default, which is ON, so it is not
        // asserted here — only the live-cache path opts into it explicitly.)
        let connection = rusqlite::Connection::open(dir.path().join("cipher-only.sqlite")).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::cipher_only()).unwrap();
        assert_ne!(pragma_i64(&connection, "temp_store"), 2);
    }

    #[test]
    fn hardened_file_roundtrip_requires_the_correct_sqlcipher_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hardened-roundtrip.sqlite");
        let key = SqlCipherKey::raw([0x48; 32]);
        let wrong_key = SqlCipherKey::raw([0x49; 32]);

        {
            let connection = rusqlite::Connection::open(&path).unwrap();
            open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE marker (value TEXT NOT NULL);
                     INSERT INTO marker (value) VALUES ('kept');",
                )
                .unwrap();
        }

        let file_bytes = std::fs::read(&path).unwrap();
        assert!(!file_bytes.starts_with(b"SQLite format 3\0"));

        // Wrong key cannot read the data.
        let connection = rusqlite::Connection::open(&path).unwrap();
        let wrong =
            open_hardened_sqlcipher(&connection, &wrong_key, SqlCipherHardening::live_cache());
        assert!(
            matches!(&wrong, Err(StorageError::Backend(detail)) if detail.contains("file is not a database")),
            "{wrong:?}"
        );
        drop(connection);

        // Correct key reopens and reads.
        let connection = rusqlite::Connection::open(&path).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
        let value: String = connection
            .query_row("SELECT value FROM marker", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "kept");
    }

    #[test]
    fn raw_and_passphrase_differ() {
        let dir = tempfile::tempdir().unwrap();
        let raw_key = SqlCipherKey::raw([0xab; 32]);
        let wrong_key = SqlCipherKey::raw([0xac; 32]);
        let raw_path = dir.path().join("raw.sqlite");
        {
            let store = SqliteAccountStorage::open_encrypted(&raw_path, &raw_key).unwrap();
            store
                .lock()
                .unwrap()
                .execute_batch(
                    "CREATE TABLE raw_marker (value TEXT NOT NULL);
                 INSERT INTO raw_marker VALUES ('kept');",
                )
                .unwrap();
            store.close().unwrap();
        }
        assert!(
            !std::fs::read(&raw_path)
                .unwrap()
                .starts_with(b"SQLite format 3\0")
        );
        assert!(SqliteAccountStorage::open_encrypted(&raw_path, &wrong_key).is_err());

        // SQLCipher recognizes neither surrounding nor internal whitespace as
        // raw-key syntax when given a quoted PRAGMA string. These remain valid
        // passphrases, as does the original 64-character HKDF hex presentation.
        for (index, passphrase) in [
            "ab".repeat(32),
            format!(" {}", raw_key.as_secret_str()),
            format!("{} ", raw_key.as_secret_str()),
            format!("x' {}'", "ab".repeat(32)),
        ]
        .into_iter()
        .enumerate()
        {
            let passphrase_key = SqlCipherKey::new(passphrase).unwrap();
            let connection = rusqlite::Connection::open(&raw_path).unwrap();
            assert!(
                open_hardened_sqlcipher(
                    &connection,
                    &passphrase_key,
                    SqlCipherHardening::cipher_only(),
                )
                .is_err()
            );
            drop(connection);

            let passphrase_path = dir.path().join(format!("passphrase-{index}.sqlite"));
            {
                let connection = rusqlite::Connection::open(&passphrase_path).unwrap();
                open_hardened_sqlcipher(
                    &connection,
                    &passphrase_key,
                    SqlCipherHardening::cipher_only(),
                )
                .unwrap();
                connection
                    .execute_batch(
                        "CREATE TABLE marker (value INTEGER);
                    INSERT INTO marker VALUES (7);",
                    )
                    .unwrap();
            }
            let connection = rusqlite::Connection::open(&passphrase_path).unwrap();
            assert!(
                open_hardened_sqlcipher(&connection, &raw_key, SqlCipherHardening::cipher_only(),)
                    .is_err()
            );
            drop(connection);
            let connection = rusqlite::Connection::open(&passphrase_path).unwrap();
            open_hardened_sqlcipher(
                &connection,
                &passphrase_key,
                SqlCipherHardening::cipher_only(),
            )
            .unwrap();
            assert_eq!(
                connection
                    .query_row("SELECT value FROM marker", [], |row| row.get::<_, i64>(0))
                    .unwrap(),
                7
            );
        }

        // A different passphrase does not open a passphrase database.
        let connection =
            rusqlite::Connection::open(dir.path().join("passphrase-0.sqlite")).unwrap();
        let wrong = open_hardened_sqlcipher(
            &connection,
            &SqlCipherKey::new("a different passphrase").unwrap(),
            SqlCipherHardening::cipher_only(),
        );
        assert!(
            matches!(&wrong, Err(StorageError::Backend(detail)) if detail.contains("file is not a database")),
            "{wrong:?}"
        );
        drop(connection);

        // Reopen through the public hardened path as well as account storage.
        let connection = rusqlite::Connection::open(&raw_path).unwrap();
        open_hardened_sqlcipher(&connection, &raw_key, SqlCipherHardening::live_cache()).unwrap();
        assert_eq!(
            connection
                .query_row("SELECT value FROM raw_marker", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "kept"
        );
        drop(connection);
        let store = SqliteAccountStorage::open_encrypted(&raw_path, &raw_key).unwrap();
        assert_eq!(
            store
                .lock()
                .unwrap()
                .query_row("SELECT value FROM raw_marker", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "kept"
        );
    }

    #[test]
    fn custom_options_override_the_operational_defaults() {
        // From the defaults, so `synchronous` comes from the options.
        use_production_storage_for_test_process();
        let store = SqliteAccountStorage::in_memory_with_options(SqliteStorageOptions {
            busy_timeout_ms: 250,
            journal_mode: SqliteJournalMode::Delete,
            synchronous: SqliteSynchronous::Normal,
            secure_delete: false,
            temp_store_memory: false,
            trusted_schema: true,
            cipher_memory_security: false,
            cipher_compatibility: 4,
        })
        .unwrap();
        let conn = store.lock().unwrap();

        assert_eq!(pragma_i64(&conn, "busy_timeout"), 250);
        assert_eq!(pragma_i64(&conn, "secure_delete"), 0);
        assert_eq!(pragma_i64(&conn, "temp_store"), 0);
        assert_eq!(pragma_i64(&conn, "trusted_schema"), 1);
        assert_eq!(pragma_i64(&conn, "synchronous"), 1);
    }

    fn run_storage_child(test: &str, child_env: &str, strict: bool) {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", test, "--nocapture"])
            .env(child_env, "1");
        if strict {
            command.env(STRICT_STORAGE_TEST_ENV, "1");
        } else {
            command.env_remove(STRICT_STORAGE_TEST_ENV);
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("1 passed"), "{stdout}");
    }

    fn check_storage_pragmas(strict: bool) {
        let key = SqlCipherKey::raw([0x42; 32]);
        let dir = tempfile::tempdir().unwrap();
        TRACED_SQLCIPHER_SETUP.lock().unwrap().clear();
        let store = traced_account(&dir, &key);
        let _hardened = traced_hardened(&dir, &key);
        let statements = TRACED_SQLCIPHER_SETUP.lock().unwrap().clone();
        assert_eq!(
            statements.iter().filter(|step| **step == "key").count(),
            2,
            "{statements:?}"
        );
        let security_pragmas = statements
            .iter()
            .filter(|step| **step == "cipher_memory_security")
            .count();
        assert_eq!(
            security_pragmas,
            if strict { 2 } else { 0 },
            "{statements:?}"
        );
        let conn = store.lock().unwrap();
        assert_eq!(pragma_i64(&conn, "synchronous"), if strict { 2 } else { 1 });
        assert_eq!(
            pragma_string(&conn, "cipher_memory_security"),
            if strict { "1" } else { "0" }
        );
    }

    /// Set in the child process that runs
    /// `relaxed_test_process_skips_memory_security_and_full_fsync`.
    const RELAXED_STORAGE_CHILD: &str = "STORAGE_SQLITE_RELAXED_STORAGE_CHILD";

    /// Memory security is process-wide, so the checks run in a child process
    /// of this test binary, where no other test can have turned it on.
    #[test]
    fn relaxed_test_process_skips_memory_security_and_full_fsync() {
        if std::env::var_os(RELAXED_STORAGE_CHILD).is_none() {
            run_storage_child(
                "base::connection::tests::relaxed_test_process_skips_memory_security_and_full_fsync",
                RELAXED_STORAGE_CHILD,
                false,
            );
            return;
        }

        // Start from the defaults, so the relaxation below is what is checked.
        use_production_storage_for_test_process();
        relax_storage_for_test_process();
        check_storage_pragmas(false);
    }

    const STRICT_STORAGE_CHILD: &str = "STORAGE_SQLITE_STRICT_STORAGE_CHILD";

    /// When `MDK_STRICT_STORAGE_DEFAULTS=1` is set in a test process,
    /// `relax_storage_for_test_process()` is ignored so SQLCipher memory
    /// security and `synchronous=FULL` remain active.
    #[test]
    fn strict_storage_env_ignores_test_process_relaxation() {
        if std::env::var_os(STRICT_STORAGE_CHILD).is_none() {
            run_storage_child(
                "base::connection::tests::strict_storage_env_ignores_test_process_relaxation",
                STRICT_STORAGE_CHILD,
                true,
            );
            return;
        }

        relax_storage_for_test_process();
        let mem = SqliteAccountStorage::in_memory_for_test().unwrap();
        assert_eq!(
            pragma_string(&mem.lock().unwrap(), "cipher_memory_security"),
            "1"
        );
        drop(mem);
        check_storage_pragmas(true);
    }

    #[test]
    fn encrypted_file_roundtrip_requires_the_correct_sqlcipher_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw([0x4a; 32]);
        let wrong_key = SqlCipherKey::raw([0x4b; 32]);

        {
            let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
            store.put_group(&sample_group(gid(1), 3, 1)).unwrap();
        }

        let file_bytes = std::fs::read(&path).unwrap();
        assert!(!file_bytes.starts_with(b"SQLite format 3\0"));

        let wrong = SqliteAccountStorage::open_encrypted(&path, &wrong_key).err();
        assert!(
            matches!(&wrong, Some(StorageError::Backend(detail)) if detail.contains("file is not a database")),
            "{wrong:?}"
        );

        let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        assert_eq!(reopened.get_group(&gid(1)).unwrap().epoch, EpochId(3));
    }

    #[test]
    fn busy_backoff_grows_and_is_capped() {
        assert_eq!(busy_backoff(0), BUSY_BACKOFF_BASE);
        assert_eq!(busy_backoff(1), BUSY_BACKOFF_BASE * 2);
        assert_eq!(busy_backoff(2), BUSY_BACKOFF_BASE * 4);
        // Large attempt counts saturate at the cap rather than overflowing.
        assert_eq!(busy_backoff(20), BUSY_BACKOFF_CAP);
        assert!(busy_backoff(3) <= BUSY_BACKOFF_CAP);
    }

    /// Regression for issue #484: while another connection to the same file
    /// holds the write lock, a write fails with `SQLITE_BUSY`. The storage
    /// layer must retry it, so the send-path write succeeds instead of
    /// surfacing "database is locked" to the user: a transaction retries its
    /// `BEGIN IMMEDIATE`, and a message written on its own retries the whole
    /// autocommit write. Each holder commits only after the first attempt
    /// has failed.
    #[test]
    fn concurrent_writer_contention_is_retried_not_surfaced() {
        use crate::protocol::storage::write_contention::{Release, SharedDatabase};

        let db = SharedDatabase::new();
        let store = db.open();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();

        let blocker = db.hold_write_lock(Release::AfterAFailedAttempt, |other| {
            other.put_group(&sample_group(gid(2), 0, 0)).unwrap();
        });
        let in_transaction: StorageResult<()> =
            store.with_transaction(|s| s.put_message(&sample_message(mid(1), gid(1), 0)));
        blocker.join();
        in_transaction.expect("a contended BEGIN IMMEDIATE must be retried, not surfaced");

        let blocker = db.hold_write_lock(Release::AfterAFailedAttempt, |other| {
            other.put_group(&sample_group(gid(3), 0, 0)).unwrap();
        });
        let on_its_own = store.put_message(&sample_message(mid(2), gid(1), 0));
        blocker.join();
        on_its_own.expect("a contended autocommit write must be retried, not surfaced");

        for id in [mid(1), mid(2)] {
            assert_eq!(store.get_message(&id).unwrap().id, id);
        }
    }

    fn pragma_i64(connection: &rusqlite::Connection, name: &str) -> i64 {
        connection
            .query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
            .unwrap()
    }

    fn pragma_string(connection: &rusqlite::Connection, name: &str) -> String {
        connection
            .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, String>(0))
            .unwrap()
            .to_ascii_lowercase()
    }
}

//! Per-group write counts behind `StorageProvider::group_write_generation`
//! (mdk#3273).
//!
//! TEMP triggers on every table a published group answer reads call back
//! into a count for the group, so no write path, cascade, snapshot restore or
//! wipe can change an input without moving its group's count. SQLite runs row
//! triggers for every row a statement writes, cascaded and unkeyed deletes
//! included; the one write it runs no trigger for, the row a REPLACE deletes,
//! is counted before the write by a trigger per unique key that leaves out the
//! group column. `every_write_into_a_covered_table_is_counted` checks the
//! schema keeps it that way.
//!
//! The counts are kept per database file, by its identity rather than its
//! path, and shared by every connection this process opens on it: the
//! engine's connection and the app's cached one write the same tables
//! (mdk#2323).
//!
//! A trigger fires inside the statement that writes the row, before the
//! write is visible to any other connection. Its note waits on its own
//! connection and joins the file's counts when that connection is released
//! outside a transaction, so its write is committed and visible first: a
//! count read before an answer is built never names state the answer cannot
//! see. A rolled-back write is still counted; that costs a rebuild, never a
//! stale answer. The other direction has a window: a commit is visible to
//! every connection before its release joins its notes, so a count read in
//! between still matches an answer built before the write. A reuse that
//! compares counts is exact only if every write to its inputs is released
//! before the count is read; marmot-app keeps those writes on the account
//! worker, which publishes only after its own releases (its `AGENTS.md`).
//!
//! Writers the triggers do not see (another process, a raw connection) are
//! caught by `PRAGMA data_version`: reading the write count checks it, and a
//! move no counted commit explains moves every group, and is reported (a
//! warning, a panic under test) unless one of this process's counted
//! connections made a move SQLite makes without a commit: a WAL truncate, a
//! `VACUUM`, a rollback (see [`GroupWriteCounter::check_unexplained_commits`]).
//!
//! Two scopes: `committed` moves on the group record and its commit-derived
//! OpenMLS rows; `state` moves on those and every other input. Application
//! message ratchet rows (`MessageSecrets`, `ApplicationExportTree`) and message
//! rows that are not withdrawn commits move neither, so ingesting an
//! application message leaves a group's answers cached.
//!
//! One more count, apart from every group's: the KeyPackage count moves on
//! every write to an input of the owned KeyPackage list, a stored KeyPackage
//! bundle (an `openmls_values` row with the KeyPackage label, which has no
//! group) or an issued private KeyPackage, so a send leaves that list cached.
//! The list also reads a bundle by its storage key alone, with no label;
//! every row is keyed from its own label, so no row the triggers leave out
//! holds a bundle's key, and a REPLACE of one never deletes a bundle
//! (`every_row_is_keyed_from_its_own_label`). A change the counter cannot
//! attribute (an uncounted writer, a `VACUUM`) moves it too.
//!
//! And one more: the recovery-notice count moves on every write to the
//! account's history-notice inputs, the recovery obligations (parked ones are
//! the history-gap notices) and the recovery copies (rejoin notices). Neither
//! table is read by group, so the count is the account's alone; an
//! unattributed change moves it too.

use crate::SqliteResultExt;
use crate::app::account_projection::GROUP_STANDING_COLUMNS;
use crate::base::codec::message_state_to_i64;
use crate::base::connection::CachedSql;
use crate::base::connection::{
    ConnectionHooks, HooklessMove, SharedConnection, WeakSharedConnection,
};
use crate::protocol::openmls_storage::{key_package_label, ratchet_labels};
use cgka_traits::message::MessageState;
use cgka_traits::storage::{GroupWriteGeneration, StorageResult};
use cgka_traits::types::GroupId;
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Weak};

/// The scalar function every trigger calls: `(scope, key_kind, key)`.
const FUNCTION: &str = "mdk_group_written";
/// Non-deterministic scalar function returning this connection's current
/// transaction/commit epoch (`>= 1`) so per-connection chat-list `TEMP`
/// triggers bump durable `main.app_chat_list_write_epoch` at most once per
/// transaction (mdk#4517).
const CHAT_LIST_TX_EPOCH_FN: &str = "mdk_chat_list_tx_epoch";

/// Scopes the triggers pass.
const STATE: i64 = 0;
const COMMITTED: i64 = 1;

/// How a trigger names its group.
const RAW_ID: i64 = 0;
const HEX_ID: i64 = 1;
const OPENMLS_GROUP_KEY: i64 = 2;
/// A write this counter cannot attribute to one group: it moves every group.
const EVERY_GROUP: i64 = 3;
/// A write to an input of the owned KeyPackage list: it moves the KeyPackage
/// count and no group.
const KEY_PACKAGES: i64 = 4;
/// A write to an input of the account's history notices: it moves the
/// recovery-notice count and no group.
const RECOVERY_NOTICES: i64 = 5;

/// One database file's counts, by file identity, while a connection to it is
/// open.
static FILES: LazyLock<Mutex<HashMap<FileKey, Weak<Mutex<Counts>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Database files a test writes through a connection of its own, by
/// [`declared_path`]; see [`expect_uncounted_writes_for_test`].
#[cfg(any(test, feature = "test-support"))]
static UNCOUNTED_WRITERS: LazyLock<Mutex<std::collections::HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashSet::new()));

/// Declare that this test writes the database at `path` through a
/// connection of its own (a fault trigger, a raw row edit), which no trigger
/// counts. From then on every move of the file's `PRAGMA data_version` moves
/// every group, whether or not a counted commit could explain it, and none
/// panics as an uncounted writer. A file no test declares keeps the panic.
///
/// The declaration is by path, as SQLite names the database it opens
/// ([`declared_path`]: every symbolic link resolved), not by file identity:
/// it lasts across reopens of that path and outlives every connection, and a
/// test's temporary directory gives its path to no other test, even one whose
/// database reuses the inode.
#[cfg(any(test, feature = "test-support"))]
pub fn expect_uncounted_writes_for_test(path: &Path) {
    lock(&UNCOUNTED_WRITERS).insert(declared_path(path));
}

/// `path` as SQLite names the database: every symbolic link resolved, the
/// file name's included. The file name's links are read with `read_link`,
/// which never opens the database (closing a descriptor of it would drop this
/// process's POSIX locks on it), and its directory is canonicalized.
#[cfg(any(test, feature = "test-support"))]
fn declared_path(path: &Path) -> PathBuf {
    /// SQLite's own limit on links followed in one name.
    const MAX_LINKS: usize = 100;
    let mut path = path.to_path_buf();
    for _ in 0..MAX_LINKS {
        let Ok(target) = std::fs::read_link(&path) else {
            break;
        };
        path = match path.parent() {
            Some(directory) => directory.join(target),
            None => target,
        };
    }
    match (path.parent(), path.file_name()) {
        (Some(directory), Some(name)) => std::fs::canonicalize(directory)
            .map(|directory| directory.join(name))
            .unwrap_or_else(|_| path.clone()),
        _ => path,
    }
}

#[cfg(any(test, feature = "test-support"))]
fn has_uncounted_writer(path: Option<&Path>) -> bool {
    path.is_some_and(|path| lock(&UNCOUNTED_WRITERS).contains(path))
}

/// What identifies a database file. On Unix, its device and inode, so every
/// path to one file (a hard link, a symlink, another spelling of the name)
/// shares one count. Elsewhere, its canonical path.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum FileKey {
    #[cfg(unix)]
    Inode {
        device: u64,
        inode: u64,
    },
    Path(PathBuf),
}

impl FileKey {
    fn of(path: &Path) -> Self {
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

#[derive(Default)]
struct Counts {
    /// The last value handed out; every applied note takes the next one.
    sequence: u64,
    /// Rows written through any connection to the file, as applied.
    writes: u64,
    /// Commits made through any of this process's counted connections to the
    /// file, as applied: what explains a move of another connection's
    /// `PRAGMA data_version`.
    commits: u64,
    /// Changes of the file that move other connections' `PRAGMA
    /// data_version` without a commit hook, made through any of this
    /// process's counted connections: WAL truncates and `VACUUM`s
    /// ([`HooklessMove`]), and rollbacks, which reset the WAL header too when
    /// the transaction had spilled pages into a WAL that was fully
    /// checkpointed. Each is applied when made, with its connection held.
    hookless: u64,
    /// Writes this counter could not attribute to one group: they move every
    /// group.
    unattributed: GroupWriteGeneration,
    groups: HashMap<Vec<u8>, GroupWriteGeneration>,
    /// Writes to the owned KeyPackage list's inputs, as applied, and changes
    /// this counter could not attribute.
    key_packages: u64,
    /// Writes to the history notices' inputs, as applied, and changes this
    /// counter could not attribute.
    recovery_notices: u64,
    /// Unattributed file changes detected via `PRAGMA data_version` (e.g., a
    /// raw non-`SqliteAccountStorage` writer or `VACUUM`), folded into
    /// [`GroupWriteCounter::foreign_chat_list_writes`] alongside durable
    /// `app_chat_list_write_epoch` (mdk#4517).
    unattributed_chat_list_writes: u64,
    /// The path the file was first opened by, under test (see
    /// [`expect_uncounted_writes_for_test`]).
    #[cfg(any(test, feature = "test-support"))]
    path: Option<PathBuf>,
    /// This process's counted connections to the file, each until it is
    /// closed.
    connections: Vec<WeakSharedConnection>,
    /// Connections ever registered: a check that saw fewer did not hold the
    /// newer ones.
    registered: u64,
}

impl Counts {
    fn note(&mut self, note: Note) {
        let (group, scope) = match note {
            Note::KeyPackages => {
                self.key_packages += 1;
                return;
            }
            Note::RecoveryNotices => {
                self.recovery_notices += 1;
                return;
            }
            Note::Group(group, scope) => (group, scope),
        };
        self.sequence += 1;
        let sequence = self.sequence;
        let entry = match group {
            Some(group) => self.groups.entry(group).or_default(),
            None => &mut self.unattributed,
        };
        entry.state = sequence;
        if scope == COMMITTED {
            entry.committed = sequence;
        }
    }

    /// A change of the file no trigger attributed: it moves every count.
    fn note_unattributed_change(&mut self) {
        self.note(Note::Group(None, COMMITTED));
        self.note(Note::KeyPackages);
        self.note(Note::RecoveryNotices);
        self.unattributed_chat_list_writes += 1;
        self.writes += 1;
    }
}

/// What one trigger call counts.
enum Note {
    /// A group's input, in a scope; `None` is every group.
    Group(Option<Vec<u8>>, i64),
    /// An input of the owned KeyPackage list.
    KeyPackages,
    /// An input of the account's history notices.
    RecoveryNotices,
}

/// One connection's part of the counts.
#[derive(Default)]
struct ConnectionCounts {
    pending: Mutex<Pending>,
    /// Commits SQLite made on the connection (its commit hook) that have not
    /// joined the file's counts yet.
    commits: AtomicU64,
    /// Monotonically increasing commit/rollback counter on this connection
    /// (exposed to SQLite as `load + 1 >= 1`) so per-connection chat-list
    /// `TEMP` triggers update `main.app_chat_list_write_epoch` at most once
    /// per transaction (mdk#4517).
    chat_list_tx_epoch: AtomicU64,
}

/// One connection's notes that have not joined the file's counts yet.
#[derive(Default)]
struct Pending {
    notes: Vec<Note>,
    /// The connection's `total_changes` when its writes last joined.
    applied_changes: u64,
    /// This connection's commits that have joined the file's count.
    own_commits: u64,
    /// This connection's part of [`Counts::hookless`].
    own_hookless: u64,
    /// The connection's last check.
    checked: Option<Checked>,
}

/// What one check of a connection's `PRAGMA data_version` saw.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Checked {
    data_version: i64,
    /// Commits other connections had applied then.
    commits: u64,
    /// [`Counts::hookless`] moves other connections had made then.
    hookless: u64,
}

/// The counts for one database file, shared by every handle this process
/// opens on it, plus the part of one connection. Entries are never removed:
/// a forgotten group keeps its last value, so a re-created one can never
/// present a value an earlier answer was cached under.
#[derive(Clone, Default)]
pub(crate) struct GroupWriteCounter {
    file: Arc<Mutex<Counts>>,
    connection: Arc<ConnectionCounts>,
}

impl GroupWriteCounter {
    fn for_file(file: Option<PathBuf>, connection: &SharedConnection) -> Self {
        let counter = match file {
            None => Self::default(),
            Some(file) => {
                let key = FileKey::of(&file);
                let mut files = FILES
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                files.retain(|_, counts| counts.strong_count() > 0);
                match files.get(&key).and_then(Weak::upgrade) {
                    Some(file) => Self {
                        file,
                        connection: Arc::default(),
                    },
                    None => {
                        let counter = Self::default();
                        #[cfg(any(test, feature = "test-support"))]
                        {
                            counter.lock().path = Some(declared_path(&file));
                        }
                        files.insert(key, Arc::downgrade(&counter.file));
                        counter
                    }
                }
            }
        };
        {
            let mut counts = counter.lock();
            counts.connections.retain(WeakSharedConnection::is_alive);
            counts.connections.push(connection.downgrade());
            counts.registered += 1;
        }
        counter
    }

    pub(crate) fn generation(&self, group_id: &GroupId) -> GroupWriteGeneration {
        let counts = self.lock();
        let group = counts
            .groups
            .get(group_id.as_slice())
            .copied()
            .unwrap_or_default();
        GroupWriteGeneration {
            state: group.state.max(counts.unattributed.state),
            committed: group.committed.max(counts.unattributed.committed),
        }
    }

    /// Rows written to the file through any of this process's connections,
    /// counted as for [`Self::generation`], after checking through
    /// `connection` that nothing else wrote the file (see
    /// [`Self::check_unexplained_commits`]).
    pub(crate) fn writes(&self, connection: &SharedConnection) -> u64 {
        self.check_unexplained_commits(connection);
        self.lock().writes
    }

    /// Writes to the owned KeyPackage list's inputs through any of this
    /// process's connections to the file, after the same check as
    /// [`Self::writes`]: a change that check cannot explain moves it too.
    pub(crate) fn key_package_writes(&self, connection: &SharedConnection) -> u64 {
        self.check_unexplained_commits(connection);
        self.lock().key_packages
    }

    /// Writes to the history notices' inputs through any of this process's
    /// connections to the file, after the same check as [`Self::writes`]: a
    /// change that check cannot explain moves it too.
    pub(crate) fn recovery_notice_writes(&self, connection: &SharedConnection) -> u64 {
        self.check_unexplained_commits(connection);
        self.lock().recovery_notices
    }

    /// Durable count of committed writes to chat-list / app-projection inputs
    /// through any *other* connection or OS process (`main.app_chat_list_write_epoch`
    /// minus this connection's own `TEMP` bumps, plus any unattributed
    /// `PRAGMA data_version` fallback bumps). Works both in autocommit (cached
    /// per `(PRAGMA data_version, unattributed)`) and inside an active
    /// transaction. Returns `None` once the connection is closed (mdk#4517).
    pub(crate) fn foreign_chat_list_writes(&self, connection: &SharedConnection) -> Option<u64> {
        if connection.is_closed() {
            return None;
        }
        let read_durable_foreign = |conn: &Connection| -> Option<u64> {
            conn.query_row_cached(
                "SELECT m.generation - t.bumps
                   FROM main.app_chat_list_write_epoch m,
                        temp._mdk_own_chat_list_write_epoch t
                  WHERE m.singleton = 1 AND t.singleton = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .ok()
            .map(|value| value as u64)
        };
        let conn = connection.lock().ok()?;
        let autocommit = conn.is_autocommit();
        if autocommit {
            let data_version: i64 = conn
                .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
                .ok()?;
            let unattributed = self.lock().unattributed_chat_list_writes;
            if let Some(cached) = connection.cached_app_foreign_epoch(data_version, unattributed) {
                return Some(cached);
            }
            drop(conn);
            let checked_data_version = self.check_unexplained_commits(connection);
            let conn = connection.lock().ok()?;
            let data_version_after: i64 = conn
                .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
                .ok()?;
            let durable_foreign = read_durable_foreign(&conn)?;
            let unattributed_after = self.lock().unattributed_chat_list_writes;
            let epoch = durable_foreign.wrapping_add(unattributed_after);
            if conn.is_autocommit() && checked_data_version == Some(data_version_after) {
                connection.cache_app_foreign_epoch(data_version_after, unattributed_after, epoch);
            }
            Some(epoch)
        } else {
            let durable_foreign = read_durable_foreign(&conn)?;
            let unattributed = self.lock().unattributed_chat_list_writes;
            Some(durable_foreign.wrapping_add(unattributed))
        }
    }

    /// The safety net under the triggers: SQLite moves a connection's
    /// `PRAGMA data_version` when any other connection, in this process or
    /// another, commits to the file. A move that no commit by another of this
    /// process's counted connections explains may have been made by a writer
    /// the triggers did not see, so every group's count, the KeyPackage count
    /// and the write count move.
    ///
    /// SQLite also moves it without a commit hook: a WAL truncate (its own
    /// checkpoints, a close's), a `VACUUM`, and the rollback of a transaction
    /// that spilled into a fully checkpointed WAL. Every other path that
    /// moves it fires the commit hook, needs no other connection open (the
    /// last close, a journal-mode change), writes no file a counted
    /// connection has open (a SQLCipher rekey, a backup), or follows an I/O
    /// fault.
    /// When another counted connection made such a move since the last
    /// check, the move is not reported: nothing is logged and nothing panics.
    /// Every group still moves, so an uncounted commit in the same window
    /// costs a rebuild, never a stale answer. Without one, the move is
    /// reported, and under test it panics: every writer must be counted.
    ///
    /// The cost: under test, an uncounted commit is not flagged when another
    /// counted connection truncated the WAL, vacuumed or rolled back a
    /// transaction (read-only ones included) between two reads of this
    /// connection's count. For an idle connection that window can be long.
    ///
    /// The check holds every other counted connection to the file, so none is
    /// partway through a commit its release has not applied yet. It waits for
    /// a later read when one is busy (a closing one included, until its close
    /// has taken it), inside a transaction, or dropped but not yet closed (its
    /// drop notes a rollback first), and when one registered after the check
    /// listed them, since that one was not held. A commit counts once SQLite
    /// calls the commit hook, even if the commit then fails: that can explain
    /// a move that did not happen, never flag one that did.
    /// Returns `Some(data_version)` when the check ran to completion and
    /// recorded `pending.checked` for that `data_version`, or `None` when it
    /// deferred (for example because a sibling connection was busy or in a
    /// transaction).
    fn check_unexplained_commits(&self, connection: &SharedConnection) -> Option<i64> {
        let Ok(own) = connection.lock() else {
            return None;
        };
        if !own.is_autocommit() {
            // A's publish reads counts only at a quiescent point, outside any
            // transaction on its connection (mdk#3273).
            #[cfg(any(test, feature = "test-support"))]
            panic!("the group write count was read inside an open transaction");
            #[cfg(not(any(test, feature = "test-support")))]
            return None;
        }
        let (registered, connections) = {
            let counts = self.lock();
            (counts.registered, counts.connections.clone())
        };
        let mut others = Vec::with_capacity(connections.len());
        for other in &connections {
            match other.upgrade() {
                Some(other) if other.same_as(connection) => {}
                Some(other) => others.push(other),
                // Its last handle is gone, but its drop has not closed it:
                // the rollback that drop notes may already have moved the
                // value.
                None if other.is_alive() => return None,
                None => {}
            }
        }
        let mut held = Vec::with_capacity(others.len());
        for other in &others {
            match other.try_lock_idle() {
                Ok(Some(guard)) if guard.is_autocommit() => held.push(guard),
                Ok(_) => return None,
                // Taken by its close, which waits out every guard on it: its
                // commits were all applied, and it makes no more.
                Err(_) => {}
            }
        }
        let Ok(data_version) =
            own.query_row_cached("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
        else {
            return None;
        };
        let reported = {
            let mut pending = lock(&self.connection.pending);
            let mut counts = self.lock();
            if counts.registered != registered {
                // Not held: a connection opened since may have committed
                // without its release applying the commit yet.
                return None;
            }
            #[cfg(any(test, feature = "test-support"))]
            let declared = has_uncounted_writer(counts.path.as_deref());
            #[cfg(not(any(test, feature = "test-support")))]
            let declared = false;
            let now = Checked {
                data_version,
                commits: counts.commits.saturating_sub(pending.own_commits),
                hookless: counts.hookless.saturating_sub(pending.own_hookless),
            };
            let (unexplained, reported) = match pending.checked {
                Some(last) if last.data_version != data_version => {
                    // A declared writer's commit may land beside a counted
                    // one, which would explain the move: any move counts for
                    // such a file.
                    let unexplained = declared || last.commits == now.commits;
                    (
                        unexplained,
                        unexplained && !declared && last.hookless == now.hookless,
                    )
                }
                _ => (false, false),
            };
            if unexplained {
                counts.note_unattributed_change();
            }
            pending.checked = Some(now);
            reported
        };
        drop(held);
        drop(own);
        if reported {
            tracing::warn!(
                target: "storage_sqlite::group_writes",
                method = "check_unexplained_commits",
                "the database changed through a writer this process does not count; every group's count moved"
            );
            #[cfg(any(test, feature = "test-support"))]
            panic!(
                "the database changed through a writer this process does not count: \
                 open it through `SqliteAccountStorage` so its writes are counted"
            );
        }
        Some(data_version)
    }

    /// Fold this connection's pending notes, writes and commits into the
    /// file's counts, unless a transaction on it is still open.
    fn apply(&self, connection: &Connection) {
        if !connection.is_autocommit() {
            return;
        }
        let mut pending = lock(&self.connection.pending);
        let commits = self.connection.commits.swap(0, Ordering::AcqRel);
        let changes = connection.total_changes();
        if pending.notes.is_empty() && changes == pending.applied_changes && commits == 0 {
            return;
        }
        let mut counts = self.lock();
        counts.writes += changes.saturating_sub(pending.applied_changes);
        pending.applied_changes = changes;
        counts.commits += commits;
        pending.own_commits += commits;
        for note in pending.notes.drain(..) {
            counts.note(note);
        }
    }

    /// Apply a [`Counts::hookless`] move of this connection while a check on
    /// another connection would still wait for a later read: with the
    /// connection held (a truncate, a `VACUUM`, a rollback, a close), or in
    /// a drop before the connection is marked released. A `VACUUM` also
    /// moves every count, since it may renumber rows without a trigger
    /// seeing them; it is noted after the copy, so a count that moved is
    /// never read beside rows the copy had yet to renumber.
    fn note_hookless_move(&self, vacuum: bool) {
        let mut pending = lock(&self.connection.pending);
        let mut counts = self.lock();
        counts.hookless += 1;
        pending.own_hookless += 1;
        if vacuum {
            counts.note_unattributed_change();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Counts> {
        lock(&self.file)
    }

    #[cfg(all(test, unix))]
    fn shares_counts_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.file, &other.file)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What a trigger's `(scope, kind, key)` call counts; `None` for a row with
/// no group.
fn note_named(scope: i64, kind: i64, key: ValueRef<'_>) -> Option<Note> {
    let group = match (kind, key) {
        (KEY_PACKAGES, _) => return Some(Note::KeyPackages),
        (RECOVERY_NOTICES, _) => return Some(Note::RecoveryNotices),
        (EVERY_GROUP, _) => None,
        (_, ValueRef::Null) => return None,
        (RAW_ID, ValueRef::Blob(bytes)) => Some(bytes.to_vec()),
        (HEX_ID, ValueRef::Text(text)) => hex::decode(text).ok(),
        (OPENMLS_GROUP_KEY, ValueRef::Blob(bytes)) => {
            serde_json::from_slice::<openmls::group::GroupId>(bytes)
                .ok()
                .map(|group| group.as_slice().to_vec())
        }
        _ => None,
    };
    Some(Note::Group(group, scope))
}

/// Register the counting function and commit hook on `connection`, create
/// the TEMP triggers that call it, and apply its notes as it is released. Run
/// once per connection, after migrations.
pub(crate) fn install(connection: &SharedConnection) -> StorageResult<GroupWriteCounter> {
    let counter = {
        let mut conn = connection.lock()?;
        let counter =
            GroupWriteCounter::for_file(crate::cross::handles::database_file(&conn)?, connection);
        lock(&counter.connection.pending).applied_changes = conn.total_changes();
        let noted = Arc::clone(&counter.connection);
        conn.create_scalar_function(FUNCTION, 3, FunctionFlags::SQLITE_UTF8, move |ctx| {
            if let Some(note) = note_named(ctx.get::<i64>(0)?, ctx.get::<i64>(1)?, ctx.get_raw(2)) {
                lock(&noted.pending).notes.push(note);
            }
            Ok(0i64)
        })
        .storage()?;
        // Non-deterministic (intentionally no `SQLITE_DETERMINISTIC`): returns
        // this connection's current transaction/commit epoch (`>= 1`) so
        // chat-list TEMP triggers bump durable `app_chat_list_write_epoch` at
        // most once per transaction while rolling back atomically on
        // transaction/savepoint rollback.
        let tx_epoch = Arc::clone(&counter.connection);
        conn.create_scalar_function(
            CHAT_LIST_TX_EPOCH_FN,
            0,
            FunctionFlags::SQLITE_UTF8,
            move |_| {
                Ok(tx_epoch
                    .chat_list_tx_epoch
                    .load(Ordering::Relaxed)
                    .wrapping_add(1) as i64)
            },
        )
        .storage()?;
        conn.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS _mdk_own_chat_list_write_epoch (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 bumps INTEGER NOT NULL,
                 last_bumped_tx INTEGER NOT NULL
             );
             INSERT OR IGNORE INTO temp._mdk_own_chat_list_write_epoch (
                 singleton, bumps, last_bumped_tx
             ) VALUES (1, 0, 0);",
        )
        .storage()?;
        conn.execute_batch(&trigger_sql()).storage()?;
        conn.execute_batch(&replace_trigger_sql(&conn)?).storage()?;
        // After the TEMP triggers, whose creation writes only this
        // connection's TEMP schema. A later TEMP write still counts as a
        // commit: it can explain a move it did not cause, never flag one.
        let committed = Arc::clone(&counter.connection);
        conn.commit_hook(Some(move || {
            committed.commits.fetch_add(1, Ordering::AcqRel);
            committed.chat_list_tx_epoch.fetch_add(1, Ordering::AcqRel);
            false
        }))
        .storage()?;
        // SQLite cannot say whether the transaction spilled, or whether it
        // wrote at all, so every rollback counts.
        let rolled_back = counter.clone();
        conn.rollback_hook(Some(move || {
            rolled_back
                .connection
                .chat_list_tx_epoch
                .fetch_add(1, Ordering::AcqRel);
            rolled_back.note_hookless_move(false);
        }))
        .storage()?;
        counter
    };
    let applied = counter.clone();
    let moved = counter.clone();
    connection.set_hooks(ConnectionHooks {
        release: Box::new(move |conn| applied.apply(conn)),
        hookless_move: Box::new(move |change| {
            moved.note_hookless_move(change == HooklessMove::Vacuum);
        }),
    })?;
    Ok(counter)
}

/// How a covered table names the group a row belongs to.
struct Covered {
    table: &'static str,
    column: &'static str,
    kind: i64,
    scope: i64,
    /// Rows that matter, as a condition on `{row}`; empty for every row.
    rows: fn(&str) -> String,
}

fn every_row(_: &str) -> String {
    String::new()
}

fn ratchet_list() -> String {
    format!(
        "({})",
        ratchet_labels()
            .iter()
            .map(|label| format!("X'{}'", hex::encode(label)))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Commit-derived OpenMLS state, without the per-message ratchet.
fn openmls_rows(row: &str) -> String {
    format!(
        "{row}.group_key IS NOT NULL AND {row}.label NOT IN {}",
        ratchet_list()
    )
}

/// A commit's message row matters only while convergence has withdrawn it:
/// undelivered-commit status skips withdrawn commits.
fn withdrawn_messages(row: &str) -> String {
    format!(
        "{row}.state IN ({}, {})",
        message_state_to_i64(MessageState::EpochInvalidated),
        message_state_to_i64(MessageState::ConvergenceDeferred),
    )
}

/// A stored KeyPackage bundle. Every row is keyed from its own label, so the
/// rows this leaves out never hold a bundle's storage key.
fn key_package_bundles(row: &str) -> String {
    format!("{row}.label = X'{}'", hex::encode(key_package_label()))
}

/// Rows of a table that matter, as a condition on `{row}`; empty for every
/// row.
type Rows = fn(&str) -> String;

/// Every table the owned KeyPackage list reads, with the rows of it that
/// matter. A REPLACE deletes a row of the table it writes, which these count
/// whole, so no row a REPLACE deletes goes uncounted.
fn key_package_tables() -> [(&'static str, Rows); 2] {
    [
        ("openmls_values", key_package_bundles),
        ("cgka_private_key_packages", every_row),
    ]
}

/// Every table the account's history notices read, counted whole: the Gen-3
/// epoch-gap table (parked epoch-gap notices) and the recovery copies (rejoin
/// notices). A REPLACE deletes a row of the table it writes, so no row a
/// REPLACE deletes goes uncounted.
fn recovery_notice_tables() -> [&'static str; 2] {
    ["account_recovery_epoch_gaps", "account_recovery_copies"]
}

/// Every durable non-cache `Side::App` table that feeds `chat_list_rows` and
/// account projection state (mdk#4517). `TableClass::Cache` tables are excluded
/// because cache rebuilds drop and recreate them; standalone cache rebuilds and
/// repairs call [`note_chat_list_input_write_tx`] once per operation instead.
pub(crate) fn chat_list_input_tables() -> [&'static str; 20] {
    [
        "account_groups",
        "account_group_app_components",
        "account_state",
        "agent_item_expired_targets",
        "app_events",
        "app_event_imports",
        "app_group_reinit_continuity",
        "chat_activity_anchors",
        "chat_list_rows",
        "chat_notification_settings",
        "chat_pin_positions",
        "content_expired_targets",
        "content_removal_legacy_holds",
        "content_removal_validation",
        "conversation_read_state",
        "direct_conversation_members",
        "local_group_deletion_frontiers",
        "local_message_submissions",
        "message_modifier_edges",
        "user_blocks",
    ]
}

/// Record at most one durable bump per transaction to
/// `main.app_chat_list_write_epoch` (and this connection's own `TEMP` counter)
/// for operations that rebuild or repair `TableClass::Cache` tables directly
/// without modifying a triggered durable source table (mdk#4517).
pub(crate) fn note_chat_list_input_write_tx(conn: &Connection) -> StorageResult<()> {
    let already_bumped: bool = conn
        .query_row_cached(
            "SELECT last_bumped_tx = mdk_chat_list_tx_epoch()
               FROM temp._mdk_own_chat_list_write_epoch
              WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .storage()?;
    if already_bumped {
        return Ok(());
    }
    conn.execute_cached(
        "UPDATE main.app_chat_list_write_epoch
            SET generation = generation + 1
          WHERE singleton = 1",
        [],
    )
    .storage()?;
    conn.execute_cached(
        "UPDATE temp._mdk_own_chat_list_write_epoch
            SET bumps = bumps + 1,
                last_bumped_tx = mdk_chat_list_tx_epoch()
          WHERE singleton = 1",
        [],
    )
    .storage()?;
    Ok(())
}

/// Every table a published group answer reads.
fn covered_tables() -> Vec<Covered> {
    WHOLE_ROW_TABLES
        .iter()
        .map(|&(table, column, kind, scope)| Covered {
            table,
            column,
            kind,
            scope,
            rows: every_row,
        })
        .chain([
            Covered {
                table: "openmls_values",
                column: "group_key",
                kind: OPENMLS_GROUP_KEY,
                scope: COMMITTED,
                rows: openmls_rows,
            },
            Covered {
                table: "cgka_messages",
                column: "group_id",
                kind: RAW_ID,
                scope: STATE,
                rows: withdrawn_messages,
            },
            Covered {
                table: "account_groups",
                column: "group_id_hex",
                kind: HEX_ID,
                scope: STATE,
                rows: every_row,
            },
            Covered {
                table: "cgka_group_reinit_lineage",
                column: "predecessor_group_id",
                kind: RAW_ID,
                scope: STATE,
                rows: every_row,
            },
            Covered {
                table: "app_group_reinit_continuity",
                column: "predecessor_group_id_hex",
                kind: HEX_ID,
                scope: STATE,
                rows: every_row,
            },
        ])
        .collect()
}

/// A unique key of a covered table that does not include its group column,
/// as `(column, collation)` pairs; a `None` column is an expression.
type UniqueKey = Vec<(Option<String>, String)>;

/// Every unique key of `table` that leaves out `group_column`: the rowid
/// alias, the primary key and each unique index.
fn keys_without_group(
    conn: &Connection,
    table: &str,
    group_column: &str,
) -> StorageResult<Vec<UniqueKey>> {
    let mut keys = Vec::new();
    let primary: Vec<(String, String)> = conn
        .prepare(&format!(
            "SELECT name, type FROM pragma_table_info('{table}') WHERE pk > 0 ORDER BY pk"
        ))
        .storage()?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .storage()?
        .collect::<Result<_, _>>()
        .storage()?;
    // An INTEGER PRIMARY KEY is the rowid, which has no index of its own.
    if let [(column, kind)] = primary.as_slice()
        && kind.eq_ignore_ascii_case("INTEGER")
        && column != group_column
    {
        keys.push(vec![(Some(column.clone()), "BINARY".to_owned())]);
    }
    let indexes: Vec<String> = conn
        .prepare(&format!(
            "SELECT name FROM pragma_index_list('{table}') WHERE \"unique\" = 1"
        ))
        .storage()?
        .query_map([], |row| row.get(0))
        .storage()?
        .collect::<Result<_, _>>()
        .storage()?;
    for index in indexes {
        let key: UniqueKey = conn
            .prepare(&format!(
                "SELECT name, coll FROM pragma_index_xinfo('{index}') WHERE key = 1 ORDER BY seqno"
            ))
            .storage()?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .storage()?
            .collect::<Result<_, _>>()
            .storage()?;
        if !key
            .iter()
            .any(|(column, _)| column.as_deref() == Some(group_column))
        {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Triggers that count the row a REPLACE would delete. SQLite fires no delete
/// trigger for a row it deletes to resolve a REPLACE conflict (recursive
/// triggers are off), so when a unique key leaves out the group column, the
/// row it deletes may belong to another group than the row written. Before
/// the write, each trigger notes the group of any row that holds the new key.
/// A key with an expression column moves every group on every write.
fn replace_trigger_sql(conn: &Connection) -> StorageResult<String> {
    let mut sql = String::new();
    for covered in covered_tables() {
        let table = covered.table;
        for (index, key) in keys_without_group(conn, table, covered.column)?
            .into_iter()
            .enumerate()
        {
            let name = format!("mdk_group_writes_{table}_replace_{index}");
            let columns: Option<Vec<(String, String)>> = key
                .into_iter()
                .map(|(column, collation)| column.map(|column| (column, collation)))
                .collect();
            let Some(columns) = columns else {
                let every = format!("{FUNCTION}({}, {EVERY_GROUP}, NULL)", covered.scope);
                sql.push_str(&format!(
                    "CREATE TEMP TRIGGER {name}_insert BEFORE INSERT ON main.{table} BEGIN SELECT {every}; END;\n\
                     CREATE TEMP TRIGGER {name}_update BEFORE UPDATE ON main.{table} BEGIN SELECT {every}; END;\n"
                ));
                continue;
            };
            let mut matches: Vec<String> = columns
                .iter()
                .map(|(column, collation)| {
                    format!("existing.{column} = NEW.{column} COLLATE {collation}")
                })
                .collect();
            let rows = (covered.rows)("existing");
            if !rows.is_empty() {
                matches.push(format!("({rows})"));
            }
            let lookup = format!(
                "SELECT {FUNCTION}({}, {}, existing.{}) FROM main.{table} AS existing WHERE {};",
                covered.scope,
                covered.kind,
                covered.column,
                matches.join(" AND ")
            );
            let moved = columns
                .iter()
                .map(|(column, _)| format!("NEW.{column} IS NOT OLD.{column}"))
                .collect::<Vec<_>>()
                .join(" OR ");
            sql.push_str(&format!(
                "CREATE TEMP TRIGGER {name}_insert BEFORE INSERT ON main.{table} BEGIN {lookup} END;\n\
                 CREATE TEMP TRIGGER {name}_update BEFORE UPDATE ON main.{table} WHEN {moved} BEGIN {lookup} END;\n"
            ));
        }
    }
    Ok(sql)
}

/// Every table a published group answer reads, with the column that names
/// the group and the scope a write moves.
const WHOLE_ROW_TABLES: &[(&str, &str, i64, i64)] = &[
    ("cgka_groups", "id", RAW_ID, COMMITTED),
    // The roster revision A records (mdk#3273 PR 6). Every change to a
    // roster's members moves its revision in the same transaction, so the
    // member rows need no triggers of their own.
    ("cgka_committed_rosters", "group_id", RAW_ID, STATE),
    ("cgka_convergence_passes", "group_id", RAW_ID, STATE),
    ("cgka_disband_requests", "group_id", RAW_ID, STATE),
    ("cgka_disband_candidates", "group_id", RAW_ID, STATE),
    ("cgka_disband_tombstones", "group_id", RAW_ID, STATE),
    ("cgka_outbound_fanout", "group_id", RAW_ID, STATE),
    ("cgka_commit_refusals", "group_id", RAW_ID, STATE),
    ("cgka_changes_not_delivered", "group_id", RAW_ID, STATE),
    ("cgka_group_maintenance", "group_id", RAW_ID, STATE),
    ("cgka_maintenance_obligations", "group_id", RAW_ID, STATE),
    ("cgka_group_evolutions", "group_id", RAW_ID, STATE),
    ("cgka_transport_fanout", "group_id", RAW_ID, STATE),
    ("device_groups", "group_id_hex", HEX_ID, STATE),
    // Invitation recovery, which a group's recovery status reads: rejoin
    // offers, fresh-material reinvites, and rejoin progress.
    ("cgka_welcomes", "group_id", RAW_ID, STATE),
    ("cgka_own_commit_intents", "group_id", RAW_ID, STATE),
    ("cgka_group_rejoin", "group_id", RAW_ID, STATE),
];

fn trigger_sql() -> String {
    let mut sql = String::new();
    let mut trigger = |name: &str, event: &str, table: &str, when: &str, calls: &[String]| {
        let when = if when.is_empty() {
            String::new()
        } else {
            format!(" WHEN {when}")
        };
        let body: String = calls
            .iter()
            .map(|call| format!(" SELECT {call};"))
            .collect();
        sql.push_str(&format!(
            "CREATE TEMP TRIGGER mdk_group_writes_{name} AFTER {event} ON main.{table}{when} BEGIN{body} END;\n"
        ));
    };
    let call =
        |scope: i64, kind: i64, column: &str| format!("{FUNCTION}({scope}, {kind}, {column})");

    for (table, column, kind, scope) in WHOLE_ROW_TABLES {
        let new = call(*scope, *kind, &format!("NEW.{column}"));
        let old = call(*scope, *kind, &format!("OLD.{column}"));
        trigger(
            &format!("{table}_insert"),
            "INSERT",
            table,
            "",
            std::slice::from_ref(&new),
        );
        trigger(
            &format!("{table}_update"),
            "UPDATE",
            table,
            "",
            &[old.clone(), new],
        );
        trigger(&format!("{table}_delete"), "DELETE", table, "", &[old]);
    }

    // Commit-derived OpenMLS state, without the per-message ratchet.
    let mls = |row: &str| {
        (
            openmls_rows(row),
            call(COMMITTED, OPENMLS_GROUP_KEY, &format!("{row}.group_key")),
        )
    };
    let (new_when, new) = mls("NEW");
    let (old_when, old) = mls("OLD");
    trigger(
        "openmls_insert",
        "INSERT",
        "openmls_values",
        &new_when,
        std::slice::from_ref(&new),
    );
    trigger(
        "openmls_update",
        "UPDATE",
        "openmls_values",
        &format!("({old_when}) OR ({new_when})"),
        &[old.clone(), new],
    );
    trigger(
        "openmls_delete",
        "DELETE",
        "openmls_values",
        &old_when,
        &[old],
    );

    // A commit's message row matters only while convergence has withdrawn it.
    let new = call(STATE, RAW_ID, "NEW.group_id");
    let old = call(STATE, RAW_ID, "OLD.group_id");
    trigger(
        "messages_insert",
        "INSERT",
        "cgka_messages",
        &withdrawn_messages("NEW"),
        std::slice::from_ref(&new),
    );
    trigger(
        "messages_update",
        "UPDATE",
        "cgka_messages",
        &format!(
            "{} OR {}",
            withdrawn_messages("OLD"),
            withdrawn_messages("NEW")
        ),
        &[old.clone(), new],
    );
    trigger(
        "messages_delete",
        "DELETE",
        "cgka_messages",
        &withdrawn_messages("OLD"),
        &[old],
    );

    // The owned KeyPackage list's inputs, counted apart from every group.
    let key_packages = call(STATE, KEY_PACKAGES, "NULL");
    for (table, rows) in key_package_tables() {
        let (new_when, old_when) = (rows("NEW"), rows("OLD"));
        let either = if new_when.is_empty() {
            String::new()
        } else {
            format!("({old_when}) OR ({new_when})")
        };
        for (event, when) in [
            ("INSERT", new_when),
            ("UPDATE", either),
            ("DELETE", old_when),
        ] {
            trigger(
                &format!("key_packages_{table}_{}", event.to_ascii_lowercase()),
                event,
                table,
                &when,
                std::slice::from_ref(&key_packages),
            );
        }
    }

    // The history notices' inputs, counted apart from every group.
    let recovery_notices = call(STATE, RECOVERY_NOTICES, "NULL");
    for table in recovery_notice_tables() {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            trigger(
                &format!("recovery_notices_{table}_{}", event.to_ascii_lowercase()),
                event,
                table,
                "",
                std::slice::from_ref(&recovery_notices),
            );
        }
    }

    // A published answer reads the saved row's standing (`group_standing`):
    // the roster overlays its self membership, and co-members judge the
    // group by it. The rest of the row is the in-memory mirror's.
    let new = call(STATE, HEX_ID, "NEW.group_id_hex");
    let old = call(STATE, HEX_ID, "OLD.group_id_hex");
    trigger(
        "account_groups_insert",
        "INSERT",
        "account_groups",
        "",
        std::slice::from_ref(&new),
    );
    let moved = std::iter::once("group_id_hex")
        .chain(GROUP_STANDING_COLUMNS)
        .map(|column| format!("OLD.{column} IS NOT NEW.{column}"))
        .collect::<Vec<_>>()
        .join(" OR ");
    trigger(
        "account_groups_update",
        "UPDATE",
        "account_groups",
        &moved,
        &[old.clone(), new],
    );
    trigger(
        "account_groups_delete",
        "DELETE",
        "account_groups",
        "",
        &[old],
    );

    // Lineage edges bind two groups (predecessor + successor), so every insert,
    // update, delete, or PK/UNIQUE conflict REPLACE counts both endpoints.
    let mut before_triggers = String::new();
    for (table, pred_col, succ_col, kind) in [
        (
            "cgka_group_reinit_lineage",
            "predecessor_group_id",
            "successor_group_id",
            RAW_ID,
        ),
        (
            "app_group_reinit_continuity",
            "predecessor_group_id_hex",
            "successor_group_id_hex",
            HEX_ID,
        ),
    ] {
        let new_pred = call(STATE, kind, &format!("NEW.{pred_col}"));
        let new_succ = call(STATE, kind, &format!("NEW.{succ_col}"));
        let old_pred = call(STATE, kind, &format!("OLD.{pred_col}"));
        let old_succ = call(STATE, kind, &format!("OLD.{succ_col}"));
        trigger(
            &format!("{table}_insert"),
            "INSERT",
            table,
            "",
            &[new_pred.clone(), new_succ.clone()],
        );
        trigger(
            &format!("{table}_update"),
            "UPDATE",
            table,
            "",
            &[old_pred.clone(), old_succ.clone(), new_pred, new_succ],
        );
        trigger(
            &format!("{table}_delete"),
            "DELETE",
            table,
            "",
            &[old_pred, old_succ],
        );
        let existing_succ = format!(
            "SELECT {FUNCTION}({STATE}, {kind}, existing.{succ_col}) FROM main.{table} AS existing WHERE existing.{pred_col} = NEW.{pred_col} COLLATE BINARY;"
        );
        before_triggers.push_str(&format!(
            "CREATE TEMP TRIGGER mdk_group_writes_{table}_replace_pred_insert BEFORE INSERT ON main.{table} BEGIN {existing_succ} END;\n\
             CREATE TEMP TRIGGER mdk_group_writes_{table}_replace_pred_update BEFORE UPDATE ON main.{table} WHEN NEW.{pred_col} IS NOT OLD.{pred_col} BEGIN {existing_succ} END;\n"
        ));
    }
    sql.push_str(&before_triggers);

    // Durable non-cache chat-list / app-projection inputs: bump durable
    // `main.app_chat_list_write_epoch` and `temp._mdk_own_chat_list_write_epoch`
    // at most once per transaction so multi-row writes pay O(1) durable writes,
    // rollbacks/savepoints undo both atomically, protocol-only sibling commits
    // leave the epoch unchanged, and concurrent external OS-process writes are
    // never masked (mdk#4517).
    for table in chat_list_input_tables() {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            sql.push_str(&format!(
                "CREATE TEMP TRIGGER mdk_group_writes_chat_list_{table}_{} \
                 AFTER {event} ON main.{table} \
                 WHEN (SELECT last_bumped_tx FROM temp._mdk_own_chat_list_write_epoch WHERE singleton = 1) != {CHAT_LIST_TX_EPOCH_FN}() \
                 BEGIN \
                     UPDATE main.app_chat_list_write_epoch SET generation = generation + 1 WHERE singleton = 1; \
                     UPDATE temp._mdk_own_chat_list_write_epoch SET bumps = bumps + 1, last_bumped_tx = {CHAT_LIST_TX_EPOCH_FN}() WHERE singleton = 1; \
                 END;\n",
                event.to_ascii_lowercase()
            ));
        }
    }

    sql
}

#[cfg(test)]
mod tests {
    use super::expect_uncounted_writes_for_test;
    use crate::SqliteAccountStorage;
    use crate::protocol::openmls_storage::{mls_group_key, ratchet_labels};
    use cgka_traits::storage::{GroupWriteGeneration, StorageProvider};
    use cgka_traits::types::GroupId;
    use std::sync::{Arc, Mutex};

    fn generation(storage: &SqliteAccountStorage, group: &GroupId) -> GroupWriteGeneration {
        storage.group_write_generation(group).unwrap()
    }

    fn write_openmls(storage: &SqliteAccountStorage, group: &GroupId, label: &[u8], key: &str) {
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value)
                 VALUES (1, ?1, ?2, ?3, X'00')",
                rusqlite::params![label, key.as_bytes(), mls_group_key(group).unwrap()],
            )
            .unwrap();
    }

    /// Commit-derived OpenMLS state moves both scopes of the group its key
    /// names and of no other group, including when an update moves a row out
    /// of it. The application-message ratchet moves neither, so ingesting a
    /// message leaves the group's answers cached.
    #[test]
    fn openmls_rows_move_their_group_unless_they_are_the_message_ratchet() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let group = GroupId::new(vec![1; 16]);
        let other = GroupId::new(vec![2; 16]);
        let before = generation(&storage, &group);

        write_openmls(&storage, &group, b"tree", "tree");
        let committed = generation(&storage, &group);
        assert!(committed.state > before.state);
        assert!(committed.committed > before.committed);
        assert_eq!(
            generation(&storage, &other),
            GroupWriteGeneration::default()
        );

        for (index, label) in ratchet_labels().into_iter().enumerate() {
            write_openmls(&storage, &group, label, &format!("ratchet-{index}"));
        }
        assert_eq!(generation(&storage, &group), committed);

        // An update counts the row it leaves as well as the one it makes.
        storage
            .lock()
            .unwrap()
            .execute(
                "UPDATE openmls_values SET label = ?1 WHERE storage_key = ?2",
                rusqlite::params![ratchet_labels()[0], b"tree".as_slice()],
            )
            .unwrap();
        assert!(generation(&storage, &group).committed > committed.committed);
    }

    #[test]
    fn reinit_lineage_writes_move_both_endpoints_including_replace_collisions() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let g1 = GroupId::new(vec![1; 16]);
        let g2 = GroupId::new(vec![2; 16]);
        let g3 = GroupId::new(vec![3; 16]);
        let g4 = GroupId::new(vec![4; 16]);
        let untouched = GroupId::new(vec![9; 16]);

        let before = (
            generation(&storage, &g1).state,
            generation(&storage, &g2).state,
            generation(&storage, &untouched).state,
        );
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_group_reinit_lineage
                 (predecessor_group_id, successor_group_id, old_group_epoch, new_ciphersuite, authenticated_at)
                 VALUES (?1, ?2, 4, 33, 100)",
                rusqlite::params![g1.as_slice(), g2.as_slice()],
            )
            .unwrap();
        assert!(generation(&storage, &g1).state > before.0);
        assert!(generation(&storage, &g2).state > before.1);
        assert_eq!(generation(&storage, &untouched).state, before.2);

        // Collision on PK(predecessor_group_id): replacing (g1 -> g2) with (g1 -> g3) moves g2 too.
        let before_g2 = generation(&storage, &g2).state;
        let before_g3 = generation(&storage, &g3).state;
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO cgka_group_reinit_lineage
                 (predecessor_group_id, successor_group_id, old_group_epoch, new_ciphersuite, authenticated_at)
                 VALUES (?1, ?2, 5, 33, 200)",
                rusqlite::params![g1.as_slice(), g3.as_slice()],
            )
            .unwrap();
        assert!(generation(&storage, &g2).state > before_g2);
        assert!(generation(&storage, &g3).state > before_g3);

        // Collision on UNIQUE(successor_group_id): replacing (g1 -> g3) with (g4 -> g3) moves g1 too.
        let before_g1 = generation(&storage, &g1).state;
        let before_g4 = generation(&storage, &g4).state;
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO cgka_group_reinit_lineage
                 (predecessor_group_id, successor_group_id, old_group_epoch, new_ciphersuite, authenticated_at)
                 VALUES (?1, ?2, 6, 33, 300)",
                rusqlite::params![g4.as_slice(), g3.as_slice()],
            )
            .unwrap();
        assert!(generation(&storage, &g1).state > before_g1);
        assert!(generation(&storage, &g4).state > before_g4);

        // Repeat for app_group_reinit_continuity (HEX_ID two-endpoint table).
        let app_before = (
            generation(&storage, &g1).state,
            generation(&storage, &g2).state,
            generation(&storage, &untouched).state,
        );
        let (h1, h2, h3, h4) = (
            hex::encode(g1.as_slice()),
            hex::encode(g2.as_slice()),
            hex::encode(g3.as_slice()),
            hex::encode(g4.as_slice()),
        );
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO app_group_reinit_continuity
                 (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES (?1, ?2, 4, 33, 100)",
                rusqlite::params![&h1, &h2],
            )
            .unwrap();
        assert!(generation(&storage, &g1).state > app_before.0);
        assert!(generation(&storage, &g2).state > app_before.1);
        assert_eq!(generation(&storage, &untouched).state, app_before.2);

        let before_app_g2 = generation(&storage, &g2).state;
        let before_app_g3 = generation(&storage, &g3).state;
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO app_group_reinit_continuity
                 (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES (?1, ?2, 5, 33, 200)",
                rusqlite::params![&h1, &h3],
            )
            .unwrap();
        assert!(generation(&storage, &g2).state > before_app_g2);
        assert!(generation(&storage, &g3).state > before_app_g3);

        let before_app_g1 = generation(&storage, &g1).state;
        let before_app_g4 = generation(&storage, &g4).state;
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO app_group_reinit_continuity
                 (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES (?1, ?2, 6, 33, 300)",
                rusqlite::params![&h4, &h3],
            )
            .unwrap();
        assert!(generation(&storage, &g1).state > before_app_g1);
        assert!(generation(&storage, &g4).state > before_app_g4);
    }

    fn write_device_group(storage: &SqliteAccountStorage, group: &GroupId) {
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO device_groups (group_id_hex, trust, key_package_ref_hex, recorded_at)
                 VALUES (?1, 'untrusted', NULL, 0)",
                [hex::encode(group.as_slice())],
            )
            .unwrap();
    }

    /// The app's rows for a group move its state scope, not its committed one.
    #[test]
    fn a_device_group_row_moves_only_the_state_scope() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let group = GroupId::new(vec![3; 16]);
        let before = generation(&storage, &group);

        write_device_group(&storage, &group);
        let after = generation(&storage, &group);
        assert!(after.state > before.state);
        assert_eq!(after.committed, before.committed);
    }

    /// Invitation recovery's rows, which a group's recovery status reads
    /// (rejoin offers, fresh-material reinvites, rejoin progress and the
    /// failure flag), move their group's state scope on every write, and
    /// neither its committed scope nor another group.
    #[test]
    fn invitation_recovery_rows_move_only_their_groups_state_scope() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let group = GroupId::new(vec![11; 16]);
        let other = GroupId::new(vec![12; 16]);
        insert_group(&storage, &group);
        insert_group(&storage, &other);
        for sql in [
            "INSERT INTO cgka_welcomes (message_id, group_id, record) VALUES (x'01', ?1, x'00')",
            "UPDATE cgka_welcomes SET record = x'01' WHERE group_id = ?1",
            "DELETE FROM cgka_welcomes WHERE group_id = ?1",
            "INSERT INTO cgka_own_commit_intents (commit_id, group_id, insert_order, record)
             VALUES (x'02', ?1, 1, x'00')",
            "UPDATE cgka_own_commit_intents SET record = x'01' WHERE group_id = ?1",
            "DELETE FROM cgka_own_commit_intents WHERE group_id = ?1",
            "INSERT INTO cgka_group_rejoin (group_id, role, request_id, record)
             VALUES (?1, 0, zeroblob(32), x'00')",
            "UPDATE cgka_group_rejoin SET record = x'01' WHERE group_id = ?1",
            "DELETE FROM cgka_group_rejoin WHERE group_id = ?1",
        ] {
            let before = generation(&storage, &group);
            let other_before = generation(&storage, &other);
            let written = storage
                .lock()
                .unwrap()
                .execute(sql, [group.as_slice()])
                .unwrap();
            assert_eq!(written, 1, "{sql}");
            let after = generation(&storage, &group);
            assert!(after.state > before.state, "{sql}");
            assert_eq!(after.committed, before.committed, "{sql}");
            assert_eq!(generation(&storage, &other), other_before, "{sql}");
        }
    }

    /// A records each group's committed roster revision (mdk#3273 PR 6), so
    /// the hydration backfill's roster write, which writes no record, moves
    /// its group's state scope and no other group's. A write that finds the
    /// roster already there writes nothing and moves nothing.
    #[test]
    fn a_committed_roster_write_moves_only_its_groups_state_scope() {
        use cgka_traits::storage::{CommittedMembers, CommittedRosterStorage};
        use cgka_traits::types::MemberId;

        let storage = SqliteAccountStorage::in_memory().unwrap();
        let group = GroupId::new(vec![13; 16]);
        let other = GroupId::new(vec![14; 16]);
        insert_group(&storage, &group);
        insert_group(&storage, &other);
        let before = generation(&storage, &group);
        let other_before = generation(&storage, &other);
        let members = CommittedMembers::from_ids([MemberId::new(vec![1; 32])]);

        storage.put_committed_roster(&group, &members).unwrap();
        let recorded = generation(&storage, &group);
        assert!(recorded.state > before.state);
        assert_eq!(recorded.committed, before.committed);
        assert_eq!(generation(&storage, &other), other_before);

        storage.put_committed_roster(&group, &members).unwrap();
        assert_eq!(
            generation(&storage, &group),
            recorded,
            "a roster write that changed nothing moved its group"
        );
    }

    /// A published answer reads a group's saved row only through its
    /// standing (`group_standing`), so a change to any fact of the standing
    /// moves the group's state count, and the group's entry rebuilds at the
    /// next publish (mdk#3273 PR 4). A write to the rest of the row, which
    /// answers take from the in-memory mirror, moves nothing. A new fact of
    /// the standing fails to compile here until it has its write.
    #[test]
    fn every_fact_of_a_saved_group_standing_moves_its_group() {
        use crate::{SelfMembership, StoredGroupStanding};

        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let group = GroupId::new(vec![4; 16]);
        let group_hex = hex::encode(group.as_slice());
        let execute = |sql: &str| {
            storage.lock().unwrap().execute(sql, [&group_hex]).unwrap();
        };
        let standing = || app.group_standing(&group_hex).unwrap();
        let moved = |seen: &mut GroupWriteGeneration, write: &str| {
            let now = generation(&storage, &group);
            assert!(now.state > seen.state, "{write} moved no count");
            assert_eq!(
                now.committed, seen.committed,
                "{write} moved the committed scope"
            );
            *seen = now;
        };
        let mut seen = generation(&storage, &group);

        execute(
            "INSERT INTO account_groups (group_id_hex, endpoint, updated_at) VALUES (?1, '', 0)",
        );
        moved(&mut seen, "the row's insert");
        let StoredGroupStanding {
            self_membership,
            pending_confirmation,
        } = standing().expect("the row is saved");
        assert_eq!(self_membership, SelfMembership::Member);
        assert!(!pending_confirmation);

        app.set_group_self_membership(&group_hex, SelfMembership::Left)
            .unwrap();
        assert_eq!(standing().unwrap().self_membership, SelfMembership::Left);
        moved(&mut seen, "a self membership change");

        execute("UPDATE account_groups SET pending_confirmation = 1 WHERE group_id_hex = ?1");
        assert!(standing().unwrap().pending_confirmation);
        moved(&mut seen, "a pending confirmation change");

        execute("UPDATE account_groups SET reinitialized = 1 WHERE group_id_hex = ?1");
        moved(&mut seen, "a reinitialized transition");

        execute(
            "UPDATE account_groups SET profile_name = 'renamed', archived = 1, updated_at = 1
             WHERE group_id_hex = ?1",
        );
        assert_eq!(
            generation(&storage, &group),
            seen,
            "a write outside the standing moved the group"
        );

        execute("DELETE FROM account_groups WHERE group_id_hex = ?1");
        assert_eq!(standing(), None);
        moved(&mut seen, "the row's delete");
    }

    /// Every connection this process opens on a database file counts into
    /// one generation, and a write moves it only once committed: until then
    /// another connection reads the state before the write, under the count
    /// from before it.
    #[test]
    fn a_write_moves_the_files_count_once_another_connection_can_read_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("group-writes.sqlite");
        let open = || {
            SqliteAccountStorage::from_connection_with_options(
                rusqlite::Connection::open(&path).unwrap(),
                crate::SqliteStorageOptions::default(),
            )
            .unwrap()
        };
        let engine = open();
        let app = open();
        assert!(!engine.shares_connection_with(&app));
        let group = GroupId::new(vec![4; 16]);
        let before = generation(&engine, &group);
        let writes = engine.write_count();

        app.lock().unwrap().execute_batch("BEGIN").unwrap();
        write_device_group(&app, &group);
        assert_eq!(generation(&engine, &group), before);
        assert_eq!(engine.write_count(), writes);

        app.lock().unwrap().execute_batch("COMMIT").unwrap();
        assert!(generation(&engine, &group).state > before.state);
        assert!(engine.write_count() > writes);
    }

    fn open_file(path: &std::path::Path) -> SqliteAccountStorage {
        SqliteAccountStorage::from_connection_with_options(
            rusqlite::Connection::open(path).unwrap(),
            crate::SqliteStorageOptions::default(),
        )
        .unwrap()
    }

    fn execute(storage: &SqliteAccountStorage, sql: &str) {
        storage.lock().unwrap().execute_batch(sql).unwrap();
    }

    /// Two paths to one database file are one file: their handles share one
    /// count, or a write through one would leave the other's answers cached.
    #[cfg(unix)]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test fixture creates a directory under a temporary directory"
    )]
    fn every_path_to_a_database_file_shares_one_count() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let path = real.join("group-writes.sqlite");
        let first = open_file(&path);
        // Move everything into the main file: a hard link has its own WAL.
        execute(&first, "PRAGMA wal_checkpoint(TRUNCATE);");
        let hard_link = directory.path().join("hard-link.sqlite");
        std::fs::hard_link(&path, &hard_link).unwrap();
        let symlinked = directory.path().join("symlinked");
        std::os::unix::fs::symlink(&real, &symlinked).unwrap();

        for other in [hard_link, symlinked.join("group-writes.sqlite")] {
            let second = open_file(&other);
            assert!(!first.shares_connection_with(&second));
            assert!(
                first.group_writes.shares_counts_with(&second.group_writes),
                "{other:?}"
            );
        }
    }

    /// The schema gate. A write a trigger does not see would leave a group's
    /// answers cached, so every way SQLite writes a covered table must be
    /// counted:
    /// - each covered table has its own insert, update and delete triggers;
    /// - only covered tables write covered tables, through a foreign-key
    ///   action or a persistent trigger, so every cascade and trigger write
    ///   starts at a counted write too;
    /// - every foreign-key action into a covered table is keyed by the group
    ///   on both sides, so a cascade moves the group its parent's write does;
    /// - every unique key that leaves out the group column has its
    ///   REPLACE-conflict triggers, and none is an expression;
    /// - each table the owned KeyPackage list reads has its own insert,
    ///   update and delete triggers on the KeyPackage count, and each table
    ///   the history notices read has its own on the recovery-notice count.
    #[test]
    fn every_write_into_a_covered_table_is_counted() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let conn = storage.lock().unwrap();
        let strings = |sql: &str| -> Vec<Vec<String>> {
            let mut statement = conn.prepare(sql).unwrap();
            let width = statement.column_count();
            statement
                .query_map([], |row| {
                    (0..width)
                        .map(|index| Ok(row.get::<_, Option<String>>(index)?.unwrap_or_default()))
                        .collect()
                })
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let covered = super::covered_tables();
        let group_column = |table: &str| {
            covered
                .iter()
                .find(|covered| covered.table == table)
                .map(|covered| covered.column)
        };

        let counting = strings(
            "SELECT tbl_name, sql FROM sqlite_temp_master
             WHERE type = 'trigger' AND name LIKE 'mdk_group_writes_%'",
        );
        for covered in &covered {
            for event in ["INSERT", "UPDATE", "DELETE"] {
                assert!(
                    counting.iter().any(|row| row[0] == covered.table
                        && row[1].contains(&format!("AFTER {event} ON main.{}", covered.table))),
                    "{} has no {event} trigger",
                    covered.table
                );
            }
        }
        for (table, _) in super::key_package_tables() {
            for event in ["INSERT", "UPDATE", "DELETE"] {
                let name = format!(
                    "mdk_group_writes_key_packages_{table}_{} AFTER {event} ON main.{table}",
                    event.to_ascii_lowercase()
                );
                assert!(
                    counting
                        .iter()
                        .any(|row| row[0] == table && row[1].contains(&name)),
                    "{table} has no KeyPackage {event} trigger"
                );
            }
        }
        for table in super::recovery_notice_tables() {
            for event in ["INSERT", "UPDATE", "DELETE"] {
                let name = format!(
                    "mdk_group_writes_recovery_notices_{table}_{} AFTER {event} ON main.{table} BEGIN",
                    event.to_ascii_lowercase()
                );
                assert!(
                    counting
                        .iter()
                        .any(|row| row[0] == table && row[1].contains(&name)),
                    "{table} has no recovery-notice {event} trigger"
                );
            }
        }
        let chat_list_tables = super::chat_list_input_tables();
        for table in chat_list_tables {
            for event in ["INSERT", "UPDATE", "DELETE"] {
                let name = format!(
                    "mdk_group_writes_chat_list_{table}_{} AFTER {event} ON main.{table} WHEN",
                    event.to_ascii_lowercase()
                );
                assert!(
                    counting
                        .iter()
                        .any(|row| row[0] == table && row[1].contains(&name)),
                    "{table} has no chat-list {event} trigger"
                );
            }
        }

        // Which tables write which: foreign-key actions and persistent
        // trigger bodies.
        let mut writers: Vec<(String, String)> = Vec::new();
        for table in strings("SELECT name FROM sqlite_master WHERE type = 'table'") {
            let table = &table[0];
            for fk in strings(&format!(
                "SELECT \"table\", \"from\", \"to\", on_update, on_delete
                 FROM pragma_foreign_key_list('{table}')"
            )) {
                let acts = |action: &str| !matches!(action, "NO ACTION" | "RESTRICT");
                if !(acts(&fk[3]) || acts(&fk[4])) {
                    continue;
                }
                writers.push((fk[0].clone(), table.clone()));
                if let Some(child_group) = group_column(table) {
                    let parent_group = group_column(&fk[0])
                        .unwrap_or_else(|| panic!("{table} cascades from uncovered {}", fk[0]));
                    let to = if fk[2].is_empty() {
                        strings(&format!(
                            "SELECT name FROM pragma_table_info('{}') WHERE pk = 1",
                            fk[0]
                        ))[0][0]
                            .clone()
                    } else {
                        fk[2].clone()
                    };
                    assert_eq!(
                        (fk[1].as_str(), to.as_str()),
                        (child_group, parent_group),
                        "{table}'s cascade from {} is not keyed by the group",
                        fk[0]
                    );
                }
            }
        }
        for trigger in strings("SELECT tbl_name, sql FROM sqlite_master WHERE type = 'trigger'") {
            let sql = trigger[1].to_ascii_lowercase().replace("main.", "");
            let words: Vec<&str> = sql
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|word| !word.is_empty())
                .skip_while(|word| *word != "begin")
                .collect();
            assert!(!words.is_empty(), "{} has no body", trigger[0]);
            for (index, word) in words.iter().enumerate() {
                let target = match *word {
                    "into" => words.get(index + 1),
                    "delete" => words.get(index + 2),
                    "update" => match words.get(index + 1) {
                        Some(&"or") => words.get(index + 3),
                        Some(&"set") => None,
                        other => other,
                    },
                    _ => None,
                };
                if let Some(target) = target {
                    writers.push((trigger[0].clone(), (*target).to_owned()));
                }
            }
        }
        for (writer, written) in &writers {
            if group_column(written).is_some() {
                assert!(
                    group_column(writer).is_some(),
                    "{writer} writes covered {written} but is not covered"
                );
            }
            if chat_list_tables.contains(&written.as_str()) {
                let writer_owner = crate::base::table_owners::TABLE_OWNERS
                    .iter()
                    .find(|&&(name, _, _)| name == writer);
                let writer_is_cache = matches!(
                    writer_owner,
                    Some(&(_, _, crate::base::table_owners::TableClass::Cache))
                );
                // Protocol lifecycle tables (`cgka_leave_requests`,
                // `cgka_disband_*`) update `chat_list_rows` via persistent
                // triggers, which fire `chat_list_rows`'s own TEMP trigger
                // without counting unrelated protocol-only writes.
                let writer_is_protocol_trigger_into_rows = written == "chat_list_rows"
                    && matches!(
                        writer_owner,
                        Some(&(_, crate::base::table_owners::Side::Protocol, _))
                    );
                assert!(
                    writer_is_cache
                        || writer_is_protocol_trigger_into_rows
                        || chat_list_tables.contains(&writer.as_str()),
                    "{writer} writes chat-list input table {written} but is not in chat_list_input_tables()"
                );
            }
        }

        for covered in &covered {
            let keys = super::keys_without_group(&conn, covered.table, covered.column).unwrap();
            assert!(
                keys.iter()
                    .all(|key| key.iter().all(|(column, _)| column.is_some())),
                "{} has a unique expression key",
                covered.table
            );
            for index in 0..keys.len() {
                for event in ["insert", "update"] {
                    let name =
                        format!("mdk_group_writes_{}_replace_{index}_{event}", covered.table);
                    assert_eq!(
                        strings(&format!(
                            "SELECT name FROM sqlite_temp_master WHERE name = '{name}'"
                        ))
                        .len(),
                        1,
                        "{name}"
                    );
                }
            }
        }
    }

    /// A REPLACE deletes the row that held its key without a delete
    /// trigger. When the key leaves out the group, that row's group moves too.
    #[test]
    fn a_replace_moves_the_group_of_the_row_it_deletes() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let replaced = GroupId::new(vec![5; 16]);
        let writer = GroupId::new(vec![6; 16]);
        write_openmls(&storage, &replaced, b"tree", "shared-key");
        let before = generation(&storage, &replaced);

        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO openmls_values
                     (provider_version, label, storage_key, group_key, value)
                 VALUES (1, ?1, ?2, ?3, X'01')",
                rusqlite::params![
                    b"tree".as_slice(),
                    "shared-key".as_bytes(),
                    mls_group_key(&writer).unwrap()
                ],
            )
            .unwrap();
        let after = generation(&storage, &replaced);
        assert!(after.committed > before.committed);
    }

    /// The owned KeyPackage list's inputs move the KeyPackage count, and
    /// nothing else does: every write to a stored bundle (an insert, a
    /// replace, an update to or from the KeyPackage label, a delete) and to
    /// an issued private KeyPackage moves it; a group's write and a row of
    /// another label with no group do not, so a send leaves the list cached.
    #[test]
    fn only_a_write_to_a_key_package_input_moves_the_key_package_count() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let mut count = storage.key_package_write_count();
        let mut moved = || {
            let now = storage.key_package_write_count();
            std::mem::replace(&mut count, now) != now
        };
        let group = GroupId::new(vec![12; 16]);
        write_openmls(&storage, &group, b"tree", "tree");
        write_device_group(&storage, &group);
        assert!(!moved(), "a group's write");

        for (sql, moves) in [
            (
                "INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value)
                 VALUES (1, CAST('SignatureKeyPair' AS BLOB), x'01', NULL, x'00')",
                false,
            ),
            (
                "INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value)
                 VALUES (1, CAST('KeyPackage' AS BLOB), x'02', NULL, x'00')",
                true,
            ),
            (
                "INSERT OR REPLACE INTO openmls_values
                     (provider_version, label, storage_key, group_key, value)
                 VALUES (1, CAST('KeyPackage' AS BLOB), x'02', NULL, x'01')",
                true,
            ),
            (
                "UPDATE openmls_values SET label = CAST('KeyPackage' AS BLOB)
                 WHERE storage_key = x'01'",
                true,
            ),
            (
                "UPDATE openmls_values SET label = CAST('SignatureKeyPair' AS BLOB)
                 WHERE storage_key = x'02'",
                true,
            ),
            (
                "UPDATE openmls_values SET value = x'02' WHERE storage_key = x'02'",
                false,
            ),
            ("DELETE FROM openmls_values WHERE storage_key = x'01'", true),
            (
                "INSERT INTO cgka_private_key_packages VALUES (x'aa', 1, x'00')",
                true,
            ),
            (
                "INSERT OR REPLACE INTO cgka_private_key_packages VALUES (x'aa', 2, x'00')",
                true,
            ),
            ("UPDATE cgka_private_key_packages SET issued_at = 3", true),
            ("DELETE FROM cgka_private_key_packages", true),
        ] {
            execute(&storage, sql);
            assert_eq!(moved(), moves, "{sql}");
        }
    }

    /// The recovery-notice count moves on every write to the history
    /// notices' inputs and on nothing else: an insert, an upsert, an update
    /// of any column and a delete of a recovery obligation or a recovery
    /// copy, and an obligation deleted by its group's cascade, move it; a
    /// group's write and a KeyPackage write do not, so a message or a send
    /// leaves the notices cached.
    #[test]
    fn only_a_write_to_a_recovery_notice_input_moves_the_recovery_notice_count() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let mut count = storage.recovery_notice_write_count();
        let mut moved = || {
            let now = storage.recovery_notice_write_count();
            std::mem::replace(&mut count, now) != now
        };
        let group = GroupId::new(vec![13; 16]);
        insert_group(&storage, &group);
        write_openmls(&storage, &group, b"tree", "tree");
        write_device_group(&storage, &group);
        execute(
            &storage,
            "INSERT INTO cgka_private_key_packages VALUES (x'aa', 1, x'00')",
        );
        assert!(!moved(), "a group's write or a KeyPackage write");

        let group_hex = hex::encode(group.as_slice());
        for (sql, moves) in [
            (
                format!(
                    "INSERT INTO account_recovery_epoch_gaps
                         (group_id, stalled_epoch, evidence_floor_epoch, opened_at_ms, updated_at_ms)
                     VALUES (x'{group_hex}', 0, 0, 0, 0)"
                ),
                true,
            ),
            (
                "UPDATE account_recovery_epoch_gaps SET exhausted = 1, parked_at_ms = 2".to_owned(),
                true,
            ),
            ("DELETE FROM account_recovery_epoch_gaps".to_owned(), true),
            (
                format!(
                    "INSERT INTO account_recovery_copies (group_id, install_epoch)
                     VALUES (x'{group_hex}', 0)"
                ),
                true,
            ),
            (
                "UPDATE account_recovery_copies SET floor_seconds = 4, notice_revision = 1,
                     noticed_at_seconds = 4"
                    .to_owned(),
                true,
            ),
            (
                format!(
                    "INSERT OR REPLACE INTO account_recovery_copies (group_id, install_epoch)
                     VALUES (x'{group_hex}', 1)"
                ),
                true,
            ),
            ("DELETE FROM account_recovery_copies".to_owned(), true),
        ] {
            execute(&storage, &sql);
            assert_eq!(moved(), moves, "{sql}");
        }
    }

    fn insert_group(storage: &SqliteAccountStorage, group: &GroupId) {
        storage
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 0, x'00')",
                [group.as_slice()],
            )
            .unwrap();
    }

    /// A cascade and an unkeyed delete count every row they delete, each for
    /// its own group: SQLite runs row triggers for both.
    #[test]
    fn cascades_and_unkeyed_deletes_count_every_row() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let group = GroupId::new(vec![7; 16]);
        let marker = GroupId::new(vec![8; 16]);
        insert_group(&storage, &group);
        for commit in 1u8..=3 {
            storage
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO cgka_disband_candidates (group_id, commit_id, record)
                     VALUES (?1, ?2, x'00')",
                    rusqlite::params![group.as_slice(), [commit].as_slice()],
                )
                .unwrap();
        }
        // The marker's count is the last value handed out.
        write_device_group(&storage, &marker);
        let last = generation(&storage, &marker).state;

        storage
            .lock()
            .unwrap()
            .execute("DELETE FROM cgka_groups WHERE id = ?1", [group.as_slice()])
            .unwrap();
        // The group row and its three cascaded candidates.
        assert_eq!(generation(&storage, &group).state, last + 4);

        let others = [GroupId::new(vec![9; 16]), GroupId::new(vec![10; 16])];
        for other in &others {
            write_device_group(&storage, other);
        }
        let before: Vec<_> = others
            .iter()
            .map(|other| generation(&storage, other))
            .collect();
        execute(&storage, "DELETE FROM device_groups");
        for (other, before) in others.iter().zip(before) {
            assert!(generation(&storage, other).state > before.state);
        }
    }

    /// The safety net: a commit no counted connection made moves every
    /// group, the KeyPackage count and the recovery-notice count, and under
    /// test it panics. Reading the
    /// KeyPackage count runs it. Commits through counted connections and
    /// another counted open explain themselves.
    #[test]
    fn only_an_uncounted_commit_trips_the_data_version_net() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("group-writes.sqlite");
        let engine = open_file(&path);
        let app = open_file(&path);
        let group = GroupId::new(vec![11; 16]);
        engine.write_count();

        write_device_group(&app, &group);
        execute(&app, "BEGIN; DELETE FROM device_groups; COMMIT;");
        let reopened = open_file(&path);
        engine.write_count();
        drop(reopened);

        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.execute_batch(
            "INSERT INTO device_groups (group_id_hex, trust, key_package_ref_hex, recorded_at)
             VALUES ('ff', 'untrusted', NULL, 0)",
        )
        .unwrap();
        let before = {
            let counts = engine.group_writes.lock();
            (counts.writes, counts.key_packages, counts.recovery_notices)
        };
        let recovery_notices = before.2;
        let before = (generation(&engine, &group), before.0, before.1);
        let tripped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            engine.key_package_write_count();
        }));
        assert!(tripped.is_err());
        assert!(generation(&engine, &group).committed > before.0.committed);
        assert!(engine.group_writes.lock().writes > before.1);
        assert!(engine.group_writes.lock().key_packages > before.2);
        assert!(engine.group_writes.lock().recovery_notices > recovery_notices);
    }

    /// SQLite moves another connection's `PRAGMA data_version` without a
    /// commit hook for a WAL truncate (a maintenance pass's, a close's), a
    /// `VACUUM`, and a rollback, in a write or at a drop, whose spill reset a
    /// fully checkpointed WAL. Made through a counted connection, none is an
    /// uncounted writer: the other connection's next count read does not
    /// panic, and every group still moves, as a rebuild costs nothing stale.
    /// A truncate run around the helper is reported.
    #[test]
    fn a_counted_connections_move_without_a_commit_is_not_reported() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("group-writes.sqlite");
        let engine = open_file(&path);
        let app = open_file(&path);
        let group = GroupId::new(vec![15; 16]);
        execute(
            &app,
            "CREATE TABLE spill (bytes BLOB); PRAGMA cache_size = 10;",
        );
        // Measured from after the change: the other connection's read moves
        // every group and the KeyPackage count only if it saw the move.
        let moves_every_group = |change: &str, make: &dyn Fn()| {
            engine.write_count();
            make();
            let before = (
                generation(&engine, &group),
                engine.group_writes.lock().key_packages,
            );
            let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                engine.write_count();
            }));
            assert!(read.is_ok(), "{change} was reported");
            assert!(
                generation(&engine, &group).committed > before.0.committed,
                "{change} moved no group"
            );
            assert!(
                engine.group_writes.lock().key_packages > before.1,
                "{change} moved no KeyPackage count"
            );
        };

        moves_every_group("a truncate", &|| {
            assert!(app.app_storage().truncate_wal().unwrap());
        });
        // A `VACUUM` may renumber rows, so it moves every group itself, but
        // only once the copy is done: a count read while it runs is the old
        // one, so nothing read then is cached under the new count.
        moves_every_group("a vacuum", &|| {
            let before = generation(&app, &group);
            let during = Arc::new(Mutex::new(Vec::new()));
            let (sampled, counter, sampled_group) =
                (Arc::clone(&during), app.group_writes.clone(), group.clone());
            app.lock()
                .unwrap()
                .progress_handler(
                    1,
                    Some(move || {
                        sampled
                            .lock()
                            .unwrap()
                            .push(counter.generation(&sampled_group));
                        false
                    }),
                )
                .unwrap();
            app.app_storage().make_non_incremental_for_test().unwrap();
            app.lock()
                .unwrap()
                .progress_handler(1, None::<fn() -> bool>)
                .unwrap();
            let during = during.lock().unwrap();
            assert!(!during.is_empty());
            assert!(during.iter().all(|seen| *seen == before));
            assert!(generation(&app, &group).committed > before.committed);
        });
        execute(&app, CHECKPOINTED);
        moves_every_group("a rollback", &|| {
            execute(&app, &format!("BEGIN; {SPILL}; ROLLBACK;"));
        });
        // Opened first: an open's own commits would explain the move.
        let dropped = open_file(&path);
        execute(&dropped, &format!("PRAGMA cache_size = 10; {CHECKPOINTED}"));
        let dropped = std::cell::Cell::new(Some(dropped));
        moves_every_group("a drop", &|| {
            let dropped = dropped.take().unwrap();
            execute(&dropped, &format!("BEGIN; {SPILL};"));
        });

        engine.write_count();
        execute(&app, "PRAGMA wal_checkpoint(TRUNCATE)");
        let around = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            engine.write_count();
        }));
        assert!(around.is_err());

        moves_every_group("a close", &|| app.close().unwrap());
    }

    /// Writes more pages than a `cache_size = 10` connection keeps, so the
    /// transaction spills into the WAL before it commits.
    const SPILL: &str = "INSERT INTO spill SELECT randomblob(4000)
         FROM (WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100)
               SELECT i FROM n)";
    /// A spill starts the WAL over when every frame in it is checkpointed.
    const CHECKPOINTED: &str = "INSERT INTO spill VALUES (x'00'); PRAGMA wal_checkpoint;";

    /// A connection dropped with a spilled transaction open notes the
    /// rollback only after its last handle is gone. A check on another
    /// connection in that gap waits for a later read rather than taking the
    /// move for an uncounted writer's, and the next read sees the note.
    #[test]
    fn a_check_waits_out_a_drop_that_has_not_noted_its_rollback() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("group-writes.sqlite");
        let engine = open_file(&path);
        let dropped = open_file(&path);
        let group = GroupId::new(vec![16; 16]);
        execute(
            &dropped,
            &format!("CREATE TABLE spill (bytes BLOB); PRAGMA cache_size = 10; {CHECKPOINTED}"),
        );
        engine.write_count();
        let before = generation(&engine, &group);
        execute(&dropped, &format!("BEGIN; {SPILL};"));

        // Holding the dropped connection's pending notes stops its drop at
        // the rollback note, after its last handle is gone.
        let registration = dropped.connection.downgrade();
        let counter = dropped.group_writes.clone();
        let noting = super::lock(&counter.connection.pending);
        let dropping = std::thread::spawn(move || drop(dropped));
        while registration.has_handles() {
            std::thread::yield_now();
        }
        engine.write_count();
        drop(noting);
        dropping.join().unwrap();

        engine.write_count();
        assert!(generation(&engine, &group).committed > before.committed);
    }

    /// A guard taken before a close began can still commit through the
    /// closing connection. The count check waits for that guard's release,
    /// which applies the commit, rather than skipping the closing connection
    /// and taking its commit for an uncounted writer's.
    #[test]
    fn a_commit_through_a_closing_connection_is_waited_out() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("group-writes.sqlite");
        let engine = open_file(&path);
        let app = open_file(&path);
        let untouched = GroupId::new(vec![14; 16]);
        engine.write_count();
        let before = generation(&engine, &untouched);

        let guard = app.lock().unwrap();
        app.connection.begin_close();
        guard
            .execute(
                "INSERT INTO device_groups (group_id_hex, trust, key_package_ref_hex, recorded_at)
                 VALUES ('ff', 'untrusted', NULL, 0)",
                [],
            )
            .unwrap();
        engine.write_count();
        drop(guard);
        engine.write_count();
        assert_eq!(generation(&engine, &untouched).committed, before.committed);
        app.close().unwrap();
    }

    /// A connection registered after a check listed the others was not held:
    /// its commit can reach the check's `data_version` read before its
    /// release applies it. The check waits for a later read, which sees the
    /// commit applied and moves no group for it.
    #[test]
    fn a_check_waits_out_a_connection_registered_after_it_listed_them() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("group-writes.sqlite");
        let engine = open_file(&path);
        let untouched = GroupId::new(vec![17; 16]);
        // Opened and migrated now, registered only inside the check.
        let opened = crate::base::connection::finish_account_open(
            rusqlite::Connection::open(&path).unwrap(),
            crate::SqliteStorageOptions::default(),
            None,
        )
        .unwrap();
        engine.write_count();
        let before = generation(&engine, &untouched);

        let (start, started) = std::sync::mpsc::channel::<()>();
        let (committed, has_committed) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let late = std::thread::spawn(move || {
            started.recv().unwrap();
            let late = SqliteAccountStorage::from_opened(opened).unwrap();
            let guard = late.lock().unwrap();
            guard
                .execute(
                    "INSERT INTO device_groups (group_id_hex, trust, key_package_ref_hex, recorded_at)
                     VALUES ('ff', 'untrusted', NULL, 0)",
                    [],
                )
                .unwrap();
            committed.send(()).unwrap();
            released.recv().unwrap();
            drop(guard);
            late
        });
        // SQLite calls the progress handler at the jump into `PRAGMA
        // data_version`'s read transaction: after the check listed the
        // connections, before it reads the value. The bundled SQLCipher
        // compiles the pragma as `Init` -> `Goto` -> `Noop` -> `Transaction`
        // -> `ReadCookie`, and the handler runs at the `Goto`.
        let mut window = Some((start, has_committed));
        engine
            .lock()
            .unwrap()
            .progress_handler(
                1,
                Some(move || {
                    if let Some((start, has_committed)) = window.take() {
                        start.send(()).unwrap();
                        has_committed.recv().unwrap();
                    }
                    false
                }),
            )
            .unwrap();
        engine.write_count();
        engine
            .lock()
            .unwrap()
            .progress_handler(1, None::<fn() -> bool>)
            .unwrap();
        release.send(()).unwrap();
        let _late = late.join().unwrap();

        engine.write_count();
        assert_eq!(generation(&engine, &untouched).committed, before.committed);
    }

    /// A test that declares its own writer gets the production answer (every
    /// group moves) and no panic, even when a counted commit lands in the
    /// same window and would explain the move.
    #[test]
    fn a_declared_writer_moves_every_group_beside_a_counted_commit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("group-writes.sqlite");
        let engine = open_file(&path);
        let app = open_file(&path);
        let group = GroupId::new(vec![12; 16]);
        engine.write_count();
        expect_uncounted_writes_for_test(&path);

        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.execute_batch(
            "INSERT INTO device_groups (group_id_hex, trust, key_package_ref_hex, recorded_at)
             VALUES ('ff', 'untrusted', NULL, 0)",
        )
        .unwrap();
        write_device_group(&app, &GroupId::new(vec![13; 16]));
        let before = generation(&engine, &group);
        engine.write_count();
        assert!(generation(&engine, &group).committed > before.committed);
    }

    /// SQLite names a database by its path with every symbolic link resolved,
    /// the file name's included, so a declaration made by a symlinked file
    /// name covers the file it links to.
    #[cfg(unix)]
    #[test]
    fn a_declaration_by_a_symlinked_file_name_covers_its_file() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("group-writes.sqlite");
        let link = directory.path().join("linked.sqlite");
        std::os::unix::fs::symlink("group-writes.sqlite", &link).unwrap();
        let engine = open_file(&link);
        let group = GroupId::new(vec![14; 16]);
        engine.write_count();
        expect_uncounted_writes_for_test(&link);

        let raw = rusqlite::Connection::open(&real).unwrap();
        raw.execute_batch(
            "INSERT INTO device_groups (group_id_hex, trust, key_package_ref_hex, recorded_at)
             VALUES ('ff', 'untrusted', NULL, 0)",
        )
        .unwrap();
        let before = generation(&engine, &group);
        engine.write_count();
        assert!(generation(&engine, &group).committed > before.committed);
    }

    /// Bulk-importing `N = 500` `app_events` and deleting that group must pay
    /// at most one durable `app_chat_list_write_epoch` update per transaction
    /// via the `mdk_chat_list_tx_epoch()`-gated `TEMP` trigger (including
    /// across nested savepoint rollbacks) while still advancing a sibling
    /// connection's `foreign_app_write_epoch` (mdk#4517).
    #[test]
    fn chat_list_input_triggers_stay_cheap_on_bulk_import_and_delete() {
        use crate::app::timeline::{HistoryImportProvenance, ImportedAppEvent};
        use crate::base::query_work_test_support::measured;
        use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bulk-chat-list-epoch.sqlite");
        let writer = open_file(&path);
        let observer = open_file(&path);
        let writer_app = writer.app_storage();
        let observer_app = observer.app_storage();
        let read_durable_gen = |storage: &SqliteAccountStorage| -> i64 {
            storage
                .lock()
                .unwrap()
                .query_row(
                    "SELECT generation FROM app_chat_list_write_epoch WHERE singleton = 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        };
        let group_hex = "99".repeat(32);
        writer
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', 100)",
                [&group_hex],
            )
            .unwrap();

        const N: usize = 500;
        let events: Vec<ImportedAppEvent> = (0..N)
            .map(|i| ImportedAppEvent {
                message_id_hex: format!("bulk-{i:04}"),
                source_epoch: 1,
                sender: "22".repeat(32),
                plaintext: format!("message {i}"),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                created_at: 1_000 + i as u64,
                retention: None,
                moderation_grant: None,
                file_keys: Vec::new(),
            })
            .collect();
        let provenance =
            HistoryImportProvenance::Backup(crate::app::timeline::BackupHistorySource {
                recovery_public_key: vec![1; 32],
                backup_id: [2; 16],
                head_sha256: [3; 32],
                written_at: 100,
            });

        let gen_before_import = read_durable_gen(&writer);
        let epoch_before_import = observer_app.foreign_app_write_epoch().unwrap();
        let writer_epoch_before = writer_app.foreign_app_write_epoch().unwrap();
        let imported = measured(&writer, "bulk import 500 app_events", 1_500_000, || {
            writer_app
                .import_app_events_with_provenance(&group_hex, &provenance, &events, 2_000)
                .unwrap()
        });
        assert_eq!(imported.imported, N);
        assert_eq!(
            read_durable_gen(&writer),
            gen_before_import + 1,
            "500-event bulk import transaction must pay at most 1 durable epoch bump"
        );
        assert_eq!(
            writer_app.foreign_app_write_epoch(),
            Some(writer_epoch_before),
            "own bulk import must not advance own foreign_app_write_epoch"
        );
        let epoch_after_import = observer_app.foreign_app_write_epoch().unwrap();
        assert_eq!(
            epoch_after_import,
            epoch_before_import + 1,
            "sibling connection must observe exactly +1 epoch bump for bulk import"
        );

        // Nested savepoint checks:
        // (a) An outer write followed by a rolled-back inner savepoint and
        //     another outer write still bumps durable `generation` exactly once.
        let gen_before_sp1 = read_durable_gen(&writer);
        {
            let conn = writer.lock().unwrap();
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 UPDATE account_groups SET profile_name = 'outer-1' WHERE group_id_hex = '{group_hex}';
                 SAVEPOINT inner_sp;
                 UPDATE account_groups SET profile_name = 'inner-aborted' WHERE group_id_hex = '{group_hex}';
                 ROLLBACK TO inner_sp;
                 RELEASE inner_sp;
                 UPDATE account_groups SET profile_name = 'outer-2' WHERE group_id_hex = '{group_hex}';
                 COMMIT;"
            ))
            .unwrap();
        }
        assert_eq!(
            read_durable_gen(&writer),
            gen_before_sp1 + 1,
            "outer write + rolled-back inner savepoint + outer write must bump generation once"
        );
        assert_eq!(
            writer_app.foreign_app_write_epoch(),
            Some(writer_epoch_before),
            "own savepoint transaction must not advance own foreign_app_write_epoch"
        );
        assert_eq!(
            observer_app.foreign_app_write_epoch().unwrap(),
            epoch_after_import + 1,
            "sibling must observe +1 for committed savepoint transaction"
        );

        // (b) When the *first* write occurs inside a rolled-back inner savepoint,
        //     both `main.generation` and `temp.last_bumped_tx` roll back together
        //     so a later outer write re-fires the trigger cleanly once.
        let gen_before_sp2 = read_durable_gen(&writer);
        let observer_before_sp2 = observer_app.foreign_app_write_epoch().unwrap();
        {
            let conn = writer.lock().unwrap();
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 SAVEPOINT first_sp;
                 UPDATE account_groups SET profile_name = 'sp-first-aborted' WHERE group_id_hex = '{group_hex}';
                 ROLLBACK TO first_sp;
                 RELEASE first_sp;
                 UPDATE account_groups SET profile_name = 'outer-after-sp' WHERE group_id_hex = '{group_hex}';
                 COMMIT;"
            ))
            .unwrap();
        }
        assert_eq!(
            read_durable_gen(&writer),
            gen_before_sp2 + 1,
            "outer write after rolled-back first-write savepoint must still bump generation once"
        );
        assert_eq!(
            writer_app.foreign_app_write_epoch(),
            Some(writer_epoch_before),
            "own second savepoint transaction must not advance own foreign_app_write_epoch"
        );
        assert_eq!(
            observer_app.foreign_app_write_epoch().unwrap(),
            observer_before_sp2 + 1,
            "sibling must observe +1 after rolled-back first-write savepoint"
        );

        let gen_before_delete = read_durable_gen(&writer);
        let observer_before_delete = observer_app.foreign_app_write_epoch().unwrap();
        let deleted = measured(
            &writer,
            "bulk delete 500-event local group",
            400_000,
            || writer.delete_local_group_data(&group_hex).unwrap(),
        );
        assert!(deleted.did_delete());
        assert_eq!(
            read_durable_gen(&writer),
            gen_before_delete + 1,
            "500-event bulk delete transaction must pay at most 1 durable epoch bump"
        );
        assert_eq!(
            writer_app.foreign_app_write_epoch(),
            Some(writer_epoch_before),
            "own bulk delete must not advance own foreign_app_write_epoch"
        );
        let epoch_after_delete = observer_app.foreign_app_write_epoch().unwrap();
        assert_eq!(
            epoch_after_delete,
            observer_before_delete + 1,
            "sibling connection must observe exactly +1 epoch bump for bulk group delete"
        );
    }
}

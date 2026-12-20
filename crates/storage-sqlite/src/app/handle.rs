//! `SqliteAppStorage`: the app side's handle on the account database.

use crate::base::connection::{ConnectionGuard, SharedConnection};
use cgka_traits::storage::StorageResult;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// The app side's handle on an account database. It shares the account's
/// connection, so it opens nothing of its own, closes with the account
/// storage, and fails its calls the way the account storage does once closed.
/// Get one from [`crate::SqliteAccountStorage::app_storage`].
#[derive(Clone)]
pub struct SqliteAppStorage {
    pub(crate) connection: SharedConnection,
    pub(crate) notification_revision: Arc<AtomicU64>,
    pub(crate) recovery_fence_revision: Arc<AtomicU64>,
    pub(crate) group_writes: crate::cross::group_writes::GroupWriteCounter,
}

impl SqliteAppStorage {
    /// SQL-free, process-local invalidation token for notification policy and
    /// projected groups. File-backed handles share it by canonical database
    /// path; in-memory handles are independent. Rollbacks may also advance it.
    /// Pair it with [`Self::connection_serial`] when caching across opens.
    pub fn notification_revision(&self) -> u64 {
        self.notification_revision.load(Ordering::Acquire)
    }

    pub(crate) fn lock(&self) -> StorageResult<ConnectionGuard<'_>> {
        self.connection.lock()
    }

    /// Whether the shared account connection has been closed.
    pub fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }

    /// Whether `other` is a clone of this same opened database handle, not
    /// merely another connection to the same file.
    pub fn shares_connection_with(&self, other: &SqliteAppStorage) -> bool {
        self.connection.same_as(&other.connection)
    }

    /// A process-unique number for this opened handle, never reused. State
    /// derived from the database's data keys on it, so a reopened, reset or
    /// replaced database derives it again (mdk#2923).
    pub fn connection_serial(&self) -> u64 {
        self.connection.serial()
    }

    /// SQL-free, process-local invalidation token for every recovery-ledger
    /// table/column that feeds `Admission::live_fences()`. File-backed handles
    /// share it by canonical database path; in-memory handles are independent.
    /// Rollbacks may also advance it. Pair it with [`Self::connection_serial`]
    /// when caching across opens.
    pub fn recovery_fence_revision(&self) -> u64 {
        self.recovery_fence_revision.load(Ordering::Acquire)
    }

    /// Run `f` inside one SQLite write transaction on the shared account
    /// connection. Nested calls on the same thread join the outer transaction
    /// so multi-step app writes commit or roll back atomically.
    pub fn with_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<cgka_traits::storage::StorageError>,
        F: FnOnce() -> Result<T, E>,
    {
        self.connection.with_transaction(f)
    }

    /// Run `f` inside a SQLite savepoint nested within an enclosing
    /// [`Self::with_transaction`] (or inside a fresh transaction at top level).
    /// An inner error rolls back only the savepoint's writes and post-commit
    /// wakeups, leaving outer writes intact.
    pub fn with_savepoint<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<cgka_traits::storage::StorageError>,
        F: FnOnce() -> Result<T, E>,
    {
        self.connection.with_savepoint(f)
    }

    /// Returns whether the current thread already owns an enclosing write
    /// transaction on this shared account connection.
    pub fn is_current_thread_transaction_owner(&self) -> bool {
        self.connection.is_current_thread_transaction_owner()
    }

    /// Run `f` inside a SQLite transaction that nests cleanly inside an
    /// enclosing [`Self::with_transaction`].
    ///
    /// At top level, opens a deferred transaction (`BEGIN DEFERRED`) so
    /// read-only / no-op paths never acquire a SQLite write lock or emit
    /// `WriteBegin`; when nested on the same thread, wraps `f` in a SQLite
    /// savepoint so an inner error rolls back only the nested step even if
    /// the outer caller catches the error and continues.
    pub(crate) fn with_write_tx<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> StorageResult<T>,
    ) -> StorageResult<T> {
        use crate::SqliteResultExt as _;
        let mut conn = self.connection.lock()?;
        if self.connection.is_current_thread_transaction_owner() {
            let sp = conn.savepoint().storage()?;
            let out = f(&sp)?;
            sp.commit().storage()?;
            Ok(out)
        } else {
            let tx = conn.transaction().storage()?;
            let out = f(&tx)?;
            tx.commit().storage()?;
            Ok(out)
        }
    }

    /// Like [`Self::with_write_tx`], but uses `BEGIN IMMEDIATE` (via
    /// `with_transaction`, with zero `SAVEPOINT` overhead) at top level for
    /// callers that intentionally take an immediate write lock.
    pub(crate) fn with_immediate_tx<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> StorageResult<T>,
    ) -> StorageResult<T> {
        use crate::SqliteResultExt as _;
        let nested = self.connection.is_current_thread_transaction_owner();
        self.connection.with_transaction(|| {
            let mut conn = self.connection.lock()?;
            if nested {
                let sp = conn.savepoint().storage()?;
                let out = f(&sp)?;
                sp.commit().storage()?;
                Ok(out)
            } else {
                f(&conn)
            }
        })
    }

    /// Run a multi-statement read under a consistent snapshot. If the current
    /// thread already holds an enclosing transaction on this connection, reuse
    /// that transaction's snapshot directly; otherwise open a deferred read
    /// transaction so readers do not acquire a write reservation.
    pub(crate) fn with_read_tx<T, E>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<cgka_traits::storage::StorageError>,
    {
        use crate::SqliteResultExt as _;
        let conn = self.lock()?;
        if self.connection.is_current_thread_transaction_owner() {
            f(&conn)
        } else {
            let tx = conn.unchecked_transaction().storage()?;
            let out = f(&tx)?;
            tx.commit().storage()?;
            Ok(out)
        }
    }
}

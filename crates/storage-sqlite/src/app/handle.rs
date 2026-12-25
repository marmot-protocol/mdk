//! `SqliteAppStorage`: the app side's handle on the account database.

use crate::base::connection::{ConnectionGuard, SharedConnection};
use cgka_traits::storage::{StorageError, StorageResult};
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
    pub(crate) recovery_fence_counters: Arc<crate::cross::handles::RecoveryFenceCounters>,
    pub(crate) recovery_invalidations: Arc<crate::cross::handles::RecoveryInvalidationBuffer>,
    pub(crate) recovery_caches: Arc<crate::cross::handles::AppRecoveryCaches>,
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

    /// Current SQLite `PRAGMA data_version` on this connection. Advances
    /// whenever any other connection (in-process or external process) commits
    /// to the database file.
    pub fn data_version(&self) -> StorageResult<i64> {
        use crate::SqliteResultExt as _;
        use crate::base::connection::CachedSql as _;
        let conn = self.lock()?;
        conn.query_row_cached("PRAGMA data_version", [], |row| row.get(0))
            .storage()
    }

    /// SQL-free, process-local invalidation token for every recovery-ledger
    /// table/column that feeds `Admission::live_fences()`. File-backed handles
    /// share it by canonical database path; in-memory handles are independent.
    /// Published after commit so uncommitted writes on sibling handles do not
    /// advance it. Pair it with [`Self::connection_serial`] when caching
    /// across opens.
    pub fn recovery_fence_revision(&self) -> u64 {
        self.recovery_fence_counters
            .revision
            .load(Ordering::Acquire)
    }

    /// Process-local invalidation token for recovery-ledger fence mutations
    /// other than route-local uncovers (whose affected routes are recorded in
    /// `account_recovery_coverage_uncovers` and queryable via
    /// [`Self::recovery_coverage_uncovered_routes_since`]). Pair with
    /// [`Self::recovery_coverage_mark`] when performing route-scoped fence
    /// cache updates.
    pub fn recovery_non_uncover_fence_revision(&self) -> u64 {
        self.recovery_fence_counters
            .non_uncover_revision
            .load(Ordering::Acquire)
    }

    /// Per-connection counter of committed non-uncover fence trigger firings
    /// flushed by this handle. Comparing its delta against
    /// [`Self::recovery_non_uncover_fence_revision`] detects concurrent writes
    /// committed by sibling handles to the same database file.
    pub fn own_recovery_non_uncover_fence_revision(&self) -> u64 {
        self.recovery_invalidations.own_non_uncover_revision()
    }

    /// Number of uncommitted non-uncover fence trigger firings buffered in this
    /// connection's currently open transaction. Read inside
    /// [`Self::with_transaction`] to account for the exact delta a scoped write
    /// transaction will flush on commit.
    pub fn pending_recovery_non_uncover_fence_changes(&self) -> u64 {
        self.recovery_invalidations
            .uncommitted_non_uncover_fence_changes()
    }

    /// Process-local counter incremented whenever rows are deleted from
    /// `account_recovery_coverage_released` (retention pruning or route purge),
    /// paired with [`Self::recovery_coverage_mark`] so callers caching per-route
    /// released bounds can invalidate incrementally on inserts and fully on
    /// deletes.
    pub fn recovery_released_delete_revision(&self) -> u64 {
        self.recovery_fence_counters
            .released_delete_revision
            .load(Ordering::Acquire)
    }

    /// SQL-free, process-local watermark for route-scoped recovery status
    /// changes across the tables that feed `catching_up` (`account_recovery_coverage`,
    /// `account_recovery_coverage_goals`, `account_recovery_unit_spans`,
    /// `account_recovery_units`, and `account_recovery_epoch_gaps`).
    pub fn recovery_status_mark(&self) -> crate::RecoveryStatusMark {
        self.recovery_fence_counters.status_mark()
    }

    /// Atomically returns the current [`crate::RecoveryStatusMark`] and the
    /// deduplicated routes whose status-feeding ledger tables changed since
    /// `since`, or `None` when an account-wide change (such as an epoch-gap
    /// mutation) or ring eviction requires refreshing all tracked routes.
    pub fn recovery_status_changed_routes_since(
        &self,
        since: crate::RecoveryStatusMark,
    ) -> (
        crate::RecoveryStatusMark,
        Option<Vec<crate::TransportReconciliationRoute>>,
    ) {
        self.recovery_fence_counters
            .status_changed_routes_since(since)
    }

    /// SQL-free, process-local watermark for route-scoped writes to
    /// `account_recovery_staged`.
    pub fn recovery_staged_mark(&self) -> crate::RecoveryStatusMark {
        self.recovery_fence_counters.staged_mark()
    }

    /// Atomically returns the current [`crate::RecoveryStatusMark`] and the
    /// deduplicated routes whose rows in `account_recovery_staged` changed
    /// since `since`, or `None` when ring eviction requires checking all staged
    /// routes.
    pub fn recovery_staged_changed_routes_since(
        &self,
        since: crate::RecoveryStatusMark,
    ) -> (
        crate::RecoveryStatusMark,
        Option<Vec<crate::TransportReconciliationRoute>>,
    ) {
        self.recovery_fence_counters
            .staged_changed_routes_since(since)
    }

    /// SQL-free, process-local watermark for frontier-relevant relay health and
    /// cooldown changes in `account_recovery_relays` (`unreachable_streak`
    /// crossing zero or `cooldown_until_seconds` changing).
    pub fn recovery_relay_health_mark(&self) -> crate::RecoveryStatusMark {
        self.recovery_fence_counters.relay_health_mark()
    }

    /// Atomically returns the current [`crate::RecoveryStatusMark`] and the
    /// deduplicated relay URLs whose frontier-relevant health/cooldown state
    /// changed since `since`, or `None` when ring eviction requires checking
    /// all relays.
    pub fn recovery_relay_health_changed_relays_since(
        &self,
        since: crate::RecoveryStatusMark,
    ) -> (crate::RecoveryStatusMark, Option<Vec<String>>) {
        self.recovery_fence_counters
            .relay_health_changed_relays_since(since)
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
    /// At top level, the transaction starts without the write lock
    /// (`BEGIN DEFERRED`), so read-only / no-op paths never take it or emit
    /// `WriteBegin`. Once such a transaction has read, SQLite does not let its
    /// first write wait for another connection that is writing or has written
    /// since: it fails at once. `f` then runs again in
    /// [`Self::with_immediate_tx`], which waits, so `f` must change nothing
    /// outside its transaction.
    ///
    /// When nested on the same thread, wraps `f` in a SQLite savepoint so an
    /// inner error rolls back only the nested step even if the outer caller
    /// catches the error and continues.
    pub(crate) fn with_write_tx<T>(
        &self,
        f: impl Fn(&rusqlite::Connection) -> StorageResult<T>,
    ) -> StorageResult<T> {
        use crate::SqliteResultExt as _;
        if !self.connection.is_current_thread_transaction_owner() {
            let mut conn = self.connection.lock()?;
            let tx = conn.transaction().storage()?;
            match f(&tx).and_then(|out| tx.commit().storage().map(|()| out)) {
                Err(StorageError::Busy(_)) => {}
                result => return result,
            }
        }
        self.with_immediate_tx(f)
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

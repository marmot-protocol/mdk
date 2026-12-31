//! `SqliteAccountStorage`: the engine's handle on the account database.

use crate::base::connection::{
    ConnectionGuard, DatabaseCloser, OpenedAccount, SharedConnection, SqlCipherKey,
    SqliteStorageOptions, SqliteTimingObserver, open_account_encrypted, open_account_in_memory,
};
#[cfg(test)]
use crate::base::connection::{finish_account_open, open_account_unkeyed};
use crate::protocol::openmls_storage::SqliteOpenMlsStorage;
use cgka_traits::maintenance::KeyPackageLifecycleState;
use cgka_traits::storage::StorageResult;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, atomic::AtomicU64};
use std::time::Duration;

/// The engine's handle on an account database: the protocol traits, open and
/// close. The app side's handle over the same connection comes from
/// [`SqliteAccountStorage::app_storage`].
#[derive(Clone)]
pub struct SqliteAccountStorage {
    pub(crate) draft_commit_observer: crate::cross::outbound::DraftObserverSlot,
    pub(crate) storage_work: Arc<crate::cross::storage_work::StorageWorkTracker>,
    migrations_applied: usize,
    migration_duration: Duration,
    pub(crate) connection: SharedConnection,
    pub(crate) notification_revision: Arc<AtomicU64>,
    pub(crate) recovery_fence_counters: Arc<crate::cross::handles::RecoveryFenceCounters>,
    pub(crate) recovery_invalidations: Arc<crate::cross::handles::RecoveryInvalidationBuffer>,
    pub(crate) app_recovery_caches: Arc<crate::cross::handles::AppRecoveryCaches>,
    /// See [`cgka_traits::storage::StorageProvider::group_write_generation`].
    pub(crate) group_writes: crate::cross::group_writes::GroupWriteCounter,
    pub(crate) openmls: SqliteOpenMlsStorage,
    /// A KeyPackage lifecycle read reuses the value here while its record is
    /// the same.
    pub(crate) last_key_package_lifecycles: Arc<Mutex<LastKeyPackageLifecycles>>,
    /// Bumped when `put_message` overwrites/backdates a `PeelDeferred` row or
    /// `update_message_state` transitions a row into `PeelDeferred` so bounded
    /// deferred-peel cursors reset (mdk#5205).
    pub(crate) deferred_peel_overwrite_gen: Arc<AtomicU64>,
    /// Highest `insert_order` observed for `PeelDeferred` rows on this handle.
    pub(crate) highest_deferred_insert_order: Arc<AtomicU64>,
    /// Highest `epoch` observed per group for `PeelDeferred` rows on this
    /// handle. Scoped per group and outlives retired rows so backdated
    /// arrivals invalidate cursors even after higher-epoch rows retire.
    pub(crate) highest_deferred_epoch_by_group:
        Arc<Mutex<HashMap<cgka_traits::types::GroupId, u64>>>,
}

/// Each ciphersuite's KeyPackage lifecycle record as last read, and its
/// decoded value.
type LastKeyPackageLifecycles = HashMap<u16, (Vec<u8>, KeyPackageLifecycleState)>;

#[deprecated(
    note = "renamed to SqliteAccountStorage; SqliteStorage will be removed once downstream crates have migrated"
)]
pub type SqliteStorage = SqliteAccountStorage;

impl SqliteAccountStorage {
    pub(crate) fn from_opened(opened: OpenedAccount) -> StorageResult<Self> {
        let (notification_revision, recovery_fence_counters, recovery_invalidations, storage_work) = {
            let conn = opened.connection.lock()?;
            let notification_revision = crate::cross::handles::notification_counter(&conn)?;
            let (recovery_fence_counters, recovery_invalidations) =
                crate::cross::handles::recovery_fence_counter(&conn)?;
            let storage_work = crate::cross::storage_work::install(&conn)?;
            (
                notification_revision,
                recovery_fence_counters,
                recovery_invalidations,
                storage_work,
            )
        };
        let openmls = SqliteOpenMlsStorage::new(opened.connection.clone())?;
        crate::protocol::provider::install_openmls_write_epoch_tracker(&opened.connection)?;
        let group_writes = crate::cross::group_writes::install(
            &opened.connection,
            Arc::clone(&recovery_invalidations),
            Arc::clone(&storage_work),
        )?;
        Ok(Self {
            connection: opened.connection,
            notification_revision,
            recovery_fence_counters,
            recovery_invalidations,
            app_recovery_caches: Arc::default(),
            group_writes,
            openmls,
            last_key_package_lifecycles: Default::default(),
            deferred_peel_overwrite_gen: Arc::new(AtomicU64::new(0)),
            highest_deferred_insert_order: Arc::new(AtomicU64::new(0)),
            highest_deferred_epoch_by_group: Arc::new(Mutex::new(HashMap::new())),
            draft_commit_observer: Default::default(),
            storage_work,
            migrations_applied: opened.migrations_applied,
            migration_duration: opened.migration_duration,
        })
    }

    /// Rows inserted, updated or deleted in this database through any
    /// connection this process has open on it, trigger writes included,
    /// counted once committed: a value that moves with every write a reader
    /// could observe (mdk#3273). Compare it only with values read while one of
    /// those connections stayed open. Writes by other processes are not
    /// counted.
    pub fn write_count(&self) -> u64 {
        self.group_writes.writes(&self.connection)
    }

    /// Rows written to the owned KeyPackage list's inputs, the stored
    /// KeyPackage bundles and the issued private KeyPackages, counted as for
    /// [`Self::write_count`], which also moves it on any change this process
    /// cannot attribute to a row: a value that moves with every change to
    /// those inputs a reader could observe (mdk#3273). Compare it as
    /// [`Self::write_count`].
    pub fn key_package_write_count(&self) -> u64 {
        self.group_writes.key_package_writes(&self.connection)
    }

    /// Rows written to the account's history notices' inputs, the recovery
    /// obligations and the recovery copies, counted as for
    /// [`Self::write_count`], which also moves it on any change this process
    /// cannot attribute to a row: a value that moves with every change to
    /// those inputs a reader could observe (mdk#3273). Compare it as
    /// [`Self::write_count`].
    pub fn recovery_notice_write_count(&self) -> u64 {
        self.group_writes.recovery_notice_writes(&self.connection)
    }

    /// Neutral open-time result. Existing ledger entries are not new migrations.
    pub fn migration_summary(&self) -> (usize, Duration) {
        (self.migrations_applied, self.migration_duration)
    }

    /// Whether this database was created empty by a build that records it,
    /// whichever open created it. False for a database first migrated by an
    /// older build, even one that is still empty: nothing then says it holds
    /// no state from before.
    pub fn was_created_empty(&self) -> StorageResult<bool> {
        crate::base::migrations::created_empty(&*self.lock()?)
    }

    /// Export one group's convergence/OpenMLS state, including any durable
    /// convergence pass, for a sensitive test-only replay capsule.
    #[cfg(feature = "test-conformance-replay")]
    pub fn export_conformance_replay_snapshot(
        &self,
        group_id: &cgka_traits::types::GroupId,
    ) -> StorageResult<Vec<u8>> {
        crate::protocol::storage::snapshots::export_replay(self, group_id)
    }

    /// Restore a sensitive test-only conformance replay snapshot into this
    /// account-device database.
    #[cfg(feature = "test-conformance-replay")]
    pub fn import_conformance_replay_snapshot(
        &self,
        group_id: &cgka_traits::types::GroupId,
        snapshot: &[u8],
    ) -> StorageResult<()> {
        crate::protocol::storage::snapshots::import_replay(self, group_id, snapshot)
    }

    /// An unencrypted in-memory store with the default options. This crate's
    /// own unit tests get [`Self::in_memory_for_test`] instead.
    pub fn in_memory() -> StorageResult<Self> {
        #[cfg(test)]
        {
            Self::in_memory_for_test()
        }
        #[cfg(not(test))]
        {
            Self::in_memory_with_options(SqliteStorageOptions::default())
        }
    }

    /// An unencrypted in-memory store without SQLCipher's memory security, for
    /// tests that do not assert it. Memory security turns every allocation in
    /// the process into system calls (see `relax_storage_for_test_process`).
    ///
    /// The store is a copy of a migrated template, which the test binary's
    /// processes share, rather than a replay of every migration. The copy
    /// draws its own per-database values, so it is the same database a
    /// replay opens.
    #[cfg(any(test, feature = "test-support"))]
    pub fn in_memory_for_test() -> StorageResult<Self> {
        crate::cross::migrated_template::open(SqliteStorageOptions {
            cipher_memory_security: crate::base::connection::strict_storage_test_enabled(),
            ..SqliteStorageOptions::default()
        })
        .and_then(Self::from_opened)
    }

    pub fn in_memory_with_options(options: SqliteStorageOptions) -> StorageResult<Self> {
        open_account_in_memory(options).and_then(Self::from_opened)
    }

    /// Open a private encrypted account store with the standard privacy and durability defaults.
    pub fn open_encrypted(path: impl AsRef<Path>, key: &SqlCipherKey) -> StorageResult<Self> {
        Self::open_encrypted_with_options(path, key, SqliteStorageOptions::default())
    }

    /// Apply the caller's cipher/operational options and pending migrations before publishing the store.
    pub fn open_encrypted_with_options(
        path: impl AsRef<Path>,
        key: &SqlCipherKey,
        options: SqliteStorageOptions,
    ) -> StorageResult<Self> {
        open_account_encrypted(path.as_ref(), key, options, None).and_then(Self::from_opened)
    }

    /// Observe fixed phases and migration numbers without exposing database paths, SQL or keys.
    /// Callback faults are isolated; ordinary callers keep the same defaults and no callback.
    pub fn open_encrypted_observed(
        path: impl AsRef<Path>,
        key: &SqlCipherKey,
        observer: &dyn Fn(crate::StorageOpenProgress),
    ) -> StorageResult<Self> {
        open_account_encrypted(
            path.as_ref(),
            key,
            SqliteStorageOptions::default(),
            Some(observer),
        )
        .and_then(Self::from_opened)
    }

    /// Exercise raw unkeyed connections with production keying defaults and no diagnostic callback.
    #[cfg(test)]
    pub(crate) fn from_unkeyed_encrypted_connection_with_options(
        connection: rusqlite::Connection,
        key: &SqlCipherKey,
        options: SqliteStorageOptions,
    ) -> StorageResult<Self> {
        open_account_unkeyed(connection, key, options, None).and_then(Self::from_opened)
    }

    /// Finish an existing connection without recording progress; options and migrations remain identical.
    #[cfg(test)]
    pub(crate) fn from_connection_with_options(
        connection: rusqlite::Connection,
        options: SqliteStorageOptions,
    ) -> StorageResult<Self> {
        use crate::SqliteResultExt;
        connection
            .busy_timeout(std::time::Duration::from_millis(options.busy_timeout_ms))
            .storage()?;
        finish_account_open(connection, options, None).and_then(Self::from_opened)
    }

    /// Set an aggregate-only observer shared by all clones. No identities or SQL
    /// are passed. Install once per runtime; `None` disables observation.
    pub fn set_timing_observer(&self, observer: Option<SqliteTimingObserver>) {
        self.connection.set_timing_observer(observer);
    }

    /// Run `fault` before every snapshot restore on this database: a rewind
    /// onto a retained anchor, a rewind guard's restore of the live state it
    /// captured, and open-time recovery. It receives the group, the snapshot
    /// name and whether the restore runs inside an open transaction; an error
    /// it returns fails that restore before anything is written, and it may
    /// panic. `None` removes it. Test support only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fail_snapshot_restores_for_test(&self, fault: Option<crate::SnapshotFault>) {
        self.connection.set_snapshot_restore_fault(fault);
    }

    /// Run `fault` before every snapshot release on this database, as
    /// [`Self::fail_snapshot_restores_for_test`] does before every restore.
    /// An error it returns fails that release, leaving the snapshot in place.
    /// `None` removes it. Test support only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fail_snapshot_releases_for_test(&self, fault: Option<crate::SnapshotFault>) {
        self.connection.set_snapshot_release_fault(fault);
    }

    /// Runs `sql` on this handle's connection, to fail a read without
    /// writing the database (a TEMP table that shadows one) and mend it
    /// again under a test. Test support only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn execute_batch_for_test(&self, sql: &str) -> StorageResult<()> {
        use crate::SqliteResultExt as _;
        self.lock()?.execute_batch(sql).storage()
    }

    /// Install a SQLite statement/row trace for dependent-crate regression tests.
    /// SQL and row identities must never be logged by production code.
    #[cfg(any(test, feature = "test-support"))]
    pub fn trace_queries_for_test(
        &self,
        mask: rusqlite::trace::TraceEventCodes,
        callback: Option<fn(rusqlite::trace::TraceEvent<'_>)>,
    ) -> StorageResult<()> {
        self.connection.trace_v2_for_test(mask, callback)
    }

    /// Cumulative row modifications made through this connection, including
    /// statements later rolled back by a `SAVEPOINT` or `ROLLBACK`. Used by
    /// regression tests to prove speculative probes execute zero SQLite DML.
    #[cfg(any(test, feature = "test-support"))]
    pub fn total_changes_for_test(&self) -> StorageResult<u64> {
        Ok(self.lock()?.total_changes())
    }

    /// Summaries of every stored OpenMLS KeyPackage row for test oracles that
    /// verify read-state caching without calling into the engine's ownership
    /// logic. Test support only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn stored_key_package_input_summaries_for_test(
        &self,
    ) -> StorageResult<Vec<crate::StoredKeyPackageInputSummary>> {
        self.openmls.stored_key_package_input_summaries()
    }

    pub(crate) fn lock(&self) -> StorageResult<ConnectionGuard<'_>> {
        self.connection.lock()
    }

    /// Whether `other` is a clone of this same opened database handle, not
    /// merely another connection to the same file.
    pub fn shares_connection_with(&self, other: &SqliteAccountStorage) -> bool {
        self.connection.same_as(&other.connection)
    }

    /// Checkpoint the WAL and close this account database, releasing every
    /// file lock it holds on the main database and its `-wal`/`-shm` sidecars.
    ///
    /// **Closing is terminal.** Every clone of this handle — including the
    /// OpenMLS adapter reached through
    /// [`StorageProvider::mls_storage`][cgka_traits::storage::StorageProvider::mls_storage]
    /// and any clone held elsewhere in the process — fails with
    /// [`StorageError::Closed`][cgka_traits::storage::StorageError::Closed] from here on. Nothing reopens implicitly; to
    /// use the database again, construct a new [`SqliteAccountStorage`].
    ///
    /// Callers should quiesce their own work first. Closing is nonetheless
    /// safe under concurrent use: it waits out the statement currently
    /// executing, and SQLite rolls back any transaction still open on another
    /// thread as part of closing, so a partially applied transaction is not a
    /// reachable outcome. Idempotent — later calls return `Ok(())`.
    ///
    /// This exists because dropping handles is not a usable close: the
    /// connection lives behind an `Arc` shared by the engine, the OpenMLS
    /// adapter, and app projections, so a host has no way to observe or await
    /// the last clone going away. Hosts that must be provably lock-free at a
    /// known instant need this — on iOS, a WAL connection left open across app
    /// suspension holds a lock in the shared App Group container and the
    /// process is killed with `0xdead10cc`.
    pub fn close(&self) -> StorageResult<()> {
        self.connection.close()
    }

    /// Whether [`Self::close`] has run on this database.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }

    /// A [`DatabaseCloser`] for this connection, shared by every clone.
    #[must_use]
    pub fn closer(&self) -> DatabaseCloser {
        self.connection.closer()
    }
}

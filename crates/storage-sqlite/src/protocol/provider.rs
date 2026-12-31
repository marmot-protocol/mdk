//! The engine's `StorageProvider` and `KeyPackageBundleStorage` impls for the account database.

use crate::base::connection::CachedSql;
use crate::protocol::openmls_storage::SqliteOpenMlsStorage;
use crate::{SqliteAccountStorage, SqliteResultExt};
use cgka_traits::storage::{
    KeyPackageBundleStorage, MlsStorageError, StorageError, StorageProvider, StorageResult,
    StoredKeyPackageBundle,
};
use cgka_traits::types::Backend;
use openmls_traits::storage::{CURRENT_VERSION, traits as openmls_storage_traits};

impl StorageProvider for SqliteAccountStorage {
    type Mls = SqliteOpenMlsStorage;

    fn mls_storage(&self) -> &Self::Mls {
        &self.openmls
    }

    fn mls_storage_failure(&self, error: &MlsStorageError<Self>) -> Option<StorageError> {
        error.storage_failure()
    }

    fn pending_ref_high_water(&self) -> StorageResult<u64> {
        let connection = self.lock()?;
        read_pending_high_water(&connection)
    }

    fn mls_write_generation(&self) -> Option<u64> {
        // The same counter. While it cannot be read, no loaded group is reused.
        self.past_peel_context_generation().ok()
    }

    fn mls_group_write_generation(&self, group_id: &cgka_traits::types::GroupId) -> Option<u64> {
        let conn = self.lock().ok()?;
        self.mls_group_write_generation_on(&conn, group_id)
    }

    fn group_write_generation(
        &self,
        group_id: &cgka_traits::types::GroupId,
    ) -> Option<cgka_traits::storage::GroupWriteGeneration> {
        // A closed store answers nothing, so nothing cached from it holds.
        (!self.connection.is_closed()).then(|| self.group_writes.generation(group_id))
    }

    fn past_peel_context_generation(&self) -> StorageResult<u64> {
        // Snapshot capture/replacement/release also bump this counter; foreign
        // protocol commits are covered by the packed `cgka_openmls_write_epoch`
        // foreign half.
        let data_version = self.openmls_data_version()?;
        let own = self.connection.openmls_write_generation() & 0xffff_ffff;
        Ok((data_version << 32) | own)
    }

    fn with_read_snapshot<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.connection
            .with_transaction_mode(true, || self.connection.with_query_only(|| f(self)))
    }

    fn maintenance_storage(&self) -> Option<&dyn cgka_traits::storage::MaintenanceStorage> {
        Some(self)
    }

    fn private_key_package_storage(
        &self,
    ) -> Option<&dyn cgka_traits::storage::PrivateKeyPackageStorage> {
        Some(self)
    }

    fn roster_tag_key_storage(&self) -> Option<&dyn cgka_traits::storage::RosterTagKeyStorage> {
        Some(self)
    }

    fn sibling_add_storage(&self) -> Option<&dyn cgka_traits::storage::SiblingAddStorage> {
        Some(self)
    }

    fn sibling_recovery_grant_storage(
        &self,
    ) -> Option<&dyn cgka_traits::storage::SiblingRecoveryGrantStorage> {
        Some(self)
    }

    fn group_replay_state_fingerprint(
        &self,
        group_id: &cgka_traits::types::GroupId,
    ) -> StorageResult<[u8; 32]> {
        crate::protocol::storage::snapshots::replay_fingerprint(self, group_id)
    }

    fn with_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.connection.with_transaction(|| f(self))
    }

    fn with_secure_delete_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.connection.with_secure_delete_transaction(|| f(self))
    }

    fn after_commit(&self, callback: Box<dyn FnOnce() + Send + 'static>) {
        self.connection.after_commit(callback);
    }

    fn with_savepoint<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.connection.with_savepoint(|| f(self))
    }

    fn load_group_state_snapshot_readonly(
        &self,
        group_id: &cgka_traits::types::GroupId,
        name: &str,
    ) -> StorageResult<cgka_traits::storage::GroupStateImage<Self::Mls>> {
        crate::protocol::storage::snapshots::load_group_state_readonly(self, group_id, name)
    }

    fn load_group_state_checkpoint_readonly(
        &self,
        group_id: &cgka_traits::types::GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<cgka_traits::storage::GroupCheckpointImage<Self::Mls>> {
        crate::protocol::storage::snapshots::load_group_state_checkpoint_readonly(
            self,
            group_id,
            checkpoint_id,
        )
    }

    fn list_snapshots_with_prefixes(
        &self,
        prefixes: &[&str],
    ) -> StorageResult<Vec<(cgka_traits::types::GroupId, String)>> {
        crate::protocol::storage::snapshots::list_with_prefixes(self, prefixes)
    }

    fn backend(&self) -> Backend {
        Backend::Sqlite
    }
}

fn read_pending_high_water(connection: &rusqlite::Connection) -> StorageResult<u64> {
    use rusqlite::{OptionalExtension, types::ValueRef};

    let value = connection
        .query_row_cached(
            "SELECT high_water FROM cgka_pending_ref_watermark WHERE singleton = 1",
            [],
            |row| {
                Ok(match row.get_ref(0)? {
                    ValueRef::Blob(bytes) => bytes.try_into().ok().map(u64::from_be_bytes),
                    _ => None,
                })
            },
        )
        .optional()
        .storage()?;
    value.flatten().ok_or_else(|| {
        StorageError::Backend("pending reference high-water metadata is missing or corrupt".into())
    })
}

/// The caller owns a transaction/savepoint containing the artifact write.
pub(super) fn raise_pending_ref(
    connection: &rusqlite::Connection,
    pending: u64,
) -> StorageResult<()> {
    if pending > read_pending_high_water(connection)? {
        connection
            .execute_cached(
                "UPDATE cgka_pending_ref_watermark SET high_water = ?1 WHERE singleton = 1",
                rusqlite::params![pending.to_be_bytes().as_slice()],
            )
            .storage()?;
    }
    Ok(())
}

impl KeyPackageBundleStorage for SqliteAccountStorage {
    fn stored_key_package_bundles<B: openmls_storage_traits::KeyPackage<CURRENT_VERSION>>(
        &self,
    ) -> StorageResult<Vec<StoredKeyPackageBundle<B>>> {
        self.openmls.stored_key_package_bundles()
    }

    fn has_stored_key_package_bundles(&self) -> StorageResult<bool> {
        self.openmls.has_stored_key_package_bundles()
    }

    fn delete_stored_key_package_bundle(&self, storage_key: &[u8]) -> StorageResult<()> {
        self.openmls.delete_stored_key_package_bundle(storage_key)
    }

    fn put_welcome_wrap_key(
        &self,
        key: &cgka_traits::peeler::LocalWelcomeWrapKey,
    ) -> StorageResult<()> {
        self.openmls.put_welcome_wrap_key(key)
    }

    fn welcome_wrap_key(
        &self,
        key_package_ref: &[u8],
    ) -> StorageResult<Option<cgka_traits::peeler::LocalWelcomeWrapKey>> {
        self.openmls.welcome_wrap_key(key_package_ref)
    }

    fn list_welcome_wrap_keys(
        &self,
    ) -> StorageResult<Vec<cgka_traits::peeler::LocalWelcomeWrapKey>> {
        self.openmls.list_welcome_wrap_keys()
    }

    fn delete_welcome_wrap_key(&self, key_package_ref: &[u8]) -> StorageResult<()> {
        self.openmls.delete_welcome_wrap_key(key_package_ref)
    }
}

impl cgka_traits::peeler::WelcomeWrapKeySource for SqliteAccountStorage {
    fn local_welcome_wrap_keys(
        &self,
    ) -> Result<Vec<cgka_traits::peeler::LocalWelcomeWrapKey>, cgka_traits::error::PeelerError>
    {
        self.openmls
            .list_welcome_wrap_keys()
            .map_err(cgka_traits::error::PeelerError::Storage)
    }
}

/// Install this connection's TEMP counter and trigger for
/// `cgka_openmls_write_epoch` so [`SqliteAccountStorage::openmls_data_version`]
/// can subtract this connection's own protocol writes from the durable
/// generation even across rollbacks, savepoints, and statement aborts.
pub(crate) fn install_openmls_write_epoch_tracker(
    connection: &crate::base::connection::SharedConnection,
) -> StorageResult<()> {
    let conn = connection.lock()?;
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS _mdk_own_openmls_write_epoch (
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             bumps INTEGER NOT NULL
         );
         INSERT OR IGNORE INTO temp._mdk_own_openmls_write_epoch (singleton, bumps)
         VALUES (1, 0);
         CREATE TEMP TRIGGER IF NOT EXISTS mdk_own_openmls_write_epoch_update
         AFTER UPDATE ON main.cgka_openmls_write_epoch
         BEGIN
             UPDATE _mdk_own_openmls_write_epoch
                SET bumps = bumps + 1
              WHERE singleton = 1;
         END;",
    )
    .storage()
}

impl SqliteAccountStorage {
    pub(super) fn mls_group_write_generation_on(
        &self,
        conn: &rusqlite::Connection,
        group_id: &cgka_traits::types::GroupId,
    ) -> Option<u64> {
        // Packed like `mls_write_generation`, with this connection's half
        // counting only the group's own OpenMLS writes and the writes that
        // move every group (rollbacks, restores, wipes).
        let group_key = crate::protocol::openmls_storage::mls_group_key(group_id).ok()?;
        let data_version = self.openmls_data_version_on(conn).ok()?;
        let own = self.connection.openmls_group_write_generation(&group_key) & 0xffff_ffff;
        Some((data_version << 32) | own)
    }

    /// The upper half of the OpenMLS write generations.
    /// Tracks committed writes by other connections or processes to the
    /// protocol tables backing cached MLS groups, past peel contexts, and
    /// replay snapshots (`openmls_values`, `cgka_groups`,
    /// `cgka_group_snapshots`, `cgka_group_state_checkpoints`) plus
    /// `PeelDeferred` `put_message` writes and transitions into `PeelDeferred`
    /// via `update_message_state` in `cgka_messages` (used to
    /// invalidate cross-connection deferred-peel cursors) via
    /// `cgka_openmls_write_epoch`, cached by `PRAGMA data_version`. App-table
    /// writes on sibling connections advance `PRAGMA data_version` without
    /// moving this epoch, avoiding cross-connection cache wipes; sibling
    /// `PeelDeferred` writes advance this epoch and therefore also invalidate
    /// sibling connections' cached MLS groups and peel contexts. Each half
    /// wraps at 2^32; a wrap between two reads of the same cache entry is not
    /// a realistic event.
    pub(crate) fn openmls_data_version(&self) -> StorageResult<u64> {
        self.openmls_data_version_on(&*self.lock()?)
    }

    pub(crate) fn openmls_data_version_on(
        &self,
        conn: &rusqlite::Connection,
    ) -> StorageResult<u64> {
        let data_version: i64 = conn
            .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
            .storage()?;
        if let Some(cached) = self.connection.cached_openmls_foreign_epoch(data_version) {
            return Ok(cached);
        }
        let foreign_epoch = conn
            .query_row_cached(
                "SELECT m.generation - t.bumps
                   FROM main.cgka_openmls_write_epoch m, temp._mdk_own_openmls_write_epoch t
                  WHERE m.singleton = 1 AND t.singleton = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .storage()? as u64;
        self.connection
            .cache_openmls_foreign_epoch(data_version, foreign_epoch);
        Ok(foreign_epoch)
    }
}

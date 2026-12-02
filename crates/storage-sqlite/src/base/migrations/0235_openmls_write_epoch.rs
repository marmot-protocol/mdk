use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

/// Tracks committed writes to the protocol tables that back `MlsGroupCache`,
/// `PastPeelContextCache`, and `ReplaySource` so sibling connections (such as
/// `MarmotApp`'s `app_storage` connection) writing app-only tables do not
/// invalidate cached MLS groups or past peel contexts on every event.
pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS cgka_openmls_write_epoch (
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             generation INTEGER NOT NULL
         );
         INSERT OR IGNORE INTO cgka_openmls_write_epoch (singleton, generation)
         VALUES (1, 0);

         CREATE TRIGGER IF NOT EXISTS trg_openmls_values_write_epoch_insert
         AFTER INSERT ON openmls_values
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS trg_openmls_values_write_epoch_update
         AFTER UPDATE ON openmls_values
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS trg_openmls_values_write_epoch_delete
         AFTER DELETE ON openmls_values
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;

         CREATE TRIGGER IF NOT EXISTS trg_cgka_groups_write_epoch_insert
         AFTER INSERT ON cgka_groups
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS trg_cgka_groups_write_epoch_update
         AFTER UPDATE ON cgka_groups
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS trg_cgka_groups_write_epoch_delete
         AFTER DELETE ON cgka_groups
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;

         CREATE TRIGGER IF NOT EXISTS trg_cgka_group_snapshots_write_epoch_insert
         AFTER INSERT ON cgka_group_snapshots
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS trg_cgka_group_snapshots_write_epoch_update
         AFTER UPDATE ON cgka_group_snapshots
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS trg_cgka_group_snapshots_write_epoch_delete
         AFTER DELETE ON cgka_group_snapshots
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;

         CREATE TRIGGER IF NOT EXISTS trg_cgka_group_state_checkpoints_write_epoch_insert
         AFTER INSERT ON cgka_group_state_checkpoints
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS trg_cgka_group_state_checkpoints_write_epoch_update
         AFTER UPDATE ON cgka_group_state_checkpoints
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS trg_cgka_group_state_checkpoints_write_epoch_delete
         AFTER DELETE ON cgka_group_state_checkpoints
         BEGIN
             UPDATE cgka_openmls_write_epoch
                SET generation = generation + 1
              WHERE singleton = 1;
         END;",
    )
    .storage()
}

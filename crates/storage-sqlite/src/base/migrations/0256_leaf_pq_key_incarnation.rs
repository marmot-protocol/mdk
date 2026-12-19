//! Migration 0256: record each scanned peer leaf's incarnation (mdk#4240),
//! the epoch its slot was last filled by an Add or this device's join, so a
//! scan can tell a leaf removed and added again at the same index in one
//! Commit from an Update of it. `NULL` for a row scanned before this
//! migration, until the group's next scan.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE group_leaf_pq_keys
         ADD COLUMN incarnation_epoch INTEGER
             CHECK(incarnation_epoch IS NULL OR incarnation_epoch >= 0);",
    )
    .storage()
}

//! Migration 0257: keep each scanned slot's baseline leaf while the group
//! does not hold it (mdk#4272). A `group_leaf_pq_keys` row becomes the leaf
//! a slot's Updates continue; `held` says whether the group held it at the
//! last scan. A scan that finds the slot empty, or filled again by a leaf
//! that raises an alert, keeps the row with `held = 0`, so a reorg back to
//! that leaf is not taken for a new one. `signature_key_hash` is the SHA-256
//! of the leaf's MLS signature key: a leaf matches a row not held only with
//! the same account, incarnation and signature key, since another branch can
//! fill the slot at the same epoch. Existing rows are the leaves the last
//! scan held, with no signature key until the group's next scan.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE group_leaf_pq_keys
         ADD COLUMN held INTEGER NOT NULL DEFAULT 1 CHECK(held IN (0, 1));
         ALTER TABLE group_leaf_pq_keys
         ADD COLUMN signature_key_hash BLOB
             CHECK(signature_key_hash IS NULL OR length(signature_key_hash) = 32);",
    )
    .storage()
}

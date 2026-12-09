//! Migration 0249: an index led by `retention_expires_at`, then `group_id_hex`,
//! for the account-wide retention reads (mdk#3986). The earliest pinned expiry
//! after a time is one seek of it, instead of a walk of every row that carries
//! an expiry, and an expiry-range read can name groups from the index alone.
//! It is partial like `idx_app_events_group_retention_expiry`, so rows without
//! a finite retention decision stay out of it.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_app_events_retention_expiry
         ON app_events(retention_expires_at, group_id_hex)
         WHERE retention_expires_at IS NOT NULL;",
    )
    .storage()
}

//! Migration 0249: an index led by `retention_expires_at`, so the account-wide
//! next-expiry read behind `next_retention_sweep_due` (mdk#3986) finds the
//! earliest pinned expiry with one index seek instead of walking every row that
//! carries one. Partial like `idx_app_events_group_retention_expiry`, so rows
//! without a finite retention decision stay out of it.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_app_events_retention_expiry
         ON app_events(retention_expires_at)
         WHERE retention_expires_at IS NOT NULL;",
    )
    .storage()
}

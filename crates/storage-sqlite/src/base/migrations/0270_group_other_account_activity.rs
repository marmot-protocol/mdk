//! Migration 0270: per-group authenticated non-self-account activity epoch for
//! sibling device-group recovery corroboration (`marmot-protocol/mdk#5252`).
//!
//! Stores one row per group recording the highest epoch in which this copy
//! authenticated a commit, processed application message, or Welcome from an
//! account other than its own. Kept outside `cgka_groups` so incoming
//! application messages do not move `GroupWriteGeneration`, and outside
//! snapshots so canonical apply updates/clears it explicitly on rewinds and
//! replacement Welcomes. Cascades automatically on `DELETE FROM cgka_groups`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE cgka_group_other_account_activity (
            group_id BLOB PRIMARY KEY NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            activity_epoch INTEGER NOT NULL CHECK(activity_epoch >= 0)
        ) WITHOUT ROWID;",
    )
    .storage()?;
    Ok(())
}

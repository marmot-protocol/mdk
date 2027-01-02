//! Migration 0282: per-group `high_water_tip_epoch` (marmot#593, marmot#601).
//!
//! The highest epoch a settled pass found eligible or this copy confirmed.
//! Every rollback-horizon and retention measure reads it, so it must not fall
//! when a witness-boosted branch moves the tip to a lower epoch. It is kept
//! outside `cgka_groups` because a group snapshot restores that record.
//! Existing groups get no row here: whether an earlier pass resolved a losing
//! branch is the engine's to judge, and it does when it loads the group.
//! Cascades on `DELETE FROM cgka_groups`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE cgka_group_high_water_tips (
            group_id BLOB PRIMARY KEY NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            tip_epoch INTEGER NOT NULL CHECK(tip_epoch >= 0)
        ) WITHOUT ROWID;",
    )
    .storage()?;
    Ok(())
}

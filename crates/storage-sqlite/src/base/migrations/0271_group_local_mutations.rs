//! Migration 0271: per-group durable record of confirmed non-`SelfUpdate`
//! local group mutations authored by this device (`marmot-protocol/mdk#5252`).
//!
//! Retained independently of `cgka_own_commit_intents` (which prunes after
//! `max_rewind_commits` epochs and excludes same-account device changes and
//! capability toggles) so sibling recovery auto-install never silently undoes
//! a confirmed fork-local mutation whose effect does not survive in the
//! authenticated replacement state. Cleared only on replacement Welcome
//! install; cascades automatically on `DELETE FROM cgka_groups`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE cgka_group_local_mutations (
            group_id BLOB PRIMARY KEY NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            mutations BLOB NOT NULL
        ) WITHOUT ROWID;",
    )
    .storage()?;
    Ok(())
}

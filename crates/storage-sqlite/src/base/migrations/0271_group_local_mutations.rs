//! Migration 0271: per-group durable `authored_group_mutation` boolean flag
//! (`marmot-protocol/mdk#5252`).
//!
//! Records whether this copy of a group has authored any confirmed
//! non-`SelfUpdate` local group mutation (or has unknown pre-upgrade history),
//! independently of `cgka_own_commit_intents` pruning and peer activity.
//!
//! - Pre-existing `cgka_groups` rows are seeded with `authored_group_mutation = 1`
//!   so copies that were already forked before upgrading fail closed to
//!   `AwaitingConfirmation` rather than silently overwriting unknown history.
//! - Fresh databases have no rows in `cgka_groups`, so the backfill inserts
//!   nothing; fresh `CreateGroup`, `JoinWelcome`, `ReInit` creation, and
//!   explicit `confirm_group_rejoin` write `0` atomically.
//! - Cascades automatically on `DELETE FROM cgka_groups`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE cgka_group_local_mutations (
            group_id BLOB PRIMARY KEY NOT NULL REFERENCES cgka_groups(id) ON DELETE CASCADE,
            authored_group_mutation INTEGER NOT NULL CHECK(authored_group_mutation IN (0, 1))
        ) WITHOUT ROWID;
        INSERT INTO cgka_group_local_mutations (group_id, authored_group_mutation)
        SELECT id, 1 FROM cgka_groups;",
    )
    .storage()?;
    Ok(())
}

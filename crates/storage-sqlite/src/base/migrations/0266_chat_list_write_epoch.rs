use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

/// Durable generation counter for committed writes to non-cache `Side::App`
/// tables that feed `chat_list_rows` and account projection state (mdk#4517).
///
/// Updated at most once per transaction by per-connection `TEMP` triggers
/// installed in `cross::group_writes` (gated by
/// `temp._mdk_own_chat_list_write_epoch.last_bumped_tx` against a
/// per-connection commit/rollback counter), so multi-row writes pay at most
/// one durable row update per transaction, rolled-back transactions and
/// savepoints undo both durable and own counters atomically, sibling
/// protocol-only engine commits leave the counter untouched, and concurrent
/// writes from another OS process are never masked by protocol commits.
pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS app_chat_list_write_epoch (
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             generation INTEGER NOT NULL
         );
         INSERT OR IGNORE INTO app_chat_list_write_epoch (singleton, generation)
         VALUES (1, 0);",
    )
    .storage()?;
    Ok(())
}

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS declined_invitation_routes (
            group_id_hex TEXT PRIMARY KEY NOT NULL,
            welcome TEXT
        ) WITHOUT ROWID;",
    )
    .storage()
}

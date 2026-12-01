use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_chat_list_unread_mentions
         ON chat_list_unread_messages (group_id_hex, message_id_hex)
         WHERE mentions_local = 1",
    )
    .storage()
}

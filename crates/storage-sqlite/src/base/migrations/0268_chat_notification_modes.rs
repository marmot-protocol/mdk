use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

/// Per-chat notification mode (mdk#4318), kept apart from
/// `chat_notification_settings` because a row there means "muted" and
/// unmuting deletes it. No row, like mode 0, means every message notifies.
pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS chat_notification_modes (
             group_id_hex TEXT PRIMARY KEY NOT NULL,
             mode INTEGER NOT NULL CHECK (mode IN (0, 1)),
             updated_at_ms INTEGER NOT NULL,
             FOREIGN KEY (group_id_hex) REFERENCES account_groups(group_id_hex) ON DELETE CASCADE
         );",
    )
    .storage()
}

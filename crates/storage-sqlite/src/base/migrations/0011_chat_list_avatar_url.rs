use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    if !super::table_has_column(tx, "chat_list_rows", "avatar_url")? {
        tx.execute_batch(
            r#"
ALTER TABLE chat_list_rows ADD COLUMN avatar_url TEXT;
"#,
        )
        .storage()?;
    }
    tx.execute_batch(
        r#"
UPDATE chat_list_rows SET updated_at = 0;
"#,
    )
    .storage()
}

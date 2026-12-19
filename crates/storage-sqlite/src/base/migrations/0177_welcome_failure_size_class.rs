//! Best-effort coarse diagnosis on the existing Welcome repair pointer.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch("ALTER TABLE app_pending_welcome_delivery ADD COLUMN size_class TEXT")
        .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::{query_tuple, schema_at};
    use crate::base::migrations::run_through;

    #[test]
    fn existing_repair_pointer_survives_with_unknown_diagnosis() {
        let mut connection = schema_at(176);
        connection.execute("INSERT INTO app_pending_welcome_delivery (message_id_hex, group_id_hex, recipient_hex, recorded_at) VALUES ('welcome', 'chat', 'recipient', 7)", []).unwrap();
        run_through(&mut connection, 177).unwrap();
        let row = query_tuple::<(String, String, String, i64, Option<String>)>(
            &connection,
            "SELECT message_id_hex, group_id_hex, recipient_hex, recorded_at, size_class FROM app_pending_welcome_delivery",
        );
        assert_eq!(
            row,
            ("welcome".into(), "chat".into(), "recipient".into(), 7, None)
        );
    }
}

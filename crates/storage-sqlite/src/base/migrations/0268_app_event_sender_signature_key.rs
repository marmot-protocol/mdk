//! Migration 0268: record the signature key of the MLS leaf that sent each
//! received app event (mdk#3682).
//!
//! `sender` names the sending account, and an account can hold several
//! leaves. The leaves differ by signature key, so the key is what tells this
//! device's own leaves, its linked devices' leaves and a sign-in nobody
//! approved apart. Rows recorded before this migration, rows this device sent
//! and rows whose leaf the engine did not name keep `NULL`.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch("ALTER TABLE app_events ADD COLUMN sender_signature_key BLOB;")
        .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::{query_value, schema_at};

    #[test]
    fn migration_0268_adds_a_null_sender_signature_key_to_existing_rows() {
        let mut conn = schema_at(267);
        conn.execute(
            "INSERT INTO app_events(
                group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                direction, sender, plaintext, kind, tags_json, recorded_at, received_at
             ) VALUES ('aa', 'm1', 's1', 3, 'received', 'alice', 'hi', 9, '[]', 100, 100)",
            [],
        )
        .unwrap();

        crate::base::migrations::run_through(&mut conn, 268).unwrap();

        let missing: i64 = query_value(
            &conn,
            "SELECT sender_signature_key IS NULL FROM app_events
                 WHERE group_id_hex = 'aa' AND message_id_hex = 'm1'",
        );
        assert_eq!(missing, 1, "a row from before the migration has no key");

        conn.execute(
            "UPDATE app_events SET sender_signature_key = x'5a5a'
             WHERE group_id_hex = 'aa' AND message_id_hex = 'm1'",
            [],
        )
        .unwrap();
        let stored: Vec<u8> = query_value(
            &conn,
            "SELECT sender_signature_key FROM app_events
                 WHERE group_id_hex = 'aa' AND message_id_hex = 'm1'",
        );
        assert_eq!(stored, vec![0x5A, 0x5A]);
    }
}

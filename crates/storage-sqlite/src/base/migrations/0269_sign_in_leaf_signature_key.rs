//! Migration 0269: store the leaf signature key of each sign-in's newest
//! KeyPackage (mdk#3682), so a message whose leaf signs with that key can be
//! matched to the sign-in the user is asked about. `NULL` for a row recorded
//! before this migration, until the slot publishes again.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch("ALTER TABLE account_sign_ins ADD COLUMN leaf_signature_key BLOB;")
        .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::{query_value, schema_at};
    use crate::base::migrations::run_through;

    #[test]
    fn migration_0269_leaves_existing_sign_ins_without_a_leaf_signature_key() {
        let mut conn = schema_at(268);
        conn.execute_batch(
            "INSERT INTO account_sign_ins (
                 slot_id_hex, before_this_device, client, appeared_at, last_published_at,
                 key_package_event_id_hex, key_package_ref_hex, signed_in, answer,
                 answered_at, roster_pending
             ) VALUES ('legacy', 0, '', 10, 10, 'e', 'r', 1, 'none', NULL, 0);",
        )
        .unwrap();

        run_through(&mut conn, 269).unwrap();

        let missing: i64 = query_value(
            &conn,
            "SELECT leaf_signature_key IS NULL FROM account_sign_ins WHERE slot_id_hex = 'legacy'",
        );
        assert_eq!(missing, 1);
    }
}

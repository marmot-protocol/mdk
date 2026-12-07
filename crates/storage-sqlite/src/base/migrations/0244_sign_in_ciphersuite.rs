//! Migration 0244: store the decoded MLS ciphersuite on each sign-in row
//! so secondary-slot suppression only applies to decoded non-`0x0001` packages.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE account_sign_ins
         ADD COLUMN ciphersuite INTEGER NOT NULL DEFAULT 1
             CHECK(ciphersuite >= 0 AND ciphersuite <= 65535);",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::{Connection, params};

    #[test]
    fn migration_244_defaults_existing_rows_and_stores_secondary_ciphersuite() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 243).unwrap();
        conn.execute_batch(
            "INSERT INTO account_sign_ins (
                 slot_id_hex, before_this_device, client, appeared_at, last_published_at,
                 key_package_event_id_hex, key_package_ref_hex, signed_in, answer, answered_at,
                 roster_pending
             ) VALUES ('legacy', 0, '', 10, 10, 'e1', 'r1', 1, 'none', NULL, 0);",
        )
        .unwrap();

        run_through(&mut conn, 244).unwrap();

        let legacy_cs: i64 = conn
            .query_row(
                "SELECT ciphersuite FROM account_sign_ins WHERE slot_id_hex = 'legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_cs, 1);

        conn.execute(
            "INSERT INTO account_sign_ins (
                 slot_id_hex, before_this_device, client, appeared_at, last_published_at,
                 key_package_event_id_hex, key_package_ref_hex, signed_in, answer, answered_at,
                 roster_pending, ciphersuite
             ) VALUES ('pq', 0, '', 20, 20, 'e2', 'r2', 1, 'none', NULL, 0, ?1)",
            params![i64::from(0x0020_u16)],
        )
        .unwrap();
        let pq_cs: i64 = conn
            .query_row(
                "SELECT ciphersuite FROM account_sign_ins WHERE slot_id_hex = 'pq'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pq_cs, 0x0020);
    }
}

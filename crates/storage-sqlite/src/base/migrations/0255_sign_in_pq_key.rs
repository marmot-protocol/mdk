//! Migration 0255: store the `0x8011` key of each sign-in's newest KeyPackage
//! (mdk#4241), so the app can tell the user an unlinked device holds another
//! post-quantum key than the account's. `pq_key_hash` is the SHA-256 of the
//! `ML-DSA-44` key, empty for a KeyPackage without `0x8011`, and `NULL` for a
//! row recorded before this migration, until the slot publishes again.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE account_sign_ins
         ADD COLUMN pq_key_hash BLOB
             CHECK(pq_key_hash IS NULL OR length(pq_key_hash) IN (0, 32));",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::Connection;

    #[test]
    fn migration_255_leaves_existing_rows_unrecorded_and_refuses_a_malformed_hash() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 254).unwrap();
        let insert = |conn: &Connection, slot: &str, hash: &str| {
            conn.execute_batch(&format!(
                "INSERT INTO account_sign_ins (
                     slot_id_hex, before_this_device, client, appeared_at, last_published_at,
                     key_package_event_id_hex, key_package_ref_hex, signed_in, answer,
                     answered_at, roster_pending {}
                 ) VALUES ('{slot}', 0, '', 10, 10, 'e', 'r', 1, 'none', NULL, 0 {});",
                if hash.is_empty() { "" } else { ", pq_key_hash" },
                if hash.is_empty() {
                    String::new()
                } else {
                    format!(", {hash}")
                },
            ))
        };
        insert(&conn, "legacy", "").unwrap();

        run_through(&mut conn, 255).unwrap();

        let legacy: Option<Vec<u8>> = conn
            .query_row(
                "SELECT pq_key_hash FROM account_sign_ins WHERE slot_id_hex = 'legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy, None);
        insert(&conn, "absent", "x''").unwrap();
        insert(&conn, "key", &format!("x'{}'", "ab".repeat(32))).unwrap();
        assert!(insert(&conn, "short", "x'abcd'").is_err());
    }
}

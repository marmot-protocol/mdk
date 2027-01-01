//! Migration 0281: durable private KeyPackage deferred requests, exact
//! `kind:459` request event ownership, and `kind:460` hand-off batch
//! ownership (mdk#5230).
//!
//! - `private_key_package_requests.last_request_event_id` records the exact
//!   `kind:459` `app_event_id` that armed `requested_at`, so withdrawal or
//!   send failure clears only that exact request across reopen instead of
//!   correlating by wall-clock timestamp.
//! - `private_key_package_deferred_requests` persists inbound `kind:459`
//!   requests received while this device is untagged or waiting on
//!   `account_pq_seed_hold`, scoped by `(group_id_hex, from_slot_hex,
//!   ciphersuite)`, so reopening preserves burst demand above `STOCK_TARGET`.
//! - `private_key_package_hand_off_events` persists which `kind:460`
//!   `app_event_id` last queued each issued private KeyPackage reference, so
//!   post-reopen withdrawal or delayed publish failure clears only the exact
//!   withdrawn/failed hand-off's `hand_off_queued` marks.
//!
//! No rows are seeded.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE private_key_package_requests ADD COLUMN last_request_event_id TEXT;
        CREATE TABLE private_key_package_deferred_requests (
            group_id_hex TEXT NOT NULL,
            from_slot_hex TEXT NOT NULL,
            ciphersuite INTEGER NOT NULL CHECK(ciphersuite >= 0 AND ciphersuite <= 65535),
            want INTEGER NOT NULL CHECK(want BETWEEN 1 AND 100),
            message_id_hex TEXT NOT NULL,
            PRIMARY KEY (group_id_hex, from_slot_hex, ciphersuite)
        );
        CREATE TABLE private_key_package_hand_off_events (
            key_package_ref_hex TEXT PRIMARY KEY NOT NULL,
            group_id_hex TEXT NOT NULL,
            app_event_id TEXT NOT NULL
        );
        CREATE INDEX idx_private_key_package_hand_off_events_event
            ON private_key_package_hand_off_events (group_id_hex, app_event_id);",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use super::super::test_support::table_columns;
    use crate::base::migrations::fixtures::schema_at;
    use crate::base::migrations::run_through;
    use rusqlite::params;

    #[test]
    fn migration_0281_upgrades_from_master_0280_and_creates_private_key_package_sync_state() {
        let mut conn = schema_at(280);
        // Seed an existing master-0280 request row to confirm upgrading from
        // 0280 -> 0281 preserves existing rows with `last_request_event_id IS NULL`
        // and preserves 0280's ledger entry.
        conn.execute(
            "INSERT INTO private_key_package_requests (issuer_slot_hex, need, requested_at)
             VALUES (?1, ?2, ?3)",
            params!["aa".repeat(32), 10_i64, 1_000_i64],
        )
        .unwrap();

        run_through(&mut conn, 281).unwrap();

        let ledger: Vec<(i64, String)> = conn
            .prepare(
                "SELECT version, name FROM cgka_schema_migrations
                 WHERE version IN (280, 281)
                 ORDER BY version",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            ledger,
            vec![
                (280, "0280_recovery_coverage_uncover_indexes".to_owned()),
                (281, "0281_private_key_package_sync_state".to_owned()),
            ]
        );

        let preserved: (i64, Option<i64>, Option<String>) = conn
            .query_row(
                "SELECT need, requested_at, last_request_event_id
                 FROM private_key_package_requests
                 WHERE issuer_slot_hex = ?1",
                params!["aa".repeat(32)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(preserved, (10, Some(1_000), None));

        assert_eq!(
            table_columns(&conn, "private_key_package_requests"),
            vec![
                "issuer_slot_hex",
                "need",
                "requested_at",
                "last_request_event_id",
            ]
        );
        assert_eq!(
            table_columns(&conn, "private_key_package_deferred_requests"),
            vec![
                "group_id_hex",
                "from_slot_hex",
                "ciphersuite",
                "want",
                "message_id_hex",
            ]
        );
        assert_eq!(
            table_columns(&conn, "private_key_package_hand_off_events"),
            vec!["key_package_ref_hex", "group_id_hex", "app_event_id"]
        );

        let index_exists: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_schema
                    WHERE type = 'index'
                      AND name = 'idx_private_key_package_hand_off_events_event'
                )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(index_exists);
    }
}

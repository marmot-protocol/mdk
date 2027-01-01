//! Migration 0278: protocol-owned durable requester active-grant table for
//! `kind 479` sibling chat recovery (`marmot#574`, `mdk#5252`).
//!
//! Stores at most one active grant per `group_id` outside snapshots (cascading
//! on `cgka_groups` deletion), preserving cancellation status, Commit-first
//! coverage flags, probe baseline continuity, and carried-forward public
//! `(coordinator_key_hash, key_package_ref)` pairs across restarts and
//! convergence rewinds.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE cgka_sibling_recovery_grants (
             group_id BLOB PRIMARY KEY REFERENCES cgka_groups(id) ON DELETE CASCADE,
             record BLOB NOT NULL
         );",
    )
    .storage()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, params};

    #[test]
    fn migration_0278_creates_active_grant_table_with_group_cascade() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        crate::base::migrations::run_through(&mut conn, 278).unwrap();

        let group_id = vec![0xab_u8; 16];
        conn.execute(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 1, ?2)",
            params![group_id.as_slice(), b"group".as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_sibling_recovery_grants (group_id, record) VALUES (?1, ?2)",
            params![group_id.as_slice(), b"grant".as_slice()],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM cgka_groups WHERE id = ?1",
            params![group_id.as_slice()],
        )
        .unwrap();
        let remaining: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cgka_sibling_recovery_grants WHERE group_id = ?1",
                params![group_id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
    }
}

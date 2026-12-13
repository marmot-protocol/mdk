//! Migration 0258: pin each peer account to a set of post-quantum keys
//! (marmot#562). An account whose devices have not yet converged on one key
//! shows a key per device, so `peer_pq_key_pins` takes one row per account
//! and key. `superseded` marks a key a leaf moved off to another pinned key
//! of the account; it goes once no scanned leaf carries it. Each existing
//! pin stays, as its account's only key.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE peer_pq_key_pin_sets (
            account_id_hex TEXT NOT NULL,
            pq_key_hash BLOB NOT NULL CHECK(length(pq_key_hash) = 32),
            pinned_at INTEGER NOT NULL CHECK(pinned_at >= 0),
            superseded INTEGER NOT NULL DEFAULT 0 CHECK(superseded IN (0, 1)),
            PRIMARY KEY (account_id_hex, pq_key_hash)
        ) WITHOUT ROWID;
        INSERT INTO peer_pq_key_pin_sets (account_id_hex, pq_key_hash, pinned_at)
            SELECT account_id_hex, pq_key_hash, pinned_at FROM peer_pq_key_pins;
        DROP TABLE peer_pq_key_pins;
        ALTER TABLE peer_pq_key_pin_sets RENAME TO peer_pq_key_pins;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::Connection;

    #[test]
    fn an_existing_pin_becomes_its_accounts_only_key() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 257).unwrap();
        conn.execute(
            "INSERT INTO peer_pq_key_pins (account_id_hex, pq_key_hash, pinned_at)
             VALUES ('aa', ?1, 7)",
            [vec![1_u8; 32]],
        )
        .unwrap();
        run_through(&mut conn, 258).unwrap();
        conn.execute(
            "INSERT INTO peer_pq_key_pins (account_id_hex, pq_key_hash, pinned_at)
             VALUES ('aa', ?1, 8)",
            [vec![2_u8; 32]],
        )
        .unwrap();
        let rows: Vec<(String, Vec<u8>, i64, bool)> = conn
            .prepare("SELECT * FROM peer_pq_key_pins ORDER BY pq_key_hash")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                ("aa".into(), vec![1; 32], 7, false),
                ("aa".into(), vec![2; 32], 8, false)
            ]
        );
    }
}

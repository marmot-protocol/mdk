//! Migration 0239: key `cgka_key_package_lifecycle` by `ciphersuite` and
//! `cgka_account_device_history_keys` by `(marmot_identity, ciphersuite)`
//! (marmot-protocol/mdk#3974).
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        r#"
CREATE TABLE cgka_key_package_lifecycle_next (
    ciphersuite INTEGER PRIMARY KEY CHECK (ciphersuite BETWEEN 0 AND 65535),
    record BLOB NOT NULL
);
INSERT INTO cgka_key_package_lifecycle_next (ciphersuite, record)
SELECT 1, record FROM cgka_key_package_lifecycle;
DROP TABLE cgka_key_package_lifecycle;
ALTER TABLE cgka_key_package_lifecycle_next RENAME TO cgka_key_package_lifecycle;

CREATE TABLE cgka_account_device_history_keys_next (
    marmot_identity BLOB NOT NULL,
    ciphersuite INTEGER NOT NULL CHECK (ciphersuite BETWEEN 0 AND 65535),
    public_key BLOB NOT NULL,
    private_key BLOB NOT NULL,
    PRIMARY KEY (marmot_identity, ciphersuite)
);
INSERT INTO cgka_account_device_history_keys_next (
    marmot_identity,
    ciphersuite,
    public_key,
    private_key
)
SELECT marmot_identity, ciphersuite, public_key, private_key
FROM cgka_account_device_history_keys;
DROP TABLE cgka_account_device_history_keys;
ALTER TABLE cgka_account_device_history_keys_next
    RENAME TO cgka_account_device_history_keys;
"#,
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use cgka_traits::maintenance::KeyPackageLifecycleState;
    use rusqlite::{Connection, params};

    #[test]
    fn migration_0239_rekeys_key_package_lifecycle_and_history_keys_losslessly() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 238).unwrap();

        let lifecycle = KeyPackageLifecycleState::slot_only("legacy-slot".into());
        let lifecycle_bytes = serde_json::to_vec(&lifecycle).unwrap();
        conn.execute(
            "INSERT INTO cgka_key_package_lifecycle (singleton, record) VALUES (1, ?1)",
            params![lifecycle_bytes],
        )
        .unwrap();

        let alice = vec![0xA1_u8; 32];
        let alice_pub = vec![0x11_u8; 32];
        let alice_priv = vec![0x12_u8; 32];
        let bob = vec![0xB2_u8; 32];
        let bob_pub = vec![0x21_u8; 32];
        let bob_priv = vec![0x22_u8; 32];
        conn.execute(
            "INSERT INTO cgka_account_device_history_keys
                 (marmot_identity, ciphersuite, public_key, private_key)
             VALUES (?1, 1, ?2, ?3), (?4, 3, ?5, ?6)",
            params![alice, alice_pub, alice_priv, bob, bob_pub, bob_priv],
        )
        .unwrap();

        run_through(&mut conn, 239).unwrap();

        let (suite, stored_record): (u16, Vec<u8>) = conn
            .query_row(
                "SELECT ciphersuite, record FROM cgka_key_package_lifecycle",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(suite, 1);
        assert_eq!(stored_record, lifecycle_bytes);

        let pq_lifecycle = KeyPackageLifecycleState::slot_only("pq-slot".into());
        let pq_bytes = serde_json::to_vec(&pq_lifecycle).unwrap();
        conn.execute(
            "INSERT INTO cgka_key_package_lifecycle (ciphersuite, record) VALUES (?1, ?2)",
            params![0x0020_u16, pq_bytes],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM cgka_key_package_lifecycle",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            2
        );

        for invalid_suite in [-1_i64, 65_536_i64] {
            assert!(
                conn.execute(
                    "INSERT INTO cgka_key_package_lifecycle (ciphersuite, record) VALUES (?1, ?2)",
                    params![invalid_suite, b"{}"],
                )
                .is_err(),
                "invalid lifecycle ciphersuite {invalid_suite} must fail CHECK constraint"
            );
        }

        type HistoryKeyRow = (Vec<u8>, u16, Vec<u8>, Vec<u8>);
        let mut stmt = conn
            .prepare(
                "SELECT marmot_identity, ciphersuite, public_key, private_key
                 FROM cgka_account_device_history_keys
                 ORDER BY marmot_identity, ciphersuite",
            )
            .unwrap();
        let rows: Vec<HistoryKeyRow> = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                (alice.clone(), 1, alice_pub.clone(), alice_priv.clone()),
                (bob, 3, bob_pub, bob_priv),
            ]
        );

        // Same marmot_identity can now hold a distinct ciphersuite row.
        conn.execute(
            "INSERT INTO cgka_account_device_history_keys
                 (marmot_identity, ciphersuite, public_key, private_key)
             VALUES (?1, ?2, ?3, ?4)",
            params![alice, 0x0020_u16, vec![0x20_u8; 32], vec![0x21_u8; 32]],
        )
        .unwrap();

        // Duplicate (marmot_identity, ciphersuite) is rejected.
        assert!(
            conn.execute(
                "INSERT INTO cgka_account_device_history_keys
                     (marmot_identity, ciphersuite, public_key, private_key)
                 VALUES (?1, 1, ?2, ?3)",
                params![alice, alice_pub, alice_priv],
            )
            .is_err()
        );

        for invalid_suite in [-1_i64, 65_536_i64] {
            assert!(
                conn.execute(
                    "INSERT INTO cgka_account_device_history_keys
                         (marmot_identity, ciphersuite, public_key, private_key)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        vec![0xCC_u8; 32],
                        invalid_suite,
                        vec![1_u8; 32],
                        vec![2_u8; 32]
                    ],
                )
                .is_err(),
                "invalid history key ciphersuite {invalid_suite} must fail CHECK constraint"
            );
        }
    }

    #[test]
    fn migration_0239_succeeds_when_both_tables_are_empty() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 238).unwrap();
        run_through(&mut conn, 239).unwrap();

        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM cgka_key_package_lifecycle",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM cgka_account_device_history_keys",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );
    }
}

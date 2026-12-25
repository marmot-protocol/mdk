//! Populated-database and interrupted-upgrade checks using historical DDL.
//! All data and keys are synthetic; no installed app databases are accessed.
use super::*;
use sha2::{Digest, Sha256};
use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

const HISTORICAL_SQL: &str = include_str!("fixtures/pre_ledger.sql");
const TABLES: &[&str] = &[
    "directory_users",
    "directory_user_follows",
    "directory_follow_source_relays",
    "directory_known_user_reasons",
    "directory_search_graph_users",
    "directory_search_graph_follows",
];

fn encrypted_connection(path: &std::path::Path) -> Connection {
    fs_private::ensure_private_db_files(path).unwrap();
    let conn = Connection::open(path).unwrap();
    open_hardened_sqlcipher(
        &conn,
        &SqlCipherKey::raw([0x41; 32]),
        SqlCipherHardening::live_cache(),
    )
    .unwrap();
    conn
}

/// Hash every typed v1-schema value, including rowids, with deterministic row
/// ordering. Migration 4 appends `follows_created_at INTEGER NOT NULL DEFAULT 0`
/// to `directory_users` and `directory_search_graph_users`; comparing v1 columns
/// verifies every historical column and rowid stays unchanged.
fn snapshot(conn: &Connection) -> Vec<(u64, Vec<u8>)> {
    TABLES
        .iter()
        .map(|table| {
            let columns_sql = match *table {
                "directory_users" => {
                    "rowid, account_id_hex, npub, local_account_json, profile_json, \
                     relay_lists_json, key_package_json, updated_at"
                }
                "directory_search_graph_users" => {
                    "rowid, account_id_hex, npub, profile_json, metadata_updated_at, \
                     metadata_expires_at, follows_known, follows_updated_at, created_at, updated_at"
                }
                _ => "rowid, *",
            };
            let mut statement = conn
                .prepare(&format!("SELECT {columns_sql} FROM {table} ORDER BY rowid"))
                .unwrap();
            let columns = statement.column_count();
            let mut rows = statement.query([]).unwrap();
            let mut hash = Sha256::new();
            let mut count = 0;
            while let Some(row) = rows.next().unwrap() {
                for column in 0..columns {
                    let value: rusqlite::types::Value = row.get(column).unwrap();
                    let bytes = format!("{value:?}").into_bytes();
                    hash.update((bytes.len() as u64).to_le_bytes());
                    hash.update(bytes);
                }
                count += 1;
            }
            (count, hash.finalize().to_vec())
        })
        .collect()
}

fn seed_structured(conn: &mut Connection, users: i64) {
    conn.execute_batch(HISTORICAL_SQL).unwrap();
    let tx = conn.transaction().unwrap();
    // Include Unicode, unknown metadata, NULLs, empty JSON, and intentionally
    // invalid cached JSON: adoption must not inspect or rewrite stored records.
    tx.execute(
        r#"WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n < ?1)
         INSERT INTO directory_users
         SELECT printf('%064x',n), 'npub-'||n, NULL,
             CASE n % 3 WHEN 0 THEN NULL WHEN 1 THEN '{invalid cached JSON'
             ELSE '{"name":"日本語 🦫","future_field":{"a":[1,null]}}' END,
             '{}', NULL, n FROM seq"#,
        [users],
    )
    .unwrap();
    tx.execute_batch(
        "INSERT INTO directory_user_follows
             SELECT account_id_hex, 'friend', 0, updated_at FROM directory_users;
         INSERT INTO directory_follow_source_relays
             SELECT account_id_hex, 'wss://synthetic.example', 0, updated_at FROM directory_users;
         INSERT INTO directory_known_user_reasons
             SELECT account_id_hex, 'directory', updated_at, updated_at FROM directory_users;
         INSERT INTO directory_search_graph_users
             SELECT account_id_hex, npub, profile_json, updated_at, updated_at+86400,
                    1, updated_at, updated_at, updated_at FROM directory_users;
         INSERT INTO directory_search_graph_follows
             SELECT * FROM directory_user_follows;",
    )
    .unwrap();
    tx.commit().unwrap();
}

#[test]
fn populated_historical_encrypted_cache_preserves_all_120000_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app-cache.sqlite3");
    let mut conn = encrypted_connection(&path);
    seed_structured(&mut conn, 20_000);
    let before = snapshot(&conn);
    assert!(before.iter().all(|(count, _)| *count == 20_000));
    drop(conn);

    let cache = DirectoryCache::open(path.clone(), &SqlCipherKey::raw([0x41; 32])).unwrap();
    assert_eq!(snapshot(&cache.lock().unwrap()), before);
    cache.close().unwrap();
    let conn = encrypted_connection(&path);
    assert_eq!(snapshot(&conn), before);
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
}

/// This test is also the child process: exit bypasses every Rust/SQLite
/// destructor after migration 4 added its columns, before the ledger commit.
#[test]
fn interrupted_encrypted_upgrade_recovers_without_losing_records() {
    const CHILD_PATH: &str = "MDK_DIRECTORY_UPGRADE_CRASH_TEST_PATH";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let mut conn = encrypted_connection(std::path::Path::new(&path));
        let mut interrupted = MIGRATIONS[..4].to_vec();
        interrupted[3].apply = |tx| {
            version_4(tx)?;
            std::process::exit(77);
        };
        run(&mut conn, &interrupted).unwrap();
        panic!("child must exit inside the transaction");
    }
    for journal in ["DELETE", "WAL"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app-cache.sqlite3");
        let mut conn = encrypted_connection(&path);
        conn.pragma_update(None, "journal_mode", journal).unwrap();
        seed_structured(&mut conn, 25);
        let before = snapshot(&conn);
        drop(conn);

        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact",
                "cache::migrations::assurance_tests::interrupted_encrypted_upgrade_recovers_without_losing_records",
                "--nocapture"])
            .env(CHILD_PATH, &path)
            .status().unwrap();
        assert_eq!(status.code(), Some(77), "{journal}");
        let mut conn = encrypted_connection(&path);
        assert_eq!(snapshot(&conn), before, "{journal}");
        assert_eq!(applied_count(&conn, MIGRATIONS).unwrap(), 3, "{journal}");
        run_all(&mut conn).unwrap();
        assert_eq!(snapshot(&conn), before, "{journal}");
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
    }
}

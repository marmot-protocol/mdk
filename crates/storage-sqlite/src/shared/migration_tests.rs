use super::super::*;
use super::*;
use rusqlite::Connection;

fn count(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM shared_schema_migrations", [], |r| {
        r.get(0)
    })
    .unwrap()
}

fn assert_invalid_history(result: cgka_traits::storage::StorageResult<()>) {
    assert_eq!(
        result.unwrap_err().to_string(),
        "backend failure: invalid shared store migration history"
    );
}

#[test]
fn fresh_file_preserves_pragmas_permissions_and_close() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.sqlite3");
    let storage = SqliteSharedStorage::open(&path).unwrap();
    {
        let conn = storage.lock().unwrap();
        assert_eq!(count(&conn), MIGRATIONS.len() as i64);
        for (pragma, expected) in [
            ("busy_timeout", 5000),
            ("synchronous", 1),
            ("foreign_keys", 1),
            ("trusted_schema", 0),
            ("temp_store", 2),
        ] {
            assert_eq!(
                conn.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                expected
            );
        }
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["", "-wal", "-shm"] {
                let file = dir.path().join(format!("shared.sqlite3{suffix}"));
                assert_eq!(
                    std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
    }
    let clone = storage.clone();
    storage.close().unwrap();
    assert!(matches!(
        clone.telemetry_install_id(),
        Err(StorageError::Closed(_))
    ));
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"SQLite format 3\0"));
}

#[test]
fn current_open_is_read_only_and_idempotent_while_writer_holds_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.sqlite3");
    let first = SqliteSharedStorage::open(&path).unwrap();
    let before: i64 = first
        .lock()
        .unwrap()
        .query_row(
            "SELECT applied_at_unix_seconds FROM shared_schema_migrations",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "BEGIN IMMEDIATE; UPDATE shared_schema_migrations SET applied_at_unix_seconds = 0",
        )
        .unwrap();
    let second = SqliteSharedStorage::open(&path).unwrap();
    let conn = second.lock().unwrap();
    assert_eq!(count(&conn), MIGRATIONS.len() as i64);
    assert_eq!(
        conn.query_row(
            "SELECT applied_at_unix_seconds FROM shared_schema_migrations",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        before
    );
    conn.execute_batch("PRAGMA query_only = ON").unwrap();
    drop(conn);
    run_all(&mut second.lock().unwrap()).unwrap();
    writer.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn concurrent_openers_record_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.sqlite3");
    // Establish WAL independently so this tests migration serialization, not a
    // racing journal-mode transition. Both openers start with no ledger.
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("PRAGMA journal_mode = WAL").unwrap();
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    let storage = SqliteSharedStorage::open(&path).unwrap();
                    assert_eq!(count(&storage.lock().unwrap()), MIGRATIONS.len() as i64);
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    });
    assert_eq!(count(&conn), MIGRATIONS.len() as i64);
}

#[test]
fn pending_migration_busy_remains_transient() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.sqlite3");
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch("PRAGMA journal_mode = WAL; BEGIN IMMEDIATE")
        .unwrap();
    let mut conn = Connection::open(&path).unwrap();
    conn.busy_timeout(Duration::ZERO).unwrap();
    assert!(matches!(run_all(&mut conn), Err(StorageError::Busy(_))));
}

#[test]
fn invalid_schema_shapes_are_refused_without_ledger() {
    for sql in [
        VERSION_1_SQL.replace("    profile_json TEXT,", ""),
        VERSION_1_SQL.replace("npub TEXT NOT NULL", "npub BLOB NOT NULL"),
        VERSION_1_SQL.replace("npub TEXT NOT NULL", "npub TEXT"),
        VERSION_1_SQL.replace(
            "PRIMARY KEY (account_id_hex, follow_account_id_hex)",
            "PRIMARY KEY (account_id_hex, position)",
        ),
        VERSION_1_SQL.replace(
            "REFERENCES directory_users(account_id_hex) ON DELETE CASCADE",
            "",
        ),
        VERSION_1_SQL.replace("ON DELETE CASCADE", "ON DELETE RESTRICT"),
        VERSION_1_SQL.replace("DEFAULT 60", "DEFAULT 30"),
        VERSION_1_SQL.replace("CHECK (id = 1)", "CHECK (id > 0)"),
        VERSION_1_SQL.replace("CHECK (id = 1)", "CHECK (id = 1 OR 1)"),
        VERSION_1_SQL.replace(
            "account_id_hex TEXT PRIMARY KEY",
            "account_id_hex TEXT COLLATE NOCASE PRIMARY KEY",
        ),
        format!("{VERSION_1_SQL} CREATE UNIQUE INDEX wrong ON directory_users(npub)"),
        format!("{VERSION_1_SQL} CREATE INDEX wrong ON directory_user_follows(position DESC)"),
        format!(
            "{VERSION_1_SQL} CREATE TRIGGER unexpected AFTER UPDATE ON relay_telemetry_settings BEGIN DELETE FROM directory_users; END"
        ),
        VERSION_1_SQL.replace(
            "CREATE TABLE IF NOT EXISTS telemetry_install",
            "CREATE TABLE IF NOT EXISTS wrong_install",
        ) + "; CREATE VIEW telemetry_install AS SELECT * FROM wrong_install;",
    ] {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(&sql).unwrap();
        assert_eq!(
            run_all(&mut conn).unwrap_err().to_string(),
            "backend failure: invalid shared store schema shape"
        );
        assert!(!table_exists(&conn, "shared_schema_migrations").unwrap());
    }
}

#[test]
fn invalid_history_and_future_versions_fail_before_body() {
    for rows in [
        "(1, 'private name', 0)",
        "(0, '0001_shared_store', 0)",
        "(-1, '0001_shared_store', 0), (1, '0001_shared_store', 0)",
        "(99, 'future private name', 0)",
    ] {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(LEDGER_SQL).unwrap();
        conn.execute_batch(&format!(
            "INSERT INTO shared_schema_migrations VALUES {rows}"
        ))
        .unwrap();
        let error = run_all(&mut conn).unwrap_err();
        if rows.starts_with("(99") {
            assert!(matches!(
                error,
                StorageError::UnsupportedSchemaVersion {
                    found: 99,
                    latest_supported
                } if latest_supported == MIGRATIONS.len() as i64
            ));
        } else {
            assert_eq!(
                error.to_string(),
                "backend failure: invalid shared store migration history"
            );
        }
        assert!(!table_exists(&conn, "directory_users").unwrap());
    }
}

#[test]
fn malformed_ledger_and_gapped_test_registry_are_refused() {
    for ddl in [
        "CREATE TABLE shared_schema_migrations (version INTEGER, name TEXT, applied_at_unix_seconds INTEGER)",
        "CREATE TABLE shared_schema_migrations (private TEXT)",
        "CREATE VIEW shared_schema_migrations AS SELECT 1 AS version, '0001_shared_store' AS name",
    ] {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(ddl).unwrap();
        assert_invalid_history(run_all(&mut conn));
    }
    let mut conn = Connection::open_in_memory().unwrap();
    for versions in [[1, 1], [2, 1], [1, 3]] {
        let registry = versions.map(|version| Migration {
            version,
            name: "test",
            apply: version_1,
        });
        assert_invalid_history(run(&mut conn, &registry));
        assert!(!table_exists(&conn, "directory_users").unwrap());
    }
}

#[test]
fn body_and_ledger_failures_roll_back_and_redact_sqlite_messages() {
    let mut conn = Connection::open_in_memory().unwrap();
    let failing = [Migration {
        version: 1,
        name: "test",
        apply: |tx| {
            tx.execute_batch(
                "CREATE TABLE probe (value TEXT UNIQUE); INSERT INTO probe VALUES ('private');",
            )
            .map_err(sqlite_error)?;
            tx.execute_batch("INSERT INTO probe VALUES ('private')")
                .map_err(sqlite_error)?;
            Ok(())
        },
    }];
    let body_error = run(&mut conn, &failing).unwrap_err();
    assert!(matches!(&body_error, StorageError::Backend(reason) if reason.contains("2067")));
    let body_message = format!("{body_error:?} {body_error}");
    assert!(!body_message.contains("probe"));
    assert!(!body_message.contains("private"));
    assert!(!table_exists(&conn, "probe").unwrap());
    assert!(!table_exists(&conn, "shared_schema_migrations").unwrap());

    conn.execute_batch(LEDGER_SQL).unwrap();
    conn.execute_batch("CREATE TRIGGER reject BEFORE INSERT ON shared_schema_migrations BEGIN SELECT RAISE(ABORT, 'https://collector.example/?token=secret'); END").unwrap();
    let error = run_all(&mut conn).unwrap_err();
    let message = format!("{error:?} {error}");
    assert!(!message.contains("collector"));
    assert!(!message.contains("secret"));
    assert!(
        message.contains("1811"),
        "extended SQLITE_CONSTRAINT_TRIGGER code retained"
    );
    assert_eq!(count(&conn), 0);
    assert!(!table_exists(&conn, "directory_users").unwrap());
    conn.execute_batch("DROP TRIGGER reject").unwrap();
    run_all(&mut conn).unwrap();
    assert_eq!(count(&conn), MIGRATIONS.len() as i64);
}

#[test]
fn ignored_ledger_insert_cannot_commit_body() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(LEDGER_SQL).unwrap();
    conn.execute_batch("CREATE TRIGGER skip BEFORE INSERT ON shared_schema_migrations BEGIN SELECT RAISE(IGNORE); END").unwrap();
    assert_invalid_history(run_all(&mut conn));
    assert_eq!(count(&conn), 0);
    assert!(!table_exists(&conn, "directory_users").unwrap());
}

#[test]
fn fresh_schema_matches_frozen_contract_and_has_independent_ledger() {
    let storage = SqliteSharedStorage::in_memory().unwrap();
    let conn = storage.lock().unwrap();
    let reference = Connection::open_in_memory().unwrap();
    const FROZEN_SHARED_V8: &str = "
        CREATE TABLE shared_schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at_unix_seconds INTEGER NOT NULL
        );
        CREATE TABLE directory_users (account_id_hex TEXT PRIMARY KEY NOT NULL, npub TEXT NOT NULL,
            profile_json TEXT, relay_lists_json TEXT NOT NULL, key_package_json TEXT, event_id_hex TEXT,
            event_kind INTEGER, event_created_at INTEGER);
        CREATE TABLE directory_user_follows (account_id_hex TEXT NOT NULL REFERENCES directory_users(account_id_hex) ON DELETE CASCADE,
            follow_account_id_hex TEXT NOT NULL, position INTEGER NOT NULL, event_id_hex TEXT, event_created_at INTEGER,
            PRIMARY KEY (account_id_hex, follow_account_id_hex));
        CREATE TABLE relay_telemetry_settings (id INTEGER PRIMARY KEY CHECK (id = 1),
            export_enabled INTEGER NOT NULL DEFAULT 0, export_interval_seconds INTEGER NOT NULL DEFAULT 60,
            updated_at_ms INTEGER NOT NULL);
        CREATE TABLE audit_log_settings (id INTEGER PRIMARY KEY CHECK (id = 1), enabled INTEGER NOT NULL DEFAULT 0,
            updated_at_ms INTEGER NOT NULL);
        CREATE TABLE telemetry_install (id INTEGER PRIMARY KEY CHECK (id = 1), install_id TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL);
        CREATE TABLE directory_key_package_replacements (account_id_hex TEXT NOT NULL, key_package_id TEXT NOT NULL,
            event_id_hex TEXT NOT NULL, event_created_at INTEGER NOT NULL, observed_at INTEGER NOT NULL,
            PRIMARY KEY (account_id_hex, key_package_id));
        CREATE TABLE public_key_package_barriers (account_id_hex TEXT NOT NULL, key_package_id TEXT NOT NULL,
            event_id_hex TEXT NOT NULL, deleted_event_id TEXT, event_created_at INTEGER NOT NULL,
            observed_at INTEGER NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('replacement', 'deletion',
            'exact_deletion')), PRIMARY KEY (account_id_hex, key_package_id, deleted_event_id,
            kind));
        CREATE UNIQUE INDEX public_key_package_slot_barriers ON public_key_package_barriers (account_id_hex,
            key_package_id, kind) WHERE deleted_event_id IS NULL;
        CREATE TABLE public_key_package_eviction_watermarks (account_id_hex TEXT PRIMARY KEY,
            key_package_id TEXT NOT NULL, event_id_hex TEXT NOT NULL, deleted_event_id TEXT,
            event_created_at INTEGER NOT NULL, evicted_at INTEGER NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('replacement',
            'deletion', 'exact_deletion')));
        CREATE TABLE public_key_package_eviction_fallback (id INTEGER PRIMARY KEY CHECK (id = 1),
            event_id_hex TEXT NOT NULL, event_created_at INTEGER NOT NULL, evicted_at INTEGER NOT NULL,
            kind TEXT NOT NULL CHECK (kind IN ('replacement', 'deletion', 'exact_deletion')));
        CREATE TABLE public_key_package_evidence_revisions (account_id_hex TEXT PRIMARY KEY,
            revision INTEGER NOT NULL);
        CREATE TABLE public_key_package_evidence_clock (id INTEGER PRIMARY KEY CHECK (id = 1),
            revision INTEGER NOT NULL);
        ALTER TABLE directory_users ADD COLUMN follows_created_at INTEGER NOT NULL DEFAULT 0;
        CREATE INDEX idx_directory_key_package_replacements_stale ON directory_key_package_replacements (event_created_at);
        CREATE INDEX idx_directory_key_package_replacements_account_retention ON directory_key_package_replacements (account_id_hex,
            observed_at DESC, event_created_at DESC, event_id_hex ASC, key_package_id ASC);
        CREATE INDEX idx_directory_key_package_replacements_global_retention ON directory_key_package_replacements (observed_at DESC,
            event_created_at DESC, event_id_hex ASC, account_id_hex ASC, key_package_id ASC);
        CREATE INDEX idx_public_key_package_barriers_stale_deleted ON public_key_package_barriers (observed_at) WHERE deleted_event_id IS NOT NULL;
        CREATE INDEX idx_public_key_package_barriers_stale_slot ON public_key_package_barriers (event_created_at) WHERE deleted_event_id IS NULL;
        CREATE INDEX idx_public_key_package_barriers_account_retention ON public_key_package_barriers (account_id_hex,
            observed_at DESC, event_created_at DESC, event_id_hex ASC, key_package_id ASC, deleted_event_id ASC,
            kind ASC);
        CREATE INDEX idx_public_key_package_barriers_global_retention ON public_key_package_barriers (observed_at DESC,
            event_created_at DESC, event_id_hex ASC, account_id_hex ASC, key_package_id ASC, deleted_event_id ASC,
            kind ASC);
        CREATE INDEX idx_public_key_package_eviction_watermarks_stale_exact ON public_key_package_eviction_watermarks (evicted_at) WHERE kind = 'exact_deletion';
        CREATE INDEX idx_public_key_package_eviction_watermarks_stale_other ON public_key_package_eviction_watermarks (event_created_at) WHERE kind <> 'exact_deletion';
        CREATE INDEX idx_public_key_package_eviction_watermarks_retention ON public_key_package_eviction_watermarks (evicted_at DESC,
            event_created_at DESC, event_id_hex ASC, account_id_hex ASC, kind ASC);
        CREATE TABLE relay_nip11_cache (relay_url TEXT PRIMARY KEY CHECK (length(relay_url) > 0),
            status TEXT NOT NULL CHECK (status IN ('unfetched', 'available', 'unavailable', 'malformed')),
            fetched_at_unix INTEGER NOT NULL CHECK (fetched_at_unix >= 0), fresh_until_unix INTEGER NOT NULL CHECK (fresh_until_unix >= 0),
            max_limit INTEGER CHECK (max_limit IS NULL OR (max_limit BETWEEN 0 AND 4294967295)),
            negentropy INTEGER NOT NULL DEFAULT 0 CHECK (negentropy IN (0, 1)),
            max_message_length INTEGER CHECK (max_message_length IS NULL OR max_message_length >= 0),
            max_content_length INTEGER CHECK (max_content_length IS NULL OR max_content_length >= 0),
            min_pow_difficulty INTEGER CHECK (min_pow_difficulty IS NULL OR (min_pow_difficulty BETWEEN 0 AND 255)),
            auth_required INTEGER NOT NULL DEFAULT 0 CHECK (auth_required IN (0, 1)),
            payment_required INTEGER NOT NULL DEFAULT 0 CHECK (payment_required IN (0, 1)),
            restricted_writes INTEGER NOT NULL DEFAULT 0 CHECK (restricted_writes IN (0, 1)),
            max_event_tags INTEGER CHECK (max_event_tags IS NULL OR (max_event_tags BETWEEN 0 AND 4294967295)),
            created_at_lower_limit INTEGER CHECK (created_at_lower_limit IS NULL OR created_at_lower_limit >= 0),
            supported_nips_json TEXT NOT NULL DEFAULT '[]', name TEXT, software TEXT, version TEXT,
            learned_max_event_bytes INTEGER CHECK (learned_max_event_bytes IS NULL OR learned_max_event_bytes > 0),
            learned_max_event_fresh_until_unix INTEGER CHECK (learned_max_event_fresh_until_unix IS NULL OR learned_max_event_fresh_until_unix >= 0),
            learned_min_pow_difficulty INTEGER CHECK (learned_min_pow_difficulty IS NULL OR (learned_min_pow_difficulty BETWEEN 1 AND 255)),
            learned_min_pow_fresh_until_unix INTEGER CHECK (learned_min_pow_fresh_until_unix IS NULL OR learned_min_pow_fresh_until_unix >= 0),
            CHECK (status <> 'unfetched' OR (fetched_at_unix = 0 AND fresh_until_unix = 0)),
            CHECK ((learned_max_event_bytes IS NULL) = (learned_max_event_fresh_until_unix IS NULL)),
            CHECK ((learned_min_pow_difficulty IS NULL) = (learned_min_pow_fresh_until_unix IS NULL)),
            CHECK (status = 'available' OR (max_limit IS NULL AND negentropy = 0 AND max_message_length IS NULL AND max_content_length IS NULL AND min_pow_difficulty IS NULL AND auth_required = 0 AND payment_required = 0 AND restricted_writes = 0 AND max_event_tags IS NULL AND created_at_lower_limit IS NULL AND supported_nips_json = '[]' AND name IS NULL AND software IS NULL AND version IS NULL)));
        CREATE INDEX idx_relay_nip11_cache_fresh_until ON relay_nip11_cache (fresh_until_unix, fetched_at_unix,
            relay_url);
    ";
    reference.execute_batch(FROZEN_SHARED_V8).unwrap();
    // Frozen copy of v9.sql: SQLite keeps the comments inside each CREATE.
    const FROZEN_SHARED_V9: &str = r#"
-- No row means no override; a NULL endpoint in the singleton means explicit Off.
-- Proxy credentials are stored sealed: ChaCha20-Poly1305 under this root's
-- network policy key, which lives in the platform keyring. Nothing secret is
-- stored in plaintext here.
CREATE TABLE network_policy_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    proxy_endpoint TEXT CHECK (proxy_endpoint IS NULL OR (typeof(proxy_endpoint) = 'text' AND length(proxy_endpoint) > 0)),
    tor_egress INTEGER NOT NULL CHECK (tor_egress IN (0, 1)),
    credential_nonce BLOB CHECK (credential_nonce IS NULL OR (typeof(credential_nonce) = 'blob' AND length(credential_nonce) = 12)),
    credential_ciphertext BLOB CHECK (credential_ciphertext IS NULL OR (typeof(credential_ciphertext) = 'blob' AND length(credential_ciphertext) >= 16)),
    -- A random token unique to each save, so a process can tell its own save
    -- from a later identical one, even in a replaced or restored database.
    save_token TEXT NOT NULL CHECK (typeof(save_token) = 'text' AND length(save_token) > 0),
    CHECK ((credential_nonce IS NULL) = (credential_ciphertext IS NULL)),
    CHECK (proxy_endpoint IS NOT NULL OR (tor_egress = 0 AND credential_ciphertext IS NULL))
);

-- The keyring entry holding this root's network policy key, and the keyring
-- service it was written under. Created once, before the first sealed
-- credential, and kept for the life of the root: saves never write or delete
-- keyring entries, so no per-save secret can be orphaned or go stale.
CREATE TABLE network_policy_key (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    key_id TEXT NOT NULL CHECK (typeof(key_id) = 'text' AND length(key_id) > 0),
    service TEXT NOT NULL CHECK (typeof(service) = 'text' AND length(service) > 0)
);
"#;
    reference.execute_batch(FROZEN_SHARED_V9).unwrap();
    let schema = |db: &Connection, table: &str| {
        let mut stmt = db
            .prepare(
                "SELECT name, sql FROM sqlite_master
             WHERE tbl_name = ?1 AND type IN ('table', 'index') AND sql IS NOT NULL
             ORDER BY type, name",
            )
            .unwrap();
        stmt.query_map([table], |row| {
            let sql: String = row.get(1)?;
            Ok((row.get::<_, String>(0)?, normalized_ddl(&sql)))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    };
    let mut columns = conn
        .prepare(
            "SELECT group_concat(name || ':' || type ||
            CASE WHEN [notnull] THEN ' NOT NULL' ELSE '' END ||
            CASE WHEN pk > 0 THEN ' PK' || pk ELSE '' END ||
            coalesce(' DEFAULT ' || dflt_value, ''), ' ' ORDER BY cid)
         FROM pragma_table_xinfo(?1)",
        )
        .unwrap();
    for (table, expected) in [
        (
            "shared_schema_migrations",
            "version:INTEGER PK1 name:TEXT NOT NULL applied_at_unix_seconds:INTEGER NOT NULL",
        ),
        (
            "directory_users",
            "account_id_hex:TEXT NOT NULL PK1 npub:TEXT NOT NULL profile_json:TEXT relay_lists_json:TEXT NOT NULL key_package_json:TEXT event_id_hex:TEXT event_kind:INTEGER event_created_at:INTEGER follows_created_at:INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "directory_user_follows",
            "account_id_hex:TEXT NOT NULL PK1 follow_account_id_hex:TEXT NOT NULL PK2 position:INTEGER NOT NULL event_id_hex:TEXT event_created_at:INTEGER",
        ),
        (
            "relay_telemetry_settings",
            "id:INTEGER PK1 export_enabled:INTEGER NOT NULL DEFAULT 0 export_interval_seconds:INTEGER NOT NULL DEFAULT 60 updated_at_ms:INTEGER NOT NULL",
        ),
        (
            "audit_log_settings",
            "id:INTEGER PK1 enabled:INTEGER NOT NULL DEFAULT 0 updated_at_ms:INTEGER NOT NULL",
        ),
        (
            "telemetry_install",
            "id:INTEGER PK1 install_id:TEXT NOT NULL updated_at_ms:INTEGER NOT NULL",
        ),
        (
            "directory_key_package_replacements",
            "account_id_hex:TEXT NOT NULL PK1 key_package_id:TEXT NOT NULL PK2 event_id_hex:TEXT NOT NULL event_created_at:INTEGER NOT NULL observed_at:INTEGER NOT NULL",
        ),
        (
            "public_key_package_barriers",
            "account_id_hex:TEXT NOT NULL PK1 key_package_id:TEXT NOT NULL PK2 event_id_hex:TEXT NOT NULL deleted_event_id:TEXT PK3 event_created_at:INTEGER NOT NULL observed_at:INTEGER NOT NULL kind:TEXT NOT NULL PK4",
        ),
        (
            "public_key_package_eviction_watermarks",
            "account_id_hex:TEXT PK1 key_package_id:TEXT NOT NULL event_id_hex:TEXT NOT NULL deleted_event_id:TEXT event_created_at:INTEGER NOT NULL evicted_at:INTEGER NOT NULL kind:TEXT NOT NULL",
        ),
        (
            "public_key_package_eviction_fallback",
            "id:INTEGER PK1 event_id_hex:TEXT NOT NULL event_created_at:INTEGER NOT NULL evicted_at:INTEGER NOT NULL kind:TEXT NOT NULL",
        ),
        (
            "public_key_package_evidence_revisions",
            "account_id_hex:TEXT PK1 revision:INTEGER NOT NULL",
        ),
        (
            "public_key_package_evidence_clock",
            "id:INTEGER PK1 revision:INTEGER NOT NULL",
        ),
        (
            "relay_nip11_cache",
            concat!(
                "relay_url:TEXT PK1 status:TEXT NOT NULL fetched_at_unix:INTEGER NOT NULL fresh_until_unix:INTEGER NOT NULL max_limit:INTEGER negentropy:INTEGER NOT NULL DEFAULT 0 ",
                "max_message_length:INTEGER max_content_length:INTEGER min_pow_difficulty:INTEGER auth_required:INTEGER NOT NULL DEFAULT 0 payment_required:INTEGER NOT NULL DEFAULT 0 restricted_writes:INTEGER NOT NULL DEFAULT 0 ",
                "max_event_tags:INTEGER created_at_lower_limit:INTEGER supported_nips_json:TEXT NOT NULL DEFAULT '[]' name:TEXT software:TEXT version:TEXT ",
                "learned_max_event_bytes:INTEGER learned_max_event_fresh_until_unix:INTEGER learned_min_pow_difficulty:INTEGER learned_min_pow_fresh_until_unix:INTEGER",
            ),
        ),
        (
            "network_policy_settings",
            "id:INTEGER PK1 proxy_endpoint:TEXT tor_egress:INTEGER NOT NULL credential_nonce:BLOB credential_ciphertext:BLOB save_token:TEXT NOT NULL",
        ),
        (
            "network_policy_key",
            "id:INTEGER PK1 key_id:TEXT NOT NULL service:TEXT NOT NULL",
        ),
    ] {
        let actual: String = columns.query_row([table], |row| row.get(0)).unwrap();
        assert_eq!(actual, expected, "{table}");
        assert_eq!(schema(&conn, table), schema(&reference, table), "{table}");
        for query in [
            "SELECT * FROM pragma_foreign_key_list(?1) ORDER BY id, seq",
            "SELECT name, [unique], origin, partial FROM pragma_index_list(?1) ORDER BY name",
            "SELECT i.name, c.seqno, c.cid, c.name FROM pragma_index_list(?1) i
             JOIN pragma_index_info(i.name) c ORDER BY i.name, c.seqno",
        ] {
            assert_eq!(
                structure(&conn, query, table).unwrap(),
                structure(&reference, query, table).unwrap(),
                "{table}: {query}"
            );
        }
        assert!(table_matches(&conn, &reference, table).unwrap(), "{table}");
    }
    for other in ["cgka_schema_migrations", "app_cache_schema_migrations"] {
        assert!(!table_exists(&conn, other).unwrap());
    }
}

#[test]
fn recorded_gap_and_duplicate_rows_cannot_bless_a_schema() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(LEDGER_SQL).unwrap();
    conn.execute_batch("INSERT INTO shared_schema_migrations VALUES (2, 'second', 0)")
        .unwrap();
    let registry = [
        Migration {
            version: 1,
            name: "first",
            apply: |_| panic!("gap must fail before body"),
        },
        Migration {
            version: 2,
            name: "second",
            apply: |_| panic!("gap must fail before body"),
        },
    ];
    assert_invalid_history(run(&mut conn, &registry));
    conn.execute_batch("DROP TABLE shared_schema_migrations;
        CREATE TABLE shared_schema_migrations (version INTEGER, name TEXT NOT NULL, applied_at_unix_seconds INTEGER NOT NULL);
        INSERT INTO shared_schema_migrations VALUES (1, '0001_shared_store', 0), (1, '0001_shared_store', 0)").unwrap();
    assert_invalid_history(run_all(&mut conn));
    assert!(!table_exists(&conn, "directory_users").unwrap());
}

#[test]
fn retired_column_defaults_and_types_are_not_wildcards() {
    for sql in [
        LEGACY_SQL.replace("otlp_endpoint TEXT", "otlp_endpoint BLOB"),
        LEGACY_SQL.replace("otlp_endpoint TEXT", "otlp_endpoint TEXT NOT NULL"),
        LEGACY_SQL.replace("'obfuscated_sensitive_data'", "'full_data'"),
        LEGACY_SQL.replace(
            "'obfuscated_sensitive_data'",
            "'obfuscated_ sensitive_data'",
        ),
    ] {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(&sql).unwrap();
        assert_eq!(
            run_all(&mut conn).unwrap_err().to_string(),
            "backend failure: invalid shared store schema shape"
        );
        assert!(!table_exists(&conn, LEDGER).unwrap());
    }
}

#[test]
fn extended_busy_and_locked_errors_remain_transient_and_redacted() {
    for code in [
        rusqlite::ffi::SQLITE_BUSY,
        rusqlite::ffi::SQLITE_BUSY_RECOVERY,
        rusqlite::ffi::SQLITE_LOCKED,
        rusqlite::ffi::SQLITE_LOCKED_SHAREDCACHE,
    ] {
        let error = sqlite_error(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            Some("private database value".into()),
        ));
        assert!(error.is_transient());
        assert!(error.to_string().contains(&code.to_string()));
        assert!(!format!("{error} {error:?}").contains("private database value"));
    }
}

#[test]
fn migration_and_settings_errors_never_log_or_return_private_trigger_text() {
    #[derive(Clone)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let output = Capture(Arc::new(std::sync::Mutex::new(Vec::new())));
    let writer = output.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(include_str!("fixtures/legacy_repairs.sql"))
        .unwrap();
    conn.execute_batch("INSERT INTO relay_telemetry_settings VALUES (1, 1, 'https://collector.example/?token=secret', 37, 0)").unwrap();
    conn.execute_batch(LEDGER_SQL).unwrap();
    conn.execute_batch("CREATE TRIGGER reject_migration BEFORE INSERT ON shared_schema_migrations BEGIN SELECT RAISE(ABORT, 'https://collector.example/?token=secret'); END").unwrap();
    let migration_error = run_all(&mut conn).unwrap_err();
    assert!(matches!(&migration_error, StorageError::Backend(reason) if reason.contains("1811")));
    conn.execute_batch("DROP TRIGGER reject_migration").unwrap();
    run_all(&mut conn).unwrap();
    let storage = SqliteSharedStorage::from_connection(conn).unwrap();
    storage.lock().unwrap().execute_batch("CREATE TRIGGER reject_settings BEFORE UPDATE ON relay_telemetry_settings BEGIN SELECT RAISE(ABORT, 'https://collector.example/?token=secret'); END").unwrap();
    let error = storage
        .set_relay_telemetry_settings(&StoredRelayTelemetrySettings {
            export_enabled: false,
            export_interval_seconds: 90,
        })
        .unwrap_err();
    assert!(matches!(&error, StorageError::Backend(reason) if reason.contains("1811")));
    let messages = format!(
        "{migration_error} {migration_error:?} {error} {error:?} {}",
        String::from_utf8(output.0.lock().unwrap().clone()).unwrap()
    );
    for private in ["collector", "token", "secret"] {
        assert!(!messages.contains(private));
    }
}

#[test]
fn conversion_errors_keep_categories_without_names_values_or_causes() {
    use rusqlite::types::Type;
    for (error, category) in [
        (
            rusqlite::Error::InvalidColumnType(2, "private-column-name".into(), Type::Text),
            "column type",
        ),
        (
            rusqlite::Error::FromSqlConversionFailure(
                3,
                Type::Text,
                Box::new(std::io::Error::other("private-conversion-value")),
            ),
            "conversion",
        ),
        (
            rusqlite::Error::IntegralValueOutOfRange(4, 918273645),
            "out of range",
        ),
        (rusqlite::Error::QueryReturnedNoRows, "no rows"),
        (
            rusqlite::Error::QueryReturnedMoreThanOneRow,
            "multiple rows",
        ),
        (rusqlite::Error::InvalidColumnIndex(7), "column index 7"),
        (
            rusqlite::Error::InvalidColumnName("private-column".into()),
            "operation failed",
        ),
        (
            rusqlite::Error::InvalidParameterName("private-param".into()),
            "operation failed",
        ),
    ] {
        let message = sqlite_error(error).to_string();
        assert!(message.contains(category), "{message}");
        assert!(!message.contains("private"));
        assert!(!message.contains("918273645"));
    }
}

#[test]
fn ledger_integer_primary_key_rejects_text_and_bad_name_is_invalid_history() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(LEDGER_SQL).unwrap();
    assert!(
        conn.execute(
            "INSERT INTO shared_schema_migrations VALUES ('not-integer', 'test', 0)",
            []
        )
        .is_err()
    );
    conn.execute_batch("INSERT INTO shared_schema_migrations VALUES (1, x'ff', 0)")
        .unwrap();
    assert_invalid_history(run_all(&mut conn));
}

#[test]
fn presentation_migration_preserves_existing_usage_settings_and_cached_profiles() {
    let mut conn = Connection::open_in_memory().unwrap();
    run(&mut conn, &MIGRATIONS[..2]).unwrap();
    conn.execute_batch("UPDATE usage_diagnostics_settings SET decision=1, policy_revision='accepted', updated_at_ms=123;
        INSERT INTO directory_users(account_id_hex, npub, profile_json, relay_lists_json)
        VALUES ('peer', 'fixture', '{\"name\":\"Cached before P2\"}', '{}');").unwrap();
    run_all(&mut conn).unwrap();
    run_all(&mut conn).unwrap();
    assert_eq!(count(&conn), MIGRATIONS.len() as i64);
    let settings: (i64, String, i64) = conn
        .query_row(
            "SELECT decision, policy_revision, updated_at_ms FROM usage_diagnostics_settings",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(settings, (1, "accepted".into(), 123));
    let profile: String = conn
        .query_row(
            "SELECT profile_json FROM directory_users WHERE account_id_hex='peer'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(profile, "{\"name\":\"Cached before P2\"}");
    let revision: i64 = conn
        .query_row(
            "SELECT revision FROM directory_presentation_meta",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        revision, 0,
        "existing profiles are read directly without replaying history"
    );
}

#[test]
fn key_package_replacement_migration_upgrades_v4_once() {
    let mut conn = Connection::open_in_memory().unwrap();
    run(&mut conn, &MIGRATIONS[..4]).unwrap();
    for table in [
        "directory_key_package_replacements",
        "public_key_package_barriers",
        "public_key_package_eviction_watermarks",
        "public_key_package_eviction_fallback",
        "public_key_package_evidence_revisions",
        "public_key_package_evidence_clock",
    ] {
        assert!(!table_exists(&conn, table).unwrap(), "{table}");
    }

    run_all(&mut conn).unwrap();
    run_all(&mut conn).unwrap();
    assert_eq!(count(&conn), MIGRATIONS.len() as i64);
    let name: String = conn
        .query_row(
            "SELECT name FROM shared_schema_migrations WHERE version = 5",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(name, "0005_key_package_replacements");
    let v6_name: String = conn
        .query_row(
            "SELECT name FROM shared_schema_migrations WHERE version = 6",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(v6_name, "0006_directory_follows_created_at");
    let v7_name: String = conn
        .query_row(
            "SELECT name FROM shared_schema_migrations WHERE version = 7",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(v7_name, "0007_key_package_evidence_indexes");
    let has_follows_created_at: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_info('directory_users') WHERE name = 'follows_created_at'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(has_follows_created_at, 1);
    let reference = Connection::open_in_memory().unwrap();
    reference.execute_batch(include_str!("v5.sql")).unwrap();
    reference.execute_batch(include_str!("v7.sql")).unwrap();
    for table in [
        "directory_key_package_replacements",
        "public_key_package_barriers",
        "public_key_package_eviction_watermarks",
        "public_key_package_eviction_fallback",
        "public_key_package_evidence_revisions",
        "public_key_package_evidence_clock",
    ] {
        assert!(table_matches(&conn, &reference, table).unwrap(), "{table}");
    }
}

#[test]
fn relay_nip11_cache_migration_upgrades_v7_once() {
    let mut conn = Connection::open_in_memory().unwrap();
    run(&mut conn, &MIGRATIONS[..7]).unwrap();
    assert!(!table_exists(&conn, "relay_nip11_cache").unwrap());
    conn.execute_batch(
        "INSERT INTO directory_users(account_id_hex, npub, profile_json, relay_lists_json)
         VALUES ('peer-v7', 'npub-v7', '{\"name\":\"Before v8\"}', '{}');",
    )
    .unwrap();

    run_all(&mut conn).unwrap();
    run_all(&mut conn).unwrap();
    assert_eq!(count(&conn), MIGRATIONS.len() as i64);
    let v8_name: String = conn
        .query_row(
            "SELECT name FROM shared_schema_migrations WHERE version = 8",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(v8_name, "0008_relay_nip11_cache");

    let reference = Connection::open_in_memory().unwrap();
    reference.execute_batch(include_str!("v8.sql")).unwrap();
    assert!(table_matches(&conn, &reference, "relay_nip11_cache").unwrap());

    let preserved: String = conn
        .query_row(
            "SELECT profile_json FROM directory_users WHERE account_id_hex = 'peer-v7'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(preserved, "{\"name\":\"Before v8\"}");
}

#[test]
fn network_policy_migration_leaves_v8_installation_without_an_override() {
    let mut conn = Connection::open_in_memory().unwrap();
    run(&mut conn, &MIGRATIONS[..8]).unwrap();
    conn.execute(
        "INSERT INTO telemetry_install VALUES (1, 'existing-install', 0)",
        [],
    )
    .unwrap();
    let storage = SqliteSharedStorage::from_connection(conn).unwrap();

    assert_eq!(storage.network_policy().unwrap(), None);
    assert_eq!(
        storage.telemetry_install_id().unwrap().as_deref(),
        Some("existing-install")
    );
}

#[test]
fn cache_build_root_keeps_its_relay_cache_and_then_a_saved_policy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.sqlite3");
    // The root a v8 cache build wrote: migration 8 applied, one cached relay.
    {
        let mut conn = Connection::open(&path).unwrap();
        run(&mut conn, &MIGRATIONS[..8]).unwrap();
        conn.execute(
            "INSERT INTO relay_nip11_cache
                (relay_url, status, fetched_at_unix, fresh_until_unix, max_limit, name)
             VALUES ('wss://relay.example', 'available', 100, 200, 500, 'Example')",
            [],
        )
        .unwrap();
    }

    let cached_row = |storage: &SqliteSharedStorage| -> (String, i64, i64, Option<i64>, String) {
        storage
            .lock()
            .unwrap()
            .query_row(
                "SELECT status, fetched_at_unix, fresh_until_unix, max_limit, name
                 FROM relay_nip11_cache WHERE relay_url = 'wss://relay.example'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap()
    };
    let expected_row = (
        "available".to_owned(),
        100,
        200,
        Some(500),
        "Example".to_owned(),
    );

    let storage = SqliteSharedStorage::open(&path).unwrap();
    assert_eq!(count(&storage.lock().unwrap()), MIGRATIONS.len() as i64);
    assert_eq!(cached_row(&storage), expected_row);
    assert_eq!(storage.network_policy().unwrap(), None);
    let policy = StoredNetworkPolicy {
        proxy_endpoint: Some("192.168.1.20:9050".into()),
        tor_egress: true,
        sealed_credential: None,
    };
    storage
        .set_network_policy(&policy, None, "save-after-upgrade")
        .unwrap();
    storage.close().unwrap();

    let reopened = SqliteSharedStorage::open(&path).unwrap();
    assert_eq!(
        reopened.network_policy_save().unwrap(),
        Some((policy, "save-after-upgrade".to_owned()))
    );
    assert_eq!(cached_row(&reopened), expected_row);
}

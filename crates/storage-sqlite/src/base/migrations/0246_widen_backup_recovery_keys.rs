//! Migration 0246: widen persisted backup recovery-key bounds from legacy
//! X25519 / 255-byte limits to `BETWEEN 1 AND 8192` for Recovery Key v2
//! (`marmot-protocol/mdk#3975`, `marmot#545`).
//!
//! Six tables store `recovery_public_key`:
//! - `backup_recovery_key.public_key` (`0163`, was `BETWEEN 1 AND 255`)
//! - `backup_runs.recovery_key` (`0164`, was `BETWEEN 1 AND 255`)
//! - `backup_condemned_blobs.recovery_key` (`0164`, was `BETWEEN 1 AND 255`)
//! - `backup_schedule.writer_key` (`0164`, was `IS NULL OR ... BETWEEN 1 AND 255`)
//! - `backup_restore_catalog.recovery_key` (`0168`, was `length(...) = 32`)
//! - `app_event_imports.backup_recovery_key` (`0168`, was `IS NULL OR length(...) = 32`)
//!
//! `app_event_imports` is referenced by three attachment-history views and four
//! message-timeline triggers, so we drop those dependent triggers/views before
//! swapping `app_event_imports` and recreate them verbatim in `rowid` order.
//! Registered with `suspend_foreign_keys: &["backup_restore_catalog_chats", "app_event_imports"]`.

use crate::SqliteResultExt;
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::Transaction;

pub(crate) const SUSPEND_FOREIGN_KEYS: &[&str] =
    &["backup_restore_catalog_chats", "app_event_imports"];

fn escape_sql_ident(name: &str) -> String {
    name.replace('"', "\"\"")
}

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        r#"
CREATE TABLE backup_recovery_key_next (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    public_key BLOB NOT NULL CHECK (length(public_key) BETWEEN 1 AND 8192)
);
INSERT INTO backup_recovery_key_next (id, public_key)
    SELECT id, public_key FROM backup_recovery_key;
DROP TABLE backup_recovery_key;
ALTER TABLE backup_recovery_key_next RENAME TO backup_recovery_key;

CREATE TABLE backup_runs_next (
    backup_id BLOB PRIMARY KEY NOT NULL CHECK (length(backup_id) = 16),
    recovery_key BLOB NOT NULL CHECK (length(recovery_key) BETWEEN 1 AND 8192),
    written_at INTEGER NOT NULL CHECK (written_at >= 0),
    head_sha256 TEXT CHECK (head_sha256 IS NULL OR length(head_sha256) = 64),
    head_size INTEGER CHECK (head_size IS NULL OR head_size > 0),
    head_server TEXT,
    publish_until INTEGER CHECK (publish_until IS NULL OR publish_until >= 0),
    CHECK ((head_sha256 IS NULL) = (head_size IS NULL)
        AND (head_sha256 IS NULL) = (head_server IS NULL)
        AND (head_sha256 IS NULL) = (publish_until IS NULL))
);
INSERT INTO backup_runs_next
    (backup_id, recovery_key, written_at, head_sha256, head_size, head_server, publish_until)
    SELECT backup_id, recovery_key, written_at, head_sha256, head_size, head_server, publish_until
    FROM backup_runs;
DROP TABLE backup_runs;
ALTER TABLE backup_runs_next RENAME TO backup_runs;

CREATE TABLE backup_condemned_blobs_next (
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    server TEXT NOT NULL,
    recovery_key BLOB NOT NULL CHECK (length(recovery_key) BETWEEN 1 AND 8192),
    backup_id BLOB NOT NULL CHECK (length(backup_id) = 16),
    condemned_at INTEGER NOT NULL CHECK (condemned_at >= 0),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_try_at INTEGER NOT NULL CHECK (next_try_at >= 0),
    PRIMARY KEY (sha256, server)
);
INSERT INTO backup_condemned_blobs_next
    (sha256, server, recovery_key, backup_id, condemned_at, attempts, next_try_at)
    SELECT sha256, server, recovery_key, backup_id, condemned_at, attempts, next_try_at
    FROM backup_condemned_blobs;
DROP TABLE backup_condemned_blobs;
ALTER TABLE backup_condemned_blobs_next RENAME TO backup_condemned_blobs;

CREATE TABLE backup_schedule_next (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    next_pass_at INTEGER NOT NULL CHECK (next_pass_at >= 0),
    failed_passes INTEGER NOT NULL CHECK (failed_passes >= 0),
    writer_key BLOB CHECK (writer_key IS NULL OR length(writer_key) BETWEEN 1 AND 8192),
    writer_slot BLOB CHECK (writer_slot IS NULL OR length(writer_slot) = 32),
    writer_seen_at INTEGER CHECK (writer_seen_at IS NULL OR writer_seen_at >= 0),
    CHECK ((writer_key IS NULL) = (writer_slot IS NULL)
        AND (writer_key IS NULL) = (writer_seen_at IS NULL))
);
INSERT INTO backup_schedule_next
    (id, next_pass_at, failed_passes, writer_key, writer_slot, writer_seen_at)
    SELECT id, next_pass_at, failed_passes, writer_key, writer_slot, writer_seen_at
    FROM backup_schedule;
DROP TABLE backup_schedule;
ALTER TABLE backup_schedule_next RENAME TO backup_schedule;

CREATE TABLE backup_restore_catalog_next (
    recovery_key BLOB NOT NULL CHECK (length(recovery_key) BETWEEN 1 AND 8192),
    backup_id BLOB NOT NULL CHECK (length(backup_id) = 16),
    head_sha256 BLOB NOT NULL CHECK (length(head_sha256) = 32),
    head_server TEXT NOT NULL,
    head_size INTEGER NOT NULL CHECK (head_size > 0 AND head_size <= 8388608),
    written_at INTEGER NOT NULL CHECK (written_at >= 0),
    PRIMARY KEY (recovery_key, backup_id)
) WITHOUT ROWID;
INSERT INTO backup_restore_catalog_next
    (recovery_key, backup_id, head_sha256, head_server, head_size, written_at)
    SELECT recovery_key, backup_id, head_sha256, head_server, head_size, written_at
    FROM backup_restore_catalog;
DROP TABLE backup_restore_catalog;
ALTER TABLE backup_restore_catalog_next RENAME TO backup_restore_catalog;
"#,
    )
    .storage()?;

    rebuild_app_event_imports(tx)
}

fn rebuild_app_event_imports(tx: &Transaction<'_>) -> StorageResult<()> {
    let dependents: Vec<(String, String, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT type, name, sql FROM sqlite_master
                 WHERE type IN ('view', 'trigger')
                   AND (sql LIKE '%app_event_imports%' OR sql LIKE '%attachment_history_source%')
                 ORDER BY rowid",
            )
            .storage()?;
        let rows = stmt
            .query_map([], |row| {
                let kind: String = row.get(0)?;
                let name: String = row.get(1)?;
                let sql: Option<String> = row.get(2)?;
                Ok((kind, name, sql))
            })
            .storage()?;
        rows.map(|row| {
            let (kind, name, sql) = row.storage()?;
            let sql = sql.ok_or_else(|| {
                StorageError::Backend(format!("missing SQL definition for {kind} {name}"))
            })?;
            Ok((kind, name, sql))
        })
        .collect::<StorageResult<Vec<_>>>()?
    };

    for (kind, name, _) in &dependents {
        if kind == "trigger" {
            let escaped = escape_sql_ident(name);
            tx.execute_batch(&format!("DROP TRIGGER \"{escaped}\""))
                .storage()?;
        }
    }
    for (kind, name, _) in &dependents {
        if kind == "view" {
            let escaped = escape_sql_ident(name);
            tx.execute_batch(&format!("DROP VIEW \"{escaped}\""))
                .storage()?;
        }
    }

    tx.execute_batch(
        r#"
CREATE TABLE app_event_imports_next (
    group_id_hex TEXT NOT NULL,
    message_id_hex TEXT NOT NULL,
    imported_at INTEGER NOT NULL CHECK (imported_at >= 0),
    source_slot BLOB CHECK (source_slot IS NULL OR length(source_slot) = 32),
    backup_recovery_key BLOB
        CHECK (backup_recovery_key IS NULL OR length(backup_recovery_key) BETWEEN 1 AND 8192),
    backup_id BLOB CHECK (backup_id IS NULL OR length(backup_id) = 16),
    backup_head_sha256 BLOB CHECK (backup_head_sha256 IS NULL OR length(backup_head_sha256) = 32),
    backup_written_at INTEGER CHECK (backup_written_at IS NULL OR backup_written_at >= 0),
    CONSTRAINT history_import_source CHECK (
        (source_slot IS NOT NULL AND backup_recovery_key IS NULL AND backup_id IS NULL
            AND backup_head_sha256 IS NULL AND backup_written_at IS NULL)
        OR
        (source_slot IS NULL AND backup_recovery_key IS NOT NULL AND backup_id IS NOT NULL
            AND backup_head_sha256 IS NOT NULL AND backup_written_at IS NOT NULL)
    ),
    PRIMARY KEY (group_id_hex, message_id_hex),
    FOREIGN KEY (group_id_hex, message_id_hex)
        REFERENCES app_events (group_id_hex, message_id_hex) ON DELETE CASCADE
) WITHOUT ROWID;
INSERT INTO app_event_imports_next
    (group_id_hex, message_id_hex, imported_at, source_slot,
     backup_recovery_key, backup_id, backup_head_sha256, backup_written_at)
    SELECT group_id_hex, message_id_hex, imported_at, source_slot,
           backup_recovery_key, backup_id, backup_head_sha256, backup_written_at
    FROM app_event_imports;
DROP TABLE app_event_imports;
ALTER TABLE app_event_imports_next RENAME TO app_event_imports;
"#,
    )
    .storage()?;

    for (kind, _, sql) in &dependents {
        if kind == "view" {
            tx.execute_batch(sql).storage()?;
        }
    }
    for (kind, _, sql) in &dependents {
        if kind == "trigger" {
            tx.execute_batch(sql).storage()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::{Connection, params};

    fn assert_check_rejected(res: rusqlite::Result<usize>, context: &str) {
        let err = res.expect_err(context);
        assert!(
            err.to_string().contains("CHECK constraint failed"),
            "{context}: unexpected error {err}"
        );
    }

    /// Legacy 32-byte keys across all six widened tables survive migration 0246,
    /// `1..=8192`-byte keys (including 1,223-byte v2 `tagged_pk`) succeed while `0`
    /// and `8193` fail CHECK, cascading deletes and `history_import_source` stay intact,
    /// and dependent attachment-history views/triggers continue working.
    #[test]
    fn widens_all_six_recovery_key_tables_preserving_rows_fks_views_and_triggers() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 245).unwrap();

        let v1_key = vec![0x11_u8; 32];
        let v1_backup_id = vec![0x22_u8; 16];
        let v1_head_sha = vec![0x33_u8; 32];
        let slot = vec![0x44_u8; 32];
        let hash_hex = "a".repeat(64);
        let chat_id = vec![0x55_u8; 16];

        conn.execute(
            "INSERT INTO backup_recovery_key (id, public_key) VALUES (1, ?1)",
            [&v1_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO backup_runs (backup_id, recovery_key, written_at) VALUES (?1, ?2, 10)",
            params![&v1_backup_id, &v1_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO backup_condemned_blobs
             (sha256, server, recovery_key, backup_id, condemned_at, next_try_at)
             VALUES (?1, 'https://blossom.example', ?2, ?3, 20, 30)",
            params![&hash_hex, &v1_key, &v1_backup_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO backup_schedule
             (id, next_pass_at, failed_passes, writer_key, writer_slot, writer_seen_at)
             VALUES (1, 100, 0, ?1, ?2, 50)",
            params![&v1_key, &slot],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO backup_restore_catalog
             (recovery_key, backup_id, head_sha256, head_server, head_size, written_at)
             VALUES (?1, ?2, ?3, 'https://blossom.example', 128, 60)",
            params![&v1_key, &v1_backup_id, &v1_head_sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO backup_restore_catalog_chats (recovery_key, backup_id, chat_id)
             VALUES (?1, ?2, ?3)",
            params![&v1_key, &v1_backup_id, &chat_id],
        )
        .unwrap();

        for msg in [
            "sibling_msg",
            "v1_backup_msg",
            "v2_backup_msg",
            "cascade_msg",
        ] {
            conn.execute(
                "INSERT INTO app_events
                 (group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                 VALUES ('chat', ?1, 'received', 'sender', 'hi', 9, '[]', 1, 2)",
                [msg],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO app_event_imports (group_id_hex, message_id_hex, source_slot, imported_at)
             VALUES ('chat', 'sibling_msg', ?1, 10)",
            [&slot],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_event_imports
             (group_id_hex, message_id_hex, imported_at, source_slot,
              backup_recovery_key, backup_id, backup_head_sha256, backup_written_at)
             VALUES ('chat', 'v1_backup_msg', 11, NULL, ?1, ?2, ?3, 60)",
            params![&v1_key, &v1_backup_id, &v1_head_sha],
        )
        .unwrap();

        run_through(&mut conn, 246).unwrap();

        // Seeded legacy rows survive byte-for-byte.
        assert_eq!(
            conn.query_row(
                "SELECT public_key FROM backup_recovery_key WHERE id = 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            v1_key
        );
        assert_eq!(
            conn.query_row(
                "SELECT recovery_key FROM backup_runs WHERE backup_id = ?1",
                [&v1_backup_id],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            v1_key
        );
        assert_eq!(
            conn.query_row(
                "SELECT recovery_key FROM backup_condemned_blobs WHERE sha256 = ?1",
                [&hash_hex],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            v1_key
        );
        assert_eq!(
            conn.query_row(
                "SELECT writer_key FROM backup_schedule WHERE id = 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            v1_key
        );
        assert_eq!(
            conn.query_row(
                "SELECT chat_id FROM backup_restore_catalog_chats WHERE recovery_key = ?1",
                [&v1_key],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            chat_id
        );
        assert_eq!(
            conn.query_row(
                "SELECT backup_recovery_key FROM app_event_imports WHERE message_id_hex = 'v1_backup_msg'",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            v1_key
        );

        // Acceptance for 1, 32, 1223 (v2 tagged_pk), and 8192 bytes, and CHECK rejection for 0 / 8193.
        let v2_key = vec![0x02_u8; 1223];
        let max_key = vec![0x77_u8; 8192];
        let min_key = vec![0x01_u8];
        let over_key = vec![0x88_u8; 8193];
        let empty_key: Vec<u8> = vec![];

        for valid in [&min_key, &v2_key, &max_key] {
            conn.execute(
                "UPDATE backup_recovery_key SET public_key = ?1 WHERE id = 1",
                [valid],
            )
            .unwrap();
            conn.execute(
                "UPDATE backup_schedule SET writer_key = ?1 WHERE id = 1",
                [valid],
            )
            .unwrap();
        }
        for bad in [&empty_key, &over_key] {
            assert_check_rejected(
                conn.execute(
                    "UPDATE backup_recovery_key SET public_key = ?1 WHERE id = 1",
                    [bad],
                ),
                "backup_recovery_key bounds",
            );
            assert_check_rejected(
                conn.execute(
                    "INSERT INTO backup_runs (backup_id, recovery_key, written_at) VALUES (?1, ?2, 10)",
                    params![vec![0x99_u8; 16], bad],
                ),
                "backup_runs bounds",
            );
            assert_check_rejected(
                conn.execute(
                    "INSERT INTO backup_condemned_blobs
                     (sha256, server, recovery_key, backup_id, condemned_at, next_try_at)
                     VALUES (?1, 'https://b/', ?2, ?3, 1, 2)",
                    params!["b".repeat(64), bad, &v1_backup_id],
                ),
                "backup_condemned_blobs bounds",
            );
            assert_check_rejected(
                conn.execute(
                    "UPDATE backup_schedule SET writer_key = ?1 WHERE id = 1",
                    [bad],
                ),
                "backup_schedule bounds",
            );
            assert_check_rejected(
                conn.execute(
                    "INSERT INTO backup_restore_catalog
                     (recovery_key, backup_id, head_sha256, head_server, head_size, written_at)
                     VALUES (?1, ?2, ?3, 'https://b/', 10, 1)",
                    params![bad, &v1_backup_id, &v1_head_sha],
                ),
                "backup_restore_catalog bounds",
            );
            assert_check_rejected(
                conn.execute(
                    "INSERT INTO app_event_imports
                     (group_id_hex, message_id_hex, imported_at, source_slot,
                      backup_recovery_key, backup_id, backup_head_sha256, backup_written_at)
                     VALUES ('chat', 'cascade_msg', 12, NULL, ?1, ?2, ?3, 60)",
                    params![bad, &v1_backup_id, &v1_head_sha],
                ),
                "app_event_imports bounds",
            );
        }

        // Valid 1223-byte v2 and 8192-byte inserts succeed across the multi-row tables.
        let run2 = vec![0x23_u8; 16];
        let run3 = vec![0x24_u8; 16];
        conn.execute(
            "INSERT INTO backup_runs (backup_id, recovery_key, written_at) VALUES (?1, ?2, 20)",
            params![&run2, &v2_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO backup_condemned_blobs
             (sha256, server, recovery_key, backup_id, condemned_at, next_try_at)
             VALUES (?1, 'https://c/', ?2, ?3, 1, 2)",
            params!["c".repeat(64), &max_key, &run3],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO backup_restore_catalog
             (recovery_key, backup_id, head_sha256, head_server, head_size, written_at)
             VALUES (?1, ?2, ?3, 'https://blossom.example', 256, 70)",
            params![&v2_key, &run2, &v1_head_sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO backup_restore_catalog_chats (recovery_key, backup_id, chat_id)
             VALUES (?1, ?2, ?3)",
            params![&v2_key, &run2, &chat_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_event_imports
             (group_id_hex, message_id_hex, imported_at, source_slot,
              backup_recovery_key, backup_id, backup_head_sha256, backup_written_at)
             VALUES ('chat', 'v2_backup_msg', 13, NULL, ?1, ?2, ?3, 70)",
            params![&v2_key, &run2, &v1_head_sha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_event_imports
             (group_id_hex, message_id_hex, imported_at, source_slot,
              backup_recovery_key, backup_id, backup_head_sha256, backup_written_at)
             VALUES ('chat', 'cascade_msg', 14, NULL, ?1, ?2, ?3, 80)",
            params![&max_key, &run3, &v1_head_sha],
        )
        .unwrap();

        // history_import_source CHECK still rejects invalid shape combinations.
        assert_check_rejected(
            conn.execute(
                "UPDATE app_event_imports SET source_slot = ?1
                 WHERE group_id_hex = 'chat' AND message_id_hex = 'v2_backup_msg'",
                [&slot],
            ),
            "history_import_source mixed",
        );

        // ON DELETE CASCADE stays intact for both backup_restore_catalog and app_events.
        conn.execute(
            "DELETE FROM backup_restore_catalog WHERE recovery_key = ?1",
            [&v2_key],
        )
        .unwrap();
        let remaining_chats: i64 = conn
            .query_row(
                "SELECT count(*) FROM backup_restore_catalog_chats WHERE recovery_key = ?1",
                [&v2_key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(remaining_chats, 0);

        conn.execute(
            "DELETE FROM app_events WHERE group_id_hex = 'chat' AND message_id_hex = 'cascade_msg'",
            [],
        )
        .unwrap();
        let remaining_import: i64 = conn
            .query_row(
                "SELECT count(*) FROM app_event_imports
                 WHERE group_id_hex = 'chat' AND message_id_hex = 'cascade_msg'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(remaining_import, 0);

        // Recreation kept the attachment-history views and triggers functional.
        let view_rows: i64 = conn
            .query_row("SELECT count(*) FROM attachment_history_source", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(view_rows, 0);
        let trigger_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master
                 WHERE type = 'trigger' AND name IN (
                     'attachment_source_insert',
                     'attachment_source_update',
                     'attachment_acquisition_source_INSERT',
                     'attachment_acquisition_source_UPDATE'
                 )",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(trigger_count, 4);
    }
}

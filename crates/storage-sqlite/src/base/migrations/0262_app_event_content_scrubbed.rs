//! Migration 0262: track scrubbed deleted `app_events` rows so deleted
//! plaintext, tags, and media references can be scrubbed eagerly past the
//! convergence rollback horizon without being resurrected by replay, while
//! reusing `idx_app_events_group_kind_order(group_id_hex, kind, ...)` to look
//! up `kind IN (5, 4891)` controls without scanning chat history (mdk#4433).
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE app_events
         ADD COLUMN content_scrubbed INTEGER NOT NULL DEFAULT 0
             CHECK (content_scrubbed IN (0, 1));",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, params};

    #[test]
    fn migration_0262_adds_content_scrubbed_column_and_uses_kind_index() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::base::migrations::run_through(&mut conn, 261).unwrap();
        conn.execute(
            "INSERT INTO app_events(
                group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                direction, sender, plaintext, kind, tags_json, recorded_at, received_at
             ) VALUES ('aa', 'm1', 's1', 3, 'received', 'alice', 'secret', 9, '[]', 100, 100)",
            [],
        )
        .unwrap();

        crate::base::migrations::run_through(&mut conn, 262).unwrap();

        let scrubbed: i64 = conn
            .query_row(
                "SELECT content_scrubbed FROM app_events
                 WHERE group_id_hex = 'aa' AND message_id_hex = 'm1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(scrubbed, 0);

        let check_err = conn.execute(
            "UPDATE app_events SET content_scrubbed = 2
             WHERE group_id_hex = 'aa' AND message_id_hex = 'm1'",
            [],
        );
        assert!(
            check_err.is_err(),
            "content_scrubbed must enforce IN (0, 1)"
        );

        let mut stmt = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT message_id_hex FROM app_events
                 WHERE group_id_hex = ?1
                   AND kind IN (5, 4891)
                   AND invalidated = 0
                   AND source_epoch IS NOT NULL
                   AND (
                       source_epoch < ?2
                       OR (direction = 'sent' AND source_message_id_hex IS NOT NULL)
                   )",
            )
            .unwrap();
        let details: Vec<String> = stmt
            .query_map(params!["aa", 10_i64], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details.iter().any(
                |d| d.contains("SEARCH app_events USING INDEX idx_app_events_group_kind_order")
            ),
            "settled delete lookup must use idx_app_events_group_kind_order, got {details:?}"
        );
    }
}

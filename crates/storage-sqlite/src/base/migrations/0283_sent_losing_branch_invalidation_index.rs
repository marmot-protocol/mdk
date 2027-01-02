//! Migration 0283: partial index on invalidated locally sent `app_events` rows
//! (`idx_app_events_sent_invalidated`).
//!
//! Open-time branch-selection reconciliation and live `GroupStateRevalidated`
//! revival look up locally sent rows withdrawn under `LosingBranch` whose
//! engine record has since moved back to `Processed`, regardless of how many
//! epochs have elapsed since revival. Indexing only invalidated sent rows with
//! a non-null `source_message_id_hex` keeps revival lookup work proportional to
//! retained invalidated sent rows and independent of delivered chat history,
//! without requiring an epoch window.

use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

use crate::SqliteResultExt;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_app_events_sent_invalidated
             ON app_events (invalidation_reason, group_id_hex, source_message_id_hex)
             WHERE direction = 'sent'
               AND source_message_id_hex IS NOT NULL
               AND invalidated = 1;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::schema_at;
    use crate::base::migrations::run_through;
    use rusqlite::{Connection, params};

    fn explain_plan(
        conn: &Connection,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Vec<String> {
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        stmt.query_map(params, |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    #[test]
    fn migration_0283_creates_partial_sent_invalidated_index_and_preserves_rows() {
        let mut conn = schema_at(282);
        conn.execute(
            "INSERT INTO app_events (
                 group_id_hex, message_id_hex, source_message_id_hex, direction,
                 sender, plaintext, kind, tags_json, recorded_at, received_at,
                 invalidated, invalidation_reason
             ) VALUES
                 ('aa', 'live-sent', '11', 'sent', 'alice', 'hi', 9, '[]', 1, 1, 0, NULL),
                 ('aa', 'withdrawn-sent', '22', 'sent', 'alice', 'hi', 9, '[]', 2, 2, 1, 'LosingBranch'),
                 ('aa', 'withdrawn-recv', '33', 'received', 'bob', 'hi', 9, '[]', 3, 3, 1, 'LosingBranch')",
            [],
        )
        .unwrap();

        run_through(&mut conn, 283).unwrap();

        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM sqlite_master
                     WHERE type = 'index'
                       AND tbl_name = 'app_events'
                       AND name = 'idx_app_events_sent_invalidated'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(exists, "missing index idx_app_events_sent_invalidated");

        let preserved: i64 = conn
            .query_row("SELECT COUNT(*) FROM app_events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(preserved, 3);

        let open_revival_plan = explain_plan(
            &conn,
            crate::cross::views::SENT_APP_REVIVAL_GROUPS_SQL,
            params!["LosingBranch", 2_i64],
        );
        assert!(
            open_revival_plan.iter().any(|detail| {
                detail.contains("USING INDEX idx_app_events_sent_invalidated")
                    || detail.contains("USING COVERING INDEX idx_app_events_sent_invalidated")
            }),
            "open-time sent revival must seek partial index: {open_revival_plan:?}"
        );

        let group_revival_plan = explain_plan(
            &conn,
            crate::cross::views::REVIVABLE_LOSING_BRANCH_SENT_SELECT_SQL,
            params!["aa", "LosingBranch", 2_i64],
        );
        assert!(
            group_revival_plan.iter().any(|detail| {
                detail.contains("USING INDEX idx_app_events_sent_invalidated")
            }),
            "group-scoped sent revival must seek partial index: {group_revival_plan:?}"
        );
    }
}

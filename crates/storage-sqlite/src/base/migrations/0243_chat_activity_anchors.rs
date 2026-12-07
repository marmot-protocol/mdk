//! Migration 0243: chat activity anchors leave the chat list (mdk#3506).
//!
//! - `chat_activity_anchors`: one row per chat whose place in the list must
//!   outlive its history. `retained_activity_sort_at` is the latest activity
//!   secure pruning removed; `accepted_activity_insert_order` is the highest
//!   `app_events.insert_order` of accepted activity seen, which keeps an older
//!   pending send from becoming the preview again. Both only grow. Copied from
//!   the `chat_list_rows` columns of the same names, which are dropped, so a
//!   chat-list rebuild recomputes every row from sources outside it.
//! - The chat-list projection version moves from `chat_list_projection_meta`
//!   into `cache_schema_versions` as cache `chat_list`, and the table is
//!   dropped. A database that never built the projection (version 0) records
//!   none, so its first open builds it.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE chat_activity_anchors (
            group_id_hex TEXT PRIMARY KEY NOT NULL
                REFERENCES account_groups(group_id_hex) ON DELETE CASCADE,
            retained_activity_sort_at INTEGER NOT NULL DEFAULT 0
                CHECK(retained_activity_sort_at >= 0),
            accepted_activity_insert_order INTEGER NOT NULL DEFAULT 0
                CHECK(accepted_activity_insert_order >= 0)
        ) WITHOUT ROWID;
        INSERT INTO chat_activity_anchors (
            group_id_hex, retained_activity_sort_at, accepted_activity_insert_order
        )
        SELECT group_id_hex, max(retained_activity_sort_at, 0), max(accepted_activity_insert_order, 0)
        FROM chat_list_rows
        WHERE retained_activity_sort_at > 0 OR accepted_activity_insert_order > 0;
        ALTER TABLE chat_list_rows DROP COLUMN retained_activity_sort_at;
        ALTER TABLE chat_list_rows DROP COLUMN accepted_activity_insert_order;
        INSERT INTO cache_schema_versions (cache, version)
        SELECT 'chat_list', mention_counts_version FROM chat_list_projection_meta
        WHERE id = 1 AND mention_counts_version >= 1;
        DROP TABLE chat_list_projection_meta;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::Connection;

    fn rows(conn: &Connection, sql: &str) -> Vec<(String, i64, i64)> {
        conn.prepare(sql)
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn migration_243_moves_every_anchor_and_the_projection_version() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 242).unwrap();
        conn.execute_batch(
            "INSERT INTO account_groups (group_id_hex, endpoint, profile_name, updated_at)
             VALUES ('aa', 'relay', '', 1), ('bb', 'relay', '', 1), ('cc', 'relay', '', 1);
             INSERT INTO chat_list_rows (group_id_hex, updated_at, activity_sort_at,
                 retained_activity_sort_at, accepted_activity_insert_order)
             VALUES ('aa', 1, 350, 350, 0), ('bb', 1, 20, 0, 7), ('cc', 1, 9, 0, 0);
             UPDATE chat_list_projection_meta SET mention_counts_version = 4;",
        )
        .unwrap();
        let before = rows(
            &conn,
            "SELECT group_id_hex, activity_sort_at, 0 FROM chat_list_rows ORDER BY group_id_hex",
        );

        run_through(&mut conn, 243).unwrap();

        assert_eq!(
            rows(
                &conn,
                "SELECT group_id_hex, retained_activity_sort_at, accepted_activity_insert_order
                 FROM chat_activity_anchors ORDER BY group_id_hex",
            ),
            [("aa".to_owned(), 350, 0), ("bb".to_owned(), 0, 7)]
        );
        assert_eq!(
            rows(
                &conn,
                "SELECT group_id_hex, activity_sort_at, 0 FROM chat_list_rows ORDER BY group_id_hex",
            ),
            before
        );
        let version: i64 = conn
            .query_row(
                "SELECT version FROM cache_schema_versions WHERE cache = 'chat_list'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, 4);
        let leftovers: i64 = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('chat_list_rows')
                 WHERE name IN ('retained_activity_sort_at', 'accepted_activity_insert_order')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn migration_243_records_no_version_for_a_projection_never_built() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 243).unwrap();
        let recorded: i64 = conn
            .query_row(
                "SELECT count(*) FROM cache_schema_versions WHERE cache = 'chat_list'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(recorded, 0);
    }
}

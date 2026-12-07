//! Migration 0247 adds the latest agent session title to each chat-list row
//! (mdk#3892). The row keeps the newest usable session item's title, its start
//! time, its sender, and the item's message id. All four are NULL when the
//! group has no titled session.
//!
//! - `chat_list_agent_session_ranks`: one row per usable session item on the
//!   timeline, holding its rank, the time its shown version took effect. The
//!   projection writes it with the timeline row, from the decoded item type,
//!   so a group's title is one read of `idx_chat_list_agent_session_ranks`.
//!   `message_timeline` is a cache (`app::caches`) that no migration may
//!   change, so the rank lives here. Its foreign key deletes a rank with its
//!   timeline row, including when a timeline cache rebuild empties the table.
//!
//! - `chat_list_agent_session_backfill`: one row holding the upgrade
//!   backfill's cursor and whether the ranks are complete. Rows projected
//!   before the upgrade have no rank yet. The account's presentation worker
//!   fills them in bounded steps after the upgrade, resuming from
//!   `agent_sessions_backfill_group` and `agent_sessions_backfill_message`,
//!   then sets `agent_sessions_ready` (`backfill_chat_list_agent_sessions`). A
//!   group shows no title until the cursor has passed it, and each step
//!   reports the groups whose title it changed, so the worker publishes their
//!   rows. The flag is apart from the `chat_list` cache version, so the
//!   existing rows stay readable and the fill happens whatever version the
//!   upgraded chat list is at. A database with no timeline rows has nothing to
//!   fill and starts ready.
//!
//! `visible_chat_list_rows` selects `*`, so it is recreated to expose the new
//! columns.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE chat_list_rows ADD COLUMN agent_session_title TEXT;
         ALTER TABLE chat_list_rows ADD COLUMN agent_session_at INTEGER;
         ALTER TABLE chat_list_rows ADD COLUMN agent_session_agent_hex TEXT;
         ALTER TABLE chat_list_rows ADD COLUMN agent_session_message_id_hex TEXT;
         CREATE TABLE chat_list_agent_session_backfill (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            agent_sessions_ready INTEGER NOT NULL DEFAULT 0
                CHECK (agent_sessions_ready IN (0, 1)),
            agent_sessions_backfill_group TEXT,
            agent_sessions_backfill_message TEXT
         );
         INSERT INTO chat_list_agent_session_backfill (id, agent_sessions_ready)
            SELECT 1, NOT EXISTS (SELECT 1 FROM message_timeline);
         CREATE TABLE chat_list_agent_session_ranks (
            group_id_hex TEXT NOT NULL,
            message_id_hex TEXT NOT NULL,
            ranked_at INTEGER NOT NULL,
            PRIMARY KEY (group_id_hex, message_id_hex),
            FOREIGN KEY (group_id_hex, message_id_hex)
                REFERENCES message_timeline (group_id_hex, message_id_hex) ON DELETE CASCADE
         ) WITHOUT ROWID;
         CREATE INDEX idx_chat_list_agent_session_ranks
            ON chat_list_agent_session_ranks (group_id_hex, ranked_at, message_id_hex);
         DROP VIEW visible_chat_list_rows;
         CREATE VIEW visible_chat_list_rows AS SELECT * FROM chat_list_rows
            WHERE group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites);
",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;

    #[test]
    fn upgrade_keeps_rows_without_a_session_title_and_the_view_exposes_it() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        run_through(&mut conn, 246).unwrap();
        conn.execute_batch(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('01', '', 0);
             INSERT INTO chat_list_rows(group_id_hex, updated_at, group_name) VALUES ('01', 0, 'Team');
             INSERT INTO message_timeline(group_id_hex, message_id_hex, direction, sender, plaintext,
                 kind, tags_json, timeline_at, received_at, reactions_json)
             VALUES ('01', 'item', 'received', 'agent', '', 1201, '[]', 1, 1, '{}');",
        )
        .unwrap();
        run_through(&mut conn, 247).unwrap();
        let read = |table: &str| -> (String, Option<String>, Option<i64>, Option<String>) {
            conn.query_row(
                &format!(
                    "SELECT group_name, agent_session_title, agent_session_at,
                            agent_session_agent_hex FROM {table}"
                ),
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap()
        };
        for table in ["chat_list_rows", "visible_chat_list_rows"] {
            assert_eq!(read(table), ("Team".to_owned(), None, None, None));
        }
        // Rows projected before the upgrade have no rank until the backfill.
        let ranks: i64 = conn
            .query_row(
                "SELECT count(*) FROM chat_list_agent_session_ranks",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(ranks, 0);
        let backfill: (i64, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT agent_sessions_ready, agent_sessions_backfill_group,
                        agent_sessions_backfill_message
                 FROM chat_list_agent_session_backfill WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(backfill, (0, None, None));
    }

    #[test]
    fn an_upgrade_with_no_timeline_rows_needs_no_backfill() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        run_through(&mut conn, 247).unwrap();
        let ready: i64 = conn
            .query_row(
                "SELECT agent_sessions_ready FROM chat_list_agent_session_backfill WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(ready, 1);
    }
}

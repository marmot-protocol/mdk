//! Migration 0240 adds the latest agent session title to each chat-list row
//! (mdk#3892). The row keeps the newest usable session item's title, its start
//! time, its sender, and the item's message id. All four are NULL when the
//! group has no titled session.
//!
//! `message_timeline.agent_session_version_at` is the rank of a usable session
//! item: the time its shown version took effect. The projection writes it with
//! the row, from the decoded item type, and leaves it NULL on every other row,
//! so `idx_message_timeline_agent_session` holds only session items in rank
//! order and a group's title is one indexed read.
//!
//! `visible_chat_list_rows` selects `*`, so it is recreated to expose the new
//! columns. Rows projected before the upgrade have no rank yet. The account's
//! presentation worker fills them in bounded steps after the upgrade, resuming
//! from `agent_sessions_backfill_group` and `agent_sessions_backfill_message`,
//! then sets `chat_list_projection_meta.agent_sessions_ready`
//! (`backfill_chat_list_agent_sessions`). Each step reports the groups whose
//! title it changed, so the worker publishes their rows. The flag is separate from the
//! projection version so that the fill happens whatever version the upgraded
//! projection is at.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE chat_list_rows ADD COLUMN agent_session_title TEXT;
         ALTER TABLE chat_list_rows ADD COLUMN agent_session_at INTEGER;
         ALTER TABLE chat_list_rows ADD COLUMN agent_session_agent_hex TEXT;
         ALTER TABLE chat_list_rows ADD COLUMN agent_session_message_id_hex TEXT;
         ALTER TABLE chat_list_projection_meta
            ADD COLUMN agent_sessions_ready INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE chat_list_projection_meta ADD COLUMN agent_sessions_backfill_group TEXT;
         ALTER TABLE chat_list_projection_meta ADD COLUMN agent_sessions_backfill_message TEXT;
         ALTER TABLE message_timeline ADD COLUMN agent_session_version_at INTEGER;
         CREATE INDEX idx_message_timeline_agent_session
            ON message_timeline (group_id_hex, agent_session_version_at, message_id_hex)
            WHERE agent_session_version_at IS NOT NULL;
         DROP VIEW visible_chat_list_rows;
         CREATE VIEW visible_chat_list_rows AS SELECT * FROM chat_list_rows
            WHERE group_id_hex NOT IN (SELECT group_id_hex FROM blocked_pending_invites);",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;

    #[test]
    fn upgrade_keeps_rows_without_a_session_title_and_the_view_exposes_it() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        run_through(&mut conn, 239).unwrap();
        conn.execute_batch(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('01', '', 0);
             INSERT INTO chat_list_rows(group_id_hex, updated_at, group_name) VALUES ('01', 0, 'Team');
             INSERT INTO message_timeline(group_id_hex, message_id_hex, direction, sender, plaintext,
                 kind, tags_json, timeline_at, received_at, reactions_json)
             VALUES ('01', 'item', 'received', 'agent', '', 1201, '[]', 1, 1, '{}');",
        )
        .unwrap();
        run_through(&mut conn, 240).unwrap();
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
        let rank: Option<i64> = conn
            .query_row(
                "SELECT agent_session_version_at FROM message_timeline",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rank, None);
        let backfill: (i64, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT agent_sessions_ready, agent_sessions_backfill_group,
                        agent_sessions_backfill_message
                 FROM chat_list_projection_meta WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(backfill, (0, None, None));
    }
}

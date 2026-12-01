//! Migration 0240 adds the latest agent session title to each chat-list row
//! (mdk#3892). The row keeps the newest usable session item's title, its start
//! time, its sender, and the item's message id, which lets a refresh tell
//! whether a changed or pruned message was the source. All four are NULL when
//! the group has no titled session.
//!
//! `idx_message_timeline_agent_session` holds only the agent items that may be
//! session items, so recomputing a group's title reads its session items rather
//! than every agent item it holds. Its `WHERE` must stay identical to
//! `SESSION_CANDIDATE_SQL` in `app/chat_list/agent_session.rs`.
//!
//! `visible_chat_list_rows` selects `*`, so it is recreated to expose the new
//! columns. Existing rows are filled after the upgrade: the first chat-list or
//! conversation read, or the presentation worker, fills the title on every row
//! and sets `chat_list_projection_meta.agent_sessions_ready`
//! (`ensure_chat_list_agent_sessions`). The flag is separate from the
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
         CREATE INDEX idx_message_timeline_agent_session
            ON message_timeline (group_id_hex)
            WHERE kind = 1201 AND instr(tags_json, '\\\"session\\\"') > 0;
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
             INSERT INTO chat_list_rows(group_id_hex, updated_at, group_name) VALUES ('01', 0, 'Team');",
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
    }
}

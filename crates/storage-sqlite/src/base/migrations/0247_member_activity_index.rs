//! Migration 0247: index each sender's messages in a group, newest first,
//! for the members page's last-message read (mdk#4089).
//!
//! Partial over the kinds that can be an authored message (chat 9, poll
//! 1068, thread message 1111), so reactions, edits, deletions, votes and
//! group-system rows add no write cost and no rows to skip. `app_events` is a
//! Ledger table, so an index changes here rather than through a cache
//! version bump of `message_timeline`.
use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE INDEX app_events_group_sender_messages
             ON app_events(group_id_hex, sender, recorded_at DESC, message_id_hex DESC)
             WHERE kind IN (9, 1068, 1111);",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::Connection;

    #[test]
    fn schema_247_indexes_authored_messages_by_sender() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 247).unwrap();
        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master
                 WHERE type = 'index' AND tbl_name = 'app_events'
                   AND name = 'app_events_group_sender_messages'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(sql.contains("WHERE kind IN (9, 1068, 1111)"), "{sql}");
    }
}

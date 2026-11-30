//! Migration 0231: keep the approver's count of chats closed to linked
//! devices with each post-link chat inventory (mdk#3858). A sender's report
//! and every received page carry it; rows from before read as zero until the
//! sender's next scan replaces them under a new revision.
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

use crate::SqliteResultExt;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE link_chat_reports ADD COLUMN closed INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE link_chat_report_pages ADD COLUMN closed INTEGER NOT NULL DEFAULT 0;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::Connection;

    #[test]
    fn upgrade_keeps_link_chat_rows_with_a_zero_closed_count() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 230).unwrap();
        conn.execute_batch(
            "INSERT INTO link_chat_reports
                 (group_id,slot,link_ref,digest,revision,total,remaining,expires_at)
             VALUES ('0a','ab','cd',x'00',1,2,1,100);
             INSERT INTO link_chat_report_pages
                 (group_id,link_ref,revision,page,total,expires_at,tokens,message_id)
             VALUES ('0a','cd',1,0,2,100,x'00',x'01');",
        )
        .unwrap();
        run_through(&mut conn, 231).unwrap();
        let closed = |table: &str| -> i64 {
            conn.query_row(&format!("SELECT closed FROM {table}"), [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(closed("link_chat_reports"), 0);
        assert_eq!(closed("link_chat_report_pages"), 0);
    }
}

//! Migration 0281: drop every stored change that would set a device's own
//! roster entry to `moved` in the device group it left.
//!
//! Older versions sent that Commit after a move. The device roster component
//! forbids it, and the intent no longer exists, so a record that names it
//! would fail to decode and stop the account's own-Commit reissue. The
//! records go by name: other unsent work of the old group stays. A staged
//! Commit whose frozen bytes go here is discarded when the group is next
//! opened, like any other unpublished Commit.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        r#"DELETE FROM cgka_outbound_fanout WHERE message_id IN (
             SELECT commit_id FROM cgka_own_commit_intents
             WHERE instr(record, CAST('"MarkDeviceGroupMoved":{' AS BLOB)) > 0
         );
         DELETE FROM cgka_own_commit_intents
             WHERE instr(record, CAST('"MarkDeviceGroupMoved":{' AS BLOB)) > 0;
         DELETE FROM cgka_queued_outbound
             WHERE instr(record, CAST('"MarkDeviceGroupMoved":{' AS BLOB)) > 0;"#,
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::schema_at;
    use crate::base::migrations::run_through;
    use rusqlite::params;

    /// The records as the last version with the intent wrote them, beside an
    /// unrelated change of the same group.
    #[test]
    fn migration_0281_drops_only_the_moved_status_change() {
        let mut conn = schema_at(280);
        conn.execute(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES (x'01', 3, x'')",
            [],
        )
        .unwrap();
        let moved = r#"{"id":[1],"group_id":[1],"intent":{"MarkDeviceGroupMoved":{"group_id":[1],"slot":[5],"expected":{}}},"created_at_ms":1}"#;
        let kept = r#"{"id":[2],"group_id":[1],"intent":{"SelfUpdate":{"group_id":[1]}},"created_at_ms":1}"#;
        for (id, record) in [(1_u8, moved), (2, kept)] {
            let id = [id];
            conn.execute(
                "INSERT INTO cgka_queued_outbound (id, group_id, created_at_ms, record)
                 VALUES (?1, x'01', 1, ?2)",
                params![&id[..], record.as_bytes()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cgka_own_commit_intents (commit_id, group_id, insert_order, record)
                 VALUES (?1, x'01', ?2, ?3)",
                params![&id[..], id[0], record.as_bytes()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cgka_outbound_fanout (message_id, group_id, record)
                 VALUES (?1, x'01', x'')",
                params![&id[..]],
            )
            .unwrap();
        }

        run_through(&mut conn, 281).unwrap();

        for (table, id) in [
            ("cgka_queued_outbound", "id"),
            ("cgka_own_commit_intents", "commit_id"),
            ("cgka_outbound_fanout", "message_id"),
        ] {
            let left: Vec<Vec<u8>> = conn
                .prepare(&format!("SELECT {id} FROM {table}"))
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(left, vec![vec![2]], "{table}");
        }
    }
}

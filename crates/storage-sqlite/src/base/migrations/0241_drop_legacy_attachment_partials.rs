use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "DROP TABLE IF EXISTS attachment_partial_chunk;
         DROP TABLE IF EXISTS attachment_partial_usage;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use rusqlite::Connection;

    #[test]
    fn dropping_legacy_attachment_partials_preserves_wire_checkpoint() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        run_through(&mut conn, 240).unwrap();
        conn.execute_batch(
            "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES('aa','',0);
             INSERT INTO app_events(group_id_hex,message_id_hex,direction,sender,plaintext,kind,
                 tags_json,recorded_at,received_at)
                 VALUES('aa','bb','received','author','',9,'[]',1,1);
             INSERT INTO attachment_acquisition(token,group_id_hex,message_id_hex,attachment_index,
                 source_message_id_hex,source_epoch,slot_json,plaintext_digest,state,due,attempt)
                 VALUES(zeroblob(16),'aa','bb',0,'bb',1,'[]',zeroblob(32),1,10,zeroblob(16));
             INSERT INTO attachment_partial(token,ciphertext_digest,locator_digest,etag,total,
                 received,expires_at,wire_file_id,progress_floor)
                 VALUES(zeroblob(16),zeroblob(32),zeroblob(32),'etag',10,3,100,
                     x'0102030405060708090a0b0c0d0e0f10',2);",
        )
        .unwrap();

        run_through(&mut conn, 241).unwrap();

        let obsolete_tables: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='table'
                 AND name IN ('attachment_partial_chunk','attachment_partial_usage')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(obsolete_tables, 0);
        let checkpoint: (String, i64, i64, i64) = conn
            .query_row(
                "SELECT lower(hex(wire_file_id)), received, expires_at, progress_floor
                 FROM attachment_partial WHERE token=zeroblob(16)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            checkpoint,
            ("0102030405060708090a0b0c0d0e0f10".to_owned(), 3, 100, 2)
        );
    }
}

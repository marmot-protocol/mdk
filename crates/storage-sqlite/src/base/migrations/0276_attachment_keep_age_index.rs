//! Migration 0276: trigger-maintained effective keep-age and partial index on
//! `attachment_acquisition` so finite "Keep media" sweeps stay O(log N) for
//! both empty sweeps and bounded 64-row backlog drains (mdk#5202).
//!
//! `keep_age` materializes `max(coalesce(keep_from, 0), h.received_at)` when a
//! matching `attachment_history` row exists, and `NULL` otherwise. The partial
//! index `attachment_acquisition_keep_age` covers only rows with a non-null
//! `keep_age` that can match the keep-media sweep (`state = 3` or unfinished
//! automatic acquisitions with `explicit_request = 0 AND keep_from IS NULL`),
//! ordered by `(keep_age, group_id_hex, message_id_hex, attachment_index)`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE attachment_acquisition
            ADD COLUMN keep_age INTEGER CHECK(keep_age IS NULL OR keep_age>=0);

         UPDATE attachment_acquisition
         SET keep_age=max(
             coalesce(keep_from,0),
             (SELECT h.received_at FROM attachment_history h
              WHERE h.group_id_hex=attachment_acquisition.group_id_hex
                AND h.message_id_hex=attachment_acquisition.message_id_hex
                AND h.attachment_index=attachment_acquisition.attachment_index)
         );

         CREATE INDEX attachment_acquisition_keep_age
             ON attachment_acquisition(keep_age,group_id_hex,message_id_hex,attachment_index)
             WHERE keep_age IS NOT NULL
               AND (state=3 OR (explicit_request=0 AND keep_from IS NULL));

         CREATE TRIGGER attachment_acquisition_keep_age_insert
         AFTER INSERT ON attachment_acquisition BEGIN
             UPDATE attachment_acquisition
             SET keep_age=max(
                 coalesce(NEW.keep_from,0),
                 (SELECT h.received_at FROM attachment_history h
                  WHERE h.group_id_hex=NEW.group_id_hex
                    AND h.message_id_hex=NEW.message_id_hex
                    AND h.attachment_index=NEW.attachment_index)
             )
             WHERE token=NEW.token;
         END;

         CREATE TRIGGER attachment_acquisition_keep_age_update
         AFTER UPDATE OF keep_from,group_id_hex,message_id_hex,attachment_index
         ON attachment_acquisition
         WHEN OLD.keep_from IS NOT NEW.keep_from
           OR OLD.group_id_hex IS NOT NEW.group_id_hex
           OR OLD.message_id_hex IS NOT NEW.message_id_hex
           OR OLD.attachment_index IS NOT NEW.attachment_index
         BEGIN
             UPDATE attachment_acquisition
             SET keep_age=max(
                 coalesce(NEW.keep_from,0),
                 (SELECT h.received_at FROM attachment_history h
                  WHERE h.group_id_hex=NEW.group_id_hex
                    AND h.message_id_hex=NEW.message_id_hex
                    AND h.attachment_index=NEW.attachment_index)
             )
             WHERE token=NEW.token;
         END;

         CREATE TRIGGER attachment_history_keep_age_insert
         AFTER INSERT ON attachment_history BEGIN
             UPDATE attachment_acquisition
             SET keep_age=max(coalesce(keep_from,0),NEW.received_at)
             WHERE group_id_hex=NEW.group_id_hex
               AND message_id_hex=NEW.message_id_hex
               AND attachment_index=NEW.attachment_index;
         END;

         CREATE TRIGGER attachment_history_keep_age_update
         AFTER UPDATE OF group_id_hex,message_id_hex,attachment_index,received_at
         ON attachment_history
         WHEN OLD.received_at IS NOT NEW.received_at
           OR OLD.group_id_hex IS NOT NEW.group_id_hex
           OR OLD.message_id_hex IS NOT NEW.message_id_hex
           OR OLD.attachment_index IS NOT NEW.attachment_index
         BEGIN
             UPDATE attachment_acquisition
             SET keep_age=max(
                 coalesce(keep_from,0),
                 (SELECT h.received_at FROM attachment_history h
                  WHERE h.group_id_hex=attachment_acquisition.group_id_hex
                    AND h.message_id_hex=attachment_acquisition.message_id_hex
                    AND h.attachment_index=attachment_acquisition.attachment_index)
             )
             WHERE group_id_hex=OLD.group_id_hex
               AND message_id_hex=OLD.message_id_hex
               AND attachment_index=OLD.attachment_index
               AND (OLD.group_id_hex IS NOT NEW.group_id_hex
                    OR OLD.message_id_hex IS NOT NEW.message_id_hex
                    OR OLD.attachment_index IS NOT NEW.attachment_index);
             UPDATE attachment_acquisition
             SET keep_age=max(coalesce(keep_from,0),NEW.received_at)
             WHERE group_id_hex=NEW.group_id_hex
               AND message_id_hex=NEW.message_id_hex
               AND attachment_index=NEW.attachment_index;
         END;

         CREATE TRIGGER attachment_history_keep_age_delete
         AFTER DELETE ON attachment_history BEGIN
             UPDATE attachment_acquisition
             SET keep_age=NULL
             WHERE group_id_hex=OLD.group_id_hex
               AND message_id_hex=OLD.message_id_hex
               AND attachment_index=OLD.attachment_index
               AND keep_age IS NOT NULL;
         END;",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::schema_at;
    use crate::base::migrations::run_through;
    use rusqlite::{Connection, params};

    fn keep_age(conn: &Connection, group: &str, message: &str, index: i64) -> Option<i64> {
        conn.query_row(
            "SELECT keep_age FROM attachment_acquisition
             WHERE group_id_hex=?1 AND message_id_hex=?2 AND attachment_index=?3",
            params![group, message, index],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn seed_history(conn: &Connection, group: &str, message: &str, index: i64, received_at: i64) {
        conn.execute(
            "INSERT OR IGNORE INTO app_events(group_id_hex,message_id_hex,source_message_id_hex,
                 direction,sender,plaintext,kind,tags_json,recorded_at,received_at)
             VALUES(?1,?2,?2,'received','sender','',9,'[]',?3,?3)",
            params![group, message, received_at],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attachment_history(group_id_hex,message_id_hex,attachment_index,
                 source_message_id_hex,source_epoch,sender,timeline_at,received_at,
                 order_class,order_primary,order_phase,order_at,slot_json,visible)
             VALUES(?1,?2,?3,?2,1,'sender',?4,?4,0,?4,0,?4,'[]',1)",
            params![group, message, index, received_at],
        )
        .unwrap();
    }

    fn seed_acquisition(
        conn: &Connection,
        group: &str,
        message: &str,
        index: i64,
        keep_from: Option<i64>,
    ) {
        conn.execute(
            "INSERT OR IGNORE INTO app_events(group_id_hex,message_id_hex,source_message_id_hex,
                 direction,sender,plaintext,kind,tags_json,recorded_at,received_at)
             VALUES(?1,?2,?2,'received','sender','',9,'[]',0,0)",
            params![group, message],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attachment_acquisition(token,group_id_hex,message_id_hex,attachment_index,
                 source_message_id_hex,source_epoch,slot_json,plaintext_digest,state,due,keep_from)
             VALUES(randomblob(16),?1,?2,?3,?2,1,'[]',zeroblob(32),3,NULL,?4)",
            params![group, message, index, keep_from],
        )
        .unwrap();
    }

    /// Upgrading from schema 275 backfills `keep_age` identically to the prior
    /// SQL age expression across null/lower/higher `keep_from`, negative
    /// `received_at`, and acquisitions missing a history row.
    #[test]
    fn migration_0276_backfills_keep_age_from_prior_schema() {
        let mut conn = schema_at(275);
        seed_history(&conn, "aa", "m_null", 0, 100);
        seed_acquisition(&conn, "aa", "m_null", 0, None);

        seed_history(&conn, "aa", "m_older_keep", 0, 100);
        seed_acquisition(&conn, "aa", "m_older_keep", 0, Some(50));

        seed_history(&conn, "aa", "m_newer_keep", 0, 100);
        seed_acquisition(&conn, "aa", "m_newer_keep", 0, Some(250));

        seed_history(&conn, "aa", "m_negative", 0, -10);
        seed_acquisition(&conn, "aa", "m_negative", 0, None);

        seed_acquisition(&conn, "aa", "m_orphan", 0, Some(300));

        run_through(&mut conn, 276).unwrap();

        assert_eq!(keep_age(&conn, "aa", "m_null", 0), Some(100));
        assert_eq!(keep_age(&conn, "aa", "m_older_keep", 0), Some(100));
        assert_eq!(keep_age(&conn, "aa", "m_newer_keep", 0), Some(250));
        assert_eq!(keep_age(&conn, "aa", "m_negative", 0), Some(0));
        assert_eq!(keep_age(&conn, "aa", "m_orphan", 0), None);
    }

    /// Triggers keep `keep_age` synchronized across inserts, updates, and
    /// deletes on both `attachment_acquisition` and `attachment_history`.
    #[test]
    fn migration_0276_triggers_maintain_keep_age() {
        let conn = schema_at(276);

        // 1. Insert acquisition with existing history, with keep_from, and without history.
        seed_history(&conn, "aa", "m1", 0, 100);
        seed_acquisition(&conn, "aa", "m1", 0, None);
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));

        seed_history(&conn, "aa", "m2", 0, 100);
        seed_acquisition(&conn, "aa", "m2", 0, Some(150));
        assert_eq!(keep_age(&conn, "aa", "m2", 0), Some(150));

        seed_acquisition(&conn, "aa", "m_no_hist", 0, Some(90));
        assert_eq!(keep_age(&conn, "aa", "m_no_hist", 0), None);

        // 2. Late history insert populates an existing acquisition's keep_age.
        seed_history(&conn, "aa", "m_no_hist", 0, 40);
        assert_eq!(keep_age(&conn, "aa", "m_no_hist", 0), Some(90));

        // 3. Updating keep_from recomputes keep_age up, down, and back to NULL.
        conn.execute(
            "UPDATE attachment_acquisition SET keep_from=220 WHERE group_id_hex='aa' AND message_id_hex='m1'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(220));
        conn.execute(
            "UPDATE attachment_acquisition SET keep_from=50 WHERE group_id_hex='aa' AND message_id_hex='m1'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));
        conn.execute(
            "UPDATE attachment_acquisition SET keep_from=NULL WHERE group_id_hex='aa' AND message_id_hex='m1'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));

        // 4. Updating history received_at recomputes keep_age, while visibility updates leave it intact.
        conn.execute(
            "UPDATE attachment_history SET received_at=300 WHERE group_id_hex='aa' AND message_id_hex='m2'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m2", 0), Some(300));
        conn.execute(
            "UPDATE attachment_history SET received_at=120 WHERE group_id_hex='aa' AND message_id_hex='m2'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m2", 0), Some(150));
        conn.execute(
            "UPDATE attachment_history SET visible=0 WHERE group_id_hex='aa' AND message_id_hex='m2'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m2", 0), Some(150));

        // 5. Deleting history clears keep_age to NULL; re-inserting (e.g., timeline rebuild) restores it.
        conn.execute(
            "DELETE FROM attachment_history WHERE group_id_hex='aa' AND message_id_hex='m2'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m2", 0), None);
        seed_history(&conn, "aa", "m2", 0, 260);
        assert_eq!(keep_age(&conn, "aa", "m2", 0), Some(260));

        // 6. Updating slot key on attachment_history clears old slot and updates new slot.
        seed_acquisition(&conn, "aa", "m1", 1, Some(180));
        assert_eq!(keep_age(&conn, "aa", "m1", 1), None);
        conn.execute(
            "UPDATE attachment_history SET attachment_index=1, received_at=210
             WHERE group_id_hex='aa' AND message_id_hex='m1' AND attachment_index=0",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), None);
        assert_eq!(keep_age(&conn, "aa", "m1", 1), Some(210));

        // 7. Updating slot key on attachment_acquisition recomputes from the new slot's history.
        seed_history(&conn, "aa", "m1", 2, 410);
        conn.execute(
            "UPDATE attachment_acquisition SET attachment_index=2
             WHERE group_id_hex='aa' AND message_id_hex='m1' AND attachment_index=0",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 2), Some(410));
    }
}

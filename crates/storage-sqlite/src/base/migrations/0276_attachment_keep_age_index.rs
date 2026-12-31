//! Migration 0276: trigger-maintained effective keep-age and partial index on
//! `attachment_acquisition` so finite "Keep media" sweeps stay O(log N) for
//! both empty sweeps and bounded 64-row backlog drains (mdk#5202).
//!
//! `keep_age` materializes the effective keep-age (`max(coalesce(keep_from, 0),
//! h.received_at)`) exclusively for rows that are structurally eligible for the
//! Keep media sweep:
//! - completed rows (`state = 3`) that currently hold a readable body
//!   (`retained_attachment_bytes` or a ready `media_files` reference) and match
//!   a visible `attachment_history` source; or
//! - unfinished automatic downloads (`state <> 3 AND explicit_request = 0 AND
//!   keep_from IS NULL`) with a matching `attachment_history` row.
//!
//! All other rows — missing history, hidden/blocked-sender completed rows,
//! lost/corrupt body-less completed rows, and unfinished explicit/re-kept
//! downloads — store `keep_age = NULL` and stay out of the partial index
//! `attachment_acquisition_keep_age(keep_age, group_id_hex, message_id_hex,
//! attachment_index) WHERE keep_age IS NOT NULL`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

/// Single source of truth for `attachment_acquisition.keep_age`, shared by the
/// backfill and every maintenance trigger.
const KEEP_AGE_EXPR: &str = "CASE
    WHEN state=3 THEN (
        CASE
            WHEN (
                EXISTS(SELECT 1 FROM retained_attachment_bytes rb WHERE rb.token=attachment_acquisition.token)
                OR EXISTS(SELECT 1 FROM media_file_refs mr JOIN media_files mf ON mf.id=mr.file_id
                          WHERE mr.token=attachment_acquisition.token AND mf.state=1)
            )
            THEN max(
                coalesce(keep_from,0),
                (SELECT h.received_at FROM attachment_history h
                 WHERE h.group_id_hex=attachment_acquisition.group_id_hex
                   AND h.message_id_hex=attachment_acquisition.message_id_hex
                   AND h.attachment_index=attachment_acquisition.attachment_index
                   AND h.source_message_id_hex=attachment_acquisition.source_message_id_hex
                   AND h.source_epoch=attachment_acquisition.source_epoch
                   AND h.slot_json=attachment_acquisition.slot_json
                   AND h.visible=1)
            )
            ELSE NULL
        END
    )
    WHEN explicit_request=0 AND keep_from IS NULL THEN max(
        0,
        (SELECT h.received_at FROM attachment_history h
         WHERE h.group_id_hex=attachment_acquisition.group_id_hex
           AND h.message_id_hex=attachment_acquisition.message_id_hex
           AND h.attachment_index=attachment_acquisition.attachment_index)
    )
    ELSE NULL
END";

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    let sql = format!(
        "ALTER TABLE attachment_acquisition
            ADD COLUMN keep_age INTEGER CHECK(keep_age IS NULL OR keep_age>=0);

         UPDATE attachment_acquisition
         SET keep_age={KEEP_AGE_EXPR};

         CREATE INDEX attachment_acquisition_keep_age
             ON attachment_acquisition(keep_age,group_id_hex,message_id_hex,attachment_index)
             WHERE keep_age IS NOT NULL;

         CREATE TRIGGER attachment_acquisition_keep_age_insert
         AFTER INSERT ON attachment_acquisition BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token=NEW.token
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER attachment_acquisition_keep_age_update
         AFTER UPDATE OF token,state,explicit_request,keep_from,
             group_id_hex,message_id_hex,attachment_index,
             source_message_id_hex,source_epoch,slot_json
         ON attachment_acquisition
         WHEN OLD.token IS NOT NEW.token
           OR OLD.state IS NOT NEW.state
           OR OLD.explicit_request IS NOT NEW.explicit_request
           OR OLD.keep_from IS NOT NEW.keep_from
           OR OLD.group_id_hex IS NOT NEW.group_id_hex
           OR OLD.message_id_hex IS NOT NEW.message_id_hex
           OR OLD.attachment_index IS NOT NEW.attachment_index
           OR OLD.source_message_id_hex IS NOT NEW.source_message_id_hex
           OR OLD.source_epoch IS NOT NEW.source_epoch
           OR OLD.slot_json IS NOT NEW.slot_json
         BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token=NEW.token
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER attachment_history_keep_age_insert
         AFTER INSERT ON attachment_history BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE group_id_hex=NEW.group_id_hex
               AND message_id_hex=NEW.message_id_hex
               AND attachment_index=NEW.attachment_index
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER attachment_history_keep_age_update
         AFTER UPDATE OF group_id_hex,message_id_hex,attachment_index,
             source_message_id_hex,source_epoch,slot_json,visible,received_at
         ON attachment_history
         WHEN OLD.group_id_hex IS NOT NEW.group_id_hex
           OR OLD.message_id_hex IS NOT NEW.message_id_hex
           OR OLD.attachment_index IS NOT NEW.attachment_index
           OR OLD.source_message_id_hex IS NOT NEW.source_message_id_hex
           OR OLD.source_epoch IS NOT NEW.source_epoch
           OR OLD.slot_json IS NOT NEW.slot_json
           OR OLD.visible IS NOT NEW.visible
           OR OLD.received_at IS NOT NEW.received_at
         BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE group_id_hex=OLD.group_id_hex
               AND message_id_hex=OLD.message_id_hex
               AND attachment_index=OLD.attachment_index
               AND (OLD.group_id_hex IS NOT NEW.group_id_hex
                    OR OLD.message_id_hex IS NOT NEW.message_id_hex
                    OR OLD.attachment_index IS NOT NEW.attachment_index)
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE group_id_hex=NEW.group_id_hex
               AND message_id_hex=NEW.message_id_hex
               AND attachment_index=NEW.attachment_index
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER attachment_history_keep_age_delete
         AFTER DELETE ON attachment_history BEGIN
             UPDATE attachment_acquisition
             SET keep_age=NULL
             WHERE group_id_hex=OLD.group_id_hex
               AND message_id_hex=OLD.message_id_hex
               AND attachment_index=OLD.attachment_index
               AND keep_age IS NOT NULL;
         END;

         CREATE TRIGGER retained_attachment_bytes_keep_age_insert
         AFTER INSERT ON retained_attachment_bytes BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token=NEW.token AND state=3
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER retained_attachment_bytes_keep_age_update
         AFTER UPDATE OF token ON retained_attachment_bytes
         WHEN OLD.token IS NOT NEW.token BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token IN (OLD.token,NEW.token) AND state=3
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER retained_attachment_bytes_keep_age_delete
         AFTER DELETE ON retained_attachment_bytes BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token=OLD.token AND state=3
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER media_file_refs_keep_age_insert
         AFTER INSERT ON media_file_refs BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token=NEW.token AND state=3
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER media_file_refs_keep_age_update
         AFTER UPDATE OF token,file_id ON media_file_refs
         WHEN OLD.token IS NOT NEW.token OR OLD.file_id IS NOT NEW.file_id BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token=OLD.token AND state=3 AND OLD.token IS NOT NEW.token
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token=NEW.token AND state=3
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER media_file_refs_keep_age_delete
         AFTER DELETE ON media_file_refs BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE token=OLD.token AND state=3
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;

         CREATE TRIGGER media_files_keep_age_update
         AFTER UPDATE OF state ON media_files
         WHEN (OLD.state=1)<>(NEW.state=1) BEGIN
             UPDATE attachment_acquisition
             SET keep_age={KEEP_AGE_EXPR}
             WHERE state=3 AND token IN (SELECT token FROM media_file_refs WHERE file_id=NEW.id)
               AND keep_age IS NOT ({KEEP_AGE_EXPR});
         END;"
    );
    tx.execute_batch(&sql).storage()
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

    fn seed_history(
        conn: &Connection,
        group: &str,
        message: &str,
        index: i64,
        received_at: i64,
        visible: i64,
    ) {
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
             VALUES(?1,?2,?3,?2,1,'sender',?4,?4,0,?4,0,?4,'[]',?5)",
            params![group, message, index, received_at, visible],
        )
        .unwrap();
    }

    fn seed_acquisition(
        conn: &Connection,
        group: &str,
        message: &str,
        index: i64,
        state: i64,
        explicit_request: i64,
        keep_from: Option<i64>,
    ) -> Vec<u8> {
        conn.execute(
            "INSERT OR IGNORE INTO app_events(group_id_hex,message_id_hex,source_message_id_hex,
                 direction,sender,plaintext,kind,tags_json,recorded_at,received_at)
             VALUES(?1,?2,?2,'received','sender','',9,'[]',0,0)",
            params![group, message],
        )
        .unwrap();
        let due = if matches!(state, 0..=2) { Some(0_i64) } else { None };
        let attempt = (state == 1).then_some(vec![1_u8; 16]);
        conn.execute(
            "INSERT INTO attachment_acquisition(token,group_id_hex,message_id_hex,attachment_index,
                 source_message_id_hex,source_epoch,slot_json,plaintext_digest,
                 state,due,attempt,explicit_request,keep_from)
             VALUES(randomblob(16),?1,?2,?3,?2,1,'[]',zeroblob(32),?4,?5,?6,?7,?8)",
            params![group, message, index, state, due, attempt, explicit_request, keep_from],
        )
        .unwrap();
        conn.query_row(
            "SELECT token FROM attachment_acquisition
             WHERE group_id_hex=?1 AND message_id_hex=?2 AND attachment_index=?3",
            params![group, message, index],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn attach_legacy_body(conn: &Connection, token: &[u8]) {
        conn.execute(
            "INSERT INTO retained_attachment_bytes(token,byte_len,bytes) VALUES(?1,1,x'01')",
            [token],
        )
        .unwrap();
    }

    fn attach_media_file(conn: &Connection, token: &[u8], file_id: &[u8], state: i64) {
        let digest = [file_id[0]; 32];
        conn.execute(
            "INSERT INTO media_files(id,file_key,state,category,byte_len,plaintext_digest,created_at,last_used_at)
             VALUES(?1,zeroblob(32),1,1,1,?2,0,0)",
            params![file_id, &digest[..]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO media_file_refs(token,file_id) VALUES(?1,?2)",
            params![token, file_id],
        )
        .unwrap();
        if state != 1 {
            conn.execute(
                "UPDATE media_files SET state=?2 WHERE id=?1",
                params![file_id, state],
            )
            .unwrap();
        }
    }

    /// Upgrading from schema 275 backfills `keep_age` across legacy/file-backed
    /// retained rows, hidden/body-less completed rows, unfinished automatic and
    /// explicit rows, negative `received_at`, and missing history rows.
    #[test]
    fn migration_0276_backfills_keep_age_from_prior_schema() {
        let mut conn = schema_at(275);

        seed_history(&conn, "aa", "m_legacy_null", 0, 100, 1);
        let t = seed_acquisition(&conn, "aa", "m_legacy_null", 0, 3, 0, None);
        attach_legacy_body(&conn, &t);

        seed_history(&conn, "aa", "m_older_keep", 0, 100, 1);
        let t = seed_acquisition(&conn, "aa", "m_older_keep", 0, 3, 1, Some(50));
        attach_legacy_body(&conn, &t);

        seed_history(&conn, "aa", "m_newer_keep", 0, 100, 1);
        let t = seed_acquisition(&conn, "aa", "m_newer_keep", 0, 3, 1, Some(250));
        attach_media_file(&conn, &t, &[1_u8; 16], 1);

        seed_history(&conn, "aa", "m_negative", 0, -10, 1);
        let t = seed_acquisition(&conn, "aa", "m_negative", 0, 3, 0, None);
        attach_legacy_body(&conn, &t);

        // Hidden completed row (blocked sender) -> NULL.
        seed_history(&conn, "aa", "m_hidden_ready", 0, 100, 0);
        let t = seed_acquisition(&conn, "aa", "m_hidden_ready", 0, 3, 0, None);
        attach_legacy_body(&conn, &t);

        // Body-less completed row (corrupt drop) -> NULL.
        seed_history(&conn, "aa", "m_no_body_ready", 0, 100, 1);
        let _ = seed_acquisition(&conn, "aa", "m_no_body_ready", 0, 3, 0, None);

        // Lost media file (state=2) -> NULL.
        seed_history(&conn, "aa", "m_lost_file", 0, 100, 1);
        let t = seed_acquisition(&conn, "aa", "m_lost_file", 0, 3, 0, None);
        attach_media_file(&conn, &t, &[2_u8; 16], 2);

        // Unfinished automatic (even with hidden history) -> non-null.
        seed_history(&conn, "aa", "m_auto_hidden", 0, 80, 0);
        let _ = seed_acquisition(&conn, "aa", "m_auto_hidden", 0, 0, 0, None);

        // Unfinished explicit -> NULL.
        seed_history(&conn, "aa", "m_explicit_unfinished", 0, 80, 1);
        let _ = seed_acquisition(&conn, "aa", "m_explicit_unfinished", 0, 4, 1, Some(90));

        // Acquisition missing history row -> NULL.
        let t = seed_acquisition(&conn, "aa", "m_orphan", 0, 3, 0, Some(300));
        attach_legacy_body(&conn, &t);

        run_through(&mut conn, 276).unwrap();

        assert_eq!(keep_age(&conn, "aa", "m_legacy_null", 0), Some(100));
        assert_eq!(keep_age(&conn, "aa", "m_older_keep", 0), Some(100));
        assert_eq!(keep_age(&conn, "aa", "m_newer_keep", 0), Some(250));
        assert_eq!(keep_age(&conn, "aa", "m_negative", 0), Some(0));
        assert_eq!(keep_age(&conn, "aa", "m_hidden_ready", 0), None);
        assert_eq!(keep_age(&conn, "aa", "m_no_body_ready", 0), None);
        assert_eq!(keep_age(&conn, "aa", "m_lost_file", 0), None);
        assert_eq!(keep_age(&conn, "aa", "m_auto_hidden", 0), Some(80));
        assert_eq!(keep_age(&conn, "aa", "m_explicit_unfinished", 0), None);
        assert_eq!(keep_age(&conn, "aa", "m_orphan", 0), None);
    }

    /// Triggers keep `keep_age` synchronized across inserts, updates, and
    /// deletes on `attachment_acquisition`, `attachment_history`,
    /// `retained_attachment_bytes`, `media_file_refs`, and `media_files`.
    #[test]
    fn migration_0276_triggers_maintain_keep_age() {
        let conn = schema_at(276);

        // 1. Completed row without body starts NULL; attaching legacy bytes populates keep_age.
        seed_history(&conn, "aa", "m1", 0, 100, 1);
        let t1 = seed_acquisition(&conn, "aa", "m1", 0, 3, 0, None);
        assert_eq!(keep_age(&conn, "aa", "m1", 0), None);
        attach_legacy_body(&conn, &t1);
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));

        // 2. Updating keep_from recomputes keep_age up, down, and back to NULL.
        conn.execute("UPDATE attachment_acquisition SET keep_from=220 WHERE token=?1", [&t1])
            .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(220));
        conn.execute("UPDATE attachment_acquisition SET keep_from=50 WHERE token=?1", [&t1])
            .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));
        conn.execute("UPDATE attachment_acquisition SET keep_from=NULL WHERE token=?1", [&t1])
            .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));

        // 3. Attaching a ready media file before dropping legacy bytes keeps keep_age intact;
        //    losing the media file (state=2) clears keep_age; restoring state=1 restores it.
        let file1 = [0x11_u8; 16];
        attach_media_file(&conn, &t1, &file1, 1);
        conn.execute("DELETE FROM retained_attachment_bytes WHERE token=?1", [&t1])
            .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));
        conn.execute("UPDATE media_files SET state=2 WHERE id=?1", [&file1])
            .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), None);
        conn.execute("UPDATE media_files SET state=1 WHERE id=?1", [&file1])
            .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));
        conn.execute("DELETE FROM media_file_refs WHERE token=?1", [&t1])
            .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), None);
        attach_legacy_body(&conn, &t1);
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));

        // 4. Hiding/unhiding history clears and restores keep_age for state=3 rows,
        //    while unfinished automatic rows remain indexed even when hidden.
        seed_history(&conn, "aa", "m_auto", 0, 75, 1);
        let t_auto = seed_acquisition(&conn, "aa", "m_auto", 0, 0, 0, None);
        assert_eq!(keep_age(&conn, "aa", "m_auto", 0), Some(75));

        conn.execute(
            "UPDATE attachment_history SET visible=0 WHERE group_id_hex='aa' AND message_id_hex IN ('m1','m_auto')",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), None);
        assert_eq!(keep_age(&conn, "aa", "m_auto", 0), Some(75));

        conn.execute(
            "UPDATE attachment_history SET visible=1 WHERE group_id_hex='aa' AND message_id_hex='m1'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(100));

        // Promoting unfinished automatic to explicit clears keep_age until state=3 with body.
        conn.execute(
            "UPDATE attachment_acquisition SET explicit_request=1, keep_from=150 WHERE token=?1",
            [&t_auto],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m_auto", 0), None);

        // 5. Updating history received_at, deleting history, and re-inserting (timeline rebuild).
        conn.execute(
            "UPDATE attachment_history SET received_at=300 WHERE group_id_hex='aa' AND message_id_hex='m1'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(300));
        conn.execute(
            "DELETE FROM attachment_history WHERE group_id_hex='aa' AND message_id_hex='m1'",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), None);
        seed_history(&conn, "aa", "m1", 0, 260, 1);
        assert_eq!(keep_age(&conn, "aa", "m1", 0), Some(260));

        // 6. Updating slot key on attachment_history and attachment_acquisition.
        let t_slot1 = seed_acquisition(&conn, "aa", "m1", 1, 3, 0, Some(180));
        attach_legacy_body(&conn, &t_slot1);
        assert_eq!(keep_age(&conn, "aa", "m1", 1), None);
        conn.execute(
            "UPDATE attachment_history SET attachment_index=1, received_at=210
             WHERE group_id_hex='aa' AND message_id_hex='m1' AND attachment_index=0",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 0), None);
        assert_eq!(keep_age(&conn, "aa", "m1", 1), Some(210));

        seed_history(&conn, "aa", "m1", 2, 410, 1);
        conn.execute(
            "UPDATE attachment_acquisition SET attachment_index=2 WHERE token=?1",
            [&t1],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 2), Some(410));

        // 7. Source mismatch on attachment_history clears keep_age for state=3.
        conn.execute(
            "UPDATE attachment_history SET source_epoch=99 WHERE group_id_hex='aa' AND message_id_hex='m1' AND attachment_index=2",
            [],
        )
        .unwrap();
        assert_eq!(keep_age(&conn, "aa", "m1", 2), None);
    }
}

//! Migration 0270: the newest group's invitation decides which attachments a
//! chat announces for automatic download.
//!
//! Attachment rows stay keyed by the `ReInit` hop their message was sent in,
//! while the invitation the user answers is the chain head's. Migration 0084
//! read each hop's own `pending_confirmation`, so an earlier hop the user never
//! answered stayed silent after the head was accepted. It also took any cleared
//! `pending_confirmation` for an acceptance, and a decline clears it too: the
//! declined inviter's media server then saw this device's address.
//!
//! `attachment_worker_eligible` now names the files of chains whose head is an
//! accepted chat this account is a member of. Rows cannot tell a declined
//! invitation from a chat left after accepting, so an ended membership names
//! nothing. A new automatic request reads this view too; explicit requests and
//! work already queued do not.
//!
//! `attachment_worker_demand` holds only files the view names. A change that
//! can open a chain announces it, and one that can close it withdraws what the
//! view no longer names:
//!
//! - `attachment_worker_accept_*`: an accepted head announces every hop. A
//!   decline records `left` before it clears the invitation, so the view names
//!   nothing. A Welcome back that is already confirmed is never saved as
//!   pending, so a new Welcome id counts as an acceptance too.
//! - `attachment_worker_hold`: a new invitation or an ended membership
//!   withdraws the chain. A later acceptance announces it again.
//! - `attachment_worker_stitch_*`: joining a chain to a new head withdraws its
//!   files when that head holds them, and announces them when the former head
//!   did. A chain whose former head was accepted announced its files already.
//!
//! Restoring the membership alone announces nothing: a Welcome restores it
//! before the projection saves the new invitation as pending. A membership
//! restored without a new invitation is announced by
//! `SqliteAppStorage::restore_canonical_self_membership`.
//!
//! The body applies the same rule to stored announcements.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

/// `hop` and every hop before it.
fn hops_up_to(hop: &str) -> String {
    format!(
        "(WITH RECURSIVE hops(id) AS (SELECT {hop}
            UNION SELECT c.predecessor_group_id_hex FROM hops
                JOIN app_group_reinit_continuity c ON c.successor_group_id_hex=hops.id)
          SELECT id FROM hops)"
    )
}

/// Announce every file the view names on the chain up to `hop`.
fn announce(hop: &str) -> String {
    format!(
        "INSERT INTO attachment_worker_demand
        SELECT *,randomblob(16) FROM attachment_worker_eligible
        WHERE group_id_hex IN {}
        ON CONFLICT(group_id_hex,message_id_hex,attachment_index)
        DO UPDATE SET generation=excluded.generation;",
        hops_up_to(hop)
    )
}

const NOT_ELIGIBLE: &str = "NOT EXISTS(SELECT 1 FROM attachment_worker_eligible e
            WHERE e.group_id_hex=attachment_worker_demand.group_id_hex
              AND e.message_id_hex=attachment_worker_demand.message_id_hex
              AND e.attachment_index=attachment_worker_demand.attachment_index)";

/// Withdraw what the view no longer names on the chain up to `hop`.
fn withdraw(hop: &str) -> String {
    format!(
        "DELETE FROM attachment_worker_demand
        WHERE group_id_hex IN {} AND {NOT_ELIGIBLE};",
        hops_up_to(hop)
    )
}

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    let accept = announce("NEW.group_id_hex");
    let hold = withdraw("NEW.group_id_hex");
    let release_stitched = announce("NEW.predecessor_group_id_hex");
    let hold_stitched = withdraw("NEW.predecessor_group_id_hex");
    tx.execute_batch(&format!(
        "DROP TRIGGER attachment_worker_accept_INSERT;
DROP TRIGGER attachment_worker_accept_UPDATE;
DROP VIEW attachment_worker_eligible;
CREATE VIEW attachment_worker_eligible AS
    SELECT h.group_id_hex,h.message_id_hex,h.attachment_index FROM attachment_history h
    JOIN app_events a USING(group_id_hex,message_id_hex)
    WHERE h.visible=1 AND h.source_epoch>=0 AND EXISTS(
        WITH RECURSIVE hops(id) AS (SELECT h.group_id_hex
            UNION SELECT c.successor_group_id_hex FROM hops
                JOIN app_group_reinit_continuity c ON c.predecessor_group_id_hex=hops.id)
        SELECT 1 FROM hops JOIN account_groups g ON g.group_id_hex=hops.id
        WHERE g.pending_confirmation=0 AND g.self_membership='member'
          AND NOT EXISTS(SELECT 1 FROM app_group_reinit_continuity n
              WHERE n.predecessor_group_id_hex=hops.id));
CREATE TRIGGER attachment_worker_accept_INSERT AFTER INSERT ON account_groups
WHEN NEW.pending_confirmation=0 BEGIN
    {accept}
END;
CREATE TRIGGER attachment_worker_accept_UPDATE AFTER UPDATE ON account_groups
WHEN NEW.pending_confirmation=0 AND (OLD.pending_confirmation<>0
    OR NEW.via_welcome_message_id_hex IS NOT OLD.via_welcome_message_id_hex) BEGIN
    {accept}
END;
CREATE TRIGGER attachment_worker_hold AFTER UPDATE ON account_groups
WHEN (NEW.pending_confirmation<>0 AND OLD.pending_confirmation=0)
    OR (NEW.self_membership<>'member' AND OLD.self_membership='member') BEGIN
    {hold}
END;
CREATE TRIGGER attachment_worker_stitch_hold AFTER INSERT ON app_group_reinit_continuity BEGIN
    {hold_stitched}
END;
CREATE TRIGGER attachment_worker_stitch_release AFTER INSERT ON app_group_reinit_continuity
WHEN NOT EXISTS(SELECT 1 FROM account_groups g
    WHERE g.group_id_hex=NEW.predecessor_group_id_hex
      AND g.pending_confirmation=0 AND g.self_membership='member') BEGIN
    {release_stitched}
END;
DELETE FROM attachment_worker_demand WHERE {NOT_ELIGIBLE};
INSERT INTO attachment_worker_demand
    SELECT e.*,randomblob(16) FROM attachment_worker_eligible e
    WHERE NOT EXISTS(SELECT 1 FROM account_groups g
        WHERE g.group_id_hex=e.group_id_hex AND g.pending_confirmation=0)
    ON CONFLICT(group_id_hex,message_id_hex,attachment_index) DO NOTHING;"
    ))
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::fixtures::schema_at;
    use crate::base::migrations::run_through;
    use crate::base::migrations::test_support::rows;
    use rusqlite::Connection;

    /// One received attachment per chat, sent while the chat was accepted.
    fn chat(conn: &Connection, group: &str) {
        conn.execute(
            "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)",
            [group],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_events(group_id_hex,message_id_hex,source_message_id_hex,source_epoch,
                direction,sender,plaintext,kind,tags_json,recorded_at,received_at)
             VALUES(?1,?1,?1,3,'received','author','',9,'[]',1,1)",
            [group],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attachment_history(group_id_hex,message_id_hex,attachment_index,
                source_message_id_hex,source_epoch,sender,timeline_at,received_at,order_class,
                order_primary,order_phase,order_at,slot_json,visible)
             VALUES(?1,?1,0,?1,3,'author',1,1,1,3,1,1,'[\"imeta\"]',1)",
            [group],
        )
        .unwrap();
    }

    fn announced(conn: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
        rows(
            conn,
            "SELECT group_id_hex FROM attachment_worker_demand ORDER BY group_id_hex",
        )
    }

    fn names(groups: &[&str]) -> Vec<Vec<rusqlite::types::Value>> {
        groups
            .iter()
            .map(|group| vec![(*group).to_owned().into()])
            .collect()
    }

    /// `aa` accepted, `bb` declined or left, `cc` an unanswered hop before the
    /// accepted head `dd`, `ee` an accepted hop before the unanswered head `ff`.
    #[test]
    fn upgrade_applies_the_head_rule_to_stored_announcements() {
        let mut conn = schema_at(269);
        for group in ["aa", "bb", "cc", "dd", "ee", "ff"] {
            chat(&conn, group);
        }
        conn.execute_batch(
            "UPDATE account_groups SET self_membership='left' WHERE group_id_hex='bb';
             UPDATE account_groups SET pending_confirmation=1 WHERE group_id_hex IN ('cc','ff');
             INSERT INTO app_group_reinit_continuity VALUES('cc','dd',4,33,20),('ee','ff',4,33,20);
             DELETE FROM attachment_worker_demand WHERE group_id_hex IN ('cc','dd','ff');
             INSERT INTO attachment_acquisition(token,group_id_hex,message_id_hex,attachment_index,
                source_message_id_hex,source_epoch,slot_json,plaintext_digest,due)
             VALUES(zeroblob(16),'bb','bb',0,'bb',3,'[\"imeta\"]',zeroblob(32),1);",
        )
        .unwrap();
        assert_eq!(announced(&conn), names(&["aa", "bb", "ee"]));
        run_through(&mut conn, 270).unwrap();
        // `dd` was acknowledged before the upgrade and is not announced again.
        assert_eq!(announced(&conn), names(&["aa", "cc"]));
        // A download already queued in the left chat stays queued.
        assert_eq!(
            rows(&conn, "SELECT group_id_hex,due FROM attachment_acquisition"),
            vec![vec!["bb".to_owned().into(), 1.into()]]
        );
    }
}

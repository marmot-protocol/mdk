//! Migration 0265: keep unstitched `reinitialized` chats visible in `Chats`/`Archived`
//! until their successor stitches (`list_scope = 3`) or the user explicitly dismisses
//! the successor-not-received notice (`reinit_dismissed = 1`, `list_scope = 2`).
//!
//! Previously migration 0251 placed every `account_groups.reinitialized != 0` row into
//! `left_cross` (`list_scope = 2` = `Left`), causing a chat to vanish from the active
//! chat list as soon as Phase 1 settled and hiding the `NotReceived` / dismiss UI.

use crate::SqliteResultExt;
use cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID;
use cgka_traits::storage::StorageResult;
use rusqlite::{Transaction, params};
use std::collections::HashSet;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "ALTER TABLE account_groups ADD COLUMN reinit_dismissed INTEGER NOT NULL DEFAULT 0;",
    )
    .storage()?;

    // Backfill `reinit_dismissed = 1` from any non-device `cgka_groups` row whose
    // `reinitialized` tombstone was already explicitly dismissed.
    let disbanded_tombstones = {
        let mut stmt = tx
            .prepare("SELECT group_id FROM cgka_disband_tombstones")
            .storage()?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?;
        rows.map(|row| row.storage())
            .collect::<StorageResult<HashSet<Vec<u8>>>>()?
    };

    let mut dismissed_group_ids_hex = Vec::new();
    {
        let mut stmt = tx
            .prepare("SELECT id, record FROM cgka_groups ORDER BY id ASC")
            .storage()?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .storage()?;
        for row in rows {
            let (id, bytes) = row.storage()?;
            if id.is_empty() || disbanded_tombstones.contains(id.as_slice()) {
                continue;
            }
            let Ok(record) = crate::protocol::storage::record_codec::decode_group(&bytes) else {
                continue;
            };
            if record.disbanded.is_some()
                || record
                    .required_capabilities
                    .app_components
                    .contains(DEVICE_ROSTER_COMPONENT_ID)
            {
                continue;
            }
            if record.reinitialized.is_some_and(|tomb| tomb.dismissed) {
                dismissed_group_ids_hex.push(hex::encode(&id));
            }
        }
    }

    if !dismissed_group_ids_hex.is_empty() {
        let mut mark_stmt = tx
            .prepare(
                "UPDATE account_groups
                 SET reinitialized = 1, reinit_dismissed = 1
                 WHERE lower(group_id_hex) = ?1",
            )
            .storage()?;
        for group_id_hex in dismissed_group_ids_hex {
            mark_stmt.execute(params![group_id_hex]).storage()?;
        }
    }

    let superseded = "EXISTS(SELECT 1 FROM app_group_reinit_continuity WHERE predecessor_group_id_hex = chat_list_rows.group_id_hex)";
    let left_cross = "COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR COALESCE((SELECT reinit_dismissed FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), 0) != 0
        OR EXISTS(SELECT 1 FROM cgka_leave_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_tombstones WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_candidates WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex))
        OR EXISTS(SELECT 1 FROM cgka_disband_requests WHERE lower(hex(group_id)) = lower(chat_list_rows.group_id_hex)
            AND CASE WHEN json_valid(CAST(record AS TEXT))
                THEN COALESCE(json_extract(CAST(record AS TEXT), '$.status') = 'pending', 1)
                ELSE 1 END)";
    let archived = "COALESCE((SELECT archived FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), archived)";
    let pending = "COALESCE((SELECT pending_confirmation FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), pending_confirmation)";
    let refresh_cross = format!(
        "UPDATE chat_list_rows SET
        list_scope = CASE WHEN {superseded} THEN 3 WHEN {left_cross} THEN 2 WHEN {archived} != 0 THEN 1 ELSE 0 END,
        list_unread = CASE WHEN {superseded} THEN 0 ELSE ({pending} = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) END"
    );
    let refresh_pins = "UPDATE chat_list_rows SET list_pin_ordinal = COALESCE((SELECT ordinal FROM chat_pin_positions WHERE group_id_hex = chat_list_rows.group_id_hex), -1),
        list_pin_position = (SELECT (SELECT count(*) FROM chat_pin_positions earlier WHERE earlier.ordinal < pin.ordinal) FROM chat_pin_positions pin WHERE pin.group_id_hex = chat_list_rows.group_id_hex)";

    for (table, column, binary, updates) in [
        (
            "chat_list_rows",
            "group_id_hex",
            false,
            "group_id_hex, archived, pending_confirmation, self_membership, unread_count, manually_marked_unread",
        ),
        (
            "account_groups",
            "group_id_hex",
            false,
            "group_id_hex, archived, pending_confirmation, self_membership, reinit_dismissed",
        ),
        ("cgka_leave_requests", "group_id", true, "group_id, record"),
        (
            "cgka_disband_requests",
            "group_id",
            true,
            "group_id, record",
        ),
        (
            "cgka_disband_candidates",
            "group_id",
            true,
            "group_id, commit_id",
        ),
        ("cgka_disband_tombstones", "group_id", true, "group_id"),
    ] {
        let key = |prefix: &str| {
            if binary {
                format!("lower(hex({prefix}.{column}))")
            } else {
                format!("{prefix}.{column}")
            }
        };
        for operation in ["INSERT", "UPDATE", "DELETE"] {
            if table == "chat_list_rows" && operation == "DELETE" {
                continue;
            }
            let event = if operation == "UPDATE" {
                format!("UPDATE OF {updates}")
            } else {
                operation.to_owned()
            };
            let row_key = if binary {
                "lower(group_id_hex)"
            } else {
                "group_id_hex"
            };
            let filter = match operation {
                "INSERT" => format!("{row_key} = {}", key("NEW")),
                "DELETE" => format!("{row_key} = {}", key("OLD")),
                _ => format!("{row_key} IN ({}, {})", key("OLD"), key("NEW")),
            };
            let changed = if operation == "UPDATE" {
                format!(
                    "WHEN {}",
                    updates
                        .split(", ")
                        .map(|column| format!("OLD.{column} IS NOT NEW.{column}"))
                        .collect::<Vec<_>>()
                        .join(" OR ")
                )
            } else {
                String::new()
            };
            let pins = match (table, operation) {
                ("chat_list_rows", "INSERT") => format!("{refresh_pins} WHERE {filter};"),
                ("chat_list_rows", "UPDATE") => format!(
                    "{refresh_pins} WHERE {filter} AND OLD.group_id_hex IS NOT NEW.group_id_hex;"
                ),
                _ => String::new(),
            };
            tx.execute_batch(&format!(
                "DROP TRIGGER chat_list_keys_{table}_{operation};
                CREATE TRIGGER chat_list_keys_{table}_{operation}
                AFTER {event} ON {table} {changed} BEGIN {refresh_cross} WHERE {filter}; {pins} END;"
            ))
            .storage()?;
        }
    }

    // Pure App -> App triggers on `app_group_reinit_continuity` (no `cgka_*` table
    // references so the cross-side trigger allow-list stays untouched).
    let left_app = "COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR COALESCE((SELECT reinit_dismissed FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), 0) != 0";
    let refresh_app_recomputed = format!(
        "UPDATE chat_list_rows SET
        list_scope = CASE WHEN {superseded} THEN 3 WHEN {left_app} THEN 2 WHEN {archived} != 0 THEN 1 ELSE 0 END,
        list_unread = CASE WHEN {superseded} THEN 0 ELSE ({pending} = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) END"
    );
    tx.execute_batch(&format!(
        "DROP TRIGGER chat_list_keys_app_group_reinit_continuity_UPDATE;
        CREATE TRIGGER chat_list_keys_app_group_reinit_continuity_UPDATE
        AFTER UPDATE OF predecessor_group_id_hex ON app_group_reinit_continuity
        WHEN OLD.predecessor_group_id_hex IS NOT NEW.predecessor_group_id_hex
        BEGIN
            {refresh_app_recomputed} WHERE group_id_hex = OLD.predecessor_group_id_hex;
            UPDATE chat_list_rows
            SET list_scope = 3, list_unread = 0
            WHERE group_id_hex = NEW.predecessor_group_id_hex;
        END;
        DROP TRIGGER chat_list_keys_app_group_reinit_continuity_DELETE;
        CREATE TRIGGER chat_list_keys_app_group_reinit_continuity_DELETE
        AFTER DELETE ON app_group_reinit_continuity
        BEGIN
            {refresh_app_recomputed} WHERE group_id_hex = OLD.predecessor_group_id_hex;
        END;"
    ))
    .storage()?;

    // Recompute `list_scope` for any existing unstitched `reinitialized` rows
    // that migration 0251 placed into `list_scope = 2`: keep dismissed ones in
    // `Left`, and restore awaiting/not-received ones to `Chats`/`Archived`.
    tx.execute_batch(&format!(
        "{refresh_cross}
         WHERE list_scope != 3
           AND EXISTS (
               SELECT 1 FROM account_groups
               WHERE group_id_hex = chat_list_rows.group_id_hex
                 AND reinitialized != 0
           );"
    ))
    .storage()?;

    // Remove premature kind-1210 `group_reinitialized` ledger rows synthesized
    // on Phase 1 settlement for predecessors that have not yet stitched to a
    // successor, so upgraded databases do not show contradictory "was upgraded"
    // dividers alongside the waiting notice. Stitching later re-synthesizes
    // the exact single divider once `G_old -> G_new` connects. The derived
    // `message_timeline` cache (`TableClass::Cache`) is cleaned separately by
    // the versioned `reinit_unstitched_divider_cleanup` pass in `app::caches`.
    let reinit_system_tags = format!(
        r#"[["{}","{}"]]"#,
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_TAG,
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED,
    );
    let system_kind = i64::try_from(cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)
        .unwrap_or(1210);
    tx.execute(
        "DELETE FROM app_events
         WHERE kind = ?1
           AND tags_json = ?2
           AND NOT EXISTS (
               SELECT 1 FROM app_group_reinit_continuity
               WHERE lower(predecessor_group_id_hex) = lower(app_events.group_id_hex)
           )",
        params![system_kind, &reinit_system_tags],
    )
    .storage()?;

    Ok(())
}

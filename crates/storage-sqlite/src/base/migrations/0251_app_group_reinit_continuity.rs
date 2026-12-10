//! Migration 0251: app-side `ReInit` continuity ledger (`app_group_reinit_continuity`)
//! and lineage-aware `chat_list_keys_*` triggers (`marmot-protocol/mdk#3976`).
//!
//! Creates:
//! - `app_group_reinit_continuity` (`Side::App`): canonical lowercase hex continuity
//!   edges stitched transactionally once `G_new` is projected into `marmot-app`.
//! - `app_group_reinit_detached` (`Side::App`): canonical lowercase hex tombstones
//!   for continuity predecessors wiped/detached locally so sync checkpoints do not
//!   re-stitch them from the durable `cgka_group_reinit_lineage` anti-rollback guard.
//! - `idx_account_groups_reinitialized`: partial index on `account_groups(group_id_hex)`
//!   where `reinitialized != 0`.
//! - Updated `chat_list_keys_*` cross triggers + pure App triggers on
//!   `app_group_reinit_continuity` so reinitialized predecessors without a stitched
//!   successor move to `list_scope = 2` (and superseded predecessors move to
//!   `list_scope = 3` with `list_unread = 0`).

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        r#"
CREATE TABLE app_group_reinit_continuity (
    predecessor_group_id_hex TEXT PRIMARY KEY NOT NULL
        CHECK (length(predecessor_group_id_hex) > 0 AND predecessor_group_id_hex = lower(predecessor_group_id_hex)),
    successor_group_id_hex TEXT NOT NULL UNIQUE
        CHECK (length(successor_group_id_hex) > 0 AND successor_group_id_hex = lower(successor_group_id_hex)),
    old_group_epoch INTEGER NOT NULL CHECK (old_group_epoch >= 0),
    new_ciphersuite INTEGER NOT NULL CHECK (new_ciphersuite BETWEEN 0 AND 65535),
    stitched_at INTEGER NOT NULL CHECK (stitched_at >= 0),
    CHECK (predecessor_group_id_hex <> successor_group_id_hex)
);

CREATE TABLE app_group_reinit_detached (
    predecessor_group_id_hex TEXT PRIMARY KEY NOT NULL
        CHECK (length(predecessor_group_id_hex) > 0 AND predecessor_group_id_hex = lower(predecessor_group_id_hex))
);

CREATE INDEX idx_account_groups_reinitialized
    ON account_groups(group_id_hex)
    WHERE reinitialized != 0;
"#,
    )
    .storage()?;

    let superseded = "EXISTS(SELECT 1 FROM app_group_reinit_continuity WHERE predecessor_group_id_hex = chat_list_rows.group_id_hex)";
    let left_cross = "COALESCE((SELECT self_membership FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), self_membership) IN ('left', 'removed', 'device_removed')
        OR COALESCE((SELECT reinitialized FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), 0) != 0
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
            "group_id_hex, archived, pending_confirmation, self_membership, reinitialized",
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
        OR COALESCE((SELECT reinitialized FROM account_groups WHERE group_id_hex = chat_list_rows.group_id_hex), 0) != 0";
    let refresh_app_recomputed = format!(
        "UPDATE chat_list_rows SET
        list_scope = CASE WHEN {superseded} THEN 3 WHEN {left_app} THEN 2 WHEN {archived} != 0 THEN 1 ELSE 0 END,
        list_unread = CASE WHEN {superseded} THEN 0 ELSE ({pending} = 0 AND (unread_count > 0 OR manually_marked_unread != 0)) END"
    );
    tx.execute_batch(&format!(
        "CREATE TRIGGER chat_list_keys_app_group_reinit_continuity_INSERT
        AFTER INSERT ON app_group_reinit_continuity
        BEGIN
            UPDATE chat_list_rows
            SET list_scope = 3, list_unread = 0
            WHERE group_id_hex = NEW.predecessor_group_id_hex;
        END;
        CREATE TRIGGER chat_list_keys_app_group_reinit_continuity_UPDATE
        AFTER UPDATE OF predecessor_group_id_hex ON app_group_reinit_continuity
        WHEN OLD.predecessor_group_id_hex IS NOT NEW.predecessor_group_id_hex
        BEGIN
            {refresh_app_recomputed} WHERE group_id_hex = OLD.predecessor_group_id_hex;
            UPDATE chat_list_rows
            SET list_scope = 3, list_unread = 0
            WHERE group_id_hex = NEW.predecessor_group_id_hex;
        END;
        CREATE TRIGGER chat_list_keys_app_group_reinit_continuity_DELETE
        AFTER DELETE ON app_group_reinit_continuity
        BEGIN
            {refresh_app_recomputed} WHERE group_id_hex = OLD.predecessor_group_id_hex;
        END;"
    ))
    .storage()?;

    // Backfill existing `chat_list_rows` whose `account_groups.reinitialized` was set
    // by migration 0250 before the updated trigger was installed.
    tx.execute_batch(
        "UPDATE chat_list_rows
         SET list_scope = 2
         WHERE list_scope NOT IN (2, 3)
           AND EXISTS (
               SELECT 1 FROM account_groups
               WHERE group_id_hex = chat_list_rows.group_id_hex
                 AND reinitialized != 0
           );",
    )
    .storage()?;

    Ok(())
}

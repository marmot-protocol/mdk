use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

/// Per-member last-writer-wins state (`group_member_state`). Each member writes
/// only its own `(key -> value)` slots through internal app-message kind 491;
/// `value IS NULL` is a tombstone so an older write cannot resurrect a cleared
/// slot. `updated_at` is the writer's stamp and orders writes to one slot;
/// `changed_at` is a per-(group, key) ordinal of when this device applied the
/// slot's current write, independent of any clock. One index on
/// `(group, key, changed_at)` serves both the next ordinal (tombstones
/// included) and the chat list's "most recently changed non-null value of a
/// key in a group", walked newest first, for the agent session title.
///
/// The only key is `session_title`, enforced by a CHECK on every table, so a
/// member leaves at most one slot per group. `group_member_state_writes`
/// keeps the source message of each recent write (the slot's best write plus
/// the newest few), so a write whose branch loses can be withdrawn and the
/// best survivor restored; `group_member_state_pending` holds this account's
/// own writes until their publication settles. All three go with the group,
/// and with the member.
///
/// A write can arrive in the same batch as the Welcome that adds this device,
/// before the group's `account_groups` row is checkpointed, so the table has no
/// foreign key to it. A trigger drops a group's slots with its row, and chat
/// list reads join `account_groups`, so slots of a group never stored stay
/// unread until the open-time sweep removes them.
pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS group_member_state (
            group_id_hex TEXT NOT NULL CHECK(length(group_id_hex) > 0),
            member_id_hex TEXT NOT NULL CHECK(length(member_id_hex) > 0),
            key TEXT NOT NULL CHECK(key = 'session_title'),
            value TEXT CHECK(value IS NULL OR length(CAST(value AS BLOB)) <= 1024),
            updated_at INTEGER NOT NULL CHECK(updated_at >= 0),
            changed_at INTEGER NOT NULL CHECK(changed_at >= 0),
            PRIMARY KEY (group_id_hex, member_id_hex, key)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS group_member_state_latest_idx
            ON group_member_state (group_id_hex, key, changed_at DESC, member_id_hex);
        CREATE TABLE IF NOT EXISTS group_member_state_writes (
            group_id_hex TEXT NOT NULL CHECK(length(group_id_hex) > 0),
            source_message_id_hex TEXT NOT NULL CHECK(length(source_message_id_hex) > 0),
            member_id_hex TEXT NOT NULL CHECK(length(member_id_hex) > 0),
            key TEXT NOT NULL CHECK(key = 'session_title'),
            value TEXT CHECK(value IS NULL OR length(CAST(value AS BLOB)) <= 1024),
            updated_at INTEGER NOT NULL CHECK(updated_at >= 0),
            changed_at INTEGER NOT NULL CHECK(changed_at >= 0),
            PRIMARY KEY (group_id_hex, source_message_id_hex)
        ) WITHOUT ROWID;
        CREATE UNIQUE INDEX IF NOT EXISTS group_member_state_writes_ordinal_idx
            ON group_member_state_writes (group_id_hex, key, changed_at DESC);
        CREATE INDEX IF NOT EXISTS group_member_state_writes_slot_idx
            ON group_member_state_writes (group_id_hex, member_id_hex, key, updated_at DESC);
        CREATE TABLE IF NOT EXISTS group_member_state_pending (
            group_id_hex TEXT NOT NULL CHECK(length(group_id_hex) > 0),
            app_event_id TEXT NOT NULL CHECK(length(app_event_id) > 0),
            member_id_hex TEXT NOT NULL CHECK(length(member_id_hex) > 0),
            key TEXT NOT NULL CHECK(key = 'session_title'),
            value TEXT CHECK(value IS NULL OR length(CAST(value AS BLOB)) <= 1024),
            updated_at INTEGER NOT NULL CHECK(updated_at >= 0),
            queued_at INTEGER NOT NULL CHECK(queued_at >= 0),
            PRIMARY KEY (group_id_hex, app_event_id)
        ) WITHOUT ROWID;
        CREATE TRIGGER IF NOT EXISTS group_member_state_group_deleted
            AFTER DELETE ON account_groups
        BEGIN
            DELETE FROM group_member_state WHERE group_id_hex = old.group_id_hex;
            DELETE FROM group_member_state_writes WHERE group_id_hex = old.group_id_hex;
            DELETE FROM group_member_state_pending WHERE group_id_hex = old.group_id_hex;
        END;",
    )
    .storage()?;
    Ok(())
}

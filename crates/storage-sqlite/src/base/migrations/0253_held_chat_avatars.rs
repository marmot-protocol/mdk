//! Migration 0253: MDK no longer fetches a held chat's avatars on its own.
//!
//! A chat is held while it is a pending invitation, after this account's
//! membership ended (declined, left or removed), or while its avatar is a
//! blocked peer's picture. Its sender chose those pictures, and fetching one
//! before the user asks shows that server this device's address and activity.
//! `SqliteAppStorage::maintain_chat_avatar` binds a held chat's source without
//! demand; a host request (`request_avatar_target`) still queues it. These
//! triggers move queued work when a chat starts or stops being held:
//!
//! - `avatar_chat_hold_released`: an accepted invitation or a rejoin queues the
//!   chat for the bootstrap pass, which demands its avatar as for any chat.
//! - `avatar_chat_hold_started`: a chat becoming held, or its membership ending
//!   (a decline records `left` before it clears the invitation), drops queued
//!   work for the chat's avatar and its registered identities. Bytes stay.
//! - `avatar_peer_blocked` / `avatar_peer_unblocked`: the same for chats whose
//!   avatar is a blocked or unblocked peer's; a block also drops queued work
//!   for every registered identity of that peer.
//!
//! A trigger's `INSERT OR IGNORE` takes the outer statement's conflict policy
//! (an upsert's `ABORT`), so the bootstrap inserts skip existing rows by query.
//!
//! The body also drops work already queued for held chats' avatars and their
//! registered identities, and for blocked members' identities, so chats that
//! existed before this migration stop fetching (or refreshing) too.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TRIGGER avatar_chat_hold_released
        AFTER UPDATE OF pending_confirmation, self_membership ON account_groups
        WHEN (OLD.pending_confirmation != 0
                OR OLD.self_membership IN ('left', 'removed', 'device_removed'))
            AND NEW.pending_confirmation = 0
            AND NEW.self_membership NOT IN ('left', 'removed', 'device_removed')
        BEGIN
            INSERT INTO avatar_acquisition_bootstrap(group_id_hex)
                SELECT r.group_id_hex FROM chat_list_rows r WHERE r.group_id_hex = NEW.group_id_hex
                    AND NOT EXISTS(SELECT 1 FROM avatar_acquisition_bootstrap b
                        WHERE b.group_id_hex = r.group_id_hex);
        END;
        CREATE TRIGGER avatar_chat_hold_started
        AFTER UPDATE OF pending_confirmation, self_membership ON account_groups
        WHEN (NEW.pending_confirmation != 0
                OR NEW.self_membership IN ('left', 'removed', 'device_removed'))
            AND (OLD.self_membership IS NOT NEW.self_membership
                OR (OLD.pending_confirmation = 0
                    AND OLD.self_membership NOT IN ('left', 'removed', 'device_removed')))
        BEGIN
            DELETE FROM avatar_acquisition WHERE token IN (
                SELECT a.token FROM avatar_assets a WHERE a.owner_key IN (
                    SELECT 'chat:' || lower(hex(r.presentation_row_epoch))
                        FROM chat_list_rows r WHERE r.group_id_hex = NEW.group_id_hex
                    UNION ALL
                    SELECT owner_key FROM avatar_identity_demand
                        WHERE group_id_hex = NEW.group_id_hex));
        END;
        CREATE TRIGGER avatar_peer_blocked AFTER INSERT ON user_blocks BEGIN
            DELETE FROM avatar_acquisition WHERE token IN (
                SELECT a.token FROM avatar_assets a WHERE a.owner_key IN (
                    SELECT 'chat:' || lower(hex(r.presentation_row_epoch))
                        FROM chat_presentation_dependencies d
                        JOIN chat_list_rows r ON r.group_id_hex = d.group_id_hex
                        WHERE d.member_id_hex = NEW.public_key AND (d.roles & 2) != 0
                    UNION ALL
                    SELECT owner_key FROM avatar_identity_demand
                        WHERE member_id_hex = NEW.public_key));
        END;
        CREATE TRIGGER avatar_peer_unblocked AFTER DELETE ON user_blocks BEGIN
            INSERT INTO avatar_acquisition_bootstrap(group_id_hex)
                SELECT DISTINCT d.group_id_hex FROM chat_presentation_dependencies d
                WHERE d.member_id_hex = OLD.public_key AND (d.roles & 2) != 0
                    AND NOT EXISTS(SELECT 1 FROM avatar_acquisition_bootstrap b
                        WHERE b.group_id_hex = d.group_id_hex);
        END;
        WITH held_avatar_chats AS (
            SELECT r.group_id_hex, 'chat:' || lower(hex(r.presentation_row_epoch)) AS owner_key
            FROM chat_list_rows r
            LEFT JOIN account_groups g ON g.group_id_hex = r.group_id_hex
            WHERE COALESCE(g.pending_confirmation, r.pending_confirmation) != 0
                OR COALESCE(g.self_membership, r.self_membership)
                    IN ('left', 'removed', 'device_removed')
                OR EXISTS(SELECT 1 FROM chat_presentation_dependencies d
                    JOIN user_blocks b ON b.public_key = d.member_id_hex
                    WHERE d.group_id_hex = r.group_id_hex AND (d.roles & 2) != 0))
        DELETE FROM avatar_acquisition WHERE token IN (
            SELECT a.token FROM avatar_assets a WHERE a.owner_key IN (
                SELECT owner_key FROM held_avatar_chats
                UNION ALL
                SELECT i.owner_key FROM avatar_identity_demand i
                    WHERE i.group_id_hex IN (SELECT group_id_hex FROM held_avatar_chats)
                        OR i.member_id_hex IN (SELECT public_key FROM user_blocks)));",
    )
    .storage()
}

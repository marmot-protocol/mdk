//! Migration 0275: profile pictures MDK refused under restricted fetch get one more try.
//!
//! Migration 0272 requeued earlier refusals, but a restricted fetch could
//! still reject the redirect from blossom.primal.net to r2a.primal.net
//! (mdk#5254). A restart alone leaves that source blocked under the same
//! policy.
//!
//! Give restricted-refusal URL pictures whose owning chat or identity is still
//! live one more attempt under the new redirect rule — including host-requested
//! pictures in still-pending invites (which are the main chat/identity rows
//! carrying `restricted_refusal = 1`). Evicted `identity:*` rows (absent from
//! `avatar_identity_demand`) and rows belonging to deleted, declined, left, or
//! removed chats (checked against `COALESCE(account_groups.self_membership,
//! chat_list_rows.self_membership)`) stay parked so the migration never revives
//! orphaned jobs. Claim still checks fetch policy and blocks, and a fresh
//! refusal blocks the source again.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "UPDATE avatar_acquisition SET state = 1, due = 0, failures = 0, restricted_refusal = 0
         WHERE state = 4
             AND restricted_refusal = 1
             AND CASE WHEN json_valid(CAST(descriptor AS TEXT))
                 THEN json_type(CAST(descriptor AS TEXT), '$.value.RemoteImage') = 'object'
                 ELSE 0 END
             AND EXISTS (
                 SELECT 1 FROM avatar_assets a
                 WHERE a.token = avatar_acquisition.token
                     AND (
                         (a.owner_key NOT LIKE 'identity:%' AND a.owner_key NOT LIKE 'chat:%')
                         OR (
                             a.owner_key LIKE 'identity:%'
                             AND EXISTS (
                                 SELECT 1 FROM avatar_identity_demand d
                                 JOIN chat_list_rows r ON r.group_id_hex = d.group_id_hex
                                 LEFT JOIN account_groups g ON g.group_id_hex = r.group_id_hex
                                 WHERE d.owner_key = a.owner_key
                                     AND COALESCE(g.self_membership, r.self_membership)
                                         NOT IN ('left', 'removed', 'device_removed')
                             )
                         )
                         OR (
                             a.owner_key LIKE 'chat:%'
                             AND EXISTS (
                                 SELECT 1 FROM chat_list_rows r
                                 LEFT JOIN account_groups g ON g.group_id_hex = r.group_id_hex
                                 WHERE 'chat:' || lower(hex(r.presentation_row_epoch)) = a.owner_key
                                     AND COALESCE(g.self_membership, r.self_membership)
                                         NOT IN ('left', 'removed', 'device_removed')
                             )
                         )
                     )
             );",
    )
    .storage()
}

//! Migration 0275: profile pictures MDK refused under restricted fetch get one more try.
//!
//! Migration 0272 requeued earlier refusals, but a restricted fetch could
//! still reject the redirect from blossom.primal.net to r2a.primal.net
//! (mdk#5254). A restart alone leaves that source blocked under the same
//! policy.
//!
//! Give restricted-refusal URL pictures whose owning chat/identity is still
//! live one more attempt under the new redirect rule. Evicted `identity:*`
//! rows (absent from `avatar_identity_demand`) and rows belonging to deleted,
//! pending, left, or removed chats stay parked so the migration never revives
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
                                 WHERE d.owner_key = a.owner_key
                                     AND r.pending_confirmation = 0
                                     AND r.self_membership NOT IN ('left', 'removed', 'device_removed')
                             )
                         )
                         OR (
                             a.owner_key LIKE 'chat:%'
                             AND EXISTS (
                                 SELECT 1 FROM chat_list_rows r
                                 WHERE 'chat:' || lower(hex(r.presentation_row_epoch)) = a.owner_key
                                     AND r.pending_confirmation = 0
                                     AND r.self_membership NOT IN ('left', 'removed', 'device_removed')
                             )
                         )
                     )
             );",
    )
    .storage()
}

//! Migration 0275: clear profile-picture refusals recorded under the old
//! restricted-fetch redirect rule so visible views can request them again.
//!
//! Migration 0272 requeued earlier refusals, but a restricted fetch could
//! still reject the redirect from `blossom.primal.net` to `r2a.primal.net`
//! (mdk#5254). A restart alone leaves that source blocked (`state = 4,
//! restricted_refusal = 1`).
//!
//! Deleting those `avatar_acquisition` rows (while leaving `avatar_assets`
//! intact) avoids unsolicited startup fetches for hidden, evicted, deleted,
//! or unviewed pending invites — honoring migration 0253 — and lets visible
//! pending invites and reopened ended chats cleanly re-insert `state = 1` work
//! via `request_avatar_assets` / `bind_avatar_demand` the next time the user
//! views them. Unrestricted refusals (`restricted_refusal = 0`), non-URL
//! avatars, and malformed descriptors stay untouched, and a fresh refusal
//! blocks the source again.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "DELETE FROM avatar_acquisition
         WHERE state = 4
             AND restricted_refusal = 1
             AND CASE WHEN json_valid(CAST(descriptor AS TEXT))
                 THEN json_type(CAST(descriptor AS TEXT), '$.value.RemoteImage') = 'object'
                 ELSE 0 END;",
    )
    .storage()
}

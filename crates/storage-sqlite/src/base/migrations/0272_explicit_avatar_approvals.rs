//! Migration 0272: durable explicit avatar approvals and accepted-chat member lookup indexes.
//!
//! - `approved_avatar_owners`: account-private allowlist of pubkeys whose remote
//!   avatars the user explicitly tapped to load once, so future views and profile
//!   updates for that person load automatically under `AllMembers` without
//!   tapping again. Cleared automatically if the account blocks that pubkey
//!   (`avatar_approved_owner_blocked`, which also clears `explicit_request` and
//!   `user_approved` on matching `avatar_acquisition` rows even if
//!   `avatar_identity_demand` was evicted).
//! - `avatar_acquisition.explicit_request`: one-shot bypass for a user-tapped
//!   avatar fetch, armed only when an immediate fetch is queued and consumed
//!   atomically when claimed by the worker (with settlement also clearing it as
//!   a safeguard), so retries, interrupted attempts, and later 24 h refreshes
//!   still obey `Restricted` / `Never` network rules and `TrustedOnly`.
//! - `avatar_acquisition.user_approved`: durable per-job approval retained after
//!   settlement so tapped group `avatar_url` avatars (which have no owner pubkey)
//!   keep refreshing under `AllMembers` when network rules permit.
//! - `avatar_acquisition.restricted_refusal`: marks a permanent (`state = 4`)
//!   failure that occurred under `restrict_redirects_to_trusted_origins = true`,
//!   so `sync_avatar_policy_holds` can requeue it once policy becomes
//!   unrestricted (chat accepted, peer followed, or explicitly tapped). Existing
//!   `state = 4` `RemoteImage` rows are requeued once on upgrade so previously
//!   redirect-refused accepted-chat avatars recover automatically.
//! - `cgka_committed_roster_members_member_idx` and
//!   `chat_presentation_members_member_idx`: O(log N) lookups to check whether a
//!   peer already belongs to an accepted chat (2-party or 3+ member group) when
//!   evaluating remote-avatar policy.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS approved_avatar_owners (
             public_key TEXT PRIMARY KEY NOT NULL CHECK (length(public_key) = 64),
             created_at INTEGER NOT NULL
         );
         ALTER TABLE avatar_acquisition
             ADD COLUMN explicit_request INTEGER NOT NULL DEFAULT 0 CHECK (explicit_request IN (0, 1));
         ALTER TABLE avatar_acquisition
             ADD COLUMN user_approved INTEGER NOT NULL DEFAULT 0 CHECK (user_approved IN (0, 1));
         ALTER TABLE avatar_acquisition
             ADD COLUMN restricted_refusal INTEGER NOT NULL DEFAULT 0 CHECK (restricted_refusal IN (0, 1));
         UPDATE avatar_acquisition
         SET state = 1, due = 0, failures = 0
         WHERE state = 4
           AND json_valid(CAST(descriptor AS TEXT))
           AND json_type(CAST(descriptor AS TEXT), '$.value.RemoteImage') = 'object';
         CREATE INDEX IF NOT EXISTS cgka_committed_roster_members_member_idx
             ON cgka_committed_roster_members(member_id, group_id);
         CREATE INDEX IF NOT EXISTS chat_presentation_members_member_idx
             ON chat_presentation_members(member_id_hex, group_id_hex);
         CREATE TRIGGER IF NOT EXISTS avatar_approved_owner_blocked
             AFTER INSERT ON user_blocks
         BEGIN
             DELETE FROM approved_avatar_owners WHERE public_key = NEW.public_key;
             UPDATE avatar_acquisition
             SET explicit_request = 0, user_approved = 0
             WHERE token IN (
                 SELECT a.token FROM avatar_assets a
                 WHERE a.owner_key GLOB ('identity:*:' || NEW.public_key)
                    OR a.owner_key IN (
                        SELECT 'chat:' || lower(hex(r.presentation_row_epoch))
                        FROM chat_presentation_dependencies d
                        JOIN chat_list_rows r ON r.group_id_hex = d.group_id_hex
                        WHERE d.member_id_hex = NEW.public_key AND (d.roles & 2) != 0
                    )
             );
         END;",
    )
    .storage()?;
    Ok(())
}

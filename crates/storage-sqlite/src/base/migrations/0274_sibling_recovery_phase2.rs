use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE sibling_recovery_episodes_next (
             group_id_hex TEXT PRIMARY KEY NOT NULL,
             request_id BLOB NOT NULL CHECK(length(request_id) = 32),
             trigger_kind TEXT NOT NULL CHECK(trigger_kind IN ('manual', 'unrecoverable', 'automatic')),
             phase TEXT NOT NULL CHECK(phase IN (
                 'probing', 'granted', 'awaiting_confirmation', 'healed',
                 'already_converged', 'requires_admin_resync', 'no_healthy_sibling',
                 'fallback_nip59', 'failed'
             )),
             started_at INTEGER NOT NULL,
             expires_at INTEGER NOT NULL,
             settle_deadline_ms INTEGER,
             local_epoch INTEGER NOT NULL,
             local_state_token BLOB NOT NULL CHECK(length(local_state_token) = 32),
             recent_own_messages_json TEXT NOT NULL DEFAULT '[]',
             recent_own_truncated INTEGER NOT NULL DEFAULT 0,
             unrecoverable INTEGER NOT NULL DEFAULT 0,
             attempts_used INTEGER NOT NULL DEFAULT 1,
             grant_coordinator_slot BLOB CHECK(grant_coordinator_slot IS NULL OR length(grant_coordinator_slot) = 32),
             grant_kp_ref BLOB,
             grant_expires_at INTEGER,
             grant_corroborated INTEGER NOT NULL DEFAULT 0,
             grant_allow_auto_install INTEGER NOT NULL DEFAULT 0,
             grant_confirmed_missing_json TEXT NOT NULL DEFAULT '[]',
             grant_delivery_unverified INTEGER NOT NULL DEFAULT 0,
             grant_sent INTEGER NOT NULL DEFAULT 0,
             grant_payload_json TEXT,
             pending_offer_welcome_id_hex TEXT,
             candidates_json TEXT NOT NULL DEFAULT '[]',
             seen_already_converged INTEGER NOT NULL DEFAULT 0,
             seen_requires_admin INTEGER NOT NULL DEFAULT 0,
             updated_at INTEGER NOT NULL
         );

         INSERT INTO sibling_recovery_episodes_next (
             group_id_hex, request_id, trigger_kind, phase, started_at, expires_at,
             settle_deadline_ms, local_epoch, local_state_token, recent_own_messages_json,
             recent_own_truncated, unrecoverable, attempts_used, grant_coordinator_slot,
             grant_kp_ref, grant_expires_at, grant_corroborated, grant_allow_auto_install,
             grant_confirmed_missing_json, grant_delivery_unverified, grant_sent,
             grant_payload_json, pending_offer_welcome_id_hex, candidates_json,
             seen_already_converged, seen_requires_admin, updated_at
         )
         SELECT
             group_id_hex, request_id, trigger_kind, phase, started_at, expires_at,
             settle_deadline_ms, local_epoch, local_state_token, recent_own_messages_json,
             recent_own_truncated, unrecoverable, attempts_used, grant_coordinator_slot,
             grant_kp_ref, grant_expires_at, grant_corroborated, grant_allow_auto_install,
             grant_confirmed_missing_json, grant_delivery_unverified, grant_sent,
             grant_payload_json, pending_offer_welcome_id_hex, candidates_json,
             seen_already_converged, seen_requires_admin, updated_at
         FROM sibling_recovery_episodes;

         DROP TABLE sibling_recovery_episodes;
         ALTER TABLE sibling_recovery_episodes_next RENAME TO sibling_recovery_episodes;

         CREATE TABLE sibling_recovery_auto_state (
             group_id_hex TEXT PRIMARY KEY NOT NULL,
             stalled_epoch INTEGER NOT NULL,
             local_state_token BLOB NOT NULL CHECK(length(local_state_token) = 32),
             attempts_used INTEGER NOT NULL DEFAULT 0,
             next_due_at INTEGER,
             parked_reason TEXT CHECK(parked_reason IS NULL OR parked_reason IN (
                 'exhausted', 'already_converged', 'requires_admin_resync'
             )),
             updated_at INTEGER NOT NULL
         );

         CREATE TABLE sibling_recovery_group_commits (
             group_id_hex TEXT NOT NULL,
             request_id BLOB NOT NULL CHECK(length(request_id) = 32),
             commit_started_at INTEGER NOT NULL,
             PRIMARY KEY (group_id_hex, request_id)
         );

         CREATE INDEX idx_sibling_recovery_group_commits_group_time
             ON sibling_recovery_group_commits (group_id_hex, commit_started_at);",
    )
    .storage()?;
    Ok(())
}

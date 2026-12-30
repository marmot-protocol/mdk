use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "CREATE TABLE sibling_recovery_episodes (
             group_id_hex TEXT PRIMARY KEY NOT NULL,
             request_id BLOB NOT NULL CHECK(length(request_id) = 32),
             trigger_kind TEXT NOT NULL CHECK(trigger_kind IN ('manual', 'unrecoverable')),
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

         CREATE TABLE sibling_recovery_coordinator_state (
             group_id_hex TEXT NOT NULL,
             requester_slot_hex TEXT NOT NULL,
             last_request_id BLOB CHECK(last_request_id IS NULL OR length(last_request_id) = 32),
             last_probe_epoch INTEGER NOT NULL DEFAULT 0,
             last_probe_authenticator_hash BLOB CHECK(last_probe_authenticator_hash IS NULL OR length(last_probe_authenticator_hash) = 32),
             last_probe_min_own_timestamp INTEGER,
             commit_started_at INTEGER,
             commit_id BLOB,
             delta_history_queued INTEGER NOT NULL DEFAULT 0,
             pending_grant_json TEXT,
             pending_grant_expires_at INTEGER,
             updated_at INTEGER NOT NULL,
             PRIMARY KEY (group_id_hex, requester_slot_hex)
         );

         CREATE TABLE sibling_recovery_welcomes_stashed (
             message_id_hex TEXT PRIMARY KEY NOT NULL,
             group_id_hex TEXT NOT NULL,
             request_id BLOB NOT NULL CHECK(length(request_id) = 32),
             sender_slot_hex TEXT NOT NULL,
             content_json TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             received_at INTEGER NOT NULL
         );

         CREATE INDEX idx_sibling_recovery_welcomes_stashed_received
             ON sibling_recovery_welcomes_stashed (received_at, message_id_hex);

         ALTER TABLE history_deliveries_owed ADD COLUMN from_epoch INTEGER;
         ALTER TABLE history_deliveries_owed ADD COLUMN from_timestamp INTEGER;",
    )
    .storage()?;
    Ok(())
}

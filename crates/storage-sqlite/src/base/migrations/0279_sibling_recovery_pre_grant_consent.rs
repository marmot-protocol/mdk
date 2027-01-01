//! Migration 0279: extend `sibling_recovery_episodes` with `marmot#574`
//! pre-grant consent phases (`awaiting_grant_confirmation`, `cancelled`),
//! durable probe-time baseline fields (`probe_baseline_intact`,
//! `probe_own_send_count`, `probe_has_local_changes`), and pending pre-grant
//! candidate storage (`pending_grant_candidate_json`).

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
                 'probing', 'awaiting_grant_confirmation', 'granted',
                 'awaiting_confirmation', 'healed', 'already_converged',
                 'requires_admin_resync', 'no_healthy_sibling', 'fallback_nip59',
                 'cancelled', 'failed'
             )),
             started_at INTEGER NOT NULL,
             expires_at INTEGER NOT NULL,
             settle_deadline_ms INTEGER,
             local_epoch INTEGER NOT NULL,
             local_state_token BLOB NOT NULL CHECK(length(local_state_token) = 32),
             old_device_key_hash BLOB NOT NULL CHECK(length(old_device_key_hash) = 32),
             probe_sent_own_message_ids_json TEXT NOT NULL DEFAULT '[]',
             probe_baseline_intact INTEGER NOT NULL DEFAULT 1,
             probe_own_send_count INTEGER NOT NULL DEFAULT 0,
             probe_has_local_changes INTEGER NOT NULL DEFAULT 0,
             unrecoverable INTEGER NOT NULL DEFAULT 0,
             attempts_used INTEGER NOT NULL DEFAULT 1,
             pending_grant_candidate_json TEXT,
             grant_coordinator_slot BLOB CHECK(grant_coordinator_slot IS NULL OR length(grant_coordinator_slot) = 32),
             grant_coordinator_key_hash BLOB CHECK(grant_coordinator_key_hash IS NULL OR length(grant_coordinator_key_hash) = 32),
             grant_kp_ref BLOB,
             grant_expires_at INTEGER,
             grant_corroborated INTEGER NOT NULL DEFAULT 0,
             grant_allow_auto_install INTEGER NOT NULL DEFAULT 0,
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
             settle_deadline_ms, local_epoch, local_state_token, old_device_key_hash,
             probe_sent_own_message_ids_json, unrecoverable, attempts_used,
             grant_coordinator_slot, grant_coordinator_key_hash, grant_kp_ref,
             grant_expires_at, grant_corroborated, grant_allow_auto_install,
             grant_delivery_unverified, grant_sent, grant_payload_json,
             pending_offer_welcome_id_hex, candidates_json, seen_already_converged,
             seen_requires_admin, updated_at
         )
         SELECT
             group_id_hex, request_id, trigger_kind, phase, started_at, expires_at,
             settle_deadline_ms, local_epoch, local_state_token, old_device_key_hash,
             probe_sent_own_message_ids_json, unrecoverable, attempts_used,
             grant_coordinator_slot, grant_coordinator_key_hash, grant_kp_ref,
             grant_expires_at, grant_corroborated, grant_allow_auto_install,
             grant_delivery_unverified, grant_sent, grant_payload_json,
             pending_offer_welcome_id_hex, candidates_json, seen_already_converged,
             seen_requires_admin, updated_at
         FROM sibling_recovery_episodes;

         DROP TABLE sibling_recovery_episodes;
         ALTER TABLE sibling_recovery_episodes_next RENAME TO sibling_recovery_episodes;",
    )
    .storage()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, params};

    #[test]
    fn migration_0279_preserves_existing_episodes_and_adds_pre_grant_consent_columns() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::base::migrations::run_through(&mut conn, 278).unwrap();

        let group_hex = "ab".repeat(16);
        let req_id = [0x11u8; 32];
        let token = [0x22u8; 32];
        let key_hash = [0x33u8; 32];
        conn.execute(
            "INSERT INTO sibling_recovery_episodes (
                 group_id_hex, request_id, trigger_kind, phase, started_at, expires_at,
                 local_epoch, local_state_token, old_device_key_hash, updated_at
             ) VALUES (?1, ?2, 'manual', 'granted', 1000, 1600, 5, ?3, ?4, 1001)",
            params![
                &group_hex,
                req_id.as_slice(),
                token.as_slice(),
                key_hash.as_slice(),
            ],
        )
        .unwrap();

        crate::base::migrations::run_through(&mut conn, 279).unwrap();

        let (phase, intact, own_count, local_changes, pending_json): (
            String,
            i64,
            i64,
            i64,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT phase, probe_baseline_intact, probe_own_send_count,
                        probe_has_local_changes, pending_grant_candidate_json
                 FROM sibling_recovery_episodes WHERE group_id_hex = ?1",
                params![&group_hex],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(phase, "granted");
        assert_eq!(intact, 1);
        assert_eq!(own_count, 0);
        assert_eq!(local_changes, 0);
        assert_eq!(pending_json, None);

        for new_phase in ["awaiting_grant_confirmation", "cancelled"] {
            conn.execute(
                "UPDATE sibling_recovery_episodes SET phase = ?1 WHERE group_id_hex = ?2",
                params![new_phase, &group_hex],
            )
            .unwrap();
        }
    }
}

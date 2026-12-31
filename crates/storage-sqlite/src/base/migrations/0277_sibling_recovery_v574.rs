//! Migration 0277: cut sibling recovery persistence over to `marmot#574` v1.
//!
//! Clears incompatible pre-`#574` in-flight rows from
//! `sibling_recovery_episodes`, `sibling_recovery_coordinator_state`, and
//! `sibling_recovery_welcomes_stashed`, clears pre-`#574` `active_request_id`
//! (and reschedules unparked rows) in `sibling_recovery_auto_state` while
//! preserving durable parked decline/exhausted rows and `attempts_used`, and
//! replaces the removed 64-ID wire-diff / history-floor columns with the
//! `#574` probe/offer/grant tracking columns, while preserving chat history
//! (`app_events`, `message_timeline`, including any existing
//! `sibling_recovery_fork_undelivered` markers),
//! `cgka_group_other_account_activity`, `cgka_group_local_mutations`,
//! `history_deliveries_owed`, and `sibling_recovery_group_commits`.

use crate::SqliteResultExt;
use cgka_traits::storage::StorageResult;
use rusqlite::Transaction;

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_batch(
        "DROP TABLE sibling_recovery_episodes;
         CREATE TABLE sibling_recovery_episodes (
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
             old_device_key_hash BLOB NOT NULL CHECK(length(old_device_key_hash) = 32),
             probe_sent_own_message_ids_json TEXT NOT NULL DEFAULT '[]',
             unrecoverable INTEGER NOT NULL DEFAULT 0,
             attempts_used INTEGER NOT NULL DEFAULT 1,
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

         DROP TABLE sibling_recovery_coordinator_state;
         CREATE TABLE sibling_recovery_coordinator_state (
             group_id_hex TEXT NOT NULL,
             requester_slot_hex TEXT NOT NULL,
             last_request_id BLOB CHECK(last_request_id IS NULL OR length(last_request_id) = 32),
             last_probe_epoch INTEGER,
             last_probe_authenticator_hash BLOB CHECK(last_probe_authenticator_hash IS NULL OR length(last_probe_authenticator_hash) = 32),
             last_probe_expires_at INTEGER,
             last_probe_old_device_key_hash BLOB CHECK(last_probe_old_device_key_hash IS NULL OR length(last_probe_old_device_key_hash) = 32),
             last_offer_expires_at INTEGER,
             last_offer_coordinator_key_hash BLOB CHECK(last_offer_coordinator_key_hash IS NULL OR length(last_offer_coordinator_key_hash) = 32),
             last_offer_already_converged INTEGER NOT NULL DEFAULT 0,
             last_offer_corroborated INTEGER NOT NULL DEFAULT 0,
             last_offer_staged INTEGER NOT NULL DEFAULT 0,
             last_offer_refused INTEGER NOT NULL DEFAULT 0,
             commit_started_at INTEGER,
             commit_id BLOB,
             commit_rate_cap_reservation_id BLOB CHECK(commit_rate_cap_reservation_id IS NULL OR length(commit_rate_cap_reservation_id) = 32),
             delta_history_queued INTEGER NOT NULL DEFAULT 0,
             pending_grant_json TEXT,
             pending_grant_expires_at INTEGER,
             active_offers_json TEXT NOT NULL DEFAULT '[]',
             updated_at INTEGER NOT NULL,
             PRIMARY KEY (group_id_hex, requester_slot_hex)
         );

         DELETE FROM sibling_recovery_welcomes_stashed;
         UPDATE sibling_recovery_auto_state
            SET active_request_id = NULL,
                next_due_at = CASE WHEN parked_reason IS NULL THEN NULL ELSE next_due_at END;",
    )
    .storage()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, params};

    #[test]
    fn migration_0277_clears_incompatible_in_flight_rows_and_preserves_history_and_markers() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::base::migrations::run_through(&mut conn, 276).unwrap();

        let group_hex = "ab".repeat(16);
        let group_bytes = hex::decode(&group_hex).unwrap();
        let slot_hex = "cd".repeat(32);
        let req_id = [0x11u8; 32];
        let token = [0x22u8; 32];

        // Seed pre-#574 in-flight rows across all 4 sibling-recovery tables.
        conn.execute(
            "INSERT INTO sibling_recovery_episodes (
                 group_id_hex, request_id, trigger_kind, phase, started_at, expires_at,
                 local_epoch, local_state_token, updated_at
             ) VALUES (?1, ?2, 'manual', 'probing', 1000, 1020, 5, ?3, 1001)",
            params![&group_hex, req_id.as_slice(), token.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sibling_recovery_coordinator_state (
                 group_id_hex, requester_slot_hex, last_request_id, last_probe_epoch,
                 last_probe_authenticator_hash, pending_grant_json, updated_at
             ) VALUES (?1, ?2, ?3, 5, ?4, '{\"type\":\"grant\"}', 1002)",
            params![&group_hex, &slot_hex, req_id.as_slice(), token.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sibling_recovery_welcomes_stashed (
                 message_id_hex, group_id_hex, request_id, sender_slot_hex,
                 content_json, created_at, received_at
             ) VALUES (?1, ?2, ?3, ?4, '{\"type\":\"recovery_welcome\"}', 1003, 1004)",
            params!["ee".repeat(32), &group_hex, req_id.as_slice(), &slot_hex],
        )
        .unwrap();
        let declined_group_hex = "de".repeat(16);
        let declined_token = [0x33u8; 32];
        conn.execute(
            "INSERT INTO sibling_recovery_auto_state (
                 group_id_hex, stalled_epoch, local_state_token, attempts_used,
                 next_due_at, active_request_id, parked_reason, updated_at
             ) VALUES (?1, 5, ?2, 1, 2000, ?3, NULL, 1005)",
            params![&group_hex, token.as_slice(), req_id.as_slice()],
        )
        .unwrap();
        // Seed a durably parked user-decline row (`parked_reason = 'exhausted'`).
        conn.execute(
            "INSERT INTO sibling_recovery_auto_state (
                 group_id_hex, stalled_epoch, local_state_token, attempts_used,
                 next_due_at, active_request_id, parked_reason, updated_at
             ) VALUES (?1, 7, ?2, 3, NULL, NULL, 'exhausted', 1006)",
            params![&declined_group_hex, declined_token.as_slice()],
        )
        .unwrap();

        // Seed preserved tables: chat messages (including sibling_recovery_fork_undelivered),
        // other-account activity, local mutations, and history_deliveries_owed.
        conn.execute(
            "INSERT INTO app_events (
                 group_id_hex, message_id_hex, kind, sender, plaintext, tags_json,
                 received_at, direction, recorded_at, invalidated, invalidation_reason,
                 source_epoch, source_message_id_hex
             ) VALUES (?1, ?2, 9, ?3, 'fork msg', '[]', 900, 'sent', 901, 1, ?4, 4, ?5)",
            params![
                &group_hex,
                "12".repeat(32),
                "34".repeat(32),
                crate::SIBLING_RECOVERY_FORK_UNDELIVERED_REASON,
                "56".repeat(32),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_groups (id, epoch, record) VALUES (?1, 8, ?2)",
            params![group_bytes.as_slice(), b"dummy".as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_group_other_account_activity (group_id, activity_epoch) VALUES (?1, 8)",
            params![group_bytes.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cgka_group_local_mutations (group_id, authored_group_mutation) VALUES (?1, 0)",
            params![group_bytes.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO history_deliveries_owed (group_id_hex, receiver_slot_hex, owed_at, from_epoch, from_timestamp)
             VALUES (?1, ?2, 1000, 4, 0)",
            params![&group_hex, &slot_hex],
        )
        .unwrap();

        // Run migration 0277.
        crate::base::migrations::run_through(&mut conn, 277).unwrap();

        // The 3 incompatible in-flight wire tables are empty.
        for table in [
            "sibling_recovery_episodes",
            "sibling_recovery_coordinator_state",
            "sibling_recovery_welcomes_stashed",
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "expected {table} to be cleared by migration 0277");
        }

        // `sibling_recovery_auto_state` preserves durable user-decline / parked
        // rows and `attempts_used` while clearing pre-#574 `active_request_id`
        // and rescheduling unparked rows (`next_due_at = NULL`).
        let (active_attempts, active_next_due, active_req, active_parked): (
            i64,
            Option<i64>,
            Option<Vec<u8>>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT attempts_used, next_due_at, active_request_id, parked_reason
                 FROM sibling_recovery_auto_state WHERE group_id_hex = ?1",
                params![&group_hex],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(active_attempts, 1);
        assert_eq!(active_next_due, None);
        assert_eq!(active_req, None);
        assert_eq!(active_parked, None);

        let (declined_attempts, declined_req, declined_parked): (
            i64,
            Option<Vec<u8>>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT attempts_used, active_request_id, parked_reason
                 FROM sibling_recovery_auto_state WHERE group_id_hex = ?1",
                params![&declined_group_hex],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(declined_attempts, 3);
        assert_eq!(declined_req, None);
        assert_eq!(declined_parked.as_deref(), Some("exhausted"));

        // Chat history & fork-undelivered marker, activity, mutations, and owed history survive intact.
        let reason: String = conn
            .query_row(
                "SELECT invalidation_reason FROM app_events WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![&group_hex, "12".repeat(32)],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reason, crate::SIBLING_RECOVERY_FORK_UNDELIVERED_REASON);

        let max_epoch: i64 = conn
            .query_row(
                "SELECT activity_epoch FROM cgka_group_other_account_activity WHERE group_id = ?1",
                params![group_bytes.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(max_epoch, 8);

        let authored: i64 = conn
            .query_row(
                "SELECT authored_group_mutation FROM cgka_group_local_mutations WHERE group_id = ?1",
                params![group_bytes.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(authored, 0);

        let owed_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM history_deliveries_owed WHERE group_id_hex = ?1",
                params![&group_hex],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(owed_count, 1);

        // Verify new #574 columns accept inserts (including nullable last_probe_epoch).
        conn.execute(
            "INSERT INTO sibling_recovery_episodes (
                 group_id_hex, request_id, trigger_kind, phase, started_at, expires_at,
                 local_epoch, local_state_token, old_device_key_hash, updated_at
             ) VALUES (?1, ?2, 'manual', 'probing', 2000, 2020, 6, ?3, ?4, 2001)",
            params![
                &group_hex,
                req_id.as_slice(),
                token.as_slice(),
                [0x99u8; 32].as_slice(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sibling_recovery_coordinator_state (
                 group_id_hex, requester_slot_hex, last_request_id, last_probe_epoch,
                 last_probe_authenticator_hash, last_probe_expires_at, last_probe_old_device_key_hash,
                 last_offer_expires_at, last_offer_coordinator_key_hash, updated_at
             ) VALUES (?1, ?2, ?3, NULL, NULL, 2020, ?4, 2020, ?5, 2001)",
            params![
                &group_hex,
                &slot_hex,
                req_id.as_slice(),
                [0x99u8; 32].as_slice(),
                [0x88u8; 32].as_slice(),
            ],
        )
        .unwrap();
    }
}

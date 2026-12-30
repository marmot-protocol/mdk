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

         ALTER TABLE sibling_recovery_coordinator_state
             ADD COLUMN commit_rate_cap_reservation_id BLOB
             CHECK(commit_rate_cap_reservation_id IS NULL OR length(commit_rate_cap_reservation_id) = 32);

         CREATE TABLE sibling_recovery_auto_state (
             group_id_hex TEXT PRIMARY KEY NOT NULL,
             stalled_epoch INTEGER NOT NULL,
             local_state_token BLOB NOT NULL CHECK(length(local_state_token) = 32),
             gap_revision INTEGER NOT NULL DEFAULT 0,
             attempts_used INTEGER NOT NULL DEFAULT 0,
             next_due_at INTEGER,
             active_request_id BLOB CHECK(active_request_id IS NULL OR length(active_request_id) = 32),
             parked_reason TEXT CHECK(parked_reason IS NULL OR parked_reason IN (
                 'exhausted', 'already_converged', 'requires_admin_resync'
             )),
             updated_at INTEGER NOT NULL
         );

         CREATE TABLE sibling_recovery_group_commits (
             group_id_hex TEXT NOT NULL,
             reservation_id BLOB NOT NULL CHECK(length(reservation_id) = 32),
             commit_started_at INTEGER NOT NULL,
             PRIMARY KEY (group_id_hex, reservation_id)
         );

         CREATE INDEX idx_sibling_recovery_group_commits_group_time
             ON sibling_recovery_group_commits (group_id_hex, commit_started_at);",
    )
    .storage()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, params};

    #[test]
    fn migration_0274_preserves_all_27_episode_columns_and_allows_automatic_trigger() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::base::migrations::run_through(&mut conn, 273).unwrap();

        let group_hex = "ab".repeat(16);
        let req_id = [0x11u8; 32];
        let token = [0x22u8; 32];
        let coord_slot = [0x33u8; 32];
        let kp_ref = vec![0x44u8; 24];
        conn.execute(
            "INSERT INTO sibling_recovery_episodes (
                 group_id_hex, request_id, trigger_kind, phase, started_at, expires_at,
                 settle_deadline_ms, local_epoch, local_state_token, recent_own_messages_json,
                 recent_own_truncated, unrecoverable, attempts_used, grant_coordinator_slot,
                 grant_kp_ref, grant_expires_at, grant_corroborated, grant_allow_auto_install,
                 grant_confirmed_missing_json, grant_delivery_unverified, grant_sent,
                 grant_payload_json, pending_offer_welcome_id_hex, candidates_json,
                 seen_already_converged, seen_requires_admin, updated_at
             ) VALUES (
                 ?1, ?2, 'manual', 'awaiting_confirmation', 1001, 1021,
                 1005000, 7, ?3, '[{\"m\":1}]',
                 1, 0, 2, ?4,
                 ?5, 1601, 1, 0,
                 '[\"deadbeef\"]', 1, 1,
                 '{\"grant\":true}', 'cafe01', '[{\"c\":2}]',
                 1, 1, 1099
             )",
            params![
                &group_hex,
                req_id.as_slice(),
                token.as_slice(),
                coord_slot.as_slice(),
                kp_ref.as_slice(),
            ],
        )
        .unwrap();

        crate::base::migrations::run_through(&mut conn, 274).unwrap();

        conn.query_row(
            "SELECT group_id_hex, request_id, trigger_kind, phase, started_at, expires_at,
                    settle_deadline_ms, local_epoch, local_state_token, recent_own_messages_json,
                    recent_own_truncated, unrecoverable, attempts_used, grant_coordinator_slot,
                    grant_kp_ref, grant_expires_at, grant_corroborated, grant_allow_auto_install,
                    grant_confirmed_missing_json, grant_delivery_unverified, grant_sent,
                    grant_payload_json, pending_offer_welcome_id_hex, candidates_json,
                    seen_already_converged, seen_requires_admin, updated_at
             FROM sibling_recovery_episodes WHERE group_id_hex = ?1",
            [&group_hex],
            |row| {
                assert_eq!(row.get::<_, String>(0)?, group_hex);
                assert_eq!(row.get::<_, Vec<u8>>(1)?, req_id.as_slice());
                assert_eq!(row.get::<_, String>(2)?, "manual");
                assert_eq!(row.get::<_, String>(3)?, "awaiting_confirmation");
                assert_eq!(row.get::<_, i64>(4)?, 1001);
                assert_eq!(row.get::<_, i64>(5)?, 1021);
                assert_eq!(row.get::<_, Option<i64>>(6)?, Some(1005000));
                assert_eq!(row.get::<_, i64>(7)?, 7);
                assert_eq!(row.get::<_, Vec<u8>>(8)?, token.as_slice());
                assert_eq!(row.get::<_, String>(9)?, "[{\"m\":1}]");
                assert_eq!(row.get::<_, i64>(10)?, 1);
                assert_eq!(row.get::<_, i64>(11)?, 0);
                assert_eq!(row.get::<_, i64>(12)?, 2);
                assert_eq!(
                    row.get::<_, Option<Vec<u8>>>(13)?.as_deref(),
                    Some(coord_slot.as_slice())
                );
                assert_eq!(
                    row.get::<_, Option<Vec<u8>>>(14)?.as_deref(),
                    Some(kp_ref.as_slice())
                );
                assert_eq!(row.get::<_, Option<i64>>(15)?, Some(1601));
                assert_eq!(row.get::<_, i64>(16)?, 1);
                assert_eq!(row.get::<_, i64>(17)?, 0);
                assert_eq!(row.get::<_, String>(18)?, "[\"deadbeef\"]");
                assert_eq!(row.get::<_, i64>(19)?, 1);
                assert_eq!(row.get::<_, i64>(20)?, 1);
                assert_eq!(
                    row.get::<_, Option<String>>(21)?.as_deref(),
                    Some("{\"grant\":true}")
                );
                assert_eq!(row.get::<_, Option<String>>(22)?.as_deref(), Some("cafe01"));
                assert_eq!(row.get::<_, String>(23)?, "[{\"c\":2}]");
                assert_eq!(row.get::<_, i64>(24)?, 1);
                assert_eq!(row.get::<_, i64>(25)?, 1);
                assert_eq!(row.get::<_, i64>(26)?, 1099);
                Ok(())
            },
        )
        .unwrap();

        // Verify the widened CHECK constraint accepts `'automatic'`.
        conn.execute(
            "UPDATE sibling_recovery_episodes SET trigger_kind = 'automatic' WHERE group_id_hex = ?1",
            [&group_hex],
        )
        .unwrap();
    }
}

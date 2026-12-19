//! Migration 0261: replace unsalted local push registration fingerprints with
//! account-salted fingerprints and queue a re-share for every active joined
//! group so peers replace legacy unsalted wire `token_fingerprint` records with
//! `(group_id, member_id)`-salted fingerprints.
use crate::SqliteResultExt;
use cgka_traits::push_notifications::local_push_token_fingerprint_v1_str;
use cgka_traits::storage::StorageResult;
use rusqlite::{Transaction, params};

pub(crate) fn apply(tx: &Transaction<'_>) -> StorageResult<()> {
    let rows: Vec<(String, String, i64, String, Vec<u8>)> = {
        let mut stmt = tx
            .prepare(
                "SELECT account_label, account_id_hex, platform, token_fingerprint, token_bytes
                 FROM push_registration",
            )
            .storage()?;
        stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?
    };

    for (account_label, account_id_hex, platform, old_fp, token_bytes) in rows {
        let Ok(member_bytes) = hex::decode(&account_id_hex) else {
            continue;
        };
        let Ok(member_id) = <[u8; 32]>::try_from(member_bytes) else {
            continue;
        };
        let Ok(platform_byte) = u8::try_from(platform) else {
            continue;
        };
        let Ok(new_fp) =
            local_push_token_fingerprint_v1_str(&member_id, platform_byte, &token_bytes)
        else {
            continue;
        };
        if new_fp != old_fp {
            tx.execute(
                "UPDATE push_registration
                 SET token_fingerprint = ?1
                 WHERE account_label = ?2",
                params![&new_fp, &account_label],
            )
            .storage()?;
            tx.execute(
                "UPDATE pending_push_registration_shares
                 SET token_fingerprint = ?1
                 WHERE token_fingerprint = ?2",
                params![&new_fp, &old_fp],
            )
            .storage()?;
        }
    }

    tx.execute_batch(
        "INSERT INTO pending_push_registration_shares (
            group_id_hex, token_fingerprint, registration_updated_at_ms,
            queued_at_ms, last_attempted_at_ms
         )
         SELECT account_groups.group_id_hex, current_registration.token_fingerprint,
                current_registration.updated_at_ms, current_registration.updated_at_ms, NULL
         FROM account_groups
         CROSS JOIN (
            SELECT push_registration.token_fingerprint, push_registration.updated_at_ms
            FROM push_registration
            JOIN notification_settings
              ON notification_settings.account_label = push_registration.account_label
            WHERE notification_settings.native_push_enabled = 1
            ORDER BY push_registration.updated_at_ms DESC, push_registration.account_label DESC
            LIMIT 1
         ) AS current_registration
         WHERE account_groups.self_membership = 'member'
           AND account_groups.reinitialized = 0
         ON CONFLICT(group_id_hex) DO UPDATE SET
            token_fingerprint = excluded.token_fingerprint,
            registration_updated_at_ms = excluded.registration_updated_at_ms,
            queued_at_ms = excluded.queued_at_ms,
            last_attempted_at_ms = NULL;
         UPDATE push_registration
         SET last_shared_at_ms = NULL
         WHERE EXISTS (
            SELECT 1 FROM notification_settings
            WHERE notification_settings.account_label = push_registration.account_label
              AND notification_settings.native_push_enabled = 1
         )
         AND EXISTS (
            SELECT 1 FROM pending_push_registration_shares
            WHERE pending_push_registration_shares.token_fingerprint =
                    push_registration.token_fingerprint
              AND pending_push_registration_shares.registration_updated_at_ms =
                    push_registration.updated_at_ms
         );",
    )
    .storage()
}

#[cfg(test)]
mod tests {
    use crate::base::migrations::run_through;
    use cgka_traits::push_notifications::{
        PUSH_PLATFORM_FCM_BYTE, local_push_token_fingerprint_v1_str,
    };
    use rusqlite::Connection;

    fn before_migration(native_push_enabled: bool) -> (Connection, [u8; 32], Vec<u8>) {
        let mut conn = Connection::open_in_memory().unwrap();
        run_through(&mut conn, 260).unwrap();
        let member_id = [0xaa_u8; 32];
        let member_id_hex = hex::encode(member_id);
        let token_bytes = b"legacy-fcm-token".to_vec();
        conn.execute_batch(&format!(
            "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, reinitialized, updated_at)
             VALUES ('11111111111111111111111111111111', '', 'member', 0, 0),
                    ('22222222222222222222222222222222', '', 'member', 1, 0),
                    ('33333333333333333333333333333333', '', 'left', 0, 0);
             INSERT INTO push_registration(
                account_label, account_id_hex, platform, token_fingerprint, token_bytes,
                server_pubkey_hex, created_at_ms, updated_at_ms, last_shared_at_ms
             ) VALUES (
                'alice', '{member_id_hex}', 2, 'sha256:000000000000000000000000',
                X'{}', '{}', 10, 11, 12
             );
             INSERT INTO notification_settings(
                account_label, account_id_hex, native_push_enabled, updated_at_ms
             ) VALUES ('alice', '{member_id_hex}', {}, 0);",
            hex::encode(&token_bytes),
            "bb".repeat(32),
            i64::from(native_push_enabled),
        ))
        .unwrap();
        (conn, member_id, token_bytes)
    }

    #[test]
    fn rewrites_local_fingerprint_and_queues_active_non_reinitialized_groups() {
        let (mut conn, member_id, token_bytes) = before_migration(true);
        run_through(&mut conn, 261).unwrap();

        let expected_fp =
            local_push_token_fingerprint_v1_str(&member_id, PUSH_PLATFORM_FCM_BYTE, &token_bytes)
                .unwrap();
        let (stored_fp, last_shared): (String, Option<i64>) = conn
            .query_row(
                "SELECT token_fingerprint, last_shared_at_ms FROM push_registration WHERE account_label = 'alice'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(stored_fp, expected_fp);
        assert_eq!(last_shared, None);

        let pending: Vec<(String, String, i64)> = conn
            .prepare(
                "SELECT group_id_hex, token_fingerprint, registration_updated_at_ms
                 FROM pending_push_registration_shares ORDER BY group_id_hex",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            pending,
            vec![(
                "11111111111111111111111111111111".to_owned(),
                expected_fp,
                11,
            )]
        );
    }

    #[test]
    fn rewrites_local_fingerprint_without_queueing_when_native_push_disabled() {
        let (mut conn, member_id, token_bytes) = before_migration(false);
        run_through(&mut conn, 261).unwrap();

        let expected_fp =
            local_push_token_fingerprint_v1_str(&member_id, PUSH_PLATFORM_FCM_BYTE, &token_bytes)
                .unwrap();
        let (stored_fp, last_shared): (String, Option<i64>) = conn
            .query_row(
                "SELECT token_fingerprint, last_shared_at_ms FROM push_registration WHERE account_label = 'alice'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(stored_fp, expected_fp);
        assert_eq!(last_shared, Some(12));

        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pending_push_registration_shares",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }
}

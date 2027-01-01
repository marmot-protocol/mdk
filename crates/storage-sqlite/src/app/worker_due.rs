//! Reads that tell the account worker whether its device-pairing, push and
//! history jobs have work, and when, so they run on their own deadlines
//! instead of on every maintenance tick (mdk#2923 step B). Each reads only.
use crate::base::connection::CachedSql;
use crate::{SqliteAppStorage, SqliteResultExt, u64_to_i64};
use cgka_traits::storage::StorageResult;

impl SqliteAppStorage {
    fn worker_scalar<T: rusqlite::types::FromSql>(&self, sql: &str) -> StorageResult<T> {
        self.lock()?
            .query_row_cached(sql, [], |row| row.get(0))
            .storage()
    }

    /// Whether stored device-pairing state still has work for pairing's
    /// timers: a device group being created or waiting for its Welcome, a
    /// join or a move not yet finished, or a link not yet decided or whose failed
    /// Welcome is not yet withdrawn. A settled device group and its decided
    /// links have none (mdk#3265), so a linked account no longer drives
    /// pairing every 15 s. A failed link still listed in the roster is the
    /// app's to find, from the roster.
    pub fn device_pairing_state_exists(&self) -> StorageResult<bool> {
        self.worker_scalar(
            "SELECT EXISTS(SELECT 1 FROM device_groups
                            WHERE trust IN ('creating', 'awaiting_welcome'))
                 OR EXISTS(SELECT 1 FROM device_group_joins)
                 OR EXISTS(SELECT 1 FROM device_group_moves WHERE phase != 3)
                 OR EXISTS(SELECT 1 FROM device_links
                            WHERE outcome = 'pending'
                               OR (outcome = 'failed' AND welcome_withdrawn = 0))",
        )
    }

    /// Whether device-group work is stored that maintenance must retry with
    /// no time of its own (mdk#3265): small state, an invitation decision or
    /// a broadcast request a send left unsent, a history to send inline,
    /// a sibling Welcome to join that no chat holds back, an unsent sibling
    /// recovery grant whose staging deadline has not passed at `now_secs`
    /// (expired-staging rows stay retained for late delivery without triggering
    /// 15 s worker wakes), or a private KeyPackage need not yet asked for. A
    /// removal's slot withdrawal is not counted: one no relay took fails its
    /// pass, which retries, and the rest wait for the device group to settle or
    /// never apply (`not_me`).
    pub fn device_group_work_owed(&self, now_secs: u64) -> StorageResult<bool> {
        let now_i64 = u64_to_i64(now_secs)?;
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM small_state_items WHERE unsent = 1)
                 OR EXISTS(SELECT 1 FROM invitation_decisions WHERE unsent = 1)
                 OR EXISTS(SELECT 1 FROM small_state_sync WHERE request_owed = 1)
                 OR EXISTS(SELECT 1 FROM history_deliveries_owed
                            WHERE sent_at IS NULL AND blossom_due_at IS NULL)
                 OR EXISTS(SELECT 1 FROM sibling_welcomes_received
                            WHERE held_group_id_hex IS NULL)
                 OR EXISTS(SELECT 1 FROM sibling_recovery_welcomes_stashed)
                 OR EXISTS(SELECT 1 FROM sibling_recovery_episodes
                            WHERE phase = 'granted' AND grant_sent = 0
                              AND COALESCE(grant_expires_at, expires_at) > ?1)
                 OR EXISTS(SELECT 1 FROM sibling_recovery_coordinator_state
                            WHERE pending_grant_json IS NOT NULL
                               OR (commit_id IS NOT NULL AND delta_history_queued = 0))
                 OR EXISTS(SELECT 1 FROM private_key_package_requests
                            WHERE requested_at IS NULL)",
                [now_i64],
                |row| row.get(0),
            )
            .storage()
    }

    /// The earliest second an unmet private KeyPackage need was last asked
    /// for, which paces when it may be asked for again (mdk#3265).
    pub fn private_key_package_earliest_request(&self) -> StorageResult<Option<u64>> {
        let next: Option<i64> = self.worker_scalar(
            "SELECT MIN(requested_at) FROM private_key_package_requests
             WHERE requested_at IS NOT NULL",
        )?;
        Ok(next.map(|at| u64::try_from(at).unwrap_or(0)))
    }

    /// Whether a push join window is open, an announce is owed, or a bounded
    /// unresponded-announce retry is already due at `now_ms`. All three use
    /// their partial indexes. A group whose invitation the user has not
    /// answered sends no announce (mdk#4672), so its window and debts wait
    /// without being polled.
    pub fn push_gossip_timing_pending(&self, now_ms: i64) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM group_push_gossip_state
                                JOIN account_groups USING (group_id_hex)
                                WHERE joining_since_ms IS NOT NULL
                                  AND pending_confirmation = 0)
                     OR EXISTS(SELECT 1 FROM group_push_gossip_state
                                JOIN account_groups USING (group_id_hex)
                                WHERE announce_owed_at_ms IS NOT NULL
                                  AND pending_confirmation = 0)
                     OR EXISTS(SELECT 1 FROM group_push_gossip_state
                                JOIN account_groups USING (group_id_hex)
                                WHERE announce_retry_after_ms IS NOT NULL
                                  AND announce_retry_after_ms <= ?1
                                  AND pending_confirmation = 0)",
                [now_ms],
                |row| row.get(0),
            )
            .storage()
    }

    /// Earliest scheduled bounded announce-retry timestamp across all groups
    /// (Unix ms), or `None` when none is scheduled.
    pub fn next_push_announce_retry_after_ms(&self) -> StorageResult<Option<i64>> {
        self.worker_scalar(
            "SELECT MIN(announce_retry_after_ms) FROM group_push_gossip_state
             WHERE announce_retry_after_ms IS NOT NULL",
        )
    }

    /// The earliest second history dispatch has work: an owed history
    /// upload's or a parked fetch's retry, and with `backups` the next backup
    /// pass (at once when none was scheduled) or, while no backup pass is in
    /// failure backoff (`failed_passes = 0`), a condemned backup blob's next
    /// delete. Without a recovery key no backup pass or delete runs, so
    /// those deadlines count only when backups are configured. The delivery
    /// columns have no index; their tables hold one row per group and sibling
    /// at most. An index may be needed once device groups ship.
    pub fn history_dispatch_next_at(&self, backups: bool) -> StorageResult<Option<u64>> {
        let next: Option<i64> = self
            .lock()?
            .query_row_cached(
                "SELECT min(
                     coalesce((SELECT min(blossom_due_at) FROM history_deliveries_owed
                               WHERE sent_at IS NULL AND blossom_due_at IS NOT NULL), 9223372036854775807),
                     coalesce((SELECT min(fetch_due_at) FROM history_deliveries_parked
                               WHERE fetch_due_at IS NOT NULL), 9223372036854775807),
                     CASE WHEN ?1 THEN coalesce((SELECT next_pass_at FROM backup_schedule WHERE id = 1), 0)
                          ELSE 9223372036854775807 END,
                     CASE WHEN ?1 AND coalesce((SELECT failed_passes FROM backup_schedule WHERE id = 1), 0) = 0
                          THEN coalesce((SELECT min(next_try_at) FROM backup_condemned_blobs),
                                        9223372036854775807)
                          ELSE 9223372036854775807 END)",
                [backups],
                |row| row.get(0),
            )
            .storage()?;
        Ok(next
            .filter(|next| *next != i64::MAX)
            .map(|next| u64::try_from(next).unwrap_or(0)))
    }
}

#[cfg(test)]
mod tests {
    use crate::SqliteAccountStorage;

    /// A fresh account has no pairing state and no push timing owed. With
    /// backups configured its first backup pass is due at once; without,
    /// history dispatch owes nothing (mdk#2923).
    #[test]
    fn a_fresh_account_owes_no_pairing_or_push_timing() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        assert!(!app.device_pairing_state_exists().unwrap());
        assert!(!app.push_gossip_timing_pending(0).unwrap());
        assert_eq!(app.next_push_announce_retry_after_ms().unwrap(), None);
        assert_eq!(app.history_dispatch_next_at(true).unwrap(), Some(0));
        assert_eq!(app.history_dispatch_next_at(false).unwrap(), None);
    }

    #[test]
    fn history_dispatch_next_at_honors_failed_backup_pass_backoff_over_due_deletes() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let hash = format!("{:064x}", 1_u8);
        app.condemn_backup_blobs(
            b"recovery-key",
            &[0xaa; 16],
            &[(hash, "https://blossom.example".to_owned())],
            50,
            100,
        )
        .unwrap();

        // Normal schedule (failed_passes == 0): due deletes still wake early.
        app.schedule_backup_pass(crate::BackupSchedule {
            next_pass_at: 2_000,
            failed_passes: 0,
        })
        .unwrap();
        assert_eq!(app.history_dispatch_next_at(true).unwrap(), Some(100));

        // Backoff after a failed pass: due deletes must not bypass next_pass_at.
        app.schedule_backup_pass(crate::BackupSchedule {
            next_pass_at: 2_000,
            failed_passes: 1,
        })
        .unwrap();
        assert_eq!(app.history_dispatch_next_at(true).unwrap(), Some(2_000));
    }

    #[test]
    fn device_group_work_owed_excludes_expired_unsent_sibling_recovery_grant_staging() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();

        let episode = crate::SiblingRecoveryEpisodeRecord {
            group_id_hex: "aa".repeat(16),
            request_id: [0x11; 32],
            trigger_kind: crate::SiblingRecoveryTriggerKind::Manual,
            phase: crate::SiblingRecoveryEpisodePhase::Granted,
            started_at: 1_000,
            expires_at: 1_600,
            settle_deadline_ms: None,
            local_epoch: 5,
            local_state_token: [0x22; 32],
            old_device_key_hash: [0x33; 32],
            probe_sent_own_message_ids_json: "[]".into(),
            probe_baseline_intact: true,
            probe_own_send_count: 0,
            probe_has_local_changes: false,
            unrecoverable: false,
            attempts_used: 1,
            pending_grant_candidate_json: None,
            grant_coordinator_slot: Some([0x44; 32]),
            grant_coordinator_key_hash: Some([0x55; 32]),
            grant_kp_ref: Some(vec![0x66; 32]),
            grant_expires_at: Some(1_600),
            grant_corroborated: true,
            grant_allow_auto_install: true,
            grant_delivery_unverified: false,
            grant_sent: false,
            grant_payload_json: Some("{}".into()),
            pending_offer_welcome_id_hex: None,
            candidates_json: "[]".into(),
            seen_already_converged: false,
            seen_requires_admin: false,
            updated_at: 1_000,
        };
        app.put_sibling_recovery_episode(&episode).unwrap();

        // Before `grant_expires_at`, the unsent grant owes immediate retry work.
        assert!(app.device_group_work_owed(1_599).unwrap());
        // At/after `grant_expires_at`, the row stays retained for late delivery
        // without triggering repeated 15s immediate worker wakes.
        assert!(!app.device_group_work_owed(1_600).unwrap());
        assert!(!app.device_group_work_owed(2_000).unwrap());
        assert!(
            app.sibling_recovery_episode(&episode.group_id_hex)
                .unwrap()
                .is_some()
        );
    }
}

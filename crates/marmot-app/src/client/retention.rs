use std::collections::BTreeMap;

use cgka_traits::GroupId;

use crate::{
    AppClient, AppError, MarmotApp, RetentionSweepGroupOutcome, RetentionSweepStatus,
    SecureDeleteExpiredResult,
};

const RETENTION_SWEEP_CLOCK_SKEW_TOLERANCE_MS: u64 = 5_000;

/// What the sweep does with one group after storage answers
/// [`storage_sqlite::RetentionExpiryScan`]. A boundary row still inside
/// clock-skew tolerance defers the group; otherwise any provably expired row
/// not protected as unread prunes (leaving unread rows and their modifiers
/// intact); and a group whose only expired rows are unread defers until read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpiredGroupDecision {
    DeferClockSkew,
    DeferUnread,
    NoExpiredMessages,
    Prune,
}

fn decide_expired_group_action(scan: &storage_sqlite::RetentionExpiryScan) -> ExpiredGroupDecision {
    if scan.skew_boundary_rows {
        ExpiredGroupDecision::DeferClockSkew
    } else if scan.prunable_expired_rows {
        ExpiredGroupDecision::Prune
    } else if scan.expired_unread || scan.expired_rows {
        ExpiredGroupDecision::DeferUnread
    } else {
        ExpiredGroupDecision::NoExpiredMessages
    }
}

impl MarmotApp {
    /// Sweep retention from local storage without opening an engine session.
    ///
    /// This is the signed-out-account path (mdk#4070): retention needs no
    /// signer, relay connection, or account worker. The expiry scan, decision,
    /// secure prune, analytics, trace summary, and host-visibility filter are
    /// the same storage operations used by the worker-backed client path.
    pub(crate) fn sweep_expired_retention_for_label(
        &self,
        label: &str,
        now_ms: u64,
    ) -> Result<crate::RetentionSweepReport, AppError> {
        let account = self.account_home().account(label)?;
        let raw_now_seconds = now_ms / 1_000;
        let mut group_ids =
            self.groups_with_expiring_app_events(&account.label, raw_now_seconds)?;
        // A group whose last prune is still awaiting its secure WAL
        // checkpoint stays in the sweep even with no expired rows left, so
        // the checkpoint is retried to completion (mdk#4708).
        group_ids.extend(self.groups_with_pending_retention_erasure(&account.label)?);
        group_ids.sort();
        group_ids.dedup();
        let groups = run_retention_group_sweeps(group_ids, |group_id_hex| {
            self.sweep_expired_retention_for_group(&account.label, group_id_hex, now_ms)
        });
        for group in &groups {
            let outcome = match group.status {
                RetentionSweepStatus::NoExpiredMessages => "no_work_due",
                RetentionSweepStatus::Pruned => "performed",
                RetentionSweepStatus::Failed => "failure",
                RetentionSweepStatus::DeferredClockSkew | RetentionSweepStatus::DeferredUnread => {
                    "deferred"
                }
            };
            self.inner.product_analytics.observe(
                crate::ProductFamily::Maintenance,
                "retention",
                outcome,
                crate::ProductUnit::Attempt,
                None,
            );
        }
        trace_retention_sweep_summary(&groups);
        let groups = groups
            .into_iter()
            .filter(|outcome| {
                self.host_may_see_group_for_label(&account.label, &outcome.group_id_hex)
            })
            .collect();
        Ok(crate::RetentionSweepReport { groups })
    }

    /// The next retention deadline from local storage without opening an
    /// engine session (mdk#4070).
    pub(crate) fn next_retention_sweep_due_for_label(
        &self,
        label: &str,
        now_ms: u64,
    ) -> Result<Option<u64>, AppError> {
        let account = self.account_home().account(label)?;
        let label = &account.label;
        let raw_now_seconds = now_ms / 1_000;
        let skew_now_seconds =
            now_ms.saturating_sub(RETENTION_SWEEP_CLOCK_SKEW_TOLERANCE_MS) / 1_000;
        if !self
            .groups_with_pending_retention_erasure(label)?
            .is_empty()
        {
            // Secure-erasure cleanup is still pending: due now so the host
            // keeps scheduling sweeps until the checkpoint lands, even when
            // no expired rows remain.
            return Ok(Some(now_ms));
        }
        for group_id_hex in self.groups_with_expiring_app_events(label, skew_now_seconds)? {
            let scan = self.retention_expiry_scan(
                label,
                &group_id_hex,
                raw_now_seconds,
                skew_now_seconds,
            )?;
            if decide_expired_group_action(&scan) == ExpiredGroupDecision::Prune {
                return Ok(Some(now_ms));
            }
        }
        let next_expiry = self.earliest_retention_expiry_after(label, skew_now_seconds)?;
        Ok(next_expiry.map(sweep_due_for_expiry))
    }

    fn sweep_expired_retention_for_group(
        &self,
        label: &str,
        group_id_hex: &str,
        now_ms: u64,
    ) -> Result<crate::RetentionSweepGroupOutcome, AppError> {
        let raw_now_seconds = now_ms / 1_000;
        let skew_now_seconds =
            now_ms.saturating_sub(RETENTION_SWEEP_CLOCK_SKEW_TOLERANCE_MS) / 1_000;

        // Storage answers with the projection's own read-cursor comparison
        // over the rows the prune deletes: those whose pinned source-epoch
        // expiry has passed, whatever the group's policy is today.
        let scan =
            self.retention_expiry_scan(label, group_id_hex, raw_now_seconds, skew_now_seconds)?;
        let decision = decide_expired_group_action(&scan);
        // Retry a pending secure-erasure checkpoint from an earlier prune
        // without pruning rows: the deferral gates above (clock skew,
        // unread) must preserve every row this pass, while the recovered
        // eviction hashes still reach the host (mdk#4708).
        let recovered = if decision != ExpiredGroupDecision::Prune {
            self.retry_pending_retention_erasure(label, group_id_hex)?
        } else {
            SecureDeleteExpiredResult::default()
        };
        match decision {
            ExpiredGroupDecision::NoExpiredMessages => Ok(recovered_group_outcome(
                group_id_hex,
                RetentionSweepStatus::NoExpiredMessages,
                recovered,
            )),
            ExpiredGroupDecision::DeferClockSkew => Ok(recovered_group_outcome(
                group_id_hex,
                RetentionSweepStatus::DeferredClockSkew,
                recovered,
            )),
            ExpiredGroupDecision::DeferUnread => Ok(recovered_group_outcome(
                group_id_hex,
                RetentionSweepStatus::DeferredUnread,
                recovered,
            )),
            ExpiredGroupDecision::Prune => {
                let group_id_bytes = hex::decode(group_id_hex)?;
                if group_id_bytes.is_empty() {
                    // The scan only returns groups storage can name; keep this
                    // explicit so a malformed hex cannot become a valid GroupId.
                    return Err(AppError::UnknownGroup(group_id_hex.to_owned()));
                }
                let pruned = self.secure_prune_read_expired_account_app_events(
                    label,
                    group_id_hex,
                    skew_now_seconds,
                )?;
                Ok(pruned_group_outcome(group_id_hex, pruned))
            }
        }
    }

    fn host_may_see_group_for_label(&self, label: &str, group_id_hex: &str) -> bool {
        use cgka_traits::storage::{GroupStorage as _, StorageError};

        let Ok(group_id_bytes) = hex::decode(group_id_hex) else {
            return false;
        };
        let group_id = GroupId::new(group_id_bytes);
        let Ok(storage) = self.account_storage(label) else {
            return false;
        };
        // Fail closed, as the client classifier does: continue only when the
        // device-group lookup succeeds and finds no record.
        match storage.app_storage().device_group(group_id_hex) {
            Ok(None) => {}
            Ok(Some(_)) | Err(_) => return false,
        }
        match storage.get_group(&group_id) {
            Ok(group) => !group
                .required_capabilities
                .app_components
                .contains(crate::DEVICE_ROSTER_COMPONENT_ID),
            Err(StorageError::NotFound) => {
                // Restored history can retain expiring rows whose engine
                // group record is absent. The earlier classifier treats an
                // absent record as not a device group, so its pruned outcome
                // (and media hashes) still reach the host. Any other lookup
                // failure stays hidden.
                true
            }
            Err(_) => false,
        }
    }
}

impl AppClient {
    pub fn sweep_expired_retention(
        &self,
        now_ms: u64,
    ) -> Result<crate::RetentionSweepReport, AppError> {
        self.app
            .sweep_expired_retention_for_label(&self.state.label, now_ms)
    }

    /// When [`Self::sweep_expired_retention`] next has work to do, as Unix
    /// milliseconds, so a host can schedule its background sweep instead of
    /// waking on a fixed timer (mdk#3986). `None` means nothing will expire
    /// yet. A value at or before `now_ms` means a sweep run now would prune.
    /// Ask again after anything that can add or free an expiry: a sweep, a
    /// sync, sending or recording a message, a retention change, marking
    /// messages read, or a block-list change.
    ///
    /// Otherwise it is the earliest pinned expiry plus the sweep's clock-skew
    /// tolerance, the first moment a sweep could prune it, whatever the
    /// group's policy is today and whether or not the group is visible. The
    /// sweep may still defer that group then, for a newer row inside the
    /// tolerance or an unread one.
    ///
    /// Rows that have expired but that the sweep defers because they are
    /// still unread have no deadline of their own and are left out: they wait
    /// for the account to read them, or to block their sender or whoever sent
    /// the unanswered invite they belong to, not for a time.
    ///
    /// A sweep whose prune fails leaves its rows, so the answer stays due
    /// now: back off between sweeps rather than sweeping again at once. A due
    /// time can also find nothing to prune, when a newer row inside the
    /// tolerance or an unread one defers the group, so keep a minimum gap
    /// between wakes. If this call fails, fall back to a timer.
    pub fn next_retention_sweep_due(&self, now_ms: u64) -> Result<Option<u64>, AppError> {
        self.app
            .next_retention_sweep_due_for_label(&self.state.label, now_ms)
    }
}

/// The first moment, in Unix milliseconds, a sweep can prune a row expiring at
/// `expiry_seconds`: once that expiry is at or before the sweep's skew-adjusted
/// now.
fn sweep_due_for_expiry(expiry_seconds: u64) -> u64 {
    expiry_seconds
        .saturating_mul(1_000)
        .saturating_add(RETENTION_SWEEP_CLOCK_SKEW_TOLERANCE_MS)
}

fn run_retention_group_sweeps(
    mut group_ids: Vec<String>,
    mut sweep_group: impl FnMut(&str) -> Result<RetentionSweepGroupOutcome, AppError>,
) -> Vec<RetentionSweepGroupOutcome> {
    group_ids.sort();
    group_ids.dedup();
    let mut outcomes = Vec::with_capacity(group_ids.len());
    for group_id_hex in group_ids {
        outcomes.push(match sweep_group(&group_id_hex) {
            Ok(outcome) => outcome,
            Err(error) => failed_group_outcome(&group_id_hex, error.privacy_safe_kind()),
        });
    }
    outcomes
}

fn empty_group_outcome(
    group_id_hex: &str,
    status: RetentionSweepStatus,
) -> RetentionSweepGroupOutcome {
    RetentionSweepGroupOutcome {
        group_id_hex: group_id_hex.to_owned(),
        status,
        pruned_messages: 0,
        secrets_deleted: 0,
        media_ciphertext_sha256: Vec::new(),
        failure_kind: None,
    }
}

/// A deferred/no-work outcome carrying only the eviction hashes recovered by a
/// checkpoint-only erasure retry, so the host can purge attachments whose
/// rows an earlier prune already deleted. The earlier prune already reported
/// those deletion counts, so the retry reports zero to avoid double-counting
/// (mdk#4708).
fn recovered_group_outcome(
    group_id_hex: &str,
    status: RetentionSweepStatus,
    recovered: SecureDeleteExpiredResult,
) -> RetentionSweepGroupOutcome {
    RetentionSweepGroupOutcome {
        media_ciphertext_sha256: recovered.media_ciphertext_sha256,
        ..empty_group_outcome(group_id_hex, status)
    }
}

fn pruned_group_outcome(
    group_id_hex: &str,
    pruned: SecureDeleteExpiredResult,
) -> RetentionSweepGroupOutcome {
    RetentionSweepGroupOutcome {
        group_id_hex: group_id_hex.to_owned(),
        status: RetentionSweepStatus::Pruned,
        pruned_messages: pruned.pruned_messages,
        secrets_deleted: pruned.secrets_deleted,
        media_ciphertext_sha256: pruned.media_ciphertext_sha256,
        failure_kind: None,
    }
}

fn failed_group_outcome(group_id_hex: &str, failure_kind: &str) -> RetentionSweepGroupOutcome {
    RetentionSweepGroupOutcome {
        failure_kind: Some(failure_kind.to_owned()),
        ..empty_group_outcome(group_id_hex, RetentionSweepStatus::Failed)
    }
}

fn trace_retention_sweep_summary(groups: &[RetentionSweepGroupOutcome]) {
    let count = |status| groups.iter().filter(|group| group.status == status).count() as u64;
    let failure_kinds = groups
        .iter()
        .filter_map(|group| group.failure_kind.as_deref())
        .fold(BTreeMap::<&str, u64>::new(), |mut counts, kind| {
            *counts.entry(kind).or_default() += 1;
            counts
        });
    tracing::debug!(
        target: "marmot_app::retention",
        method = "sweep_expired_retention",
        groups = groups.len() as u64,
        no_expired_messages = count(RetentionSweepStatus::NoExpiredMessages),
        pruned_groups = count(RetentionSweepStatus::Pruned),
        pruned_messages = groups
            .iter()
            .map(|group| group.pruned_messages)
            .sum::<u64>(),
        deferred_clock_skew = count(RetentionSweepStatus::DeferredClockSkew),
        deferred_unread = count(RetentionSweepStatus::DeferredUnread),
        failures = count(RetentionSweepStatus::Failed),
        failure_kinds = ?failure_kinds,
        "retention sweep completed",
    );
}

#[cfg(test)]
mod tests {
    use crate::RetentionSweepReport;

    use super::*;

    fn scan(
        skew_boundary_rows: bool,
        expired_unread: bool,
        expired_rows: bool,
        prunable_expired_rows: bool,
    ) -> storage_sqlite::RetentionExpiryScan {
        storage_sqlite::RetentionExpiryScan {
            skew_boundary_rows,
            expired_unread,
            expired_rows,
            prunable_expired_rows,
        }
    }

    #[test]
    fn skew_tolerance_pins_android_background_policy() {
        assert_eq!(RETENTION_SWEEP_CLOCK_SKEW_TOLERANCE_MS, 5_000);
    }

    /// A future expiry is due once the sweep's skew-adjusted now reaches it,
    /// which a sweep at that instant confirms, and saturates rather than wraps
    /// (mdk#3986).
    #[test]
    fn an_expiry_is_due_once_the_skew_adjusted_clock_reaches_it() {
        const TOLERANCE_MS: u64 = 5_000;
        let due = sweep_due_for_expiry(2_000);
        assert_eq!(due, 2_000 * 1_000 + TOLERANCE_MS);
        // The sweep's own skew-adjusted second reaches the expiry exactly then,
        // and not a millisecond before.
        assert_eq!(due.saturating_sub(TOLERANCE_MS) / 1_000, 2_000);
        assert!((due - 1).saturating_sub(TOLERANCE_MS) / 1_000 < 2_000);
        assert_eq!(sweep_due_for_expiry(u64::MAX), u64::MAX);
    }

    #[test]
    fn decision_defers_skew_before_pruning_prunable_before_unread_only() {
        assert_eq!(
            decide_expired_group_action(&scan(true, true, true, true)),
            ExpiredGroupDecision::DeferClockSkew
        );
        assert_eq!(
            decide_expired_group_action(&scan(false, true, true, true)),
            ExpiredGroupDecision::Prune
        );
        assert_eq!(
            decide_expired_group_action(&scan(false, true, true, false)),
            ExpiredGroupDecision::DeferUnread
        );
        assert_eq!(
            decide_expired_group_action(&scan(false, false, true, true)),
            ExpiredGroupDecision::Prune
        );
        assert_eq!(
            decide_expired_group_action(&scan(false, false, true, false)),
            ExpiredGroupDecision::DeferUnread
        );
        assert_eq!(
            decide_expired_group_action(&scan(false, false, false, false)),
            ExpiredGroupDecision::NoExpiredMessages
        );
    }

    #[test]
    fn group_sweep_sorts_deduplicates_and_isolates_failures() {
        let inputs = vec![
            "cc".to_owned(),
            "aa".to_owned(),
            "bb".to_owned(),
            "bb".to_owned(),
            "dd".to_owned(),
        ];
        let outcomes = run_retention_group_sweeps(inputs, |group_id_hex| {
            if group_id_hex == "bb" {
                return Err(AppError::TransportClosed);
            }
            if group_id_hex == "cc" {
                return Ok(empty_group_outcome(
                    group_id_hex,
                    RetentionSweepStatus::DeferredUnread,
                ));
            }
            Ok(pruned_group_outcome(
                group_id_hex,
                SecureDeleteExpiredResult {
                    pruned_messages: 2,
                    secrets_deleted: 1,
                    media_ciphertext_sha256: vec![group_id_hex.repeat(32)],
                    erasure_pending: false,
                },
            ))
        });

        assert_eq!(
            outcomes
                .iter()
                .map(|outcome| outcome.group_id_hex.as_str())
                .collect::<Vec<_>>(),
            vec!["aa", "bb", "cc", "dd"]
        );
        assert_eq!(outcomes[0].status, RetentionSweepStatus::Pruned);
        assert_eq!(outcomes[1].status, RetentionSweepStatus::Failed);
        assert_eq!(
            outcomes[1].failure_kind.as_deref(),
            Some("transport_closed")
        );
        assert_eq!(outcomes[2].status, RetentionSweepStatus::DeferredUnread);
        assert_eq!(outcomes[3].status, RetentionSweepStatus::Pruned);
        assert_eq!(outcomes[3].pruned_messages, 2);
        assert_eq!(outcomes[3].secrets_deleted, 1);
        assert_eq!(outcomes[3].media_ciphertext_sha256, vec!["dd".repeat(32)]);
    }

    fn retention_app() -> (tempfile::TempDir, crate::MarmotApp) {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://retention.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        (dir, app)
    }

    fn timeline(app: &crate::MarmotApp, group_id_hex: String) -> crate::TimelinePage {
        app.timeline_messages_with_query(
            "alice",
            crate::TimelineMessageQuery {
                group_id_hex: Some(group_id_hex),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sweep_prunes_expiring_rows_in_non_chat_list_groups() {
        let (_dir, app) = retention_app();
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("hidden retention", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_id_hex = hex::encode(group_id.as_slice());
        client
            .update_message_retention(&group_id, 24 * 60 * 60)
            .await
            .unwrap();
        let sent_id = client
            .send(&group_id, b"expiring in hidden group")
            .await
            .unwrap()
            .message_ids
            .into_iter()
            .next()
            .expect("send accepted");
        let expires_at = timeline(&app, group_id_hex.clone())
            .messages
            .into_iter()
            .find(|message| message.message_id_hex == sent_id)
            .and_then(|message| message.retention_expires_at)
            .expect("expiring message pins retention_expires_at");

        // Remove the group from chat_list_rows and in-memory state so it is a
        // non-chat-list/hidden group that still holds expiring app_events rows.
        client
            .state
            .groups
            .retain(|group| group.group_id_hex != group_id_hex);
        let path = app.account_storage_path("alice");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let key = app
            .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
            .unwrap();
        storage_sqlite::expect_uncounted_writes_for_test(&path);
        let conn = rusqlite::Connection::open(path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &conn,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        conn.execute(
            "DELETE FROM chat_list_rows WHERE group_id_hex = ?1",
            rusqlite::params![group_id_hex],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM account_groups WHERE group_id_hex = ?1",
            rusqlite::params![group_id_hex],
        )
        .unwrap();
        drop(conn);
        assert!(
            !app.chat_list("alice", true)
                .unwrap()
                .iter()
                .any(|row| row.group_id_hex == group_id_hex)
        );

        let report = client
            .sweep_expired_retention((expires_at + 6) * 1_000)
            .unwrap();
        let outcome = report
            .groups
            .iter()
            .find(|outcome| outcome.group_id_hex == group_id_hex)
            .expect("hidden/non-chat-list group with expiring rows must be swept");
        assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
        assert!(outcome.pruned_messages >= 1);
        assert!(
            !timeline(&app, group_id_hex)
                .messages
                .iter()
                .any(|message| message.message_id_hex == sent_id),
            "expired row in hidden/non-chat-list group must be pruned"
        );
    }

    /// Regression for #4433: an unread expired message must protect only itself
    /// (and its modifiers) and must not freeze retention pruning of older
    /// already-read expired messages in the same group.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sweep_prunes_read_expired_rows_alongside_unread_expired_row() {
        use cgka_traits::app_event::AppMessageRetentionDecision;
        use storage_sqlite::StoredAppEvent;

        let (_dir, app) = retention_app();
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("partial retention", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = app.account_storage("alice").unwrap().app_storage();
        let peer = "bb".repeat(32);

        let record = |id: &str, at: u64, plaintext: &str| {
            storage
                .record_app_event_with_retention(
                    &StoredAppEvent {
                        group_id_hex: group_id_hex.clone(),
                        message_id_hex: id.to_owned(),
                        source_message_id_hex: Some(format!("src-{id}")),
                        source_epoch: Some(1),
                        direction: "received".to_owned(),
                        sender: peer.clone(),
                        plaintext: plaintext.to_owned(),
                        kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                        tags: Vec::new(),
                        recorded_at: at,
                        received_at: at,
                        origin_commit_id: None,
                        moderation_grant: false,
                    },
                    Some(AppMessageRetentionDecision::new(at, 60)),
                )
                .unwrap();
        };

        record("msg-read-old", 1_000, "old secret read");
        record("msg-unread-new", 1_010, "new unread secret");

        app.mark_timeline_message_read("alice", &group_id_hex, "msg-read-old")
            .unwrap();

        // Both rows expired well before sweep_now_ms (expires_at <= 1_070).
        let sweep_now_ms = 2_000 * 1_000;
        assert_eq!(
            client.next_retention_sweep_due(sweep_now_ms).unwrap(),
            Some(sweep_now_ms),
            "read expired row must make a sweep due immediately despite newer unread expired row"
        );

        let first = client.sweep_expired_retention(sweep_now_ms).unwrap();
        let outcome_for = |report: RetentionSweepReport| {
            report
                .groups
                .into_iter()
                .find(|g| g.group_id_hex == group_id_hex)
                .expect("group reported")
        };
        let outcome = outcome_for(first);
        assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
        assert_eq!(outcome.pruned_messages, 1);

        let timeline_ids = || -> Vec<String> {
            timeline(&app, group_id_hex.clone())
                .messages
                .into_iter()
                .map(|m| m.message_id_hex)
                .collect()
        };
        assert_eq!(timeline_ids(), vec!["msg-unread-new"]);

        // With only the unread expired row remaining, no sweep is due and a
        // repeat sweep defers as unread rather than spinning.
        assert_eq!(client.next_retention_sweep_due(sweep_now_ms).unwrap(), None);
        let second = client.sweep_expired_retention(sweep_now_ms).unwrap();
        let outcome = outcome_for(second);
        assert_eq!(outcome.status, RetentionSweepStatus::DeferredUnread);

        // Once read, the remaining unread expired row becomes due and prunes.
        app.mark_timeline_message_read("alice", &group_id_hex, "msg-unread-new")
            .unwrap();
        assert_eq!(
            client.next_retention_sweep_due(sweep_now_ms).unwrap(),
            Some(sweep_now_ms)
        );
        let third = client.sweep_expired_retention(sweep_now_ms).unwrap();
        let outcome = outcome_for(third);
        assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
        assert_eq!(outcome.pruned_messages, 1);
        assert!(timeline_ids().is_empty());
    }

    /// mdk#4708: a checkpoint-only erasure retry must not bypass the
    /// clock-skew gate — when one row is prunable but another expires
    /// within the tolerance window, the sweep defers, preserves both rows,
    /// clears the earlier prune's pending checkpoint, and reports its
    /// eviction hash without re-reporting the deletion counts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_clock_skew_preserves_rows_during_erasure_retry() {
        use cgka_traits::app_event::AppMessageRetentionDecision;
        use storage_sqlite::StoredAppEvent;

        let (_dir, app) = retention_app();
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("skew deferral", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = app.account_storage("alice").unwrap().app_storage();
        let record = |id: &str, at: u64, tags: Vec<Vec<String>>| {
            storage
                .record_app_event_with_retention(
                    &StoredAppEvent {
                        group_id_hex: group_id_hex.clone(),
                        message_id_hex: id.to_owned(),
                        source_message_id_hex: Some(format!("src-{id}")),
                        source_epoch: Some(1),
                        direction: "received".to_owned(),
                        sender: "bb".repeat(32),
                        plaintext: "skew secret".to_owned(),
                        kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                        tags,
                        recorded_at: at,
                        received_at: at,
                        origin_commit_id: None,
                        moderation_grant: false,
                    },
                    Some(AppMessageRetentionDecision::new(at, 60)),
                )
                .unwrap();
        };
        let media_hash = "ab".repeat(32);
        record(
            "msg-pruned-read",
            900, // expires 960, pruned by the earlier sweep at 1_000s
            vec![vec![
                "imeta".to_owned(),
                "v encrypted-media-v1".to_owned(),
                format!("ciphertext_sha256 {media_hash}"),
            ]],
        );
        record("msg-old-read", 1_000, Vec::new()); // expires 1_060, expired by 2_000s
        record("msg-borderline", 1_938, Vec::new()); // expires 1_998, inside the tolerance window
        app.mark_timeline_message_read("alice", &group_id_hex, "msg-pruned-read")
            .unwrap();
        app.mark_timeline_message_read("alice", &group_id_hex, "msg-old-read")
            .unwrap();

        let path = app.account_storage_path("alice");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let key = app
            .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
            .unwrap();
        // Hold a WAL read snapshot across the earlier prune so its secure
        // checkpoint stays pending for the later clock-skew sweep to retry.
        let snapshot = rusqlite::Connection::open(&path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &snapshot,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        snapshot
            .execute_batch("BEGIN; SELECT count(*) FROM app_events;")
            .unwrap();

        let first = app
            .sweep_expired_retention_for_label("alice", 1_000 * 1_000)
            .unwrap();
        let outcome = first
            .groups
            .iter()
            .find(|outcome| outcome.group_id_hex == group_id_hex)
            .expect("earlier pruned group reported");
        assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
        assert_eq!(outcome.pruned_messages, 1);
        assert_eq!(outcome.secrets_deleted, 0);
        assert_eq!(outcome.media_ciphertext_sha256, vec![media_hash.clone()]);
        assert_eq!(
            app.groups_with_pending_retention_erasure("alice").unwrap(),
            vec![group_id_hex.clone()],
            "the earlier prune left its secure checkpoint pending"
        );
        let timeline_ids = || -> Vec<String> {
            let mut ids: Vec<String> = timeline(&app, group_id_hex.clone())
                .messages
                .into_iter()
                .map(|message| message.message_id_hex)
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(
            timeline_ids(),
            vec!["msg-borderline", "msg-old-read"],
            "the earlier prune removed only the already-expired media row"
        );

        drop(snapshot);

        // At 2_000s the scan sees a boundary row and defers on clock skew;
        // the checkpoint-only retry must preserve both remaining rows while
        // recovering the earlier eviction hash and reporting zero deletions.
        let report = app
            .sweep_expired_retention_for_label("alice", 2_000 * 1_000)
            .unwrap();
        let outcome = report
            .groups
            .iter()
            .find(|outcome| outcome.group_id_hex == group_id_hex)
            .expect("skew-deferred group reported");
        assert_eq!(outcome.status, RetentionSweepStatus::DeferredClockSkew);
        assert_eq!(outcome.pruned_messages, 0);
        assert_eq!(outcome.secrets_deleted, 0);
        assert_eq!(outcome.media_ciphertext_sha256, vec![media_hash]);
        assert_eq!(
            timeline_ids(),
            vec!["msg-borderline", "msg-old-read"],
            "the checkpoint-only retry must preserve both remaining rows"
        );
        assert!(
            app.groups_with_pending_retention_erasure("alice")
                .unwrap()
                .is_empty(),
            "the retry clears the deferred checkpoint intent"
        );
    }

    /// mdk#4708: when the secure WAL checkpoint behind a prune is deferred,
    /// the pending erasure keeps the group due after its last expired row
    /// is gone, and a later sweep retries the checkpoint to completion.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_erasure_keeps_retention_due_until_checkpoint_clears() {
        use cgka_traits::app_event::AppMessageRetentionDecision;
        use storage_sqlite::StoredAppEvent;

        let (_dir, app) = retention_app();
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("deferred erasure", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_id_hex = hex::encode(group_id.as_slice());
        let storage = app.account_storage("alice").unwrap().app_storage();
        storage
            .record_app_event_with_retention(
                &StoredAppEvent {
                    group_id_hex: group_id_hex.clone(),
                    message_id_hex: "msg-deferred".to_owned(),
                    source_message_id_hex: Some("src-msg-deferred".to_owned()),
                    source_epoch: Some(1),
                    direction: "received".to_owned(),
                    sender: "bb".repeat(32),
                    plaintext: "deferred secret".to_owned(),
                    kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                    tags: Vec::new(),
                    recorded_at: 1_000,
                    received_at: 1_000,
                    origin_commit_id: None,
                    moderation_grant: false,
                },
                Some(AppMessageRetentionDecision::new(1_000, 60)),
            )
            .unwrap();
        app.mark_timeline_message_read("alice", &group_id_hex, "msg-deferred")
            .unwrap();

        let path = app.account_storage_path("alice");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let key = app
            .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
            .unwrap();
        // Hold an open WAL read snapshot so the prune's checkpoint truncate
        // returns Busy: the deletion commits with erasure pending, exactly
        // as in production when a reader holds the snapshot (mdk#4708).
        let snapshot = rusqlite::Connection::open(&path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &snapshot,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        snapshot
            .execute_batch("BEGIN; SELECT count(*) FROM app_events;")
            .unwrap();

        let sweep_now_ms = 2_000 * 1_000;
        let first = app
            .sweep_expired_retention_for_label("alice", sweep_now_ms)
            .unwrap();
        let outcome = first
            .groups
            .iter()
            .find(|outcome| outcome.group_id_hex == group_id_hex)
            .expect("deferred-erasure group reported");
        assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
        assert!(
            timeline(&app, group_id_hex.clone()).messages.is_empty(),
            "the expired row is pruned even though its checkpoint is deferred"
        );
        assert_eq!(
            app.groups_with_pending_retention_erasure("alice").unwrap(),
            vec![group_id_hex.clone()],
            "the checkpoint intent remains pending"
        );
        assert_eq!(
            app.next_retention_sweep_due_for_label("alice", sweep_now_ms)
                .unwrap(),
            Some(sweep_now_ms),
            "pending erasure keeps retention due with no expired rows left"
        );

        drop(snapshot);

        app.sweep_expired_retention_for_label("alice", sweep_now_ms)
            .unwrap();
        assert!(
            app.groups_with_pending_retention_erasure("alice")
                .unwrap()
                .is_empty(),
            "the retry clears the deferred checkpoint intent"
        );
        assert_eq!(
            app.next_retention_sweep_due_for_label("alice", sweep_now_ms)
                .unwrap(),
            None
        );
    }
}

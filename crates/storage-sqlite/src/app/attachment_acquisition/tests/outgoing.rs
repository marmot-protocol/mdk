//! Durable outgoing staging and source promotion; real upload/publication is integration-tested.
use super::*;

/// Create an accepted outgoing source without bypassing the storage projection.
fn sent(store: &SqliteAccountStorage, message: &str) {
    seed(store, message);
    let mut event = source(message);
    event.direction = "sent".into();
    store.app_storage().record_app_event(&event).unwrap();
}

/// Stage the same private bytes and bind their exact source descriptor.
fn bound(store: &SqliteAppStorage, message: &str) -> Vec<u8> {
    let tokens = store
        .stage_attachment_uploads(GROUP, 3, &[BODY], 11, 10000)
        .unwrap();
    store
        .bind_attachment_uploads(&tokens, &[(selected(message).slot, digest())])
        .unwrap();
    tokens[0].clone()
}

/// Attach an accepted source owner to the staged fixture.
fn staged(store: &SqliteAppStorage, message: &str) -> Vec<u8> {
    let token = bound(store, message);
    store
        .protect_attachment_uploads(GROUP, message, &source(message).tags)
        .unwrap();
    token
}

/// Count all canonical and upload staging bytes under the shared quota.
fn usage(store: &SqliteAccountStorage) -> u64 {
    store
        .lock()
        .unwrap()
        .query_row(
            "SELECT byte_count FROM attachment_retention_usage WHERE id=1",
            [],
            |r| nonnegative(r, 0),
        )
        .unwrap()
}

/// mdk#4181: an upload binds its staging to the chat's head, and the host may
/// abandon it under a predecessor id of that chat. Abandoning releases staging
/// bound to any hop of the named chat's `ReInit` chain.
#[test]
fn abandoning_an_upload_under_a_predecessor_id_releases_the_head_staging() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let predecessor = "cd".repeat(16);
    store.stitch_reinit_chat_for_test(&predecessor, GROUP);
    bound(&app, "upload");
    assert_eq!(usage(&store), BODY.len() as u64);

    app.abandon_bound_attachment_uploads(&predecessor, &[selected("upload").slot])
        .unwrap();
    assert_eq!(usage(&store), 0);
}

/// A late owner-insert failure must not commit an earlier owner's protection.
#[test]
fn outgoing_owner_batch_rolls_back_late_insert_failure() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "owner-batch");
    let first = source("owner-batch").tags[0].clone();
    let mut second = first.clone();
    second.push("filename distinct".into());
    let tokens = app
        .stage_attachment_uploads(GROUP, 3, &[BODY, BODY], 11, 10000)
        .unwrap();
    app.bind_attachment_uploads(
        &tokens,
        &[
            (serde_json::to_value(&first).unwrap(), digest()),
            (serde_json::to_value(&second).unwrap(), digest()),
        ],
    )
    .unwrap();
    sql(
        &store,
        &format!(
            "CREATE TRIGGER fail_second_upload_owner BEFORE INSERT ON outgoing_attachment_upload_owners WHEN NEW.token=x'{}' BEGIN SELECT RAISE(ABORT,'generated owner fault'); END",
            hex::encode(&tokens[1])
        ),
    );
    let tags = [first, vec!["other".into()], second];
    assert_failed_with(
        app.protect_attachment_uploads(GROUP, "owner-batch", &tags),
        "generated owner fault",
    );
    let owner_count = || {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM outgoing_attachment_upload_owners",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(owner_count(), 0);
    assert_eq!(usage(&store), 2 * BODY.len() as u64);
    sql(&store, "DROP TRIGGER fail_second_upload_owner");
    for _ in 0..2 {
        app.protect_attachment_uploads(GROUP, "owner-batch", &tags)
            .unwrap();
        assert_eq!(owner_count(), 2);
        assert_eq!(usage(&store), 2 * BODY.len() as u64);
    }
}

/// Verify a real pending owner prevents TTL cleanup through encrypted reopen.
#[test]
fn outgoing_staging_survives_restart_and_pending_send_outlives_orphan_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outgoing.sqlite");
    let key = SqlCipherKey::raw([0x36; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)",
            [GROUP],
        )
        .unwrap();
    let mut pending = source("pending");
    pending.direction = "sent".into();
    pending.source_message_id_hex = None;
    pending.source_epoch = None;
    store.app_storage().record_app_event(&pending).unwrap();
    staged(&store.app_storage(), "pending");
    store
        .app_storage()
        .protect_attachment_uploads(GROUP, "pending", &source("pending").tags)
        .unwrap();
    assert_eq!(
        store
            .app_storage()
            .prune_attachment_uploads(11 + 8 * 24 * 3600, 64)
            .unwrap(),
        0
    );
    assert_eq!(usage(&store), BODY.len() as u64);
    assert_eq!(
        store
            .app_storage()
            .promote_attachment_uploads(GROUP, "pending", 20, 10000)
            .unwrap(),
        0
    );
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    sent(&store, "pending");
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "pending", 20, 10000)
            .unwrap(),
        1
    );
    let asset = request(&app, "pending");
    assert_eq!(read(&app, &asset), BODY);
    assert_eq!(usage(&store), BODY.len() as u64);
}

/// A complete multi-upload batch converts its existing reservation without double charging.
#[test]
fn outgoing_batch_promotion_respects_exact_capacity_and_repeated_slots() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "two");
    let mut event = source("two");
    event.direction = "sent".into();
    event.tags.push(event.tags[0].clone());
    app.record_app_event(&event).unwrap();
    let token = staged(&app, "two");
    app.set_attachment_download_policy(
        &AttachmentDownloadPolicy {
            retained_bytes: 2 * BODY.len() as u64,
            ..policy(false, 1)
        },
        11,
    )
    .unwrap();
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "two", 12, 10000)
            .unwrap(),
        2
    );
    assert_eq!(usage(&store), 2 * BODY.len() as u64);
    for index in [0, 1] {
        let asset = app
            .retained_attachment_asset(GROUP, "two", "source-two", index, 12)
            .unwrap()
            .unwrap();
        assert_eq!(read(&app, &asset.reference), BODY);
    }
    let count: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM outgoing_attachment_uploads WHERE token=?1",
            [token],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

/// Optional staging refusal cannot evict existing retained content.
#[test]
fn outgoing_stage_capacity_failure_rolls_back_the_batch_without_eviction() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "existing");
    let asset = request(&app, "existing");
    publish(&app, &asset);
    assert!(
        app.stage_attachment_uploads(GROUP, 3, &[BODY, BODY], 20, 2 * BODY.len() as u64)
            .is_err()
    );
    assert_eq!(usage(&store), BODY.len() as u64);
    assert_eq!(read(&app, &asset), BODY);
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM outgoing_attachment_uploads",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

/// Corruption and injected publication faults leave staging recoverable with no ready bytes.
#[test]
fn outgoing_promotion_fault_rolls_back_and_recovers_without_new_demand() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "recover");
    staged(&app, "recover");
    sql(
        &store,
        "CREATE TRIGGER fail_outgoing_publication BEFORE INSERT ON retained_attachment_bytes BEGIN SELECT RAISE(ABORT,'injected publication failure');END;",
    );
    assert_failed_with(
        app.promote_attachment_uploads(GROUP, "recover", 12, 10000),
        "injected publication failure",
    );
    assert_eq!(usage(&store), BODY.len() as u64);
    assert!(
        app.retained_attachment_asset(GROUP, "recover", "source-recover", 0, 12)
            .unwrap()
            .is_none()
    );
    sql(&store, "DROP TRIGGER fail_outgoing_publication;");
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "recover", 12, 10000)
            .unwrap(),
        1
    );
    assert_eq!(read(&app, &request(&app, "recover")), BODY);
    sent(&store, "corrupt");
    staged(&app, "corrupt");
    sql(
        &store,
        "UPDATE outgoing_attachment_uploads SET bytes=x'00';",
    );
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "corrupt", 12, 10000)
            .unwrap(),
        0
    );
    assert_eq!(usage(&store), BODY.len() as u64);
    assert_eq!(
        transfer(&app, "corrupt", true).state,
        AttachmentTransferState::CompletedUnretained
    );
    assert!(
        app.attachment_transfer_candidates(100, 64, true)
            .unwrap()
            .is_empty()
    );
    assert_eq!(app.prune_attachment_uploads(13, 64).unwrap(), 1);
}

/// Moving exclusively owned bytes under a lowered quota consumes no extra capacity.
#[test]
fn outgoing_exclusive_move_survives_lowered_quota() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "blocked");
    staged(&app, "blocked");
    app.set_attachment_download_policy(
        &AttachmentDownloadPolicy {
            retained_bytes: 1,
            ..policy(true, 1)
        },
        11,
    )
    .unwrap();
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "blocked", 12, 10000)
            .unwrap(),
        1
    );
    assert_eq!(
        transfer(&app, "blocked", true).state,
        AttachmentTransferState::Ready
    );
    assert!(
        app.attachment_transfer_candidates(100, 64, true)
            .unwrap()
            .is_empty()
    );
    app.set_attachment_download_policy(&policy(false, 10000), 13)
        .unwrap();
    assert_eq!(app.recover_attachment_uploads(14, 64, 10000).unwrap(), 0);
    assert_eq!(read(&app, &request(&app, "blocked")), BODY);
}

/// Promotion fences a racing acquisition rather than permitting late overwrite.
#[test]
fn outgoing_confirmation_fences_active_acquisition_and_preserves_removal() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "race");
    let asset = request(&app, "race");
    let job = app
        .claim_attachment_acquisition(&asset, 11, 100)
        .unwrap()
        .unwrap();
    staged(&app, "race");
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "race", 12, 10000)
            .unwrap(),
        1
    );
    assert!(!app.attachment_transfer_is_active(&job, 12).unwrap());
    assert_eq!(
        app.complete_attachment_acquisition(&job, BODY, 12, 10000)
            .unwrap(),
        AttachmentPublishResult::Superseded
    );
    app.remove_attachment_reference(&asset).unwrap();
    staged(&app, "race");
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "race", 13, 10000)
            .unwrap(),
        0
    );
    assert!(
        app.retained_attachment_asset(GROUP, "race", "source-race", 0, 13)
            .unwrap()
            .is_none()
    );
}

/// Expired, invalidated and foreign source metadata cannot adopt uploaded bytes.
#[test]
fn outgoing_promotion_respects_expiry_invalidation_epoch_and_account_isolation() {
    for (mutation, promoted) in [
        // The unchanged source adopts the bytes: the fixture is sound.
        ("SELECT 1", 1),
        ("UPDATE app_events SET retention_expires_at=12", 0),
        ("UPDATE attachment_history SET visible=0", 0),
        ("UPDATE attachment_history SET source_epoch=4", 0),
    ] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        sent(&store, "stale");
        staged(&store.app_storage(), "stale");
        sql(&store, mutation);
        assert_eq!(
            store
                .app_storage()
                .promote_attachment_uploads(GROUP, "stale", 12, 10000)
                .unwrap(),
            promoted,
            "{mutation}"
        );
    }
    let store = SqliteAccountStorage::in_memory().unwrap();
    sent(&store, "foreign");
    let tokens = vec![staged(&store.app_storage(), "foreign")];
    assert_failed_with(
        SqliteAccountStorage::in_memory()
            .unwrap()
            .app_storage()
            .bind_attachment_uploads(&tokens, &[(selected("foreign").slot, digest())]),
        "outgoing attachment reservation unavailable",
    );
}

/// Failed unowned uploads expire in bounded pages and group deletion releases reservations.
#[test]
fn outgoing_orphan_cleanup_and_group_deletion_release_quota() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    sent(&store, "orphan");
    store
        .app_storage()
        .stage_attachment_uploads(GROUP, 3, &[BODY, BODY], 11, 10000)
        .unwrap();
    assert_eq!(
        store
            .app_storage()
            .prune_attachment_uploads(11 + 8 * 24 * 3600, 1)
            .unwrap(),
        1
    );
    assert_eq!(usage(&store), BODY.len() as u64);
    sql(
        &store,
        &format!("DELETE FROM account_groups WHERE group_id_hex='{GROUP}';"),
    );
    assert_eq!(usage(&store), 0);
}

/// Separate pending messages sharing one upload keep staging until both sources confirm.
#[test]
fn shared_upload_survives_first_confirmation_and_configured_quota_is_enforced() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "shared-a");
    sent(&store, "shared-b");
    let token = staged(&app, "shared-a");
    app.protect_attachment_uploads(GROUP, "shared-b", &source("shared-b").tags)
        .unwrap();
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "shared-a", 12, BODY.len() as u64)
            .unwrap(),
        0
    );
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "shared-a", 12, 2 * BODY.len() as u64)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM outgoing_attachment_uploads WHERE token=?1",
                [&token],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "shared-b", 12, 2 * BODY.len() as u64)
            .unwrap(),
        1
    );
    assert_eq!(usage(&store), 2 * BODY.len() as u64);
    assert_eq!(read(&app, &request(&app, "shared-a")), BODY);
    assert_eq!(read(&app, &request(&app, "shared-b")), BODY);
}

/// Observed failed uploads release reservations immediately; admitted ownership wins.
#[test]
fn failed_upload_cleanup_is_immediate_but_never_discards_pending_owner() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "owner");
    let unowned = app
        .stage_attachment_uploads(GROUP, 3, &[BODY, BODY], 11, 10000)
        .unwrap();
    app.abandon_attachment_uploads(&unowned).unwrap();
    assert_eq!(usage(&store), 0);
    let owned = vec![staged(&app, "owner")];
    app.abandon_attachment_uploads(&owned).unwrap();
    assert_eq!(usage(&store), BODY.len() as u64);
}

/// Retired siblings do not retain staging before or after the healthy source is ready.
#[test]
fn shared_upload_releases_retired_owner_reservations() {
    for retire in ["invalidated", "expired", "removed", "cancelled"] {
        for after_first in [false, true] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            let app = store.app_storage();
            sent(&store, "live");
            sent(&store, "retired");
            staged(&app, "live");
            app.protect_attachment_uploads(GROUP, "retired", &source("retired").tags)
                .unwrap();
            if after_first {
                assert_eq!(
                    app.promote_attachment_uploads(GROUP, "live", 12, 2 * BODY.len() as u64)
                        .unwrap(),
                    1
                );
            }
            match retire {
                "invalidated" => sql(
                    &store,
                    "UPDATE app_events SET invalidated=1 WHERE message_id_hex='retired'",
                ),
                "expired" => sql(
                    &store,
                    "UPDATE app_events SET retention_expires_at=12 WHERE message_id_hex='retired'",
                ),
                "removed" => {
                    app.remove_attachment_reference(&request(&app, "retired"))
                        .unwrap();
                }
                "cancelled" => {
                    app.cancel_attachment_acquisition(&request(&app, "retired"))
                        .unwrap();
                }
                _ => unreachable!(),
            }
            if after_first {
                assert_eq!(app.prune_attachment_uploads(13, 64).unwrap(), 1);
            } else {
                assert_eq!(
                    app.promote_attachment_uploads(GROUP, "live", 13, BODY.len() as u64)
                        .unwrap(),
                    1
                );
            }
            assert_eq!(usage(&store), BODY.len() as u64);
            assert_eq!(read(&app, &request(&app, "live")), BODY);
        }
    }
}

/// Duplicate slots blocked by quota keep their only local source for later recovery.
#[test]
fn duplicate_outgoing_slots_recover_after_quota_increase() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "duplicate");
    let mut event = source("duplicate");
    event.direction = "sent".into();
    event.tags.push(event.tags[0].clone());
    app.record_app_event(&event).unwrap();
    staged(&app, "duplicate");
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "duplicate", 12, BODY.len() as u64)
            .unwrap(),
        0
    );
    assert_eq!(usage(&store), BODY.len() as u64);
    assert_eq!(
        app.recover_attachment_uploads(13, 64, 2 * BODY.len() as u64)
            .unwrap(),
        2
    );
    assert_eq!(usage(&store), 2 * BODY.len() as u64);
}

/// Full quota defers BLOB integrity reads until a copy can actually be published.
#[test]
fn blocked_recovery_does_not_scan_staged_content() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "blocked-scan");
    staged(&app, "blocked-scan");
    sent(&store, "shared-scan");
    app.protect_attachment_uploads(GROUP, "shared-scan", &source("shared-scan").tags)
        .unwrap();
    // A corrupt BLOB would fail verification. Stable full-quota passes must not read it.
    sql(&store, "UPDATE outgoing_attachment_uploads SET bytes=x'00'");
    let staged = usage(&store);
    for now in 12..22 {
        assert_eq!(app.recover_attachment_uploads(now, 64, 1).unwrap(), 0);
    }
    let quarantined: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM outgoing_attachment_uploads WHERE quarantined=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        (usage(&store), quarantined),
        (staged, 0),
        "no blocked pass read the staged bytes"
    );
    assert_eq!(app.recover_attachment_uploads(22, 64, 10000).unwrap(), 0);
    assert_eq!(usage(&store), 0);
}

/// Recovery rotates past a permanently blocked shared owner to affordable sources.
#[test]
fn outgoing_recovery_page_rotates_past_blocked_owner() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "a-blocked");
    sent(&store, "b-shared");
    sent(&store, "z-affordable");
    staged(&app, "a-blocked");
    app.protect_attachment_uploads(GROUP, "b-shared", &source("b-shared").tags)
        .unwrap();
    let mut event = source("z-affordable");
    event.direction = "sent".into();
    event.tags[0].push("filename distinct".into());
    app.record_app_event(&event).unwrap();
    let token = app
        .stage_attachment_uploads(GROUP, 3, &[BODY], 11, 10000)
        .unwrap();
    app.bind_attachment_uploads(
        &token,
        &[(serde_json::to_value(&event.tags[0]).unwrap(), digest())],
    )
    .unwrap();
    app.protect_attachment_uploads(GROUP, "z-affordable", &event.tags)
        .unwrap();
    let mut recovered = 0;
    for now in 12..18 {
        recovered += app
            .recover_attachment_uploads(now, 1, 2 * BODY.len() as u64)
            .unwrap();
    }
    assert_eq!(
        recovered, 1,
        "bounded token/history cursors must rotate past blocked owners regardless of random token order"
    );
    assert!(
        app.retained_attachment_asset(GROUP, "z-affordable", "source-z-affordable", 0, 14)
            .unwrap()
            .is_some()
    );
}

/// A durably rejected pending admission releases its reservation without waiting for TTL.
#[test]
fn rejected_pending_submission_releases_outgoing_staging() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "rejected");
    sql(
        &store,
        "DELETE FROM app_events WHERE message_id_hex='rejected'",
    );
    let mut event = source("rejected");
    event.direction = "sent".into();
    event.source_message_id_hex = None;
    event.source_epoch = None;
    store.app_storage().record_app_event(&event).unwrap();
    staged(&store.app_storage(), "rejected");
    store
        .app_storage()
        .insert_local_submission(&crate::app::local_submissions::LocalSubmission {
            group_id_hex: GROUP.into(),
            client_token: "rejected-token".into(),
            message_id_hex: "rejected".into(),
            request_hash: vec![1; 32],
            payload_hash: vec![2; 32],
            payload: Some(vec![3]),
            request_json: Some("{}".into()),
            state: 0,
            media_upload_receipt_json: None,
            outcome_json: None,
        })
        .unwrap();
    assert_eq!(
        store
            .app_storage()
            .prune_attachment_uploads(12, 64)
            .unwrap(),
        0
    );
    store
        .app_storage()
        .finish_local_submission(GROUP, "rejected-token", None)
        .unwrap();
    assert_eq!(
        store
            .app_storage()
            .prune_attachment_uploads(13, 64)
            .unwrap(),
        1
    );
    assert_eq!(usage(&store), 0);
}

/// A racing source's own ciphertext reservation is released by atomic outgoing promotion.
#[test]
fn outgoing_promotion_credits_its_own_partial_at_exact_capacity() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "partial-race");
    let asset = request(&app, "partial-race");
    let job = app
        .claim_attachment_acquisition(&asset, 11, 100)
        .unwrap()
        .unwrap();
    assert!(checkpoint(&app, &job, &partial_identity(100), 0, b"prefix", 11).unwrap());
    staged(&app, "partial-race");
    assert_eq!(
        app.promote_attachment_uploads(GROUP, "partial-race", 12, BODY.len() as u64)
            .unwrap(),
        1
    );
    assert_eq!(partial_usage(&store), 0);
    assert_eq!(usage(&store), BODY.len() as u64);
    assert_eq!(read(&app, &asset), BODY);
}

/// Outer rollback discards callbacks; optional promotion faults cannot undo a commit.
#[test]
fn outgoing_retention_waits_for_outer_commit_and_preserves_source_on_fault() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "seed");
    bound(&app, "projection");
    let mut event = source("projection");
    event.direction = "sent".into();
    let rolled_back: StorageResult<()> = store.connection.with_transaction(|| {
        app.record_app_event(&event)?;
        app.retain_attachment_uploads_after_commit(GROUP, "projection", 12, 10000);
        assert_eq!(
            store
                .lock()?
                .query_row(
                    "SELECT count(*) FROM outgoing_attachment_upload_owners",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .storage()?,
            0
        );
        Err(invalid("generated outer rollback"))
    });
    assert_failed_with(rolled_back, "generated outer rollback");
    // A callback the rollback kept would run after the next commit, which now
    // records the message, and would retain its upload.
    store
        .connection
        .with_transaction(|| app.record_app_event(&event).map(drop))
        .unwrap();
    assert!(
        app.retained_attachment_asset(GROUP, "projection", "source-projection", 0, 12)
            .unwrap()
            .is_none(),
        "the rollback discarded the retention callback"
    );
    sql(
        &store,
        "CREATE TRIGGER fail_optional_copy BEFORE INSERT ON retained_attachment_bytes BEGIN SELECT RAISE(ABORT,'generated copy fault'); END;",
    );
    store
        .connection
        .with_transaction(|| {
            app.record_app_event(&event)?;
            app.retain_attachment_uploads_after_commit(GROUP, "projection", 12, 10000);
            assert_eq!(
                store
                    .lock()?
                    .query_row(
                        "SELECT count(*) FROM outgoing_attachment_upload_owners",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .storage()?,
                0
            );
            Ok::<_, StorageError>(())
        })
        .unwrap();
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM app_events WHERE message_id_hex='projection'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(
        app.retained_attachment_asset(GROUP, "projection", "source-projection", 0, 12)
            .unwrap()
            .is_none()
    );
    sql(&store, "DROP TRIGGER fail_optional_copy");
    assert_eq!(app.recover_attachment_uploads(13, 64, 10000).unwrap(), 1);
    assert_eq!(read(&app, &request(&app, "projection")), BODY);
}

/// Source identity repairs the post-commit/pre-owner gap even after TTL and encrypted reopen.
#[test]
fn ownerless_pending_and_confirmed_uploads_survive_ttl_and_recover() {
    for pending in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let key = SqlCipherKey::raw([0x37; 32]);
        let path = dir.path().join("account.sqlite");
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        seed(&store, "seed");
        let mut event = source("crash-gap");
        event.direction = "sent".into();
        if pending {
            event.source_message_id_hex = None;
            event.source_epoch = None;
        }
        store.app_storage().record_app_event(&event).unwrap();
        bound(&store.app_storage(), "crash-gap");
        store.close().unwrap();
        let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let app = store.app_storage();
        let now = 11 + 8 * 24 * 3600;
        assert_eq!(app.prune_attachment_uploads(now, 64).unwrap(), 0);
        if pending {
            assert_eq!(app.recover_attachment_uploads(now, 64, 10000).unwrap(), 0);
            sent(&store, "crash-gap");
        }
        assert_eq!(app.recover_attachment_uploads(now, 64, 10000).unwrap(), 1);
        assert_eq!(read(&app, &request(&app, "crash-gap")), BODY);
    }
}

/// A poisoned shared upload releases bytes and settles every live slot before pruning metadata.
#[test]
fn corrupt_shared_upload_is_quarantined_without_reacquisition() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for message in ["a-poison", "b-poison", "z-valid"] {
        sent(&store, message);
    }
    staged(&app, "a-poison");
    app.protect_attachment_uploads(GROUP, "b-poison", &source("b-poison").tags)
        .unwrap();
    sql(&store, "UPDATE outgoing_attachment_uploads SET bytes=x'00'");
    let mut valid = source("z-valid");
    valid.direction = "sent".into();
    valid.tags[0].push("filename distinct".into());
    app.record_app_event(&valid).unwrap();
    let tokens = app
        .stage_attachment_uploads(GROUP, 3, &[BODY], 11, 10000)
        .unwrap();
    app.bind_attachment_uploads(
        &tokens,
        &[(serde_json::to_value(&valid.tags[0]).unwrap(), digest())],
    )
    .unwrap();
    assert_eq!(app.recover_attachment_uploads(12, 64, 10000).unwrap(), 1);
    for message in ["a-poison", "b-poison"] {
        assert_eq!(
            transfer(&app, message, true).state,
            AttachmentTransferState::CompletedUnretained
        );
    }
    assert_eq!(usage(&store), BODY.len() as u64);
    assert_eq!(app.prune_attachment_uploads(13, 64).unwrap(), 1);
    assert!(
        app.attachment_transfer_candidates(100, 64, true)
            .unwrap()
            .is_empty()
    );
}

/// Accepted pending and confirmed sources survive cleanup when optional owner INSERT fails.
#[test]
fn ownerless_committed_sources_survive_both_abandonment_paths() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ownerless.sqlite");
    let key = SqlCipherKey::raw([0x39; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&store, "seed");
    for (id, pending) in [("pending-ownerless", true), ("confirmed-ownerless", false)] {
        let mut event = source(id);
        event.direction = "sent".into();
        if pending {
            event.source_message_id_hex = None;
            event.source_epoch = None;
        }
        store.app_storage().record_app_event(&event).unwrap();
        let token = bound(&store.app_storage(), id);
        sql(
            &store,
            "CREATE TRIGGER fail_owner BEFORE INSERT ON outgoing_attachment_upload_owners BEGIN SELECT RAISE(ABORT,'generated owner fault'); END;",
        );
        assert_failed_with(
            store
                .app_storage()
                .protect_attachment_uploads(GROUP, id, &event.tags),
            "generated owner fault",
        );
        sql(&store, "DROP TRIGGER fail_owner");
        store
            .app_storage()
            .abandon_attachment_uploads(&[token])
            .unwrap();
        store
            .app_storage()
            .abandon_bound_attachment_uploads(GROUP, &[selected(id).slot])
            .unwrap();
    }
    assert_eq!(usage(&store), 2 * BODY.len() as u64);
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    sent(&store, "pending-ownerless");
    assert_eq!(app.recover_attachment_uploads(20, 64, 10000).unwrap(), 2);
    assert_eq!(read(&app, &request(&app, "pending-ownerless")), BODY);
    assert_eq!(read(&app, &request(&app, "confirmed-ownerless")), BODY);
}

/// Recovery advances through a raw indexed page even when every inspected source is ineligible.
#[test]
fn outgoing_recovery_advances_past_received_history_without_scanning_it_all() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "seed");
    for index in 0..100 {
        app.record_app_event(&source(&format!("received-{index:03}")))
            .unwrap();
    }
    sent(&store, "zz-outgoing");
    let token = bound(&app, "zz-outgoing");
    assert_eq!(app.recover_attachment_uploads(20, 4, 10000).unwrap(), 0);
    let first_cursor: String = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT recovery_message_id_hex FROM outgoing_attachment_uploads WHERE token=?1",
            [&token],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        !first_cursor.is_empty(),
        "zero-eligible pages still advance"
    );
    assert!(
        first_cursor.as_str() < "received-010",
        "at most four raw identities were inspected"
    );
    let mut recovered = 0;
    for _ in 0..30 {
        recovered += app.recover_attachment_uploads(20, 4, 10000).unwrap();
    }
    assert_eq!(recovered, 1);
    assert_eq!(read(&app, &request(&app, "zz-outgoing")), BODY);
    let plan:String=store.lock().unwrap().query_row("EXPLAIN QUERY PLAN SELECT message_id_hex,attachment_index FROM attachment_history WHERE group_id_hex=?1 AND source_epoch=3 AND slot_json=?2 AND (message_id_hex,attachment_index)>(?3,0) ORDER BY message_id_hex,attachment_index LIMIT 4",params![GROUP,serde_json::to_string(&selected("zz-outgoing").slot).unwrap(),"received-000"],|row|row.get(3)).unwrap();
    assert!(
        plan.contains("idx_attachment_history_outgoing_slot"),
        "descriptor paging must use the ordered seek index: {plan}"
    );
}

/// Interleaved descriptors must not lose owners when a shared page reaches its source limit.
#[test]
fn outgoing_recovery_preserves_interleaved_descriptor_fairness() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "seed");
    let mut slots = Vec::new();
    for (name, ids) in [
        ("first", ["a", "b", "c", "z"]),
        ("second", ["d", "e", "f", "y"]),
    ] {
        for id in ids {
            let mut event = source(id);
            event.direction = "sent".into();
            event.tags[0].push(format!("filename {name}"));
            app.record_app_event(&event).unwrap();
            if id == ids[0] {
                slots.push((serde_json::to_value(&event.tags[0]).unwrap(), digest()));
            }
        }
    }
    let tokens = app
        .stage_attachment_uploads(GROUP, 3, &[BODY, BODY], 11, 10000)
        .unwrap();
    app.bind_attachment_uploads(&tokens, &slots).unwrap();
    for now in 12..28 {
        assert_eq!(
            app.recover_attachment_uploads(now, 2, 2 * BODY.len() as u64)
                .unwrap(),
            0
        );
    }
    let count: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM attachment_acquisition WHERE state=4 AND body_completed=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 8,
        "every blocked owner must be visited; cursor advancement must not discard unselected candidates"
    );
    for now in 28..44 {
        app.recover_attachment_uploads(now, 2, 10000).unwrap();
    }
    for id in ["a", "b", "c", "d", "e", "f", "y", "z"] {
        let asset = app
            .retained_attachment_asset(GROUP, id, &format!("source-{id}"), 0, 44)
            .unwrap()
            .unwrap();
        assert_eq!(read(&app, &asset.reference), BODY);
    }
}

/// Host-managed automatic demand, queued candidates and final HTTP admission all prefer staged bytes.
#[test]
fn outgoing_staging_blocks_all_network_routes_after_promotion_fault() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "managed");
    staged(&app, "managed");
    sql(
        &store,
        "CREATE TRIGGER fail_bytes BEFORE INSERT ON retained_attachment_bytes BEGIN SELECT RAISE(ABORT,'generated promotion fault'); END;",
    );
    assert_failed_with(
        app.promote_attachment_uploads(GROUP, "managed", 12, 10000),
        "generated promotion fault",
    );
    let policy = AttachmentDownloadPolicy {
        automatic: true,
        retained_bytes: 10000,
        disk_reserve: 0,
        transfer_limit: 1024,
    };
    let (_, admitted, _) = app
        .request_automatic_attachment(GROUP, &selected("managed"), digest(), 12, (&policy, true))
        .unwrap();
    assert!(
        !admitted,
        "screen rendering must not reacquire staged outgoing bytes"
    );
    let asset = request(&app, "managed");
    app.promote_attachment_demand(&asset, 12).unwrap();
    assert!(
        app.attachment_transfer_candidates(12, 32, true)
            .unwrap()
            .is_empty()
    );
    assert!(
        app.attachment_transfer_candidates(12, 32, false)
            .unwrap()
            .is_empty()
    );
    let job = app
        .claim_attachment_acquisition(&asset, 12, 100)
        .unwrap()
        .unwrap();
    assert!(
        !app.begin_attachment_network_attempt(&job, 12).unwrap(),
        "final race fence must reject HTTP even for an already claimed explicit job"
    );
    sql(&store, "DROP TRIGGER fail_bytes");
    assert_eq!(app.recover_attachment_uploads(13, 64, 10000).unwrap(), 1);
    assert_eq!(read(&app, &asset), BODY);
}

/// A legacy upload, staged in the database, still owes the legacy body
/// migration work: its promotion copies the body in as a legacy one, so the
/// migration may not latch finished while one exists (mdk#2923 §4).
#[test]
fn a_legacy_upload_keeps_legacy_attachment_work_owed() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sent(&store, "legacy-upload");
    assert!(!app.has_legacy_attachment_work().unwrap());
    app.stage_attachment_uploads(GROUP, 3, &[BODY], 11, 10000)
        .unwrap();
    assert!(app.has_legacy_attachment_work().unwrap());
    assert!(!app.has_file_backed_uploads().unwrap());
}

/// A rebind moves staged uploads to a newer epoch together with their
/// descriptors, so the message sent at that epoch finds its upload. A plain
/// bind keeps the staged epoch, and a batch with a body that does not match
/// moves no row at all.
#[test]
fn outgoing_rebind_moves_the_epoch_with_the_descriptor() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    sent(&store, "rebound");
    let app = store.app_storage();
    let slot = selected("rebound").slot;
    // Staged at epoch 2, the upload a commit overtook: the message sent at
    // epoch 3 does not match it.
    let tokens = app
        .stage_attachment_uploads(GROUP, 2, &[BODY, BODY], 11, 10000)
        .unwrap();
    let slots = [(slot.clone(), digest()), (slot.clone(), digest())];
    app.bind_attachment_uploads(&tokens, &slots).unwrap();
    assert!(
        !app.attachment_source_has_upload(GROUP, "rebound", 0)
            .unwrap()
    );
    assert!(
        app.rebind_attachment_uploads(
            &tokens,
            GROUP,
            3,
            &[(slot.clone(), digest()), (slot, [0; 32])]
        )
        .is_err()
    );
    assert!(
        !app.attachment_source_has_upload(GROUP, "rebound", 0)
            .unwrap()
    );
    app.rebind_attachment_uploads(&tokens, GROUP, 3, &slots)
        .unwrap();
    assert!(
        app.attachment_source_has_upload(GROUP, "rebound", 0)
            .unwrap()
    );
}

/// A rebind for the `ReInit` successor that replaced the staged group moves
/// the uploads to that group, so the message sent there finds its upload,
/// even at the epoch number the uploads were staged at (mdk#4194).
#[test]
fn outgoing_rebind_moves_the_upload_to_the_successor_group() {
    const PREDECESSOR: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    let store = SqliteAccountStorage::in_memory().unwrap();
    sent(&store, "rebound");
    sql(
        &store,
        &format!(
            "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES('{PREDECESSOR}','',0)"
        ),
    );
    let app = store.app_storage();
    let slots = [(selected("rebound").slot, digest())];
    let tokens = app
        .stage_attachment_uploads(PREDECESSOR, 3, &[BODY], 11, 10000)
        .unwrap();
    app.bind_attachment_uploads(&tokens, &slots).unwrap();
    assert!(
        !app.attachment_source_has_upload(GROUP, "rebound", 0)
            .unwrap()
    );
    app.rebind_attachment_uploads(&tokens, GROUP, 3, &slots)
        .unwrap();
    assert!(
        app.attachment_source_has_upload(GROUP, "rebound", 0)
            .unwrap()
    );
}

/// A rebind that fails on its second row inside a caller's transaction leaves
/// the first row as it was, even when the caller goes on and commits: the
/// batch moves together or not at all.
#[test]
fn a_failed_rebind_inside_a_committed_transaction_moves_no_row() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    sent(&store, "rebound");
    let app = store.app_storage();
    let slot = selected("rebound").slot;
    let tokens = app
        .stage_attachment_uploads(GROUP, 2, &[BODY, BODY], 11, 10000)
        .unwrap();
    let slots = [(slot.clone(), digest()), (slot.clone(), digest())];
    app.bind_attachment_uploads(&tokens, &slots).unwrap();
    let committed: StorageResult<()> = app.connection.with_transaction(|| {
        assert!(
            app.rebind_attachment_uploads(
                &tokens,
                GROUP,
                3,
                &[(slot.clone(), digest()), (slot, [0; 32])]
            )
            .is_err()
        );
        Ok(())
    });
    committed.unwrap();
    assert!(
        !app.attachment_source_has_upload(GROUP, "rebound", 0)
            .unwrap(),
        "the first row kept its staged epoch"
    );
    app.rebind_attachment_uploads(&tokens, GROUP, 3, &slots)
        .unwrap();
    assert!(
        app.attachment_source_has_upload(GROUP, "rebound", 0)
            .unwrap()
    );
}

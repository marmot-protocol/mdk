//! Promotion invariants at the durable owner, using a controlled clock.
use super::*;

/// Durable counters and ownership compared across joins.
#[derive(Debug, PartialEq, Eq)]
struct Budget(i64, i64, i64, i64, i64, Option<i64>, Option<Vec<u8>>, i64);

/// Snapshot every retry/lease/body field which join is forbidden to reset.
fn budget(store: &SqliteAccountStorage, asset: &AttachmentAssetRef) -> Budget {
    store.lock().unwrap().query_row(
        "SELECT attempts,acquisition_attempts,network_attempts,body_completed,retry_not_before,due,attempt,progress_epoch FROM attachment_acquisition WHERE token=?1",
        [&asset.token], |r| Ok(Budget(r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?)),
    ).unwrap()
}

/// Ten joins in every live state preserve all budgets, backoff and attempt ownership.
#[test]
fn explicit_join_preserves_queued_retry_and_fetching_budgets() {
    for state in [0, 1, 2] {
        let (store, app, asset) = requested("join");
        execute(
            &store,
            "UPDATE attachment_acquisition SET state=?2,due=100,attempt=CASE WHEN ?2=1 THEN randomblob(16) ELSE NULL END,attempts=2,automatic_history=1,acquisition_attempts=2,network_attempts=7,retry_not_before=100,progress_epoch=9 WHERE token=?1",
            params![asset.token, state],
        );
        let before = budget(&store, &asset);
        for now in 20..30 {
            assert_eq!(
                app.request_explicit_attachment(GROUP, &selected("join"), digest(), now)
                    .unwrap(),
                AttachmentDemand::Requested(asset.clone())
            );
            assert_eq!(budget(&store, &asset), before);
            assert!(candidates(&app, now, true).is_empty());
            assert_no_claim(&app, &asset, now, 200);
        }
        assert!(app.attachment_request_is_explicit(&asset).unwrap());
        assert_eq!(candidates(&app, 100, false), vec![asset]);
    }
}

/// A paused automatic job regains admission without bypassing its future backoff.
#[test]
fn permission_paused_promotion_preserves_backoff_and_counters() {
    let (store, app, asset) = requested("paused");
    execute(
        &store,
        "UPDATE attachment_acquisition SET state=2,due=100,automatic_history=1,acquisition_attempts=2,network_attempts=7 WHERE token=?1",
        [&asset.token],
    );
    app.park_attachment_permission(&asset).unwrap();
    assert!(app.promote_attachment_demand(&asset, 20).unwrap());
    let after = budget(&store, &asset);
    assert_eq!(after.1, 2);
    assert_eq!(after.2, 7);
    assert_eq!(after.4, 100);
    assert_eq!(after.5, Some(100));
    assert!(!app.promote_attachment_demand(&asset, 21).unwrap());
    assert!(candidates(&app, 99, false).is_empty());
    assert_eq!(candidates(&app, 100, false), vec![asset]);
}

/// Cancellation, hard-ceiling size failures, completed bodies and exhaustion cannot be rearmed by joins.
#[test]
fn promotion_rejects_terminal_and_suppressed_sources() {
    let hard_ceiling_exact =
        format!("state=4,due=NULL,size_blocked_max={MAX_RETAINED_FILE_ATTACHMENT_BYTES}");
    let hard_ceiling_above = format!(
        "state=4,due=NULL,size_blocked_max={}",
        MAX_RETAINED_FILE_ATTACHMENT_BYTES + 1
    );
    for clause in [
        "cancelled=1,state=4,due=NULL",
        "state=4,due=NULL",
        "body_completed=1",
        "automatic_history=1,acquisition_attempts=4",
        "automatic_history=1,network_attempts=64",
        "state=5,permission_paused=0,due=NULL",
        "state=0,size_blocked_max=1",
        "state=4,due=NULL,size_blocked_max=-1",
        "state=4,due=NULL,size_blocked_max=64,storage_blocked_headroom=1024",
        "state=4,due=NULL,size_blocked_max=64,automatic_history=1,acquisition_attempts=4",
        "state=4,due=NULL,size_blocked_max=64,automatic_history=1,network_attempts=64",
        hard_ceiling_exact.as_str(),
        hard_ceiling_above.as_str(),
    ] {
        let (store, app, asset) = requested("terminal");
        store
            .lock()
            .unwrap()
            .execute(
                &format!("UPDATE attachment_acquisition SET {clause} WHERE token=?1"),
                [&asset.token],
            )
            .unwrap();
        let before = budget(&store, &asset);
        assert!(!app.promote_attachment_demand(&asset, 20).unwrap());
        assert_eq!(budget(&store, &asset), before);
        assert!(!app.attachment_request_is_explicit(&asset).unwrap());
    }
    let (store, app, asset) = requested("removed");
    app.remove_attachment_reference(&asset).unwrap();
    assert!(!app.promote_attachment_demand(&asset, 20).unwrap());
    assert_eq!(
        app.request_explicit_attachment(GROUP, &selected("removed"), digest(), 20)
            .unwrap(),
        AttachmentDemand::Suppressed
    );
    let AttachmentDemand::Requested(recovered) = app
        .request_attachment_download_again(GROUP, &selected("removed"), digest(), 21)
        .unwrap()
    else {
        panic!("deliberate recovery")
    };
    assert!(app.attachment_request_is_explicit(&recovered).unwrap());

    // A completed slot coalesces explicit demand without queuing its bytes again.
    seed(&store, "ready");
    let ready = request(&app, "ready");
    publish(&app, &ready);
    let before = budget(&store, &ready);
    assert_eq!(
        app.request_explicit_attachment(GROUP, &selected("ready"), digest(), 20)
            .unwrap(),
        AttachmentDemand::Requested(ready.clone())
    );
    assert_eq!(budget(&store, &ready), before);
    assert_read(&app, &ready);
    assert_no_claim(&app, &ready, 20, 100);
}

/// Source validity and account-store incarnation are checked inside promotion.
#[test]
fn promotion_rejects_expired_hidden_pending_and_foreign_sources() {
    // Existing automatic jobs bypass lower admission, so the explicit wrapper
    // must revalidate the caller's selected source before promoting that job.
    let (store, app, automatic) = requested("selected");
    let before = budget(&store, &automatic);
    for field in ["source", "epoch", "slot"] {
        let mut stale = selected("selected");
        match field {
            "source" => stale.source_message_id_hex = "another-source".into(),
            "epoch" => stale.source_epoch = Some(4),
            "slot" => stale.slot = serde_json::json!({"stale":"slot"}),
            _ => unreachable!(),
        }
        assert_eq!(
            app.request_explicit_attachment(GROUP, &stale, digest(), 20)
                .unwrap(),
            AttachmentDemand::Unavailable,
            "{field}"
        );
        assert!(!app.attachment_request_is_explicit(&automatic).unwrap());
        assert_eq!(budget(&store, &automatic), before);
    }
    assert_eq!(
        app.request_explicit_attachment(GROUP, &selected("selected"), digest(), 21)
            .unwrap(),
        AttachmentDemand::Requested(automatic.clone())
    );
    assert!(app.attachment_request_is_explicit(&automatic).unwrap());
    for (mutation, promoted) in [
        // The unchanged source promotes: the fixture is sound.
        ("SELECT 1", true),
        ("UPDATE attachment_acquisition SET expires_at=20", false),
        ("UPDATE attachment_history SET visible=0", false),
        ("UPDATE account_groups SET pending_confirmation=1", false),
        ("UPDATE attachment_history SET source_epoch=4", false),
    ] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        seed(&store, "stale");
        let asset = request(&store.app_storage(), "stale");
        sql(&store, mutation);
        assert_eq!(
            store
                .app_storage()
                .promote_attachment_demand(&asset, 20)
                .unwrap(),
            promoted,
            "{mutation}"
        );
    }
    // A reference from another store incarnation names this store's token
    // and is still refused.
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "foreign");
    let asset = request(&store.app_storage(), "foreign");
    let foreign = AttachmentAssetRef {
        store_epoch: vec![0; 16],
        token: asset.token.clone(),
    };
    assert!(
        !store
            .app_storage()
            .promote_attachment_demand(&foreign, 20)
            .unwrap()
    );
    assert!(
        !store
            .app_storage()
            .attachment_request_is_explicit(&asset)
            .unwrap()
    );
}

/// The tapped seventh item wins the next admission without preempting a live lease.
#[test]
fn seventh_backlog_promotion_preserves_single_owner_and_retry_positive_control() {
    let (store, app) = memory();
    let mut assets = Vec::new();
    for n in 0..7 {
        let name = format!("file-{n}");
        seed(&store, &name);
        assets.push(request(&app, &name));
    }
    let running = claim(&app, &assets[0], 12, 100);
    let before = budget(&store, &assets[0]);
    assert!(app.promote_attachment_demand(&assets[6], 20).unwrap());
    assert_eq!(candidates(&app, 20, true)[0], assets[6]);
    assert_eq!(budget(&store, &assets[0]), before);
    let tapped = claim(&app, &assets[6], 20, 100);
    assert_no_claim(&app, &assets[6], 21, 100);
    assert!(app.attachment_transfer_is_active(&running, 21).unwrap());
    assert!(app.promote_attachment_demand(&assets[0], 21).unwrap());
    assert!(app.attachment_transfer_is_active(&running, 21).unwrap());
    app.cancel_attachment_acquisition(&assets[6]).unwrap();
    assert!(!app.promote_attachment_demand(&assets[6], 22).unwrap());
    assert!(!app.attachment_transfer_is_active(&tapped, 22).unwrap());
    assert!(app.explicitly_retry_attachment(&assets[6], 23).unwrap());
    assert_eq!(budget(&store, &assets[6]).1, 0);
}

/// Durable promotion survives restart without moving the retry deadline.
#[test]
fn promotion_survives_encrypted_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("promotion.sqlite");
    let key = SqlCipherKey::raw([0x3c; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&store, "restart");
    let asset = request(&store.app_storage(), "restart");
    execute(
        &store,
        "UPDATE attachment_acquisition SET state=2,due=100,retry_not_before=100,automatic_history=1,acquisition_attempts=2,network_attempts=7 WHERE token=?1",
        [&asset.token],
    );
    let before = budget(&store, &asset);
    assert!(
        store
            .app_storage()
            .promote_attachment_demand(&asset, 20)
            .unwrap()
    );
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert_eq!(budget(&store, &asset), before);
    assert!(
        store
            .app_storage()
            .attachment_request_is_explicit(&asset)
            .unwrap()
    );
    assert!(
        store
            .app_storage()
            .attachment_transfer_candidates(99, 64, false)
            .unwrap()
            .is_empty()
    );
}

/// An already admitted final attempt may be promoted without funding another one.
#[test]
fn active_budget_ceiling_promotion_preserves_partials_and_progress() {
    let (store, app, asset) = requested("last");
    let job = claim(&app, &asset, 12, 100);
    checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=64,progress_received=3,progress_total=10,progress_phase=1 WHERE token=?1",
        [&asset.token],
    );
    let before = budget(&store, &asset);
    assert!(app.promote_attachment_demand(&asset, 20).unwrap());
    assert_eq!(budget(&store, &asset), before);
    assert_eq!(partial_usage(&store), 3);
    let status = transfer(&app, "last", false);
    assert_eq!(status.received, 3);
    assert_eq!(status.total, Some(10));
    assert_eq!(status.state, AttachmentTransferState::Downloading);
    assert_eq!(
        scalar::<i64>(
            &store,
            "SELECT progress_phase FROM attachment_acquisition WHERE token=?1",
            [&asset.token]
        ),
        1
    );
    assert!(app.attachment_transfer_is_active(&job, 20).unwrap());
    assert!(!app.begin_attachment_network_attempt(&job, 20).unwrap());
}

/// Failure in the promotion write rolls back initial demand creation as well.
#[test]
fn initial_explicit_demand_rolls_back_on_promotion_failure() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "fresh");
    sql(
        &store,
        "CREATE TRIGGER fail_promotion BEFORE UPDATE OF explicit_request ON attachment_acquisition BEGIN SELECT RAISE(ABORT,'injected promotion failure'); END;",
    );
    assert_failed_with(
        store
            .app_storage()
            .request_explicit_attachment(GROUP, &selected("fresh"), digest(), 20),
        "injected promotion failure",
    );
    let count: i64 = store
        .lock()
        .unwrap()
        .query_row("SELECT count(*) FROM attachment_acquisition", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

/// Relay echoes and timeline rebuilds cannot erase the persisted tapped order.
#[test]
fn explicit_priority_survives_same_source_reprojection() {
    let (store, app) = memory();
    seed(&store, "first");
    seed(&store, "second");
    let a = request(&app, "first");
    let b = request(&app, "second");
    assert!(app.promote_attachment_demand(&a, 20).unwrap());
    assert!(app.promote_attachment_demand(&b, 21).unwrap());
    sql(
        &store,
        "UPDATE attachment_history SET received_at=99 WHERE message_id_hex='first';",
    );
    assert_eq!(candidates(&app, 22, true), vec![b, a]);
}

/// Revocation racing promotion cannot refund the final still-running claim.
#[test]
fn pause_promotion_race_keeps_live_claim_charged_in_both_orders() {
    for pause_first in [false, true] {
        let (store, app, asset) = requested("race");
        app.enable_attachment_automatic_history(&asset).unwrap();
        let job = claim(&app, &asset, 11, 100);
        sql(
            &store,
            "UPDATE attachment_acquisition SET acquisition_attempts=4,network_attempts=12",
        );
        if pause_first {
            app.pause_automatic_attachments(12).unwrap();
        }
        assert!(app.promote_attachment_demand(&asset, 13).unwrap());
        if !pause_first {
            app.pause_automatic_attachments(14).unwrap();
        }
        assert!(app.fail_attachment_acquisition(&job, Some(30)).unwrap());
        let (acquisitions, network): (u64, u64) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT acquisition_attempts,network_attempts FROM attachment_acquisition",
                [],
                |r| Ok((nonnegative(r, 0)?, nonnegative(r, 1)?)),
            )
            .unwrap();
        assert_eq!((acquisitions, network), (4, 12));
        assert_no_claim(&app, &asset, 100, 200);
        assert_transfer(&app, "race", true, AttachmentTransferState::RetryExhausted);
    }
}

/// Automatic size-cap refusals project as `PolicyBlocked(SizeLimit)` and promote
/// via `promote_attachment_demand` / `request_explicit_attachment` without
/// resetting budgets or backoff, whereas explicit or hard-ceiling size failures
/// project as `Failed` (`policy_block_reason: None`), survive encrypted reopen,
/// refuse promotion/cap-raise readmission, and require deliberate Retry.
#[test]
fn automatic_size_cap_promotes_while_hard_ceiling_stays_failed_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("size_policy_distinction.sqlite");
    let key = SqlCipherKey::raw([0x4d; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();

    // 1. Automatic size-cap block (< MAX_RETAINED_FILE_ATTACHMENT_BYTES)
    seed(&store, "auto-cap");
    let auto_asset = request(&app, "auto-cap");
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=1,network_attempts=3,retry_not_before=80 WHERE token=?1",
        [&auto_asset.token],
    );
    let auto_job = claim(&app, &auto_asset, 12, 100);
    app.block_attachment_size_policy(&auto_job, 64, 15).unwrap();

    let auto_status = transfer(&app, "auto-cap", true);
    assert_eq!(auto_status.state, AttachmentTransferState::PolicyBlocked);
    assert_eq!(
        auto_status.policy_block_reason,
        Some(crate::PolicyBlockReason::SizeLimit)
    );

    // 2. Explicit hard-ceiling failure (explicit_request=1, >= 900 MiB)
    seed(&store, "explicit-hard");
    let AttachmentDemand::Requested(explicit_asset) = app
        .request_explicit_attachment(GROUP, &selected("explicit-hard"), digest(), 12)
        .unwrap()
    else {
        panic!("expected explicit demand");
    };
    let explicit_job = claim(&app, &explicit_asset, 12, 100);
    app.block_attachment_size_policy(&explicit_job, MAX_RETAINED_FILE_ATTACHMENT_BYTES, 15)
        .unwrap();

    let explicit_status = transfer(&app, "explicit-hard", true);
    assert_eq!(explicit_status.state, AttachmentTransferState::Failed);
    assert_eq!(explicit_status.policy_block_reason, None);

    // 3. Explicit hard-ceiling failure with u64::MAX clamps cleanly instead of erroring
    seed(&store, "explicit-overflow");
    let AttachmentDemand::Requested(overflow_asset) = app
        .request_explicit_attachment(GROUP, &selected("explicit-overflow"), digest(), 12)
        .unwrap()
    else {
        panic!("expected explicit demand");
    };
    let overflow_job = claim(&app, &overflow_asset, 12, 100);
    app.block_attachment_size_policy(&overflow_job, u64::MAX, 15)
        .unwrap();
    let overflow_status = transfer(&app, "explicit-overflow", true);
    assert_eq!(overflow_status.state, AttachmentTransferState::Failed);
    assert_eq!(overflow_status.policy_block_reason, None);

    // 4. Automatic row that hit >= 900 MiB hard ceiling (even with exhausted budget
    //    or a mid-flight permission pause) projects as Failed (not PolicyBlocked,
    //    not RetryExhausted, and not Paused).
    seed(&store, "auto-hard");
    let auto_hard_asset = request(&app, "auto-hard");
    let auto_hard_job = claim(&app, &auto_hard_asset, 12, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=64,permission_paused=1 WHERE token=?1",
        [&auto_hard_asset.token],
    );
    app.block_attachment_size_policy(&auto_hard_job, MAX_RETAINED_FILE_ATTACHMENT_BYTES, 15)
        .unwrap();
    let auto_hard_status = transfer(&app, "auto-hard", true);
    assert_eq!(auto_hard_status.state, AttachmentTransferState::Failed);
    assert_eq!(auto_hard_status.policy_block_reason, None);

    // 5. Legacy/corrupt row with explicit_request=1 and size_blocked_max < 900 MiB
    //    still projects as Failed (not automatic PolicyBlocked).
    seed(&store, "explicit-legacy-small");
    let AttachmentDemand::Requested(legacy_asset) = app
        .request_explicit_attachment(GROUP, &selected("explicit-legacy-small"), digest(), 12)
        .unwrap()
    else {
        panic!("expected explicit demand");
    };
    execute(
        &store,
        "UPDATE attachment_acquisition SET state=4,due=NULL,size_blocked_max=64 WHERE token=?1",
        [&legacy_asset.token],
    );
    let legacy_status = transfer(&app, "explicit-legacy-small", true);
    assert_eq!(legacy_status.state, AttachmentTransferState::Failed);
    assert_eq!(legacy_status.policy_block_reason, None);

    // Close and reopen the encrypted database to prove both states survive reopen.
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();

    let reopened_auto = transfer(&app, "auto-cap", true);
    assert_eq!(reopened_auto.state, AttachmentTransferState::PolicyBlocked);
    assert_eq!(
        reopened_auto.policy_block_reason,
        Some(crate::PolicyBlockReason::SizeLimit)
    );
    for failed_msg in [
        "explicit-hard",
        "explicit-overflow",
        "auto-hard",
        "explicit-legacy-small",
    ] {
        let reopened = transfer(&app, failed_msg, true);
        assert_eq!(
            reopened.state,
            AttachmentTransferState::Failed,
            "{failed_msg}"
        );
        assert_eq!(reopened.policy_block_reason, None, "{failed_msg}");
    }

    // Raising the automatic transfer cap must NOT readmit any hard-ceiling or explicit row.
    app.set_attachment_download_policy(&policy(true, 128), 18)
        .unwrap();
    assert_eq!(
        transfer(&app, "auto-cap", true).state,
        AttachmentTransferState::Queued
    );
    for failed_msg in [
        "explicit-hard",
        "explicit-overflow",
        "auto-hard",
        "explicit-legacy-small",
    ] {
        assert_eq!(
            transfer(&app, failed_msg, true).state,
            AttachmentTransferState::Failed,
            "cap increase must not readmit {failed_msg}"
        );
    }

    // Readmission respects retry_not_before (80): no claim before 80, claim succeeds at 80.
    assert!(candidates(&app, 18, true).is_empty());
    assert!(candidates(&app, 79, true).is_empty());
    assert_no_claim(&app, &auto_asset, 18, 100);
    assert_no_claim(&app, &auto_asset, 79, 100);
    assert_eq!(candidates(&app, 80, true), vec![auto_asset.clone()]);

    // Re-block auto-cap and verify explicit promotion through request_explicit_attachment.
    let auto_job = claim(&app, &auto_asset, 80, 160);
    app.block_attachment_size_policy(&auto_job, 128, 81)
        .unwrap();
    assert_eq!(
        transfer(&app, "auto-cap", true).policy_block_reason,
        Some(crate::PolicyBlockReason::SizeLimit)
    );
    execute(
        &store,
        "UPDATE attachment_acquisition SET retry_not_before=95 WHERE token=?1",
        [&auto_asset.token],
    );
    let before_auto = budget(&store, &auto_asset);
    assert_eq!(
        app.request_explicit_attachment(GROUP, &selected("auto-cap"), digest(), 82)
            .unwrap(),
        AttachmentDemand::Requested(auto_asset.clone())
    );
    assert!(app.attachment_request_is_explicit(&auto_asset).unwrap());
    let promoted = transfer(&app, "auto-cap", true);
    assert_eq!(promoted.state, AttachmentTransferState::Queued);
    assert_eq!(promoted.policy_block_reason, None);
    let after_auto = budget(&store, &auto_asset);
    assert_eq!(after_auto.1, before_auto.1, "acquisition budget preserved");
    assert_eq!(after_auto.2, before_auto.2, "network budget preserved");
    assert_eq!(
        after_auto.4, before_auto.4,
        "existing retry_not_before preserved"
    );
    assert_eq!(
        after_auto.5,
        Some(95),
        "due respects existing retry_not_before"
    );
    let size_max: Option<i64> = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT size_blocked_max FROM attachment_acquisition WHERE token=?1",
            [&auto_asset.token],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(size_max, None);

    // Explicit hard-ceiling rows refuse promotion via both promote_attachment_demand
    // and request_explicit_attachment, staying Failed with zero due candidates.
    for (msg, asset) in [
        ("explicit-hard", &explicit_asset),
        ("explicit-overflow", &overflow_asset),
        ("auto-hard", &auto_hard_asset),
        ("explicit-legacy-small", &legacy_asset),
    ] {
        assert!(
            !app.promote_attachment_demand(asset, 82).unwrap(),
            "promote must refuse {msg}"
        );
        assert_eq!(
            app.request_explicit_attachment(GROUP, &selected(msg), digest(), 82)
                .unwrap(),
            AttachmentDemand::Requested(asset.clone())
        );
        let status = transfer(&app, msg, true);
        assert_eq!(status.state, AttachmentTransferState::Failed, "{msg}");
        assert_eq!(status.policy_block_reason, None, "{msg}");
    }
    assert!(!candidates(&app, 94, false).contains(&auto_asset));
    assert!(candidates(&app, 100, false).contains(&auto_asset));
    assert!(!candidates(&app, 100, false).contains(&explicit_asset));
    assert!(!candidates(&app, 100, false).contains(&auto_hard_asset));

    // Deliberate Retry still recovers an explicit hard-ceiling row.
    assert!(
        app.explicitly_retry_attachment(&explicit_asset, 83)
            .unwrap()
    );
    assert_eq!(
        transfer(&app, "explicit-hard", true).state,
        AttachmentTransferState::Queued
    );
}

/// An automatic size-capped row whose retry budget is exhausted projects
/// `RetryExhausted` (not `PolicyBlocked(SizeLimit)`) so hosts send it to
/// deliberate Retry instead of inviting a dead tap; `promote_attachment_demand`
/// refuses it while `explicitly_retry_attachment` recovers it.
#[test]
fn exhausted_automatic_size_cap_projects_retry_exhausted_and_requires_retry() {
    for (msg, budget_sql) in [
        (
            "acq-exhausted",
            "automatic_history=1,acquisition_attempts=4",
        ),
        ("net-exhausted", "automatic_history=1,network_attempts=64"),
    ] {
        let (store, app, asset) = requested(msg);
        let job = claim(&app, &asset, 12, 100);
        execute(
            &store,
            &format!("UPDATE attachment_acquisition SET {budget_sql} WHERE token=?1"),
            [&asset.token],
        );
        app.block_attachment_size_policy(&job, 64, 13).unwrap();

        let status = transfer(&app, msg, true);
        assert_eq!(
            status.state,
            AttachmentTransferState::RetryExhausted,
            "{msg}"
        );
        assert_eq!(status.policy_block_reason, None, "{msg}");
        assert!(!app.promote_attachment_demand(&asset, 14).unwrap(), "{msg}");

        // Deliberate Retry resets budgets and clears size_blocked_max.
        assert!(
            app.explicitly_retry_attachment(&asset, 15).unwrap(),
            "{msg}"
        );
        let recovered = transfer(&app, msg, true);
        assert_eq!(recovered.state, AttachmentTransferState::Queued, "{msg}");
        assert_eq!(recovered.policy_block_reason, None, "{msg}");
    }
}

/// An automatic untrusted-host block whose retry budget is exhausted projects
/// `RetryExhausted` (not `PolicyBlocked(UntrustedHost)`) and refuses
/// `promote_attachment_demand`; deliberate `explicitly_retry_attachment` recovers it.
#[test]
fn exhausted_automatic_untrusted_host_projects_retry_exhausted_and_requires_retry() {
    for (msg, budget_sql) in [
        (
            "host-acq-exhausted",
            "state=4,due=NULL,untrusted_host_blocked=1,automatic_history=1,acquisition_attempts=4",
        ),
        (
            "host-net-exhausted",
            "state=4,due=NULL,untrusted_host_blocked=1,automatic_history=1,network_attempts=64",
        ),
    ] {
        let (store, app, asset) = requested(msg);
        execute(
            &store,
            &format!("UPDATE attachment_acquisition SET {budget_sql} WHERE token=?1"),
            [&asset.token],
        );

        let status = transfer(&app, msg, true);
        assert_eq!(
            status.state,
            AttachmentTransferState::RetryExhausted,
            "{msg}"
        );
        assert_eq!(status.policy_block_reason, None, "{msg}");
        assert!(!app.promote_attachment_demand(&asset, 14).unwrap(), "{msg}");

        assert!(
            app.explicitly_retry_attachment(&asset, 15).unwrap(),
            "{msg}"
        );
        let recovered = transfer(&app, msg, true);
        assert_eq!(recovered.state, AttachmentTransferState::Queued, "{msg}");
        assert_eq!(recovered.policy_block_reason, None, "{msg}");
    }
}

/// Raising `policy.transfer_limit` while an automatic attempt is claimed
/// requeues the row at `max(now, retry_not_before)` when
/// `block_attachment_size_policy` reports the old cap, refunding a
/// policy-paused claim (`permission_paused = 1`) so a 4th attempt can retry
/// under the raised cap; rows whose budget remains exhausted (network budget
/// spent, or unpaused 4th attempt) stay parked in state 4 (`RetryExhausted`),
/// and mid-flight explicit promotion also respects `retry_not_before`.
#[test]
fn mid_flight_cap_raise_requeues_automatic_attempt_unless_budget_exhausted() {
    let (store, app) = memory();
    app.set_attachment_download_policy(&policy(true, 64), 10)
        .unwrap();

    // 1. Live native-automatic attempt requeues when cap was raised mid-flight.
    seed(&store, "live-auto");
    let live_asset = request(&app, "live-auto");
    let live_job = claim(&app, &live_asset, 12, 100);

    // 2. Live 4th automatic-history attempt paused by the cap raise refunds its
    //    interrupted claim (4 -> 3) and requeues at retry_not_before.
    seed(&store, "fourth-paused-auto");
    let fourth_asset = request(&app, "fourth-paused-auto");
    let fourth_job = claim(&app, &fourth_asset, 12, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=10 WHERE token=?1",
        [&fourth_asset.token],
    );

    // 3. Live automatic-history attempt with network budget spent (64) stays
    //    parked in state 4 (RetryExhausted) even after a policy-pause cap raise.
    seed(&store, "exhausted-net-auto");
    let net_exhausted_asset = request(&app, "exhausted-net-auto");
    let net_exhausted_job = claim(&app, &net_exhausted_asset, 12, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=64 WHERE token=?1",
        [&net_exhausted_asset.token],
    );

    // 4. Live automatic-history attempt promoted to explicit mid-flight after
    //    a policy pause still respects retry_not_before on size-policy requeue.
    seed(&store, "promoted-paused-auto");
    let promoted_asset = request(&app, "promoted-paused-auto");
    let promoted_job = claim(&app, &promoted_asset, 12, 100);

    // Raise transfer_limit mid-flight: pause_automatic_attachments sets
    // permission_paused = 1 and retry_not_before = 13 + 15 = 28 on live rows.
    app.set_attachment_download_policy(&policy(true, 128), 13)
        .unwrap();

    // 5. Unpaused 4th automatic-history attempt (not interrupted by the pause)
    //    gets no refund and stays parked in state 4 (RetryExhausted).
    seed(&store, "exhausted-unpaused-auto");
    let unpaused_exhausted_asset = request(&app, "exhausted-unpaused-auto");
    let unpaused_exhausted_job = claim(&app, &unpaused_exhausted_asset, 13, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=10,permission_paused=0 WHERE token=?1",
        [&unpaused_exhausted_asset.token],
    );

    assert!(app.promote_attachment_demand(&promoted_asset, 14).unwrap());

    app.block_attachment_size_policy(&live_job, 64, 14).unwrap();
    let live_status = transfer(&app, "live-auto", true);
    assert_eq!(live_status.state, AttachmentTransferState::Queued);
    assert_eq!(live_status.policy_block_reason, None);
    let live_size_max: Option<i64> = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT size_blocked_max FROM attachment_acquisition WHERE token=?1",
            [&live_asset.token],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(live_size_max, None);

    app.block_attachment_size_policy(&fourth_job, 64, 14)
        .unwrap();
    let fourth_status = transfer(&app, "fourth-paused-auto", true);
    assert_eq!(fourth_status.state, AttachmentTransferState::Queued);
    assert_eq!(fourth_status.policy_block_reason, None);
    let fourth_row: (i64, Option<i64>, Option<i64>, i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,size_blocked_max,acquisition_attempts,permission_paused FROM attachment_acquisition WHERE token=?1",
            [&fourth_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(fourth_row, (0, Some(28), None, 3, 0));

    app.block_attachment_size_policy(&promoted_job, 64, 15)
        .unwrap();
    let promoted_status = transfer(&app, "promoted-paused-auto", true);
    assert_eq!(promoted_status.state, AttachmentTransferState::Queued);
    assert_eq!(promoted_status.policy_block_reason, None);
    assert!(candidates(&app, 27, true).is_empty());
    assert!(candidates(&app, 27, false).is_empty());
    assert_eq!(candidates(&app, 28, false), vec![promoted_asset.clone()]);
    let due_at_28 = candidates(&app, 28, true);
    assert!(due_at_28.contains(&live_asset));
    assert!(due_at_28.contains(&fourth_asset));
    assert!(due_at_28.contains(&promoted_asset));
    let _retried_fourth = claim(&app, &fourth_asset, 28, 128);
    assert_eq!(budget(&store, &fourth_asset).1, 4);

    for (label, job, asset) in [
        (
            "exhausted-net-auto",
            &net_exhausted_job,
            &net_exhausted_asset,
        ),
        (
            "exhausted-unpaused-auto",
            &unpaused_exhausted_job,
            &unpaused_exhausted_asset,
        ),
    ] {
        app.block_attachment_size_policy(job, 64, 14).unwrap();
        let stored: (i64, Option<i64>, Option<i64>, i64) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT state,due,size_blocked_max,acquisition_attempts FROM attachment_acquisition WHERE token=?1",
                [&asset.token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            stored,
            (4, None, Some(64), 4),
            "{label} must remain parked in state 4 with size_blocked_max=64"
        );
        let status = transfer(&app, label, true);
        assert_eq!(
            status.state,
            AttachmentTransferState::RetryExhausted,
            "{label}"
        );
        assert_eq!(status.policy_block_reason, None, "{label}");
        assert_no_claim(&app, asset, 100, 200);
    }

    // 6. Exhausted automatic-history attempts promoted mid-flight must NOT requeue
    //    onto the due index when settling a sub-ceiling size refusal; they stay
    //    parked in state 4 (due IS NULL, size_blocked_max IS NULL) as RetryExhausted
    //    so disk admission cannot turn them into StorageBlocked.
    for (label, budget_sql) in [
        (
            "promoted-acq-exhausted",
            "automatic_history=1,acquisition_attempts=4,network_attempts=10",
        ),
        (
            "promoted-net-exhausted",
            "automatic_history=1,acquisition_attempts=2,network_attempts=64",
        ),
    ] {
        seed(&store, label);
        let asset = request(&app, label);
        let job = claim(&app, &asset, 30, 130);
        execute(
            &store,
            &format!("UPDATE attachment_acquisition SET {budget_sql} WHERE token=?1"),
            [&asset.token],
        );
        assert!(app.promote_attachment_demand(&asset, 31).unwrap());
        app.block_attachment_size_policy(&job, 64, 32).unwrap();
        let stored: (i64, Option<i64>, Option<i64>) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT state,due,size_blocked_max FROM attachment_acquisition WHERE token=?1",
                [&asset.token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            stored,
            (4, None, None),
            "{label} must stay parked off the due index"
        );
        assert!(!app.park_attachment_admission(&asset, 1024, 32).unwrap());
        let status = transfer(&app, label, true);
        assert_eq!(
            status.state,
            AttachmentTransferState::RetryExhausted,
            "{label}"
        );
        assert_eq!(status.policy_block_reason, None, "{label}");
        assert!(!candidates(&app, 100, false).contains(&asset));
        assert_no_claim(&app, &asset, 100, 200);
    }
}

/// Raising the automatic transfer cap readmits only eligible automatic size-cap
/// rows (clearing stale `permission_paused`/`untrusted_host_blocked` flags),
/// and never readmits cancelled, explicit, completed, storage-blocked, negative,
/// or budget-exhausted rows. Also verifies malformed non-state-4 rows do not
/// project `PolicyBlocked`.
#[test]
fn cap_raise_readmission_guards_and_state4_projection_scope() {
    for (label, clause, expected_state) in [
        (
            "cancelled",
            "cancelled=1,state=4,due=NULL,size_blocked_max=64",
            AttachmentTransferState::Cancelled,
        ),
        (
            "explicit",
            "explicit_request=1,state=4,due=NULL,size_blocked_max=64",
            AttachmentTransferState::Failed,
        ),
        (
            "body_completed",
            "body_completed=1,automatic_history=1,state=4,due=NULL,size_blocked_max=64",
            AttachmentTransferState::CompletedUnretained,
        ),
        (
            "storage_blocked",
            "storage_blocked_headroom=1024,state=4,due=NULL,size_blocked_max=64",
            AttachmentTransferState::StorageBlocked,
        ),
        (
            "negative_size_max",
            "state=4,due=NULL,size_blocked_max=-1",
            AttachmentTransferState::Failed,
        ),
        (
            "acq_exhausted",
            "automatic_history=1,acquisition_attempts=4,state=4,due=NULL,size_blocked_max=64",
            AttachmentTransferState::RetryExhausted,
        ),
        (
            "net_exhausted",
            "automatic_history=1,network_attempts=64,state=4,due=NULL,size_blocked_max=64",
            AttachmentTransferState::RetryExhausted,
        ),
    ] {
        let (store, app, asset) = requested(label);
        execute(
            &store,
            &format!("UPDATE attachment_acquisition SET {clause} WHERE token=?1"),
            [&asset.token],
        );
        app.set_attachment_download_policy(&policy(true, 128), 20)
            .unwrap();
        let (stored_state, due): (i64, Option<i64>) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT state,due FROM attachment_acquisition WHERE token=?1",
                [&asset.token],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(stored_state, 4, "{label} must stay in state 4");
        assert_eq!(due, None, "{label} must stay off the due index");
        assert_eq!(transfer(&app, label, true).state, expected_state, "{label}");
    }

    // Positive control: an eligible automatic size-capped row with stale pause/host
    // flags readmits cleanly as Queued with those flags cleared.
    let (store, app, asset) = requested("eligible-stale-flags");
    execute(
        &store,
        "UPDATE attachment_acquisition SET state=4,due=NULL,size_blocked_max=64,permission_paused=1,untrusted_host_blocked=1 WHERE token=?1",
        [&asset.token],
    );
    app.set_attachment_download_policy(&policy(true, 128), 20)
        .unwrap();
    let readmitted = transfer(&app, "eligible-stale-flags", true);
    assert_eq!(readmitted.state, AttachmentTransferState::Queued);
    assert_eq!(readmitted.policy_block_reason, None);
    assert_eq!(candidates(&app, 20, true), vec![asset]);

    // Malformed non-state-4 row with size_blocked_max does not project PolicyBlocked.
    let (store, app, malformed) = requested("malformed-state0");
    execute(
        &store,
        "UPDATE attachment_acquisition SET state=0,size_blocked_max=64 WHERE token=?1",
        [&malformed.token],
    );
    let malformed_status = transfer(&app, "malformed-state0", true);
    assert_eq!(malformed_status.state, AttachmentTransferState::Queued);
    assert_eq!(malformed_status.policy_block_reason, None);
}

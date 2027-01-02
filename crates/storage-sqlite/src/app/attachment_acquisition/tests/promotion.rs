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

/// Settles `job` as not found on a trusted server, with a message whose time is
/// too far from now for its sender to still be copying the file there.
fn block_untrusted_host_at_last_look(
    store: &SqliteAccountStorage,
    app: &SqliteAppStorage,
    job: &AttachmentAcquisition,
    now: u64,
) {
    execute(
        store,
        "UPDATE app_events SET recorded_at=100000 WHERE message_id_hex=
         (SELECT message_id_hex FROM attachment_acquisition WHERE token=?1)",
        [&job.reference.token],
    );
    app.block_attachment_untrusted_host(job, now).unwrap();
}

/// State, due, untrusted-host mark, attempts, charged acquisitions.
fn host_row(
    store: &SqliteAccountStorage,
    asset: &AttachmentAssetRef,
) -> (i64, Option<i64>, i64, i64, i64) {
    store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked,attempts,acquisition_attempts
             FROM attachment_acquisition WHERE token=?1",
            [&asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap()
}

/// mdk#5255: the sender of a new message may still be copying its file to a
/// trusted server, so a miss there looks again, ever later and counting as no
/// attempt, and only then parks. It shows as parked throughout.
#[test]
fn new_message_looks_again_for_a_trusted_copy_before_parking() {
    for host_managed in [false, true] {
        let (store, app, asset) = requested("copying");
        if host_managed {
            app.enable_attachment_automatic_history(&asset).unwrap();
        }
        let mut now = 12;
        for (step, delay) in [15, 17, 34, 68, 120, 120].into_iter().enumerate() {
            let job = claim(&app, &asset, now, now + 60);
            assert_eq!(
                host_row(&store, &asset).2,
                i64::from(step > 0),
                "delayed mirror-wait claims preserve the mark for crash-safe attempt refund"
            );
            app.block_attachment_untrusted_host(&job, now).unwrap();
            let due = now + delay;
            assert_eq!(host_row(&store, &asset), (2, Some(due as i64), 1, 0, 0));
            let status = transfer(&app, "copying", true);
            assert_eq!(status.state, AttachmentTransferState::PolicyBlocked);
            assert_eq!(
                status.policy_block_reason,
                Some(crate::PolicyBlockReason::UntrustedHost)
            );
            assert_eq!(status.retry_at, None);
            assert!(candidates(&app, due - 1, true).is_empty());
            assert_eq!(candidates(&app, due, true), vec![asset.clone()]);
            now = due;
        }
        let job = claim(&app, &asset, now, now + 60);
        app.block_attachment_untrusted_host(&job, now).unwrap();
        assert_eq!(host_row(&store, &asset), (4, None, 1, 0, 0));
    }
}

/// A message older than any copy still running parks at once, and so does one
/// whose sender's clock is that far ahead.
#[test]
fn old_message_does_not_wait_for_a_trusted_copy() {
    for (now, sent_at, state) in [(309, 10, 2), (310, 10, 4), (12, 311, 2), (12, 312, 4)] {
        let (store, app, asset) = requested("old");
        execute(&store, "UPDATE app_events SET recorded_at=?1", [sent_at]);
        let job = claim(&app, &asset, now, now + 60);
        app.block_attachment_untrusted_host(&job, now).unwrap();
        assert_eq!(host_row(&store, &asset).0, state, "{now} {sent_at}");
    }
}

/// A spent network budget is not waited on: the row is exhausted, as before.
#[test]
fn spent_network_budget_does_not_wait_for_a_trusted_copy() {
    let (store, app, asset) = requested("spent");
    app.enable_attachment_automatic_history(&asset).unwrap();
    let job = claim(&app, &asset, 12, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET network_attempts=64 WHERE token=?1",
        [&asset.token],
    );
    app.block_attachment_untrusted_host(&job, 13).unwrap();
    assert_eq!(host_row(&store, &asset).0, 4);
    assert_eq!(
        transfer(&app, "spent", true).state,
        AttachmentTransferState::RetryExhausted
    );
}

/// A tap or a switch to the sender's servers does not wait for the next look,
/// not even after a pause.
#[test]
fn tap_or_host_policy_switch_ends_the_wait_for_a_trusted_copy() {
    let waiting = || {
        let (store, app, asset) = requested("waiting");
        let job = claim(&app, &asset, 12, 100);
        app.block_attachment_untrusted_host(&job, 13).unwrap();
        assert_eq!(host_row(&store, &asset).1, Some(28));
        (store, app, asset)
    };

    for paused in [false, true] {
        let (store, app, asset) = waiting();
        if paused {
            app.pause_automatic_attachments(14).unwrap();
            assert_eq!(host_row(&store, &asset), (2, Some(28), 1, 0, 0));
            assert_eq!(
                transfer(&app, "waiting", true).state,
                AttachmentTransferState::PolicyBlocked
            );
        }
        assert!(app.promote_attachment_demand(&asset, 15).unwrap());
        assert_eq!(host_row(&store, &asset), (0, Some(15), 0, 0, 0));
    }

    let (store, app, asset) = waiting();
    let policy = crate::AutomaticFetchPolicy {
        host_policy: crate::AutoFetchHostPolicy::AllowSenderLocators,
        ..Default::default()
    };
    app.set_automatic_fetch_policy(&policy, 14).unwrap();
    assert_eq!(host_row(&store, &asset), (0, Some(14), 0, 0, 0));
}

/// Parked without permission, a waiting row still starts at once on a tap.
#[test]
fn wait_for_a_trusted_copy_pauses_without_permission() {
    let (store, app, asset) = requested("denied");
    let job = claim(&app, &asset, 12, 100);
    app.block_attachment_untrusted_host(&job, 13).unwrap();
    app.park_attachment_permission(&asset).unwrap();
    assert_eq!(
        transfer(&app, "denied", true).state,
        AttachmentTransferState::Paused
    );
    assert!(app.promote_attachment_demand(&asset, 15).unwrap());
    assert_eq!(host_row(&store, &asset), (0, Some(15), 0, 0, 0));
}

/// A delayed mirror lookup that subsequently fails with a retryable or
/// terminal error clears `untrusted_host_blocked` so the row reports
/// `RetryScheduled` (with its backoff) or `Failed`, never stale
/// `PolicyBlocked(UntrustedHost)`.
#[test]
fn delayed_mirror_lookup_ordinary_failures_clear_untrusted_host_marker() {
    // Retryable failure after a delayed mirror wait: clears the marker and
    // surfaces RetryScheduled with its retry_at.
    let (store, app, asset) = requested("retryable-after-wait");
    let first = claim(&app, &asset, 12, 100);
    app.block_attachment_untrusted_host(&first, 13).unwrap();
    assert_eq!(host_row(&store, &asset), (2, Some(28), 1, 0, 0));

    let second = claim(&app, &asset, 28, 100);
    assert!(
        app.fail_attachment_acquisition(&second, Some(90))
            .unwrap()
            .applied()
    );
    assert_eq!(host_row(&store, &asset), (2, Some(90), 0, 1, 0));
    let snapshot = transfer(&app, "retryable-after-wait", true);
    assert_eq!(snapshot.state, AttachmentTransferState::RetryScheduled);
    assert_eq!(snapshot.retry_at, Some(90));
    assert_eq!(snapshot.policy_block_reason, None);

    // Terminal failure after a delayed mirror wait: clears the marker,
    // surfaces Failed (not PolicyBlocked), and is NOT re-admitted on a host
    // policy switch to AllowSenderLocators.
    let (store, app, asset) = requested("terminal-after-wait");
    let first = claim(&app, &asset, 12, 100);
    app.block_attachment_untrusted_host(&first, 13).unwrap();
    let second = claim(&app, &asset, 28, 100);
    assert!(
        app.fail_attachment_acquisition(&second, None)
            .unwrap()
            .applied()
    );
    assert_eq!(host_row(&store, &asset), (4, None, 0, 1, 0));
    let snapshot = transfer(&app, "terminal-after-wait", true);
    assert_eq!(snapshot.state, AttachmentTransferState::Failed);
    assert_eq!(snapshot.policy_block_reason, None);

    let policy = crate::AutomaticFetchPolicy {
        host_policy: crate::AutoFetchHostPolicy::AllowSenderLocators,
        ..Default::default()
    };
    app.set_automatic_fetch_policy(&policy, 35).unwrap();
    assert_eq!(
        host_row(&store, &asset).0,
        4,
        "terminal failure must stay Failed after switching host policy"
    );
}

/// A look that cannot be prepared leaves the wait: it backs off, or fails, as
/// any other download does.
#[test]
fn unprepared_look_for_a_trusted_copy_is_no_longer_a_host_block() {
    for (case, state, due) in [
        ("defer", 2, Some(43)),
        ("retry", 2, Some(60)),
        ("end", 4, None),
    ] {
        let (store, app, asset) = requested("unprepared");
        let job = claim(&app, &asset, 12, 100);
        app.block_attachment_untrusted_host(&job, 13).unwrap();
        if case == "defer" {
            assert!(!app.defer_attachment_preparation(&asset, 28).unwrap());
        } else {
            let retry_at = due.map(|due| due as u64);
            app.finish_attachment_preparation(&asset, 28, retry_at)
                .unwrap();
        }
        assert_eq!(host_row(&store, &asset), (state, due, 0, 0, 0), "{case}");
        assert_eq!(transfer(&app, "unprepared", true).policy_block_reason, None);
    }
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
        assert!(
            app.fail_attachment_acquisition(&job, Some(30))
                .unwrap()
                .applied()
        );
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

/// Switching host policy to `AllowSenderLocators` via
/// `resume_untrusted_host_attachments` re-admits only eligible automatic
/// untrusted-host blocks (live `automatic_history = 0` or unexhausted
/// `automatic_history = 1`), preserving `retry_not_before` and clearing stale
/// `permission_paused`, while skipping exhausted automatic-history rows and
/// cancelled, explicit, completed, storage-blocked, or size-blocked rows.
#[test]
fn resume_untrusted_host_skips_exhausted_and_ineligible_rows() {
    for (label, clause, expected_state, expected_reason) in [
        (
            "cancelled",
            "cancelled=1,state=4,due=NULL,untrusted_host_blocked=1",
            AttachmentTransferState::Cancelled,
            None,
        ),
        (
            "explicit",
            "explicit_request=1,state=4,due=NULL,untrusted_host_blocked=1",
            AttachmentTransferState::Failed,
            None,
        ),
        (
            "body_completed",
            "body_completed=1,automatic_history=1,state=4,due=NULL,untrusted_host_blocked=1",
            AttachmentTransferState::CompletedUnretained,
            None,
        ),
        (
            "storage_blocked",
            "storage_blocked_headroom=1024,state=4,due=NULL,untrusted_host_blocked=1",
            AttachmentTransferState::StorageBlocked,
            None,
        ),
        (
            "size_blocked",
            "size_blocked_max=64,state=4,due=NULL,untrusted_host_blocked=1",
            AttachmentTransferState::PolicyBlocked,
            Some(crate::PolicyBlockReason::SizeLimit),
        ),
    ] {
        let (store, app, asset) = requested(label);
        execute(
            &store,
            &format!("UPDATE attachment_acquisition SET {clause} WHERE token=?1"),
            [&asset.token],
        );
        let before = transfer(&app, label, true);
        assert_eq!(before.state, expected_state, "{label} before resume");
        assert_eq!(
            before.policy_block_reason, expected_reason,
            "{label} reason before resume"
        );

        assert_eq!(
            app.resume_untrusted_host_attachments(20).unwrap(),
            0,
            "{label} must not be re-admitted"
        );
        let (stored_state, due, untrusted_blocked): (i64, Option<i64>, i64) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT state,due,untrusted_host_blocked FROM attachment_acquisition WHERE token=?1",
                [&asset.token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (stored_state, due, untrusted_blocked),
            (4, None, 1),
            "{label} must stay parked in state 4 off the due index"
        );
        assert!(candidates(&app, 100, true).is_empty(), "{label}");
        assert_no_claim(&app, &asset, 100, 200);
        let after = transfer(&app, label, true);
        assert_eq!(after.state, expected_state, "{label} after resume");
        assert_eq!(
            after.policy_block_reason, expected_reason,
            "{label} reason after resume"
        );
    }

    // Mixed table exercising the real claim + block_attachment_untrusted_host path:
    // live (automatic_history=0, regardless of counter values) and unexhausted
    // automatic-history rows resume (respecting retry_not_before and clearing
    // stale permission_paused), while exhausted automatic-history rows stay
    // parked off the due index as RetryExhausted.
    let (store, app) = memory();

    seed(&store, "live-host-blocked");
    let live_asset = request(&app, "live-host-blocked");
    let live_job = claim(&app, &live_asset, 12, 100);
    block_untrusted_host_at_last_look(&store, &app, &live_job, 13);

    seed(&store, "live-high-counters");
    let live_high_asset = request(&app, "live-high-counters");
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=0,acquisition_attempts=4,network_attempts=64,state=4,due=NULL,untrusted_host_blocked=1 WHERE token=?1",
        [&live_high_asset.token],
    );

    seed(&store, "unexhausted-history");
    let unexhausted_asset = request(&app, "unexhausted-history");
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=2,network_attempts=63 WHERE token=?1",
        [&unexhausted_asset.token],
    );
    let unexhausted_job = claim(&app, &unexhausted_asset, 12, 100);
    // claim incremented acquisition_attempts to 3 (< 4) while network_attempts is 63 (< 64).
    block_untrusted_host_at_last_look(&store, &app, &unexhausted_job, 13);
    execute(
        &store,
        "UPDATE attachment_acquisition SET permission_paused=1,retry_not_before=35 WHERE token=?1",
        [&unexhausted_asset.token],
    );

    seed(&store, "exhausted-acq-history");
    let exhausted_acq_asset = request(&app, "exhausted-acq-history");
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=3,network_attempts=10 WHERE token=?1",
        [&exhausted_acq_asset.token],
    );
    let exhausted_acq_job = claim(&app, &exhausted_acq_asset, 12, 100);
    // claim incremented acquisition_attempts to 4 (exhausted).
    block_untrusted_host_at_last_look(&store, &app, &exhausted_acq_job, 13);

    seed(&store, "exhausted-net-history");
    let exhausted_net_asset = request(&app, "exhausted-net-history");
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=1,network_attempts=63 WHERE token=?1",
        [&exhausted_net_asset.token],
    );
    let exhausted_net_job = claim(&app, &exhausted_net_asset, 12, 100);
    // Final network attempt spends the 64-attempt network budget before parking.
    assert!(
        app.begin_attachment_network_attempt(&exhausted_net_job, 12)
            .unwrap()
    );
    block_untrusted_host_at_last_look(&store, &app, &exhausted_net_job, 13);

    for label in [
        "live-host-blocked",
        "live-high-counters",
        "unexhausted-history",
    ] {
        let status = transfer(&app, label, true);
        assert_eq!(
            status.state,
            AttachmentTransferState::PolicyBlocked,
            "{label}"
        );
        assert_eq!(
            status.policy_block_reason,
            Some(crate::PolicyBlockReason::UntrustedHost),
            "{label}"
        );
    }
    for label in ["exhausted-acq-history", "exhausted-net-history"] {
        let status = transfer(&app, label, true);
        assert_eq!(
            status.state,
            AttachmentTransferState::RetryExhausted,
            "{label}"
        );
        assert_eq!(status.policy_block_reason, None, "{label}");
    }

    assert_eq!(app.resume_untrusted_host_attachments(20).unwrap(), 3);

    for label in [
        "live-host-blocked",
        "live-high-counters",
        "unexhausted-history",
    ] {
        let status = transfer(&app, label, true);
        assert_eq!(status.state, AttachmentTransferState::Queued, "{label}");
        assert_eq!(status.policy_block_reason, None, "{label}");
    }
    let unexhausted_row: (i64, Option<i64>, i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked,permission_paused FROM attachment_acquisition WHERE token=?1",
            [&unexhausted_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(unexhausted_row, (0, Some(35), 0, 0));

    let due_at_20 = candidates(&app, 20, true);
    assert_eq!(due_at_20.len(), 2);
    assert!(due_at_20.contains(&live_asset));
    assert!(due_at_20.contains(&live_high_asset));
    assert_eq!(candidates(&app, 34, true).len(), 2);
    let due_at_35 = candidates(&app, 35, true);
    assert_eq!(due_at_35.len(), 3);
    assert!(due_at_35.contains(&unexhausted_asset));
    let _claimed_unexhausted = claim(&app, &unexhausted_asset, 35, 135);

    for (label, asset) in [
        ("exhausted-acq-history", &exhausted_acq_asset),
        ("exhausted-net-history", &exhausted_net_asset),
    ] {
        let stored: (i64, Option<i64>, i64) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT state,due,untrusted_host_blocked FROM attachment_acquisition WHERE token=?1",
                [&asset.token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(stored, (4, None, 1), "{label} must stay parked");
        let status = transfer(&app, label, true);
        assert_eq!(
            status.state,
            AttachmentTransferState::RetryExhausted,
            "{label}"
        );
        assert_eq!(status.policy_block_reason, None, "{label}");
        assert_no_claim(&app, asset, 100, 200);
    }

    // retry_attachment_acquisition clears untrusted_host_blocked so a later
    // terminal failure projects Failed rather than stale PolicyBlocked(UntrustedHost).
    let (store, app, retried) = requested("retry-clears-host-block");
    let first_job = claim(&app, &retried, 12, 100);
    block_untrusted_host_at_last_look(&store, &app, &first_job, 13);
    assert_eq!(host_row(&store, &retried).0, 4);
    assert_eq!(host_row(&store, &retried).2, 1);
    assert!(app.retry_attachment_acquisition(&retried, 20).unwrap());
    assert_eq!(host_row(&store, &retried).2, 0);
    let second_job = claim(&app, &retried, 20, 120);
    assert!(
        app.fail_attachment_acquisition(&second_job, None)
            .unwrap()
            .applied()
    );
    let failed = transfer(&app, "retry-clears-host-block", true);
    assert_eq!(failed.state, AttachmentTransferState::Failed);
    assert_eq!(failed.policy_block_reason, None);
    assert_eq!(app.resume_untrusted_host_attachments(25).unwrap(), 0);

    // Malformed non-state-4 row with untrusted_host_blocked does not project
    // PolicyBlocked and is not touched by resume_untrusted_host_attachments.
    let (store, app, malformed) = requested("malformed-untrusted-state0");
    execute(
        &store,
        "UPDATE attachment_acquisition SET state=0,untrusted_host_blocked=1 WHERE token=?1",
        [&malformed.token],
    );
    let malformed_status = transfer(&app, "malformed-untrusted-state0", true);
    assert_eq!(malformed_status.state, AttachmentTransferState::Queued);
    assert_eq!(malformed_status.policy_block_reason, None);
    assert_eq!(app.resume_untrusted_host_attachments(20).unwrap(), 0);
}

/// Settling `block_attachment_untrusted_host` after a mid-flight switch to
/// `AllowSenderLocators` or mid-flight explicit promotion requeues eligible
/// rows at `max(now, retry_not_before)` (refunding a policy-paused 4th
/// automatic-history claim on host-policy switch), keeps exhausted or
/// `body_completed` rows parked off the due index as
/// `RetryExhausted`/`CompletedUnretained`, and always clears stale
/// `permission_paused` on state-4 parks.
#[test]
fn mid_flight_host_policy_switch_and_promotion_respect_budgets_and_backoff() {
    // 1. Mid-flight switch to AllowSenderLocators: live and refunded 4th-claim
    //    automatic rows requeue at max(now, retry_not_before) with
    //    permission_paused=0 and untrusted_host_blocked=0, while exhausted and
    //    body_completed rows stay parked in state 4 with untrusted_host_blocked=0.
    let (store, app) = memory();
    let allow_sender_policy = crate::AutomaticFetchPolicy {
        host_policy: crate::AutoFetchHostPolicy::AllowSenderLocators,
        ..crate::AutomaticFetchPolicy::default()
    };

    seed(&store, "live-auto-host");
    let live_asset = request(&app, "live-auto-host");
    let live_job = claim(&app, &live_asset, 12, 100);

    seed(&store, "fourth-paused-host");
    let fourth_asset = request(&app, "fourth-paused-host");
    let fourth_job = claim(&app, &fourth_asset, 12, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=10 WHERE token=?1",
        [&fourth_asset.token],
    );

    seed(&store, "exhausted-net-host");
    let net_exhausted_asset = request(&app, "exhausted-net-host");
    let net_exhausted_job = claim(&app, &net_exhausted_asset, 12, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=64 WHERE token=?1",
        [&net_exhausted_asset.token],
    );

    seed(&store, "completed-auto-host");
    let completed_asset = request(&app, "completed-auto-host");
    let completed_job = claim(&app, &completed_asset, 12, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=1,network_attempts=1 WHERE token=?1",
        [&completed_asset.token],
    );
    assert!(
        app.mark_attachment_body_completed(&completed_job, 12)
            .unwrap()
    );

    // Also include already-parked UntrustedHost rows (one eligible, one
    // exhausted) to confirm set_automatic_fetch_policy atomically persists the
    // policy, pauses in-flight rows (setting permission_paused=1 and
    // retry_not_before = 13 + 15 = 28), resumes eligible parked rows, and skips
    // exhausted parked rows in a single call.
    seed(&store, "parked-eligible-host");
    let parked_eligible_asset = request(&app, "parked-eligible-host");
    let parked_eligible_job = claim(&app, &parked_eligible_asset, 11, 100);
    block_untrusted_host_at_last_look(&store, &app, &parked_eligible_job, 12);

    seed(&store, "parked-exhausted-host");
    let parked_exhausted_asset = request(&app, "parked-exhausted-host");
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=3,network_attempts=10 WHERE token=?1",
        [&parked_exhausted_asset.token],
    );
    let parked_exhausted_job = claim(&app, &parked_exhausted_asset, 11, 100);
    block_untrusted_host_at_last_look(&store, &app, &parked_exhausted_job, 12);

    app.set_automatic_fetch_policy(&allow_sender_policy, 13)
        .unwrap();

    assert_eq!(
        transfer(&app, "parked-eligible-host", true).state,
        AttachmentTransferState::Queued
    );
    assert_eq!(
        candidates(&app, 13, true),
        vec![parked_eligible_asset.clone()]
    );
    assert_eq!(
        transfer(&app, "parked-exhausted-host", true).state,
        AttachmentTransferState::RetryExhausted
    );
    assert_no_claim(&app, &parked_exhausted_asset, 100, 200);

    // Unpaused 4th automatic-history attempt gets no refund even under AllowSenderLocators.
    seed(&store, "exhausted-unpaused-host");
    let unpaused_exhausted_asset = request(&app, "exhausted-unpaused-host");
    let unpaused_exhausted_job = claim(&app, &unpaused_exhausted_asset, 13, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=10,permission_paused=0 WHERE token=?1",
        [&unpaused_exhausted_asset.token],
    );

    block_untrusted_host_at_last_look(&store, &app, &live_job, 14);
    let live_row: (i64, Option<i64>, i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked,permission_paused FROM attachment_acquisition WHERE token=?1",
            [&live_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(live_row, (0, Some(28), 0, 0));
    assert_eq!(
        transfer(&app, "live-auto-host", true).state,
        AttachmentTransferState::Queued
    );

    block_untrusted_host_at_last_look(&store, &app, &fourth_job, 14);
    let fourth_row: (i64, Option<i64>, i64, i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked,acquisition_attempts,permission_paused FROM attachment_acquisition WHERE token=?1",
            [&fourth_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(fourth_row, (0, Some(28), 0, 3, 0));
    assert_eq!(
        transfer(&app, "fourth-paused-host", true).state,
        AttachmentTransferState::Queued
    );

    assert_eq!(
        candidates(&app, 27, true),
        vec![parked_eligible_asset.clone()]
    );
    let due_at_28 = candidates(&app, 28, true);
    assert_eq!(due_at_28.len(), 3);
    assert!(due_at_28.contains(&parked_eligible_asset));
    assert!(due_at_28.contains(&live_asset));
    assert!(due_at_28.contains(&fourth_asset));
    let _retried_fourth = claim(&app, &fourth_asset, 28, 128);
    assert_eq!(budget(&store, &fourth_asset).1, 4);

    for (label, job, asset, expected_state, expected_attempts) in [
        (
            "exhausted-net-host",
            &net_exhausted_job,
            &net_exhausted_asset,
            AttachmentTransferState::RetryExhausted,
            4,
        ),
        (
            "exhausted-unpaused-host",
            &unpaused_exhausted_job,
            &unpaused_exhausted_asset,
            AttachmentTransferState::RetryExhausted,
            4,
        ),
        (
            "completed-auto-host",
            &completed_job,
            &completed_asset,
            AttachmentTransferState::CompletedUnretained,
            1,
        ),
    ] {
        block_untrusted_host_at_last_look(&store, &app, job, 14);
        let stored: (i64, Option<i64>, i64, i64, i64) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT state,due,untrusted_host_blocked,permission_paused,acquisition_attempts FROM attachment_acquisition WHERE token=?1",
                [&asset.token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(
            stored,
            (4, None, 0, 0, expected_attempts),
            "{label} must stay parked with cleared host/pause flags"
        );
        let status = transfer(&app, label, true);
        assert_eq!(status.state, expected_state, "{label}");
        assert_eq!(status.policy_block_reason, None, "{label}");
        assert_no_claim(&app, asset, 100, 200);
    }

    // 2. Under TrustedServersOnly, a policy-paused automatic attempt that parks
    //    for UntrustedHost clears stale permission_paused=1 on state 4.
    let (store, app, paused_host_asset) = requested("trusted-only-paused-park");
    let paused_host_job = claim(&app, &paused_host_asset, 12, 100);
    app.pause_automatic_attachments(13).unwrap();
    block_untrusted_host_at_last_look(&store, &app, &paused_host_job, 14);
    let parked_row: (i64, Option<i64>, i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked,permission_paused FROM attachment_acquisition WHERE token=?1",
            [&paused_host_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(parked_row, (4, None, 1, 0));
    let parked_status = transfer(&app, "trusted-only-paused-park", true);
    assert_eq!(parked_status.state, AttachmentTransferState::PolicyBlocked);
    assert_eq!(
        parked_status.policy_block_reason,
        Some(crate::PolicyBlockReason::UntrustedHost)
    );

    // 3. Mid-flight explicit promotion preserves retry_not_before on eligible rows
    //    and keeps exhausted or body_completed rows parked off the due index.
    let (store, app) = memory();
    seed(&store, "promoted-eligible-host");
    let promoted_asset = request(&app, "promoted-eligible-host");
    let promoted_job = claim(&app, &promoted_asset, 12, 100);
    app.pause_automatic_attachments(13).unwrap();
    assert!(app.promote_attachment_demand(&promoted_asset, 14).unwrap());
    block_untrusted_host_at_last_look(&store, &app, &promoted_job, 15);
    let promoted_row: (i64, Option<i64>, i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked,permission_paused FROM attachment_acquisition WHERE token=?1",
            [&promoted_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(promoted_row, (0, Some(28), 0, 0));
    assert!(candidates(&app, 27, false).is_empty());
    assert_eq!(candidates(&app, 28, false), vec![promoted_asset]);

    for (label, budget_sql, complete_body, expected_state) in [
        (
            "promoted-acq-exhausted-host",
            "automatic_history=1,acquisition_attempts=4,network_attempts=10",
            false,
            AttachmentTransferState::RetryExhausted,
        ),
        (
            "promoted-net-exhausted-host",
            "automatic_history=1,acquisition_attempts=2,network_attempts=64",
            false,
            AttachmentTransferState::RetryExhausted,
        ),
        (
            "promoted-completed-host",
            "automatic_history=1,acquisition_attempts=1,network_attempts=1",
            true,
            AttachmentTransferState::CompletedUnretained,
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
        if complete_body {
            assert!(app.mark_attachment_body_completed(&job, 31).unwrap());
        }
        block_untrusted_host_at_last_look(&store, &app, &job, 32);
        let stored: (i64, Option<i64>, i64, i64) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT state,due,untrusted_host_blocked,permission_paused FROM attachment_acquisition WHERE token=?1",
                [&asset.token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            stored,
            (4, None, 0, 0),
            "{label} must stay parked off the due index"
        );
        assert!(!app.park_attachment_admission(&asset, 1024, 32).unwrap());
        let status = transfer(&app, label, true);
        assert_eq!(status.state, expected_state, "{label}");
        assert_eq!(status.policy_block_reason, None, "{label}");
        assert!(!candidates(&app, 100, false).contains(&asset));
        assert_no_claim(&app, &asset, 100, 200);
    }
}

/// `set_automatic_fetch_policy` writes `automatic_fetch_policy`, pauses active
/// automatic attachment rows, and resumes eligible `UntrustedHost` rows in one
/// SQLite transaction: aborting either the pause or the resume step rolls back
/// the policy write (and any earlier row update) so concurrent
/// `block_attachment_untrusted_host` settlement on a 4th automatic-history
/// claim can never observe `AllowSenderLocators` with `permission_paused = 0`.
#[test]
fn set_automatic_fetch_policy_is_atomic_with_pause_and_resume() {
    let (store, app) = memory();

    seed(&store, "atomic-fourth-claim");
    let fourth_asset = request(&app, "atomic-fourth-claim");
    let fourth_job = claim(&app, &fourth_asset, 12, 100);
    execute(
        &store,
        "UPDATE attachment_acquisition SET automatic_history=1,acquisition_attempts=4,network_attempts=10 WHERE token=?1",
        [&fourth_asset.token],
    );

    seed(&store, "atomic-parked-host");
    let parked_asset = request(&app, "atomic-parked-host");
    let parked_job = claim(&app, &parked_asset, 11, 100);
    block_untrusted_host_at_last_look(&store, &app, &parked_job, 12);

    let allow_sender_policy = crate::AutomaticFetchPolicy {
        host_policy: crate::AutoFetchHostPolicy::AllowSenderLocators,
        ..crate::AutomaticFetchPolicy::default()
    };

    // 1. Abort the pause UPDATE inside set_automatic_fetch_policy to prove the
    //    automatic_fetch_policy UPSERT shares the same SQLite transaction and
    //    rolls back completely on failure.
    store
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_pause_for_atomicity_test
             BEFORE UPDATE ON attachment_acquisition
             WHEN OLD.state = 1
             BEGIN
                 SELECT RAISE(ABORT, 'injected pause failure');
             END;",
        )
        .unwrap();
    assert_failed_with(
        app.set_automatic_fetch_policy(&allow_sender_policy, 13),
        "injected pause failure",
    );
    assert_eq!(
        app.automatic_fetch_policy().unwrap().host_policy,
        crate::AutoFetchHostPolicy::TrustedServersOnly
    );
    let fourth_after_pause_abort: (i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT permission_paused,retry_not_before FROM attachment_acquisition WHERE token=?1",
            [&fourth_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(fourth_after_pause_abort, (0, 0));
    let parked_after_pause_abort: (i64, Option<i64>, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked FROM attachment_acquisition WHERE token=?1",
            [&parked_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(parked_after_pause_abort, (4, None, 1));
    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.abort_pause_for_atomicity_test;")
        .unwrap();

    // 2. Abort the resume UPDATE inside set_automatic_fetch_policy to prove
    //    BOTH the policy UPSERT and the earlier pause UPDATE roll back cleanly.
    store
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER abort_resume_for_atomicity_test
             BEFORE UPDATE ON attachment_acquisition
             WHEN OLD.state = 4 AND OLD.untrusted_host_blocked = 1
             BEGIN
                 SELECT RAISE(ABORT, 'injected resume failure');
             END;",
        )
        .unwrap();
    assert_failed_with(
        app.set_automatic_fetch_policy(&allow_sender_policy, 13),
        "injected resume failure",
    );
    assert_eq!(
        app.automatic_fetch_policy().unwrap().host_policy,
        crate::AutoFetchHostPolicy::TrustedServersOnly
    );
    let fourth_after_resume_abort: (i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT permission_paused,retry_not_before FROM attachment_acquisition WHERE token=?1",
            [&fourth_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(fourth_after_resume_abort, (0, 0));
    let parked_after_resume_abort: (i64, Option<i64>, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked FROM attachment_acquisition WHERE token=?1",
            [&parked_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(parked_after_resume_abort, (4, None, 1));
    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.abort_resume_for_atomicity_test;")
        .unwrap();

    // 3. Without injected failures, the single atomic call sets
    //    host_policy=AllowSenderLocators, marks the live 4th claim
    //    permission_paused=1, and resumes the parked eligible row, so settling
    //    the 4th claim via block_attachment_untrusted_host refunds and requeues
    //    it instead of stranding it in RetryExhausted.
    app.set_automatic_fetch_policy(&allow_sender_policy, 13)
        .unwrap();
    assert_eq!(
        transfer(&app, "atomic-parked-host", true).state,
        AttachmentTransferState::Queued
    );
    assert_eq!(candidates(&app, 13, true), vec![parked_asset]);

    block_untrusted_host_at_last_look(&store, &app, &fourth_job, 14);
    let row: (i64, Option<i64>, i64, i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,untrusted_host_blocked,acquisition_attempts,permission_paused FROM attachment_acquisition WHERE token=?1",
            [&fourth_asset.token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(row, (0, Some(28), 0, 3, 0));
    assert_eq!(
        transfer(&app, "atomic-fourth-claim", true).state,
        AttachmentTransferState::Queued
    );
}

/// `resume_untrusted_host_attachments_if_allowed` heals eligible stranded rows
/// in one autocommit statement only when `automatic_fetch_policy.host_policy`
/// is `AllowSenderLocators`, leaving rows parked under default/explicit
/// `TrustedServersOnly` and skipping exhausted automatic-history rows.
#[test]
fn resume_untrusted_host_if_allowed_respects_persisted_host_policy() {
    let (store, app) = memory();

    seed(&store, "stranded-eligible");
    let eligible = request(&app, "stranded-eligible");
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=4,due=NULL,untrusted_host_blocked=1,permission_paused=1,
             automatic_history=1,acquisition_attempts=2,network_attempts=10
         WHERE token=?1",
        [&eligible.token],
    );

    seed(&store, "stranded-exhausted");
    let exhausted = request(&app, "stranded-exhausted");
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=4,due=NULL,untrusted_host_blocked=1,permission_paused=1,
             automatic_history=1,acquisition_attempts=4,network_attempts=10
         WHERE token=?1",
        [&exhausted.token],
    );

    // Default (no automatic_fetch_policy row -> TrustedServersOnly): leaves rows parked.
    assert_eq!(
        app.resume_untrusted_host_attachments_if_allowed(20)
            .unwrap(),
        0
    );
    assert_eq!(
        transfer(&app, "stranded-eligible", true).state,
        AttachmentTransferState::PolicyBlocked
    );

    // Explicitly persisted TrustedServersOnly: still leaves rows parked.
    app.set_automatic_fetch_policy(&crate::AutomaticFetchPolicy::default(), 21)
        .unwrap();
    assert_eq!(
        app.resume_untrusted_host_attachments_if_allowed(22)
            .unwrap(),
        0
    );
    assert_eq!(
        transfer(&app, "stranded-eligible", true).state,
        AttachmentTransferState::PolicyBlocked
    );

    // Persisted AllowSenderLocators (simulating pre-upgrade stranded rows):
    // heals only the eligible row and leaves the exhausted row in RetryExhausted.
    execute(
        &store,
        "UPDATE automatic_fetch_policy SET host_policy=?1 WHERE id=1",
        [crate::AutoFetchHostPolicy::AllowSenderLocators as i64],
    );
    assert_eq!(
        app.resume_untrusted_host_attachments_if_allowed(23)
            .unwrap(),
        1
    );
    assert_eq!(
        transfer(&app, "stranded-eligible", true).state,
        AttachmentTransferState::Queued
    );
    assert_eq!(candidates(&app, 23, true), vec![eligible]);
    assert_eq!(
        transfer(&app, "stranded-exhausted", true).state,
        AttachmentTransferState::RetryExhausted
    );
}

/// mdk#5255: restarting while a delayed mirror lookup is claimed (before any
/// GET settles) must refund the lookup's acquisition attempt so a row already
/// at 3 charged attempts does not exhaust its 4-attempt budget.
#[test]
fn delayed_mirror_lookup_reopen_at_three_attempts_refunds_claim_without_exhausting() {
    let (store, app, asset) = requested("reopen-mirror-wait");
    app.enable_attachment_automatic_history(&asset).unwrap();
    // Simulate 3 prior charged acquisitions and a pending delayed mirror lookup
    // (`state=2, untrusted_host_blocked=1`).
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );
    // Claim the delayed mirror lookup: temporarily increments acquisition_attempts to 4.
    let _job = claim(&app, &asset, 30, 90);
    assert_eq!(host_row(&store, &asset), (1, Some(90), 1, 4, 4));

    // Process restarts before any GET finishes: `resume_attachment_acquisitions`
    // refunds the interrupted lookup back to 3 and keeps it in state 2 (not 4).
    assert_eq!(app.resume_attachment_acquisitions(35, 16).unwrap(), 1);
    assert_eq!(host_row(&store, &asset), (2, Some(35), 1, 3, 3));
    assert_eq!(
        transfer(&app, "reopen-mirror-wait", true).state,
        AttachmentTransferState::PolicyBlocked
    );
}

/// mdk#5255: `block_attachment_untrusted_host_with_wait(..., false)` parks
/// immediately in state 4 even for a brand-new message (non-404 terminal or
/// integrity errors must not enter the 5-minute mirror-wait loop).
#[test]
fn terminal_non_404_untrusted_host_parks_immediately_even_for_new_message() {
    let (store, app, asset) = requested("terminal-non-404");
    app.enable_attachment_automatic_history(&asset).unwrap();
    let job = claim(&app, &asset, 12, 72);
    app.block_attachment_untrusted_host_with_wait(&job, 12, false)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 1, 1));
    assert_eq!(
        transfer(&app, "terminal-non-404", true).state,
        AttachmentTransferState::PolicyBlocked
    );
}

/// mdk#5255: when a delayed mirror lookup's lease expires on a running worker
/// (without a process restart), `claim_attachment_acquisition` must settle and
/// refund the interrupted lookup before checking the 4-attempt exhaustion bound
/// so a row with 3 prior charged attempts can look again instead of turning
/// into `RetryExhausted`.
#[test]
fn delayed_mirror_lookup_lease_reclaim_without_restart_at_three_attempts() {
    let (store, app, asset) = requested("lease-reclaim-mirror-wait");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );
    // Initial claim temporarily bumps attempts & acquisition_attempts to 4.
    let first_job = claim(&app, &asset, 30, 90);
    assert_eq!(host_row(&store, &asset), (1, Some(90), 1, 4, 4));

    // Lease expires at t=90 while the worker is still running (no restart /
    // no `resume_attachment_acquisitions`). Reclaiming at t=95 must refund the
    // interrupted lookup first, claim a new attempt, and keep the wait marker.
    let reclaimed = claim(&app, &asset, 95, 155);
    assert_ne!(reclaimed.attempt, first_job.attempt);
    assert_eq!(host_row(&store, &asset), (1, Some(155), 1, 4, 4));

    // Settling a 404 miss within the window refunds the reclaimed lookup back to 3.
    app.block_attachment_untrusted_host_with_wait(&reclaimed, 96, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (2, Some(182), 1, 3, 3));
    assert_eq!(
        transfer(&app, "lease-reclaim-mirror-wait", true).state,
        AttachmentTransferState::PolicyBlocked
    );
}

/// mdk#5255: the final delayed mirror lookup after the waiting window expires
/// must also refund its acquisition attempt so it cannot spend slot four and
/// block explicit tap readmission.
#[test]
fn final_delayed_mirror_lookup_after_window_refunds_attempt_for_tap_readmission() {
    let (store, app, asset) = requested("final-mirror-lookup-refund");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );
    // Claim the final mirror lookup at t=400 (past the 300s waiting window from sent_at=10).
    let job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));

    // Final 404 miss parks in state 4 (`PolicyBlocked(UntrustedHost)`), but
    // keeps the lookup free (`attempts=3, acquisition_attempts=3`).
    app.block_attachment_untrusted_host_with_wait(&job, 401, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 3, 3));
    assert_eq!(
        transfer(&app, "final-mirror-lookup-refund", true).state,
        AttachmentTransferState::PolicyBlocked
    );

    // Explicit tap readmission succeeds because slot four was not spent.
    assert!(app.promote_attachment_demand(&asset, 402).unwrap());
    assert_eq!(
        transfer(&app, "final-mirror-lookup-refund", true).state,
        AttachmentTransferState::Queued
    );
}

/// mdk#5255: a user tap arriving while a delayed mirror lookup is in flight
/// (at 3 prior charged attempts) must preserve the lookup's identity through
/// settlement so a 404 refunds the lookup and requeues the explicit request
/// onto sender locators instead of exhausting slot four.
#[test]
fn tap_during_delayed_mirror_lookup_at_three_attempts_requeues_instead_of_exhausting() {
    let (store, app, asset) = requested("tap-during-mirror-lookup");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );
    // Claim the delayed mirror lookup while the window is closing (t=400).
    let job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));

    // User taps while the trusted-only GET is still in flight.
    assert!(app.promote_attachment_demand(&asset, 401).unwrap());
    // The live claim keeps `untrusted_host_blocked=1` until settlement while
    // projecting as Downloading (not PolicyBlocked).
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));
    assert_eq!(
        transfer(&app, "tap-during-mirror-lookup", true).state,
        AttachmentTransferState::Downloading
    );

    // The in-flight trusted-only GET settles with 404: refund the delayed
    // lookup back to 3 and requeue immediately for explicit sender-locator fetch.
    app.block_attachment_untrusted_host_with_wait(&job, 402, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (0, Some(402), 0, 3, 3));
    assert_eq!(
        transfer(&app, "tap-during-mirror-lookup", true).state,
        AttachmentTransferState::Queued
    );
    assert_eq!(candidates(&app, 402, true), vec![asset]);
}

/// mdk#5255: an ordinary (non-delayed) fourth acquisition on an old message
/// that never entered mirror wait must keep its charge on a trusted 404 and
/// remain `RetryExhausted` even if the host policy switches to
/// `AllowSenderLocators`.
#[test]
fn ordinary_fourth_acquisition_on_old_message_stays_exhausted_on_trusted_404() {
    let (store, app, asset) = requested("ordinary-fourth-old-404");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=0, due=400, untrusted_host_blocked=0, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );
    // Claim ordinary 4th acquisition well past the 300s waiting window.
    let job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 0, 4, 4));

    // Trusted 404 must NOT refund an ordinary acquisition that never entered
    // mirror wait.
    app.block_attachment_untrusted_host_with_wait(&job, 401, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 4, 4));
    assert_eq!(
        transfer(&app, "ordinary-fourth-old-404", true).state,
        AttachmentTransferState::RetryExhausted
    );

    // Switching to AllowSenderLocators must NOT reopen the exhausted row.
    app.set_automatic_fetch_policy(
        &crate::AutomaticFetchPolicy {
            host_policy: crate::AutoFetchHostPolicy::AllowSenderLocators,
            ..crate::AutomaticFetchPolicy::default()
        },
        402,
    )
    .unwrap();
    assert_eq!(
        app.resume_untrusted_host_attachments(402).unwrap(),
        0,
        "ordinary exhausted fourth attempt must not reopen on policy switch"
    );
    assert_eq!(
        transfer(&app, "ordinary-fourth-old-404", true).state,
        AttachmentTransferState::RetryExhausted
    );
}

/// mdk#5255: `explicitly_retry_attachment` (`AttachmentControl::Retry`) during
/// an in-flight delayed mirror lookup (`state=1, untrusted_host_blocked=1`) at
/// three prior charged attempts must preserve `untrusted_host_blocked=1` so a
/// 404 settlement refunds the lookup and requeues onto sender locators instead
/// of exhausting into `RetryExhausted`.
#[test]
fn retry_during_delayed_mirror_lookup_at_three_attempts_requeues_instead_of_exhausting() {
    let (store, app, asset) = requested("retry-during-mirror-lookup");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );
    let job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));

    // User triggers explicit Retry while the trusted-only GET is still running.
    assert!(app.explicitly_retry_attachment(&asset, 401).unwrap());
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));
    assert_eq!(
        transfer(&app, "retry-during-mirror-lookup", true).state,
        AttachmentTransferState::Downloading
    );

    // 404 settlement must refund the delayed mirror lookup back to 3 and
    // requeue immediately for explicit sender-locator fetch.
    app.block_attachment_untrusted_host_with_wait(&job, 402, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (0, Some(402), 0, 3, 3));
    assert_eq!(
        transfer(&app, "retry-during-mirror-lookup", true).state,
        AttachmentTransferState::Queued
    );
    assert_eq!(candidates(&app, 402, true), vec![asset]);
}

/// mdk#5255: losing network permission during a delayed mirror wait (`state=2,
/// untrusted_host_blocked=1`) and automatically restoring permission later must
/// restore `state=2` rather than `state=0`, preserving the delayed-mirror
/// lookup identity so a post-window 404 refunds attempt 4 and lets an explicit
/// tap readmit with 3 attempts remaining instead of reporting `RetryExhausted`.
#[test]
fn permission_loss_and_automatic_resume_preserves_delayed_mirror_lookup_identity() {
    let (store, app, asset) = requested("perm-resume-mirror-lookup");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );

    // Permission loss parks the waiting row in state 5 while keeping its
    // delayed-mirror marker intact.
    app.park_attachment_permission(&asset).unwrap();
    assert_eq!(host_row(&store, &asset), (5, None, 1, 3, 3));

    // Automatic permission restoration after the 5-minute waiting window must
    // restore state 2 (delayed mirror lookup) instead of state 0.
    assert_eq!(app.resume_permitted_attachments(400, [true; 4]).unwrap(), 1);
    assert_eq!(host_row(&store, &asset), (2, Some(400), 1, 3, 3));

    // Claiming the resumed lookup preserves `untrusted_host_blocked = 1`.
    let job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));

    // A final 404 after window expiry refunds the lookup back to 3 attempts
    // and parks as `PolicyBlocked` rather than exhausting into `RetryExhausted`.
    app.block_attachment_untrusted_host_with_wait(&job, 401, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 3, 3));
    assert_eq!(
        transfer(&app, "perm-resume-mirror-lookup", true).state,
        AttachmentTransferState::PolicyBlocked
    );

    // Explicit tap readmits the row with 3 attempts remaining.
    assert!(matches!(
        app.request_explicit_attachment(
            GROUP,
            &selected("perm-resume-mirror-lookup"),
            digest(),
            402
        )
        .unwrap(),
        AttachmentDemand::Requested(_)
    ));
    assert_eq!(
        transfer(&app, "perm-resume-mirror-lookup", true).state,
        AttachmentTransferState::Queued
    );
    assert_eq!(candidates(&app, 402, true), vec![asset]);
}

/// mdk#5255: pausing permission while a delayed mirror lookup is already
/// claimed (`state=1, untrusted_host_blocked=1`) and settling the interrupted
/// attempt via `fail_attachment_acquisition` must preserve
/// `untrusted_host_blocked=1` across `state=5` and permission resume so a
/// post-window 404 still refunds attempt 4 instead of exhausting into
/// `RetryExhausted`.
#[test]
fn permission_loss_during_live_delayed_lookup_preserves_marker_through_resume() {
    let (store, app, asset) = requested("perm-loss-live-mirror-lookup");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );
    // Claim the delayed mirror lookup (`state=1, untrusted_host_blocked=1`).
    let job = claim(&app, &asset, 30, 90);
    assert_eq!(host_row(&store, &asset), (1, Some(90), 1, 4, 4));

    // Permission drops while the lookup is in flight; `fail_attachment_acquisition`
    // refunds both `attempts` (so retry backoff does not compound) and
    // `acquisition_attempts` into `state=5` while preserving
    // `untrusted_host_blocked=1`.
    app.pause_automatic_attachments(35).unwrap();
    assert!(
        app.fail_attachment_acquisition(&job, Some(400))
            .unwrap()
            .applied()
    );
    assert_eq!(host_row(&store, &asset), (5, None, 1, 3, 3));

    // Permission returns after the 5-minute window: restores `state=2` with
    // the delayed marker and uncompounded `attempts=3` intact.
    assert_eq!(app.resume_permitted_attachments(400, [true; 4]).unwrap(), 1);
    assert_eq!(host_row(&store, &asset), (2, Some(400), 1, 3, 3));

    // Next claim keeps `untrusted_host_blocked=1` and records `attempts=4`, and
    // a final 404 refunds attempt 4 back to 3 (`PolicyBlocked`) so an explicit
    // tap readmits cleanly.
    let resumed_job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));
    assert_eq!(
        app.attachment_acquisition_status(&resumed_job.reference)
            .unwrap()
            .unwrap()
            .attempts,
        4,
        "retry_at reads attachment_acquisition_status().attempts; permission interruption must not double backoff"
    );
    app.block_attachment_untrusted_host_with_wait(&resumed_job, 401, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 3, 3));
    assert_eq!(
        transfer(&app, "perm-loss-live-mirror-lookup", true).state,
        AttachmentTransferState::PolicyBlocked
    );
    assert!(matches!(
        app.request_explicit_attachment(
            GROUP,
            &selected("perm-loss-live-mirror-lookup"),
            digest(),
            402
        )
        .unwrap(),
        AttachmentDemand::Requested(_)
    ));
    assert_eq!(
        transfer(&app, "perm-loss-live-mirror-lookup", true).state,
        AttachmentTransferState::Queued
    );
    assert_eq!(candidates(&app, 402, true), vec![asset]);
}

/// mdk#5255: parking a delayed mirror wait (`state=2, untrusted_host_blocked=1`)
/// for low disk space before claim and later readmitting it when space returns
/// must restore `state=2` (when `TrustedServersOnly` is still active) so the
/// next claim preserves `untrusted_host_blocked=1` and a post-window 404
/// refunds attempt 4 instead of exhausting into `RetryExhausted`.
#[test]
fn low_disk_parking_and_storage_readmission_preserves_delayed_mirror_lookup() {
    let (store, app, asset) = requested("low-disk-mirror-lookup");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );

    // Park for low disk before claim: stays parked in state 4 with the marker.
    assert!(app.park_attachment_admission(&asset, 1024, 30).unwrap());
    assert_eq!(host_row(&store, &asset), (4, None, 1, 3, 3));

    // Disk space returns after the 5-minute window: restores state 2 (delayed
    // lookup) while `TrustedServersOnly` is still active.
    assert_eq!(
        app.readmit_storage_blocked_attachments(
            400,
            0,
            100 * 1024 * 1024,
            true,
            crate::ReadmitAdmission {
                checkpointed_at_least: 0,
                uncheckpointed: true,
            },
            |_| 1024,
        )
        .unwrap(),
        1
    );
    assert_eq!(host_row(&store, &asset), (2, Some(400), 1, 3, 3));

    // Claim preserves `untrusted_host_blocked=1`; final 404 refunds attempt 4
    // back to 3 (`PolicyBlocked`) so an explicit tap readmits cleanly.
    let job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));
    app.block_attachment_untrusted_host_with_wait(&job, 401, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 3, 3));
    assert_eq!(
        transfer(&app, "low-disk-mirror-lookup", true).state,
        AttachmentTransferState::PolicyBlocked
    );
    assert!(matches!(
        app.request_explicit_attachment(GROUP, &selected("low-disk-mirror-lookup"), digest(), 402)
            .unwrap(),
        AttachmentDemand::Requested(_)
    ));
    assert_eq!(candidates(&app, 402, true), vec![asset]);
}

/// mdk#5255: switching the host policy to `AllowSenderLocators` while a
/// delayed mirror row is permission-paused (`state=5, untrusted_host_blocked=1`)
/// must clear `untrusted_host_blocked` so resuming opens an ordinary
/// sender-locator attempt whose interruption/restart at attempt 4 is NOT
/// refunded as a delayed mirror lookup.
#[test]
fn policy_switch_while_permission_paused_clears_delayed_marker_before_ordinary_fourth_claim() {
    let (store, app, asset) = requested("perm-paused-policy-switch");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );

    // Pause for permission while awaiting mirror (`state=5, untrusted_host_blocked=1`).
    app.park_attachment_permission(&asset).unwrap();
    assert_eq!(host_row(&store, &asset), (5, None, 1, 3, 3));

    // Switch policy to `AllowSenderLocators` while still permission-paused.
    app.set_automatic_fetch_policy(
        &crate::AutomaticFetchPolicy {
            host_policy: crate::AutoFetchHostPolicy::AllowSenderLocators,
            ..crate::AutomaticFetchPolicy::default()
        },
        350,
    )
    .unwrap();
    assert_eq!(
        host_row(&store, &asset),
        (5, None, 0, 3, 3),
        "switching to AllowSenderLocators must clear stale delayed-mirror marker on state=5 rows"
    );

    // Permission resumes: row returns to ordinary `state=0` (unmarked).
    assert_eq!(app.resume_permitted_attachments(400, [true; 4]).unwrap(), 1);
    assert_eq!(host_row(&store, &asset), (0, Some(400), 0, 3, 3));

    // Claim ordinary 4th attempt and simulate restart mid-flight: must NOT
    // refund attempt 4 as a delayed mirror lookup (exhausts into state 4).
    let _job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 0, 4, 4));
    assert_eq!(app.resume_attachment_acquisitions(405, 16).unwrap(), 1);
    assert_eq!(host_row(&store, &asset), (4, None, 0, 4, 4));
    assert_eq!(
        transfer(&app, "perm-paused-policy-switch", true).state,
        AttachmentTransferState::RetryExhausted
    );
}

/// mdk#5255: hitting low disk while a delayed mirror lookup is already claimed
/// (`block_attachment_storage`) must preserve `untrusted_host_blocked=1` across
/// storage parking and readmission under `TrustedServersOnly`, while switching
/// to `AllowSenderLocators` during a live lookup clears the marker on settle
/// so subsequent ordinary claims do not inherit delayed-mirror refunds.
#[test]
fn mid_flight_storage_block_preserves_delayed_mirror_lookup_through_readmission() {
    let (store, app, asset) = requested("mid-flight-storage-mirror-lookup");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );
    let job = claim(&app, &asset, 30, 90);
    assert_eq!(host_row(&store, &asset), (1, Some(90), 1, 4, 4));

    // Mid-flight low disk refunds the lookup into state 4 while preserving the
    // delayed-mirror marker and reporting StorageBlocked.
    assert!(
        app.block_attachment_storage(&job, 1024, 35)
            .unwrap()
            .applied()
    );
    assert_eq!(host_row(&store, &asset), (4, None, 1, 3, 3));
    assert_eq!(
        transfer(&app, "mid-flight-storage-mirror-lookup", true).state,
        AttachmentTransferState::StorageBlocked
    );

    // Space returns after the 5-minute window: restores state 2 so the next
    // claim still refunds a final 404 back to 3 (`PolicyBlocked`).
    assert_eq!(
        app.readmit_storage_blocked_attachments(
            400,
            0,
            100 * 1024 * 1024,
            true,
            crate::ReadmitAdmission {
                checkpointed_at_least: 0,
                uncheckpointed: true,
            },
            |_| 1024,
        )
        .unwrap(),
        1
    );
    assert_eq!(host_row(&store, &asset), (2, Some(400), 1, 3, 3));
    let resumed_job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));
    app.block_attachment_untrusted_host_with_wait(&resumed_job, 401, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 3, 3));
    assert_eq!(
        transfer(&app, "mid-flight-storage-mirror-lookup", true).state,
        AttachmentTransferState::PolicyBlocked
    );

    // Policy switch to `AllowSenderLocators` while a delayed lookup is live
    // pauses the live row and clears `untrusted_host_blocked` when settled via
    // `block_attachment_storage`, so permission resume opens an ordinary claim.
    let (store2, app2, asset2) = requested("live-storage-block-policy-switch");
    app2.enable_attachment_automatic_history(&asset2).unwrap();
    execute(
        &store2,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset2.token],
    );
    let live_job = claim(&app2, &asset2, 30, 90);
    app2.set_automatic_fetch_policy(
        &crate::AutomaticFetchPolicy {
            host_policy: crate::AutoFetchHostPolicy::AllowSenderLocators,
            ..crate::AutomaticFetchPolicy::default()
        },
        32,
    )
    .unwrap();
    assert!(
        app2.block_attachment_storage(&live_job, 1024, 35)
            .unwrap()
            .applied()
    );
    assert_eq!(host_row(&store2, &asset2), (5, None, 0, 3, 3));
    assert_eq!(app2.resume_permitted_attachments(40, [true; 4]).unwrap(), 1);
    assert_eq!(host_row(&store2, &asset2), (0, Some(47), 0, 3, 3));
}

/// mdk#5255: if SQLite fails to record the interruption of a live
/// permission-paused delayed mirror lookup, the next worker pass calls
/// `prepare_attachment_acquisition` before `claim_attachment_acquisition`.
/// Preparation must settle the expired lookup (refunding both counters,
/// fencing the old lease, and preserving the delayed-mirror marker) while
/// still enforcing the 64-request network cap.
#[test]
fn prepare_after_failed_permission_pause_write_refunds_delayed_lookup_and_preserves_network_cap() {
    // Case A: failed completion write on a permission-paused delayed lookup
    // below the network cap refunds both counters, fences the old lease, and
    // lets permission restoration + Retry succeed.
    let (store, app, asset) = requested("prepare-failed-perm-pause");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3,
             acquisition_attempts=3, network_attempts=5
         WHERE token=?1",
        [&asset.token],
    );
    let old_job = claim(&app, &asset, 30, 90);
    assert_eq!(host_row(&store, &asset), (1, Some(90), 1, 4, 4));
    app.pause_automatic_attachments(35).unwrap();
    // Simulate failed completion write: row stays state=1 with expired due=90
    // until the normal worker pass calls `prepare_attachment_acquisition`.
    assert!(
        app.prepare_attachment_acquisition(&asset, 100)
            .unwrap()
            .is_none()
    );
    assert_eq!(host_row(&store, &asset), (5, None, 1, 3, 3));
    // Old lease is fenced (attempt cleared to NULL).
    assert!(
        !app.fail_attachment_acquisition(&old_job, Some(120))
            .unwrap()
            .applied()
    );

    // Permission restores after the 5-minute window: restores state=2 with
    // both counters at 3, final 404 refunds to PolicyBlocked, and Retry works.
    assert_eq!(app.resume_permitted_attachments(400, [true; 4]).unwrap(), 1);
    assert_eq!(host_row(&store, &asset), (2, Some(400), 1, 3, 3));
    let resumed_job = claim(&app, &asset, 400, 460);
    assert_eq!(host_row(&store, &asset), (1, Some(460), 1, 4, 4));
    app.block_attachment_untrusted_host_with_wait(&resumed_job, 401, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 3, 3));
    assert_eq!(
        transfer(&app, "prepare-failed-perm-pause", true).state,
        AttachmentTransferState::PolicyBlocked
    );
    assert!(app.retry_attachment_acquisition(&asset, 405).unwrap());
    assert_eq!(
        transfer(&app, "prepare-failed-perm-pause", true).state,
        AttachmentTransferState::Queued
    );
    assert_eq!(candidates(&app, 405, true), vec![asset]);

    // Case B: when network_attempts is already at the 64-request cap,
    // preparation parks permanently into state=4 (RetryExhausted) and
    // permission restoration cannot resurrect it.
    let (store_cap, app_cap, asset_cap) = requested("prepare-failed-perm-pause-net-cap");
    app_cap
        .enable_attachment_automatic_history(&asset_cap)
        .unwrap();
    execute(
        &store_cap,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3,
             acquisition_attempts=3, network_attempts=63
         WHERE token=?1",
        [&asset_cap.token],
    );
    let _cap_job = claim(&app_cap, &asset_cap, 30, 90);
    execute(
        &store_cap,
        "UPDATE attachment_acquisition SET network_attempts=64 WHERE token=?1",
        [&asset_cap.token],
    );
    app_cap.pause_automatic_attachments(35).unwrap();
    assert!(
        app_cap
            .prepare_attachment_acquisition(&asset_cap, 100)
            .unwrap()
            .is_none()
    );
    assert_eq!(host_row(&store_cap, &asset_cap), (4, None, 1, 3, 3));
    assert_eq!(
        transfer(&app_cap, "prepare-failed-perm-pause-net-cap", true).state,
        AttachmentTransferState::RetryExhausted
    );
    assert_eq!(
        app_cap
            .resume_permitted_attachments(400, [true; 4])
            .unwrap(),
        0
    );
    assert_no_claim(&app_cap, &asset_cap, 400, 460);
}

/// mdk#5255: covers three settlement edge cases:
/// 1. Pruned/missing `app_events` row (`sent_at` subquery is NULL) settles
///    cleanly without throwing `InvalidColumnType`.
/// 2. A 404 arriving after `permission_paused=1` parks in `state=5` with
///    `permission_paused=1` and refunded counters instead of arming a live
///    `state=2` wake.
/// 3. A tap/Retry arriving after permission pause but before
///    `fail_attachment_acquisition` still refunds the delayed mirror lookup
///    instead of exhausting slot 4.
#[test]
fn settlement_handles_null_sent_at_paused_404_and_tap_before_fail() {
    // 1. NULL sent_at settles cleanly to parked state 4 without error.
    let (store, app, asset) = requested("null-sent-at-settle");
    let job = claim(&app, &asset, 30, 90);
    store
        .lock()
        .unwrap()
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             DELETE FROM app_events WHERE message_id_hex='null-sent-at-settle';
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    app.block_attachment_untrusted_host_with_wait(&job, 35, true)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (4, None, 1, 1, 0));

    // 2. 404 arriving while permission_paused=1 refunds and parks in state=5
    //    without writing the 120s automatic mirror delay into retry_not_before.
    let (store2, app2, asset2) = requested("paused-404-await-copy");
    app2.enable_attachment_automatic_history(&asset2).unwrap();
    let job2 = claim(&app2, &asset2, 130, 190);
    app2.pause_automatic_attachments(132).unwrap();
    app2.block_attachment_untrusted_host_with_wait(&job2, 135, true)
        .unwrap();
    assert_eq!(host_row(&store2, &asset2), (5, None, 1, 0, 0));
    let paused_flag: i64 = store2
        .lock()
        .unwrap()
        .query_row(
            "SELECT permission_paused FROM attachment_acquisition WHERE token=?1",
            [&asset2.token],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(paused_flag, 1);
    // An explicit tap after the pause cooldown (132 + 15 = 147) must be
    // immediately due and claimable at 150 without waiting behind the 120s
    // automatic mirror delay (135 + 120 = 255), and a stale automatic claim
    // must be refused without charging an attempt.
    assert!(app2.promote_attachment_demand(&asset2, 150).unwrap());
    assert_eq!(host_row(&store2, &asset2), (0, Some(150), 0, 0, 0));
    assert!(
        app2.claim_attachment_acquisition_matching(&asset2, 150, 210, false)
            .unwrap()
            .is_none()
    );
    assert_eq!(host_row(&store2, &asset2), (0, Some(150), 0, 0, 0));
    assert!(
        app2.claim_attachment_acquisition_matching(&asset2, 150, 210, true)
            .unwrap()
            .is_some()
    );

    // 3. Tap/Retry after permission pause but before fail_attachment_acquisition
    //    clears permission_paused=0 while keeping untrusted_host_blocked=1;
    //    fail_attachment_acquisition still refunds both counters instead of
    //    exhausting attempt 4.
    let (store3, app3, asset3) = requested("tap-after-pause-before-fail");
    app3.enable_attachment_automatic_history(&asset3).unwrap();
    execute(
        &store3,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset3.token],
    );
    let job3 = claim(&app3, &asset3, 30, 90);
    app3.pause_automatic_attachments(32).unwrap();
    assert!(app3.promote_attachment_demand(&asset3, 33).unwrap());
    assert!(
        app3.fail_attachment_acquisition(&job3, Some(40))
            .unwrap()
            .applied()
    );
    assert_eq!(host_row(&store3, &asset3), (2, Some(40), 0, 3, 3));
}

/// mdk#5255: toggling automatic downloads off after a worker reads policy and
/// before claiming a waiting trusted-copy lookup at three of four slots must
/// refuse the non-explicit claim in SQLite without spending slot 4 or clearing
/// `untrusted_host_blocked`, and opting back in must let the claim succeed.
#[test]
fn claim_rechecks_automatic_switch_before_spending_fourth_slot_on_waiting_mirror() {
    let (store, app, asset) = requested("auto-off-before-claim-fourth-slot");
    app.enable_attachment_automatic_history(&asset).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition
         SET state=2, due=30, untrusted_host_blocked=1, attempts=3, acquisition_attempts=3
         WHERE token=?1",
        [&asset.token],
    );

    // Toggle automatic downloads off before claiming; waiting mirror rows stay
    // unpaused in state 2, so the claim transaction itself must recheck the
    // persisted automatic switch.
    app.set_attachment_download_policy(&policy(false, 64), 30)
        .unwrap();
    assert_eq!(host_row(&store, &asset), (2, Some(30), 1, 3, 3));

    assert!(
        app.claim_attachment_acquisition(&asset, 30, 90)
            .unwrap()
            .is_none()
    );
    assert!(
        app.claim_attachment_acquisition_matching(&asset, 30, 90, false)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        host_row(&store, &asset),
        (2, Some(30), 1, 3, 3),
        "refused automatic claim must leave state, delayed-mirror marker, and attempt counters intact"
    );

    // Opting back in lets the fourth slot be claimed cleanly.
    app.set_attachment_download_policy(&policy(true, 64), 35)
        .unwrap();
    let job = app
        .claim_attachment_acquisition_matching(&asset, 35, 95, false)
        .unwrap()
        .expect("re-enabled automatic downloads must allow claiming slot 4");
    assert_eq!(host_row(&store, &asset), (1, Some(95), 1, 4, 4));
    assert_eq!(
        app.begin_attachment_network_attempt_outcome(&job, 35)
            .unwrap(),
        crate::AttachmentNetworkAdmission::Admitted
    );
}

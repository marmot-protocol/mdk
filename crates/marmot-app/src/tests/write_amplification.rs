//! Outer-layer SQLite commit-batching and zero-probe-rollback regression tests (#4414 Phase 1b).

use super::*;
use nostr_relay_builder::MockRelay;
#[cfg(feature = "test-policy-overrides")]
use std::sync::Mutex;

#[cfg(feature = "test-policy-overrides")]
static TRACE_EVENTS: Mutex<Vec<(&'static str, String)>> = Mutex::new(Vec::new());

#[cfg(feature = "test-policy-overrides")]
fn make_trace_cb(tag: &'static str) -> fn(rusqlite::trace::TraceEvent<'_>) {
    match tag {
        "engine" => |event| record_trace("engine", event),
        _ => |event| record_trace("app", event),
    }
}

#[cfg(feature = "test-policy-overrides")]
fn record_trace(tag: &'static str, event: rusqlite::trace::TraceEvent<'_>) {
    if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event {
        let trimmed = sql.trim();
        let upper = trimmed.to_ascii_uppercase();
        let relevant = upper.starts_with("BEGIN")
            || upper.starts_with("COMMIT")
            || upper.starts_with("ROLLBACK")
            || upper.starts_with("SAVEPOINT")
            || upper.starts_with("RELEASE")
            || upper.starts_with("INSERT")
            || upper.starts_with("UPDATE")
            || upper.starts_with("DELETE")
            || upper.starts_with("REPLACE");
        if relevant && let Ok(mut log) = TRACE_EVENTS.lock() {
            let first_line = trimmed.lines().next().unwrap_or(trimmed);
            let snippet: String = first_line.chars().take(120).collect();
            log.push((tag, snippet));
        }
    }
}

#[cfg(feature = "test-policy-overrides")]
#[derive(Debug, Default)]
struct CommitTraceSummary {
    real_commits: usize,
    empty_txs: usize,
    rolled_back_writes: usize,
    details: Vec<String>,
}

/// Count real SQLite commits (explicit transactions that wrote >= 1 row OR
/// autocommit DML statements outside an explicit transaction) and any
/// rolled-back write statements (full `ROLLBACK` or `ROLLBACK TO` savepoints).
#[cfg(feature = "test-policy-overrides")]
fn summarize_commits() -> CommitTraceSummary {
    let events = TRACE_EVENTS
        .lock()
        .map(|mut l| std::mem::take(&mut *l))
        .unwrap_or_default();
    let mut summary = CommitTraceSummary::default();
    let mut in_tx = false;
    let mut tx_writes: Vec<String> = Vec::new();
    let mut tx_tag = "";
    for (tag, sql) in events {
        let upper = sql.to_ascii_uppercase();
        if upper.starts_with("BEGIN") {
            in_tx = true;
            tx_tag = tag;
            tx_writes.clear();
        } else if upper.starts_with("COMMIT") {
            if !tx_writes.is_empty() {
                summary.real_commits += 1;
                summary.details.push(format!(
                    "[COMMIT #{} ({tx_tag})] ({} writes) {}",
                    summary.real_commits,
                    tx_writes.len(),
                    tx_writes.join(" | ")
                ));
            } else {
                summary.empty_txs += 1;
            }
            in_tx = false;
            tx_writes.clear();
        } else if upper.starts_with("ROLLBACK TO") {
            summary.rolled_back_writes += tx_writes.len().max(1);
            summary.details.push(format!(
                "[ROLLBACK TO ({tag})] ({} prior writes) {sql}",
                tx_writes.len()
            ));
        } else if upper.starts_with("ROLLBACK") {
            if !tx_writes.is_empty() {
                summary.rolled_back_writes += tx_writes.len();
                summary.details.push(format!(
                    "[ROLLBACK ({tx_tag})] ({} writes) {}",
                    tx_writes.len(),
                    tx_writes.join(" | ")
                ));
            }
            in_tx = false;
            tx_writes.clear();
        } else if upper.starts_with("SAVEPOINT") || upper.starts_with("RELEASE") {
            if in_tx {
                tx_writes.push(sql);
            }
        } else if in_tx {
            tx_writes.push(sql);
        } else {
            summary.real_commits += 1;
            summary.details.push(format!(
                "[AUTOCOMMIT #{} ({tag})] {sql}",
                summary.real_commits
            ));
        }
    }
    summary
}

#[cfg(feature = "test-policy-overrides")]
fn attach_traces(client: &AppClient, app: &MarmotApp, label: &str) {
    let app_store = app.account_storage(label).unwrap();
    let same = client.engine_storage.shares_connection_with(&app_store);
    client
        .engine_storage
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(make_trace_cb("engine")),
        )
        .unwrap();
    if !same {
        app_store
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                Some(make_trace_cb("app")),
            )
            .unwrap();
    }
}

#[cfg(feature = "test-policy-overrides")]
fn detach_traces(client: &AppClient, app: &MarmotApp, label: &str) {
    let _ = client
        .engine_storage
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None);
    let _ = app
        .account_storage(label)
        .unwrap()
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None);
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase1b_outer_sqlite_commit_budgets_and_zero_probe_rollbacks() {
    let relay = MockRelay::run().await.expect("relay");
    let url = relay.url().await.to_string();

    let dir_a = tempfile::tempdir().expect("dir a");
    let dir_b = tempfile::tempdir().expect("dir b");
    let dir_c = tempfile::tempdir().expect("dir c");

    AccountHome::open(dir_a.path())
        .create_account("alice")
        .unwrap();
    AccountHome::open(dir_b.path())
        .create_account("bob")
        .unwrap();
    AccountHome::open(dir_c.path())
        .create_account("carol")
        .unwrap();
    let bob_pub = AccountHome::open(dir_b.path())
        .account("bob")
        .unwrap()
        .account_id_hex;
    let carol_pub = AccountHome::open(dir_c.path())
        .account("carol")
        .unwrap()
        .account_id_hex;

    let mk_app = |dir: &tempfile::TempDir| {
        MarmotApp::with_relay_and_config(
            dir.path(),
            url.clone(),
            MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(true)
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0),
        )
    };
    let app_a = mk_app(&dir_a);
    let app_b = mk_app(&dir_b);
    let app_c = mk_app(&dir_c);

    let mut alice = app_a.client("alice").await.unwrap();
    let mut bob = app_b.client("bob").await.unwrap();
    let mut carol = app_c.client("carol").await.unwrap();

    alice.publish_key_package().await.unwrap();
    bob.publish_key_package().await.unwrap();
    carol.publish_key_package().await.unwrap();

    let group_id = alice
        .create_group("phase1b-tx", &[bob_pub.as_str()])
        .await
        .unwrap()
        .operation
        .expect("created");
    let _ = bob.sync().await.unwrap();
    bob.accept_group_invite(&group_id).unwrap();
    let _ = bob.sync().await.unwrap();
    let _ = alice.sync().await.unwrap();

    // 1. Send 1 plain chat message (Alice): was 10 commits in Phase 1a (22 pre-1a), now <= 6.
    attach_traces(&alice, &app_a, "alice");
    TRACE_EVENTS.lock().unwrap().clear();
    alice
        .send_app_event(
            &group_id,
            AppMessageIntent::Chat {
                content: "hello phase 1b".into(),
            },
        )
        .await
        .unwrap();
    let send_msg = summarize_commits();
    detach_traces(&alice, &app_a, "alice");
    assert!(
        send_msg.real_commits <= 6,
        "alice send_message exceeded Phase 1b commit budget (got {}, want <= 6):\n{}",
        send_msg.real_commits,
        send_msg.details.join("\n")
    );
    assert_eq!(
        send_msg.rolled_back_writes,
        0,
        "alice send_message must not perform rolled-back writes:\n{}",
        send_msg.details.join("\n")
    );

    // 2. Bob receives the chat message (sync): 4 commits when relay EOSE
    // arrives in the same native ingress turn (coalescing inventory flush with
    // live cursor promotion), or 5 when EOSE arrives on the following turn.
    attach_traces(&bob, &app_b, "bob");
    TRACE_EVENTS.lock().unwrap().clear();
    let _ = bob.sync().await.unwrap();
    let recv_msg = summarize_commits();
    detach_traces(&bob, &app_b, "bob");
    let bob_messages = app_b.messages("bob").unwrap();
    assert!(
        bob_messages
            .iter()
            .any(|msg| msg.group_id_hex == hex::encode(group_id.as_slice())
                && msg.plaintext == "hello phase 1b"),
        "bob durable timeline must contain the exact received message before checking commit budget"
    );
    assert!(
        recv_msg.real_commits <= 5,
        "bob receive_app_message exceeded Phase 1b commit budget (got {}, want <= 5):\n{}",
        recv_msg.real_commits,
        recv_msg.details.join("\n")
    );
    assert_eq!(
        recv_msg.rolled_back_writes,
        0,
        "bob receive_app_message must not perform rolled-back writes:\n{}",
        recv_msg.details.join("\n")
    );

    // 3. Alice authors 1 profile update commit: was 12 commits in Phase 1a (30 pre-1a), now <= 6.
    attach_traces(&alice, &app_a, "alice");
    TRACE_EVENTS.lock().unwrap().clear();
    alice
        .update_group_profile(&group_id, Some("phase1b-renamed"), None)
        .await
        .unwrap();
    let profile = summarize_commits();
    detach_traces(&alice, &app_a, "alice");
    assert!(
        profile.real_commits <= 6,
        "alice update_group_profile exceeded Phase 1b commit budget (got {}, want <= 6):\n{}",
        profile.real_commits,
        profile.details.join("\n")
    );
    assert_eq!(
        profile.rolled_back_writes,
        0,
        "alice update_group_profile must not perform rolled-back writes:\n{}",
        profile.details.join("\n")
    );

    // 4. Bob receives and applies Alice's commit (sync + convergence):
    //    - Combined sync + convergence apply: <= 10 commits (typically 3 sync
    //      + 6 converge = 9, or 7 total when the wall-clock boundary lets sync
    //      converge immediately; down from 13 commits + 19-write `openmls_values`
    //      SAVEPOINT ROLLBACK in Phase 1a, 20 pre-1a) and 0 rolled-back writes.
    attach_traces(&bob, &app_b, "bob");
    TRACE_EVENTS.lock().unwrap().clear();
    let _ = bob.sync().await.unwrap();
    let sync_commit = summarize_commits();
    assert_eq!(
        sync_commit.rolled_back_writes,
        0,
        "bob sync_commit must not perform rolled-back writes:\n{}",
        sync_commit.details.join("\n")
    );

    TRACE_EVENTS.lock().unwrap().clear();
    let _ = bob
        .advance_convergence_after_runtime_sync(&group_id)
        .await
        .unwrap();
    assert_eq!(bob.runtime.group_record(&group_id).unwrap().epoch.0, 2);
    let apply_commit = summarize_commits();
    detach_traces(&bob, &app_b, "bob");
    let combined_commit_apply = sync_commit.real_commits + apply_commit.real_commits;
    assert!(
        combined_commit_apply <= 10,
        "bob sync + apply_commit exceeded Phase 1b commit budget (got {combined_commit_apply} = {} sync + {} converge, want <= 10):\n-- sync --\n{}\n-- converge --\n{}",
        sync_commit.real_commits,
        apply_commit.real_commits,
        sync_commit.details.join("\n"),
        apply_commit.details.join("\n")
    );
    assert_eq!(
        apply_commit.rolled_back_writes,
        0,
        "bob apply_commit speculative probe must not perform rolled-back SQLite writes:\n{}",
        apply_commit.details.join("\n")
    );

    // 5. Alice invites Carol (authoring 1 invite commit + Welcome): was 21 commits + 2-write
    // inline Welcome measurement ROLLBACK in Phase 1a (30 pre-1a), now <= 12 commits and 0 rollbacks.
    attach_traces(&alice, &app_a, "alice");
    TRACE_EVENTS.lock().unwrap().clear();
    alice
        .invite_members(&group_id, &[carol_pub.as_str()])
        .await
        .unwrap();
    let invite = summarize_commits();
    detach_traces(&alice, &app_a, "alice");
    assert!(
        invite.real_commits <= 12,
        "alice invite_members exceeded Phase 1b commit budget (got {}, want <= 12):\n{}",
        invite.real_commits,
        invite.details.join("\n")
    );
    assert_eq!(
        invite.rolled_back_writes,
        0,
        "alice invite_members speculative probe must not perform rolled-back SQLite writes:\n{}",
        invite.details.join("\n")
    );
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batched_projection_rollback_restores_group_mirror_for_join_and_rename() {
    let relay = MockRelay::run().await.expect("relay");
    let url = relay.url().await.to_string();

    let dir_a = tempfile::tempdir().expect("dir a");
    let dir_b = tempfile::tempdir().expect("dir b");

    AccountHome::open(dir_a.path())
        .create_account("alice")
        .unwrap();
    AccountHome::open(dir_b.path())
        .create_account("bob")
        .unwrap();
    let alice_pub = AccountHome::open(dir_a.path())
        .account("alice")
        .unwrap()
        .account_id_hex;
    let bob_pub = AccountHome::open(dir_b.path())
        .account("bob")
        .unwrap()
        .account_id_hex;

    let mk_app = |dir: &tempfile::TempDir| {
        MarmotApp::with_relay_and_config(
            dir.path(),
            url.clone(),
            MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(true)
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0),
        )
    };
    let app_a = mk_app(&dir_a);
    let app_b = mk_app(&dir_b);

    let mut alice = app_a.client("alice").await.unwrap();
    let mut bob = app_b.client("bob").await.unwrap();
    alice.publish_key_package().await.unwrap();
    bob.publish_key_package().await.unwrap();

    let group_id = alice
        .create_group("rollback-invite", &[bob_pub.as_str()])
        .await
        .unwrap()
        .operation
        .expect("created");
    let group_hex = hex::encode(group_id.as_slice());

    // 1a. Verify that a failed outer `with_app_storage_tx` after `save_state`
    //     clears `pending_group_projection_updates` restores the dirty mark so
    //     a newly joined invitation is not lost on retry/reopen.
    app_b
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test(
            "CREATE TRIGGER fail_join_save_state
             BEFORE INSERT ON account_groups
             BEGIN SELECT RAISE(ABORT, 'injected-join-save-state'); END;",
        )
        .unwrap();
    let failed_join = bob.sync().await;
    assert!(
        failed_join.is_err(),
        "injected trigger must fail GroupJoined save_state: {failed_join:?}"
    );
    app_b
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test("DROP TRIGGER fail_join_save_state;")
        .unwrap();
    assert!(
        bob.pending_group_projection_updates.contains(&group_hex),
        "dirty mark must still be pending before outer-commit failure check"
    );
    let failed_outer_commit: Result<(), AppError> = bob.with_app_storage_tx(|this| {
        this.save_state_with_pending_local_group_deletion_frontier_clears()?;
        assert!(
            !this.pending_group_projection_updates.contains(&group_hex),
            "save_state clears dirty mark inside the enclosing transaction"
        );
        Err(AppError::BlockingTask(
            "injected outer commit failure after save_state".into(),
        ))
    });
    assert!(failed_outer_commit.is_err());
    assert!(
        bob.pending_group_projection_updates.contains(&group_hex),
        "failed outer with_app_storage_tx must restore dirty mark cleared by save_state"
    );
    bob.save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    drop(bob);
    drop(app_b);

    let app_b_reopened = mk_app(&dir_b);
    let reopened_join_group = app_b_reopened
        .groups("bob")
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == group_hex)
        .expect("joined group must persist after outer-tx rollback retry and reopen");
    assert_eq!(reopened_join_group.profile.name, "rollback-invite");
    assert!(
        reopened_join_group.pending_confirmation,
        "unanswered invitation must remain pending_confirmation after rollback retry"
    );
    assert_eq!(
        reopened_join_group.welcomer_account_id_hex.as_deref(),
        Some(alice_pub.as_str())
    );
    let welcome_id_hex = reopened_join_group
        .via_welcome_message_id_hex
        .clone()
        .expect("Welcome id must survive rollback retry and reopen");

    // 1b. Verify that a `GroupJoined` batch rolling back inside
    //     `with_app_storage_tx` (after `observe_event` inserts into
    //     `state.groups` and marks it dirty) restores `state.groups` so retry
    //     still sees `previous_group != updated_group` and persists the invite.
    let mut bob = app_b_reopened.client("bob").await.unwrap();
    let _ = bob.sync().await.unwrap();
    let join_effects = marmot_session::AccountDeviceEffects {
        events: vec![
            cgka_traits::engine::GroupEvent::GroupJoined {
                group_id: group_id.clone(),
                via_welcome: cgka_traits::MessageId::new(hex::decode(&welcome_id_hex).unwrap()),
                welcomer: Some(cgka_traits::MemberId::new(hex::decode(&alice_pub).unwrap())),
                explicitly_confirmed: false,
                forwarded: Default::default(),
            },
            cgka_traits::engine::GroupEvent::GroupStateChanged {
                group_id: group_id.clone(),
                epoch: cgka_traits::EpochId(0),
                actor: Some(cgka_traits::MemberId::new(hex::decode(&alice_pub).unwrap())),
                change: cgka_traits::engine::GroupStateChange::MemberAdded {
                    member: cgka_traits::MemberId::new(hex::decode(&bob_pub).unwrap()),
                },
                origin_commit_id: None,
            },
        ],
        ..Default::default()
    };
    app_b_reopened
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test(&format!(
            "DELETE FROM account_groups WHERE group_id_hex = '{group_hex}';"
        ))
        .unwrap();
    bob.state
        .groups
        .retain(|group| group.group_id_hex != group_hex);
    bob.pending_group_projection_updates.remove(&group_hex);
    app_b_reopened
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test(
            "CREATE TRIGGER fail_batched_join_after_mirror
             BEFORE INSERT ON message_timeline
             BEGIN SELECT RAISE(ABORT, 'injected-batched-join-rollback'); END;",
        )
        .unwrap();
    let failed_batched_join = bob
        .observe_scheduled_convergence_effects(&group_id, &join_effects)
        .await;
    assert!(
        failed_batched_join.is_err(),
        "trigger must fail batched GroupJoined tx after observe_event: {failed_batched_join:?}"
    );
    assert!(
        bob.state.groups.get(&group_id).is_none(),
        "rolled-back batched GroupJoined must restore in-memory group mirror"
    );
    app_b_reopened
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test("DROP TRIGGER fail_batched_join_after_mirror;")
        .unwrap();
    let _ = bob.sync().await.unwrap();
    drop(bob);
    drop(app_b_reopened);

    let app_b_after_join = mk_app(&dir_b);
    let reopened_after_batched_join = app_b_after_join
        .groups("bob")
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == group_hex)
        .expect("joined group must persist after batched GroupJoined rollback retry");
    assert_eq!(reopened_after_batched_join.profile.name, "rollback-invite");
    assert!(reopened_after_batched_join.pending_confirmation);
    assert_eq!(
        reopened_after_batched_join
            .welcomer_account_id_hex
            .as_deref(),
        Some(alice_pub.as_str())
    );
    assert_eq!(
        reopened_after_batched_join
            .via_welcome_message_id_hex
            .as_deref(),
        Some(welcome_id_hex.as_str())
    );

    // 2. Let Alice rename the group, then fail Bob's batched rename projection
    //    inside `with_app_storage_tx` after `observe_event` mutates
    //    `state.groups` to the new name. Install the trigger before `bob.sync()`
    //    so whichever of `sync()` or `advance_convergence_after_runtime_sync()`
    //    converges the commit hits the trigger deterministically.
    let mut bob = app_b_after_join.client("bob").await.unwrap();
    bob.accept_group_invite(&group_id).unwrap();
    let _ = bob.sync().await.unwrap();
    alice
        .update_group_profile(&group_id, Some("renamed-after-rollback"), None)
        .await
        .unwrap();
    app_b_after_join
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test(
            "CREATE TRIGGER fail_rename_after_mirror
             BEFORE INSERT ON message_timeline
             BEGIN SELECT RAISE(ABORT, 'injected-rename-rollback'); END;",
        )
        .unwrap();
    let failed_rename = match bob.sync().await {
        Err(error) => Err(error),
        Ok(_) => bob
            .advance_convergence_after_runtime_sync(&group_id)
            .await
            .map(|_| ()),
    };
    assert!(
        failed_rename.is_err(),
        "injected trigger must fail batched rename projection: {failed_rename:?}"
    );
    assert_eq!(
        bob.state
            .groups
            .get(&group_id)
            .map(|group| group.profile.name.as_str()),
        Some("rollback-invite"),
        "rolled-back rename must restore in-memory group mirror"
    );

    // Drop the fault, retry, and reopen from disk to prove the renamed profile
    // is durably stored and was not silently skipped by a stale dirty check.
    app_b_after_join
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test("DROP TRIGGER fail_rename_after_mirror;")
        .unwrap();
    let _ = bob.sync().await.unwrap();
    drop(bob);
    drop(app_b_after_join);

    let app_b_final = mk_app(&dir_b);
    let reopened_renamed = app_b_final
        .groups("bob")
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == group_hex)
        .expect("renamed group must persist after retry and reopen");
    assert_eq!(reopened_renamed.profile.name, "renamed-after-rollback");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batched_dirty_group_save_does_not_deadlock_with_prune_commit_reader() {
    let relay = MockRelay::run().await.expect("relay");
    let url = relay.url().await.to_string();
    let dir_a = tempfile::tempdir().expect("dir a");
    AccountHome::open(dir_a.path())
        .create_account("alice")
        .unwrap();
    let app_a = MarmotApp::with_relay_and_config(
        dir_a.path(),
        url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let mut alice = app_a.client("alice").await.unwrap();
    alice.publish_key_package().await.unwrap();
    let group_id = alice
        .create_group("deadlock-check", &[])
        .await
        .unwrap()
        .operation
        .expect("created");
    let group_hex = hex::encode(group_id.as_slice());
    alice.pending_group_projection_updates.insert(group_hex);

    // Synchronize the exact lock-order inversion window:
    // - Thread 1 holds the SQLite transaction slot inside `with_app_storage_tx`
    //   and runs `save_state_with_pending_local_group_deletion_frontier_clears`
    //   with a dirty group projection.
    // - Thread 2 mimics `subscribe_timeline_messages`: acquires
    //   `prune_commit.read()` (`pin_before_pruning`) then calls
    //   `block_list_revision()`, which acquires the SQLite connection lock.
    // Because `save_state` defers `stitch_reinit_continuity_after_commit()`
    // until after the outer SQLite transaction commits, neither thread blocks
    // on the other's lock.
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let app_reader = app_a.clone();
    let reader_barrier = std::sync::Arc::clone(&barrier);
    let reader = std::thread::spawn(move || {
        let policy = app_reader.timeline_read_policy("alice");
        let _pin = policy.pin_before_pruning();
        reader_barrier.wait();
        let storage = app_reader.account_storage("alice").unwrap();
        storage.app_storage().block_list_revision().unwrap()
    });

    alice
        .with_app_storage_tx(|this| {
            barrier.wait();
            // Yield so the reader thread holding `prune_commit.read()` can
            // proceed toward `block_list_revision()` while we hold the SQLite
            // transaction lock.
            std::thread::yield_now();
            this.save_state_with_pending_local_group_deletion_frontier_clears()
        })
        .unwrap();

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rev = reader.join().expect("reader thread panicked");
        let _ = done_tx.send(rev);
    });
    done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("reader thread deadlocked with batched dirty group save");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_group_batch_with_pq_seed_kind_still_runs_peer_pq_key_scan() {
    let relay = MockRelay::run().await.expect("relay");
    let url = relay.url().await.to_string();
    let dir_a = tempfile::tempdir().expect("dir a");
    let dir_b = tempfile::tempdir().expect("dir b");
    AccountHome::open(dir_a.path())
        .create_account("alice")
        .unwrap();
    AccountHome::open(dir_b.path())
        .create_account("bob")
        .unwrap();
    let alice_pub = AccountHome::open(dir_a.path())
        .account("alice")
        .unwrap()
        .account_id_hex;
    let bob_pub = AccountHome::open(dir_b.path())
        .account("bob")
        .unwrap()
        .account_id_hex;

    let mk_app = |dir: &tempfile::TempDir| {
        MarmotApp::with_relay_and_config(
            dir.path(),
            url.clone(),
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        )
    };
    let app_a = mk_app(&dir_a);
    let app_b = mk_app(&dir_b);
    let mut alice = app_a.client("alice").await.unwrap();
    let mut bob = app_b.client("bob").await.unwrap();
    alice.publish_key_package().await.unwrap();
    bob.publish_key_package().await.unwrap();

    let group_id = alice
        .create_group("pq-scan-ordinary", &[bob_pub.as_str()])
        .await
        .unwrap()
        .operation
        .expect("created");
    let group_hex = hex::encode(group_id.as_slice());
    let _ = bob.sync().await.unwrap();

    // Clear the recorded PQ key scan row for this ordinary group, then feed a
    // single convergence batch containing BOTH `EpochChanged` AND a
    // `MessageReceived` whose inner event kind equals `KIND_ACCOUNT_PQ_SEED`.
    // The fallback branch must still invoke `note_peer_pq_keys` so the scan
    // cannot be suppressed by a peer sending a PQ-seed-kind message.
    app_b
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test(&format!(
            "DELETE FROM group_pq_key_scans WHERE group_id_hex = '{group_hex}';"
        ))
        .unwrap();
    let pq_seed_payload = cgka_traits::app_event::MarmotAppEvent::new(
        alice_pub.clone(),
        unix_now_seconds(),
        crate::client::account_pq_seed::KIND_ACCOUNT_PQ_SEED,
        vec![],
        "{}",
    )
    .encode()
    .unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![
            cgka_traits::engine::GroupEvent::EpochChanged {
                group_id: group_id.clone(),
                from: cgka_traits::EpochId(0),
                to: cgka_traits::EpochId(1),
            },
            cgka_traits::engine::GroupEvent::MessageReceived {
                group_id: group_id.clone(),
                message_id: cgka_traits::MessageId::new(vec![0xAB; 32]),
                sender: cgka_traits::MemberId::new(hex::decode(&alice_pub).unwrap()),
                sender_leaf_index: Some(0),
                epoch: cgka_traits::EpochId(1),
                payload: pq_seed_payload,
                retention: None,
                authority: None,
                encrypted_media_secret: None,
            },
        ],
        ..Default::default()
    };
    bob.observe_scheduled_convergence_effects(&group_id, &effects)
        .await
        .unwrap();
    // Prove the scan actually ran by checking that `group_pq_key_scans` was
    // repopulated for `group_hex` (a `BEFORE INSERT` or query check works;
    // here a direct `DELETE` returning 1 row or an `INSERT` conflict proves it).
    let insert_duplicate = app_b
        .account_storage("bob")
        .unwrap()
        .execute_batch_for_test(&format!(
            "INSERT INTO group_pq_key_scans (group_id_hex) VALUES ('{group_hex}');"
        ));
    assert!(
        insert_duplicate.is_err(),
        "note_peer_pq_keys must have inserted the group_pq_key_scans row despite KIND_ACCOUNT_PQ_SEED in the batch"
    );
}

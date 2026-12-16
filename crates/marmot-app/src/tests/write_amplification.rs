//! Outer-layer SQLite commit-batching and zero-probe-rollback regression tests (#4414 Phase 1b).

use super::*;
use nostr_relay_builder::MockRelay;
use std::sync::Mutex;

static TRACE_EVENTS: Mutex<Vec<(&'static str, String)>> = Mutex::new(Vec::new());

fn make_trace_cb(tag: &'static str) -> fn(rusqlite::trace::TraceEvent<'_>) {
    match tag {
        "engine" => |event| record_trace("engine", event),
        _ => |event| record_trace("app", event),
    }
}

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

fn detach_traces(client: &AppClient, app: &MarmotApp, label: &str) {
    let _ = client
        .engine_storage
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None);
    let _ = app
        .account_storage(label)
        .unwrap()
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None);
}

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
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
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

    tokio::time::sleep(std::time::Duration::from_millis(5_200)).await;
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

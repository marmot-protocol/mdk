//! Relay health's inbox check through a running app against loopback relays:
//! what each relay's answer makes its row, which warnings and events follow,
//! and that the check runs beside the account worker.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, broadcast};
use tokio::time::timeout;
use tokio_tungstenite::{accept_async, tungstenite::Message};

use crate::{
    MarmotAppEvent, RelayHealthFault, RelayHealthState, RelayWarningKind, RelayWarningSeverity,
};

/// How a [`scripted_relay`] answers.
#[derive(Clone, Copy)]
enum Script {
    /// Close every REQ as `ERROR: auth-required:`, challenge, and refuse
    /// every AUTH.
    RefusesAuth,
    /// Close every REQ as `rate-limited:`.
    RateLimited,
    /// Never answer the inbox check's REQ (kind 1059, limit 1); answer any
    /// other REQ with EOSE.
    HoldsCheck,
    /// Close every REQ with `error: temporarily unavailable` and zero records.
    TemporarilyUnavailable,
}

/// A loopback relay running `script` on every connection.
struct Scripted {
    url: String,
    /// Inbox-check REQs it saw.
    checks: Arc<AtomicUsize>,
    /// Notified at each inbox-check REQ.
    checked: Arc<Notify>,
    /// Connections that carried an inbox check and have closed.
    probes_closed: Arc<AtomicUsize>,
    /// Notified as each of those closes.
    probe_closed: Arc<Notify>,
    /// Aborting it drops every connection, which ends a held check.
    server: tokio::task::JoinHandle<()>,
}

async fn scripted_relay(script: Script) -> Scripted {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let checks = Arc::new(AtomicUsize::new(0));
    let checked = Arc::new(Notify::new());
    let probes_closed = Arc::new(AtomicUsize::new(0));
    let probe_closed = Arc::new(Notify::new());
    let server = tokio::spawn({
        let (checks, checked) = (checks.clone(), checked.clone());
        let (probes_closed, probe_closed) = (probes_closed.clone(), probe_closed.clone());
        async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let (checks, checked) = (checks.clone(), checked.clone());
                let (probes_closed, probe_closed) = (probes_closed.clone(), probe_closed.clone());
                connections.spawn(async move {
                    let Ok(mut socket) = accept_async(stream).await else {
                        return;
                    };
                    let mut probe = false;
                    while let Some(Ok(message)) = socket.next().await {
                        let Message::Text(text) = message else {
                            continue;
                        };
                        let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        let inbox_check = frame[2]["kinds"][0] == 1059 && frame[2]["limit"] == 1;
                        let replies = match (frame[0].as_str(), script) {
                            (Some("REQ"), _) if inbox_check => {
                                probe = true;
                                checks.fetch_add(1, Ordering::SeqCst);
                                checked.notify_one();
                                match script {
                                    Script::RefusesAuth => vec![
                                        serde_json::json!([
                                            "CLOSED",
                                            frame[1],
                                            "ERROR: auth-required: sign in"
                                        ]),
                                        serde_json::json!(["AUTH", "check-challenge"]),
                                    ],
                                    Script::RateLimited => vec![serde_json::json!([
                                        "CLOSED",
                                        frame[1],
                                        "rate-limited: slow down"
                                    ])],
                                    Script::HoldsCheck => continue,
                                    Script::TemporarilyUnavailable => vec![serde_json::json!([
                                        "CLOSED",
                                        frame[1],
                                        "error: temporarily unavailable"
                                    ])],
                                }
                            }
                            (Some("REQ"), Script::HoldsCheck) => {
                                vec![serde_json::json!(["EOSE", frame[1]])]
                            }
                            (Some("REQ"), Script::TemporarilyUnavailable) => {
                                checks.fetch_add(1, Ordering::SeqCst);
                                checked.notify_one();
                                vec![serde_json::json!([
                                    "CLOSED",
                                    frame[1],
                                    "error: temporarily unavailable"
                                ])]
                            }
                            (Some("REQ"), _) => vec![serde_json::json!([
                                "CLOSED",
                                frame[1],
                                "restricted: not here"
                            ])],
                            (Some("EVENT"), _) => {
                                vec![serde_json::json!(["OK", frame[1]["id"], true, ""])]
                            }
                            (Some("AUTH"), _) => vec![serde_json::json!([
                                "OK",
                                frame[1]["id"],
                                false,
                                "restricted: not a member"
                            ])],
                            _ => continue,
                        };
                        for reply in replies {
                            if socket
                                .send(Message::Text(reply.to_string().into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                    if probe {
                        probes_closed.fetch_add(1, Ordering::SeqCst);
                        probe_closed.notify_one();
                    }
                });
            }
        }
    });
    Scripted {
        url,
        checks,
        checked,
        probes_closed,
        probe_closed,
        server,
    }
}

/// A unique unreachable loopback relay URL that no unprivileged parallel test
/// can bind (unlike a bind-and-drop ephemeral port).
fn closed_port() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("ws://127.0.0.1:9/closed-{id}")
}

fn retired_relay() -> String {
    format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("a configured retired host")
    )
}

/// An app on `dir` holding `inbox` as `account_id_hex`'s published inbox
/// list beside a NIP-65 list of `write`.
fn app_with_inbox(
    dir: &std::path::Path,
    account_id_hex: &str,
    write: &str,
    inbox: &[&str],
) -> crate::MarmotApp {
    let app = crate::MarmotApp::with_relay_and_config(
        dir,
        write.to_owned(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65.created_at = crate::unix_now_seconds();
    lists.nip65.relays = vec![write.to_owned()];
    lists.inbox.created_at = lists.nip65.created_at;
    lists.inbox.relays = inbox.iter().map(|relay| (*relay).to_owned()).collect();
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(account_id_hex, &lists)
        .unwrap();
    app
}

type Row = (String, RelayHealthState, Option<RelayHealthFault>, bool);

fn rows(health: &crate::AccountRelayHealth) -> Vec<Row> {
    health
        .rows
        .iter()
        .filter(|row| row.roles.contains(&crate::RelayRole::Inbox))
        .map(|row| {
            (
                row.url.clone(),
                row.state,
                row.fault,
                row.checked_at_unix.is_some(),
            )
        })
        .collect()
}

fn sorted(mut rows: Vec<Row>) -> Vec<Row> {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

async fn next_health_change(events: &mut broadcast::Receiver<MarmotAppEvent>, id: &str) {
    timeout(Duration::from_secs(20), async {
        loop {
            if let MarmotAppEvent::RelayHealthChanged { account_id_hex, .. } =
                events.recv().await.unwrap()
                && account_id_hex == id
            {
                return;
            }
        }
    })
    .await
    .expect("a RelayHealthChanged for the account");
}

/// Runs a check, then drops every event sent so far.
///
/// `account_relay_health` can show a check's result or a relay's NIP-11
/// document before the worker announces it, so a test that waited for a state
/// by reading may still have that announcement ahead of it. A finished check
/// has announced everything a read showed before it, so what a later check
/// announces is its own.
async fn catch_up_on_announcements(
    runtime: &crate::MarmotAppRuntime,
    label: &str,
    events: &mut broadcast::Receiver<MarmotAppEvent>,
) {
    runtime.check_account_relays(label).await.unwrap();
    while events.try_recv().is_ok() {}
}

/// A local-key account's worker checks its inbox relays once at its start.
/// A relay that serves the inbox, after demanding authentication or not, is
/// `Healthy`; one that closes the inbox read as `ERROR: auth-required:` and
/// refuses the account's own key is `Failing` and raises a Warning beside the
/// usable ones; a closed port is only `Suspected` because another relay
/// answered; a rate limit establishes nothing. The answer that check changed
/// is announced, and a later check that confirms it announces nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_worker_start_check_fails_only_a_relay_that_refuses_the_local_key() {
    use nostr_sdk::local_relay::{LocalRelay, LocalRelayBuilderNip42};

    let served = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let served = served_url(&served).await;
    let demands_auth = LocalRelay::builder()
        .nip42(LocalRelayBuilderNip42::read())
        .build();
    demands_auth.run().await.unwrap();
    let demands_auth_url = transport_nostr::canonical_relay(&demands_auth.url().await.to_string());
    let refusing = scripted_relay(Script::RefusesAuth).await;
    let (refuses, refuses_server) = (refusing.url.clone(), refusing.server);
    let limiting = scripted_relay(Script::RateLimited).await;
    let (limited, limited_server) = (limiting.url.clone(), limiting.server);
    let dead = closed_port();

    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = app_with_inbox(
        dir.path(),
        &account.account_id_hex,
        &served,
        &[&served, &demands_auth_url, &refuses, &limited, &dead],
    );
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    let expected = sorted(vec![
        (served.clone(), RelayHealthState::Healthy, None, true),
        (
            demands_auth_url.clone(),
            RelayHealthState::Healthy,
            None,
            true,
        ),
        (
            refuses.clone(),
            RelayHealthState::Failing,
            Some(RelayHealthFault::AuthenticationRequired),
            true,
        ),
        (limited.clone(), RelayHealthState::Unchecked, None, false),
        (
            dead.clone(),
            RelayHealthState::Suspected,
            Some(RelayHealthFault::Unreachable),
            true,
        ),
    ]);
    timeout(Duration::from_secs(30), async {
        loop {
            next_health_change(&mut events, &account.account_id_hex).await;
            let health = runtime.account_relay_health(&account.label).await.unwrap();
            if rows(&health) == expected {
                return;
            }
        }
    })
    .await
    .expect("the worker's own check settles every inbox relay");

    let health = runtime.account_relay_health(&account.label).await.unwrap();
    let mut all_inbox_urls = vec![
        served.clone(),
        demands_auth_url.clone(),
        refuses.clone(),
        limited.clone(),
        dead.clone(),
    ];
    all_inbox_urls.sort();
    assert_eq!(
        health
            .warnings
            .iter()
            .map(|warning| (warning.kind, warning.severity, warning.relays.clone()))
            .collect::<Vec<_>>(),
        vec![
            (
                RelayWarningKind::InboxRelayFailing,
                RelayWarningSeverity::Warning,
                vec![refuses.clone()]
            ),
            (
                RelayWarningKind::TooManyInboxRelays,
                RelayWarningSeverity::Notice,
                all_inbox_urls,
            ),
        ]
    );
    assert!(health.rows.iter().all(|row| !row.checking));

    // Asked again, every relay answers as before: nothing to announce. The
    // worker takes the check's wake before a command sent after it.
    catch_up_on_announcements(&runtime, &account.label, &mut events).await;
    let checked = runtime.check_account_relays(&account.label).await.unwrap();
    assert_eq!(rows(&checked), expected);
    runtime
        .reconnect_relay(&account.label, &served)
        .await
        .unwrap();
    while let Ok(event) = events.try_recv() {
        assert!(
            !matches!(event, MarmotAppEvent::RelayHealthChanged { .. }),
            "a check that confirms the answer announces nothing"
        );
    }

    runtime.shutdown().await;
    refuses_server.abort();
    limited_server.abort();
    demands_auth.shutdown();
}

async fn served_url(relay: &nostr_sdk::local_relay::MockRelay) -> String {
    transport_nostr::canonical_relay(&relay.url().await.to_string())
}

/// Under a remote or host signer a relay that refuses authentication is
/// only `Suspected`: the signer may not have answered its challenge. The
/// worker of such an account never checks unprompted, so its signer is never
/// asked to sign a challenge nobody requested.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_under_a_remote_signer_is_only_suspected() {
    let served = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let served = served_url(&served).await;
    let Scripted {
        url: refuses,
        checks: refused_checks,
        server: refuses_server,
        ..
    } = scripted_relay(Script::RefusesAuth).await;

    let dir = tempfile::tempdir().unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account = marmot_account::AccountHome::open(dir.path())
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();
    let app = app_with_inbox(
        dir.path(),
        &account.account_id_hex,
        &served,
        &[&served, &refuses],
    );
    app.register_external_signer(
        &account.account_id_hex,
        super::TestExternalAccountSigner::new(keys),
    )
    .await
    .unwrap();
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, &account.label)
        .await
        .unwrap();
    // A command after the worker's first relay configuration: by then it
    // would have started its own check.
    runtime
        .reconnect_relay(&account.label, &served)
        .await
        .unwrap();
    let unprompted = runtime.account_relay_health(&account.label).await.unwrap();
    assert!(
        unprompted
            .rows
            .iter()
            .all(|row| row.state == RelayHealthState::Unchecked && !row.checking),
        "no check runs unprompted under a remote signer"
    );

    let health = runtime.check_account_relays(&account.label).await.unwrap();
    assert_eq!(
        rows(&health),
        sorted(vec![
            (served.clone(), RelayHealthState::Healthy, None, true),
            (
                refuses.clone(),
                RelayHealthState::Suspected,
                Some(RelayHealthFault::AuthenticationRequired),
                true,
            ),
        ])
    );
    assert!(health.warnings.iter().all(|warning| {
        warning.kind != RelayWarningKind::InboxRelayFailing
            && warning.severity != RelayWarningSeverity::Critical
    }));
    assert_eq!(refused_checks.load(Ordering::SeqCst), 1);
    runtime.shutdown().await;
    refuses_server.abort();
}

/// A check needs the account's running worker: without one the call fails
/// as the account not being active and dials nothing. A check in which no
/// relay answers establishes nothing: the device may be offline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_no_relay_answered_changes_nothing() {
    let Scripted {
        url: holder,
        checks: held_checks,
        server: holder_server,
        ..
    } = scripted_relay(Script::HoldsCheck).await;
    let (dead_default, dead, also_dead) = (closed_port(), closed_port(), closed_port());

    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let idle = home.create_account("idle").unwrap();
    let offline = home.create_account("offline").unwrap();
    let app = app_with_inbox(dir.path(), &idle.account_id_hex, &dead_default, &[&holder]);
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65.created_at = crate::unix_now_seconds();
    // Offline device: every relay the check dials (inbox, NIP-65, and
    // deployment default corroboration relays alike) is unreachable.
    lists.nip65.relays = vec![dead.clone()];
    lists.inbox.created_at = lists.nip65.created_at;
    lists.inbox.relays = vec![dead.clone(), also_dead.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&offline.account_id_hex, &lists)
        .unwrap();
    let runtime = crate::MarmotAppRuntime::new(app.clone());

    let refused = runtime.check_account_relays(&idle.label).await;
    assert!(
        matches!(&refused, Err(error) if error.is_account_not_active()),
        "{refused:?}"
    );
    assert_eq!(held_checks.load(Ordering::SeqCst), 0, "nothing was dialed");

    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, &offline.label)
        .await
        .unwrap();
    // The worker's own check runs now or already ran; either way a check
    // asked once it ends finds only silent relays.
    let after = timeout(Duration::from_secs(30), async {
        loop {
            match runtime.check_account_relays(&offline.label).await {
                Err(crate::AppError::RelayCheckRunning) => tokio::task::yield_now().await,
                result => return result.unwrap(),
            }
        }
    })
    .await
    .expect("a check of the offline account ends");
    assert_eq!(
        rows(&after),
        sorted(vec![
            (dead.clone(), RelayHealthState::Unchecked, None, false),
            (also_dead.clone(), RelayHealthState::Unchecked, None, false),
        ])
    );
    runtime.shutdown().await;
    holder_server.abort();
}

/// The inbox check runs beside the account worker: while a relay holds the
/// check's read open, the worker answers commands, the row says a check is
/// running, and another check is refused at once. A relay the policy refuses
/// is never part of the check. Shutdown ends a check still in flight well
/// within the probe's own 8-second answer window, and its relay connection
/// closes with it: nothing of the probe outlives the worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_worker_answers_while_a_check_is_held_open() {
    let Scripted {
        url: holder,
        checks: held_checks,
        checked: held,
        probes_closed,
        probe_closed,
        server: holder_server,
    } = scripted_relay(Script::HoldsCheck).await;

    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let retired = retired_relay();
    let app = app_with_inbox(
        dir.path(),
        &account.account_id_hex,
        &holder,
        &[&holder, &retired],
    );
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let notified = held.notified();
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(20), notified)
        .await
        .expect("the worker's check reaches the holding relay");

    timeout(
        Duration::from_secs(10),
        runtime.reconnect_relay(&account.label, &holder),
    )
    .await
    .expect("the worker answers while the check is held")
    .unwrap();
    assert!(matches!(
        timeout(
            Duration::from_secs(10),
            runtime.check_account_relays(&account.label)
        )
        .await
        .expect("a second check is refused at once"),
        Err(crate::AppError::RelayCheckRunning)
    ));
    let health = runtime.account_relay_health(&account.label).await.unwrap();
    let checking = health
        .rows
        .iter()
        .map(|row| (row.url.clone(), row.state, row.checking))
        .collect::<Vec<_>>();
    assert_eq!(
        checking,
        sorted_states(vec![
            (holder.clone(), RelayHealthState::Unchecked, true),
            (retired.clone(), RelayHealthState::NotAllowed, false),
        ])
    );
    let closed = probe_closed.notified();
    timeout(Duration::from_secs(5), runtime.shutdown())
        .await
        .expect("shutdown cancels the held check rather than waiting it out");
    if probes_closed.load(Ordering::SeqCst) == 0 {
        timeout(Duration::from_secs(3), closed)
            .await
            .expect("the held check's relay connection closes with the worker");
    }
    assert_eq!(held_checks.load(Ordering::SeqCst), 1);
    assert_eq!(probes_closed.load(Ordering::SeqCst), 1);
    holder_server.abort();
}

fn sorted_states(
    mut rows: Vec<(String, RelayHealthState, bool)>,
) -> Vec<(String, RelayHealthState, bool)> {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

/// NIP-65-only relays are probed alongside inbox relays using isolated
/// unauthenticated connections, and persisted observations survive restarts
/// without needing a new check to restore prior reachability state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip65_only_relays_are_probed_and_observations_survive_restart() {
    let inbox_live = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let inbox_live_url = served_url(&inbox_live).await;
    let nip65_live = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let nip65_live_url = served_url(&nip65_live).await;
    let nip65_dead_url = closed_port();

    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        inbox_live_url.clone(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65.created_at = crate::unix_now_seconds();
    lists.nip65.relays = vec![nip65_live_url.clone(), nip65_dead_url.clone()];
    lists.nip65.write_relays = lists.nip65.relays.clone();
    lists.inbox.created_at = lists.nip65.created_at;
    lists.inbox.relays = vec![inbox_live_url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    timeout(Duration::from_secs(30), async {
        loop {
            next_health_change(&mut events, &account.account_id_hex).await;
            let health = runtime.account_relay_health(&account.label).await.unwrap();
            let nip65_ok = health
                .rows
                .iter()
                .find(|r| r.url == nip65_live_url)
                .is_some_and(|r| r.state == RelayHealthState::Healthy);
            let nip65_dead = health
                .rows
                .iter()
                .find(|r| r.url == nip65_dead_url)
                .is_some_and(|r| {
                    r.state == RelayHealthState::Suspected
                        && r.fault == Some(RelayHealthFault::Unreachable)
                        && r.consecutive_failures == 1
                        && r.unhealthy_since_unix.is_some()
                });
            if nip65_ok && nip65_dead {
                return;
            }
        }
    })
    .await
    .expect("NIP-65-only relays are probed by the worker check");

    let before_restart = runtime.account_relay_health(&account.label).await.unwrap();
    runtime.shutdown().await;

    // Reopen a fresh app and runtime without starting any worker: persisted
    // observations must already populate every checked row.
    let reopened_app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        inbox_live_url.clone(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let reopened_runtime = crate::MarmotAppRuntime::new(reopened_app);
    let after_restart = reopened_runtime
        .account_relay_health(&account.label)
        .await
        .unwrap();
    for url in [&inbox_live_url, &nip65_live_url, &nip65_dead_url] {
        let before = before_restart.rows.iter().find(|r| &r.url == url).unwrap();
        let after = after_restart.rows.iter().find(|r| &r.url == url).unwrap();
        assert_eq!(after.state, before.state);
        assert_eq!(after.fault, before.fault);
        assert_eq!(after.checked_at_unix, before.checked_at_unix);
        assert_eq!(after.last_healthy_unix, before.last_healthy_unix);
        assert_eq!(after.unhealthy_since_unix, before.unhealthy_since_unix);
        assert_eq!(after.consecutive_failures, before.consecutive_failures);
    }
    reopened_runtime.shutdown().await;
}

/// Persisted >= 12h unreachability triggers `InboxRelayUnreachable` on the
/// second failed check across a restart, supports persisted dismissal /
/// clearing with `RelayHealthChanged`, and resets once the relay recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persisted_hysteresis_and_warning_dismissals_survive_restart() {
    let live = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let live_url = served_url(&live).await;
    let dead_url = closed_port();

    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = app_with_inbox(
        dir.path(),
        &account.account_id_hex,
        &live_url,
        &[&live_url, &dead_url],
    );

    // Seed an initial failed check from 13 hours ago (1 failure so far -> no warning yet).
    let now = crate::unix_now_seconds();
    let thirteen_hours_ago = now.saturating_sub(13 * 60 * 60);
    let cache = app.directory_cache_for_account(&account).unwrap();
    cache
        .upsert_relay_health_observations(&[nostr_directory::RelayHealthObservationRecord {
            relay_url: dead_url.clone(),
            probe_kind: "inbox".into(),
            last_healthy_unix: Some(thirteen_hours_ago.saturating_sub(3_600)),
            first_unhealthy_unix: Some(thirteen_hours_ago),
            consecutive_failures: 1,
            last_state: "suspected".into(),
            last_fault: Some("unreachable".into()),
            checked_at_unix: thirteen_hours_ago,
        }])
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app);
    // Before the second check runs, 1 failure does not raise InboxRelayUnreachable.
    let pre_check = runtime.account_relay_health(&account.label).await.unwrap();
    assert!(
        pre_check
            .warnings
            .iter()
            .all(|w| w.kind != RelayWarningKind::InboxRelayUnreachable)
    );

    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    // The worker's startup check sees live_url answer and dead_url fail a second time
    // across a >= 12h span -> InboxRelayUnreachable (Warning) fires.
    let warned = timeout(Duration::from_secs(30), async {
        loop {
            next_health_change(&mut events, &account.account_id_hex).await;
            let health = runtime.account_relay_health(&account.label).await.unwrap();
            if health
                .warnings
                .iter()
                .any(|w| w.kind == RelayWarningKind::InboxRelayUnreachable)
            {
                return health;
            }
        }
    })
    .await
    .expect("InboxRelayUnreachable fires after >= 12h and >= 2 failures");
    let dead_row = warned.rows.iter().find(|r| r.url == dead_url).unwrap();
    assert_eq!(dead_row.unhealthy_since_unix, Some(thirteen_hours_ago));
    assert_eq!(dead_row.consecutive_failures, 2);
    assert_eq!(warned.highest_severity, Some(RelayWarningSeverity::Warning));
    assert_eq!(
        warned.active_highest_severity,
        Some(RelayWarningSeverity::Warning)
    );

    // Critical warning kinds are always rejected through the public runtime API.
    for critical_kind in [
        RelayWarningKind::InboxListEmpty,
        RelayWarningKind::NoAllowedInboxRelay,
        RelayWarningKind::AllInboxRelaysUnreachable,
    ] {
        let err = runtime
            .dismiss_relay_warning(&account.label, critical_kind, "any")
            .await
            .expect_err("critical warnings must never be dismissible");
        assert!(matches!(err, crate::AppError::RelayWarningNotDismissible));
    }

    // With one healthy and one persistently unreachable inbox relay, SingleInboxRelay
    // (Notice) also fires because only one usable inbox relay remains.
    let unreachable_fp = warned
        .warnings
        .iter()
        .find(|w| w.kind == RelayWarningKind::InboxRelayUnreachable)
        .unwrap()
        .affected_relays_fingerprint
        .clone();
    let single_fp = warned
        .warnings
        .iter()
        .find(|w| w.kind == RelayWarningKind::SingleInboxRelay)
        .unwrap()
        .affected_relays_fingerprint
        .clone();

    // A stale fingerprint never snoozes the active warning.
    let stale_attempt = runtime
        .dismiss_relay_warning(
            &account.label,
            RelayWarningKind::InboxRelayUnreachable,
            "stale-fingerprint",
        )
        .await
        .unwrap();
    assert!(
        !stale_attempt
            .warnings
            .iter()
            .find(|w| w.kind == RelayWarningKind::InboxRelayUnreachable)
            .unwrap()
            .dismissed
    );

    // Dismiss InboxRelayUnreachable -> dismissed=true with expiry, active_highest_severity
    // drops from Warning to Notice (SingleInboxRelay still active).
    let dismissed = runtime
        .dismiss_relay_warning(
            &account.label,
            RelayWarningKind::InboxRelayUnreachable,
            &unreachable_fp,
        )
        .await
        .unwrap();
    let warning = dismissed
        .warnings
        .iter()
        .find(|w| w.kind == RelayWarningKind::InboxRelayUnreachable)
        .unwrap();
    assert!(warning.dismissed);
    assert!(warning.dismissed_until_unix.is_some());
    assert_eq!(
        dismissed.highest_severity,
        Some(RelayWarningSeverity::Warning)
    );
    assert_eq!(
        dismissed.active_highest_severity,
        Some(RelayWarningSeverity::Notice)
    );
    next_health_change(&mut events, &account.account_id_hex).await;

    // Dismiss SingleInboxRelay too -> active_highest_severity becomes None.
    let all_dismissed = runtime
        .dismiss_relay_warning(
            &account.label,
            RelayWarningKind::SingleInboxRelay,
            &single_fp,
        )
        .await
        .unwrap();
    assert_eq!(all_dismissed.active_highest_severity, None);
    next_health_change(&mut events, &account.account_id_hex).await;
    runtime.shutdown().await;

    // Dismissal persists across restart.
    let reopened_app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        live_url.clone(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let reopened_runtime = crate::MarmotAppRuntime::new(reopened_app);
    let mut reopened_events = reopened_runtime.subscribe();
    let persisted_dismissed = reopened_runtime
        .account_relay_health(&account.label)
        .await
        .unwrap();
    assert!(
        persisted_dismissed
            .warnings
            .iter()
            .find(|w| w.kind == RelayWarningKind::InboxRelayUnreachable)
            .unwrap()
            .dismissed
    );
    assert_eq!(persisted_dismissed.active_highest_severity, None);

    // Clearing dismissals restores active_highest_severity and emits RelayHealthChanged.
    let cleared = reopened_runtime
        .clear_dismissed_relay_warnings(&account.label)
        .await
        .unwrap();
    assert!(
        !cleared
            .warnings
            .iter()
            .find(|w| w.kind == RelayWarningKind::InboxRelayUnreachable)
            .unwrap()
            .dismissed
    );
    assert_eq!(
        cleared.active_highest_severity,
        Some(RelayWarningSeverity::Warning)
    );
    next_health_change(&mut reopened_events, &account.account_id_hex).await;
    reopened_runtime.shutdown().await;
}

/// If the account's inbox list arrives while a NIP-65-only startup check is in
/// flight, settling the NIP-65 check must re-evaluate automatic checks so the
/// newly-arrived inbox relay is checked without waiting for a manual check or
/// restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_arriving_inbox_list_triggers_follow_up_auto_check_after_nip65_probe() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nip65_url = format!("ws://{}", listener.local_addr().unwrap());
    let nip65_started = Arc::new(Notify::new());
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    let nip65_server = tokio::spawn({
        let nip65_started = nip65_started.clone();
        async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let nip65_started = nip65_started.clone();
                let mut release_rx = release_rx.clone();
                connections.spawn(async move {
                    let Ok(mut socket) = accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(message)) = socket.next().await {
                        let Message::Text(text) = message else {
                            continue;
                        };
                        let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        if frame[0].as_str() == Some("REQ") {
                            let is_nip65_probe =
                                frame[2]["kinds"][0] == 10002 && frame[2]["limit"] == 1;
                            if is_nip65_probe {
                                nip65_started.notify_one();
                                let _ = release_rx.wait_for(|released| *released).await;
                            }
                            let eose = serde_json::json!(["EOSE", frame[1]]);
                            if socket
                                .send(Message::Text(eose.to_string().into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                });
            }
        }
    });

    let inbox_relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let inbox_url = served_url(&inbox_relay).await;

    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        nip65_url.clone(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    // Start with NIP-65 relays only; no inbox relays yet.
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65.created_at = crate::unix_now_seconds();
    lists.nip65.relays = vec![nip65_url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    // Wait until the NIP-65-only startup probe is in flight.
    timeout(Duration::from_secs(20), nip65_started.notified())
        .await
        .expect("NIP-65-only startup probe starts");

    // Deliver the inbox relay list while the NIP-65 probe is still held.
    let mut updated = crate::AccountRelayListStatus::empty();
    updated.nip65.created_at = lists.nip65.created_at;
    updated.nip65.relays = vec![nip65_url.clone()];
    updated.inbox.created_at = lists.nip65.created_at.saturating_add(1);
    updated.inbox.relays = vec![inbox_url.clone()];
    updated.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &updated)
        .unwrap();
    let _ = app
        .inner
        .presentation_signals
        .profile_updates
        .send(account.account_id_hex.clone());

    // Confirm the worker reconciled the updated configuration (emitting
    // RelayHealthChanged after calling start_own) while the NIP-65 check was
    // still running, leaving the newly-arrived inbox relay Unchecked.
    timeout(Duration::from_secs(20), async {
        loop {
            next_health_change(&mut events, &account.account_id_hex).await;
            let health = runtime.account_relay_health(&account.label).await.unwrap();
            if health
                .rows
                .iter()
                .any(|row| row.url == inbox_url && row.state == RelayHealthState::Unchecked)
            {
                return;
            }
        }
    })
    .await
    .expect("worker reconciles inbox list while NIP-65 probe is still in flight");

    // Release the held NIP-65 probe. Once it settles, the worker must start a
    // follow-up automatic check for the newly-arrived inbox relay.
    release_tx.send_replace(true);

    timeout(Duration::from_secs(20), async {
        loop {
            let health = runtime.account_relay_health(&account.label).await.unwrap();
            let inbox_healthy = health
                .rows
                .iter()
                .find(|row| row.url == inbox_url)
                .is_some_and(|row| row.state == RelayHealthState::Healthy);
            let nip65_healthy = health
                .rows
                .iter()
                .find(|row| row.url == nip65_url)
                .is_some_and(|row| row.state == RelayHealthState::Healthy);
            if inbox_healthy && nip65_healthy {
                return;
            }
            next_health_change(&mut events, &account.account_id_hex).await;
        }
    })
    .await
    .expect("follow-up automatic check verifies late-arriving inbox relay");

    runtime.shutdown().await;
    nip65_server.abort();
}

/// When every account relay is unreachable (including a sole dead inbox relay),
/// an independent policy-allowed deployment default relay corroborates that
/// the device is online without appearing in `rows` or warnings, allowing
/// `AllInboxRelaysUnreachable` to fire after >= 12h & >= 2 corroborated checks.
/// When no independent reference answers (offline device), zero failures are
/// recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_default_relay_corroborates_sole_dead_inbox_and_stays_silent_offline() {
    let corrob_relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let corrob_url = served_url(&corrob_relay).await;
    let dead_inbox = closed_port();
    let dead_default = closed_port();

    // Part 1: sole dead inbox relay with an independent live deployment default
    // relay -> corroborated failure reaches 2 across 13h -> AllInboxRelaysUnreachable.
    let dir1 = tempfile::tempdir().unwrap();
    let account1 = marmot_account::AccountHome::open(dir1.path())
        .create_account("alice")
        .unwrap();
    let app1 = crate::MarmotApp::with_relay_and_config(
        dir1.path(),
        corrob_url.clone(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let mut lists1 = crate::AccountRelayListStatus::empty();
    lists1.inbox.created_at = crate::unix_now_seconds();
    lists1.inbox.relays = vec![dead_inbox.clone()];
    lists1.refresh();
    app1.directory()
        .remember_directory_relay_lists(&account1.account_id_hex, &lists1)
        .unwrap();

    let thirteen_hours_ago = crate::unix_now_seconds().saturating_sub(13 * 60 * 60);
    app1.directory_cache_for_account(&account1)
        .unwrap()
        .upsert_relay_health_observations(&[nostr_directory::RelayHealthObservationRecord {
            relay_url: dead_inbox.clone(),
            probe_kind: "inbox".into(),
            last_healthy_unix: None,
            first_unhealthy_unix: Some(thirteen_hours_ago),
            consecutive_failures: 1,
            last_state: "suspected".into(),
            last_fault: Some("unreachable".into()),
            checked_at_unix: thirteen_hours_ago,
        }])
        .unwrap();

    let runtime1 = crate::MarmotAppRuntime::new(app1);
    let mut events1 = runtime1.subscribe();
    runtime1.reconcile_accounts().await.unwrap();

    let critical_health = timeout(Duration::from_secs(20), async {
        loop {
            let health = runtime1
                .account_relay_health(&account1.label)
                .await
                .unwrap();
            if health
                .warnings
                .iter()
                .any(|w| w.kind == RelayWarningKind::AllInboxRelaysUnreachable)
            {
                return health;
            }
            next_health_change(&mut events1, &account1.account_id_hex).await;
        }
    })
    .await
    .expect("independent default relay corroborates sole dead inbox outage");

    // Reference-only corroboration relay never appears in rows or warnings.
    assert!(critical_health.rows.iter().all(|row| row.url != corrob_url));
    assert_eq!(
        critical_health.active_highest_severity,
        Some(RelayWarningSeverity::Critical)
    );
    let dead_row = critical_health
        .rows
        .iter()
        .find(|row| row.url == dead_inbox)
        .unwrap();
    assert_eq!(dead_row.consecutive_failures, 2);
    runtime1.shutdown().await;

    // Part 2: offline device (both sole inbox relay and default relay closed) ->
    // check records no failure and leaves the relay Unchecked.
    let dir2 = tempfile::tempdir().unwrap();
    let account2 = marmot_account::AccountHome::open(dir2.path())
        .create_account("bob")
        .unwrap();
    let app2 = crate::MarmotApp::with_relay_and_config(
        dir2.path(),
        dead_default.clone(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let mut lists2 = crate::AccountRelayListStatus::empty();
    lists2.inbox.created_at = crate::unix_now_seconds();
    lists2.inbox.relays = vec![dead_inbox.clone()];
    lists2.refresh();
    app2.directory()
        .remember_directory_relay_lists(&account2.account_id_hex, &lists2)
        .unwrap();

    let runtime2 = crate::MarmotAppRuntime::new(app2);
    runtime2.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime2, &account2.label)
        .await
        .unwrap();
    // Explicit manual check once startup finished (or wait if startup check is running).
    let offline_health = timeout(Duration::from_secs(20), async {
        loop {
            match runtime2.check_account_relays(&account2.label).await {
                Ok(health) => return health,
                Err(crate::AppError::RelayCheckRunning) => {
                    tokio::task::yield_now().await;
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
    })
    .await
    .expect("offline manual check settles");
    let row = offline_health
        .rows
        .iter()
        .find(|row| row.url == dead_inbox)
        .unwrap();
    assert_eq!(row.state, RelayHealthState::Unchecked);
    assert_eq!(row.consecutive_failures, 0);
    assert_eq!(row.unhealthy_since_unix, None);
    runtime2.shutdown().await;
}

/// Running account workers perform bounded periodic reachability checks without
/// manual intervention, accumulating corroborated failures for hysteresis while
/// never prompting an external signer (`local_signing == false`) and never
/// promoting an unauthenticated inbox reachability probe to `Healthy`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_reachability_check_accumulates_failures_without_prompting_external_signer() {
    let live = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let live_url = served_url(&live).await;
    let Scripted {
        url: auth_relay,
        checks: inbox_auth_reqs,
        server: auth_server,
        ..
    } = scripted_relay(Script::RefusesAuth).await;
    let dead_url = closed_port();

    let dir = tempfile::tempdir().unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account = marmot_account::AccountHome::open(dir.path())
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();

    let mut config = crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true);
    config.periodic_relay_check_interval = Some(Duration::from_millis(40));
    let app = crate::MarmotApp::with_relay_and_config(dir.path(), live_url.clone(), config);

    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65.created_at = crate::unix_now_seconds();
    lists.nip65.relays = vec![live_url.clone()];
    lists.inbox.created_at = lists.nip65.created_at;
    lists.inbox.relays = vec![auth_relay.clone(), dead_url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    app.register_external_signer(
        &account.account_id_hex,
        super::TestExternalAccountSigner::new(keys),
    )
    .await
    .unwrap();

    // Seed an earlier failure from 13 hours ago so the periodic check accumulates
    // the second corroborated failure and raises InboxRelayUnreachable without any
    // manual check or restart.
    let thirteen_hours_ago = crate::unix_now_seconds().saturating_sub(13 * 60 * 60);
    app.directory_cache_for_account(&account)
        .unwrap()
        .upsert_relay_health_observations(&[nostr_directory::RelayHealthObservationRecord {
            relay_url: dead_url.clone(),
            probe_kind: "inbox".into(),
            last_healthy_unix: None,
            first_unhealthy_unix: Some(thirteen_hours_ago),
            consecutive_failures: 1,
            last_state: "suspected".into(),
            last_fault: Some("unreachable".into()),
            checked_at_unix: thirteen_hours_ago,
        }])
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    let mut last_health = None;
    let periodic_health = timeout(Duration::from_secs(20), async {
        loop {
            let health = runtime.account_relay_health(&account.label).await.unwrap();
            let dead_warned = health
                .warnings
                .iter()
                .any(|w| w.kind == RelayWarningKind::InboxRelayUnreachable);
            let nip65_healthy = health
                .rows
                .iter()
                .find(|r| r.url == live_url)
                .is_some_and(|r| r.state == RelayHealthState::Healthy);
            if dead_warned && nip65_healthy {
                return health;
            }
            last_health = Some(health);
            loop {
                match events.recv().await {
                    Ok(MarmotAppEvent::RelayHealthChanged { account_id_hex, .. })
                        if account_id_hex == account.account_id_hex =>
                    {
                        break;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => break,
                    Ok(_) => continue,
                    Err(error) => panic!("runtime event stream closed: {error}"),
                }
            }
        }
    })
    .await
    .unwrap_or_else(|elapsed| {
        panic!(
            "periodic reachability check runs and accumulates hysteresis failures: {elapsed:?}; \
             last observed health: {last_health:?}"
        )
    });

    // External signer was NEVER prompted with a kind-1059 inbox check, and
    // `auth_relay` was NOT promoted to `Healthy` or `Failing` by the
    // unauthenticated reachability probe.
    assert_eq!(inbox_auth_reqs.load(Ordering::SeqCst), 0);
    let auth_row = periodic_health
        .rows
        .iter()
        .find(|r| r.url == auth_relay)
        .unwrap();
    assert_eq!(auth_row.state, RelayHealthState::Unchecked);

    runtime.shutdown().await;
    auth_server.abort();
}

/// An active warning snooze emits `RelayHealthChanged` as soon as its
/// `dismissed_until_unix` elapses — without any list edit, manual read, or
/// network probe (even when every configured relay is policy-refused so no
/// periodic probe has targets).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_snooze_emits_relay_health_changed_without_probe_or_list_edit() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let account = home.create_account("snooze-expiry").unwrap();

    // Configure ONLY a policy-refused NIP-65 relay (zero probeable targets,
    // no inbox list -> Nip65RelaysNotAllowed Warning) and keep the periodic
    // check interval at its 6-hour production default so only the snooze
    // expiry timer can wake the worker. The session clock stands still until
    // the test moves it, so the snooze outlasts any startup.
    let clock = crate::ManualSessionClock::from_system_now();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        closed_port(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    )
    .with_session_clock_for_test(clock.clone());
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65.created_at = clock.wall_secs();
    lists.nip65.relays = vec!["ws://plain.example".to_owned()];
    lists.nip65.write_relays = lists.nip65.relays.clone();
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let initial = app
        .account_relay_health(
            &account.label,
            &crate::relay_health::CheckSnapshot::default(),
        )
        .unwrap();
    let warning = initial
        .warnings
        .iter()
        .find(|w| w.kind == RelayWarningKind::Nip65RelaysNotAllowed)
        .expect("Nip65RelaysNotAllowed warning present");
    let now = clock.wall_secs();
    let expires_at = now + 1;
    app.directory_cache_for_account(&account)
        .unwrap()
        .put_relay_warning_dismissal(&nostr_directory::RelayWarningDismissalRecord {
            warning_kind: "nip65_relays_not_allowed".into(),
            affected_relays_fingerprint: warning.affected_relays_fingerprint.clone(),
            severity: "warning".into(),
            dismissed_at_unix: now.saturating_sub(10),
            expires_at_unix: expires_at,
        })
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, &account.label)
        .await
        .unwrap();

    // Take the worker's first answer, confirm the warning starts snoozed, let
    // the snooze run out, then wait strictly for `RelayHealthChanged` with NO
    // manual reads, list edits, or probes in between.
    next_health_change(&mut events, &account.account_id_hex).await;
    let before_expiry = runtime.account_relay_health(&account.label).await.unwrap();
    assert_eq!(before_expiry.active_highest_severity, None);
    assert!(
        before_expiry
            .warnings
            .iter()
            .any(|w| w.kind == RelayWarningKind::Nip65RelaysNotAllowed
                && w.dismissed
                && w.dismissed_until_unix == Some(expires_at))
    );
    while events.try_recv().is_ok() {}
    clock.advance_secs(1);

    timeout(
        Duration::from_secs(10),
        next_health_change(&mut events, &account.account_id_hex),
    )
    .await
    .expect("snooze expiration emits RelayHealthChanged without probe, manual read, or list edit");

    let resurfaced = runtime.account_relay_health(&account.label).await.unwrap();
    assert_eq!(
        resurfaced.active_highest_severity,
        Some(RelayWarningSeverity::Warning)
    );
    assert!(
        resurfaced
            .warnings
            .iter()
            .any(|w| w.kind == RelayWarningKind::Nip65RelaysNotAllowed
                && !w.dismissed
                && w.dismissed_until_unix.is_none())
    );
    runtime.shutdown().await;
}

/// A responding relay that closes kind-10002 reachability probes with
/// `CLOSED "error: temporarily unavailable"` (and zero records) must NEVER be
/// classified as `Unreachable`, increment an outage streak, or raise
/// `AllInboxRelaysUnreachable` — for both an external-signer's sole inbox
/// relay (periodic reachability-only probe) and a NIP-65-only relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responding_relay_closed_error_temporarily_unavailable_does_not_accumulate_outage() {
    let Scripted {
        url: temp_err_inbox,
        checks: inbox_hits,
        checked: inbox_hit,
        server: inbox_server,
        ..
    } = scripted_relay(Script::TemporarilyUnavailable).await;
    let Scripted {
        url: temp_err_nip65,
        checks: nip65_hits,
        checked: nip65_hit,
        server: nip65_server,
        ..
    } = scripted_relay(Script::TemporarilyUnavailable).await;
    let corroborating = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let corroborating_url = served_url(&corroborating).await;

    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();

    let mut config = crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true);
    config.periodic_relay_check_interval = Some(Duration::from_millis(100));
    let app = crate::MarmotApp::with_relay_and_config(dir.path(), &corroborating_url, config);
    app.register_external_signer(
        &account.account_id_hex,
        super::TestExternalAccountSigner::new(keys),
    )
    .await
    .unwrap();
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65.created_at = crate::unix_now_seconds();
    lists.nip65.relays = vec![temp_err_nip65.clone()];
    lists.nip65.write_relays = lists.nip65.relays.clone();
    lists.inbox.created_at = lists.nip65.created_at;
    lists.inbox.relays = vec![temp_err_inbox.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    // Seed a prior corroborated outage from 13h ago on the sole inbox relay:
    // the responding CLOSED "error: temporarily unavailable" must clear that
    // unreachability streak rather than incrementing it into AllInboxRelaysUnreachable.
    let thirteen_hours_ago = crate::unix_now_seconds().saturating_sub(13 * 60 * 60);
    app.directory_cache_for_account(&account)
        .unwrap()
        .upsert_relay_health_observations(&[nostr_directory::RelayHealthObservationRecord {
            relay_url: temp_err_inbox.clone(),
            probe_kind: "inbox".into(),
            last_healthy_unix: None,
            first_unhealthy_unix: Some(thirteen_hours_ago),
            consecutive_failures: 1,
            last_state: "suspected".into(),
            last_fault: Some("unreachable".into()),
            checked_at_unix: thirteen_hours_ago,
        }])
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    timeout(Duration::from_secs(15), async {
        while inbox_hits.load(Ordering::SeqCst) == 0 {
            inbox_hit.notified().await;
        }
        while nip65_hits.load(Ordering::SeqCst) == 0 {
            nip65_hit.notified().await;
        }
    })
    .await
    .expect("periodic reachability probes reach both scripted relays");

    let settled = timeout(Duration::from_secs(15), async {
        loop {
            let health = runtime.account_relay_health(&account.label).await.unwrap();
            let inbox_cleared = health
                .rows
                .iter()
                .find(|r| r.url == temp_err_inbox)
                .is_some_and(|r| {
                    r.state == RelayHealthState::Unchecked && r.consecutive_failures == 0
                });
            let nip65_unexplained = health
                .rows
                .iter()
                .find(|r| r.url == temp_err_nip65)
                .is_some_and(|r| {
                    r.state == RelayHealthState::Suspected
                        && r.fault == Some(RelayHealthFault::Unexplained)
                });
            if inbox_cleared && nip65_unexplained {
                return health;
            }
            next_health_change(&mut events, &account.account_id_hex).await;
        }
    })
    .await
    .expect("CLOSED error: temporarily unavailable never counts as Unreachable");

    assert!(
        settled.warnings.iter().all(|w| !matches!(
            w.kind,
            RelayWarningKind::AllInboxRelaysUnreachable
                | RelayWarningKind::InboxRelayUnreachable
                | RelayWarningKind::Nip65RelayUnreachable
        )),
        "responding relay must never raise unreachable warnings: {:?}",
        settled.warnings
    );

    runtime.shutdown().await;
    inbox_server.abort();
    nip65_server.abort();
}

/// An eligible failure streak (`consecutive_failures >= 2`) emits
/// `RelayHealthChanged` as soon as `now_unix - unhealthy_since_unix` crosses
/// the 12-hour hysteresis threshold without any additional probe or list edit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteresis_threshold_crossing_emits_relay_health_changed_without_probe() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();

    // External signer + default 6-hour periodic interval -> no startup check
    // and no periodic probe fires during this test. The session clock stands
    // still until the test moves it, so the threshold outlasts any startup.
    let clock = crate::ManualSessionClock::from_system_now();
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        closed_port(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    )
    .with_session_clock_for_test(clock.clone());
    app.register_external_signer(
        &account.account_id_hex,
        super::TestExternalAccountSigner::new(keys),
    )
    .await
    .unwrap();
    let dead_inbox = closed_port();
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox.created_at = clock.wall_secs();
    lists.inbox.relays = vec![dead_inbox.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    // Seed 2 corroborated failures whose 12-hour threshold arrives in 1 second.
    let now = clock.wall_secs();
    let since = now.saturating_sub(12 * 60 * 60 - 1);
    let checked = since + 6 * 60 * 60;
    app.directory_cache_for_account(&account)
        .unwrap()
        .upsert_relay_health_observations(&[nostr_directory::RelayHealthObservationRecord {
            relay_url: dead_inbox.clone(),
            probe_kind: "inbox".into(),
            last_healthy_unix: None,
            first_unhealthy_unix: Some(since),
            consecutive_failures: 2,
            last_state: "suspected".into(),
            last_fault: Some("unreachable".into()),
            checked_at_unix: checked,
        }])
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, &account.label)
        .await
        .unwrap();

    next_health_change(&mut events, &account.account_id_hex).await;
    let before = runtime.account_relay_health(&account.label).await.unwrap();
    assert!(
        before
            .warnings
            .iter()
            .all(|w| w.kind != RelayWarningKind::AllInboxRelaysUnreachable),
        "must not fire before 12h elapsed"
    );
    while events.try_recv().is_ok() {}
    clock.advance_secs(1);

    timeout(
        Duration::from_secs(12),
        next_health_change(&mut events, &account.account_id_hex),
    )
    .await
    .expect("12-hour hysteresis threshold emits RelayHealthChanged without another probe");

    let after = runtime.account_relay_health(&account.label).await.unwrap();
    assert!(
        after
            .warnings
            .iter()
            .any(|w| w.kind == RelayWarningKind::AllInboxRelaysUnreachable),
        "AllInboxRelaysUnreachable should surface once 12h elapses: {:?}",
        after.warnings
    );
    assert_eq!(
        after.active_highest_severity,
        Some(RelayWarningSeverity::Critical)
    );
    runtime.shutdown().await;
}

/// Loopback relay that records every published `EVENT` and optionally rejects
/// specific event kinds with `["OK", id, false, "blocked: test"]`.
struct RepairTestRelay {
    url: String,
    connections: Arc<AtomicUsize>,
    published: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    server: tokio::task::JoinHandle<()>,
}

async fn repair_test_relay(reject_kinds: &'static [u64]) -> RepairTestRelay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let connections = Arc::new(AtomicUsize::new(0));
    let published = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let server = tokio::spawn({
        let connections = connections.clone();
        let published = published.clone();
        async move {
            let mut tasks = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let connections = connections.clone();
                let published = published.clone();
                tasks.spawn(async move {
                    let Ok(mut socket) = accept_async(stream).await else {
                        return;
                    };
                    connections.fetch_add(1, Ordering::SeqCst);
                    while let Some(Ok(message)) = socket.next().await {
                        let Message::Text(text) = message else {
                            continue;
                        };
                        let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        match frame[0].as_str() {
                            Some("EVENT") => {
                                let event = frame[1].clone();
                                let id = event["id"].as_str().unwrap_or_default().to_owned();
                                let kind = event["kind"].as_u64().unwrap_or_default();
                                published.lock().unwrap().push(event);
                                let ok = !reject_kinds.contains(&kind);
                                let reason = if ok { "" } else { "blocked: rejected by test" };
                                let reply = serde_json::json!(["OK", id, ok, reason]);
                                if socket
                                    .send(Message::Text(reply.to_string().into()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Some("REQ") => {
                                let sub_id = frame[1].as_str().unwrap_or_default();
                                let eose = serde_json::json!(["EOSE", sub_id]);
                                if socket
                                    .send(Message::Text(eose.to_string().into()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        }
    });
    RepairTestRelay {
        url,
        connections,
        published,
        server,
    }
}

fn signed_relay_list_event(
    keys: &nostr::prelude::Keys,
    kind: u16,
    created_at: u64,
    raw_tags: Vec<Vec<String>>,
    content: &str,
) -> transport_nostr_peeler::NostrTransportEvent {
    use nostr::event::FinalizeEvent;
    let tags: Vec<nostr::prelude::Tag> = raw_tags
        .into_iter()
        .map(|fields| nostr::prelude::Tag::parse(fields).unwrap())
        .collect();
    let event = nostr::prelude::EventBuilder::new(nostr::prelude::Kind::Custom(kind), content)
        .tags(tags)
        .custom_created_at(nostr::prelude::Timestamp::from_secs(created_at))
        .finalize(keys)
        .unwrap();
    transport_nostr_peeler::NostrTransportEvent::from_nostr_event(&event).unwrap()
}

/// `propose_relay_repair` performs zero network I/O and zero signing;
/// `apply_relay_repair` rejects stale proposals without signing or publishing,
/// and when valid publishes lossless kind 10050/10002 events preserving unknown
/// tags and non-empty content, updates the directory cache, and emits
/// `RelayHealthChanged`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_repair_propose_is_local_and_apply_revalidates_and_preserves_unknown_tags() {
    let relay_a = repair_test_relay(&[]).await;
    let relay_b = repair_test_relay(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();

    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![relay_a.url.clone(), relay_b.url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(crate::MarmotDeployment::neutral()),
    );
    let signer = super::TestExternalAccountSigner::new(keys.clone());
    let signer_calls = signer.calls.clone();
    app.register_external_signer(&account.account_id_hex, signer)
        .await
        .unwrap();

    let retired = format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let now = crate::unix_now_seconds();
    let inbox_event = signed_relay_list_event(
        &keys,
        10_050,
        now.saturating_sub(60),
        vec![
            vec!["relay".into(), relay_a.url.clone()],
            vec!["relay".into(), retired.clone()],
            vec!["client".into(), "whitenoise-custom".into()],
        ],
        "preserve-inbox-content",
    );
    let nip65_event = signed_relay_list_event(
        &keys,
        10_002,
        now.saturating_sub(60),
        vec![
            vec!["r".into(), relay_a.url.clone()],
            vec!["r".into(), retired.clone(), "write".into()],
            vec!["x-custom".into(), "keep-me".into()],
        ],
        "preserve-nip65-content",
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox = nostr_directory::relay_list_state_from_event(&inbox_event).unwrap();
    lists.nip65 = nostr_directory::relay_list_state_from_event(&nip65_event).unwrap();
    lists.bootstrap_relays = vec![relay_a.url.clone(), relay_b.url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();

    // 1. Propose is purely local: zero network connections, zero signing calls.
    let calls_before = signer_calls.load(Ordering::SeqCst);
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::All)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::Applicable);
    assert_eq!(
        proposal.base_inbox_event_id.as_deref(),
        Some(inbox_event.id.as_str())
    );
    assert_eq!(
        proposal.base_nip65_event_id.as_deref(),
        Some(nip65_event.id.as_str())
    );
    assert_eq!(signer_calls.load(Ordering::SeqCst), calls_before);
    assert_eq!(relay_a.connections.load(Ordering::SeqCst), 0);
    assert_eq!(relay_b.connections.load(Ordering::SeqCst), 0);

    // 2. Stale/tampered proposal is rejected without calling the signer or publishing.
    let mut tampered = proposal.clone();
    tampered.proposal_id = "tampered-id".into();
    let err = runtime
        .apply_relay_repair(&account.label, tampered)
        .await
        .unwrap_err();
    assert!(matches!(err, crate::AppError::StaleRelayRepairProposal));
    assert_eq!(signer_calls.load(Ordering::SeqCst), calls_before);
    assert!(relay_a.published.lock().unwrap().is_empty());

    // 3. Apply valid proposal: signs & publishes lossless events, updates cache, emits event.
    let outcome = runtime
        .apply_relay_repair(&account.label, proposal)
        .await
        .unwrap();
    assert!(outcome.inbox_published);
    assert!(outcome.nip65_published);
    assert!(outcome.inbox_event_id.is_some());
    assert!(outcome.nip65_event_id.is_some());
    assert!(outcome.inbox_error.is_none());
    assert!(outcome.nip65_error.is_none());
    assert_eq!(signer_calls.load(Ordering::SeqCst), calls_before + 2);

    // Verify published events preserved unknown tags and original non-empty content.
    // Either relay can satisfy the `required_acks = 1` quorum first, so check the
    // union of events received across both relays.
    let mut published = relay_a.published.lock().unwrap().clone();
    published.extend(relay_b.published.lock().unwrap().iter().cloned());
    let published_inbox = published
        .iter()
        .find(|ev| ev["kind"] == 10_050)
        .expect("kind 10050 published");
    assert_eq!(published_inbox["content"], "preserve-inbox-content");
    let inbox_tags: Vec<Vec<String>> =
        serde_json::from_value(published_inbox["tags"].clone()).unwrap();
    assert!(inbox_tags.contains(&vec!["client".into(), "whitenoise-custom".into()]));
    assert!(inbox_tags.contains(&vec!["relay".into(), relay_a.url.clone()]));
    assert!(inbox_tags.contains(&vec!["relay".into(), relay_b.url.clone()]));
    assert!(!inbox_tags.iter().any(|t| t.get(1) == Some(&retired)));

    let published_nip65 = published
        .iter()
        .find(|ev| ev["kind"] == 10_002)
        .expect("kind 10002 published");
    assert_eq!(published_nip65["content"], "preserve-nip65-content");
    let nip65_tags: Vec<Vec<String>> =
        serde_json::from_value(published_nip65["tags"].clone()).unwrap();
    assert!(nip65_tags.contains(&vec!["x-custom".into(), "keep-me".into()]));
    assert!(nip65_tags.contains(&vec!["r".into(), relay_a.url.clone()]));
    assert!(!nip65_tags.iter().any(|t| t.get(1) == Some(&retired)));

    // Verify RelayHealthChanged was emitted.
    timeout(
        Duration::from_secs(5),
        next_health_change(&mut events, &account.account_id_hex),
    )
    .await
    .expect("apply_relay_repair should emit RelayHealthChanged");

    // Subsequent proposal is now NoChanges, and passing a NoChanges proposal to apply fails stale.
    let next_proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::All)
        .await
        .unwrap();
    assert_eq!(next_proposal.mode, crate::RelayRepairMode::NoChanges);
    let err = runtime
        .apply_relay_repair(&account.label, next_proposal)
        .await
        .unwrap_err();
    assert!(matches!(err, crate::AppError::StaleRelayRepairProposal));
    assert_eq!(signer_calls.load(Ordering::SeqCst), calls_before + 2);

    runtime.shutdown().await;
    relay_a.server.abort();
    relay_b.server.abort();
}

/// Multi-step partial publish accounting: when kind 10050 is accepted and kind
/// 10002 is rejected, only the confirmed inbox list updates the local cache and
/// `nip65_published` stays false with a privacy-safe error; when both are
/// rejected, `apply_relay_repair` returns an error and leaves the cache
/// untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_repair_apply_reports_partial_publish_and_does_not_confirm_rejected_lists() {
    let partial_relay = repair_test_relay(&[10_002]).await;
    let reject_all_relay = repair_test_relay(&[10_050, 10_002]).await;
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();

    // Case A: all relays reject both kinds -> returns Err and leaves cache untouched.
    let retired = format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let now = crate::unix_now_seconds();
    let inbox_event = signed_relay_list_event(
        &keys,
        10_050,
        now.saturating_sub(120),
        vec![
            vec!["relay".into(), reject_all_relay.url.clone()],
            vec!["relay".into(), retired.clone()],
        ],
        "",
    );
    let nip65_event = signed_relay_list_event(
        &keys,
        10_002,
        now.saturating_sub(120),
        vec![
            vec!["r".into(), reject_all_relay.url.clone()],
            vec!["r".into(), retired.clone()],
        ],
        "",
    );
    let app_reject = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![reject_all_relay.url.clone(), partial_relay.url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(crate::MarmotDeployment::neutral()),
    );
    app_reject
        .register_external_signer(
            &account.account_id_hex,
            super::TestExternalAccountSigner::new(keys.clone()),
        )
        .await
        .unwrap();
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox = nostr_directory::relay_list_state_from_event(&inbox_event).unwrap();
    lists.nip65 = nostr_directory::relay_list_state_from_event(&nip65_event).unwrap();
    lists.bootstrap_relays = vec![reject_all_relay.url.clone()];
    lists.refresh();
    app_reject
        .directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime_reject = crate::MarmotAppRuntime::new(app_reject.clone());
    // Use Nip65Only targeting only reject_all_relay so zero relays acknowledge.
    let prop_reject = runtime_reject
        .propose_relay_repair(&account.label, crate::RelayRepairScope::Nip65Only)
        .await
        .unwrap();
    assert_eq!(prop_reject.mode, crate::RelayRepairMode::Applicable);
    assert!(
        runtime_reject
            .apply_relay_repair(&account.label, prop_reject)
            .await
            .is_err(),
        "zero acknowledged lists must return Err"
    );
    let after_reject = app_reject
        .account_relay_list_status(&account.label)
        .unwrap();
    assert_eq!(
        after_reject.nip65.event_id.as_deref(),
        Some(nip65_event.id.as_str()),
        "failed publish must not mutate cached NIP-65 list"
    );
    runtime_reject.shutdown().await;

    // Case B: partial_relay accepts kind 10050 and rejects kind 10002.
    let inbox_event_b = signed_relay_list_event(
        &keys,
        10_050,
        now.saturating_sub(60),
        vec![
            vec!["relay".into(), partial_relay.url.clone()],
            vec!["relay".into(), reject_all_relay.url.clone()],
            vec!["relay".into(), retired.clone()],
        ],
        "",
    );
    let nip65_event_b = signed_relay_list_event(
        &keys,
        10_002,
        now.saturating_sub(60),
        vec![
            vec!["r".into(), partial_relay.url.clone()],
            vec!["r".into(), retired.clone()],
        ],
        "",
    );
    lists.inbox = nostr_directory::relay_list_state_from_event(&inbox_event_b).unwrap();
    lists.nip65 = nostr_directory::relay_list_state_from_event(&nip65_event_b).unwrap();
    lists.bootstrap_relays = vec![partial_relay.url.clone()];
    lists.refresh();
    app_reject
        .directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime_partial = crate::MarmotAppRuntime::new(app_reject.clone());
    let prop_partial = runtime_partial
        .propose_relay_repair(&account.label, crate::RelayRepairScope::All)
        .await
        .unwrap();
    assert_eq!(prop_partial.mode, crate::RelayRepairMode::Applicable);
    let outcome = runtime_partial
        .apply_relay_repair(&account.label, prop_partial)
        .await
        .unwrap();
    assert!(outcome.inbox_published);
    assert!(outcome.inbox_event_id.is_some());
    assert!(outcome.inbox_error.is_none());
    assert!(!outcome.nip65_published);
    assert!(outcome.nip65_event_id.is_none());
    assert!(outcome.nip65_error.is_some());

    let after_partial = app_reject
        .account_relay_list_status(&account.label)
        .unwrap();
    assert_eq!(
        after_partial.inbox.event_id.as_deref(),
        outcome.inbox_event_id.as_deref(),
        "confirmed inbox list must update cache"
    );
    assert_eq!(
        after_partial.nip65.event_id.as_deref(),
        Some(nip65_event_b.id.as_str()),
        "unconfirmed NIP-65 list must remain at prior event"
    );

    runtime_partial.shutdown().await;
    partial_relay.server.abort();
    reject_all_relay.server.abort();
}

/// Reports each signature it is asked for and waits for the test to allow it.
#[derive(Debug)]
pub(super) struct PausedEventSigner {
    pub(super) keys: nostr::prelude::Keys,
    pub(super) entered: Arc<Notify>,
    pub(super) release: Arc<Notify>,
}

impl transport_nostr_peeler::MarmotNostrSigner for PausedEventSigner {
    fn get_public_key(
        &self,
    ) -> transport_nostr_peeler::SignerFuture<
        '_,
        Result<nostr::prelude::PublicKey, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::get_public_key(&self.keys)
    }

    fn sign_event(
        &self,
        unsigned: nostr::prelude::UnsignedEvent,
    ) -> transport_nostr_peeler::SignerFuture<
        '_,
        Result<nostr::prelude::Event, transport_nostr_peeler::MarmotSignerError>,
    > {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            transport_nostr_peeler::MarmotNostrSigner::sign_event(&self.keys, unsigned).await
        })
    }

    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip04_encrypt(&self.keys, public_key, content)
    }

    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip04_decrypt(&self.keys, public_key, payload)
    }

    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip44_encrypt(&self.keys, public_key, content)
    }

    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip44_decrypt(&self.keys, public_key, payload)
    }
}

impl marmot_session::AccountIdentityProofSigner for PausedEventSigner {
    fn sign_account_identity_proof(
        &self,
        request: &marmot_session::AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        use nostr::event::FinalizeEvent;
        let event = request
            .proof_event()?
            .finalize(&self.keys)
            .map_err(|err| err.to_string())?;
        request.signature_from_signed_event(event)
    }
}

impl marmot_session::AccountIdentityProofV3ClassicalSigner for PausedEventSigner {
    fn sign_account_identity_proof_v3(
        &self,
        request: &marmot_session::AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        use nostr::event::FinalizeEvent;
        let event = request
            .proof_event()?
            .finalize(&self.keys)
            .map_err(|err| err.to_string())?;
        request.signature_from_signed_event(event)
    }
}

/// If a relay list changes concurrently while an external signer is paused
/// waiting for user approval, `apply_relay_repair` revalidates after signing
/// and aborts with `StaleRelayRepairProposal` before publishing anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_repair_aborts_before_publish_when_list_changes_during_external_signing() {
    let relay_a = repair_test_relay(&[]).await;
    let relay_b = repair_test_relay(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();

    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![relay_a.url.clone(), relay_b.url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(crate::MarmotDeployment::neutral()),
    );
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    app.register_external_signer(
        &account.account_id_hex,
        PausedEventSigner {
            keys: keys.clone(),
            entered: entered.clone(),
            release: release.clone(),
        },
    )
    .await
    .unwrap();

    let retired = format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let now = crate::unix_now_seconds();
    let inbox_event = signed_relay_list_event(
        &keys,
        10_050,
        now.saturating_sub(60),
        vec![
            vec!["relay".into(), relay_a.url.clone()],
            vec!["relay".into(), relay_b.url.clone()],
            vec!["relay".into(), retired],
        ],
        "",
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox = nostr_directory::relay_list_state_from_event(&inbox_event).unwrap();
    lists.bootstrap_relays = vec![relay_a.url.clone(), relay_b.url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::InboxOnly)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::Applicable);

    let apply_task = tokio::spawn({
        let runtime = runtime.clone();
        let label = account.label.clone();
        async move { runtime.apply_relay_repair(&label, proposal).await }
    });

    // Wait until the external signer is suspended inside sign_event.
    timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("external signer should be entered");

    // Mutate the cached inbox list concurrently while signing is suspended.
    let concurrent_inbox = signed_relay_list_event(
        &keys,
        10_050,
        now.saturating_sub(30),
        vec![
            vec!["relay".into(), relay_a.url.clone()],
            vec!["relay".into(), relay_b.url.clone()],
        ],
        "concurrent-edit",
    );
    let mut updated = crate::AccountRelayListStatus::empty();
    updated.inbox = nostr_directory::relay_list_state_from_event(&concurrent_inbox).unwrap();
    updated.bootstrap_relays = vec![relay_a.url.clone(), relay_b.url.clone()];
    updated.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &updated)
        .unwrap();

    // Release the signer: post-signing revalidation must abort before publish.
    release.notify_one();
    let err = apply_task.await.unwrap().unwrap_err();
    assert!(matches!(err, crate::AppError::StaleRelayRepairProposal));
    assert!(relay_a.published.lock().unwrap().is_empty());
    assert!(relay_b.published.lock().unwrap().is_empty());

    runtime.shutdown().await;
    relay_a.server.abort();
    relay_b.server.abort();
}

/// A pre-upgrade cached list lacking `raw_tags` defers to `ManualReview` rather
/// than publishing a lossy replacement; once a same-timestamp refresh enriches
/// the row with its raw event metadata, `propose_relay_repair` returns an
/// `Applicable` proposal preserving unknown tags and original `content`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_repair_defers_legacy_cache_until_same_timestamp_refresh_enriches_metadata() {
    let relay_a = repair_test_relay(&[]).await;
    let relay_b = repair_test_relay(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();

    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![relay_a.url.clone(), relay_b.url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(crate::MarmotDeployment::neutral()),
    );
    let retired = format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let created_at = crate::unix_now_seconds().saturating_sub(60);

    // 1. Seed a legacy pre-upgrade cache row with no raw_tags/content/event_id.
    let mut legacy = crate::AccountRelayListStatus::empty();
    legacy.inbox.created_at = created_at;
    legacy.inbox.relays = vec![relay_a.url.clone(), relay_b.url.clone(), retired.clone()];
    legacy.bootstrap_relays = vec![relay_a.url.clone(), relay_b.url.clone()];
    legacy.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &legacy)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let legacy_proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::InboxOnly)
        .await
        .unwrap();
    assert_eq!(legacy_proposal.mode, crate::RelayRepairMode::ManualReview);

    // 2. Refresh with the exact same timestamp carrying unknown tag + content.
    let full_event = signed_relay_list_event(
        &keys,
        10_050,
        created_at,
        vec![
            vec!["relay".into(), relay_a.url.clone()],
            vec!["relay".into(), relay_b.url.clone()],
            vec!["relay".into(), retired],
            vec!["client".into(), "preserved-after-upgrade".into()],
        ],
        "keep-upgrade-content",
    );
    let mut refreshed = crate::AccountRelayListStatus::empty();
    refreshed.inbox = nostr_directory::relay_list_state_from_event(&full_event).unwrap();
    refreshed.bootstrap_relays = vec![relay_a.url.clone(), relay_b.url.clone()];
    refreshed.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &refreshed)
        .unwrap();

    let enriched_proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::InboxOnly)
        .await
        .unwrap();
    assert_eq!(enriched_proposal.mode, crate::RelayRepairMode::Applicable);
    assert!(enriched_proposal.inbox_changes.iter().any(|change| {
        change.disposition == crate::RelayRepairTagDisposition::Retained
            && change.raw_fields == vec!["client", "preserved-after-upgrade"]
    }));

    runtime.shutdown().await;
    relay_a.server.abort();
    relay_b.server.abort();
}

/// A concurrent native relay-list setter (`set_account_inbox_relays`) waiting
/// on a deferred relay `OK` must serialize ahead of `apply_relay_repair` on the
/// shared per-account edit lane so the repair observes the newly committed
/// manual edit and aborts with `StaleRelayRepairProposal` instead of publishing
/// a newer event that drops the user's manual change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_repair_serializes_behind_pending_native_relay_list_setter() {
    let event_seen = Arc::new(Notify::new());
    let allow_ok = Arc::new(Notify::new());
    let published_count = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gated_url = format!("ws://{}", listener.local_addr().unwrap());
    let gated_server = tokio::spawn({
        let event_seen = event_seen.clone();
        let allow_ok = allow_ok.clone();
        let published_count = published_count.clone();
        async move {
            let mut tasks = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let event_seen = event_seen.clone();
                let allow_ok = allow_ok.clone();
                let published_count = published_count.clone();
                tasks.spawn(async move {
                    let Ok(mut socket) = accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(message)) = socket.next().await {
                        let Message::Text(text) = message else {
                            continue;
                        };
                        let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        if frame[0].as_str() == Some("EVENT") {
                            let id = frame[1]["id"].as_str().unwrap_or_default().to_owned();
                            let count = published_count.fetch_add(1, Ordering::SeqCst) + 1;
                            if count == 1 {
                                event_seen.notify_one();
                                allow_ok.notified().await;
                            }
                            let reply = serde_json::json!(["OK", id, true, ""]);
                            let _ = socket.send(Message::Text(reply.to_string().into())).await;
                        }
                    }
                });
            }
        }
    });
    let relay_b = repair_test_relay(&[]).await;
    let manual_relay = repair_test_relay(&[]).await;

    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .import_nostr_account(&keys.secret_key().to_secret_hex())
        .unwrap();

    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![gated_url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(crate::MarmotDeployment::neutral()),
    );

    let retired = format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let now = crate::unix_now_seconds();
    let inbox_event = signed_relay_list_event(
        &keys,
        10_050,
        now.saturating_sub(60),
        vec![
            vec!["relay".into(), gated_url.clone()],
            vec!["relay".into(), relay_b.url.clone()],
            vec!["relay".into(), retired],
        ],
        "",
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox = nostr_directory::relay_list_state_from_event(&inbox_event).unwrap();
    lists.bootstrap_relays = vec![gated_url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::InboxOnly)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::Applicable);

    // Start a native inbox list edit whose relay OK is deferred.
    let setter_task = tokio::spawn({
        let runtime = runtime.clone();
        let label = account.label.clone();
        let gated = gated_url.clone();
        let manual = manual_relay.url.clone();
        async move {
            runtime
                .set_account_inbox_relays(
                    &label,
                    vec![
                        cgka_traits::TransportEndpoint(gated.clone()),
                        cgka_traits::TransportEndpoint(manual),
                    ],
                    vec![cgka_traits::TransportEndpoint(gated)],
                )
                .await
        }
    });

    timeout(Duration::from_secs(5), event_seen.notified())
        .await
        .expect("native setter should send EVENT to gated relay");

    let mut repair = std::pin::pin!(runtime.apply_relay_repair(&account.label, proposal));
    assert!(futures::poll!(&mut repair).is_pending());
    assert_eq!(
        published_count.load(Ordering::SeqCst),
        1,
        "repair must wait on the shared per-account edit lane until the pending native setter finishes"
    );

    allow_ok.notify_one();

    let updated_status = setter_task
        .await
        .unwrap()
        .expect("native setter should succeed once OK arrives");
    assert!(
        updated_status.inbox.relays.contains(&manual_relay.url),
        "native setter must commit manual relay edit"
    );
    // Tokio hands the lock to the first waiter. Until we poll repair again,
    // a later edit cannot acquire it even though the setter has returned.
    let mut later = std::pin::pin!(app.lock_account_relay_list_edit(&account.account_id_hex));
    assert!(futures::poll!(&mut later).is_pending());
    let repair_result = repair.await;
    drop(later.await);

    assert!(
        matches!(
            repair_result,
            Err(crate::AppError::StaleRelayRepairProposal)
        ),
        "repair must detect staleness after native setter commits, got {repair_result:?}"
    );
    assert_eq!(
        published_count.load(Ordering::SeqCst),
        1,
        "stale repair must not publish a second event that overwrites the manual edit"
    );
    assert!(
        app.account_inbox_relays(&account.label)
            .unwrap()
            .contains(&manual_relay.url),
        "local directory must retain the manual relay edit"
    );

    runtime.shutdown().await;
    gated_server.abort();
    relay_b.server.abort();
    manual_relay.server.abort();
}

/// If persisting the repaired relay list to the local directory cache fails
/// after relay acknowledgement while directory reads still succeed,
/// `apply_relay_repair` must still return `Ok(outcome)` with the confirmed
/// event ID and project `outcome.health` from the confirmed in-memory lists
/// rather than re-reading the stale pre-repair lists from SQLite.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_repair_projects_confirmed_health_when_directory_write_fails() {
    let relay_a = repair_test_relay(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .import_nostr_account(&keys.secret_key().to_secret_hex())
        .unwrap();

    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![relay_a.url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(crate::MarmotDeployment::neutral()),
    );

    let retired = format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let now = crate::unix_now_seconds();
    let nip65_event = signed_relay_list_event(
        &keys,
        10_002,
        now.saturating_sub(60),
        vec![
            vec!["r".into(), relay_a.url.clone()],
            vec!["r".into(), retired.clone()],
        ],
        "",
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.nip65 = nostr_directory::relay_list_state_from_event(&nip65_event).unwrap();
    lists.bootstrap_relays = vec![relay_a.url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::Nip65Only)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::Applicable);

    // Fail writes to `directory_users` while keeping reads working so
    // `remember_directory_relay_lists` fails but `account_relay_health` would
    // still succeed with the stale pre-repair row if called.
    let conn = rusqlite::Connection::open(app.shared_storage_path()).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_directory_users_update
         BEFORE UPDATE ON directory_users
         BEGIN
             SELECT RAISE(ABORT, 'simulated directory write failure');
         END;",
    )
    .unwrap();
    drop(conn);

    // Sanity check: directory reads still succeed and still hold the retired relay.
    assert!(
        app.account_relay_list_status(&account.label)
            .unwrap()
            .nip65
            .relays
            .contains(&retired)
    );

    let outcome = runtime
        .apply_relay_repair(&account.label, proposal)
        .await
        .expect("confirmed publish must succeed even when local directory write fails");
    assert!(outcome.nip65_published);
    assert!(outcome.nip65_event_id.is_some());
    assert!(outcome.nip65_error.is_none());
    assert!(
        outcome.health.rows.iter().any(|row| row.url == relay_a.url),
        "projected health must keep the confirmed surviving relay"
    );
    assert!(
        !outcome.health.rows.iter().any(|row| row.url == retired),
        "projected health must not include the retired relay removed by the acknowledged repair"
    );
    assert!(
        !outcome
            .health
            .warnings
            .iter()
            .any(|warning| warning.relays.contains(&retired)),
        "projected health must clear warnings for the removed retired relay"
    );
    // Confirm the SQLite row truly stayed stale so the test proves in-memory projection ran.
    assert!(
        app.account_relay_list_status(&account.label)
            .unwrap()
            .nip65
            .relays
            .contains(&retired)
    );

    runtime.shutdown().await;
    relay_a.server.abort();
}

/// Even when a pending native setter receives relay acknowledgement and then
/// fails to persist the updated list to the local directory cache, a waiting
/// `apply_relay_repair` must still reject its superseded proposal with
/// `StaleRelayRepairProposal` without publishing a newer replacement event that
/// would overwrite the user's acknowledged manual edit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_repair_rejects_stale_proposal_when_pending_native_setter_directory_write_fails() {
    let event_seen = Arc::new(Notify::new());
    let allow_ok = Arc::new(Notify::new());
    let published_count = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gated_url = format!("ws://{}", listener.local_addr().unwrap());
    let gated_server = tokio::spawn({
        let event_seen = event_seen.clone();
        let allow_ok = allow_ok.clone();
        let published_count = published_count.clone();
        async move {
            let mut tasks = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let event_seen = event_seen.clone();
                let allow_ok = allow_ok.clone();
                let published_count = published_count.clone();
                tasks.spawn(async move {
                    let Ok(mut socket) = accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(message)) = socket.next().await {
                        let Message::Text(text) = message else {
                            continue;
                        };
                        let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        if frame[0].as_str() == Some("EVENT") {
                            let id = frame[1]["id"].as_str().unwrap_or_default().to_owned();
                            let count = published_count.fetch_add(1, Ordering::SeqCst) + 1;
                            if count == 1 {
                                event_seen.notify_one();
                                allow_ok.notified().await;
                            }
                            let reply = serde_json::json!(["OK", id, true, ""]);
                            let _ = socket.send(Message::Text(reply.to_string().into())).await;
                        }
                    }
                });
            }
        }
    });
    let relay_b = repair_test_relay(&[]).await;
    let manual_relay = repair_test_relay(&[]).await;

    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .import_nostr_account(&keys.secret_key().to_secret_hex())
        .unwrap();

    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![gated_url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(crate::MarmotDeployment::neutral()),
    );

    let retired = format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let now = crate::unix_now_seconds();
    let inbox_event = signed_relay_list_event(
        &keys,
        10_050,
        now.saturating_sub(60),
        vec![
            vec!["relay".into(), gated_url.clone()],
            vec!["relay".into(), relay_b.url.clone()],
            vec!["relay".into(), retired.clone()],
        ],
        "",
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox = nostr_directory::relay_list_state_from_event(&inbox_event).unwrap();
    lists.bootstrap_relays = vec![gated_url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::InboxOnly)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::Applicable);

    // Cause local directory writes to fail while reads keep returning the old
    // inbox list.
    let conn = rusqlite::Connection::open(app.shared_storage_path()).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_directory_users_update_on_setter
         BEFORE UPDATE ON directory_users
         BEGIN
             SELECT RAISE(ABORT, 'simulated directory write failure');
         END;",
    )
    .unwrap();
    drop(conn);

    // Start the native setter whose relay OK is deferred.
    let setter_task = tokio::spawn({
        let runtime = runtime.clone();
        let label = account.label.clone();
        let gated = gated_url.clone();
        let manual = manual_relay.url.clone();
        async move {
            runtime
                .set_account_inbox_relays(
                    &label,
                    vec![
                        cgka_traits::TransportEndpoint(gated.clone()),
                        cgka_traits::TransportEndpoint(manual),
                    ],
                    vec![cgka_traits::TransportEndpoint(gated)],
                )
                .await
        }
    });

    timeout(Duration::from_secs(5), event_seen.notified())
        .await
        .expect("native setter should send EVENT to gated relay");

    // Queue apply_relay_repair behind the in-flight native setter.
    let repair_task = tokio::spawn({
        let runtime = runtime.clone();
        let label = account.label.clone();
        async move { runtime.apply_relay_repair(&label, proposal).await }
    });

    allow_ok.notify_one();

    // Native setter gets relay OK, records acknowledged head, then fails on the
    // SQLite trigger so the cached directory row stays stale.
    let setter_result = setter_task.await.unwrap();
    assert!(
        setter_result.is_err(),
        "expected native setter to fail local directory write, got {setter_result:?}"
    );
    assert!(
        app.account_inbox_relays(&account.label)
            .unwrap()
            .contains(&retired),
        "directory row must remain unchanged so this test exercises the in-memory acknowledged head guard"
    );

    // The waiting repair must still detect staleness and publish nothing.
    let repair_result = repair_task.await.unwrap();
    assert!(
        matches!(
            repair_result,
            Err(crate::AppError::StaleRelayRepairProposal)
        ),
        "repair must reject superseded proposal even after directory write failure, got {repair_result:?}"
    );
    assert_eq!(
        published_count.load(Ordering::SeqCst),
        1,
        "stale repair must not publish a second event that overwrites the acknowledged manual edit"
    );

    runtime.shutdown().await;
    gated_server.abort();
    relay_b.server.abort();
    manual_relay.server.abort();
}

/// When an outstanding relay-list replication journal exists, `apply_relay_repair`
/// must adopt the signed replacement events into the replication journal under
/// its lock AFTER final revalidation and BEFORE sending them to relays. Even if
/// the repair task is interrupted mid-publication (before relay `OK` arrives),
/// the journal already holds the repaired events so maintenance cannot resend
/// the superseded broken lists after restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_repair_records_replication_journal_before_publish_even_when_interrupted() {
    let event_seen = Arc::new(Notify::new());
    let seen_ids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gated_url = format!("ws://{}", listener.local_addr().unwrap());
    let gated_server = tokio::spawn({
        let event_seen = event_seen.clone();
        let seen_ids = seen_ids.clone();
        async move {
            let mut tasks = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let event_seen = event_seen.clone();
                let seen_ids = seen_ids.clone();
                tasks.spawn(async move {
                    let Ok(mut socket) = accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(message)) = socket.next().await {
                        let Message::Text(text) = message else {
                            continue;
                        };
                        let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        if frame[0].as_str() == Some("EVENT") {
                            let id = frame[1]["id"].as_str().unwrap_or_default().to_owned();
                            seen_ids.lock().unwrap().push(id);
                            event_seen.notify_one();
                            // Intentionally hold OK indefinitely so we can
                            // abort the repair task mid-publish.
                            std::future::pending::<()>().await;
                        }
                    }
                });
            }
        }
    });
    let relay_b = repair_test_relay(&[]).await;

    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account = home
        .import_nostr_account(&keys.secret_key().to_secret_hex())
        .unwrap();

    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![gated_url.clone()],
        crate::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(crate::MarmotDeployment::neutral()),
    );

    let retired = format!(
        "wss://{}",
        crate::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let now = crate::unix_now_seconds();
    let old_inbox_event = signed_relay_list_event(
        &keys,
        10_050,
        now.saturating_sub(60),
        vec![
            vec!["relay".into(), gated_url.clone()],
            vec!["relay".into(), relay_b.url.clone()],
            vec!["relay".into(), retired.clone()],
        ],
        "",
    );
    let old_nip65_event = signed_relay_list_event(
        &keys,
        10_002,
        now.saturating_sub(60),
        vec![
            vec!["r".into(), gated_url.clone()],
            vec!["r".into(), retired.clone()],
        ],
        "",
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox = nostr_directory::relay_list_state_from_event(&old_inbox_event).unwrap();
    lists.nip65 = nostr_directory::relay_list_state_from_event(&old_nip65_event).unwrap();
    lists.bootstrap_relays = vec![gated_url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    // Seed an active replication journal holding the superseded pre-repair events.
    app.begin_relay_list_replication(
        &account.label,
        vec![old_nip65_event.clone(), old_inbox_event.clone()],
        &[cgka_traits::TransportEndpoint(gated_url.clone())],
        &[cgka_traits::TransportEndpoint(gated_url.clone())],
    )
    .unwrap();
    let before_recorded = app
        .recorded_relay_lists(&account.label)
        .unwrap()
        .expect("active replication journal");
    assert!(before_recorded.iter().any(|ev| ev.id == old_inbox_event.id));
    assert!(before_recorded.iter().any(|ev| ev.id == old_nip65_event.id));

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::All)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::Applicable);

    // Start apply_relay_repair and interrupt it as soon as the first signed
    // EVENT reaches the relay (before any relay OK arrives).
    let repair_task = tokio::spawn({
        let runtime = runtime.clone();
        let label = account.label.clone();
        async move { runtime.apply_relay_repair(&label, proposal).await }
    });
    timeout(Duration::from_secs(5), event_seen.notified())
        .await
        .expect("repair should send signed EVENT to gated relay");
    repair_task.abort();
    let _ = repair_task.await;

    // Even though publication was interrupted mid-flight, the replication
    // journal was already updated before publish with both repaired events.
    let after_recorded = app
        .recorded_relay_lists(&account.label)
        .unwrap()
        .expect("replication journal must remain populated");
    assert_eq!(after_recorded.len(), 2);
    let recorded_inbox = after_recorded
        .iter()
        .find(|ev| ev.kind == 10_050)
        .expect("repaired inbox event recorded");
    let recorded_nip65 = after_recorded
        .iter()
        .find(|ev| ev.kind == 10_002)
        .expect("repaired nip65 event recorded");
    assert_ne!(recorded_inbox.id, old_inbox_event.id);
    assert_ne!(recorded_nip65.id, old_nip65_event.id);
    assert!(
        !recorded_inbox
            .tags
            .iter()
            .any(|tag| tag.get(1).is_some_and(|url| url == &retired)),
        "recorded inbox event must not retain retired relay"
    );
    assert!(
        !recorded_nip65
            .tags
            .iter()
            .any(|tag| tag.get(1).is_some_and(|url| url == &retired)),
        "recorded nip65 event must not retain retired relay"
    );
    let sent_ids = seen_ids.lock().unwrap().clone();
    assert!(
        sent_ids
            .iter()
            .any(|id| id == &recorded_inbox.id || id == &recorded_nip65.id),
        "event sent to relay must match the replication journal entry recorded before publish"
    );

    runtime.shutdown().await;
    gated_server.abort();
    relay_b.server.abort();
}

/// Loopback server that serves a NIP-11 JSON document on plain HTTP GETs
/// (`Accept: application/nostr+json`) and answers WebSocket `REQ`s with `EOSE`
/// on the same address, counting NIP-11 HTTP requests.
struct Nip11TestRelay {
    url: String,
    nip11_fetches: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

/// Wraps a `TcpStream` so bytes read during protocol sniffing are replayed
/// verbatim to `tokio_tungstenite::accept_async`.
struct PrefixedTcpStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: tokio::net::TcpStream,
}

impl tokio::io::AsyncRead for PrefixedTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        dst: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let take = rem.len().min(dst.remaining());
            dst.put_slice(&rem[..take]);
            self.pos += take;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, dst)
    }
}

impl tokio::io::AsyncWrite for PrefixedTcpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        src: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, src)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn nip11_and_ws_relay(nip11_json: Arc<std::sync::Mutex<String>>) -> Nip11TestRelay {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let nip11_fetches = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn({
        let nip11_fetches = nip11_fetches.clone();
        async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                let nip11_json = nip11_json.clone();
                let nip11_fetches = nip11_fetches.clone();
                connections.spawn(async move {
                    let mut buf = Vec::with_capacity(512);
                    let mut chunk = [0u8; 512];
                    while buf.len() < 8192 {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                    if head.contains("upgrade: websocket") {
                        let prefixed = PrefixedTcpStream {
                            prefix: buf,
                            pos: 0,
                            inner: stream,
                        };
                        let Ok(mut socket) = accept_async(prefixed).await else {
                            return;
                        };
                        while let Some(Ok(message)) = socket.next().await {
                            let Message::Text(text) = message else {
                                continue;
                            };
                            let Ok(frame) = serde_json::from_str::<serde_json::Value>(&text) else {
                                continue;
                            };
                            match frame[0].as_str() {
                                Some("REQ") => {
                                    let _ = socket
                                        .send(Message::Text(
                                            serde_json::json!(["EOSE", frame[1]]).to_string().into(),
                                        ))
                                        .await;
                                }
                                Some("EVENT") => {
                                    let id = frame[1]["id"].as_str().unwrap_or_default();
                                    let _ = socket
                                        .send(Message::Text(
                                            serde_json::json!(["OK", id, true, ""]).to_string().into(),
                                        ))
                                        .await;
                                }
                                _ => {}
                            }
                        }
                    } else {
                        nip11_fetches.fetch_add(1, Ordering::SeqCst);
                        let body = nip11_json.lock().unwrap().clone();
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body,
                        );
                        let _ = stream.write_all(reply.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        }
    });
    Nip11TestRelay {
        url,
        nip11_fetches,
        server,
    }
}

/// Bounded proactive NIP-11 warming runs in the background on worker startup,
/// relay-list changes, and `check_account_relays` without blocking
/// `account_relay_health`, emits `RelayHealthChanged` when newly warmed
/// capabilities change `announced()`, skips fresh entries on repeat checks,
/// feeds NIP-11 faults into `propose_relay_repair` / `apply_relay_repair`
/// revalidation, and stays completely disabled under `test-support` offline mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proactive_nip11_warming_projects_capabilities_warnings_and_fires_change_without_flapping()
{
    let restricted_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Restricted\nRelay\u{202E}",
            "software": "strfry",
            "version": "1.2.3",
            "supported_nips": [1, 77],
            "limitation": {
                "max_message_length": 65_546,
                "max_content_length": 65_536,
                "min_pow_difficulty": 24,
                "auth_required": true
            }
        })
        .to_string(),
    ));
    let good_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Good Relay",
            "software": "strfry",
            "version": "2.0.0",
            "supported_nips": [1, 77],
            "limitation": {
                "max_message_length": 1_048_586
            }
        })
        .to_string(),
    ));
    let third_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Third Relay",
            "limitation": {
                "max_message_length": 262_154,
                "min_pow_difficulty": 18
            }
        })
        .to_string(),
    ));

    let bad_relay = nip11_and_ws_relay(restricted_doc.clone()).await;
    let good_relay = nip11_and_ws_relay(good_doc.clone()).await;
    let third_relay = nip11_and_ws_relay(third_doc.clone()).await;

    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![good_relay.url.clone(), third_relay.url.clone()],
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox.created_at = crate::unix_now_seconds();
    lists.inbox.event_id = Some("ev-inbox-nip11".into());
    lists.inbox.relays = vec![bad_relay.url.clone(), good_relay.url.clone()];
    lists.inbox.raw_tags = Some(vec![
        vec!["relay".into(), bad_relay.url.clone()],
        vec!["relay".into(), good_relay.url.clone()],
    ]);
    lists.inbox.content = Some(String::new());
    lists.nip65.created_at = lists.inbox.created_at;
    lists.nip65.relays = vec![good_relay.url.clone()];
    lists.nip65.raw_tags = Some(vec![vec!["r".into(), good_relay.url.clone()]]);
    lists.nip65.content = Some(String::new());
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    // 1. Worker start triggers background NIP-11 warming and emits RelayHealthChanged.
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    let health = timeout(Duration::from_secs(15), async {
        loop {
            next_health_change(&mut events, &account.account_id_hex).await;
            let health = runtime.account_relay_health(&account.label).await.unwrap();
            let bad = health.rows.iter().find(|r| r.url == bad_relay.url).unwrap();
            let good = health
                .rows
                .iter()
                .find(|r| r.url == good_relay.url)
                .unwrap();
            if bad.capabilities.nip11_status == crate::RelayNip11Status::Available
                && good.capabilities.nip11_status == crate::RelayNip11Status::Available
                && bad.state == RelayHealthState::Healthy
                && good.state == RelayHealthState::Healthy
            {
                return health;
            }
        }
    })
    .await
    .expect("startup warming and health check settle capabilities and states");

    let bad_row = health.rows.iter().find(|r| r.url == bad_relay.url).unwrap();
    assert_eq!(bad_row.capabilities.effective_max_event_bytes, Some(65_536));
    assert_eq!(bad_row.capabilities.max_content_length, Some(65_536));
    assert_eq!(bad_row.capabilities.min_pow_difficulty, Some(24));
    assert!(bad_row.capabilities.auth_required);
    assert!(bad_row.capabilities.supports_negentropy);
    assert_eq!(
        bad_row.capabilities.name.as_deref(),
        Some("Restricted Relay")
    );
    assert_eq!(bad_row.capabilities.software.as_deref(), Some("strfry"));
    assert_eq!(bad_row.capabilities.version.as_deref(), Some("1.2.3"));

    let warning_kinds: Vec<_> = health
        .warnings
        .iter()
        .map(|w| (w.kind, w.severity, w.observed_value, w.recommended_value))
        .collect();
    assert_eq!(
        warning_kinds,
        vec![
            (
                RelayWarningKind::InboxRelayRestrictsSenders,
                RelayWarningSeverity::Warning,
                None,
                None,
            ),
            (
                RelayWarningKind::RelayEventLimitTooSmall,
                RelayWarningSeverity::Warning,
                Some(65_536),
                Some(131_072),
            ),
            (
                RelayWarningKind::RelayRequiresHighPow,
                RelayWarningSeverity::Warning,
                Some(24),
                Some(22),
            ),
        ]
    );
    let fetches_after_start = bad_relay.nip11_fetches.load(Ordering::SeqCst);
    assert_eq!(fetches_after_start, 1);

    // 2. Subsequent `check_account_relays` skips already-fresh NIP-11 entries
    //    and emits no spurious `RelayHealthChanged`.
    catch_up_on_announcements(&runtime, &account.label, &mut events).await;
    let _ = runtime.check_account_relays(&account.label).await.unwrap();
    assert_eq!(
        bad_relay.nip11_fetches.load(Ordering::SeqCst),
        fetches_after_start
    );
    while let Ok(event) = events.try_recv() {
        assert!(
            !matches!(event, MarmotAppEvent::RelayHealthChanged { .. }),
            "fresh NIP-11 cache must not flap RelayHealthChanged on re-check"
        );
    }

    // 3. `propose_relay_repair` diagnoses the small/restricted/high-PoW relay
    //    and replaces it with the eligible default (`third_relay`).
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::InboxOnly)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::Applicable);
    assert_eq!(proposal.removing.len(), 1);
    assert_eq!(proposal.removing[0].url, bad_relay.url);
    assert_eq!(
        proposal.removing[0].reason,
        Some(crate::RelayRepairReason::EventLimitTooSmall)
    );
    assert_eq!(proposal.adding.len(), 1);
    assert_eq!(proposal.adding[0].url, third_relay.url);

    // 4. Mutating cached NIP-11 (learning a smaller limit on `third_relay`)
    //    causes `apply_relay_repair` revalidation to fail with
    //    `StaleRelayRepairProposal` without signing or publishing.
    app.inner.relay_caps.note_max_event_bytes_with_policy(
        &third_relay.url,
        &app.inner.config.relay_safety_policy(),
        64 * 1024,
    );
    let stale_err = runtime
        .apply_relay_repair(&account.label, proposal)
        .await
        .unwrap_err();
    assert!(
        matches!(stale_err, crate::AppError::StaleRelayRepairProposal),
        "expected StaleRelayRepairProposal after NIP-11 shift, got {stale_err:?}"
    );

    // 5. Updating the account's relay list triggers background warming for the
    //    newly added relay and emits `RelayHealthChanged`.
    let fourth_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Fourth Relay",
            "limitation": { "max_message_length": 262_154 }
        })
        .to_string(),
    ));
    let fourth_relay = nip11_and_ws_relay(fourth_doc).await;
    let mut updated_lists = lists.clone();
    updated_lists.inbox.created_at += 10;
    updated_lists.inbox.relays.push(fourth_relay.url.clone());
    updated_lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &updated_lists)
        .unwrap();
    let _ = app
        .inner
        .presentation_signals
        .profile_updates
        .send(account.account_id_hex.clone());

    let after_edit = timeout(Duration::from_secs(15), async {
        loop {
            next_health_change(&mut events, &account.account_id_hex).await;
            let h = runtime.account_relay_health(&account.label).await.unwrap();
            if h.rows
                .iter()
                .find(|r| r.url == fourth_relay.url)
                .is_some_and(|r| r.capabilities.nip11_status == crate::RelayNip11Status::Available)
            {
                return h;
            }
        }
    })
    .await
    .expect("relay-list change warms newly added relay in background");
    let fourth_row = after_edit
        .rows
        .iter()
        .find(|r| r.url == fourth_relay.url)
        .unwrap();
    assert_eq!(
        fourth_row.capabilities.name.as_deref(),
        Some("Fourth Relay")
    );
    assert_eq!(
        fourth_row.capabilities.effective_max_event_bytes,
        Some(262_144)
    );

    runtime.shutdown().await;
    bad_relay.server.abort();
    good_relay.server.abort();
    third_relay.server.abort();
    fourth_relay.server.abort();
}

/// Offline `test-support` cache disables background NIP-11 warming completely:
/// zero HTTP NIP-11 fetches are made on worker startup or `check_account_relays`.
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_test_mode_disables_proactive_nip11_warming() {
    let doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({ "name": "Should Not Fetch" }).to_string(),
    ));
    let relay = nip11_and_ws_relay(doc).await;
    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let mut app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        relay.url.clone(),
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    app.inner_mut().relay_caps = crate::relay_caps::RelayCapsCache::disabled_for_test();
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox.created_at = crate::unix_now_seconds();
    lists.inbox.relays = vec![relay.url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    // Wait for the worker's startup check to settle before invoking manual check.
    timeout(Duration::from_secs(15), async {
        loop {
            next_health_change(&mut events, &account.account_id_hex).await;
            let h = runtime.account_relay_health(&account.label).await.unwrap();
            if h.rows
                .iter()
                .find(|r| r.url == relay.url)
                .is_some_and(|r| r.state == RelayHealthState::Healthy && !r.checking)
            {
                return;
            }
        }
    })
    .await
    .expect("startup check settles on offline test app");
    let health = runtime.check_account_relays(&account.label).await.unwrap();
    assert_eq!(relay.nip11_fetches.load(Ordering::SeqCst), 0);
    let row = health.rows.iter().find(|r| r.url == relay.url).unwrap();
    assert_eq!(
        row.capabilities.nip11_status,
        crate::RelayNip11Status::Unknown
    );
    runtime.shutdown().await;
    relay.server.abort();
}

/// Runtime-learned `TooLarge` and `pow:` refusals recorded via
/// `EventSizeLimits` after startup warming has settled must immediately wake
/// affected account workers and emit `RelayHealthChanged` without waiting for
/// a manual check, relay-list edit, or the 6-hour periodic check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_learned_too_large_and_pow_refusals_emit_relay_health_changed_without_manual_check()
{
    use transport_nostr::RelayEventLimits as _;

    let healthy_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Clean Relay",
            "limitation": { "max_message_length": 1_048_576 }
        })
        .to_string(),
    ));
    let relay_a = nip11_and_ws_relay(healthy_doc.clone()).await;
    let relay_b = nip11_and_ws_relay(healthy_doc).await;
    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![relay_a.url.clone(), relay_b.url.clone()],
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox.created_at = crate::unix_now_seconds();
    lists.inbox.relays = vec![relay_a.url.clone(), relay_b.url.clone()];
    lists.nip65.created_at = lists.inbox.created_at;
    lists.nip65.relays = vec![relay_a.url.clone(), relay_b.url.clone()];
    lists.nip65.write_relays = lists.nip65.relays.clone();
    lists.nip65.read_relays = lists.nip65.relays.clone();
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    // Wait for both startup checks and startup NIP-11 warming to settle cleanly.
    timeout(Duration::from_secs(15), async {
        loop {
            let h = runtime.account_relay_health(&account.label).await.unwrap();
            if h.rows.len() == 2
                && h.rows.iter().all(|r| {
                    r.state == RelayHealthState::Healthy
                        && !r.checking
                        && r.capabilities.nip11_status == crate::RelayNip11Status::Available
                })
            {
                return;
            }
            next_health_change(&mut events, &account.account_id_hex).await;
        }
    })
    .await
    .expect("startup health and NIP-11 warming settle");
    while events.try_recv().is_ok() {}

    let limits = crate::relay_event_limits::AppRelayEventLimits::new(
        &app.inner.config.deployment.relay_event_limits,
        app.inner.relay_caps.clone(),
        app.inner.config.relay_safety_policy(),
    );
    let ep = cgka_traits::TransportEndpoint(relay_a.url.clone());

    // 1. Record a learned 64 KiB TooLarge refusal (below 128 KiB Warning floor).
    limits.note_max_event_bytes(&ep, 65_536);
    next_health_change(&mut events, &account.account_id_hex).await;
    let after_too_large = runtime.account_relay_health(&account.label).await.unwrap();
    let size_warn = after_too_large
        .warnings
        .iter()
        .find(|w| w.kind == crate::RelayWarningKind::RelayEventLimitTooSmall)
        .expect("learned TooLarge refusal raises RelayEventLimitTooSmall");
    assert_eq!(size_warn.severity, crate::RelayWarningSeverity::Warning);
    assert_eq!(size_warn.observed_value, Some(65_536));
    assert_eq!(size_warn.relays, vec![relay_a.url.clone()]);

    // 2. Record a learned 24-bit PoW refusal (above 22-bit Warning threshold).
    limits.note_min_pow_difficulty(&ep, 24);
    next_health_change(&mut events, &account.account_id_hex).await;
    let after_pow = runtime.account_relay_health(&account.label).await.unwrap();
    let pow_warn = after_pow
        .warnings
        .iter()
        .find(|w| w.kind == crate::RelayWarningKind::RelayRequiresHighPow)
        .expect("learned pow: refusal raises RelayRequiresHighPow");
    assert_eq!(pow_warn.severity, crate::RelayWarningSeverity::Warning);
    assert_eq!(pow_warn.observed_value, Some(24));
    assert_eq!(pow_warn.relays, vec![relay_a.url.clone()]);

    runtime.shutdown().await;
    relay_a.server.abort();
    relay_b.server.abort();
}

/// An idle running account worker refreshes positive NIP-11 documents on its
/// lifetime-tied capability refresh schedule (independent of the 6-hour
/// reachability timer) so updated or continuing restrictions stay visible and
/// feed `propose_relay_repair` without a 5-hour expiry gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_worker_refreshes_nip11_capabilities_before_document_expiry() {
    let relay_a_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Relay A Clean",
            "limitation": { "max_message_length": 1_048_576 }
        })
        .to_string(),
    ));
    let relay_b_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Relay B Clean",
            "limitation": { "max_message_length": 1_048_576 }
        })
        .to_string(),
    ));
    let relay_a = nip11_and_ws_relay(relay_a_doc.clone()).await;
    let relay_b = nip11_and_ws_relay(relay_b_doc).await;

    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let mut config = crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true);
    // Keep the 6-hour periodic reachability timer untouched; only speed up the
    // dedicated lifetime-tied NIP-11 capability refresh schedule.
    config.caps_refresh_interval = Some(Duration::from_millis(80));
    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![relay_a.url.clone(), relay_b.url.clone()],
        config,
    );
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox.created_at = crate::unix_now_seconds();
    lists.inbox.relays = vec![relay_a.url.clone(), relay_b.url.clone()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    // Wait for initial startup check + startup NIP-11 warming to settle cleanly.
    timeout(Duration::from_secs(15), async {
        loop {
            let h = runtime.account_relay_health(&account.label).await.unwrap();
            if h.rows.len() == 2
                && h.rows.iter().all(|r| {
                    r.state == RelayHealthState::Healthy
                        && !r.checking
                        && r.capabilities.nip11_status == crate::RelayNip11Status::Available
                })
            {
                return;
            }
            next_health_change(&mut events, &account.account_id_hex).await;
        }
    })
    .await
    .expect("startup health and NIP-11 warming settle");
    let fetches_after_startup = relay_a.nip11_fetches.load(Ordering::SeqCst);
    assert!(fetches_after_startup >= 1);

    // Relay A starts advertising restricted writes and a small event limit.
    *relay_a_doc.lock().unwrap() = serde_json::json!({
        "name": "Relay A Restricted",
        "limitation": {
            "max_message_length": 65_546,
            "restricted_writes": true
        }
    })
    .to_string();

    // Without any manual check, list edit, or 6-hour reachability probe, the
    // dedicated NIP-11 refresh schedule must pick up the new restrictions and
    // announce RelayHealthChanged.
    let refreshed = timeout(Duration::from_secs(15), async {
        loop {
            next_health_change(&mut events, &account.account_id_hex).await;
            let h = runtime.account_relay_health(&account.label).await.unwrap();
            if h.rows.iter().any(|r| {
                r.url == relay_a.url
                    && r.capabilities.restricted_writes
                    && r.capabilities.effective_max_event_bytes == Some(65_536)
            }) {
                return h;
            }
        }
    })
    .await
    .expect("idle worker refreshes NIP-11 capabilities on lifetime-tied schedule");

    assert!(relay_a.nip11_fetches.load(Ordering::SeqCst) > fetches_after_startup);
    assert!(
        refreshed
            .warnings
            .iter()
            .any(|w| w.kind == crate::RelayWarningKind::InboxRelayRestrictsSenders)
    );
    assert!(
        refreshed
            .warnings
            .iter()
            .any(|w| w.kind == crate::RelayWarningKind::RelayEventLimitTooSmall)
    );

    runtime.shutdown().await;
    relay_a.server.abort();
    relay_b.server.abort();
}

/// End-to-end regression test for mdk#4947 over real HTTP NIP-11 documents:
/// - A NIP-65-only relay advertising strfry's default `max_message_length`
///   (`131_072`, yielding `effective_max_event_bytes = 131_062`) raises no
///   warning or notice, and `propose_relay_repair` returns `NoChanges`.
/// - An inbox relay advertising `131_072` raises `Notice` (not `Warning`) and
///   is not proposed for removal.
/// - An inbox relay advertising `65_536` raises `Warning` and is proposed for
///   removal with `EventLimitTooSmall`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip11_strfry_default_128kib_and_64kib_limits_match_inbox_and_nip65_floors() {
    let operated_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Operated Relay",
            "limitation": { "max_message_length": 2_097_152 }
        })
        .to_string(),
    ));
    let strfry_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "strfry Default",
            "limitation": { "max_message_length": 131_072 }
        })
        .to_string(),
    ));
    let small_64k_doc = Arc::new(std::sync::Mutex::new(
        serde_json::json!({
            "name": "Small 64 KiB Relay",
            "limitation": { "max_message_length": 65_536 }
        })
        .to_string(),
    ));
    let operated_a = nip11_and_ws_relay(operated_doc.clone()).await;
    let operated_b = nip11_and_ws_relay(operated_doc).await;
    let nip65_strfry = nip11_and_ws_relay(strfry_doc.clone()).await;
    let inbox_strfry = nip11_and_ws_relay(strfry_doc).await;
    let inbox_64k = nip11_and_ws_relay(small_64k_doc).await;

    let dir = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![operated_a.url.clone(), operated_b.url.clone()],
        crate::MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let now = crate::unix_now_seconds();
    let mut lists = crate::AccountRelayListStatus::empty();
    lists.inbox.created_at = now;
    lists.inbox.relays = vec![operated_a.url.clone(), operated_b.url.clone()];
    lists.inbox.raw_tags = Some(vec![
        vec!["relay".into(), operated_a.url.clone()],
        vec!["relay".into(), operated_b.url.clone()],
    ]);
    lists.inbox.content = Some(String::new());
    lists.nip65.created_at = now;
    lists.nip65.relays = vec![operated_a.url.clone(), nip65_strfry.url.clone()];
    lists.nip65.write_relays = lists.nip65.relays.clone();
    lists.nip65.read_relays = lists.nip65.relays.clone();
    lists.nip65.raw_tags = Some(vec![
        vec!["r".into(), operated_a.url.clone()],
        vec!["r".into(), nip65_strfry.url.clone()],
    ]);
    lists.nip65.content = Some(String::new());
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    // 1. NIP-65-only strfry default (`131_072` -> `131_062` effective): zero
    //    warnings/notices and `NoChanges` proposal.
    let health = timeout(Duration::from_secs(15), async {
        loop {
            let h = runtime.account_relay_health(&account.label).await.unwrap();
            if h.rows.len() == 3
                && h.rows.iter().all(|r| {
                    r.state == RelayHealthState::Healthy
                        && !r.checking
                        && r.capabilities.nip11_status == crate::RelayNip11Status::Available
                })
            {
                return h;
            }
            next_health_change(&mut events, &account.account_id_hex).await;
        }
    })
    .await
    .expect("startup health and NIP-11 warming settle for strfry NIP-65 relay");
    let nip65_row = health
        .rows
        .iter()
        .find(|r| r.url == nip65_strfry.url)
        .unwrap();
    assert_eq!(
        nip65_row.capabilities.effective_max_event_bytes,
        Some(131_062)
    );
    assert!(
        health.warnings.is_empty(),
        "NIP-65-only 131_072 relay must raise no warnings: {:?}",
        health.warnings
    );
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::All)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::NoChanges);

    // 2. Inbox relay advertising `131_072`: raises `Notice` (not `Warning`)
    //    and yields `NoChanges`.
    lists.inbox.created_at += 10;
    lists.inbox.relays.push(inbox_strfry.url.clone());
    lists
        .inbox
        .raw_tags
        .as_mut()
        .unwrap()
        .push(vec!["relay".into(), inbox_strfry.url.clone()]);
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();
    let _ = app
        .inner
        .presentation_signals
        .profile_updates
        .send(account.account_id_hex.clone());
    let with_inbox_strfry = timeout(Duration::from_secs(15), async {
        loop {
            let h = runtime.account_relay_health(&account.label).await.unwrap();
            if h.rows
                .iter()
                .find(|r| r.url == inbox_strfry.url)
                .is_some_and(|r| r.capabilities.nip11_status == crate::RelayNip11Status::Available)
            {
                return h;
            }
            next_health_change(&mut events, &account.account_id_hex).await;
        }
    })
    .await
    .expect("inbox strfry relay warms NIP-11");
    let inbox_size_warnings: Vec<_> = with_inbox_strfry
        .warnings
        .iter()
        .filter(|w| w.kind == crate::RelayWarningKind::RelayEventLimitTooSmall)
        .map(|w| {
            (
                w.severity,
                w.relays.clone(),
                w.observed_value,
                w.recommended_value,
            )
        })
        .collect();
    assert_eq!(
        inbox_size_warnings,
        vec![(
            crate::RelayWarningSeverity::Notice,
            vec![inbox_strfry.url.clone()],
            Some(131_062),
            Some(524_288),
        )]
    );
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::All)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::NoChanges);

    // 3. Inbox relay advertising `65_536`: raises `Warning` and is proposed
    //    for removal with `EventLimitTooSmall`.
    lists.inbox.created_at += 10;
    lists.inbox.relays.push(inbox_64k.url.clone());
    lists
        .inbox
        .raw_tags
        .as_mut()
        .unwrap()
        .push(vec!["relay".into(), inbox_64k.url.clone()]);
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .unwrap();
    let _ = app
        .inner
        .presentation_signals
        .profile_updates
        .send(account.account_id_hex.clone());
    let with_inbox_64k = timeout(Duration::from_secs(15), async {
        loop {
            let h = runtime.account_relay_health(&account.label).await.unwrap();
            if h.rows
                .iter()
                .find(|r| r.url == inbox_64k.url)
                .is_some_and(|r| r.capabilities.nip11_status == crate::RelayNip11Status::Available)
            {
                return h;
            }
            next_health_change(&mut events, &account.account_id_hex).await;
        }
    })
    .await
    .expect("inbox 64 KiB relay warms NIP-11");
    assert!(with_inbox_64k.warnings.iter().any(|w| {
        w.kind == crate::RelayWarningKind::RelayEventLimitTooSmall
            && w.severity == crate::RelayWarningSeverity::Warning
            && w.relays == vec![inbox_64k.url.clone()]
            && w.observed_value == Some(65_526)
            && w.recommended_value == Some(131_072)
    }));
    let proposal = runtime
        .propose_relay_repair(&account.label, crate::RelayRepairScope::InboxOnly)
        .await
        .unwrap();
    assert_eq!(proposal.mode, crate::RelayRepairMode::Applicable);
    assert_eq!(proposal.removing.len(), 1);
    assert_eq!(proposal.removing[0].url, inbox_64k.url);
    assert_eq!(
        proposal.removing[0].reason,
        Some(crate::RelayRepairReason::EventLimitTooSmall)
    );

    runtime.shutdown().await;
    operated_a.server.abort();
    operated_b.server.abort();
    nip65_strfry.server.abort();
    inbox_strfry.server.abort();
    inbox_64k.server.abort();
}

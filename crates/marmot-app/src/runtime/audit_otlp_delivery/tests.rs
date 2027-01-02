use super::*;
use crate::AuditLogSettings;
use crate::runtime::account_worker::AccountCatchUpOutcome;
use crate::runtime::{AccountWorkerCommand, GroupCommand, LifecycleCommand, ManagedAccountWorker};
use cgka_traits::GroupId;
use marmot_account::AccountHome;
use marmot_forensics::{AuditEventKind, AuditRecord};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

const DEST: &str = "audit-test-profile";

struct Fixture {
    _temp: tempfile::TempDir,
    app: MarmotApp,
    runtime: MarmotAppRuntime,
    active: PathBuf,
    state: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let home = AccountHome::open(temp.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            temp.path(),
            vec![],
            home,
            Default::default(),
        )
        .unwrap();
        app.set_audit_log_settings(AuditLogSettings { enabled: true })
            .unwrap();
        let recorder = app.build_audit_recorder("alice", true);
        recorder.record(AuditRecord::new(
            None,
            AuditEventKind::SendEntry {
                intent_kind: "one original body".into(),
            },
        ));
        let active = recorder.audit_log_path().unwrap();
        drop(recorder);
        let state = app
            .account_dir("alice")
            .join("audit-otlp-delivery-v5/local-delivery.json");
        let runtime = app.runtime();
        Self {
            _temp: temp,
            app,
            runtime,
            active,
            state,
        }
    }

    fn original_rows(&self) -> Vec<String> {
        std::fs::read_to_string(&self.active)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect()
    }

    fn configure_sender(&self, endpoint: String, token: &str) {
        self.runtime
            .set_audit_otlp_sender(Some(
                AuditOtlpSender::for_loopback_dev(DEST, endpoint, token).unwrap(),
            ))
            .unwrap();
    }

    fn hold_attempt(
        &self,
        account: &'static str,
        status: u16,
    ) -> impl Future<Output = (HeldAttempt, Vec<u8>)> {
        crate::client::boxed(move || async move {
            let (endpoint, observed, release, server) = held_receiver(status).await;
            let sender = test_sender(endpoint);
            let runtime = self.runtime.clone();
            let mut task = tokio::spawn(async move {
                runtime
                    .send_audit_otlp_once(account, &sender)
                    .await
                    .unwrap()
            });
            let wire = request_or_completed(observed, &mut task).await;
            (
                HeldAttempt {
                    release,
                    task,
                    server,
                },
                wire,
            )
        })
    }

    fn cursor(&self) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(&self.state).unwrap()).unwrap()
    }
}

struct HeldAttempt {
    release: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<AuditOtlpAttemptOutcome>,
    server: tokio::task::JoinHandle<()>,
}

impl HeldAttempt {
    async fn assert_completed(self, local: Option<DeliveryStep>) {
        self.release.send(()).unwrap();
        assert_eq!(
            self.task.await.unwrap(),
            AuditOtlpAttemptOutcome::Sent {
                receiver: AuditOtlpSendResult::Complete,
                local,
            }
        );
        self.server.await.unwrap();
    }
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let header_end = loop {
        let mut chunk = [0; 4096];
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            break end + 4;
        }
    };
    let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
    let length: usize = headers
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .and_then(|value| value.trim().parse().ok())
        })
        .unwrap();
    while bytes.len() - header_end < length {
        let mut chunk = [0; 4096];
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
    }
    bytes[header_end..].to_vec()
}

async fn held_receiver(
    status: u16,
) -> (
    String,
    oneshot::Receiver<Vec<u8>>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1/logs", listener.local_addr().unwrap());
    let (observed, request) = oneshot::channel();
    let (release, proceed) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let body = read_request(&mut stream).await;
        observed.send(body).unwrap();
        let _ = proceed.await;
        let reply = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let _ = stream.write_all(reply.as_bytes()).await;
    });
    (endpoint, request, release, task)
}

fn test_sender(endpoint: String) -> Arc<AuditOtlpSender> {
    Arc::new(AuditOtlpSender::for_loopback_dev(DEST, endpoint, "test-token").unwrap())
}

fn sent_bodies(wire: &[u8]) -> Vec<String> {
    let value: serde_json::Value = serde_json::from_slice(wire).unwrap();
    value["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["body"]["stringValue"].as_str().unwrap().to_owned())
        .collect()
}

async fn request_or_completed<T: std::fmt::Debug>(
    observed: oneshot::Receiver<Vec<u8>>,
    task: &mut tokio::task::JoinHandle<T>,
) -> Vec<u8> {
    tokio::select! {
        wire = observed => wire.unwrap(),
        result = task => panic!("attempt ended before HTTP: {result:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_recorder_exact_bodies_success_and_conflict_retry() {
    let f = Fixture::new();
    assert!(
        f.active
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with("-v5.jsonl")
    );
    let original = f.original_rows();
    assert!(original.iter().all(|line| {
        serde_json::from_str::<serde_json::Value>(line).unwrap()["schema_version"]
            == "marmot-forensics-audit/v5"
    }));
    let (attempt, wire) = f.hold_attempt("alice", 200).await;
    assert_eq!(sent_bodies(&wire), original);
    attempt.assert_completed(Some(DeliveryStep::Accepted)).await;
    assert!(f.cursor()["journals"][0]["acknowledged"].as_u64().unwrap() > 0);

    // A fresh row gives the same real recorder a second prepared range.
    let recorder = f.app.build_audit_recorder("alice", true);
    recorder.record(AuditRecord::new(
        None,
        AuditEventKind::SendEntry {
            intent_kind: "second".into(),
        },
    ));
    drop(recorder);
    let before = f.cursor()["journals"][0]["acknowledged"].clone();
    let (
        HeldAttempt {
            task,
            release,
            server,
        },
        _,
    ) = f.hold_attempt("alice", 409).await;
    release.send(()).unwrap();
    assert_eq!(
        task.await.unwrap(),
        AuditOtlpAttemptOutcome::Sent {
            receiver: AuditOtlpSendResult::Retryable { http_status: 409 },
            local: Some(DeliveryStep::Retryable),
        }
    );
    server.await.unwrap();
    // A 409 may have stored part of the batch: the range stays prepared for
    // a deduplicated resend instead of blocking the journal.
    assert_eq!(f.cursor()["journals"][0]["acknowledged"], before);
    assert!(f.cursor()["journals"][0]["blocked"].is_null());
    assert!(f.cursor()["journals"][0]["prepared"].is_object());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_manual_tracker_delivers_real_v5_rows() {
    let f = Fixture::new();
    let original = f.original_rows();
    let (endpoint, observed, release, server) = held_receiver(200).await;
    f.configure_sender(endpoint, "test-token");
    let runtime = f.runtime.clone();
    let mut task =
        tokio::spawn(async move { runtime.post_audit_log_tracker_update().await.unwrap() });
    let wire = request_or_completed(observed, &mut task).await;
    assert_eq!(sent_bodies(&wire), original);
    release.send(()).unwrap();
    let result = task.await.unwrap();
    let v5 = result.v5.expect("configured v5 delivery result");
    assert_eq!(v5.accepted_batches, 1);
    assert_eq!(v5.pending_accounts, 0);
    assert_eq!(v5.blocked_accounts, 0);
    server.await.unwrap();
    assert!(f.cursor()["journals"][0]["acknowledged"].as_u64().unwrap() > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_activity_trigger_delivers_v5_rows() {
    let f = Fixture::new();
    let (endpoint, observed, release, server) = held_receiver(200).await;
    f.configure_sender(endpoint, "test-token");
    f.runtime
        .set_audit_log_batch_window_for_test(std::time::Duration::ZERO);
    f.runtime
        .schedule_audit_log_tracker_update_for_test("audit_v5_test_activity");
    let wire = tokio::time::timeout(std::time::Duration::from_secs(10), observed)
        .await
        .unwrap()
        .unwrap();
    assert!(!sent_bodies(&wire).is_empty());
    release.send(()).unwrap();
    server.await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if f.state.exists()
                && f.cursor()["journals"][0]["acknowledged"]
                    .as_u64()
                    .is_some_and(|value| value > 0)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    f.runtime.shutdown_and_close().await.unwrap();
}

/// The audit rows of a new group picture are delivered soon after the change,
/// like those of every other group change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_image_change_delivers_v5_rows() {
    let f = Fixture::new();
    let (endpoint, observed, release, server) = held_receiver(200).await;
    f.configure_sender(endpoint, "test-token");
    f.runtime
        .set_audit_log_batch_window_for_test(std::time::Duration::ZERO);
    let (commands, mut received) = crate::runtime::test_worker_channel(1);
    let (shutdown, _stopped) = oneshot::channel();
    let worker = tokio::spawn(async move {
        while let Some(command) = received.recv().await {
            match command {
                AccountWorkerCommand::Group(command) => {
                    let GroupCommand::UpdateGroupImage { respond, .. } = *command else {
                        panic!("expected the image change");
                    };
                    let _ = respond.send(Ok(crate::SendSummary {
                        published: 1,
                        message_ids: Vec::new(),
                        accept_disposition: Default::default(),
                        maintenance_disposition: Default::default(),
                    }));
                }
                AccountWorkerCommand::Lifecycle(command) => {
                    let LifecycleCommand::CatchUp { respond } = *command else {
                        panic!("expected the catch-up after it");
                    };
                    let _ = respond.send(AccountCatchUpOutcome {
                        start_seq: 1,
                        result: Ok(()),
                    });
                }
                _ => panic!("expected only the image change and its catch-up"),
            }
        }
    });
    let account = f.app.account_home().account("alice").unwrap();
    f.runtime.accounts().workers.lock().await.insert(
        account.account_id_hex,
        ManagedAccountWorker {
            ready: true,
            media_admission: Arc::new(tokio::sync::Semaphore::new(1)),
            handle: worker,
            commands,
            shutdown,
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
            media_audit: crate::media::audit::MediaAuditSink::disabled(),
        },
    );

    f.runtime
        .update_group_image(
            "alice",
            &GroupId::new([1; 16]),
            vec![0; 4],
            "image/png".into(),
        )
        .await
        .unwrap();

    let wire = tokio::time::timeout(std::time::Duration::from_secs(10), observed)
        .await
        .expect("the change asks for an upload")
        .unwrap();
    assert!(!sent_bodies(&wire).is_empty());
    release.send(()).unwrap();
    server.await.unwrap();
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconfiguring_a_configured_tracker_fences_an_old_ack() {
    let f = Fixture::new();
    let (endpoint, observed, release, server) = held_receiver(200).await;
    f.configure_sender(endpoint, "test-token");
    let runtime = f.runtime.clone();
    let mut pass =
        tokio::spawn(async move { runtime.post_audit_log_tracker_update().await.unwrap() });
    request_or_completed(observed, &mut pass).await;
    let prepared = f.cursor();
    f.runtime.set_audit_otlp_sender(None).unwrap();
    release.send(()).unwrap();
    let result = pass.await.unwrap();
    assert_eq!(result.v5.unwrap().pending_accounts, 1);
    server.await.unwrap();
    assert_eq!(f.cursor(), prepared);

    let (endpoint, observed, release, server) = held_receiver(200).await;
    f.configure_sender(endpoint, "replacement-token");
    let runtime = f.runtime.clone();
    let mut pass =
        tokio::spawn(async move { runtime.post_audit_log_tracker_update().await.unwrap() });
    request_or_completed(observed, &mut pass).await;
    release.send(()).unwrap();
    assert_eq!(pass.await.unwrap().v5.unwrap().accepted_batches, 1);
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disable_reenable_cannot_finish_old_http_and_replays_exact_range() {
    let f = Fixture::new();
    let (attempt, first) = f.hold_attempt("alice", 200).await;
    let prepared = f.cursor();
    let overlapping_sender = test_sender("http://127.0.0.1:1/v1/logs".into());
    assert_eq!(
        f.runtime
            .send_audit_otlp_once("alice", &overlapping_sender)
            .await
            .unwrap(),
        AuditOtlpAttemptOutcome::Busy
    );
    f.runtime
        .set_audit_log_settings(AuditLogSettings { enabled: false })
        .await
        .unwrap();
    f.runtime
        .set_audit_log_settings(AuditLogSettings { enabled: true })
        .await
        .unwrap();
    attempt.assert_completed(None).await;
    assert_eq!(f.cursor(), prepared);

    let (replay, wire) = f.hold_attempt("alice", 200).await;
    assert_eq!(sent_bodies(&wire), sent_bodies(&first));
    replay.assert_completed(Some(DeliveryStep::Accepted)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_caller_replays_prepared_range_without_acknowledging_it() {
    let f = Fixture::new();
    let (
        HeldAttempt {
            task,
            release,
            server,
        },
        first,
    ) = f.hold_attempt("alice", 200).await;
    let prepared = f.cursor();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(f.cursor(), prepared);

    let (
        HeldAttempt {
            task: replay,
            release: replay_release,
            server: replay_server,
        },
        wire,
    ) = f.hold_attempt("alice", 200).await;
    assert_eq!(sent_bodies(&wire), sent_bodies(&first));
    replay_release.send(()).unwrap();
    assert_eq!(
        replay.await.unwrap(),
        AuditOtlpAttemptOutcome::Sent {
            receiver: AuditOtlpSendResult::Complete,
            local: Some(DeliveryStep::Accepted),
        }
    );
    release.send(()).unwrap();
    server.await.unwrap();
    replay_server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retryable_response_retains_the_prepared_range() {
    let f = Fixture::new();
    let (
        HeldAttempt {
            task,
            release,
            server,
        },
        first,
    ) = f.hold_attempt("alice", 503).await;
    let prepared = f.cursor();
    release.send(()).unwrap();
    assert_eq!(
        task.await.unwrap(),
        AuditOtlpAttemptOutcome::Sent {
            receiver: AuditOtlpSendResult::Retryable { http_status: 503 },
            local: Some(DeliveryStep::Retryable),
        }
    );
    server.await.unwrap();
    assert_eq!(f.cursor(), prepared);

    let (replay, wire) = f.hold_attempt("alice", 200).await;
    assert_eq!(sent_bodies(&wire), sent_bodies(&first));
    replay.assert_completed(Some(DeliveryStep::Accepted)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn different_destination_cancels_old_result_and_does_not_retarget_cursor() {
    let f = Fixture::new();
    let (attempt, _) = f.hold_attempt("alice", 200).await;
    let prepared = f.cursor();
    let changed = AuditOtlpSender::for_loopback_dev(
        "another-profile",
        "http://127.0.0.1:1/v1/logs",
        "test-token",
    )
    .unwrap();
    assert_eq!(
        f.runtime
            .send_audit_otlp_once("alice", &changed)
            .await
            .unwrap(),
        AuditOtlpAttemptOutcome::Busy
    );
    attempt.assert_completed(None).await;
    assert_eq!(f.cursor(), prepared);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_delete_direct_delete_and_account_removal_cancel_late_success() {
    for action in ["runtime_delete", "direct_delete", "remove_account"] {
        let f = Fixture::new();
        let (attempt, _) = f.hold_attempt("alice", 200).await;
        let prepared = f.cursor();
        match action {
            "remove_account" => f.runtime.accounts().remove_account("alice").await.unwrap(),
            "direct_delete" => f.app.remove_audit_log_file(&f.active).unwrap(),
            _ => {
                f.runtime
                    .delete_audit_log_file(&f.active.to_string_lossy())
                    .await
                    .unwrap();
            }
        }
        attempt.assert_completed(None).await;
        if action != "remove_account" {
            assert_eq!(f.cursor(), prepared);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_one_account_file_does_not_cancel_another_account() {
    let f = Fixture::new();
    f.app.account_home().create_account("bob").unwrap();
    let recorder = f.app.build_audit_recorder("bob", true);
    recorder.record(AuditRecord::new(
        None,
        AuditEventKind::SendEntry {
            intent_kind: "bob's body".into(),
        },
    ));
    drop(recorder);

    let (attempt, _) = f.hold_attempt("bob", 200).await;
    f.app.remove_audit_log_file(&f.active).unwrap();
    attempt.assert_completed(Some(DeliveryStep::Accepted)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_worker_delete_still_fences_after_its_caller_is_cancelled() {
    let f = Fixture::new();
    let held_worker = Arc::new(tokio::sync::Barrier::new(2));
    f.runtime
        .shared_services()
        .set_next_startup_sync_barrier(held_worker.clone());
    f.runtime.start().await.unwrap();
    held_worker.wait().await;

    let (queued, queued_signal) = oneshot::channel();
    f.app
        .inner
        .audit_export_lifecycle
        .signal_next_delete_queued_for_test(queued);
    let runtime = f.runtime.clone();
    let path = f.active.to_string_lossy().into_owned();
    let delete = tokio::spawn(async move { runtime.delete_audit_log_file(&path).await });
    queued_signal.await.unwrap();
    delete.abort();
    assert!(delete.await.unwrap_err().is_cancelled());

    let (attempt, _) = f.hold_attempt("alice", 200).await;
    let prepared = f.cursor();

    // The queued command must finish before the sentinel Drain in worker FIFO.
    let commands = f.runtime.accounts().worker_commands("alice").await.unwrap();
    let (respond, drained) = oneshot::channel();
    commands
        .send(super::super::LifecycleCommand::Drain { respond }.into())
        .await
        .unwrap();
    held_worker.wait().await;
    tokio::time::timeout(std::time::Duration::from_secs(10), drained)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !std::fs::read_to_string(&f.active)
            .unwrap()
            .contains("one original body")
    );

    attempt.assert_completed(None).await;
    assert_eq!(f.cursor(), prepared);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_close_releases_root_before_stalled_http_and_late_success_cannot_finish() {
    let f = Fixture::new();
    let (attempt, _) = f.hold_attempt("alice", 200).await;
    let prepared = f.cursor();
    // A completed shutdown while the receiver is blocked proves that no
    // storage_lifecycle guard or file handle crosses sender.send.
    f.runtime.shutdown_and_close().await.unwrap();
    assert!(f.app.storage_is_closed());
    let replacement = MarmotApp::try_with_relays_and_account_home_and_config(
        f._temp.path(),
        vec![],
        AccountHome::open(f._temp.path()),
        Default::default(),
    )
    .unwrap();
    attempt.assert_completed(None).await;
    assert_eq!(f.cursor(), prepared);
    replacement.close_storage().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_app_close_rejects_a_late_response() {
    let f = Fixture::new();
    let (attempt, _) = f.hold_attempt("alice", 200).await;
    let prepared = f.cursor();
    f.app.close_storage().unwrap();
    attempt.assert_completed(None).await;
    assert_eq!(f.cursor(), prepared);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_attempt_requires_the_exclusive_root_lease() {
    let temp = tempfile::tempdir().unwrap();
    AccountHome::open(temp.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(temp.path(), "wss://relay.example");
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let sender = test_sender("http://127.0.0.1:1/v1/logs".into());
    let result = app.runtime().send_audit_otlp_once("alice", &sender).await;
    assert!(
        matches!(result, Err(AppError::AuditLogUpload(message)) if message == "audit export requires exclusive root ownership")
    );
}

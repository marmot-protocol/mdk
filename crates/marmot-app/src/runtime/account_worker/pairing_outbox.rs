//! Detached single-flight `kind:1059` device-pairing outbox publish runner
//! (mdk#5229).
//!
//! Runs at most one prepared pairing publish beside the account worker so a
//! cold anonymous publish pool, slow relay, or external signer never stalls
//! `Cancel`, snapshot reads, or other account commands. Holds only T1/T2
//! handles (`PreparedPairingOutboxPublish`), aborts immediately when the
//! in-flight session is cancelled or superseded, and cancels and joins cleanly
//! on client replacement (L1) and worker exit (L2).

use tokio::task::JoinHandle;
use tokio::time::{Instant as TokioInstant, sleep_until};

use crate::client::device_pairing::PairingOutboxPublishOutcome;
use crate::{AppClient, AppError};

pub(super) struct EndedPairingOutboxPublish {
    seq: u64,
    outcome: PairingOutboxPublishOutcome,
}

struct RunningPublish {
    seq: u64,
    is_cancel: bool,
    handle: JoinHandle<(u64, PairingOutboxPublishOutcome)>,
}

#[derive(Default)]
pub(super) struct PairingOutboxRuns {
    /// Tracks every detached pairing outbox publish under the account worker's
    /// task scope so forced shutdown cancels and drains them before cache
    /// eviction (mdk#3801).
    tasks: super::WorkerTaskScope,
    running: Option<RunningPublish>,
    /// Aborted tasks from cancelled sessions, reaped opportunistically and
    /// joined before the worker exits (L2).
    retired: Vec<JoinHandle<(u64, PairingOutboxPublishOutcome)>>,
}

impl PairingOutboxRuns {
    pub(super) fn with_tasks(tasks: super::WorkerTaskScope) -> Self {
        Self {
            tasks,
            running: None,
            retired: Vec::new(),
        }
    }

    /// Reconcile the running task with `client`: abort any running publish
    /// whose sequence was cancelled/purged, reap finished retired tasks, and
    /// spawn any newly prepared publish (single-flight). Never spawns once
    /// `client.device_unlinked()` or `client.signing_out()` is set (D67).
    pub(super) fn adopt(&mut self, client: &mut AppClient) {
        self.retired.retain(|handle| !handle.is_finished());
        if client.device_unlinked() || client.signing_out() {
            client.clear_pending_pairing_outbox_publish();
            if let Some(running) = self.running.take() {
                running.handle.abort();
                self.retired.push(running.handle);
            }
            return;
        }
        client.reconcile_pairing_cancel_shutdown_hold();
        let expected_seq = client.in_flight_pairing_outbox_seq();
        if self
            .running
            .as_ref()
            .is_some_and(|running| expected_seq != Some(running.seq))
            && let Some(running) = self.running.take()
        {
            running.handle.abort();
            self.retired.push(running.handle);
        }
        if let Some(prepared) = client.take_pending_pairing_outbox_publish() {
            if let Some(running) = self.running.take() {
                running.handle.abort();
                self.retired.push(running.handle);
            }
            let seq = prepared.seq();
            let is_cancel = prepared.is_cancel();
            let cancel = self.tasks.token();
            let handle = self.tasks.spawn(async move {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => (
                        seq,
                        PairingOutboxPublishOutcome::Failed(AppError::Publish(
                            "pairing outbox publish cancelled by worker teardown".into(),
                        )),
                    ),
                    outcome = prepared.run() => outcome,
                }
            });
            self.running = Some(RunningPublish {
                seq,
                is_cancel,
                handle,
            });
        }
    }

    /// Stage and spawn the next ready `PairingCancel` in the background
    /// without waiting for it, so graceful shutdown can settle Welcome waves,
    /// fanout tails, and `PairingCancel` completions concurrently under the
    /// shared shutdown deadline. Never spawns once `client.device_unlinked()`
    /// or `client.signing_out()` is set (D67).
    pub(super) fn start_cancel_if_staged(&mut self, client: &mut AppClient) {
        if client.device_unlinked() || client.signing_out() {
            self.adopt(client);
            return;
        }
        client.prepare_next_pairing_cancel_for_shutdown();
        self.adopt(client);
    }

    pub(super) fn is_cancel_running(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|running| running.is_cancel)
    }

    /// On shutdown, account stop, or client replacement, let queued or
    /// in-flight `PairingCancel` publishes finish within `deadline` so peers
    /// do not stay stuck until TTL when teardown arrives right after
    /// `cancel_device_link()`. Never waits on non-cancel publishes and skips
    /// immediately if the device is unlinked or signing out.
    pub(super) async fn drain_cancels_until(
        &mut self,
        client: &mut AppClient,
        deadline: TokioInstant,
    ) {
        if client.device_unlinked() || client.signing_out() {
            return;
        }
        loop {
            self.start_cancel_if_staged(client);
            if self
                .running
                .as_ref()
                .is_none_or(|running| !running.is_cancel)
            {
                break;
            }
            let ended = tokio::select! {
                biased;
                () = sleep_until(deadline) => break,
                ended = self.next() => ended,
            };
            let Some(ended) = ended else { break };
            self.settle(client, ended, false);
        }
    }

    pub(super) fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Cancel-safe wait for the in-flight publish to finish.
    pub(super) async fn next(&mut self) -> Option<EndedPairingOutboxPublish> {
        let running = self.running.as_mut()?;
        let outcome = (&mut running.handle).await;
        let running = self.running.take()?;
        match outcome {
            Ok((seq, outcome)) => Some(EndedPairingOutboxPublish { seq, outcome }),
            Err(_) => Some(EndedPairingOutboxPublish {
                seq: running.seq,
                outcome: PairingOutboxPublishOutcome::Failed(AppError::Publish(
                    "pairing outbox publish task did not complete".into(),
                )),
            }),
        }
    }

    /// Settle a finished off-worker publish on `client`.
    pub(super) fn settle(
        &mut self,
        client: &mut AppClient,
        ended: EndedPairingOutboxPublish,
        allow_next_publish: bool,
    ) {
        client.settle_pairing_outbox_publish(ended.seq, ended.outcome, allow_next_publish);
    }

    /// Cancel and join any in-flight and retired publish tasks (L1 client
    /// replacement, L2 exit).
    pub(super) async fn cancel_and_join(&mut self) {
        if let Some(running) = self.running.take() {
            running.handle.abort();
            let _ = running.handle.await;
        }
        for handle in self.retired.drain(..) {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for PairingOutboxRuns {
    fn drop(&mut self) {
        if let Some(running) = self.running.take() {
            running.handle.abort();
        }
        for handle in self.retired.drain(..) {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::DeviceLinkOp;
    use crate::runtime::account_worker::WorkerTaskScope;

    async fn pairing_test_client() -> (
        tempfile::TempDir,
        Arc<crate::tests::ScriptedPushRelayClient>,
        AppClient,
    ) {
        crate::client::boxed(|| async {
            let dir = tempfile::tempdir().unwrap();
            let home = crate::AccountHome::open(dir.path());
            home.create_account("alice").unwrap();
            let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
            let app = crate::MarmotApp::with_relay_and_config(
                dir.path(),
                "wss://relay.example",
                crate::MarmotAppConfig::white_noise().with_device_groups(true),
            )
            .with_test_relay_client(relay.clone());
            let mut client = app.client("alice").await.unwrap();
            client.run_due_maintenance().await.unwrap();
            client.detach_pairing_outbox();
            (dir, relay, client)
        })
        .await
    }

    fn count_1059(events: &[transport_nostr_peeler::NostrTransportEvent]) -> usize {
        events
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    }

    /// Bug 4: detached pairing outbox publishes must spawn through
    /// `WorkerTaskScope` so forced-shutdown `scope.end().await` cancels and
    /// drains them even if `PairingOutboxRuns` is dropped without joining.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pairing_outbox_tasks_are_tracked_by_worker_task_scope_and_drained_on_end() {
        let (_dir, relay, mut client) = pairing_test_client().await;
        let (entered, _release) = relay.hold_next_publish_of_kind(1059);

        client
            .device_link_live(DeviceLinkOp::Start, None)
            .await
            .unwrap();
        let scope = WorkerTaskScope::new();
        let mut runs = PairingOutboxRuns::with_tasks(scope.clone());
        runs.adopt(&mut client);
        assert!(runs.is_running());
        assert_eq!(
            scope.in_flight_count(),
            1,
            "spawned pairing outbox publish must be tracked by WorkerTaskScope"
        );

        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("detached pairing publish reached held relay");

        // Drop `runs` without calling `cancel_and_join()` (forced worker abort).
        drop(runs);
        tokio::time::timeout(Duration::from_secs(5), scope.end())
            .await
            .expect("WorkerTaskScope::end must cancel and drain detached pairing publish");
        assert_eq!(scope.in_flight_count(), 0);
    }

    /// Bug 5: `adopt` must never spawn a prepared pairing outbox publish once
    /// `client.device_unlinked()` is set, and must clear any pending publish.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn adopt_refuses_to_spawn_and_clears_pending_publish_when_device_unlinked() {
        let (_dir, relay, mut client) = pairing_test_client().await;
        let before_attempted = count_1059(&relay.attempted_events());

        client
            .device_link_live(DeviceLinkOp::Start, None)
            .await
            .unwrap();
        assert!(
            client.in_flight_pairing_outbox_seq().is_some(),
            "Start stages a prepared pairing publish before adopt"
        );
        client.device_unlinked = true;

        let scope = WorkerTaskScope::new();
        let mut runs = PairingOutboxRuns::with_tasks(scope.clone());
        runs.adopt(&mut client);
        tokio::task::yield_now().await;

        assert!(!runs.is_running());
        assert_eq!(scope.in_flight_count(), 0);
        assert!(client.in_flight_pairing_outbox_seq().is_none());
        assert!(client.take_pending_pairing_outbox_publish().is_none());
        assert_eq!(
            count_1059(&relay.attempted_events()),
            before_attempted,
            "unlinked client must attempt zero kind:1059 publishes"
        );
    }

    /// Bug 2: `drain_cancels_until` drains `PairingCancel` within the shutdown
    /// deadline, aborts cleanly at the deadline, never waits on non-cancel
    /// publishes, and skips immediately when `device_unlinked` is set.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn drain_cancels_until_drains_cancel_skips_non_cancel_and_skips_unlinked() {
        // (a) Non-cancel PairingRequest is NOT drained on shutdown.
        {
            let (_dir, relay, mut client) = pairing_test_client().await;
            let (entered, _release) = relay.hold_next_publish_of_kind(1059);
            client
                .device_link_live(DeviceLinkOp::Start, None)
                .await
                .unwrap();
            let scope = WorkerTaskScope::new();
            let mut runs = PairingOutboxRuns::with_tasks(scope.clone());
            runs.adopt(&mut client);
            entered.notified().await;

            let started = TokioInstant::now();
            runs.drain_cancels_until(&mut client, started + Duration::from_secs(60))
                .await;
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "shutdown must not wait for a non-cancel PairingRequest"
            );
            runs.cancel_and_join().await;
            scope.end().await;
        }

        // (b) Staged PairingCancel drains before deadline and lands on relay.
        {
            let (_dir, relay, mut client) = pairing_test_client().await;
            client
                .device_link_live(DeviceLinkOp::Start, None)
                .await
                .unwrap();
            let scope = WorkerTaskScope::new();
            let mut runs = PairingOutboxRuns::with_tasks(scope.clone());
            runs.adopt(&mut client);
            let ended = runs.next().await.expect("initial Request finishes");
            runs.settle(&mut client, ended, true);

            let before_published = count_1059(&relay.published_events.lock().unwrap());
            let (entered, release) = relay.hold_next_publish_of_kind(1059);
            client
                .device_link_live(DeviceLinkOp::Cancel, None)
                .await
                .unwrap();

            // `Cancel` is still staged in `pending_outbox_publish` (not yet adopted).
            {
                let drain = runs
                    .drain_cancels_until(&mut client, TokioInstant::now() + Duration::from_secs(2));
                tokio::pin!(drain);
                tokio::select! {
                    () = &mut drain => panic!("drain must wait for held PairingCancel"),
                    () = entered.notified() => {}
                }
                release.notify_one();
                drain.await;
            }
            assert_eq!(
                count_1059(&relay.published_events.lock().unwrap()),
                before_published + 1,
                "PairingCancel must finish publishing during shutdown drain"
            );
            runs.cancel_and_join().await;
            scope.end().await;
        }

        // (c) Hung PairingCancel stops waiting at deadline, and unlinked skips immediately.
        {
            let (_dir, relay, mut client) = pairing_test_client().await;
            client
                .device_link_live(DeviceLinkOp::Start, None)
                .await
                .unwrap();
            let scope = WorkerTaskScope::new();
            let mut runs = PairingOutboxRuns::with_tasks(scope.clone());
            runs.adopt(&mut client);
            let ended = runs.next().await.expect("initial Request finishes");
            runs.settle(&mut client, ended, true);

            let (_entered, _release) = relay.hold_next_publish_of_kind(1059);
            client
                .device_link_live(DeviceLinkOp::Cancel, None)
                .await
                .unwrap();
            let started = TokioInstant::now();
            runs.drain_cancels_until(&mut client, started + Duration::from_secs(2))
                .await;
            assert_eq!(
                started.elapsed(),
                Duration::from_secs(2),
                "hung PairingCancel must stop draining at the shutdown deadline"
            );
            runs.cancel_and_join().await;
            client.clear_pending_pairing_outbox_publish();
            scope.end().await;
        }

        // (d) Unlinked client skips draining immediately without spawning Cancel.
        {
            let (_dir, relay, mut client) = pairing_test_client().await;
            client
                .device_link_live(DeviceLinkOp::Start, None)
                .await
                .unwrap();
            let scope = WorkerTaskScope::new();
            let mut runs = PairingOutboxRuns::with_tasks(scope.clone());
            runs.adopt(&mut client);
            let ended = runs.next().await.expect("initial Request finishes");
            runs.settle(&mut client, ended, true);

            let before_attempted = count_1059(&relay.attempted_events());
            client
                .device_link_live(DeviceLinkOp::Cancel, None)
                .await
                .unwrap();
            client.device_unlinked = true;

            runs.drain_cancels_until(&mut client, TokioInstant::now() + Duration::from_secs(60))
                .await;
            assert!(!runs.is_running());
            assert_eq!(scope.in_flight_count(), 0);
            assert_eq!(count_1059(&relay.attempted_events()), before_attempted);
            runs.cancel_and_join().await;
            client.clear_pending_pairing_outbox_publish();
            scope.end().await;
        }
    }

    /// Regression (mdk#5229 / L3): a hung `PairingCancel` during
    /// `WorkerStop::Shutdown` must run concurrently in the background without
    /// starving Welcome settlement — a Welcome wave completing before the
    /// shutdown deadline must still settle cleanly while the hung
    /// `PairingCancel` stops at the deadline.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn shutdown_settles_welcome_wave_without_starving_behind_hung_pairing_cancel() {
        let (_dir, relay, mut client) = pairing_test_client().await;
        let account_id_hex = hex::encode(client.adapter.account_id().as_slice());

        // Publish an initial PairingRequest so Cancel stages a PairingCancel.
        client
            .device_link_live(DeviceLinkOp::Start, None)
            .await
            .unwrap();
        let scope = WorkerTaskScope::new();
        let mut pairing_outbox_runs = PairingOutboxRuns::with_tasks(scope.clone());
        pairing_outbox_runs.adopt(&mut client);
        let ended = pairing_outbox_runs
            .next()
            .await
            .expect("initial Request finishes");
        pairing_outbox_runs.settle(&mut client, ended, true);

        // Hold the next kind:1059 publish indefinitely, then stage PairingCancel.
        let (cancel_entered, _cancel_release) = relay.hold_next_publish_of_kind(1059);
        client
            .device_link_live(DeviceLinkOp::Cancel, None)
            .await
            .unwrap();

        // Start an in-flight Welcome wave that completes well within the 2 s
        // shutdown grace window, and register a Drain waiter to verify
        // `settle_shutdown_until` (not `cancel_and_join(..., false)`) settles
        // it.
        let shared = super::super::RuntimeSharedServices::default();
        let mut welcome_runs = super::super::welcome_runs::WelcomeRuns::default();
        client
            .started_welcome_waves
            .push(crate::client::welcome_waves::StartedWelcomeWave {
                run: crate::client::welcome_waves::WelcomeWaveRun(tokio::spawn(async {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    crate::client::welcome_waves::WelcomeWaveResults {
                        completed: Vec::new(),
                        remaining: None,
                    }
                })),
                message_ids: Vec::new(),
                tail: crate::client::welcome_waves::WelcomeWaveTail::Released,
            });
        welcome_runs.adopt(&mut client);
        let (drain_tx, mut drain_rx) = tokio::sync::oneshot::channel();
        welcome_runs.drain(drain_tx, &client, &shared);
        assert!(
            drain_rx.try_recv().is_err(),
            "drain waiter must remain pending until the Welcome wave settles"
        );

        let (events, _) = super::super::RuntimeEventSender::channel(4);
        let mut push_trigger_runs = super::super::push_triggers::PushTriggerRuns::default();
        let mut fanout_tail_runs = super::super::fanout_tails::FanoutTailRuns::default();
        let mut recovery_runner = None;

        let started = TokioInstant::now();
        let deadline = started + crate::WELCOME_WAVE_SHUTDOWN_WAIT;
        {
            let stop = super::super::stop_worker(
                super::super::WorkerStop::Shutdown {
                    deadline: Some(deadline),
                    shared: &shared,
                },
                &mut client,
                super::super::WorkerEvents::new(&events, &account_id_hex, "alice"),
                &mut push_trigger_runs,
                &mut welcome_runs,
                &mut fanout_tail_runs,
                &mut pairing_outbox_runs,
                &mut recovery_runner,
            );
            tokio::pin!(stop);
            tokio::select! {
                () = &mut stop => panic!("stop_worker must wait until deadline for hung PairingCancel"),
                () = cancel_entered.notified() => {}
            }
            stop.await;
        }

        assert_eq!(
            drain_rx.try_recv(),
            Ok(()),
            "Welcome wave completing within deadline must settle cleanly (L3) despite hung PairingCancel"
        );
        assert_eq!(
            started.elapsed(),
            crate::WELCOME_WAVE_SHUTDOWN_WAIT,
            "hung PairingCancel must stop waiting at the shutdown deadline"
        );
        assert!(!pairing_outbox_runs.is_running());
        assert!(!welcome_runs.is_running());
        scope.end().await;
    }

    /// Regression (mdk#5229 / L3): during `WorkerStop::Shutdown`, multiple
    /// queued `PairingCancel` entries must settle concurrently alongside a
    /// held Welcome wave under the shared shutdown deadline — the second ready
    /// cancellation must start as soon as the first finishes instead of
    /// waiting behind the held Welcome until the deadline expires.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_settles_multiple_pairing_cancels_concurrently_with_held_welcome() {
        let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
        let dir_main = tempfile::tempdir().unwrap();
        let dir_dev1 = tempfile::tempdir().unwrap();
        let dir_dev2 = tempfile::tempdir().unwrap();

        let home_main = crate::AccountHome::open(dir_main.path());
        let account = home_main.create_account("alice").unwrap();
        let account_id_hex = account.account_id_hex.clone();
        let secret = home_main
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        crate::AccountHome::open(dir_dev1.path())
            .import_account("alice", &secret)
            .unwrap();
        crate::AccountHome::open(dir_dev2.path())
            .import_account("alice", &secret)
            .unwrap();

        let open_device = |dir: &std::path::Path| {
            let app = crate::MarmotApp::with_relay_and_config(
                dir,
                "wss://relay.example",
                crate::MarmotAppConfig::white_noise().with_device_groups(true),
            )
            .with_test_relay_client(relay.clone());
            async move {
                let mut client = app.client("alice").await.unwrap();
                client.run_due_maintenance().await.unwrap();
                client
            }
        };

        let mut client = open_device(dir_main.path()).await;
        let mut dev1 = open_device(dir_dev1.path()).await;
        let mut dev2 = open_device(dir_dev2.path()).await;
        client.detach_pairing_outbox();

        // Publish two independent PairingRequests from two new devices so the
        // existing device answers both prompts.
        let before_requests = relay.published_events.lock().unwrap().len();
        dev1.device_link_live(DeviceLinkOp::Start, None)
            .await
            .unwrap();
        dev2.device_link_live(DeviceLinkOp::Start, None)
            .await
            .unwrap();
        let request_events: Vec<_> = relay.published_events.lock().unwrap()[before_requests..]
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .cloned()
            .collect();
        assert_eq!(request_events.len(), 2);

        let account_id = cgka_traits::MemberId::new(hex::decode(&account_id_hex).unwrap());
        let before_cancels = count_1059(&relay.published_events.lock().unwrap());
        // Ingest, answer, and decline each request in turn while the detached
        // outbox has not adopted yet: request #1 stages PairingCancel #1, and
        // once prompt #1 is declined, request #2 is answered (no longer
        // competing) and declined to queue PairingCancel #2 behind it.
        for event in &request_events {
            client
                .ingest_received_delivery(cgka_traits::TransportDelivery {
                    account_id: account_id.clone(),
                    group_id_hint: None,
                    message: event.to_transport_message().unwrap(),
                    received_at: cgka_traits::Timestamp(crate::unix_now_seconds()),
                    source: cgka_traits::TransportDeliverySource {
                        transport: cgka_traits::transport::TransportSource("nostr".into()),
                        plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                        endpoint: None,
                        subscription_id: None,
                        wire: None,
                    },
                })
                .await
                .unwrap();
            let snap = client
                .device_link_live(DeviceLinkOp::Read, None)
                .await
                .unwrap();
            assert_eq!(
                snap.prompts.len(),
                1,
                "existing device must answer each independent pairing request"
            );
            client
                .device_link_live(
                    DeviceLinkOp::Decline {
                        prompt_id: snap.prompts[0].prompt_id.clone(),
                    },
                    None,
                )
                .await
                .unwrap();
        }
        assert_eq!(
            count_1059(&relay.published_events.lock().unwrap()),
            before_cancels,
            "neither PairingCancel should have published before stop_worker adopts them"
        );

        // Attach a Welcome wave held until both queued PairingCancel messages
        // have published: if shutdown settled Welcome waves before collecting
        // PairingCancel completions, cancel #2 could never publish while the
        // Welcome wave remained held.
        let shared = super::super::RuntimeSharedServices::default();
        let mut welcome_runs = super::super::welcome_runs::WelcomeRuns::default();
        let welcome_release = Arc::new(tokio::sync::Notify::new());
        let welcome_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let welcome_wait = Arc::clone(&welcome_release);
        let welcome_done = Arc::clone(&welcome_finished);
        client
            .started_welcome_waves
            .push(crate::client::welcome_waves::StartedWelcomeWave {
                run: crate::client::welcome_waves::WelcomeWaveRun(tokio::spawn(async move {
                    welcome_wait.notified().await;
                    welcome_done.store(true, std::sync::atomic::Ordering::SeqCst);
                    crate::client::welcome_waves::WelcomeWaveResults {
                        completed: Vec::new(),
                        remaining: None,
                    }
                })),
                message_ids: Vec::new(),
                tail: crate::client::welcome_waves::WelcomeWaveTail::Released,
            });
        welcome_runs.adopt(&mut client);

        let scope = WorkerTaskScope::new();
        let mut pairing_outbox_runs = PairingOutboxRuns::with_tasks(scope.clone());
        let (events, _) = super::super::RuntimeEventSender::channel(4);
        let mut push_trigger_runs = super::super::push_triggers::PushTriggerRuns::default();
        let mut fanout_tail_runs = super::super::fanout_tails::FanoutTailRuns::default();
        let mut recovery_runner = None;

        let started = TokioInstant::now();
        let deadline = started + crate::WELCOME_WAVE_SHUTDOWN_WAIT;
        {
            let stop = super::super::stop_worker(
                super::super::WorkerStop::Shutdown {
                    deadline: Some(deadline),
                    shared: &shared,
                },
                &mut client,
                super::super::WorkerEvents::new(&events, &account_id_hex, "alice"),
                &mut push_trigger_runs,
                &mut welcome_runs,
                &mut fanout_tail_runs,
                &mut pairing_outbox_runs,
                &mut recovery_runner,
            );
            tokio::pin!(stop);
            let both_published = async {
                loop {
                    if count_1059(&relay.published_events.lock().unwrap()) >= before_cancels + 2 {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            };
            tokio::select! {
                () = &mut stop => panic!(
                    "stop_worker returned before both queued PairingCancel messages published while Welcome wave was held"
                ),
                () = both_published => {
                    assert!(
                        !welcome_finished.load(std::sync::atomic::Ordering::SeqCst),
                        "Welcome wave must still be held when both PairingCancel messages finish"
                    );
                    welcome_release.notify_one();
                }
            }
            stop.await;
        }

        assert_eq!(
            count_1059(&relay.published_events.lock().unwrap()),
            before_cancels + 2,
            "both queued PairingCancel messages must publish concurrently alongside the held Welcome wave"
        );
        assert!(!pairing_outbox_runs.is_running());
        assert!(!welcome_runs.is_running());
        scope.end().await;
    }

    /// Regression (mdk#5229): when `sign_out_and_wipe` raises `signing_out()`,
    /// `PairingOutboxRuns::adopt` purges both the in-flight slot and queued
    /// outbox entries alongside dropping `cancel_shutdown_hold`, so cancelling
    /// or dropping `sign_out_and_wipe` never leaves an unheld `PairingCancel`
    /// stranded in `outbox` to revive during a later `shutdown()`.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn adopt_purges_outbox_and_hold_on_signing_out_so_dropped_wipe_cannot_revive_cancel() {
        let (_dir, relay, mut client) = pairing_test_client().await;
        let account_id_hex = hex::encode(client.adapter.account_id().as_slice());

        client
            .device_link_live(DeviceLinkOp::Start, None)
            .await
            .unwrap();
        let scope = WorkerTaskScope::new();
        let mut runs = PairingOutboxRuns::with_tasks(scope.clone());
        runs.adopt(&mut client);
        let ended = runs.next().await.expect("initial Request finishes");
        runs.settle(&mut client, ended, true);

        let before_attempted = count_1059(&relay.attempted_events());
        client
            .device_link_live(DeviceLinkOp::Cancel, None)
            .await
            .unwrap();
        assert_eq!(client.app.inner.welcome_waves_in_flight.count(), 1);

        let wipe_guard = client.app.begin_signing_out(&account_id_hex);
        runs.adopt(&mut client);
        assert_eq!(client.app.inner.welcome_waves_in_flight.count(), 0);
        assert!(!runs.is_running());
        assert_eq!(client.in_flight_pairing_outbox_seq(), None);

        // Dropping the wipe guard leaves `signing_out() == false`, yet shutdown
        // must not revive the purged cancel against a shutting-down relay plane.
        drop(wipe_guard);
        client.prepare_next_pairing_cancel_for_shutdown();
        assert!(client.take_pending_pairing_outbox_publish().is_none());
        assert_eq!(client.app.inner.welcome_waves_in_flight.count(), 0);
        assert_eq!(count_1059(&relay.attempted_events()), before_attempted);

        runs.cancel_and_join().await;
        scope.end().await;
    }
}

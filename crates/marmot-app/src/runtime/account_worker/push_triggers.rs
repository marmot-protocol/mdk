//! The account worker's detached `kind 446` push triggers (wakes), their
//! retries and opportunistic push-server `kind 10050` relay-list lookups
//! (#4668, #4827).
//!
//! They run beside the writer under strict concurrency and queue bounds so
//! no push relay blocks sends or holds the serialized account worker lane,
//! and bursts cannot spawn unbounded tasks. Every task holds only
//! T1/T2-compliant handles (`client::push::triggers`). Worker shutdown,
//! sign-out and unlink cancel and join them all (L2); shutdown and sign-out
//! first let running and queued wakes finish attempt 1 for a short time. A
//! client replacement cancels them too (L1), but no wake is lost to it:
//! unfinished ones move to the new client.

use std::collections::VecDeque;

use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant as TokioInstant, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::AppClient;
use crate::client::push::triggers::{
    MAX_PENDING_SERVER_LOOKUPS, MAX_PENDING_TRIGGER_RETRIES, PendingWake, PreparedTriggerRetry,
    PushServerRelayLookup, TriggerFollowUp, queue_wake,
};

/// Maximum concurrent wakes per account worker, each running attempt 1.
pub(super) const MAX_IN_FLIGHT_WAKES: usize = 8;

/// Maximum concurrent `kind 446` trigger retry tasks per account worker.
pub(super) const MAX_IN_FLIGHT_TRIGGER_RETRIES: usize = 8;

/// Maximum concurrent push-server `kind 10050` lookups per account worker.
pub(super) const MAX_IN_FLIGHT_SERVER_LOOKUPS: usize = 2;

#[derive(Default)]
pub(super) struct PushTriggerRuns {
    cancel: CancellationToken,
    wakes: JoinSet<(PendingWake, Option<TriggerFollowUp>)>,
    pending_wakes: VecDeque<PendingWake>,
    /// Wakes whose attempt 1 has ended, until [`Self::settle`] tells the client.
    ended_wakes: Vec<PendingWake>,
    retries: JoinSet<()>,
    pending_retries: VecDeque<PreparedTriggerRetry>,
    lookups: JoinSet<()>,
    pending_lookups: VecDeque<PushServerRelayLookup>,
    /// The worker stops: take no retry or lookup any more.
    stopping: bool,
    /// Ends the wakes once their time after a stop is over, whatever the worker
    /// waits for then.
    wakes_end: JoinSet<()>,
    /// Cancelled task sets from replaced clients, drained opportunistically
    /// and joined when the worker exits.
    retired: Vec<JoinSet<()>>,
}

impl PushTriggerRuns {
    /// Adopt any pending wakes, server lookups and trigger retries queued by
    /// `client` since the last turn, keeping concurrency and queues strictly
    /// bounded.
    pub(super) fn adopt(&mut self, client: &mut AppClient) {
        self.settle(client);
        // Wakes that the client owed after they were cancelled end here. The
        // fanouts of accepted sends stay for the next start.
        for wake in client.take_pending_push_wakes() {
            if !self.cancel.is_cancelled() {
                queue_wake(&mut self.pending_wakes, wake);
            }
        }
        for lookup in client.take_pending_push_server_lookups() {
            self.enqueue_lookup(lookup);
        }
        for retry in client.take_pending_push_trigger_retries() {
            self.enqueue_retry(retry);
        }
        self.promote_wakes();
        self.promote_lookups();
        self.promote_retries();
    }

    /// Retire on `client` what its ended wakes held.
    pub(super) fn settle(&mut self, client: &mut AppClient) {
        self.reap_finished();
        for wake in self.ended_wakes.drain(..) {
            wake.end(client);
        }
    }

    fn finish_wake(&mut self, ended: Result<(PendingWake, Option<TriggerFollowUp>), JoinError>) {
        if let Ok((wake, Some(follow_up))) = ended {
            self.enqueue_follow_up(follow_up);
            self.ended_wakes.push(wake);
        }
    }

    fn enqueue_follow_up(&mut self, follow_up: TriggerFollowUp) {
        for lookup in follow_up.lookups {
            self.enqueue_lookup(lookup);
        }
        for retry in follow_up.retries {
            self.enqueue_retry(retry);
        }
    }

    fn enqueue_retry(&mut self, retry: PreparedTriggerRetry) {
        let now = TokioInstant::now();
        self.pending_retries.retain(|item| !item.is_expired(now));
        if self.stopping || retry.is_expired(now) {
            return;
        }
        while self.pending_retries.len() >= MAX_PENDING_TRIGGER_RETRIES {
            self.pending_retries.pop_front();
        }
        self.pending_retries.push_back(retry);
    }

    fn enqueue_lookup(&mut self, lookup: PushServerRelayLookup) {
        if self.stopping {
            return;
        }
        while self.pending_lookups.len() >= MAX_PENDING_SERVER_LOOKUPS {
            self.pending_lookups.pop_front();
        }
        self.pending_lookups.push_back(lookup);
    }

    fn promote_wakes(&mut self) {
        while self.wakes.len() < MAX_IN_FLIGHT_WAKES {
            let Some(wake) = self.pending_wakes.pop_front() else {
                break;
            };
            self.wakes.spawn(wake.run(self.cancel.clone()));
        }
    }

    fn promote_retries(&mut self) {
        let now = TokioInstant::now();
        while self.retries.len() < MAX_IN_FLIGHT_TRIGGER_RETRIES {
            let Some(retry) = self.pending_retries.pop_front() else {
                break;
            };
            if retry.is_expired(now) {
                continue;
            }
            let cancel = self.cancel.clone();
            self.retries.spawn(async move {
                let _ = retry.run(cancel).await;
            });
        }
    }

    fn promote_lookups(&mut self) {
        while self.lookups.len() < MAX_IN_FLIGHT_SERVER_LOOKUPS {
            let Some(lookup) = self.pending_lookups.pop_front() else {
                break;
            };
            let cancel = self.cancel.clone();
            self.lookups.spawn(lookup.run(cancel));
        }
    }

    fn reap_finished(&mut self) {
        while let Some(ended) = self.wakes.try_join_next() {
            self.finish_wake(ended);
        }
        while self.retries.try_join_next().is_some() {}
        while self.lookups.try_join_next().is_some() {}
        self.retired.retain_mut(|set| {
            while set.try_join_next().is_some() {}
            !set.is_empty()
        });
    }

    pub(super) fn is_running(&self) -> bool {
        !self.wakes.is_empty() || !self.retries.is_empty() || !self.lookups.is_empty()
    }

    /// Await completion of one running wake, trigger retry or server lookup
    /// and promote any queued work. Cancel-safe for use in the worker
    /// `select!`.
    pub(super) async fn drive_next(&mut self) {
        tokio::select! {
            Some(ended) = self.wakes.join_next(), if !self.wakes.is_empty() => {
                self.finish_wake(ended);
                self.promote_wakes();
                self.promote_lookups();
                self.promote_retries();
            }
            Some(_) = self.retries.join_next(), if !self.retries.is_empty() => {
                self.promote_retries();
            }
            Some(_) = self.lookups.join_next(), if !self.lookups.is_empty() => {
                self.promote_lookups();
            }
            else => std::future::pending::<()>().await,
        }
    }

    /// The worker stops: end the retries and lookups and take no new ones.
    /// Running and queued wakes may finish attempt 1 until `wakes_until`; no
    /// later start makes a group change's wake, nor any wake of an account being
    /// removed. Without a time they end now. The first stop sets the time.
    pub(super) fn stop(&mut self, wakes_until: Option<TokioInstant>) {
        self.stopping = true;
        self.cancel_retries_and_lookups();
        let Some(deadline) = wakes_until else {
            return self.cancel();
        };
        if self.wakes_end.is_empty() {
            let cancel = self.cancel.clone();
            self.wakes_end.spawn(async move {
                sleep_until(deadline).await;
                cancel.cancel();
            });
        }
    }

    /// Wait until every running and queued wake has finished attempt 1 or has
    /// run out of the time that [`Self::stop`] gave it. A worker that ends
    /// without a stop gives none.
    pub(super) async fn finish_wakes(&mut self) {
        if !self.stopping {
            self.stop(None);
        }
        self.promote_wakes();
        while !self.wakes.is_empty() {
            self.drive_next().await;
        }
    }

    /// Immediately cancel pending and in-flight work (e.g. on unlink before
    /// final worker teardown).
    pub(super) fn cancel(&mut self) {
        self.pending_wakes.clear();
        self.wakes.abort_all();
        self.cancel_follow_up();
    }

    fn cancel_follow_up(&mut self) {
        self.cancel.cancel();
        self.cancel_retries_and_lookups();
    }

    fn cancel_retries_and_lookups(&mut self) {
        self.pending_retries.clear();
        self.pending_lookups.clear();
        self.retries.abort_all();
        self.lookups.abort_all();
    }

    /// Before the worker replaces `client`: cancel this generation's work, end
    /// its wakes, and arm a fresh cancellation token for the replacement
    /// client. Unfinished wakes wait for [`Self::attach`].
    pub(super) async fn replace(&mut self, client: &mut AppClient) {
        self.cancel.cancel();
        let mut cancelled = Vec::new();
        while let Some(ended) = self.wakes.join_next().await {
            match ended {
                Ok((wake, None)) => cancelled.push(wake),
                ended => self.finish_wake(ended),
            }
        }
        // Oldest first, so that every device keeps its newest token.
        cancelled.sort_by_key(|wake| wake.chosen);
        let waiting = std::mem::take(&mut self.pending_wakes);
        let newest = client.take_pending_push_wakes();
        for wake in cancelled.into_iter().chain(waiting).chain(newest) {
            queue_wake(&mut self.pending_wakes, wake);
        }
        for wake in &mut self.pending_wakes {
            wake.unbind(client);
        }
        self.settle(client);
        self.cancel_follow_up();
        let retries = std::mem::take(&mut self.retries);
        if !retries.is_empty() {
            self.retired.push(retries);
        }
        let lookups = std::mem::take(&mut self.lookups);
        if !lookups.is_empty() {
            self.retired.push(lookups);
        }
        self.cancel = CancellationToken::new();
    }

    /// Before the first pass of a reopened `client`: hand its triggers off here
    /// and continue on it the wakes that [`Self::replace`] kept.
    pub(super) fn attach(&mut self, client: &mut AppClient) {
        client.detach_push_triggers();
        for wake in &mut self.pending_wakes {
            wake.rebind(client);
        }
    }

    /// When the worker exits: cancel, abort, and join every spawned task so
    /// nothing outlives the worker.
    pub(super) async fn end(&mut self) {
        self.cancel();
        while self.wakes.join_next().await.is_some() {}
        while self.retries.join_next().await.is_some() {}
        while self.lookups.join_next().await.is_some() {}
        self.wakes_end.shutdown().await;
        for mut set in self.retired.drain(..) {
            set.abort_all();
            while set.join_next().await.is_some() {}
        }
    }
}

impl Drop for PushTriggerRuns {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::media_http_context;
    use super::super::{
        AccountWorkerCatchUpContext, ActiveCatchUp, RuntimeEventSender, RuntimeSharedServices,
        WorkerEvents, WorkerInbox, WorkerStop, WorkerUnitGauge, run_account_worker_catch_up_slice,
        stop_worker,
    };
    use super::*;
    use crate::client::push::triggers::{
        TRIGGER_RETRY_BACKOFFS, TRIGGER_RETRY_FRESHNESS_TTL, TriggerFollowUp, TriggerRetryMode,
    };
    use crate::client::welcome_waves::{
        StartedWelcomeWave, WelcomeWaveResults, WelcomeWaveRun, WelcomeWaveTail,
    };
    use crate::runtime::WELCOME_WAVE_SHUTDOWN_WAIT;
    use async_trait::async_trait;
    use cgka_traits::{
        TransportAdapterError, TransportEndpoint, TransportEndpointFailure,
        TransportEndpointFailureKind, TransportEndpointRejectionCategory, TransportPublishFailure,
    };
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::{mpsc, oneshot};
    use transport_nostr_adapter::{
        NostrPublishOutcome, NostrRelayClient, NostrSubscribeReport, NostrSubscription,
    };
    use transport_nostr_peeler::NostrTransportEvent;

    fn dummy_gift_wrap(index: usize) -> NostrTransportEvent {
        NostrTransportEvent {
            id: format!("{index:064x}"),
            pubkey: "aa".repeat(32),
            created_at: 1_700_000_000,
            kind: transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            tags: Vec::new(),
            content: String::new(),
            sig: Some("bb".repeat(64)),
        }
    }

    /// Contract: `TriggerFollowUp` and `PushTriggerRuns` enforce strict
    /// insertion, concurrency, and queue caps under bursts (dropping oldest
    /// entries past capacity and releasing evicted lookup claims), and cleanly
    /// cancel/join their tasks on `replace()` and `end()`.
    #[tokio::test(start_paused = true)]
    async fn push_trigger_runs_bounds_concurrency_and_cancels_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let alice = crate::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://bounded.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        client.detach_push_triggers();

        let shared_hints: Arc<[String]> = vec!["wss://bounded.example".to_owned()].into();
        let expired_start = TokioInstant::now();
        tokio::time::advance(TRIGGER_RETRY_FRESHNESS_TTL + Duration::from_secs(5)).await;
        let now = TokioInstant::now();

        // TriggerFollowUp bounds retries and lookups AT INSERTION, and evicted
        // lookup claims release their in-flight registry entries immediately.
        let mut follow_up = TriggerFollowUp::default();
        for index in 0..40 {
            let retry = client.trigger_publisher().prepare_trigger_retry(
                &alice.account_id_hex,
                &"cc".repeat(32),
                Arc::clone(&shared_hints),
                dummy_gift_wrap(index),
                TriggerRetryMode::AfterTransientFailure {
                    permanently_failed_endpoints: Vec::new(),
                },
                now,
            );
            follow_up.push_retry(retry);
            assert!(
                follow_up.retries.len() <= MAX_PENDING_TRIGGER_RETRIES,
                "TriggerFollowUp retries must stay bounded at insertion"
            );
        }
        assert_eq!(follow_up.retries.len(), MAX_PENDING_TRIGGER_RETRIES);

        let server_hexes = (0..(MAX_PENDING_SERVER_LOOKUPS + 4))
            .map(|_| Keys::generate().public_key().to_hex())
            .collect::<Vec<_>>();
        for server_hex in &server_hexes {
            let lookup = client
                .trigger_publisher()
                .try_claim_push_server_relay_lookup(&alice.account_id_hex, server_hex, Vec::new())
                .expect("fresh server claim must succeed");
            follow_up.push_lookup(lookup);
            assert!(
                follow_up.lookups.len() <= MAX_PENDING_SERVER_LOOKUPS,
                "TriggerFollowUp lookups must stay bounded at insertion"
            );
        }
        assert_eq!(follow_up.lookups.len(), MAX_PENDING_SERVER_LOOKUPS);
        {
            let registry = app.inner.push_server_relay_lookups.lock().unwrap();
            assert!(
                !registry.is_in_flight(&server_hexes[0]),
                "evicted lookup must immediately release its in-flight claim"
            );
            assert!(
                registry.is_in_flight(server_hexes.last().unwrap()),
                "retained lookup must remain in-flight"
            );
        }
        drop(follow_up);

        // Queue far more retries than MAX_IN_FLIGHT_TRIGGER_RETRIES + MAX_PENDING_TRIGGER_RETRIES.
        for index in 0..40 {
            let retry = client.trigger_publisher().prepare_trigger_retry(
                &alice.account_id_hex,
                &"cc".repeat(32),
                Arc::clone(&shared_hints),
                dummy_gift_wrap(index),
                TriggerRetryMode::AfterTransientFailure {
                    permanently_failed_endpoints: Vec::new(),
                },
                now,
            );
            client.push_triggers.queue_retry(retry);
        }
        assert_eq!(
            client.take_pending_push_trigger_retries().len(),
            MAX_PENDING_TRIGGER_RETRIES,
            "AppClient buffer must cap pending retries at MAX_PENDING_TRIGGER_RETRIES"
        );

        // Now fill PushTriggerRuns directly across multiple adopts.
        let mut runs = PushTriggerRuns::default();
        for batch in 0..3 {
            for index in 0..12 {
                let retry = client.trigger_publisher().prepare_trigger_retry(
                    &alice.account_id_hex,
                    &"cc".repeat(32),
                    Arc::clone(&shared_hints),
                    dummy_gift_wrap(batch * 100 + index),
                    TriggerRetryMode::AfterTransientFailure {
                        permanently_failed_endpoints: Vec::new(),
                    },
                    now,
                );
                client.push_triggers.queue_retry(retry);
            }
            runs.adopt(&mut client);
        }
        assert_eq!(
            runs.retries.len(),
            MAX_IN_FLIGHT_TRIGGER_RETRIES,
            "in-flight retry tasks must stay capped at MAX_IN_FLIGHT_TRIGGER_RETRIES"
        );
        assert_eq!(runs.pending_retries.len(), MAX_PENDING_TRIGGER_RETRIES);
        assert!(runs.is_running());

        // Also ensure an expired retry is dropped rather than spawned.
        let expired = client.trigger_publisher().prepare_trigger_retry(
            &alice.account_id_hex,
            &"cc".repeat(32),
            Arc::clone(&shared_hints),
            dummy_gift_wrap(999),
            TriggerRetryMode::AfterTransientFailure {
                permanently_failed_endpoints: Vec::new(),
            },
            expired_start,
        );
        assert!(expired.is_expired(TokioInstant::now()));
        runs.enqueue_retry(expired);
        assert_eq!(runs.pending_retries.len(), MAX_PENDING_TRIGGER_RETRIES);
        assert!(
            runs.pending_retries
                .iter()
                .all(|retry| !retry.is_expired(now)),
            "expired work evicted a live retry"
        );

        // Replace joins the wakes and moves cancelled retries to retired; end
        // joins those promptly.
        struct OnDrop(Arc<AtomicUsize>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let ended = Arc::new(AtomicUsize::new(0));
        let guard = OnDrop(ended.clone());
        runs.retries.spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        runs.replace(&mut client).await;
        assert!(runs.retries.is_empty());
        assert!(runs.pending_retries.is_empty());

        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(2), runs.end())
            .await
            .expect("end() must cancel and join all running and retired tasks promptly");
        assert_eq!(
            ended.load(Ordering::SeqCst),
            1,
            "the retired retry must be aborted and joined by end()"
        );
    }

    /// A client replacement merges the wakes it cancels with those that wait,
    /// and a member that renewed its token meanwhile is woken at the new one.
    #[tokio::test(start_paused = true)]
    async fn wakes_kept_for_a_new_client_use_the_newest_tokens() {
        let dir = tempfile::tempdir().unwrap();
        crate::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://renewed.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        client.detach_push_triggers();
        let group = cgka_traits::GroupId::new(vec![7; 32]);
        let mut wakes = Vec::new();
        for devices in [
            [("bob", 1), ("carol", 1), ("dave", 1), ("erin", 1)].as_slice(),
            &[("carol", 2), ("dave", 2), ("erin", 2)],
            &[("dave", 3), ("erin", 3)],
            &[("erin", 4)],
        ] {
            // Paused time: all are chosen at the same instant.
            wakes.push(PendingWake::for_devices(&client, &group, devices));
        }

        let mut runs = PushTriggerRuns::default();
        client.push_triggers.queue_wake(wakes.pop().unwrap());
        runs.pending_wakes.push_back(wakes.pop().unwrap());
        // The attempts that are out can end in any order.
        for wake in wakes.into_iter().rev() {
            runs.wakes.spawn(wake.run(runs.cancel.clone()));
        }
        runs.replace(&mut client).await;

        let kept: Vec<_> = runs
            .pending_wakes
            .iter()
            .map(PendingWake::devices)
            .collect();
        assert_eq!(kept, [[("bob", 1), ("carol", 2), ("dave", 3), ("erin", 4)]]);
    }

    /// Rule L1: a send's wake can end on the new client before any pass over the
    /// group there, hydrated yet or not, also when an earlier replacement failed
    /// to open. Not even a restart owes a second one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_moved_wake_ends_its_send_before_any_pass_of_the_new_client() {
        for deferred in [false, true] {
            let crate::client::PushedGroup {
                _dir,
                relay,
                app,
                mut client,
                group,
                ..
            } = crate::client::PushedGroup::open().await;
            client.detach_push_triggers();
            client.send(&group, b"answered").await.unwrap();
            client
                .advance_convergence_after_runtime_sync(&group)
                .await
                .unwrap();
            let accepted = relay.published_event_ids().len();
            let mut runs = PushTriggerRuns::default();
            runs.replace(&mut client).await;
            drop(client);

            let plane = app.inner.relay_plane.clone();
            let reopen = || {
                app.local_client_with_relay_plane_and_hydration_scoped(
                    "alice", &plane, None, deferred, None, None,
                )
            };
            let mut failed = reopen().await.unwrap();
            runs.attach(&mut failed);
            drop(failed);
            let mut next = reopen().await.unwrap();
            assert_eq!(next.runtime.unhydrated_group_ids().is_empty(), !deferred);
            runs.attach(&mut next);
            runs.adopt(&mut next);
            while !runs.wakes.is_empty() {
                runs.drive_next().await;
            }
            runs.settle(&mut next);
            assert_eq!(relay.published_event_ids().len(), accepted + 1);
            drop(next);

            let restarted = app.client("alice").await.unwrap();
            let fanouts = restarted.runtime.outbound_fanouts_for_group(&group);
            assert!(
                fanouts
                    .unwrap()
                    .iter()
                    .all(|fanout| fanout.application_message().is_none()),
                "deferred={deferred}: the restart would wake again"
            );
        }
    }

    /// Alice's client, a trigger whose retry waits for its first delay, and the
    /// relay it would go to.
    struct WaitingRetry {
        account_id_hex: String,
        relay: Arc<crate::tests::ScriptedPushRelayClient>,
        client: AppClient,
        runs: PushTriggerRuns,
        trigger: NostrTransportEvent,
        _dir: tempfile::TempDir,
    }

    impl WaitingRetry {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let account_id_hex = crate::AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap()
                .account_id_hex;
            let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
            let app = crate::MarmotApp::with_relay(dir.path(), "wss://push.example")
                .with_test_relay_client(relay.clone());
            let mut client = app.client("alice").await.unwrap();
            let trigger = dummy_gift_wrap(0);
            let retry = client.trigger_publisher().prepare_trigger_retry(
                &account_id_hex,
                &"cc".repeat(32),
                vec!["wss://push.example".to_owned()].into(),
                trigger.clone(),
                TriggerRetryMode::AfterTransientFailure {
                    permanently_failed_endpoints: Vec::new(),
                },
                TokioInstant::now(),
            );
            client.push_triggers.queue_retry(retry);
            let mut runs = PushTriggerRuns::default();
            runs.adopt(&mut client);
            Self {
                account_id_hex,
                relay,
                client,
                runs,
                trigger,
                _dir: dir,
            }
        }

        fn was_sent(&self) -> bool {
            self.relay.attempted_events().contains(&self.trigger)
        }
    }

    /// Start a Welcome wave that ends once the returned sender sends. Its task
    /// runs on a thread of its own, where an abort does not end it.
    fn hold_welcome_wave(client: &mut AppClient) -> std::sync::mpsc::Sender<()> {
        let (started, wave_started) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel::<()>();
        client.started_welcome_waves.push(StartedWelcomeWave {
            run: WelcomeWaveRun(tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = held.recv();
                WelcomeWaveResults {
                    completed: Vec::new(),
                    remaining: None,
                }
            })),
            message_ids: Vec::new(),
            tail: WelcomeWaveTail::Released,
        });
        wave_started.recv().unwrap();
        release
    }

    /// A worker that an unlink stopped starts no wake that its client still owed.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_run_starts_no_wake() {
        let mut waiting = WaitingRetry::new().await;
        let client = &mut waiting.client;
        client.detach_push_triggers();
        waiting.runs.stop(None);
        let group = cgka_traits::GroupId::new(vec![7; 32]);
        let wake = PendingWake::for_devices(client, &group, &[("bob", 1)]);
        client.push_triggers.queue_wake(wake);
        waiting.runs.adopt(client);
        assert!(waiting.runs.wakes.is_empty() && waiting.runs.pending_wakes.is_empty());
        assert!(client.take_pending_push_wakes().is_empty());
    }

    async fn pass_all_retry_times() {
        for delay in TRIGGER_RETRY_BACKOFFS {
            tokio::time::advance(delay).await;
        }
    }

    /// L2: a stop cancels the retries before it waits for anything, whatever
    /// its reason. One that falls due while a Welcome wave still ends sends
    /// nothing.
    #[tokio::test(start_paused = true)]
    async fn a_stop_cancels_retries_before_it_waits_for_a_welcome_wave() {
        let shared = RuntimeSharedServices::default();
        for stop in [
            WorkerStop::Alone(Ok(())),
            WorkerStop::Unlinked(oneshot::channel().0),
            WorkerStop::Shutdown {
                deadline: Some(TokioInstant::now() + Duration::from_secs(3600)),
                shared: &shared,
            },
        ] {
            let kind = std::mem::discriminant(&stop);
            let mut waiting = WaitingRetry::new().await;
            let release = hold_welcome_wave(&mut waiting.client);

            let (events, _) = RuntimeEventSender::channel(1);
            let mut welcome_runs = Default::default();
            let mut fanout_tail_runs = Default::default();
            let mut recovery_runner = None;
            {
                let mut stop = std::pin::pin!(stop_worker(
                    stop,
                    &mut waiting.client,
                    WorkerEvents::new(&events, &waiting.account_id_hex, "alice"),
                    &mut waiting.runs,
                    &mut welcome_runs,
                    &mut fanout_tail_runs,
                    &mut recovery_runner,
                ));
                assert!(futures::poll!(stop.as_mut()).is_pending());
                pass_all_retry_times().await;
                release.send(()).unwrap();
                stop.await;
            }

            assert!(!waiting.was_sent(), "{kind:?}");
        }
    }

    /// L2: a wake whose command has answered may finish attempt 1 when its
    /// account signs out or the runtime shuts down, even one that no task runs
    /// yet. After an unlink it sends nothing.
    #[tokio::test(start_paused = true)]
    async fn a_stop_lets_a_first_attempt_finish_except_after_an_unlink() {
        let shared = RuntimeSharedServices::default();
        for (stop, finishes) in [
            (WorkerStop::Alone(Ok(())), true),
            (
                WorkerStop::Shutdown {
                    deadline: Some(TokioInstant::now() + Duration::from_secs(3600)),
                    shared: &shared,
                },
                true,
            ),
            (WorkerStop::Unlinked(oneshot::channel().0), false),
        ] {
            let kind = std::mem::discriminant(&stop);
            let mut waiting = WaitingRetry::new().await;
            let client = &mut waiting.client;
            client.detach_push_triggers();
            let group = cgka_traits::GroupId::new(vec![7; 32]);
            let wake = PendingWake::for_devices(client, &group, &[("bob", 1)]);
            client.push_triggers.queue_wake(wake);
            let before = waiting.relay.published_event_ids().len();
            let (entered, release) = waiting
                .relay
                .hold_next_publish_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);

            let (events, _) = RuntimeEventSender::channel(1);
            let mut welcome_runs = Default::default();
            let mut fanout_tail_runs = Default::default();
            let mut recovery_runner = None;
            {
                let mut stop = std::pin::pin!(stop_worker(
                    stop,
                    &mut waiting.client,
                    WorkerEvents::new(&events, &waiting.account_id_hex, "alice"),
                    &mut waiting.runs,
                    &mut welcome_runs,
                    &mut fanout_tail_runs,
                    &mut recovery_runner,
                ));
                tokio::select! {
                    () = stop.as_mut() => assert!(!finishes, "{kind:?}"),
                    () = entered.notified() => {
                        assert!(finishes, "{kind:?}");
                        release.notify_one();
                        stop.await;
                    }
                }
            }

            let sent = waiting.relay.published_event_ids().len() - before;
            assert_eq!(sent, usize::from(finishes), "{kind:?}");
            assert!(!waiting.was_sent(), "{kind:?}");
        }
    }

    /// L2: a stop that waits for a held Welcome wave still starts each queued
    /// wake once another one ends, and still ends the last one on time.
    #[tokio::test(start_paused = true)]
    async fn a_stop_starts_queued_wakes_while_a_welcome_wave_is_held() {
        let shared = RuntimeSharedServices::default();
        let mut waiting = WaitingRetry::new().await;
        let client = &mut waiting.client;
        client.detach_push_triggers();
        let wakes = MAX_IN_FLIGHT_WAKES + 1;
        for group in 0..wakes {
            let group = cgka_traits::GroupId::new(vec![group as u8; 32]);
            let wake = PendingWake::for_devices(client, &group, &[("bob", 1)]);
            client.push_triggers.queue_wake(wake);
        }
        let before = waiting.relay.published_event_ids().len();
        let (_, late) = waiting
            .relay
            .hold_next_publish_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
        let release = hold_welcome_wave(client);

        let (events, _) = RuntimeEventSender::channel(1);
        let mut welcome_runs = Default::default();
        let mut fanout_tail_runs = Default::default();
        let mut recovery_runner = None;
        let mut stop = std::pin::pin!(stop_worker(
            WorkerStop::Shutdown {
                deadline: Some(TokioInstant::now() + WELCOME_WAVE_SHUTDOWN_WAIT),
                shared: &shared,
            },
            &mut waiting.client,
            WorkerEvents::new(&events, &waiting.account_id_hex, "alice"),
            &mut waiting.runs,
            &mut welcome_runs,
            &mut fanout_tail_runs,
            &mut recovery_runner,
        ));
        for out_of_time in [false, true] {
            if out_of_time {
                tokio::time::advance(WELCOME_WAVE_SHUTDOWN_WAIT).await;
            }
            for _ in 0..1_000 {
                assert!(futures::poll!(stop.as_mut()).is_pending());
                tokio::task::yield_now().await;
            }
            if out_of_time {
                late.notify_one();
                pass_all_retry_times().await;
            }
            let sent = waiting.relay.published_event_ids().len() - before;
            assert_eq!(sent, wakes - 1, "out of time: {out_of_time}");
        }
        release.send(()).unwrap();
        stop.await;
    }

    /// L2: a stop can find the worker in a catch-up whose sync still waits for
    /// relays. A retry that falls due before that sync ends sends nothing, and
    /// a wake keeps its first attempt for a short time only.
    #[tokio::test(start_paused = true)]
    async fn a_stop_cancels_retries_before_a_catch_up_ends() {
        for (whole_runtime, in_time) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let mut waiting = WaitingRetry::new().await;
            // Beside the retry, a wake whose first attempt the relay holds.
            let client = &mut waiting.client;
            client.detach_push_triggers();
            let group = cgka_traits::GroupId::new(vec![7; 32]);
            let wake = PendingWake::for_devices(client, &group, &[("bob", 1)]);
            client.push_triggers.queue_wake(wake);
            let before = waiting.relay.published_event_ids().len();
            let (entered, release) = waiting
                .relay
                .hold_next_publish_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
            waiting.runs.adopt(&mut waiting.client);
            entered.notified().await;
            let app = waiting.client.app.clone();
            let shared = RuntimeSharedServices::default();
            let sync = Arc::new(tokio::sync::Barrier::new(2));
            shared.set_next_catch_up_barrier(&waiting.account_id_hex, sync.clone());
            let (events, _) = RuntimeEventSender::channel(1);
            let (_host, receiver) = mpsc::channel(1);
            let (mut commands, _own) = WorkerInbox::new(receiver);
            let mut pending = VecDeque::new();
            let (stop, mut shutdown) = oneshot::channel();
            let lifecycle = shared.lifecycle();
            let unit = WorkerUnitGauge::default();
            let (media_http, _done) = media_http_context(1);
            {
                let mut catch_up = std::pin::pin!(run_account_worker_catch_up_slice(
                    &mut waiting.client,
                    ActiveCatchUp::start(
                        oneshot::channel().0,
                        false,
                        shared.observer.performance(),
                        0
                    ),
                    &mut commands,
                    &mut pending,
                    &mut waiting.runs,
                    Some(&mut shutdown),
                    AccountWorkerCatchUpContext {
                        app: &app,
                        lifecycle: &lifecycle,
                        publish: WorkerEvents::new(&events, &waiting.account_id_hex, "alice"),
                        shared: &shared,
                        unit: &unit,
                        media_http: &media_http,
                        sign_in_held: false,
                        local_submission_due: false,
                        local_submission_service_owed: false,
                        local_submission_retry_at: TokioInstant::now(),
                    },
                ));
                assert!(futures::poll!(catch_up.as_mut()).is_pending());
                sync.wait().await;
                if whole_runtime {
                    lifecycle.begin_shutdown();
                } else {
                    stop.send(()).unwrap();
                }
                assert!(futures::poll!(catch_up.as_mut()).is_pending());
                if in_time {
                    release.notify_one();
                    for _ in 0..100 {
                        tokio::task::yield_now().await;
                    }
                }
                pass_all_retry_times().await;
                release.notify_one();
                sync.wait().await;
                catch_up.await;
            }
            waiting.runs.finish_wakes().await;

            let sent = waiting.relay.published_event_ids().len() - before;
            let case = format!("whole runtime: {whole_runtime}, in time: {in_time}");
            assert_eq!(sent, usize::from(in_time), "{case}");
            assert!(!waiting.was_sent(), "{case}");
        }
    }

    /// Regression for #4668: when push-server `kind 10050` discovery is queued
    /// behind `MAX_IN_FLIGHT_SERVER_LOOKUPS` slow lookups in `PushTriggerRuns`
    /// past the 11s retry backoff window:
    /// 1. A hintless trigger (`AwaitingServerDiscovery`) waits for discovery
    ///    within the 60s freshness deadline without burning publish attempts,
    ///    then immediately publishes and retains its full retry budget.
    /// 2. A hinted trigger whose hint fails transiently at 1s and 4s reserves
    ///    its final attempt while discovery is still pending, then delivers to
    ///    the newly discovered `kind 10050` relay once lookup completes at 16s.
    #[tokio::test(start_paused = true)]
    async fn push_trigger_runs_waits_for_queued_discovery_beyond_backoff_window() {
        struct GatedDiscoveryRelay {
            gates: HashMap<String, Arc<tokio::sync::Notify>>,
            lookups_started: Arc<AtomicUsize>,
            records: HashMap<String, Vec<transport_nostr::DirectoryRelayEventRecord>>,
            publish_calls: std::sync::Mutex<Vec<(TokioInstant, String, Vec<TransportEndpoint>)>>,
            hintless_event_id: String,
            fail_first_hintless_publish: std::sync::atomic::AtomicBool,
        }

        #[async_trait]
        impl NostrRelayClient for GatedDiscoveryRelay {
            async fn subscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
                Ok(())
            }
            async fn subscribe_reporting(
                &self,
                _: NostrSubscription,
            ) -> Result<NostrSubscribeReport, TransportAdapterError> {
                Ok(NostrSubscribeReport::default())
            }
            async fn unsubscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
                Ok(())
            }
            async fn unsubscribe_account(
                &self,
                _: &cgka_traits::MemberId,
                _: &[NostrSubscription],
            ) -> Result<(), TransportAdapterError> {
                Ok(())
            }
            async fn publish_event(
                &self,
                endpoints: &[TransportEndpoint],
                event: &NostrTransportEvent,
                _: usize,
            ) -> Result<NostrPublishOutcome, TransportAdapterError> {
                self.publish_calls.lock().unwrap().push((
                    TokioInstant::now(),
                    event.id.clone(),
                    endpoints.to_vec(),
                ));
                let transient_err = || {
                    TransportAdapterError::PublishEndpoints(
                        TransportPublishFailure::with_endpoint_failures(
                            "transient",
                            endpoints
                                .iter()
                                .map(|endpoint| TransportEndpointFailure {
                                    endpoint: endpoint.clone(),
                                    reason: "rate-limited".to_owned(),
                                    kind: TransportEndpointFailureKind::RetryableUnavailable,
                                    rejection_category: Some(
                                        TransportEndpointRejectionCategory::RateLimited,
                                    ),
                                    size_class: None,
                                    required_pow_difficulty: None,
                                    pre_send: false,
                                })
                                .collect(),
                        ),
                    )
                };
                // Model a transiently failing hint relay (`flaky-hint.example`)
                // vs a healthy newly discovered `kind 10050` relay.
                let discovered = endpoints
                    .iter()
                    .find(|ep| ep.as_str().contains("queued-server-10050.example"))
                    .cloned();
                let Some(accepted_endpoint) = discovered else {
                    if endpoints
                        .iter()
                        .all(|ep| ep.as_str().contains("flaky-hint.example"))
                    {
                        return Err(transient_err());
                    }
                    return Ok(NostrPublishOutcome {
                        message_id: None,
                        accepted: vec![cgka_traits::TransportEndpointReceipt {
                            endpoint: endpoints[0].clone(),
                            accepted_at: None,
                            ack_kind: Some(cgka_traits::TransportEndpointAckKind::Affirmative),
                        }],
                        failed: Vec::new(),
                    });
                };
                if event.id == self.hintless_event_id
                    && self
                        .fail_first_hintless_publish
                        .swap(false, Ordering::SeqCst)
                {
                    return Err(transient_err());
                }
                Ok(NostrPublishOutcome {
                    message_id: None,
                    accepted: vec![cgka_traits::TransportEndpointReceipt {
                        endpoint: accepted_endpoint,
                        accepted_at: None,
                        ack_kind: Some(cgka_traits::TransportEndpointAckKind::Affirmative),
                    }],
                    failed: Vec::new(),
                })
            }
            async fn publish_event_for_account(
                &self,
                _: &cgka_traits::MemberId,
                endpoints: &[TransportEndpoint],
                event: &NostrTransportEvent,
                required_acks: usize,
            ) -> Result<NostrPublishOutcome, TransportAdapterError> {
                self.publish_event(endpoints, event, required_acks).await
            }
        }

        #[async_trait]
        impl transport_nostr::DirectoryRelayFetcher for GatedDiscoveryRelay {
            async fn fetch_directory_events(
                &self,
                request: transport_nostr::DirectoryFetchRequest,
            ) -> Result<Vec<transport_nostr::DirectoryRelayEventRecord>, String> {
                let author = request
                    .queries
                    .iter()
                    .flat_map(|q| q.authors.iter())
                    .next()
                    .cloned();
                if let Some(author) = author {
                    if let Some(gate) = self.gates.get(&author) {
                        self.lookups_started.fetch_add(1, Ordering::SeqCst);
                        gate.notified().await;
                    }
                    if let Some(records) = self.records.get(&author) {
                        return Ok(records.clone());
                    }
                }
                Ok(Vec::new())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let alice = crate::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let s1 = Keys::generate();
        let s2 = Keys::generate();
        let s3 = Keys::generate();
        let s1_hex = s1.public_key().to_hex();
        let s2_hex = s2.public_key().to_hex();
        let s3_hex = s3.public_key().to_hex();
        let discovered_relay = "wss://queued-server-10050.example";

        let s3_inbox_event = EventBuilder::new(
            Kind::Custom(crate::notifications::KIND_MARMOT_NOTIFICATION_SERVER_RELAYS as u16),
            "",
        )
        .tag(Tag::custom("relay", [discovered_relay]))
        .finalize(&s3)
        .unwrap();
        let s3_record = transport_nostr::DirectoryRelayEventRecord {
            endpoints: vec![TransportEndpoint("wss://dir.example".to_owned())],
            event: NostrTransportEvent {
                id: s3_inbox_event.id.to_hex(),
                pubkey: s3_inbox_event.pubkey.to_hex(),
                created_at: s3_inbox_event.created_at.as_secs(),
                kind: u64::from(s3_inbox_event.kind.as_u16()),
                tags: s3_inbox_event
                    .tags
                    .iter()
                    .map(|tag| tag.as_slice().to_vec())
                    .collect(),
                content: s3_inbox_event.content.clone(),
                sig: Some(s3_inbox_event.sig.to_string()),
            },
        };

        let gate1 = Arc::new(tokio::sync::Notify::new());
        let gate2 = Arc::new(tokio::sync::Notify::new());
        let gate3 = Arc::new(tokio::sync::Notify::new());
        let mut gates = HashMap::new();
        gates.insert(s1_hex.clone(), gate1.clone());
        gates.insert(s2_hex.clone(), gate2.clone());
        gates.insert(s3_hex.clone(), gate3.clone());
        let mut records = HashMap::new();
        records.insert(s3_hex.clone(), vec![s3_record]);

        let hintless_event = dummy_gift_wrap(42);
        let hinted_event = dummy_gift_wrap(43);
        let lookups_started = Arc::new(AtomicUsize::new(0));
        let relay = Arc::new(GatedDiscoveryRelay {
            gates,
            lookups_started: lookups_started.clone(),
            records,
            publish_calls: std::sync::Mutex::new(Vec::new()),
            hintless_event_id: hintless_event.id.clone(),
            fail_first_hintless_publish: std::sync::atomic::AtomicBool::new(false),
        });
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://dir.example")
            .with_test_relay_client(relay.clone());
        let mut client = app.client("alice").await.unwrap();
        client.detach_push_triggers();
        relay.publish_calls.lock().unwrap().clear();
        relay
            .fail_first_hintless_publish
            .store(true, Ordering::SeqCst);

        let start = TokioInstant::now();
        for server_hex in [&s1_hex, &s2_hex, &s3_hex] {
            let lookup = client
                .trigger_publisher()
                .try_claim_push_server_relay_lookup(&alice.account_id_hex, server_hex, Vec::new())
                .expect("fresh lookup claim must succeed");
            client.push_triggers.queue_lookup(lookup);
        }
        let hintless_retry = client.trigger_publisher().prepare_trigger_retry(
            &alice.account_id_hex,
            &s3_hex,
            Arc::from([]),
            hintless_event.clone(),
            TriggerRetryMode::AwaitingServerDiscovery,
            start,
        );
        let hinted_retry = client.trigger_publisher().prepare_trigger_retry(
            &alice.account_id_hex,
            &s3_hex,
            Arc::from(["wss://flaky-hint.example".to_owned()]),
            hinted_event.clone(),
            TriggerRetryMode::AfterTransientFailure {
                permanently_failed_endpoints: Vec::new(),
            },
            start,
        );
        client.push_triggers.queue_retry(hintless_retry);
        client.push_triggers.queue_retry(hinted_retry);

        let mut runs = PushTriggerRuns::default();
        runs.adopt(&mut client);
        assert_eq!(runs.lookups.len(), MAX_IN_FLIGHT_SERVER_LOOKUPS);
        assert_eq!(runs.pending_lookups.len(), 1);
        assert_eq!(runs.retries.len(), 2);

        // Synchronize spawned task startup before advancing paused time so
        // every lookup gate and retry backoff timer is armed at t=0.
        while lookups_started.load(Ordering::SeqCst) < MAX_IN_FLIGHT_SERVER_LOOKUPS {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;

        let calls_for = |event_id: &str| {
            relay
                .publish_calls
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, id, _)| id == event_id)
                .cloned()
                .collect::<Vec<_>>()
        };

        // Advance step-by-step across each backoff deadline while s3 sits
        // queued behind s1 and s2:
        // - t=1s: hinted retry 1 fires and fails transiently on flaky-hint.
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls_for(&hinted_event.id).len(), 1);
        assert!(calls_for(&hintless_event.id).is_empty());

        // - t=4s (+3s): hinted retry 2 fires and fails transiently on flaky-hint.
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls_for(&hinted_event.id).len(), 2);
        assert!(calls_for(&hintless_event.id).is_empty());

        // - t=11s (+7s) and t=12s (+1s): hinted retry 3 MUST reserve the final
        //   attempt while discovery is still in flight (never exhausting at 11s),
        //   and hintless trigger still waits without consuming attempts.
        tokio::time::advance(Duration::from_secs(7)).await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            runs.retries.len(),
            2,
            "both hintless and hinted triggers must wait on queued discovery past 11s"
        );
        assert_eq!(
            calls_for(&hinted_event.id).len(),
            2,
            "hinted trigger must reserve its 3rd attempt while discovery is pending"
        );
        assert!(
            calls_for(&hintless_event.id).is_empty(),
            "hintless trigger must consume zero attempts before discovery finishes"
        );

        // Release s1 so `drive_next` promotes queued s3 from `pending_lookups`.
        gate1.notify_one();
        runs.drive_next().await;
        assert_eq!(runs.pending_lookups.len(), 0);
        assert_eq!(runs.lookups.len(), MAX_IN_FLIGHT_SERVER_LOOKUPS);
        while lookups_started.load(Ordering::SeqCst) < 3 {
            tokio::task::yield_now().await;
        }

        // Advance another 4s (t=16s, s3 has run 4s of its 15s lookup budget),
        // then let s3's lookup finish and drive until both retries finish.
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        gate3.notify_one();
        while !runs.retries.is_empty() {
            runs.drive_next().await;
        }

        let hinted_calls = calls_for(&hinted_event.id);
        assert_eq!(
            hinted_calls.len(),
            3,
            "hinted trigger must run retries at 1s, 4s, and reserved final retry at 16s"
        );
        assert_eq!(
            hinted_calls[0].0.duration_since(start),
            Duration::from_secs(1)
        );
        assert_eq!(
            hinted_calls[1].0.duration_since(start),
            Duration::from_secs(4)
        );
        assert_eq!(
            hinted_calls[2].0.duration_since(start),
            Duration::from_secs(16),
            "reserved final retry must fire immediately upon discovery completion at t=16s"
        );
        assert!(
            hinted_calls[2]
                .2
                .iter()
                .any(|ep| ep.as_str().contains("queued-server-10050.example")),
            "reserved final retry must include newly discovered kind-10050 relay: {:?}",
            hinted_calls[2].2
        );

        let hintless_calls = calls_for(&hintless_event.id);
        assert_eq!(
            hintless_calls.len(),
            2,
            "hintless trigger must get Attempt 1 immediately after queued discovery plus backoff retry"
        );
        assert_eq!(
            hintless_calls[0].0.duration_since(start),
            Duration::from_secs(16),
            "Attempt 1 must fire immediately upon discovery completion at t=16s"
        );
        assert_eq!(
            hintless_calls[1].0.duration_since(start),
            Duration::from_secs(17),
            "first backoff retry must fire 1s after Attempt 1"
        );
        assert!(
            hintless_calls[0]
                .2
                .iter()
                .any(|ep| ep.as_str().contains("queued-server-10050.example")),
            "publish must target the newly discovered kind-10050 relay: {:?}",
            hintless_calls[0].2
        );

        gate2.notify_one();
        runs.end().await;
    }
}

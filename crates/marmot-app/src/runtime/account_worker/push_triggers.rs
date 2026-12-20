//! The account worker's detached `kind 446` push-trigger retries and
//! opportunistic push-server `kind 10050` relay-list lookups (#4668).
//!
//! Retries and lookups run beside the writer under strict concurrency and
//! queue bounds so transient relay hiccups never block sends or hold the
//! serialized account worker lane, and bursts cannot spawn unbounded tasks.
//! Every task holds only T1/T2-compliant handles (`client::push::triggers`)
//! and is cancelled and joined cleanly on client replacement (L1) and on
//! worker shutdown, sign-out, or unlink (L2).

use std::collections::VecDeque;

use tokio::task::JoinSet;
use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;

use crate::AppClient;
use crate::client::push::triggers::{
    MAX_PENDING_SERVER_LOOKUPS, MAX_PENDING_TRIGGER_RETRIES, PreparedTriggerRetry,
    PushServerRelayLookup,
};

/// Maximum concurrent `kind 446` trigger retry tasks per account worker.
pub(super) const MAX_IN_FLIGHT_TRIGGER_RETRIES: usize = 8;

/// Maximum concurrent push-server `kind 10050` lookups per account worker.
pub(super) const MAX_IN_FLIGHT_SERVER_LOOKUPS: usize = 2;

#[derive(Default)]
pub(super) struct PushTriggerRuns {
    cancel: CancellationToken,
    retries: JoinSet<()>,
    pending_retries: VecDeque<PreparedTriggerRetry>,
    lookups: JoinSet<()>,
    pending_lookups: VecDeque<PushServerRelayLookup>,
    /// Cancelled task sets from replaced clients, drained opportunistically
    /// and joined when the worker exits.
    retired: Vec<JoinSet<()>>,
}

impl PushTriggerRuns {
    /// Adopt any pending server lookups and trigger retries queued by `client`
    /// since the last turn, keeping concurrency and queues strictly bounded.
    pub(super) fn adopt(&mut self, client: &mut AppClient) {
        self.reap_finished();
        for lookup in client.take_pending_push_server_lookups() {
            self.enqueue_lookup(lookup);
        }
        for retry in client.take_pending_push_trigger_retries() {
            self.enqueue_retry(retry);
        }
        self.promote_lookups();
        self.promote_retries();
    }

    fn enqueue_retry(&mut self, retry: PreparedTriggerRetry) {
        let now = TokioInstant::now();
        self.pending_retries.retain(|item| !item.is_expired(now));
        if retry.is_expired(now) {
            return;
        }
        while self.pending_retries.len() >= MAX_PENDING_TRIGGER_RETRIES {
            self.pending_retries.pop_front();
        }
        self.pending_retries.push_back(retry);
    }

    fn enqueue_lookup(&mut self, lookup: PushServerRelayLookup) {
        while self.pending_lookups.len() >= MAX_PENDING_SERVER_LOOKUPS {
            self.pending_lookups.pop_front();
        }
        self.pending_lookups.push_back(lookup);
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
        while self.retries.try_join_next().is_some() {}
        while self.lookups.try_join_next().is_some() {}
        self.retired.retain_mut(|set| {
            while set.try_join_next().is_some() {}
            !set.is_empty()
        });
    }

    pub(super) fn is_running(&self) -> bool {
        !self.retries.is_empty() || !self.lookups.is_empty()
    }

    /// Await completion of one running trigger retry or server lookup and
    /// promote any queued work. Cancel-safe for use in the worker `select!`.
    pub(super) async fn drive_next(&mut self) {
        tokio::select! {
            Some(_) = self.retries.join_next(), if !self.retries.is_empty() => {
                self.promote_retries();
            }
            Some(_) = self.lookups.join_next(), if !self.lookups.is_empty() => {
                self.promote_lookups();
            }
            else => std::future::pending::<()>().await,
        }
    }

    /// Immediately cancel pending and in-flight work (e.g. on unlink before
    /// final worker teardown).
    pub(super) fn cancel(&mut self) {
        self.cancel.cancel();
        self.pending_retries.clear();
        self.pending_lookups.clear();
        self.retries.abort_all();
        self.lookups.abort_all();
    }

    /// Before the worker replaces its client: cancel this generation's tasks
    /// and arm a fresh cancellation token for the replacement client.
    pub(super) fn replace(&mut self) {
        self.reap_finished();
        self.cancel();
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

    /// When the worker exits: cancel, abort, and join every spawned task so
    /// nothing outlives the worker.
    pub(super) async fn end(&mut self) {
        self.cancel();
        while self.retries.join_next().await.is_some() {}
        while self.lookups.join_next().await.is_some() {}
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
    use super::*;
    use crate::client::push::triggers::TRIGGER_RETRY_FRESHNESS_TTL;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// Contract: `PushTriggerRuns` enforces strict concurrency and queue caps
    /// under bursts (dropping oldest queued entries past capacity) and cleanly
    /// cancels/joins all running tasks on `replace()` and `end()`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn push_trigger_runs_bounds_concurrency_and_cancels_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let alice = crate::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://bounded.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        client.detach_push_triggers();

        let make_event = |index: usize| transport_nostr_peeler::NostrTransportEvent {
            id: format!("{index:064x}"),
            pubkey: "aa".repeat(32),
            created_at: 1_700_000_000,
            kind: transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            tags: Vec::new(),
            content: String::new(),
            sig: Some("bb".repeat(64)),
        };

        // Queue far more retries than MAX_IN_FLIGHT_TRIGGER_RETRIES + MAX_PENDING_TRIGGER_RETRIES.
        let now = TokioInstant::now();
        for index in 0..40 {
            let retry = client.prepare_trigger_retry(
                &alice.account_id_hex,
                &"cc".repeat(32),
                vec!["wss://bounded.example".to_owned()],
                make_event(index),
                Vec::new(),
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
                let retry = client.prepare_trigger_retry(
                    &alice.account_id_hex,
                    &"cc".repeat(32),
                    vec!["wss://bounded.example".to_owned()],
                    make_event(batch * 100 + index),
                    Vec::new(),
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
        assert!(
            runs.pending_retries.len() <= MAX_PENDING_TRIGGER_RETRIES,
            "pending retry queue must stay capped at MAX_PENDING_TRIGGER_RETRIES"
        );
        assert!(runs.is_running());

        // Also ensure an expired retry is dropped rather than spawned.
        if let Some(expired_start) =
            now.checked_sub(TRIGGER_RETRY_FRESHNESS_TTL + Duration::from_secs(5))
        {
            let queued_before = runs.pending_retries.len();
            let expired = client.prepare_trigger_retry(
                &alice.account_id_hex,
                &"cc".repeat(32),
                vec!["wss://bounded.example".to_owned()],
                make_event(999),
                Vec::new(),
                expired_start,
            );
            assert!(expired.is_expired(TokioInstant::now()));
            runs.enqueue_retry(expired);
            assert_eq!(
                runs.pending_retries.len(),
                queued_before,
                "expired retry must be dropped before enqueueing"
            );
        }

        // Replace cancels and moves running tasks to retired; end joins promptly.
        struct OnDrop(Arc<AtomicUsize>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let retired_completed = Arc::new(AtomicUsize::new(0));
        let guard = OnDrop(retired_completed.clone());
        runs.retries.spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        runs.replace();
        assert!(!runs.is_running());
        assert!(runs.pending_retries.is_empty());

        tokio::time::timeout(Duration::from_secs(2), runs.end())
            .await
            .expect("end() must cancel and join all running and retired tasks promptly");
        assert_eq!(
            retired_completed.load(Ordering::SeqCst),
            1,
            "retired task must be aborted and joined by end()"
        );
    }
}

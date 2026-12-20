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
    use crate::client::push::triggers::{
        TRIGGER_RETRY_FRESHNESS_TTL, TriggerFollowUp, TriggerRetryMode,
    };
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
    use transport_nostr_adapter::{
        NostrNotificationLoss, NostrNotificationLossError, NostrPublishOutcome, NostrRelayClient,
        NostrSubscribeReport, NostrSubscription,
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
    /// entries past capacity and releasing evicted lookup claims) and cleanly
    /// cancel/join all running tasks on `replace()` and `end()`.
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

        let shared_hints: Arc<[String]> = vec!["wss://bounded.example".to_owned()].into();
        let now = TokioInstant::now();

        // TriggerFollowUp bounds retries and lookups AT INSERTION, and evicted
        // lookup claims release their in-flight registry entries immediately.
        let mut follow_up = TriggerFollowUp::default();
        for index in 0..40 {
            let retry = client.prepare_trigger_retry(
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
            let retry = client.prepare_trigger_retry(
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
                let retry = client.prepare_trigger_retry(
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
                Arc::clone(&shared_hints),
                dummy_gift_wrap(999),
                TriggerRetryMode::AfterTransientFailure {
                    permanently_failed_endpoints: Vec::new(),
                },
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

    /// Regression for #4668: a hintless trigger whose push-server `kind 10050`
    /// discovery lookup is queued behind `MAX_IN_FLIGHT_SERVER_LOOKUPS` slow
    /// lookups in `PushTriggerRuns` (past the 11s total retry backoff window)
    /// must wait for discovery within the 60s freshness deadline without burning
    /// publish attempts, then immediately publish and retain its full retry
    /// budget once `kind 10050` arrives.
    #[tokio::test(start_paused = true)]
    async fn push_trigger_runs_waits_for_queued_discovery_beyond_backoff_window() {
        struct GatedDiscoveryRelay {
            gates: HashMap<String, Arc<tokio::sync::Notify>>,
            records: HashMap<String, Vec<transport_nostr::DirectoryRelayEventRecord>>,
            publish_calls: std::sync::Mutex<Vec<(TokioInstant, Vec<TransportEndpoint>)>>,
            fail_first_publish: std::sync::atomic::AtomicBool,
        }

        #[async_trait]
        impl NostrRelayClient for GatedDiscoveryRelay {
            fn notification_loss(
                &self,
            ) -> Result<
                tokio::sync::watch::Receiver<Option<NostrNotificationLoss>>,
                NostrNotificationLossError,
            > {
                Err(NostrNotificationLossError::Unsupported)
            }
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
                _: &NostrTransportEvent,
                _: usize,
            ) -> Result<NostrPublishOutcome, TransportAdapterError> {
                self.publish_calls
                    .lock()
                    .unwrap()
                    .push((TokioInstant::now(), endpoints.to_vec()));
                if self.fail_first_publish.swap(false, Ordering::SeqCst) {
                    return Err(TransportAdapterError::PublishEndpoints(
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
                    ));
                }
                Ok(NostrPublishOutcome {
                    message_id: None,
                    accepted: vec![cgka_traits::TransportEndpointReceipt {
                        endpoint: endpoints[0].clone(),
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

        let relay = Arc::new(GatedDiscoveryRelay {
            gates,
            records,
            publish_calls: std::sync::Mutex::new(Vec::new()),
            fail_first_publish: std::sync::atomic::AtomicBool::new(false),
        });
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://dir.example")
            .with_test_relay_client(relay.clone());
        let mut client = app.client("alice").await.unwrap();
        client.detach_push_triggers();
        relay.publish_calls.lock().unwrap().clear();
        relay.fail_first_publish.store(true, Ordering::SeqCst);

        let start = TokioInstant::now();
        for server_hex in [&s1_hex, &s2_hex, &s3_hex] {
            let lookup = client
                .try_claim_push_server_relay_lookup(&alice.account_id_hex, server_hex, Vec::new())
                .expect("fresh lookup claim must succeed");
            client.push_triggers.queue_lookup(lookup);
        }
        let hintless_retry = client.prepare_trigger_retry(
            &alice.account_id_hex,
            &s3_hex,
            Arc::from([]),
            dummy_gift_wrap(42),
            TriggerRetryMode::AwaitingServerDiscovery,
            start,
        );
        client.push_triggers.queue_retry(hintless_retry);

        let mut runs = PushTriggerRuns::default();
        runs.adopt(&mut client);
        assert_eq!(runs.lookups.len(), MAX_IN_FLIGHT_SERVER_LOOKUPS);
        assert_eq!(runs.pending_lookups.len(), 1);
        assert_eq!(runs.retries.len(), 1);

        // Advance 12s while s1 and s2 hold both lookup slots and s3 sits
        // queued in `pending_lookups` (longer than the 11s retry backoff sum).
        tokio::time::advance(Duration::from_secs(12)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            runs.retries.len(),
            1,
            "hintless trigger must still be waiting on queued discovery past 11s"
        );
        assert!(
            relay.publish_calls.lock().unwrap().is_empty(),
            "no publish attempt should be consumed before discovery finishes"
        );

        // Release s1 so `drive_next` promotes queued s3 from `pending_lookups`.
        gate1.notify_one();
        runs.drive_next().await;
        assert_eq!(runs.pending_lookups.len(), 0);
        assert_eq!(runs.lookups.len(), MAX_IN_FLIGHT_SERVER_LOOKUPS);

        // Advance another 4s (t=16s, s3 has run 4s of its 15s lookup budget),
        // then let s3's lookup finish and drive until the hintless retry finishes.
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        gate3.notify_one();
        while !runs.retries.is_empty() {
            runs.drive_next().await;
        }

        let calls = relay.publish_calls.lock().unwrap().clone();
        assert_eq!(
            calls.len(),
            2,
            "hintless trigger must get Attempt 1 immediately after queued discovery plus backoff retry"
        );
        assert_eq!(
            calls[0].0.duration_since(start),
            Duration::from_secs(16),
            "Attempt 1 must fire immediately upon discovery completion at t=16s"
        );
        assert_eq!(
            calls[1].0.duration_since(start),
            Duration::from_secs(17),
            "first backoff retry must fire 1s after Attempt 1"
        );
        assert!(
            calls[0]
                .1
                .iter()
                .any(|ep| ep.as_str().contains("queued-server-10050.example")),
            "publish must target the newly discovered kind-10050 relay: {:?}",
            calls[0].1
        );

        gate2.notify_one();
        runs.end().await;
    }
}

type RelayPoolNotification = nostr_sdk::prelude::ClientNotification;
use cgka_traits::TransportEndpointRejectionCategory;
use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys};
fn test_notification_stream(
    receiver: broadcast::Receiver<RelayPoolNotification>,
) -> RelayNotificationStream {
    tag_test_stream(test_directory_stream(receiver))
}

fn tag_test_stream(receiver: DirectoryNotificationStream) -> RelayNotificationStream {
    Box::pin(receiver.map(|update| match update {
        NotificationUpdate::Notification(ClientNotification::Shutdown) => {
            NotificationUpdate::Notification(NostrSdkNotification::Shutdown)
        }
        NotificationUpdate::Notification(notification) => {
            NotificationUpdate::Notification(NostrSdkNotification::Payload {
                notification,
                epoch: [1, 0],
                reason: transport_nostr_adapter::ReplayRestart::Connection,
            })
        }
        NotificationUpdate::Lagged { skipped } => NotificationUpdate::Lagged { skipped },
    }))
}

fn test_directory_stream(
    receiver: broadcast::Receiver<RelayPoolNotification>,
) -> DirectoryNotificationStream {
    Box::pin(futures::stream::unfold(
        receiver,
        |mut receiver| async move {
            match receiver.recv().await {
                Ok(notification) => {
                    Some((NotificationUpdate::Notification(notification), receiver))
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    Some((NotificationUpdate::Lagged { skipped }, receiver))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        },
    ))
}
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::{
    GroupId, MessageId, TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint,
    TransportEndpointFailure, TransportEndpointReceipt, TransportGroupSubscription,
};
use tokio::sync::Notify;
use transport_nostr_adapter::{NostrRelayEvent, NostrSubscription};
use transport_nostr_peeler::{KIND_MARMOT_GROUP_MESSAGE, NOSTR_SOURCE, NostrPeelerError};

use super::*;

#[test]
fn subscription_rebuild_since_treats_future_cursor_as_corrupted() {
    // A persisted cursor poisoned by a far-future sender-controlled
    // `created_at` must not push `since` past the present, or relays would
    // stop returning present-dated events and the account would silently
    // halt forever (mdk#182). A detectably-future cursor is
    // corrupted, not authoritative: rather than clamping it to
    // `now - lookback` (which would permanently skip valid backlog older
    // than the short production lookback), we treat it as untrusted and
    // request a full-history replay (`None`) so the catch-up range is never
    // dropped.
    let lookback = Duration::from_secs(30);
    let plane = MarmotRelayPlane::with_subscription_rebuild_lookback(lookback);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let poisoned = now + 10 * 365 * 24 * 60 * 60; // ~10 years in the future

    assert!(
        plane.subscription_rebuild_since(Some(poisoned)).is_none(),
        "a future (poisoned) cursor must trigger full-history replay, not a clamped future `since`"
    );
}

#[test]
fn subscription_rebuild_since_uses_trusted_past_cursor() {
    // A cursor at or behind wall-clock is trusted and used as-is: `since`
    // is the cursor minus the lookback margin.
    let lookback = Duration::from_secs(30);
    let plane = MarmotRelayPlane::with_subscription_rebuild_lookback(lookback);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cursor = now - 10_000;

    let since = plane
        .subscription_rebuild_since(Some(cursor))
        .expect("a past cursor yields a concrete since")
        .0;

    assert_eq!(
        since,
        cursor.saturating_sub(lookback.as_secs()),
        "a trusted past cursor must produce since = cursor - lookback"
    );
    assert!(since < now, "since {since} must be in the past");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_transport_signer_arms_the_sdk_client_for_nip42_auth() {
    let plane = MarmotRelayPlane::with_subscription_rebuild_lookback(Duration::from_secs(30));
    let sdk = plane
        .inner
        .transport
        .sdk_relay_client
        .as_ref()
        .expect("sdk-backed plane has a relay client");
    let keys = nostr::prelude::Keys::generate();
    let account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
    assert!(
        sdk.notification_loss_for_account(&account_id)
            .await
            .is_err()
    );
    plane
        .set_transport_signer(&account_id, Arc::new(keys))
        .await
        .unwrap();
    assert!(sdk.notification_loss_for_account(&account_id).await.is_ok());
    let directory_client = plane
        .inner
        .transport
        .directory_client
        .as_ref()
        .expect("sdk-backed plane has an anonymous directory client");
    assert!(directory_client.relays().await.is_empty());
}

#[test]
fn account_deliveries_lock_helpers_recover_from_poisoned_guard() {
    let deliveries = RwLock::new(HashMap::new());
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = deliveries.write().unwrap();
        panic!("poison account deliveries lock");
    }));

    let (delivery_tx, _delivery_rx) = mpsc::channel(1);
    account_deliveries_write(&deliveries).insert(
        MemberId::new(vec![0x01; 32]),
        AccountDeliveryRoute {
            sender: delivery_tx,
            overflow: Arc::new(AccountDeliveryOverflowState::default()),
            epoch: 0,
            recovery_marker: None,
            spill: None,
        },
    );

    assert_eq!(account_deliveries_read(&deliveries).len(), 1);
}

/// An adopted durable marker counted its drops in another process or an
/// acknowledged attempt, so the first new drop takes a fresh token whose count
/// starts from zero, and an attempt against the adopted marker cannot settle.
#[tokio::test]
async fn an_adopted_marker_gives_new_drops_a_fresh_token() {
    let overflow = AccountDeliveryOverflowState::default();
    let written = Arc::new(StdMutex::new(Vec::new()));
    let recorded = written.clone();
    let marker: AccountDeliveryRecoveryMarker = Arc::new(move |token, dropped, _, routes| {
        recorded
            .lock()
            .unwrap()
            .push((token, dropped, routes.map(<[_]>::to_vec)));
        Ok(())
    });
    let drop_on_inbox = |at| {
        if let Some(generation) = overflow.record_drop(
            ACCOUNT_DELIVERY_BUFFER,
            Some(at),
            Some(DeliveryRoute::Inbox),
        ) {
            overflow.consume_signal(generation);
        }
    };

    // Reopened after a restart.
    overflow.restore_recovery_guard(7);
    let attempt = overflow.pending_generation().unwrap();
    assert_eq!((attempt.marker_token, attempt.dropped), (7, 0));
    drop_on_inbox(500);
    drop_on_inbox(400);
    assert!(overflow.start_marker_persistence());
    overflow.persist_marker_before_drop(marker.clone()).await;
    let (fresh, dropped, routes) = written.lock().unwrap().pop().unwrap();
    assert_ne!(fresh, 7);
    assert_eq!(
        (dropped, routes),
        (2, Some(vec![(DeliveryRoute::Inbox, 400)]))
    );
    assert!(overflow.finish_recovery(attempt).is_none());

    // Settled, then restored when its acknowledgment failed.
    let attempt = overflow.pending_generation().unwrap();
    assert_eq!(attempt.marker_token, fresh);
    assert!(overflow.finish_recovery(attempt).is_some());
    overflow.restore_recovery_guard(fresh);
    drop_on_inbox(600);
    assert!(overflow.start_marker_persistence());
    overflow.persist_marker_before_drop(marker).await;
    let (again, dropped, _) = written.lock().unwrap().pop().unwrap();
    assert!(again != fresh && again != 7);
    assert_eq!(dropped, 1);
    assert_eq!(overflow.pending_generation().unwrap().marker_token, again);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overflow_marker_uses_one_worker_and_stops_when_storage_closes() {
    let overflow = AccountDeliveryOverflowState::default();
    assert!(
        overflow
            .record_drop(ACCOUNT_DELIVERY_BUFFER, Some(1), None)
            .is_some()
    );
    assert!(overflow.start_marker_persistence());
    assert!(
        !overflow.start_marker_persistence(),
        "one generation must never own more than one marker worker"
    );

    let attempts = Arc::new(AtomicUsize::new(0));
    let observed_attempts = attempts.clone();
    let marker: AccountDeliveryRecoveryMarker = Arc::new(move |_, _, _, _| {
        observed_attempts.fetch_add(1, Ordering::SeqCst);
        Err(AccountDeliveryRecoveryMarkerError::Closed)
    });
    timeout(
        Duration::from_secs(5),
        overflow.persist_marker_before_drop(marker),
    )
    .await
    .expect("closed storage must stop the marker worker promptly");

    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert!(overflow.marker_barrier_complete());
    assert!(
        !overflow.start_marker_persistence(),
        "closed storage must not arm an immortal retry task"
    );
}

async fn assert_stale_marker_worker_preserves_new_generation(
    result: Result<(), AccountDeliveryRecoveryMarkerError>,
) {
    let overflow = Arc::new(AccountDeliveryOverflowState::default());
    let old_generation = overflow
        .record_drop(ACCOUNT_DELIVERY_BUFFER, Some(1), None)
        .unwrap();
    overflow.consume_signal(old_generation);
    assert!(overflow.start_marker_persistence());
    let old_attempt = overflow.pending_generation().unwrap();

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let release = SpillGate::new();
    let entered_tx = Arc::new(StdMutex::new(Some(entered_tx)));
    let release_state = release.state();
    let marker: AccountDeliveryRecoveryMarker = {
        let entered_tx = entered_tx.clone();
        Arc::new(move |_, _, _, _| {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            wait_spill_gate(&release_state);
            result
        })
    };
    let worker = {
        let overflow = overflow.clone();
        tokio::spawn(async move { overflow.persist_marker_before_drop(marker).await })
    };
    timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("the old generation marker worker must start")
        .unwrap();

    assert!(
        overflow.finish_recovery(old_attempt).is_none(),
        "a writer still in flight must prevent acknowledgment and generation reuse"
    );
    // Exercise the defensive stale-worker fence independently of the public
    // handoff, which now forbids this transition while a writer is in flight.
    overflow.inner.lock().unwrap().pending = false;
    let new_generation = overflow
        .record_drop(ACCOUNT_DELIVERY_BUFFER, Some(1), None)
        .unwrap();
    overflow.consume_signal(new_generation);
    assert!(overflow.start_marker_persistence());

    release.open();
    timeout(Duration::from_secs(5), worker)
        .await
        .expect("the stale marker worker exits once released")
        .unwrap();

    assert!(
        !overflow.start_marker_persistence(),
        "a stale worker must not release the newer generation's worker claim"
    );
    assert!(
        !overflow.marker_barrier_complete(),
        "a stale worker must not publish its outcome into the newer generation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_overflow_marker_workers_preserve_new_generation_claim() {
    assert_stale_marker_worker_preserves_new_generation(Ok(())).await;
    assert_stale_marker_worker_preserves_new_generation(Err(
        AccountDeliveryRecoveryMarkerError::Closed,
    ))
    .await;
    assert_stale_marker_worker_preserves_new_generation(Err(
        AccountDeliveryRecoveryMarkerError::Retryable,
    ))
    .await;
}

#[test]
fn notification_restart_backoff_caps_and_resets_after_healthy_runtime() {
    let mut backoff = RelayNotificationRestartBackoff::default();

    assert_eq!(
        backoff.delay_after_failure(Duration::ZERO),
        RELAY_NOTIFICATION_RESTART_INITIAL_BACKOFF
    );
    assert_eq!(
        backoff.delay_after_failure(Duration::ZERO),
        RELAY_NOTIFICATION_RESTART_INITIAL_BACKOFF.saturating_mul(2)
    );
    for _ in 0..16 {
        let _ = backoff.delay_after_failure(Duration::ZERO);
    }
    assert_eq!(
        backoff.delay_after_failure(Duration::ZERO),
        RELAY_NOTIFICATION_RESTART_MAX_BACKOFF
    );
    assert_eq!(
        backoff.delay_after_failure(RELAY_NOTIFICATION_RESTART_HEALTHY_RUNTIME),
        RELAY_NOTIFICATION_RESTART_INITIAL_BACKOFF
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notification_consumer_reports_lag_without_silently_ending() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay);
    let (notifications, receiver) = broadcast::channel(1);
    let _ = notifications.send(RelayPoolNotification::Shutdown);
    let _ = notifications.send(RelayPoolNotification::Shutdown);

    let outcome = run_relay_notification_consumer(
        test_notification_stream(receiver),
        relay_plane.inner.transport.adapter.clone(),
    )
    .await;

    assert_eq!(
        outcome.exit,
        RelayNotificationConsumerExit::Lagged(1),
        "a broadcast overrun must be an explicit recovery trigger"
    );

    let resumed = run_relay_notification_consumer(
        outcome.receiver,
        relay_plane.inner.transport.adapter.clone(),
    )
    .await;
    assert_eq!(
        resumed.exit,
        RelayNotificationConsumerExit::Shutdown,
        "the retained notification after the lag must still be consumed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoned_notification_lane_counts_queued_loss_for_only_its_account() {
    let sdk = NostrSdkRelayClient::multi_account();
    let alice_keys = nostr::prelude::Keys::generate();
    let bob_keys = nostr::prelude::Keys::generate();
    let alice = MemberId::new(alice_keys.public_key().to_bytes().to_vec());
    let bob = MemberId::new(bob_keys.public_key().to_bytes().to_vec());
    let alice_client = sdk
        .register_account(alice.clone(), Arc::new(alice_keys))
        .await
        .unwrap();
    sdk.register_account(bob.clone(), Arc::new(bob_keys))
        .await
        .unwrap();
    let alice_loss = sdk.notification_loss_for_account(&alice).await.unwrap();
    let bob_loss = sdk.notification_loss_for_account(&bob).await.unwrap();
    let source = SdkRelayNotificationSource {
        client: alice_client,
    };
    let pending = AtomicU64::new(3);
    let failed_worker = tokio::spawn(async { panic!("forced event worker failure") });
    assert!(failed_worker.await.unwrap_err().is_panic());
    let outcome =
        abandoned_notification_lane(Box::pin(futures::stream::empty()), &pending, &source);
    assert_eq!(outcome.exit, RelayNotificationConsumerExit::Lagged(3));
    assert_eq!(
        outcome.lag_bounds,
        NostrNotificationLossBounds::account_wide(NostrNotificationLossFloor::Unbounded),
        "an account context with no REQ has no floor"
    );
    assert_eq!(alice_loss.borrow().as_ref().unwrap().cumulative_skipped, 3);
    assert!(bob_loss.borrow().is_none());

    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice_adapter = plane.account_adapter(alice.clone(), relay.clone());
    let bob_adapter = plane.account_adapter(bob, relay);
    recover_relay_notification_forwarder_scoped(
        &plane.inner.transport,
        outcome.exit,
        outcome.lag_bounds,
        Some(&alice),
    );
    assert_eq!(
        alice_adapter
            .pending_delivery_overflow()
            .unwrap()
            .notification_losses,
        1
    );
    assert!(bob_adapter.pending_delivery_overflow().is_none());
}

struct QueuedWorkerFailureSource {
    sender: broadcast::Sender<RelayPoolNotification>,
    subscriptions: AtomicUsize,
    notifications_queued: AtomicUsize,
    loss: NostrSdkRelayClient,
    hook: Arc<NotificationWorkerFailureHook>,
}

impl QueuedWorkerFailureSource {
    fn new(loss: NostrSdkRelayClient) -> Self {
        Self::with_hook(loss, 8, true)
    }

    /// The worker holds its first notification, then keeps working. The
    /// receiver buffer matches the SDK client's per-receiver notifications.
    fn busy(loss: NostrSdkRelayClient) -> Self {
        Self::with_hook(loss, 4096, false)
    }

    fn with_hook(loss: NostrSdkRelayClient, capacity: usize, fail_once: bool) -> Self {
        Self {
            sender: broadcast::channel(capacity).0,
            subscriptions: AtomicUsize::new(0),
            notifications_queued: AtomicUsize::new(0),
            loss,
            hook: Arc::new(NotificationWorkerFailureHook {
                entered: Notify::new(),
                release: Notify::new(),
                fail_once: AtomicBool::new(fail_once),
                stall_once: AtomicBool::new(!fail_once),
            }),
        }
    }

    fn send_notice(&self) {
        self.sender
            .send(RelayPoolNotification::Message {
                relay_url: RelayUrl::parse("wss://relay.example").unwrap(),
                message: Box::new(RelayMessage::Notice("queued test notification".into())),
            })
            .expect("supervisor has an active receiver");
    }
}

impl RelayNotificationSource for QueuedWorkerFailureSource {
    fn notifications(&self) -> RelayNotificationStream {
        self.subscriptions.fetch_add(1, Ordering::SeqCst);
        test_notification_stream(self.sender.subscribe())
    }

    fn is_shutdown(&self) -> bool {
        false
    }

    fn record_loss(&self, skipped: u64) -> NostrNotificationLossBounds {
        self.loss.record_notification_gap(skipped);
        self.loss.notification_loss_bounds()
    }

    fn receiver_replaced(&self) {
        self.loss.notification_receiver_replaced();
    }

    fn worker_failure_hook(&self) -> Option<Arc<NotificationWorkerFailureHook>> {
        Some(self.hook.clone())
    }

    fn notification_queued(&self) {
        self.notifications_queued.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_notification_worker_latches_queued_loss_for_only_its_account() {
    let sdk = NostrSdkRelayClient::multi_account();
    let alice_keys = nostr::prelude::Keys::generate();
    let bob_keys = nostr::prelude::Keys::generate();
    let alice = MemberId::new(alice_keys.public_key().to_bytes().to_vec());
    let bob = MemberId::new(bob_keys.public_key().to_bytes().to_vec());
    let alice_client = sdk
        .register_account(alice.clone(), Arc::new(alice_keys))
        .await
        .unwrap();
    sdk.register_account(bob.clone(), Arc::new(bob_keys))
        .await
        .unwrap();
    let mut alice_loss = sdk.notification_loss_for_account(&alice).await.unwrap();
    let bob_loss = sdk.notification_loss_for_account(&bob).await.unwrap();

    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice_adapter = plane.account_adapter(alice.clone(), relay.clone());
    let bob_adapter = plane.account_adapter(bob, relay);
    let source = Arc::new(QueuedWorkerFailureSource::new(alice_client));
    let supervisor = spawn_relay_notification_supervisor_scoped(
        source.clone(),
        plane.inner.transport.clone(),
        Some(alice),
    );

    timeout(Duration::from_secs(2), async {
        while source.subscriptions.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the supervised consumer subscribes");
    source.send_notice();
    timeout(Duration::from_secs(2), source.hook.entered.notified())
        .await
        .expect("the real event worker takes its first notification");
    source.send_notice();
    source.send_notice();
    timeout(Duration::from_secs(2), async {
        while source.notifications_queued.load(Ordering::SeqCst) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("two more notifications enter the consumer's queue");
    source.hook.release.notify_one();

    timeout(Duration::from_secs(2), async {
        loop {
            alice_loss.changed().await.unwrap();
            if alice_loss
                .borrow_and_update()
                .as_ref()
                .is_some_and(|gap| gap.cumulative_skipped >= 3)
            {
                break;
            }
        }
    })
    .await
    .expect("worker panic latches the in-flight and queued loss");
    assert_eq!(alice_loss.borrow().as_ref().unwrap().cumulative_skipped, 3);
    assert!(bob_loss.borrow().is_none());
    timeout(Duration::from_secs(2), async {
        while alice_adapter
            .pending_delivery_overflow()
            .is_none_or(|overflow| overflow.notification_losses == 0)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("supervisor signals account recovery from the real loss exit");
    assert!(bob_adapter.pending_delivery_overflow().is_none());
    // The supervisor records the account's loss before it updates its health
    // counters, possibly on another thread.
    let health = &plane.inner.transport.notification_forwarder_health;
    timeout(Duration::from_secs(2), async {
        while health.snapshot().lagged_notifications < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("supervisor counts the lost notifications");
    assert_eq!(health.snapshot().lagged_notifications, 3);

    source.sender.send(RelayPoolNotification::Shutdown).unwrap();
    timeout(Duration::from_secs(2), supervisor)
        .await
        .expect("supervisor stops after the replacement observes shutdown")
        .unwrap();
    sdk.shutdown_accounts().await;
}

/// A catch-up rebuild replays every stored event inside the lookback window:
/// a raw relay copy of each one, plus a deduplicated delivery for events this
/// SDK client has not seen. A busy event worker must absorb that replay.
/// Declaring it notification loss would cost the account a comparison
/// recovery pass for history it is receiving anyway (the nightly 1024-message
/// backlog journeys).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn busy_notification_worker_absorbs_rebuild_replay_without_loss() {
    use nostr_sdk::prelude::{EventBuilder, Keys, Tag};

    // Unseen replay of a 1024-message backlog: delivery plus raw copy each.
    const REPLAYED_NOTIFICATIONS: usize = 2 * 1024;
    let sdk = NostrSdkRelayClient::multi_account();
    let alice_keys = Keys::generate();
    let alice = MemberId::new(alice_keys.public_key().to_bytes().to_vec());
    let alice_client = sdk
        .register_account(alice.clone(), Arc::new(alice_keys))
        .await
        .unwrap();
    let alice_loss = sdk.notification_loss_for_account(&alice).await.unwrap();
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice_adapter = plane.account_adapter(alice.clone(), relay);
    let source = Arc::new(QueuedWorkerFailureSource::busy(alice_client));
    let supervisor = spawn_relay_notification_supervisor_scoped(
        source.clone(),
        plane.inner.transport.clone(),
        Some(alice),
    );
    timeout(Duration::from_secs(2), async {
        while source.subscriptions.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the supervised consumer subscribes");
    source.send_notice();
    timeout(Duration::from_secs(2), source.hook.entered.notified())
        .await
        .expect("the event worker is busy with its first notification");

    let stored = EventBuilder::new(Kind::MlsGroupMessage, "stored group message")
        .tags([Tag::custom("h", [hex::encode([0xD4; 32])])])
        .finalize(&Keys::generate())
        .expect("sign stored group event");
    let relay_url = RelayUrl::parse("wss://relay.example").unwrap();
    let subscription_id = SubscriptionId::new("rebuilt-group-subscription");
    for _ in 0..REPLAYED_NOTIFICATIONS {
        source
            .sender
            .send(RelayPoolNotification::Message {
                relay_url: relay_url.clone(),
                message: Box::new(RelayMessage::Event {
                    subscription_id: std::borrow::Cow::Owned(subscription_id.clone()),
                    event: std::borrow::Cow::Owned(stored.clone()),
                }),
            })
            .expect("supervisor has an active receiver");
    }
    source
        .sender
        .send(RelayPoolNotification::Message {
            relay_url,
            message: Box::new(RelayMessage::eose(subscription_id)),
        })
        .expect("supervisor has an active receiver");

    let health = &plane.inner.transport.notification_forwarder_health;
    timeout(Duration::from_secs(10), async {
        while health.snapshot().lag_incidents == 0
            && source.notifications_queued.load(Ordering::SeqCst) < REPLAYED_NOTIFICATIONS + 2
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the consumer admits the replay or reports loss");
    assert_eq!(
        health.snapshot().lag_incidents,
        0,
        "an ordinary rebuild replay is not notification loss"
    );
    assert!(alice_loss.borrow().is_none());
    assert!(
        alice_adapter.pending_delivery_overflow().is_none(),
        "the account delivery route stays open"
    );

    source.hook.release.notify_one();
    supervisor.abort();
    let _ = supervisor.await;
    sdk.shutdown_accounts().await;
}

#[tokio::test(start_paused = true)]
async fn notification_consumer_exit_closes_only_account_delivery() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let account_adapter = relay_plane.account_adapter(account, relay.clone());
    let mut directory_events = relay_plane.subscribe_directory_events();

    recover_relay_notification_forwarder(
        &relay_plane.inner.transport,
        RelayNotificationConsumerExit::Closed,
    );

    assert!(
        timeout(Duration::from_secs(1), account_adapter.receive())
            .await
            .expect("account receiver should close promptly")
            .expect("closed account receiver is not an adapter error")
            .is_none(),
        "closing the producer must drive the account worker into its existing reconnect path"
    );
    assert!(
        timeout(Duration::from_millis(20), directory_events.recv())
            .await
            .is_err(),
        "account receiver loss must not invalidate the independent directory receiver"
    );

    let health = relay_plane
        .inner
        .transport
        .notification_forwarder_health
        .snapshot();
    assert_eq!(health.restarts, 1);
    assert_eq!(health.unexpected_exits, 1);
    assert_eq!(health.lag_incidents, 0);

    let message = group_event("outbound-during-recovery", &[0xD4; 32])
        .to_transport_message()
        .unwrap();
    account_adapter
        .publish(TransportPublishRequest {
            account_id: MemberId::new(vec![0xA1; 32]),
            message,
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: vec![0xD4; 32],
                endpoints: vec![TransportEndpoint("wss://relay.example".into())],
            },
            required_acks: 0,
        })
        .await
        .expect("inbound recovery must not take the outbound publisher down");
}

/// A lag means only that the consumer fell behind; the live subscriptions
/// did not fail. The account keeps its route, gets one control record per
/// loss generation, and the loss carries the lowest REQ floor of its lags.
#[tokio::test(start_paused = true)]
async fn notification_lag_keeps_account_delivery_open_and_bounds_the_loss() {
    use NostrNotificationLossFloor::{Since, Unbounded};
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let other = MemberId::new(vec![0xB2; 32]);
    let transport_group_id = vec![0xD4; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let adapter = relay_plane.account_adapter(account.clone(), relay.clone());
    let other_adapter = relay_plane.account_adapter(other, relay.clone());
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(1_699_999_000)),
        })
        .await
        .unwrap();
    let transport = &relay_plane.inner.transport;
    let lag = |skipped, floor| {
        recover_relay_notification_forwarder_scoped(
            transport,
            RelayNotificationConsumerExit::Lagged(skipped),
            NostrNotificationLossBounds::account_wide(floor),
            Some(&account),
        )
    };

    lag(7, Since(1_699_999_500));
    lag(2, Since(1_699_999_000));
    let Some(AccountDeliveryReceive::Overflow(overflow)) =
        timeout(Duration::from_secs(1), adapter.receive_account_delivery())
            .await
            .unwrap()
            .unwrap()
    else {
        panic!("a lag enqueues the generation's control record");
    };
    assert_eq!(overflow.dropped, 0);
    assert_eq!(overflow.notification_losses, 2);
    assert_eq!(overflow.notification_floor, Some(1_699_999_000));
    assert!(
        adapter.try_receive_account_delivery().is_none(),
        "one control record per loss generation"
    );
    assert!(other_adapter.pending_delivery_overflow().is_none());

    // A later router delivery still reaches the same adapter. Source replay
    // admission is independent of the account queue's loss generation.
    let later = group_event("delivered-after-lag", &transport_group_id);
    relay_plane.route_account_delivery_for_test(router_group_delivery(
        &account,
        GroupId::new(vec![0xC3; 32]),
        later.clone(),
    ));
    let Some(AccountDeliveryReceive::Delivery(delivery)) =
        timeout(Duration::from_secs(1), adapter.receive_account_delivery())
            .await
            .expect("the route stays open after a lag")
            .unwrap()
    else {
        panic!("later inbound is an ordinary delivery");
    };
    assert_eq!(
        delivery.message.id,
        later.to_transport_message().unwrap().id
    );

    // An unknown floor makes the generation's bound unknown for good.
    lag(1, Unbounded);
    lag(1, Since(1_700_000_000));
    let pending = adapter.pending_delivery_overflow().unwrap();
    assert_eq!(pending.notification_losses, 4);
    assert_eq!(pending.notification_floor, None);

    let health = transport.notification_forwarder_health.snapshot();
    assert_eq!(health.lag_incidents, 4);
    assert_eq!(health.lagged_notifications, 11);
    assert_eq!(
        health.restarts, 4,
        "each lag restarts the consumer on its receiver"
    );
    assert_eq!(health.unexpected_exits, 0);
    relay_plane.shutdown().await;
}

/// Each lag carries its SDK context's floor per route. The generation keeps
/// the lowest floor per route across its lags, until a loss whose routes are
/// unknown (a shared receiver, staged replay) makes it loss on every route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notification_lag_keeps_each_routes_lowest_floor_for_its_generation() {
    use NostrNotificationLossFloor::{Since, Unbounded};
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let adapter = relay_plane.account_adapter(account.clone(), relay.clone());
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: vec![0xD4; 32],
                endpoints: vec![endpoint],
                retained_since: None,
            }],
            since: Some(Timestamp(1_000)),
        })
        .await
        .unwrap();
    let group = DeliveryRoute::Group([0xD4; 32]);
    let lag = |routes: Option<&[(DeliveryRoute, u64)]>, floor| {
        relay_plane.simulate_routed_notification_lag_for_test(
            &account,
            1,
            NostrNotificationLossBounds {
                floor,
                routes: routes.map(|routes| routes.iter().copied().collect()),
            },
        );
    };

    lag(
        Some(&[(DeliveryRoute::Inbox, 900), (group, 1_200)]),
        Since(900),
    );
    lag(Some(&[(group, 1_100)]), Since(1_100));
    let overflow = adapter.pending_delivery_overflow().unwrap();
    assert_eq!(overflow.notification_floor, Some(900));
    assert_eq!(
        adapter.notification_loss_routes(&overflow),
        Some(vec![(DeliveryRoute::Inbox, 900), (group, 1_100)])
    );
    // Another generation's routes say nothing about this one.
    let earlier = AccountDeliveryOverflow {
        generation: overflow.generation.wrapping_sub(1),
        ..overflow
    };
    assert_eq!(adapter.notification_loss_routes(&earlier), None);

    lag(None, Since(1_300));
    assert_eq!(adapter.notification_loss_routes(&overflow), None);
    lag(Some(&[(group, 1_000)]), Since(1_000));
    assert_eq!(
        adapter.notification_loss_routes(&overflow),
        None,
        "unknown routes stay unknown for the generation"
    );

    // An unbounded lag reaches every route from the start.
    lag(None, Unbounded);
    assert_eq!(
        adapter
            .pending_delivery_overflow()
            .unwrap()
            .notification_floor,
        None
    );
}

/// The worker drops its client, and with it the account queue, before it
/// reopens or retires. A control record still queued there dies with it, and
/// `signal_queued` would keep `finish_recovery` from ever clearing the
/// generation, so the next route carries the signal instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_route_carries_a_control_record_that_died_with_its_queue() {
    for retire_first in [false, true] {
        let relay = Arc::new(RecordingRelayClient::default());
        let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
        let account = MemberId::new(vec![0xA1; 32]);
        let first = relay_plane.account_adapter(account.clone(), relay.clone());
        relay_plane.simulate_notification_lag_for_test(
            &account,
            1,
            NostrNotificationLossFloor::Since(10),
        );
        assert!(first.delivery_overflow_signal_outstanding());
        drop(first);
        if retire_first {
            relay_plane
                .deactivate_account_context(&account)
                .await
                .unwrap();
        }

        let next = relay_plane.account_adapter(account.clone(), relay.clone());
        let Some(AccountDeliveryReceive::Overflow(overflow)) = next.try_receive_account_delivery()
        else {
            panic!("retire_first={retire_first}: the next route carries the signal");
        };
        assert_eq!(overflow.notification_losses, 1);
        assert!(
            next.try_receive_account_delivery().is_none(),
            "retire_first={retire_first}: one control record per generation"
        );
        next.notification_loss_persisted(overflow);
        assert!(
            next.finish_delivery_overflow_recovery(overflow).is_some(),
            "retire_first={retire_first}: the generation can clear"
        );
        relay_plane.shutdown().await;
    }
}

/// A predecessor whose receiver is still alive keeps its own control record,
/// so a new route gets no duplicate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_predecessor_keeps_its_control_record() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let first = relay_plane.account_adapter(account.clone(), relay.clone());
    relay_plane.simulate_notification_lag_for_test(
        &account,
        1,
        NostrNotificationLossFloor::Since(10),
    );
    let second = relay_plane.account_adapter(account, relay);
    assert!(second.try_receive_account_delivery().is_none());
    assert!(matches!(
        first.try_receive_account_delivery(),
        Some(AccountDeliveryReceive::Overflow(_))
    ));
    assert!(!second.delivery_overflow_signal_outstanding());
    relay_plane.shutdown().await;
}

/// A scoped supervisor charges the floor its source read at the lag, and the
/// shared forwarder, whose receiver spans accounts, charges none.
#[tokio::test(start_paused = true)]
async fn supervised_notification_lag_charges_the_source_floor() {
    // This test runs the plane's shared notification consumer itself.
    let relay = Arc::new(RecordingRelayClient::without_relay_messages());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = relay_plane.account_adapter(account.clone(), relay.clone());
    let source = Arc::new(TestNotificationSource::lag_once_with_floor(
        NostrNotificationLossFloor::Since(1_234),
    ));
    let supervisor = spawn_relay_notification_supervisor_scoped(
        source.clone(),
        relay_plane.inner.transport.clone(),
        Some(account.clone()),
    );
    timeout(Duration::from_secs(2), async {
        while adapter.pending_delivery_overflow().is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the preloaded overrun is a lag");
    let overflow = adapter.pending_delivery_overflow().unwrap();
    assert_eq!(overflow.notification_losses, 1);
    assert_eq!(overflow.notification_floor, Some(1_234));
    source.send(RelayPoolNotification::Shutdown);
    timeout(Duration::from_secs(1), supervisor)
        .await
        .unwrap()
        .unwrap();

    let shared_source = Arc::new(TestNotificationSource::lag_once_with_floor(
        NostrNotificationLossFloor::Since(1_234),
    ));
    let shared_account = MemberId::new(vec![0xB2; 32]);
    let shared_adapter = relay_plane.account_adapter(shared_account, relay);
    let shared = spawn_relay_notification_supervisor(
        shared_source.clone(),
        relay_plane.inner.transport.clone(),
    );
    timeout(Duration::from_secs(2), async {
        while shared_adapter.pending_delivery_overflow().is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the shared overrun is a lag");
    assert_eq!(
        shared_adapter
            .pending_delivery_overflow()
            .unwrap()
            .notification_floor,
        None
    );
    shared_source.send(RelayPoolNotification::Shutdown);
    timeout(Duration::from_secs(1), shared)
        .await
        .unwrap()
        .unwrap();
    relay_plane.shutdown().await;
}

fn issued_id(relay: &RecordingRelayClient, wanted: impl Fn(&NostrSubscription) -> bool) -> String {
    relay
        .subscriptions
        .lock()
        .unwrap()
        .iter()
        .find(|subscription| wanted(subscription))
        .expect("the REQ was issued")
        .subscription_id()
}

fn assert_same_loss(actual: AccountDeliveryOverflow, expected: AccountDeliveryOverflow) {
    // Elapsed time and queue depth are diagnostics, not new loss demand.
    assert_eq!(
        AccountDeliveryOverflow {
            elapsed_ms: 0,
            queue_depth: 0,
            ..actual
        },
        AccountDeliveryOverflow {
            elapsed_ms: 0,
            queue_depth: 0,
            ..expected
        }
    );
}

/// A relay can answer a REQ as soon as it is sent, before any task of the
/// plane has run. The plane reads its injected client's relay messages from
/// construction, so it hears that answer and the REQ finishes.
#[tokio::test]
async fn an_answer_sent_before_the_plane_first_yields_finishes_its_req() {
    let relay =
        crate::test_support::CountingClient::new(crate::test_support::PublishScript::Accept);
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = relay_plane.account_adapter(account.clone(), relay.clone());
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account,
            inbox_endpoints: vec![TransportEndpoint("wss://relay.example".into())],
            group_subscriptions: Vec::new(),
            since: Some(Timestamp(1_699_999_000)),
        })
        .await
        .unwrap();
    relay.messages.handled().await;
    assert!(adapter.account_subscription_eose().await.complete());
    relay_plane.shutdown().await;
}

/// A relay the plane heard connect before it issued a REQ there answers that
/// REQ in the serial the adapter issued: its count streams from the REQ, even
/// when the EOSE comes seconds later. Heard only after the REQ, the
/// connection would restart the REQ as a reconnect does, and its count would
/// stream only from the EOSE.
#[tokio::test]
async fn a_relay_connected_before_its_req_counts_from_the_req() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let endpoint = TransportEndpoint("wss://relay.example".into());
    relay.messages.connect(&endpoint);
    relay.messages.handled().await;
    let adapter = relay_plane.account_adapter(account.clone(), relay.clone());
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account,
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: Vec::new(),
            since: Some(Timestamp(1_699_999_000)),
        })
        .await
        .unwrap();
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let issued = now();
    while now() <= issued {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let subscribed = relay.subscriptions.lock().unwrap().clone();
    relay
        .send_eose(&endpoint, subscribed[0].subscription_id())
        .await;
    let status = adapter.replay_admission().await;
    let count = status
        .sources()
        .find_map(|source| {
            source
                .endpoints()
                .find_map(|endpoint| endpoint.live_count())
        })
        .expect("the EOSE counted");
    assert!(count.requested_at <= issued);
    assert_eq!(count.live_from, count.requested_at);
    drop(status);
    relay_plane.shutdown().await;
}

/// A lag's loss stays retained across elapsed time: the plane fetches no
/// history of its own, mints no fresh control record and keeps the cursor
/// sealed, and a raw EOSE cannot certify the generation the receiver lost.
#[tokio::test(start_paused = true)]
async fn lag_loss_stays_fenced_across_time() {
    use transport_nostr_adapter::ReplayRestart;

    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let endpoint = TransportEndpoint("wss://relay.example/".into());
    let adapter = relay_plane.account_adapter(account.clone(), relay.clone());
    adapter.open_transport_cursor(Some(OPENED_CURSOR));
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: Vec::new(),
            since: Some(Timestamp(1_699_999_000)),
        })
        .await
        .unwrap();
    relay_plane.simulate_notification_lag_for_test(
        &account,
        1,
        NostrNotificationLossFloor::Since(1_699_999_000),
    );
    // The SDK frontier reports the same lag to replay admission as a
    // receiver-loss boundary on every relay, ahead of any later frame.
    assert!(
        relay_plane
            .inner
            .transport
            .adapter
            .observe_replay_epoch(
                Some(&account),
                &endpoint,
                [2, 1],
                ReplayRestart::ReceiverLoss
            )
            .await
    );
    let original = adapter.pending_delivery_overflow().unwrap();
    let subscribed = relay.subscriptions.lock().unwrap().clone();
    let settle = Duration::from_secs(31);
    tokio::time::sleep(settle).await;
    let candidate = Some(OPENED_CURSOR + 2_000);
    assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
    let retained = adapter.pending_delivery_overflow().unwrap();
    assert_same_loss(retained, original);
    assert_eq!(retained.dropped, 0);
    let mut controls = 0;
    while let Some(received) = adapter.try_receive_account_delivery() {
        let AccountDeliveryReceive::Overflow(loss) = received else {
            panic!("a lag cannot manufacture a delivery");
        };
        assert_same_loss(loss, retained);
        controls += 1;
    }
    assert!(controls > 0, "the consumer receives the retained loss");
    for _ in 0..4 {
        tokio::time::sleep(settle + Duration::from_millis(1)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
        assert_same_loss(adapter.pending_delivery_overflow().unwrap(), retained);
        assert!(adapter.try_receive_account_delivery().is_none());
        assert!(!adapter.account_subscription_eose().await.complete());
    }
    relay
        .send_eose(&endpoint, subscribed[0].subscription_id())
        .await;
    assert_eq!(
        relay_plane
            .inner
            .transport
            .adapter
            .subscription_endpoint_eose(&subscribed[0].subscription_id(), &endpoint)
            .await,
        Some(false),
        "raw EOSE cannot certify the lost generation"
    );
    assert!(!adapter.account_subscription_eose().await.complete());
    assert_eq!(*relay.subscriptions.lock().unwrap(), subscribed);
    relay_plane.shutdown().await;
}

#[async_trait::async_trait]
impl DirectoryRelayFetcher for RecordingRelayClient {
    async fn fetch_directory_events(
        &self,
        _request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        Ok(Vec::new())
    }
}

#[derive(Default)]
struct RecordingRelayClient {
    /// What its relays send the plane. These plane tests place each EOSE and
    /// CLOSED themselves, so it answers no REQ on its own.
    messages: Arc<crate::test_support::ScriptedRelayMessages>,
    /// The plane gets no relay messages from this client: the test feeds the
    /// plane's notification consumer itself.
    no_relay_messages: bool,
    subscriptions: StdMutex<Vec<NostrSubscription>>,
    unsubscribed: StdMutex<Vec<NostrSubscription>>,
    unsubscribed_accounts: StdMutex<Vec<MemberId>>,
}

impl RecordingRelayClient {
    fn without_relay_messages() -> Self {
        Self {
            no_relay_messages: true,
            ..Self::default()
        }
    }

    /// `endpoint` ends its stored events for the REQ `id`; returns once the
    /// plane has handled it.
    async fn send_eose(&self, endpoint: &TransportEndpoint, id: impl AsRef<str>) {
        self.messages.eose(endpoint, id.as_ref());
        self.messages.handled().await;
    }

    /// `endpoint` closes the REQ `id`, giving `reason`; returns once the
    /// plane has handled it.
    async fn send_closed(&self, endpoint: &TransportEndpoint, id: impl AsRef<str>, reason: &str) {
        self.messages.closed(endpoint, id.as_ref(), reason);
        self.messages.handled().await;
    }
}

struct TestNotificationSource {
    sender: broadcast::Sender<RelayPoolNotification>,
    subscriptions: AtomicUsize,
    preload_lag: bool,
    panic_first: AtomicBool,
    /// Reported for every recorded loss, as an SDK account context reports
    /// its REQ floor.
    lag_floor: NostrNotificationLossFloor,
    shutdown: AtomicBool,
}

impl TestNotificationSource {
    fn steady() -> Self {
        Self {
            sender: broadcast::channel(1).0,
            subscriptions: AtomicUsize::new(0),
            preload_lag: false,
            panic_first: AtomicBool::new(false),
            lag_floor: NostrNotificationLossFloor::Unbounded,
            shutdown: AtomicBool::new(false),
        }
    }

    fn lag_once() -> Self {
        Self::lag_once_with_floor(NostrNotificationLossFloor::Unbounded)
    }

    fn lag_once_with_floor(lag_floor: NostrNotificationLossFloor) -> Self {
        Self {
            sender: broadcast::channel(1).0,
            subscriptions: AtomicUsize::new(0),
            preload_lag: true,
            panic_first: AtomicBool::new(false),
            lag_floor,
            shutdown: AtomicBool::new(false),
        }
    }

    fn panic_once() -> Self {
        Self {
            sender: broadcast::channel(1).0,
            subscriptions: AtomicUsize::new(0),
            preload_lag: false,
            panic_first: AtomicBool::new(true),
            lag_floor: NostrNotificationLossFloor::Unbounded,
            shutdown: AtomicBool::new(false),
        }
    }

    fn send(&self, notification: RelayPoolNotification) {
        // Like the SDK pool, mark shutdown before broadcasting it: a consumer
        // that still had queued work reports the shutdown as a lag, and the
        // supervisor then stops on the source's shutdown state.
        if matches!(notification, RelayPoolNotification::Shutdown) {
            self.shutdown.store(true, Ordering::SeqCst);
        }
        self.sender
            .send(notification)
            .expect("test supervisor should have an active notification receiver");
    }
}

impl TestNotificationSource {
    fn client_notifications(&self) -> DirectoryNotificationStream {
        if self.panic_first.swap(false, Ordering::SeqCst) {
            panic!("injected notification consumer panic");
        }
        let receiver = self.sender.subscribe();
        if self.subscriptions.fetch_add(1, Ordering::SeqCst) == 0 && self.preload_lag {
            let relay_url = RelayUrl::parse("wss://relay.example").unwrap();
            let notice = || RelayPoolNotification::Message {
                relay_url: relay_url.clone(),
                message: Box::new(RelayMessage::Notice("preloaded notification".into())),
            };
            let _ = self.sender.send(notice());
            let _ = self.sender.send(notice());
        }
        test_directory_stream(receiver)
    }
}

impl RelayNotificationSource for TestNotificationSource {
    fn notifications(&self) -> RelayNotificationStream {
        tag_test_stream(self.client_notifications())
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    fn record_loss(&self, _skipped: u64) -> NostrNotificationLossBounds {
        NostrNotificationLossBounds::account_wide(self.lag_floor)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aborted_scoped_supervisors_release_health_across_account_restarts() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::with_subscription_rebuild_lookback(Duration::from_secs(30));
    let alice = MemberId::new(vec![0xA1; 32]);
    let bob = MemberId::new(vec![0xB2; 32]);
    let running_count = &plane
        .inner
        .transport
        .notification_forwarder_health
        .running_count;

    for _ in 0..3 {
        let _alice_adapter = plane.account_adapter(alice.clone(), relay.clone());
        let _bob_adapter = plane.account_adapter(bob.clone(), relay.clone());
        let source = Arc::new(TestNotificationSource::steady());
        let mut forwarders = plane
            .inner
            .transport
            .account_notification_forwarders
            .lock()
            .await;
        assert!(
            forwarders
                .insert(
                    alice.clone(),
                    spawn_relay_notification_supervisor_scoped(
                        source.clone(),
                        plane.inner.transport.clone(),
                        Some(alice.clone()),
                    ),
                )
                .is_none()
        );
        assert!(
            forwarders
                .insert(
                    bob.clone(),
                    spawn_relay_notification_supervisor_scoped(
                        source.clone(),
                        plane.inner.transport.clone(),
                        Some(bob.clone()),
                    ),
                )
                .is_none()
        );
        drop(forwarders);
        timeout(Duration::from_secs(2), async {
            while running_count.load(Ordering::SeqCst) != 2
                || source.subscriptions.load(Ordering::SeqCst) != 2
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both scoped supervisors start");

        plane.deactivate_account_context(&alice).await.unwrap();
        timeout(Duration::from_secs(2), async {
            while running_count.load(Ordering::SeqCst) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborting Alice releases only her supervisor count");
        assert!(plane.relay_health().await.notification_forwarder_running);
        assert!(
            plane
                .inner
                .transport
                .account_notification_forwarders
                .lock()
                .await
                .get(&bob)
                .is_some_and(|handle| !handle.is_finished())
        );

        plane.deactivate_account_context(&bob).await.unwrap();
        timeout(Duration::from_secs(2), async {
            while running_count.load(Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborting the last account releases the running count");
        assert!(!plane.relay_health().await.notification_forwarder_running);
    }

    plane.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn notification_supervisor_restarts_after_consumer_panic() {
    // This test runs the plane's shared notification consumer itself.
    let relay = Arc::new(RecordingRelayClient::without_relay_messages());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account_adapter = relay_plane.account_adapter(MemberId::new(vec![0xA1; 32]), relay);
    let source = Arc::new(TestNotificationSource::panic_once());
    let supervisor =
        spawn_relay_notification_supervisor(source.clone(), relay_plane.inner.transport.clone());

    timeout(Duration::from_secs(2), async {
        loop {
            let health = relay_plane
                .inner
                .transport
                .notification_forwarder_health
                .snapshot();
            if health.panics == 1 && source.subscriptions.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("a panicked consumer should be observed and replaced");

    assert!(
        timeout(Duration::from_secs(1), account_adapter.receive())
            .await
            .unwrap()
            .unwrap()
            .is_none(),
        "panic recovery must propagate producer death to the account receiver"
    );
    let recovered = relay_plane
        .inner
        .transport
        .notification_forwarder_health
        .snapshot();
    assert!(recovered.running);
    assert_eq!(recovered.restarts, 1);
    assert_eq!(recovered.panics, 1);
    assert_eq!(recovered.unexpected_exits, 1);

    source.send(RelayPoolNotification::Shutdown);
    timeout(Duration::from_secs(1), supervisor)
        .await
        .expect("normal shutdown should stop the replacement consumer")
        .unwrap();
    let stopped = relay_plane
        .inner
        .transport
        .notification_forwarder_health
        .snapshot();
    assert!(!stopped.running);
    assert_eq!(
        stopped.restarts, 1,
        "normal shutdown must not be counted as another restart"
    );
}

#[tokio::test(start_paused = true)]
async fn clean_sdk_shutdown_stays_terminal_across_spawn_router_reentry() {
    let relay_plane = MarmotRelayPlane::with_subscription_rebuild_lookback(Duration::from_secs(30));
    let relay = Arc::new(RecordingRelayClient::default());
    let keys = nostr::prelude::Keys::generate();
    let account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
    let existing_adapter = relay_plane.account_adapter(account_id.clone(), relay.clone());
    relay_plane
        .set_transport_signer(&account_id, Arc::new(keys))
        .await
        .unwrap();

    timeout(Duration::from_secs(1), async {
        while !relay_plane
            .inner
            .transport
            .notification_forwarder_health
            .snapshot()
            .running
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("SDK notification supervisor should start");

    relay_plane
        .inner
        .transport
        .sdk_relay_client
        .as_ref()
        .unwrap()
        .shutdown_accounts()
        .await;
    timeout(Duration::from_secs(1), async {
        loop {
            let forwarder = relay_plane
                .inner
                .transport
                .account_notification_forwarders
                .lock()
                .await;
            if forwarder
                .get(&account_id)
                .is_some_and(JoinHandle::is_finished)
            {
                break;
            }
            drop(forwarder);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("supervisor should finish after clean pool shutdown");

    let before = relay_plane
        .inner
        .transport
        .notification_forwarder_health
        .snapshot();
    relay_plane.account_adapter(MemberId::new(vec![0xB2; 32]), relay);
    let after = relay_plane
        .inner
        .transport
        .notification_forwarder_health
        .snapshot();

    assert_eq!(before.unexpected_exits, 0);
    assert_eq!(after.unexpected_exits, 0);
    assert_eq!(after.restarts, 0);
    assert!(
        relay_plane
            .inner
            .transport
            .account_notification_forwarders
            .lock()
            .await
            .get(&account_id)
            .is_some_and(JoinHandle::is_finished),
        "a terminal SDK pool must not be respawned"
    );
    assert!(
        timeout(Duration::from_millis(50), existing_adapter.receive())
            .await
            .is_err(),
        "re-entering spawn_router after clean shutdown must not close existing account senders"
    );

    relay_plane.shutdown().await;
}

#[async_trait]
impl NostrRelayClient for RecordingRelayClient {
    fn relay_notification_source(
        &self,
    ) -> Option<Arc<dyn transport_nostr_adapter::NostrRelayNotificationSource>> {
        if self.no_relay_messages {
            return None;
        }
        Some(self.messages.clone())
    }

    async fn reply_sent_nothing(
        &self,
        _account: Option<&MemberId>,
        _endpoint: &TransportEndpoint,
        subscription_id: &str,
    ) -> bool {
        self.messages.reply_sent_nothing(subscription_id)
    }

    async fn publish_event_for_account(
        &self,
        _account_id: &MemberId,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        self.publish_event(endpoints, event, required_acks).await
    }
    async fn subscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        for endpoint in subscription.endpoints() {
            self.messages.connect(endpoint);
        }
        self.subscriptions.lock().unwrap().push(subscription);
        Ok(())
    }

    async fn unsubscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        self.unsubscribed.lock().unwrap().push(subscription);
        Ok(())
    }

    async fn unsubscribe_account(
        &self,
        account_id: &MemberId,
        _replacements: &[NostrSubscription],
    ) -> Result<(), TransportAdapterError> {
        self.unsubscribed_accounts
            .lock()
            .unwrap()
            .push(account_id.clone());
        Ok(())
    }

    async fn publish_event(
        &self,
        _endpoints: &[TransportEndpoint],
        _event: &NostrTransportEvent,
        _required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        Ok(NostrPublishOutcome {
            message_id: None,
            accepted: Vec::<TransportEndpointReceipt>::new(),
            failed: Vec::<TransportEndpointFailure>::new(),
        })
    }
}

struct BlockingDirectoryFetcher {
    fetch_count: AtomicUsize,
    started: Notify,
    release: Notify,
    events: Vec<DirectoryRelayEventRecord>,
}

#[async_trait]
impl DirectoryRelayFetcher for BlockingDirectoryFetcher {
    async fn fetch_directory_events(
        &self,
        _request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        self.fetch_count.fetch_add(1, Ordering::SeqCst);
        // `notify_one` keeps a permit, so neither side can miss the other on a
        // multi-thread runtime.
        self.started.notify_one();
        self.release.notified().await;
        Ok(self.events.clone())
    }
}

#[derive(Default)]
struct RecordingDirectoryFetcher {
    fetch_count: AtomicUsize,
    requests: StdMutex<Vec<DirectoryFetchRequest>>,
}

#[async_trait]
impl DirectoryRelayFetcher for RecordingDirectoryFetcher {
    async fn fetch_directory_events(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        self.fetch_count.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().unwrap().push(request);
        Ok(Vec::new())
    }
}

#[derive(Default)]
struct PanicOnceDirectoryFetcher {
    panicked: AtomicBool,
}

#[async_trait]
impl DirectoryRelayFetcher for PanicOnceDirectoryFetcher {
    async fn fetch_directory_events(
        &self,
        _request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        if !self.panicked.swap(true, Ordering::SeqCst) {
            panic!("injected directory fetch panic");
        }
        Ok(Vec::new())
    }
}

fn relay_plane_with_directory_fetcher(
    relay: Arc<dyn NostrRelayClient>,
    directory_fetcher: Arc<dyn DirectoryRelayFetcher>,
) -> MarmotRelayPlane {
    MarmotRelayPlane::from_adapter(
        Some(Duration::from_secs(30)),
        NostrTransportAdapter::new(relay),
        None,
        None,
        None,
        directory_fetcher,
        // These plane tests drive an in-process `MockRelay` at loopback.
        RelaySafetyPolicy::with_allow_loopback(true),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_plane_rejects_invalid_relay_endpoints_before_subscribing() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let alice_adapter = relay_plane.account_adapter(alice.clone(), relay.clone());

    let err = alice_adapter
        .activate_account(TransportAccountActivation {
            account_id: alice,
            inbox_endpoints: vec![TransportEndpoint("https://relay.example".into())],
            group_subscriptions: Vec::new(),
            since: None,
        })
        .await
        .expect_err("invalid relay endpoint should be rejected");

    assert!(err.to_string().contains("invalid relay endpoint"));
    assert!(relay.subscriptions.lock().unwrap().is_empty());
}

#[test]
fn notification_trigger_endpoints_use_the_relay_safety_policy() {
    let plane = MarmotRelayPlane::with_subscription_rebuild_lookback(Duration::from_secs(30));
    let err = plane
        .sanitize_relay_endpoints(
            vec![TransportEndpoint("wss://169.254.169.254".into())],
            "notification trigger publish",
        )
        .expect_err("peer-controlled link-local relay hint must be rejected");

    assert!(err.contains("host is not a public address"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsafe_group_routes_isolated() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account_id = MemberId::new(vec![0xA1; 32]);
    let adapter = plane.account_adapter(account_id.clone(), relay.clone());
    let safe = TransportEndpoint("wss://relay.example".into());
    let unsafe_endpoints = vec![
        TransportEndpoint("wss://relay.onion".into()),
        TransportEndpoint("ws://relay.onion".into()),
        TransportEndpoint("wss://127.0.0.1".into()),
        TransportEndpoint("not a url".into()),
    ];
    let groups: Vec<_> = (0..3)
        .map(|id| TransportGroupSubscription {
            group_id: GroupId::new(vec![id; 16]),
            transport_group_id: vec![id; 32],
            endpoints: match id {
                0 => vec![safe.clone()],
                1 => [unsafe_endpoints.clone(), vec![safe.clone()]].concat(),
                _ => unsafe_endpoints.clone(),
            },
            retained_since: None,
        })
        .collect();
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account_id.clone(),
            inbox_endpoints: vec![safe.clone()],
            group_subscriptions: groups.clone(),
            since: None,
        })
        .await
        .unwrap();
    adapter
        .sync_account_groups(TransportGroupSync {
            account_id: account_id.clone(),
            group_subscriptions: groups.clone(),
            since: None,
        })
        .await
        .unwrap();
    let subscriptions = relay.subscriptions.lock().unwrap().clone();
    // The two usable groups share the safe relay, so one batch carries both.
    assert_eq!(subscriptions.len(), 2, "inbox and one batch");
    let batch = subscriptions
        .iter()
        .find(|subscription| subscription.is_group_route())
        .expect("the usable groups' batch");
    for (id, usable) in [(0, true), (1, true), (2, false)] {
        assert_eq!(batch.carries_group(&GroupId::new(vec![id; 16])), usable);
    }
    for subscription in subscriptions {
        assert_eq!(subscription.endpoints(), std::slice::from_ref(&safe));
    }

    for group in groups {
        let all_unsafe = group.endpoints == unsafe_endpoints;
        let admitted = adapter.recovery_admitted_endpoints(&group.endpoints);
        assert_eq!(
            admitted,
            if all_unsafe {
                vec![]
            } else {
                vec![safe.0.clone()]
            }
        );
        let request = TransportPublishRequest {
            account_id: account_id.clone(),
            message: group_event("filtered", &group.transport_group_id)
                .to_transport_message()
                .unwrap(),
            target: TransportPublishTarget::Group {
                group_id: group.group_id,
                transport_group_id: group.transport_group_id,
                endpoints: group.endpoints,
            },
            required_acks: 1,
        };
        let offered = request.target.endpoints().to_vec();
        let result = plane
            .inner
            .relay_safety
            .admit_publish_request(request, None);
        let refused = |failures: &[TransportEndpointFailure]| {
            failures
                .iter()
                .map(|failure| failure.endpoint.clone())
                .collect::<Vec<_>>()
        };
        if all_unsafe {
            let Err(TransportAdapterError::PublishEndpoints(failure)) = result else {
                panic!("a group with no safe relay fails with each refusal: {result:?}");
            };
            assert_eq!(refused(&failure.endpoint_failures), unsafe_endpoints);
        } else {
            let (admitted, failures) = result.unwrap();
            assert_eq!(admitted.target.endpoints(), std::slice::from_ref(&safe));
            assert_eq!(
                refused(&failures),
                offered
                    .into_iter()
                    .filter(|endpoint| endpoint != &safe)
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn recovery_route_cap_and_aliases() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(None, relay.clone());
    let adapter = plane.account_adapter(MemberId::new(vec![1; 32]), relay);
    let mut endpoints = vec![TransportEndpoint("wss://relay.onion".into())];
    endpoints.extend((0..20).map(|i| TransportEndpoint(format!("wss://relay{i}.example/"))));
    endpoints.push(TransportEndpoint(" wss://RELAY0.example/ ".into()));
    let group = TransportGroupSubscription {
        group_id: GroupId::new(vec![1; 16]),
        transport_group_id: vec![2; 32],
        endpoints: endpoints.clone(),
        retained_since: None,
    };
    let sync = plane
        .inner
        .relay_safety
        .sanitize_group_sync(TransportGroupSync {
            account_id: adapter.account_id().clone(),
            group_subscriptions: vec![group],
            since: None,
        })
        .unwrap();
    assert_eq!(sync.group_subscriptions[0].endpoints.len(), 16);
    let admitted = adapter.recovery_admitted_endpoints(&endpoints);
    let mut expected: Vec<_> = endpoints[1..17]
        .iter()
        .map(|endpoint| endpoint.0.clone())
        .collect();
    expected.push(" wss://RELAY0.example/ ".into());
    expected.sort();
    assert_eq!(admitted, expected);
    assert_eq!(endpoints.len(), 22, "signed route remains unchanged");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_plane_deduplicates_canonical_relay_endpoints() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let group_id = GroupId::new(vec![0xC3; 32]);
    let alice_adapter = relay_plane.account_adapter(alice.clone(), relay.clone());

    alice_adapter
        .activate_account(TransportAccountActivation {
            account_id: alice,
            inbox_endpoints: vec![
                TransportEndpoint(" wss://relay.example ".into()),
                TransportEndpoint("wss://relay.example".into()),
            ],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id,
                transport_group_id: vec![0xD4; 32],
                endpoints: vec![
                    TransportEndpoint("wss://relay.example/".into()),
                    TransportEndpoint("wss://relay.example/".into()),
                ],
                retained_since: None,
            }],
            since: None,
        })
        .await
        .unwrap();

    let subscriptions = relay.subscriptions.lock().unwrap().clone();
    assert!(subscriptions.iter().all(|subscription| match subscription {
        NostrSubscription::AccountInbox { endpoints, .. }
        | NostrSubscription::Group { endpoints, .. }
        | NostrSubscription::GroupBatch { endpoints, .. } => endpoints.len() == 1,
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_telemetry_reflects_activation_through_the_plane() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let group_id = GroupId::new(vec![0xC3; 32]);
    let alice_adapter = relay_plane.account_adapter(alice.clone(), relay.clone());

    alice_adapter
        .activate_account(TransportAccountActivation {
            account_id: alice,
            inbox_endpoints: vec![TransportEndpoint("wss://relay.example".into())],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id,
                transport_group_id: vec![0xD4; 32],
                endpoints: vec![TransportEndpoint("wss://relay.example".into())],
                retained_since: None,
            }],
            since: None,
        })
        .await
        .unwrap();

    let telemetry = relay_plane.relay_telemetry().await;
    // The single shared adapter records subscription lifecycle and the
    // initial-sync gate as soon as an account activates, so the bundled
    // snapshot is populated without any relay traffic.
    assert_eq!(telemetry.metrics.active_accounts, 1);
    assert!(telemetry.metrics.subscriptions_created >= 2);
    assert!(telemetry.sync.tracked_subscriptions >= 2);
    // No SDK relay client is wired in this unit harness.
    assert!(!telemetry.health.sdk_backed);
    // No relay copies were observed, so spread stays empty (no URLs leak).
    assert_eq!(telemetry.delivery_spread.spread.sample_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settled_activation_uses_diff() {
    for full_reply in [false, true] {
        let relay = Arc::new(RecordingRelayClient::default());
        let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
        let account = MemberId::new(vec![0xA1; 32]);
        let adapter = plane.account_adapter(account.clone(), relay.clone());
        let endpoint = TransportEndpoint("wss://relay.example".into());
        let mut activation = TransportAccountActivation {
            account_id: account,
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: Vec::new(),
            since: Some(Timestamp(100)),
        };
        adapter.activate_account(activation.clone()).await.unwrap();
        // The relay connected as the REQ went out; the plane restarts the
        // REQ's count when it hears that, so it must hear it before the
        // relay's events, as it would on the wire.
        relay.messages.handled().await;
        let issued = relay.subscriptions.lock().unwrap().clone();
        for subscription in issued {
            if full_reply {
                // A physical full reply ends current input without proving the
                // original window. Reusing that REQ must not wait for the rest.
                for index in 0..500_u64 {
                    let mut id = [0_u8; 32];
                    id[..8].copy_from_slice(&index.to_be_bytes());
                    plane
                        .inner
                        .transport
                        .adapter
                        .observe_relay_event(
                            &id,
                            &endpoint,
                            Some(&subscription.subscription_id()),
                            100 + index,
                        )
                        .await;
                }
            }
            relay
                .send_eose(&endpoint, subscription.subscription_id())
                .await;
        }
        if full_reply {
            assert!(
                !adapter.account_subscription_eose().await.complete(),
                "full current input is not whole-query coverage"
            );
        }
        adapter.activate_account(activation.clone()).await.unwrap();
        assert_eq!(relay.subscriptions.lock().unwrap().len(), 1);
        assert_eq!(relay.unsubscribed_accounts.lock().unwrap().len(), 1);
        activation
            .group_subscriptions
            .push(TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 16]),
                transport_group_id: vec![0xD4; 32],
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            });
        adapter.activate_account(activation.clone()).await.unwrap();
        assert_eq!(
            relay.subscriptions.lock().unwrap().len(),
            2,
            "only the added route"
        );
        assert_eq!(relay.unsubscribed_accounts.lock().unwrap().len(), 1);
        activation.since = None;
        for expected in [4, 6] {
            let issued = relay.subscriptions.lock().unwrap().clone();
            for subscription in issued {
                relay
                    .send_eose(&endpoint, subscription.subscription_id())
                    .await;
            }
            adapter.activate_account(activation.clone()).await.unwrap();
            assert_eq!(
                relay.subscriptions.lock().unwrap().len(),
                expected,
                "full replay must reissue"
            );
        }
        plane.shutdown().await;
    }
}

#[test]
fn telemetry_rollup_reshapes_and_joins_per_relay_snapshots() {
    use transport_nostr_adapter::{HistogramBucket, RelayDeliveryStats, RelayLatencyStats};

    let hist = |count: u64| DurationHistogramSnapshot {
        buckets: vec![HistogramBucket {
            upper_bound_ms: 50,
            count,
        }],
        overflow_count: 0,
        sum_ms: count.saturating_mul(50),
    };

    let spread = RelayDeliverySpread {
        observed: 5,
        corroborated: 4,
        single_source: 1,
        spread: hist(3),
        per_relay: vec![
            RelayDeliveryStats {
                relay_index: 0,
                delivered_first: 3,
                delivered_later: 1,
            },
            RelayDeliveryStats {
                relay_index: 1,
                delivered_first: 0,
                delivered_later: 2,
            },
        ],
    };
    let sync = RelaySyncSnapshot {
        tracked_subscriptions: 2,
        synced_subscriptions: 1,
        first_event: hist(2),
        eose: hist(2),
        per_relay: vec![
            RelayLatencyStats {
                relay_index: 0,
                first_event: hist(1),
                eose: hist(1),
            },
            RelayLatencyStats {
                relay_index: 2,
                first_event: hist(1),
                eose: hist(1),
            },
        ],
        refusals: Vec::new(),
    };
    let metrics = NostrAdapterMetrics {
        publish_attempts: 4,
        publish_successes: 3,
        publish_failures: 1,
        reconciliation_attempts: 7,
        reconciliation_order_unproven_passes: 2,
        activations_full: 8,
        activations_degraded: 3,
        activations_failed: 1,
        group_syncs_full: 13,
        group_syncs_degraded: 5,
        group_syncs_failed: 2,
        read_back_requests: 9,
        read_back_found: 4,
        ..NostrAdapterMetrics::default()
    };
    let health = RelayPlaneHealth {
        connection_attempts: 6,
        connection_successes: 5,
        ..RelayPlaneHealth::default()
    };

    let rollup = rollup_from_snapshots(spread, sync, metrics, health, None);

    // Union of per-relay indices {0,1,2}, ascending.
    assert_eq!(
        rollup
            .relays
            .iter()
            .map(|entry| entry.relay_index)
            .collect::<Vec<_>>(),
        vec![0, 1, 2]
    );

    // Index 0: both delivery and latency rows present.
    let relay0 = &rollup.relays[0];
    assert_eq!(relay0.delivery_count(), 4);
    assert_eq!(relay0.redundant_count(), 1);
    assert_eq!(relay0.first_deliverer_rate(), Some(0.75));
    assert_eq!(relay0.first_event_latency.sample_count(), 1);

    // Index 1: delivery only -> empty latency histograms.
    let relay1 = &rollup.relays[1];
    assert_eq!(relay1.delivery_count(), 2);
    assert_eq!(relay1.first_deliverer_rate(), Some(0.0));
    assert_eq!(relay1.eose_latency.sample_count(), 0);

    // Index 2: latency only -> zero delivery counts.
    let relay2 = &rollup.relays[2];
    assert_eq!(relay2.delivery_count(), 0);
    assert_eq!(relay2.first_deliverer_rate(), None);
    assert_eq!(relay2.eose_latency.sample_count(), 1);

    // Population-level and device-wide fields carry through.
    assert_eq!(rollup.cross_relay_spread.sample_count(), 3);
    assert_eq!(rollup.messages_corroborated, 4);
    assert_eq!(rollup.messages_single_source, 1);
    assert_eq!(rollup.connection_attempts, 6);
    assert_eq!(rollup.connection_successes, 5);
    assert_eq!(rollup.publish_successes, 3);
    assert_eq!(rollup.reconciliation_attempts, 7);
    assert_eq!(rollup.reconciliation_order_unproven_passes, 2);
    assert_eq!(rollup.activations_full, 8);
    assert_eq!(rollup.activations_degraded, 3);
    assert_eq!(rollup.activations_failed, 1);
    assert_eq!(rollup.group_syncs_full, 13);
    assert_eq!(rollup.group_syncs_degraded, 5);
    assert_eq!(rollup.group_syncs_failed, 2);
    assert_eq!(rollup.read_back_requests, 9);
    assert_eq!(rollup.read_back_found, 4);
    assert_eq!(rollup.observed_reorg_rate(), None);
}

#[test]
fn rollup_observed_reorg_rate_uses_folded_engine_metrics() {
    let rollup = RelayTelemetryRollup {
        engine: Some(EngineReorgMetrics {
            settles: 8,
            post_settle_reorgs: 2,
            reorg_lateness_ms: DurationHistogramSnapshot::default(),
        }),
        ..RelayTelemetryRollup::default()
    };
    assert_eq!(rollup.observed_reorg_rate(), Some(0.25));

    // Engine present but with no settles yet: rate is undefined, not 0/0.
    let empty_engine = RelayTelemetryRollup {
        engine: Some(EngineReorgMetrics::default()),
        ..RelayTelemetryRollup::default()
    };
    assert_eq!(empty_engine.observed_reorg_rate(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn telemetry_rollup_is_empty_without_observed_relay_traffic() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let rollup = relay_plane.telemetry_rollup(None).await;
    assert!(rollup.relays.is_empty());
    assert_eq!(rollup.cross_relay_spread.sample_count(), 0);
    assert!(rollup.engine.is_none());
}

/// Stands in for the app's export configuration, which is either opted in
/// or not; `config.rs` tests what makes it so.
struct TestExportGate(bool);

impl RelayExportGate for TestExportGate {
    fn export_allowed(&self) -> bool {
        self.0
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_label_resolution_is_gated_behind_opt_in() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let alice_adapter = relay_plane.account_adapter(alice.clone(), relay.clone());

    alice_adapter
        .activate_account(TransportAccountActivation {
            account_id: alice,
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: Vec::new(),
            since: None,
        })
        .await
        .unwrap();

    // Not opted in: no relay-identity resolution at all.
    assert!(
        relay_plane
            .resolve_relay_labels(&TestExportGate(false))
            .await
            .is_none()
    );

    // Opted in: the export boundary resolves the opaque index for the
    // activated inbox endpoint back to its relay URL.
    let resolution = relay_plane
        .resolve_relay_labels(&TestExportGate(true))
        .await
        .expect("opt-in resolves labels");
    assert!(!resolution.is_empty());
    assert!(
        resolution
            .label_for(transport_nostr_adapter::RelayIndex(0))
            .is_some()
    );
}

/// Wait until a second identical fetch has joined the in-flight one.
async fn wait_for_directory_waiter(plane: &MarmotRelayPlane) {
    timeout(Duration::from_secs(2), async {
        while plane.relay_health().await.directory_coalesced_waiters < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the second fetch joins the in-flight one");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_fetches_coalesce_identical_inflight_requests() {
    let relay = Arc::new(RecordingRelayClient::default());
    let event = DirectoryRelayEventRecord {
        endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        event: group_event("33", &[0x44; 32]),
    };
    let directory_fetcher = Arc::new(BlockingDirectoryFetcher {
        fetch_count: AtomicUsize::new(0),
        started: Notify::new(),
        release: Notify::new(),
        events: vec![event.clone()],
    });
    let relay_plane = relay_plane_with_directory_fetcher(relay, directory_fetcher.clone());
    let endpoints = vec![TransportEndpoint(" wss://relay.example ".into())];
    let query = DirectoryEventQuery::new(0, vec!["11".repeat(32)], 12);

    let first_plane = relay_plane.clone();
    let first_endpoints = endpoints.clone();
    let first_query = query.clone();
    let first = tokio::spawn(async move {
        first_plane
            .fetch_directory_events(first_endpoints, vec![first_query])
            .await
    });
    directory_fetcher.started.notified().await;

    let second_plane = relay_plane.clone();
    let second = tokio::spawn(async move {
        second_plane
            .fetch_directory_events(endpoints, vec![query])
            .await
    });
    wait_for_directory_waiter(&relay_plane).await;
    directory_fetcher.release.notify_one();

    assert_eq!(first.await.unwrap().unwrap(), vec![event.clone()]);
    assert_eq!(second.await.unwrap().unwrap(), vec![event]);
    assert_eq!(directory_fetcher.fetch_count.load(Ordering::SeqCst), 1);

    let health = relay_plane.relay_health().await;
    assert_eq!(health.directory_inflight_fetches, 0);
    assert_eq!(health.directory_completed_fetches, 1);
    assert_eq!(health.directory_coalesced_waiters, 1);
    assert_eq!(health.directory_failed_fetches, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_completion_coalesces_and_survives_waiter_cancellation() {
    let fetcher = Arc::new(BlockingDirectoryFetcher {
        fetch_count: AtomicUsize::new(0),
        started: Notify::new(),
        release: Notify::new(),
        events: Vec::new(),
    });
    let plane = relay_plane_with_directory_fetcher(
        Arc::new(RecordingRelayClient::default()),
        fetcher.clone(),
    );
    let endpoints = vec![TransportEndpoint("wss://relay.example".into())];
    let queries = vec![DirectoryEventQuery::new(0, vec!["11".repeat(32)], 12)];
    let first_plane = plane.clone();
    let first_endpoints = endpoints.clone();
    let first_queries = queries.clone();
    let first = tokio::spawn(async move {
        first_plane
            .fetch_directory_events_with_completion(first_endpoints, first_queries)
            .await
    });
    let second_plane = plane.clone();
    let second = tokio::spawn(async move {
        second_plane
            .fetch_directory_events_with_completion(endpoints, queries)
            .await
    });
    timeout(Duration::from_secs(2), async {
        loop {
            if plane.relay_health().await.directory_coalesced_waiters == 1
                && fetcher.fetch_count.load(Ordering::SeqCst) == 1
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(plane.relay_health().await.directory_inflight_fetches, 1);
    first.abort();
    let _ = first.await;
    fetcher.release.notify_one();
    let outcome = timeout(Duration::from_secs(2), second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        !outcome.complete,
        "a legacy fetcher must not claim authoritative completion"
    );
    let health = plane.relay_health().await;
    assert_eq!(health.directory_inflight_fetches, 0);
    assert_eq!(health.directory_failed_fetches, 1);
    assert_eq!(health.directory_completed_fetches, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_fetch_owner_cancellation_does_not_orphan_waiters() {
    let relay = Arc::new(RecordingRelayClient::default());
    let event = DirectoryRelayEventRecord {
        endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        event: group_event("44", &[0x55; 32]),
    };
    let directory_fetcher = Arc::new(BlockingDirectoryFetcher {
        fetch_count: AtomicUsize::new(0),
        started: Notify::new(),
        release: Notify::new(),
        events: vec![event.clone()],
    });
    let relay_plane = relay_plane_with_directory_fetcher(relay, directory_fetcher.clone());
    let endpoints = vec![TransportEndpoint("wss://relay.example".into())];
    let query = DirectoryEventQuery::new(0, vec!["11".repeat(32)], 12);

    let first_plane = relay_plane.clone();
    let first_endpoints = endpoints.clone();
    let first_query = query.clone();
    let first = tokio::spawn(async move {
        first_plane
            .fetch_directory_events(first_endpoints, vec![first_query])
            .await
    });
    directory_fetcher.started.notified().await;

    let second_plane = relay_plane.clone();
    let second = tokio::spawn(async move {
        second_plane
            .fetch_directory_events(endpoints, vec![query])
            .await
    });
    wait_for_directory_waiter(&relay_plane).await;
    first.abort();
    let _ = first.await;
    directory_fetcher.release.notify_one();

    assert_eq!(second.await.unwrap().unwrap(), vec![event]);
    assert_eq!(directory_fetcher.fetch_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        relay_plane.relay_health().await.directory_coalesced_waiters,
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_fetch_cancels_when_final_waiter_leaves() {
    use tokio::sync::watch;

    struct CancellableDirectoryFetcher {
        fetch_count: AtomicUsize,
        active_fetches: Arc<AtomicUsize>,
        dropped_tx: watch::Sender<usize>,
        started: Notify,
        release: Notify,
    }

    struct ActiveDropGuard {
        active: Arc<AtomicUsize>,
        dropped_tx: watch::Sender<usize>,
    }

    impl Drop for ActiveDropGuard {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::SeqCst);
            self.dropped_tx.send_modify(|count| *count += 1);
        }
    }

    #[async_trait]
    impl DirectoryRelayFetcher for CancellableDirectoryFetcher {
        async fn fetch_directory_events(
            &self,
            _request: DirectoryFetchRequest,
        ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            self.active_fetches.fetch_add(1, Ordering::SeqCst);
            let _guard = ActiveDropGuard {
                active: self.active_fetches.clone(),
                dropped_tx: self.dropped_tx.clone(),
            };
            self.started.notify_one();
            self.release.notified().await;
            Ok(Vec::new())
        }
    }

    for with_completion in [false, true] {
        let (dropped_tx, mut dropped_rx) = watch::channel(0usize);
        let fetcher = Arc::new(CancellableDirectoryFetcher {
            fetch_count: AtomicUsize::new(0),
            active_fetches: Arc::new(AtomicUsize::new(0)),
            dropped_tx,
            started: Notify::new(),
            release: Notify::new(),
        });
        let plane = relay_plane_with_directory_fetcher(
            Arc::new(RecordingRelayClient::default()),
            fetcher.clone(),
        );
        let endpoints = vec![TransportEndpoint("wss://relay.example".into())];
        let queries = vec![DirectoryEventQuery::new(0, vec!["11".repeat(32)], 12)];

        let spawn_fetch = |plane: MarmotRelayPlane,
                           endpoints: Vec<TransportEndpoint>,
                           queries: Vec<DirectoryEventQuery>| {
            tokio::spawn(async move {
                if with_completion {
                    plane
                        .fetch_directory_events_with_completion(endpoints, queries)
                        .await
                        .map(|outcome| outcome.records)
                } else {
                    plane.fetch_directory_events(endpoints, queries).await
                }
            })
        };

        let first = spawn_fetch(plane.clone(), endpoints.clone(), queries.clone());
        fetcher.started.notified().await;
        let second = spawn_fetch(plane.clone(), endpoints.clone(), queries.clone());
        wait_for_directory_waiter(&plane).await;

        // Dropping one waiter leaves the second waiter attached: the shared
        // fetch must remain active.
        first.abort();
        let _ = first.await;
        tokio::task::yield_now().await;
        assert_eq!(fetcher.active_fetches.load(Ordering::SeqCst), 1);
        assert_eq!(plane.relay_health().await.directory_inflight_fetches, 1);

        // Dropping the final waiter immediately removes the key and cancels
        // the underlying fetch task.
        second.abort();
        let _ = second.await;
        assert_eq!(plane.relay_health().await.directory_inflight_fetches, 0);
        timeout(
            Duration::from_secs(2),
            dropped_rx.wait_for(|count| *count >= 1),
        )
        .await
        .expect("final waiter drop must cancel the shared directory fetch")
        .unwrap();
        assert_eq!(fetcher.active_fetches.load(Ordering::SeqCst), 0);

        // A subsequent request for the same key starts fresh.
        let third = spawn_fetch(plane.clone(), endpoints, queries);
        fetcher.started.notified().await;
        fetcher.release.notify_one();
        assert!(third.await.unwrap().is_ok());
        assert_eq!(fetcher.fetch_count.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_plane_shutdown_cancels_and_joins_active_directory_fetches() {
    use tokio::sync::watch;

    struct ShutdownObservingFetcher {
        fetch_count: AtomicUsize,
        active_fetches: Arc<AtomicUsize>,
        started_tx: watch::Sender<usize>,
    }

    struct ActiveCounter(Arc<AtomicUsize>);
    impl Drop for ActiveCounter {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl DirectoryRelayFetcher for ShutdownObservingFetcher {
        async fn fetch_directory_events(
            &self,
            _request: DirectoryFetchRequest,
        ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            self.active_fetches.fetch_add(1, Ordering::SeqCst);
            let _active = ActiveCounter(self.active_fetches.clone());
            self.started_tx.send_modify(|count| *count += 1);
            std::future::pending::<()>().await;
            unreachable!()
        }
    }

    let (started_tx, mut started_rx) = watch::channel(0usize);
    let fetcher = Arc::new(ShutdownObservingFetcher {
        fetch_count: AtomicUsize::new(0),
        active_fetches: Arc::new(AtomicUsize::new(0)),
        started_tx,
    });
    let plane = relay_plane_with_directory_fetcher(
        Arc::new(RecordingRelayClient::default()),
        fetcher.clone(),
    );
    let endpoints = vec![TransportEndpoint("wss://relay.example".into())];
    let query = vec![DirectoryEventQuery::new(0, vec!["11".repeat(32)], 12)];

    let plain_waiter = tokio::spawn({
        let plane = plane.clone();
        let endpoints = endpoints.clone();
        let query = query.clone();
        async move { plane.fetch_directory_events(endpoints, query).await }
    });
    let strict_waiter = tokio::spawn({
        let plane = plane.clone();
        let endpoints = endpoints.clone();
        let query = query.clone();
        async move {
            plane
                .fetch_directory_events_with_completion(endpoints, query)
                .await
        }
    });
    timeout(
        Duration::from_secs(2),
        started_rx.wait_for(|count| *count >= 2),
    )
    .await
    .expect("both coalesced directory fetches started")
    .unwrap();
    assert_eq!(plane.relay_health().await.directory_inflight_fetches, 2);

    plane.shutdown().await;

    assert_eq!(
        fetcher.active_fetches.load(Ordering::SeqCst),
        0,
        "shutdown must cancel and join active coalesced directory fetches before returning"
    );
    assert_eq!(plane.relay_health().await.directory_inflight_fetches, 0);
    assert!(
        plain_waiter
            .await
            .unwrap()
            .expect_err("plain waiter receives shutdown error")
            .contains("shutting down")
    );
    assert!(
        strict_waiter
            .await
            .unwrap()
            .expect_err("strict waiter receives shutdown error")
            .contains("shutting down")
    );

    let after_shutdown = plane
        .fetch_directory_events(endpoints, query)
        .await
        .expect_err("post-shutdown directory fetch must fail immediately");
    assert!(after_shutdown.contains("shutting down"));
    assert_eq!(fetcher.fetch_count.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_fetch_final_waiter_cancellation_tears_down_real_relay_connection() {
    use futures::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    for with_completion in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let req_seen = Arc::new(Notify::new());
        let closed_or_disconnected = Arc::new(Notify::new());
        let req_seen_server = req_seen.clone();
        let closed_server = closed_or_disconnected.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            while let Some(item) = socket.next().await {
                match item {
                    Ok(Message::Text(text)) => {
                        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                        if frame[0] == "REQ" {
                            req_seen_server.notify_one();
                        } else if frame[0] == "CLOSE" {
                            closed_server.notify_one();
                            return;
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        let _ = socket.send(Message::Pong(payload)).await;
                    }
                    Ok(Message::Close(_)) | Err(_) => {
                        closed_server.notify_one();
                        return;
                    }
                    _ => {}
                }
            }
            closed_server.notify_one();
        });

        let plane = relay_plane_with_directory_fetcher(
            Arc::new(RecordingRelayClient::default()),
            Arc::new(NostrSdkDirectoryRelayFetcher::standalone()),
        );
        let query = vec![DirectoryEventQuery::new(0, vec!["11".repeat(32)], 4)];
        let waiter = tokio::spawn({
            let plane = plane.clone();
            let endpoint = endpoint.clone();
            let query = query.clone();
            async move {
                if with_completion {
                    let _ = plane
                        .fetch_directory_events_with_completion(vec![endpoint], query)
                        .await;
                } else {
                    let _ = plane.fetch_directory_events(vec![endpoint], query).await;
                }
            }
        });

        timeout(Duration::from_secs(5), req_seen.notified())
            .await
            .expect("relay received REQ");
        waiter.abort();
        let _ = waiter.await;
        assert_eq!(plane.relay_health().await.directory_inflight_fetches, 0);

        // Must tear down well before DIRECTORY_RELAY_FETCH_WAIT (3s).
        timeout(
            Duration::from_millis(1500),
            closed_or_disconnected.notified(),
        )
        .await
        .expect("final waiter cancellation must close the underlying relay connection");
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_fetch_panic_clears_inflight_entry_for_retry() {
    let relay = Arc::new(RecordingRelayClient::default());
    let directory_fetcher = Arc::new(PanicOnceDirectoryFetcher::default());
    let relay_plane = relay_plane_with_directory_fetcher(relay, directory_fetcher);
    let endpoints = vec![TransportEndpoint("wss://relay.example".into())];
    let queries = vec![DirectoryEventQuery::new(0, vec!["11".repeat(32)], 12)];

    let error = relay_plane
        .fetch_directory_events(endpoints.clone(), queries.clone())
        .await
        .expect_err("the injected panic should become a fetch error");
    assert_eq!(error, "directory fetch task failed");
    assert_eq!(
        relay_plane.relay_health().await.directory_inflight_fetches,
        0,
        "the panicked owner must release its coalescing key"
    );

    assert_eq!(
        relay_plane
            .fetch_directory_events(endpoints, queries)
            .await
            .expect("an identical fetch should retry after the panic"),
        Vec::new()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_fetches_reject_invalid_relay_endpoints_before_fetching() {
    let relay = Arc::new(RecordingRelayClient::default());
    let directory_fetcher = Arc::new(RecordingDirectoryFetcher::default());
    let relay_plane = relay_plane_with_directory_fetcher(relay, directory_fetcher.clone());

    let err = relay_plane
        .fetch_directory_events(
            vec![TransportEndpoint("https://relay.example".into())],
            vec![DirectoryEventQuery::new(0, vec!["11".repeat(32)], 12)],
        )
        .await
        .expect_err("invalid relay endpoint should be rejected");

    assert!(err.contains("invalid relay endpoint"));
    assert_eq!(directory_fetcher.fetch_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_fetches_reject_retired_relays_before_fetching() {
    let relay = Arc::new(RecordingRelayClient::default());
    let directory_fetcher = Arc::new(RecordingDirectoryFetcher::default());
    let relay_plane = relay_plane_with_directory_fetcher(relay, directory_fetcher.clone());
    let query = DirectoryEventQuery::new(0, vec!["11".repeat(32)], 12);

    for endpoint in ["wss://relay.nostr.band", "wss://RELAY.NOSTR.BAND./path"] {
        let err = relay_plane
            .fetch_directory_events(
                vec![TransportEndpoint(endpoint.into())],
                vec![query.clone()],
            )
            .await
            .expect_err("retired relay endpoint should be rejected");
        assert!(err.contains("retired"));
    }

    assert_eq!(directory_fetcher.fetch_count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_subscriptions_remain_account_scoped_for_shared_group_routes() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let bob = MemberId::new(vec![0xB2; 32]);
    let group_id = GroupId::new(vec![0xC3; 32]);
    let transport_group_id = vec![0xD4; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let alice_adapter = relay_plane.account_adapter(alice.clone(), relay.clone());
    let bob_adapter = relay_plane.account_adapter(bob.clone(), relay.clone());

    alice_adapter
        .activate_account(TransportAccountActivation {
            account_id: alice.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(10)),
        })
        .await
        .unwrap();
    bob_adapter
        .activate_account(TransportAccountActivation {
            account_id: bob.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(10)),
        })
        .await
        .unwrap();

    let subscriptions = relay.subscriptions.lock().unwrap().clone();
    let group_subscriptions = subscriptions
        .iter()
        .filter(|subscription| subscription.is_group_route())
        .collect::<Vec<_>>();
    assert_eq!(group_subscriptions.len(), 2);
    assert!(
        group_subscriptions
            .iter()
            .any(|subscription| subscription.account_id() == &alice)
    );
    assert!(
        group_subscriptions
            .iter()
            .any(|subscription| subscription.account_id() == &bob)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_group_event_is_delivered_to_each_matching_account_receiver() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let bob = MemberId::new(vec![0xB2; 32]);
    let group_id = GroupId::new(vec![0xC3; 32]);
    let transport_group_id = vec![0xD4; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let alice_adapter = relay_plane.account_adapter(alice.clone(), relay.clone());
    let bob_adapter = relay_plane.account_adapter(bob.clone(), relay.clone());
    let subscription = TransportGroupSubscription {
        group_id: group_id.clone(),
        transport_group_id: transport_group_id.clone(),
        endpoints: vec![endpoint.clone()],
        retained_since: None,
    };

    alice_adapter
        .activate_account(TransportAccountActivation {
            account_id: alice.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![subscription.clone()],
            since: None,
        })
        .await
        .unwrap();
    bob_adapter
        .activate_account(TransportAccountActivation {
            account_id: bob.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![subscription],
            since: None,
        })
        .await
        .unwrap();

    let event = group_event("11", &transport_group_id);
    let message_id = event.to_transport_message().unwrap().id;
    let subscriptions = relay.subscriptions.lock().unwrap().clone();
    for subscription in subscriptions
        .iter()
        .filter(|request| request.is_group_route())
    {
        let copy = NostrRelayEvent {
            endpoint: endpoint.clone(),
            subscription_id: Some(subscription.subscription_id()),
            event: event.clone(),
        };
        relay_plane
            .inner
            .transport
            .adapter
            .observe_relay_event(
                &hex::decode(&copy.event.id).unwrap(),
                &copy.endpoint,
                copy.subscription_id.as_deref(),
                copy.event.created_at,
            )
            .await;
        assert_eq!(
            relay_plane.handle_relay_event_for_test(copy).await.unwrap(),
            2
        );
    }
    assert!(alice_adapter.try_receive_account_delivery().is_none());
    assert!(bob_adapter.try_receive_account_delivery().is_none());
    for subscription in subscriptions {
        relay
            .send_eose(&endpoint, subscription.subscription_id())
            .await;
    }

    let alice_delivery = alice_adapter.receive().await.unwrap().unwrap();
    let bob_delivery = bob_adapter.receive().await.unwrap().unwrap();
    assert_eq!(alice_delivery.message.id, message_id);
    assert_eq!(bob_delivery.message.id, message_id);
    assert_eq!(alice_delivery.account_id, alice);
    assert_eq!(bob_delivery.account_id, bob);
    assert_eq!(alice_delivery.group_id_hint, Some(group_id.clone()));
    assert_eq!(bob_delivery.group_id_hint, Some(group_id));
    assert_eq!(alice_delivery.source.plane, TransportDeliveryPlane::Group);
    assert_eq!(bob_delivery.source.plane, TransportDeliveryPlane::Group);
    assert!(alice_adapter.try_receive_account_delivery().is_none());
    assert!(bob_adapter.try_receive_account_delivery().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_account_queue_spills_before_it_omits() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let transport_group_id = vec![0xD3; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    // The durable spill keeps two deliveries and reports every later one full.
    let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::new(AtomicUsize::new(0));
    let all_seen = Arc::new(tokio::sync::Notify::new());
    let spill = kept.clone();
    let seen_writer = seen.clone();
    let notify_seen = all_seen.clone();
    let store: AccountDeliverySpillStore = Arc::new(move |deliveries| {
        let mut spill = spill.lock().unwrap();
        let dispositions: Vec<_> = deliveries
            .iter()
            .map(|delivery| {
                if spill.len() < 2 {
                    spill.push(delivery.clone());
                    DeliverySpillDisposition::Stored
                } else {
                    DeliverySpillDisposition::Full
                }
            })
            .collect();
        if seen_writer.fetch_add(deliveries.len(), Ordering::SeqCst) + deliveries.len() >= 3 {
            notify_seen.notify_waiters();
        }
        Ok(dispositions)
    });
    let adapter = relay_plane.account_adapter_with_recovery_marker(
        alice.clone(),
        relay.clone(),
        None,
        Some(store),
    );
    adapter
        .activate_account(TransportAccountActivation {
            account_id: alice.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(1_699_999_900)),
        })
        .await
        .unwrap();

    for index in 0..ACCOUNT_DELIVERY_BUFFER + 3 {
        let mut event = group_event(&format!("alice-{index}"), &transport_group_id);
        event.created_at = 1_700_100_000_u64.saturating_sub(index as u64);
        event.id = event.computed_id();
        relay_plane.route_account_delivery_for_test(router_group_delivery(
            &alice,
            GroupId::new(vec![0xC3; 32]),
            event,
        ));
    }

    let settled = timeout(Duration::from_secs(5), async {
        loop {
            let notified = all_seen.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if seen.load(Ordering::SeqCst) >= 3 {
                break;
            }
            notified.await;
        }
        loop {
            let health = relay_plane.relay_health().await;
            if health.account_delivery_spilled == 2 && health.account_delivery_dropped == 1 {
                break health;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    let health = match settled {
        Ok(health) => health,
        Err(_) => {
            let health = relay_plane.relay_health().await;
            panic!(
                "spill did not settle: spilled={} dropped={} depth={} max_depth={}",
                health.account_delivery_spilled,
                health.account_delivery_dropped,
                health.account_delivery_queue_depth,
                health.account_delivery_max_queue_depth
            );
        }
    };
    assert_eq!(health.account_delivery_spill_already_seen, 0);
    assert_eq!(
        kept.lock()
            .unwrap()
            .iter()
            .map(|delivery| delivery.message.timestamp.0)
            .collect::<Vec<_>>(),
        [
            1_700_100_000 - ACCOUNT_DELIVERY_BUFFER as u64,
            1_700_100_000 - (ACCOUNT_DELIVERY_BUFFER as u64 + 1),
        ],
        "the durable spill retains the next two deliveries after the queued prefix"
    );
    assert!(
        adapter.delivery_loss_blocks_cursor(),
        "only the delivery the full spill could not keep becomes loss"
    );
}

fn router_group_delivery(
    account: &MemberId,
    group_id: GroupId,
    event: NostrTransportEvent,
) -> TransportDelivery {
    TransportDelivery {
        account_id: account.clone(),
        group_id_hint: Some(group_id),
        received_at: Timestamp(event.created_at),
        message: event.to_transport_message().unwrap(),
        source: TransportDeliverySource {
            transport: TransportSource(NOSTR_SOURCE.to_owned()),
            plane: TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: None,
            wire: None,
        },
    }
}

async fn fill_account_queue(
    relay_plane: &MarmotRelayPlane,
    adapter: &MarmotRelayPlaneAccountAdapter,
    account: &MemberId,
    extra: usize,
) {
    let transport_group_id = vec![0xD3; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(1_699_999_900)),
        })
        .await
        .unwrap();
    for index in 0..ACCOUNT_DELIVERY_BUFFER + extra {
        let mut event = group_event(&format!("fill-{index}"), &transport_group_id);
        event.created_at = 1_700_100_000_u64.saturating_sub(index as u64);
        event.id = event.computed_id();
        relay_plane.route_account_delivery_for_test(router_group_delivery(
            account,
            GroupId::new(vec![0xC3; 32]),
            event,
        ));
    }
}

/// A queue-loss generation carries the earliest wire `created_at` among the
/// deliveries it dropped, so recovery can bound what it must compare.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn router_drops_record_the_earliest_created_at_they_lost() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let marked = Arc::new(StdMutex::new(Vec::new()));
    let marker_updated = Arc::new(tokio::sync::Notify::new());
    let recorded = marked.clone();
    let notify_marker = marker_updated.clone();
    let marker: AccountDeliveryRecoveryMarker = Arc::new(move |_, dropped, earliest, routes| {
        recorded
            .lock()
            .unwrap()
            .push((dropped, earliest, routes.map(<[_]>::to_vec)));
        notify_marker.notify_waiters();
        Ok(())
    });
    let adapter = relay_plane.account_adapter_with_recovery_marker(
        alice.clone(),
        relay.clone(),
        Some(marker),
        None,
    );
    // Without a spill the three deliveries past the queue are dropped. They
    // are the oldest in the fill, and the last is the earliest.
    fill_account_queue(&relay_plane, &adapter, &alice, 3).await;
    let wait_for = |count: u64| {
        let marked = marked.clone();
        let marker_updated = marker_updated.clone();
        async move {
            timeout(Duration::from_secs(5), async {
                loop {
                    let notified = marker_updated.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if marked
                        .lock()
                        .unwrap()
                        .last()
                        .is_some_and(|(dropped, _, _)| *dropped >= count)
                    {
                        break;
                    }
                    notified.await;
                }
            })
            .await
            .expect("the dropped deliveries become a durable marker");
        }
    };
    wait_for(3).await;
    let earliest_fill = 1_700_100_000 - (ACCOUNT_DELIVERY_BUFFER as u64 + 2);
    // They all arrived on the fill's group route.
    let routes = vec![(DeliveryRoute::Group([0xD3; 32]), earliest_fill)];
    assert_eq!(
        marked.lock().unwrap().last().cloned(),
        Some((3, Some(earliest_fill), Some(routes.clone())))
    );
    // The worker reads the same routes for the generation it observed, and
    // none for another generation or token.
    let observed = adapter.pending_delivery_overflow().unwrap();
    assert_eq!(adapter.delivery_loss_routes(&observed), Some(routes));
    for other in [
        AccountDeliveryOverflow {
            generation: observed.generation.wrapping_sub(1),
            ..observed
        },
        AccountDeliveryOverflow {
            marker_token: observed.marker_token.wrapping_add(1),
            ..observed
        },
    ] {
        assert_eq!(adapter.delivery_loss_routes(&other), None);
    }

    // A dropped delivery recovery cannot place loses the generation's routes.
    let mut event = group_event("unplaced", &[0xD3; 32]);
    event.created_at = 1_700_200_000;
    event.id = event.computed_id();
    let mut unplaced = router_group_delivery(&alice, GroupId::new(vec![0xC3; 32]), event);
    unplaced.group_id_hint = None;
    relay_plane.route_account_delivery_for_test(unplaced);
    wait_for(4).await;
    assert_eq!(
        marked.lock().unwrap().last().cloned(),
        Some((4, Some(earliest_fill), None))
    );
    assert_eq!(adapter.delivery_loss_routes(&observed), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_spill_store_failures_are_retried_instead_of_lost() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let calls = Arc::new(AtomicUsize::new(0));
    let attempts = calls.clone();
    let store: AccountDeliverySpillStore = Arc::new(move |deliveries| {
        if attempts.fetch_add(1, Ordering::SeqCst) < 2 {
            return Err(AccountDeliveryRecoveryMarkerError::Retryable);
        }
        Ok(vec![DeliverySpillDisposition::Stored; deliveries.len()])
    });
    let adapter = relay_plane.account_adapter_with_recovery_marker(
        alice.clone(),
        relay.clone(),
        None,
        Some(store),
    );
    fill_account_queue(&relay_plane, &adapter, &alice, 1).await;

    wait_stored_spill_settled(&adapter).await;
    let health = relay_plane.relay_health().await;
    assert_eq!(health.account_delivery_spilled, 1);
    assert_eq!(health.account_delivery_dropped, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(!adapter.delivery_loss_blocks_cursor());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replaced_adapter_wakes_when_an_earlier_spill_write_commits() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    // The first writer's store waits until the adapter has been replaced.
    let gate = SpillGate::new();
    let gate_state = gate.state();
    let entered = Arc::new(tokio::sync::Notify::new());
    let notify_entered = entered.clone();
    let store: AccountDeliverySpillStore = Arc::new(move |deliveries| {
        notify_entered.notify_one();
        wait_spill_gate(&gate_state);
        Ok(vec![DeliverySpillDisposition::Stored; deliveries.len()])
    });
    let first = relay_plane.account_adapter_with_recovery_marker(
        alice.clone(),
        relay.clone(),
        None,
        Some(store.clone()),
    );
    fill_account_queue(&relay_plane, &first, &alice, 1).await;
    timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("the overflowed delivery is handed to the spill writer");
    assert!(first.delivery_loss_blocks_cursor());

    let replacement = relay_plane.account_adapter_with_recovery_marker(
        alice.clone(),
        relay.clone(),
        None,
        Some(store),
    );
    gate.open();
    let woke = timeout(
        Duration::from_secs(5),
        replacement.receive_account_delivery_or_spill(),
    )
    .await
    .expect("the replacement hears the earlier writer");
    assert!(matches!(woke, AccountDeliveryWait::SpillReady));
}

/// A spill write can outlive its route: retirement removes the route while
/// the writer still holds a batch, however long the store takes. A replacement
/// adapter shares that writer's coordination, so it stays fenced until the
/// batch settles, wakes when it commits, and is told to recover when it fails,
/// whether the replacement registered before or after the failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_after_retirement_shares_an_in_flight_spill_write() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Outcome {
        Commit,
        FailAfterReplacement,
        FailBeforeReplacement,
    }
    for outcome in [
        Outcome::Commit,
        Outcome::FailAfterReplacement,
        Outcome::FailBeforeReplacement,
    ] {
        let relay = Arc::new(RecordingRelayClient::default());
        let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
        let alice = MemberId::new(vec![0xA1; 32]);
        let gate = SpillGate::new();
        let gate_state = gate.state();
        let entered = Arc::new(tokio::sync::Notify::new());
        let notify_entered = entered.clone();
        let store: AccountDeliverySpillStore = Arc::new(move |deliveries| {
            notify_entered.notify_one();
            wait_spill_gate(&gate_state);
            if outcome == Outcome::Commit {
                Ok(vec![DeliverySpillDisposition::Stored; deliveries.len()])
            } else {
                Err(AccountDeliveryRecoveryMarkerError::Closed)
            }
        });
        let marked = Arc::new(StdMutex::new(Vec::new()));
        let marker_updated = Arc::new(tokio::sync::Notify::new());
        let recorded = marked.clone();
        let notify_marker = marker_updated.clone();
        let marker: AccountDeliveryRecoveryMarker = Arc::new(move |token, dropped, _, _| {
            recorded.lock().unwrap().push((token, dropped));
            notify_marker.notify_waiters();
            Ok(())
        });
        let adapter = relay_plane.account_adapter_with_recovery_marker(
            alice.clone(),
            relay.clone(),
            Some(marker.clone()),
            Some(store.clone()),
        );
        fill_account_queue(&relay_plane, &adapter, &alice, 1).await;
        timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the overflowed delivery is handed to the spill writer");
        assert!(adapter.delivery_loss_blocks_cursor());

        // Retirement does not wait for the held write.
        timeout(
            Duration::from_secs(5),
            relay_plane.deactivate_account_context(&alice),
        )
        .await
        .expect("retirement does not wait for the writer")
        .unwrap();
        drop(adapter);
        let durable = || async {
            timeout(Duration::from_secs(5), async {
                loop {
                    let notified = marker_updated.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if marked
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|(_, dropped)| *dropped != 0)
                    {
                        break;
                    }
                    notified.await;
                }
            })
            .await
            .expect("the lost batch is durable although its route was retired");
        };
        if outcome == Outcome::FailBeforeReplacement {
            // The write fails while no route exists.
            gate.open();
            durable().await;
        }
        let replacement = relay_plane.account_adapter_with_recovery_marker(
            alice.clone(),
            relay.clone(),
            Some(marker),
            Some(store),
        );
        assert!(
            replacement.delivery_loss_blocks_cursor(),
            "{outcome:?}: the replacement is fenced by the retired writer's batch"
        );
        let bob = MemberId::new(vec![0xB2; 32]);
        let other = relay_plane.account_adapter_with_recovery_marker(
            bob.clone(),
            Arc::new(RecordingRelayClient::default()),
            None,
            None,
        );
        let unrelated =
            cursor_floor_delivery(&bob, 1, OPENED_CURSOR, TransportDeliveryPlane::Group);
        relay_plane.route_account_delivery_for_test(unrelated.clone());
        assert_eq!(take_queued(&other).message.id, unrelated.message.id);
        assert!(!other.delivery_loss_blocks_cursor());

        gate.open();
        let woke = timeout(
            Duration::from_secs(5),
            replacement.receive_account_delivery_or_spill(),
        )
        .await
        .unwrap_or_else(|_| panic!("{outcome:?}: the replacement hears the retired writer"));
        if outcome == Outcome::Commit {
            assert!(matches!(woke, AccountDeliveryWait::SpillReady));
            assert!(!replacement.delivery_loss_blocks_cursor());
            assert!(marked.lock().unwrap().is_empty());
        } else {
            // Recovery starts on the replacement with no further relay
            // traffic, and the loss keeps its cursor fenced until then.
            assert!(
                matches!(
                    woke,
                    AccountDeliveryWait::Received(AccountDeliveryReceive::Overflow(_))
                ),
                "{outcome:?}: the replacement is told to recover"
            );
            durable().await;
            assert!(replacement.delivery_loss_blocks_cursor());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_spill_wakeup_wins_over_a_ready_live_queue() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let store: AccountDeliverySpillStore =
        Arc::new(|deliveries| Ok(vec![DeliverySpillDisposition::Stored; deliveries.len()]));
    let adapter = relay_plane.account_adapter_with_recovery_marker(
        alice.clone(),
        relay.clone(),
        None,
        Some(store),
    );
    // Live input is queued and ready when a spill write commits.
    fill_account_queue(&relay_plane, &adapter, &alice, 0).await;
    adapter.delivery_overflow.spill_ready.notify_one();
    assert!(matches!(
        adapter.receive_account_delivery_or_spill().await,
        AccountDeliveryWait::SpillReady
    ));
    assert!(matches!(
        adapter.receive_account_delivery_or_spill().await,
        AccountDeliveryWait::Received(AccountDeliveryReceive::Delivery(_))
    ));
}

async fn fill_blocked_spill_handoff(payload_len: usize) -> usize {
    struct ReleaseGate(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
    impl Drop for ReleaseGate {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.0;
            *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
            cvar.notify_all();
        }
    }

    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay);
    let entered = Arc::new(tokio::sync::Notify::new());
    let entered_store = entered.clone();
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let _release_on_drop = ReleaseGate(gate.clone());
    let gate_store = gate.clone();
    let store: AccountDeliverySpillStore = Arc::new(move |deliveries| {
        entered_store.notify_one();
        let (lock, cvar) = &*gate_store;
        let mut open = lock.lock().unwrap();
        while !*open {
            open = cvar.wait(open).unwrap();
        }
        Ok(vec![DeliverySpillDisposition::Stored; deliveries.len()])
    });
    let spill = delivery_spill::AccountDeliverySpill::new(
        store,
        MemberId::new(vec![0xA1; 32]),
        Arc::downgrade(&relay_plane.inner.transport),
        Arc::new(AccountDeliveryOverflowState::default()),
        None,
    );
    let make_delivery = |index: u32| TransportDelivery {
        account_id: MemberId::new(vec![0xA1; 32]),
        group_id_hint: None,
        message: TransportMessage {
            id: MessageId::new(index.to_be_bytes().to_vec()),
            payload: vec![0xAB; payload_len],
            timestamp: Timestamp(1),
            causal_deps: Vec::new(),
            source: TransportSource(NOSTR_SOURCE.to_owned()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![0xD3; 32],
            },
        },
        received_at: Timestamp(1),
        source: TransportDeliverySource {
            transport: TransportSource(NOSTR_SOURCE.to_owned()),
            plane: TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: None,
            wire: None,
        },
    };
    // Offer one delivery and wait until the writer pulls it into the blocked
    // store call, leaving the handoff queue empty with `writing == true`.
    let notified = entered.notified();
    assert!(
        spill.offer(make_delivery(0)),
        "first offer must start the spill writer"
    );
    notified.await;

    let mut queued = 0_usize;
    while spill.offer(make_delivery(u32::try_from(queued + 1).unwrap())) {
        queued += 1;
        assert!(
            queued <= delivery_spill::SPILL_HANDOFF_MAX_DELIVERIES + 1,
            "the hand-off must refuse at a finite bound"
        );
    }

    drop(_release_on_drop);
    relay_plane.shutdown().await;
    queued
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spill_hand_off_bounds_deliveries_with_empty_payloads() {
    let queued = fill_blocked_spill_handoff(0).await;
    assert_eq!(
        queued,
        delivery_spill::SPILL_HANDOFF_MAX_DELIVERIES,
        "empty payloads must fill to the exact delivery count cap"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spill_hand_off_bounds_deliveries_by_byte_cap_including_overhead() {
    // 1 KiB payload + 512 B per-delivery overhead = 1,536 B each, so the 4 MiB
    // byte cap binds at 2,730 deliveries (below the 4,096 count cap). Dropping
    // the overhead would instead allow 4,096 deliveries.
    let payload_len = 1_024;
    let per_delivery = payload_len + delivery_spill::SPILL_DELIVERY_OVERHEAD_BYTES;
    let expected = delivery_spill::SPILL_HANDOFF_MAX_BYTES / per_delivery;
    assert!(expected < delivery_spill::SPILL_HANDOFF_MAX_DELIVERIES);
    let queued = fill_blocked_spill_handoff(payload_len).await;
    assert_eq!(
        queued, expected,
        "byte cap must account for payload plus per-delivery overhead"
    );
}

/// The cursor the account opened with, and the plane's rebuild lookback, in
/// the cursor-floor tests below.
const OPENED_CURSOR: u64 = 1_700_000_000;
const CURSOR_LOOKBACK: u64 = 30;

fn cursor_floor_delivery(
    account: &MemberId,
    id: u8,
    created_at: u64,
    plane: TransportDeliveryPlane,
) -> TransportDelivery {
    TransportDelivery {
        account_id: account.clone(),
        group_id_hint: None,
        message: TransportMessage {
            id: MessageId::new(vec![id; 32]),
            payload: vec![id; 8],
            timestamp: Timestamp(created_at),
            causal_deps: Vec::new(),
            source: TransportSource(NOSTR_SOURCE.to_owned()),
            envelope: if plane == TransportDeliveryPlane::AccountInbox {
                TransportEnvelope::Welcome {
                    recipient: account.clone(),
                }
            } else {
                TransportEnvelope::GroupMessage {
                    transport_group_id: vec![0xD3; 32],
                }
            },
        },
        received_at: Timestamp(created_at),
        source: TransportDeliverySource {
            transport: TransportSource(NOSTR_SOURCE.to_owned()),
            plane,
            endpoint: None,
            subscription_id: None,
            wire: None,
        },
    }
}

/// A spill store that keeps every delivery it is handed.
fn recording_spill_store() -> (
    AccountDeliverySpillStore,
    Arc<StdMutex<Vec<TransportDelivery>>>,
) {
    let kept = Arc::new(StdMutex::new(Vec::new()));
    let spill = kept.clone();
    let store: AccountDeliverySpillStore = Arc::new(move |deliveries| {
        spill.lock().unwrap().extend(deliveries.iter().cloned());
        Ok(vec![DeliverySpillDisposition::Stored; deliveries.len()])
    });
    (store, kept)
}

/// Holds a gated spill store's writer until opened. Dropping it opens it, so a
/// failing test never strands the writer on the blocking pool.
struct SpillGate(Arc<(StdMutex<bool>, std::sync::Condvar)>);

impl SpillGate {
    fn new() -> Self {
        Self(Arc::new((StdMutex::new(false), std::sync::Condvar::new())))
    }

    fn state(&self) -> Arc<(StdMutex<bool>, std::sync::Condvar)> {
        self.0.clone()
    }

    fn open(&self) {
        let (lock, condvar) = &*self.0;
        *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
        condvar.notify_all();
    }
}

fn wait_spill_gate(state: &(StdMutex<bool>, std::sync::Condvar)) {
    let (lock, condvar) = state;
    let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let _guard = condvar
        .wait_while(guard, |opened| !*opened)
        .unwrap_or_else(|poisoned| poisoned.into_inner());
}

impl Drop for SpillGate {
    fn drop(&mut self) {
        self.open();
    }
}

/// Wait for a spill writer that stores at least one delivery
/// (`DeliverySpillDisposition::Stored`) to settle its hand-off.
///
/// Production notifies `spill_ready` only when `stored > 0`, so this helper
/// asserts that at least one stored spill has been recorded and must only be
/// called with stores that return `Stored` (never `stored == 0`).
async fn wait_stored_spill_settled(adapter: &MarmotRelayPlaneAccountAdapter) {
    timeout(Duration::from_secs(5), async {
        loop {
            let ready = adapter.delivery_overflow.spill_ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            if !adapter.delivery_loss_blocks_cursor() {
                assert!(
                    adapter
                        .delivery_overflow
                        .metrics
                        .spilled
                        .load(Ordering::Relaxed)
                        > 0,
                    "wait_stored_spill_settled requires a store that records at least one Stored row"
                );
                return;
            }
            ready.await;
        }
    })
    .await
    .expect("the spill writer settles the hand-off");
}

/// A recording spill store whose writer waits for the returned gate, so a
/// hand-off stays unsettled however soon the runtime runs the writer.
fn gated_recording_spill_store() -> (
    AccountDeliverySpillStore,
    Arc<StdMutex<Vec<TransportDelivery>>>,
    SpillGate,
) {
    let (record, kept) = recording_spill_store();
    let gate = SpillGate::new();
    let state = gate.state();
    let store: AccountDeliverySpillStore = Arc::new(move |deliveries| {
        wait_spill_gate(&state);
        record(deliveries)
    });
    (store, kept, gate)
}

fn cursor_floor_adapter(
    store: Option<AccountDeliverySpillStore>,
    marker: Option<AccountDeliveryRecoveryMarker>,
) -> (MarmotRelayPlane, MarmotRelayPlaneAccountAdapter, MemberId) {
    cursor_floor_adapter_opened(store, marker, Some(OPENED_CURSOR))
}

fn cursor_floor_adapter_opened(
    store: Option<AccountDeliverySpillStore>,
    marker: Option<AccountDeliveryRecoveryMarker>,
    opened: Option<u64>,
) -> (MarmotRelayPlane, MarmotRelayPlaneAccountAdapter, MemberId) {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane =
        MarmotRelayPlane::new(Some(Duration::from_secs(CURSOR_LOOKBACK)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let adapter =
        relay_plane.account_adapter_with_recovery_marker(alice.clone(), relay, marker, store);
    adapter.open_transport_cursor(opened);
    (relay_plane, adapter, alice)
}

/// Take the next delivery in the account queue.
fn take_queued(adapter: &MarmotRelayPlaneAccountAdapter) -> TransportDelivery {
    match adapter.try_receive_account_delivery() {
        Some(AccountDeliveryReceive::Delivery(delivery)) => *delivery,
        Some(AccountDeliveryReceive::Overflow(_)) => panic!("no loss was expected"),
        None => panic!("a delivery is queued"),
    }
}

/// Timestamps of the deliveries now in the account queue, in order, each
/// taken and released as a durable ingest would.
fn drain_queued_created_at(adapter: &MarmotRelayPlaneAccountAdapter) -> Vec<u64> {
    let mut queued = Vec::new();
    while let Some(received) = adapter.try_receive_account_delivery() {
        let AccountDeliveryReceive::Delivery(delivery) = received else {
            panic!("no loss was expected");
        };
        adapter.release_account_delivery(&delivery.message.id);
        queued.push(delivery.message.timestamp.0);
    }
    queued
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_source_status_and_spill_pending_remain_data_only_fences() {
    let (store, _, gate) = gated_recording_spill_store();
    let (plane, adapter, account) = cursor_floor_adapter(Some(store), None);
    {
        let status = adapter.replay_admission().await;
        assert_eq!(status.sources().count(), 0);
        assert!(!status.pending);
        assert!(!status.spill_pending);
    }
    let candidate = Some(OPENED_CURSOR + 2_000);
    assert_eq!(adapter.seal_transport_cursor(candidate, |_| false), None);
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        candidate
    );
    plane.route_account_delivery_for_test(cursor_floor_delivery(
        &account,
        1,
        OPENED_CURSOR + 1_000,
        TransportDeliveryPlane::Group,
    ));
    {
        let status = adapter.replay_admission().await;
        assert_eq!(status.sources().count(), 0);
        assert!(!status.pending);
        assert!(
            status.spill_pending,
            "non-durable bytes are not native replay admission"
        );
    }
    assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
    gate.open();
    timeout(Duration::from_secs(5), async {
        while adapter.replay_admission().await.spill_pending {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        candidate
    );
    plane.shutdown().await;
}

/// Empty EOSE and an unanswered peer share the same deadline. Only the owner
/// can authorize promotion, and a later real SDK loss creates exactly one loss.
#[tokio::test(start_paused = true)]
async fn owner_authorizes_empty_boundary_without_phantom_loss_after_deadline() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = plane.account_adapter(account.clone(), relay.clone());
    let available = TransportEndpoint("wss://available.example".into());
    let silent = TransportEndpoint("wss://silent.example".into());
    adapter.open_transport_cursor(Some(OPENED_CURSOR));
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![available.clone(), silent],
            group_subscriptions: Vec::new(),
            since: Some(Timestamp(OPENED_CURSOR - 1_000)),
        })
        .await
        .unwrap();
    let generation = adapter.replay_admission().await.generation();
    let candidate = Some(OPENED_CURSOR + 2_000);
    assert_eq!(adapter.seal_transport_cursor(candidate, |_| false), None);
    tokio::time::advance(Duration::from_secs(30)).await;
    relay
        .send_eose(&available, issued_id(&relay, |_| true))
        .await;
    let owner_completed = {
        let status = adapter.replay_admission().await;
        assert!(!status.pending);
        assert!(!status.spill_pending);
        assert_eq!(status.generation(), generation);
        status.sources().all(|request| request.admitted())
    };
    assert!(
        owner_completed,
        "an issued empty EOSE is a native admission fact"
    );
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |status| {
            owner_completed && status.generation() == generation
        }),
        candidate
    );
    tokio::time::advance(Duration::from_secs(61)).await;
    assert!(adapter.pending_delivery_overflow().is_none());
    assert!(adapter.try_receive_account_delivery().is_none());
    plane.simulate_notification_lag_for_test(
        &account,
        7,
        NostrNotificationLossFloor::Since(OPENED_CURSOR - 1_000),
    );
    let loss = adapter.pending_delivery_overflow().unwrap();
    assert_eq!(loss.notification_losses, 1);
    assert_eq!(loss.dropped, 0);
    assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
    tokio::time::advance(Duration::from_secs(61)).await;
    assert_same_loss(adapter.pending_delivery_overflow().unwrap(), loss);
    plane.shutdown().await;
}

/// A valid waiting peer fences both payload and cursor until its finite empty
/// lease expires. Expiry admits the available replay without inventing loss;
/// an actual refusal still requires durable loss recovery.
#[tokio::test(start_paused = true)]
async fn silent_peer_lease_fences() {
    #[derive(Clone, Copy, PartialEq)]
    enum Peer {
        Silent,
        Refused,
    }
    for peer in [Peer::Silent, Peer::Refused] {
        let relay = Arc::new(RecordingRelayClient::default());
        let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
        let account = MemberId::new(vec![0xA1; 32]);
        let adapter = plane.account_adapter(account.clone(), relay.clone());
        adapter.open_transport_cursor(Some(OPENED_CURSOR));
        let available = TransportEndpoint("wss://available.example".into());
        let unavailable = TransportEndpoint("wss://unavailable.example".into());
        let transport_group_id = vec![0xD3; 32];
        adapter
            .activate_account(TransportAccountActivation {
                account_id: account,
                inbox_endpoints: vec![available.clone(), unavailable.clone()],
                group_subscriptions: vec![TransportGroupSubscription {
                    group_id: GroupId::new(vec![0xC3; 32]),
                    transport_group_id: transport_group_id.clone(),
                    endpoints: vec![available.clone(), unavailable.clone()],
                    retained_since: None,
                }],
                since: Some(Timestamp(OPENED_CURSOR - 1_000)),
            })
            .await
            .unwrap();
        let group_id = issued_id(&relay, |subscription| {
            matches!(subscription, NostrSubscription::GroupBatch { .. })
        });
        let mut event = group_event("available-replay", &transport_group_id);
        event.created_at = OPENED_CURSOR + 500;
        sign_group_event(&mut event);
        let copy = NostrRelayEvent {
            endpoint: available.clone(),
            subscription_id: Some(group_id),
            event,
        };
        plane
            .inner
            .transport
            .adapter
            .observe_relay_event(
                &hex::decode(&copy.event.id).unwrap(),
                &copy.endpoint,
                copy.subscription_id.as_deref(),
                copy.event.created_at,
            )
            .await;
        plane.handle_relay_event_for_test(copy).await.unwrap();
        let candidate = Some(OPENED_CURSOR + 2_000);
        assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
        assert!(adapter.try_receive_account_delivery().is_none());

        let issued = relay.subscriptions.lock().unwrap().clone();
        for subscription in issued {
            let id = subscription.subscription_id();
            if peer == Peer::Refused {
                // An unclassified refusal: the relay drops the REQ for good.
                relay
                    .send_closed(&unavailable, &id, "request refused")
                    .await;
            }
            relay.send_eose(&available, id).await;
        }
        if peer == Peer::Silent {
            tokio::task::yield_now().await;
            assert!(
                adapter.try_receive_account_delivery().is_none(),
                "the current waiting peer fences the available peer's buffered payload"
            );
            assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
            assert!(adapter.pending_delivery_overflow().is_none());
            tokio::time::advance(Duration::from_secs(29)).await;
            assert!(adapter.try_receive_account_delivery().is_none());
            assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        let mut refused_loss = None;
        let delivery = timeout(Duration::from_secs(1), async {
            loop {
                match adapter.receive_account_delivery().await.unwrap().unwrap() {
                    AccountDeliveryReceive::Overflow(loss) => {
                        assert!(
                            peer == Peer::Refused,
                            "a silent peer alone is not an observed failure"
                        );
                        assert_eq!(loss.notification_floor, Some(OPENED_CURSOR - 1_000));
                        assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
                        adapter.notification_loss_persisted(loss);
                        refused_loss = Some(loss);
                    }
                    AccountDeliveryReceive::Delivery(delivery) => break delivery,
                }
            }
        })
        .await
        .expect("peer refusal or finite empty lease expiry admits the available replay");
        assert_eq!(delivery.message.timestamp, Timestamp(OPENED_CURSOR + 500));
        adapter.release_account_delivery(&delivery.message.id);
        assert!(!adapter.account_subscription_eose().await.complete());
        if let Some(loss) = refused_loss {
            assert_eq!(adapter.seal_transport_cursor(candidate, |_| true), None);
            assert!(adapter.finish_delivery_overflow_recovery(loss).is_some());
        }
        timeout(Duration::from_secs(1), async {
            while adapter.seal_transport_cursor(candidate, |_| true) != candidate {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the drained cursor is admitted after peer expiry or loss recovery");
        assert!(adapter.pending_delivery_overflow().is_none());
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            adapter.seal_transport_cursor(candidate, |_| true),
            candidate,
            "an empty peer's deadline cannot manufacture loss after a complete replay"
        );
        assert!(adapter.pending_delivery_overflow().is_none());
        plane.shutdown().await;
    }
}

/// A completed replay can be queued in the adapter while the plane router is
/// paused. The admission fence must cover that queue until the actual router
/// installs a cursor pin, not merely until the replay flusher finishes.
#[tokio::test(start_paused = true)]
async fn replay_handoff_fences_cursor() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = plane.account_adapter(account.clone(), relay.clone());
    adapter.open_transport_cursor(Some(OPENED_CURSOR));
    let router = plane.inner.transport.router.lock().await.take().unwrap();
    router.abort();
    let _ = router.await;
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let transport_group_id = vec![0xD3; 32];
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(OPENED_CURSOR - 1_000)),
        })
        .await
        .unwrap();
    let group_id = issued_id(&relay, |subscription| {
        matches!(subscription, NostrSubscription::GroupBatch { .. })
    });
    let created_at = OPENED_CURSOR + 500;
    let mut event = group_event("replay-router-handoff", &transport_group_id);
    event.created_at = created_at;
    sign_group_event(&mut event);
    plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: endpoint.clone(),
            subscription_id: Some(group_id),
            event,
        })
        .await
        .unwrap();
    let issued = relay.subscriptions.lock().unwrap().clone();
    for subscription in issued {
        relay
            .send_eose(&endpoint, subscription.subscription_id())
            .await;
    }
    let in_flight = timeout(
        Duration::from_secs(1),
        plane.inner.transport.adapter.receive(),
    )
    .await
    .expect("the replay reaches the adapter/router handoff")
    .unwrap()
    .unwrap();
    assert!(adapter.try_receive_account_delivery().is_none());
    let candidate = Some(OPENED_CURSOR + 2_000);
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        None,
        "in-flight replay is not pinned by the plane yet"
    );

    let message_id = in_flight.message.id.clone();
    plane.route_account_delivery_for_test(in_flight);
    plane
        .inner
        .transport
        .adapter
        .ack_replay_delivery(&account, &message_id)
        .await;
    let Some(AccountDeliveryReceive::Delivery(delivery)) =
        timeout(Duration::from_secs(1), adapter.receive_account_delivery())
            .await
            .expect("the resumed router installs the account delivery pin")
            .unwrap()
    else {
        panic!("the replay survives the handoff");
    };
    timeout(Duration::from_secs(1), async {
        loop {
            if let Some(sealed) = adapter.seal_transport_cursor(candidate, |_| true) {
                assert_eq!(sealed, created_at + CURSOR_LOOKBACK);
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("router acknowledgment transfers the fence to the delivery pin");
    adapter.release_account_delivery(&delivery.message.id);
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        candidate
    );
    assert!(adapter.pending_delivery_overflow().is_none());
    plane.shutdown().await;
}

/// A frame the adapter's fence holds is in no queue, yet a restart past it
/// would never fetch it again: it caps the commit like a queued delivery,
/// and stops capping once the owner's plan releases it.
#[tokio::test(start_paused = true)]
async fn fence_held_frame_caps_cursor() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = plane.account_adapter(account.clone(), relay.clone());
    adapter.open_transport_cursor(Some(OPENED_CURSOR));
    adapter.enable_replay_fencing().await;
    let endpoint = TransportEndpoint("wss://relay.example/".into());
    let transport_group_id = vec![0xD3; 32];
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 16]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(OPENED_CURSOR - 1_000)),
        })
        .await
        .unwrap();
    let group = issued_id(&relay, |subscription| {
        matches!(subscription, NostrSubscription::GroupBatch { .. })
    });
    let created_at = OPENED_CURSOR + 500;
    let mut event = group_event("fence-held-history", &transport_group_id);
    event.created_at = created_at;
    sign_group_event(&mut event);
    // The relay's stored copy counts before its EOSE, as the notification
    // consumer reports it.
    plane
        .inner
        .transport
        .adapter
        .observe_relay_event(
            &hex::decode(&event.id).unwrap(),
            &endpoint,
            Some(&group),
            created_at,
        )
        .await;
    plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: endpoint.clone(),
            subscription_id: Some(group),
            event,
        })
        .await
        .unwrap();
    let issued = relay.subscriptions.lock().unwrap().clone();
    for subscription in issued {
        relay
            .send_eose(&endpoint, subscription.subscription_id())
            .await;
    }
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(adapter.try_receive_account_delivery().is_none(), "held");
    let ticket = {
        let status = adapter.replay_admission().await;
        assert!(!status.pending, "a held frame is not pending admission");
        assert_eq!(status.fence_held_since(0), Some(created_at));
        status.fence_ticket()
    };
    let candidate = Some(OPENED_CURSOR + 2_000);
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        Some(created_at + CURSOR_LOOKBACK),
        "the held frame caps the commit"
    );

    let other_account = MemberId::new(vec![0xB2; 32]);
    let other = plane.account_adapter(other_account.clone(), relay.clone());
    other.enable_replay_fencing().await;
    let other_route = vec![0xD4; 32];
    other
        .activate_account(TransportAccountActivation {
            account_id: other_account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 16]),
                transport_group_id: other_route.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(OPENED_CURSOR - 1_000)),
        })
        .await
        .unwrap();
    let other_group = issued_id(
        &relay,
        |subscription| matches!(subscription, NostrSubscription::GroupBatch { account_id, .. } if account_id == &other_account),
    );
    let other_at = created_at + 1;
    let mut event = group_event("other-account-fence-history", &other_route);
    event.created_at = other_at;
    sign_group_event(&mut event);
    plane
        .inner
        .transport
        .adapter
        .observe_relay_event(
            &hex::decode(&event.id).unwrap(),
            &endpoint,
            Some(&other_group),
            other_at,
        )
        .await;
    plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: endpoint.clone(),
            subscription_id: Some(other_group),
            event,
        })
        .await
        .unwrap();
    let issued = relay.subscriptions.lock().unwrap().clone();
    for subscription in issued.iter().filter(|s| s.account_id() == &other_account) {
        relay
            .send_eose(&endpoint, subscription.subscription_id())
            .await;
    }
    let other_ticket = timeout(Duration::from_secs(1), async {
        loop {
            let status = other.replay_admission().await;
            if !status.pending && status.fence_held_since(0) == Some(other_at) {
                break status.fence_ticket();
            }
            drop(status);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the second account must admit its own counted boundary");
    // Both accounts have the same MLS group id, separate routing ids and
    // their own genuine counted boundaries. The adapter-wide ticket clock
    // makes B's plan capable of answering A's older hold if it is misrouted.
    // Answer only the second owner.
    other
        .fence_replay(&ReplayFencePlan {
            ticket: other_ticket,
            fences: Vec::new(),
        })
        .await;
    assert_eq!(
        adapter.replay_admission().await.fence_held_since(0),
        Some(created_at)
    );
    assert!(
        adapter.try_receive_account_delivery().is_none(),
        "the other account's plan must not release this frame"
    );
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        Some(created_at + CURSOR_LOOKBACK)
    );
    let Some(AccountDeliveryReceive::Delivery(other_delivery)) =
        timeout(Duration::from_secs(1), other.receive_account_delivery())
            .await
            .expect("the second account's own plan releases its frame")
            .unwrap()
    else {
        panic!("expected the second held frame");
    };
    assert_eq!(other_delivery.message.timestamp.0, other_at);
    other.release_account_delivery(&other_delivery.message.id);

    adapter
        .fence_replay(&ReplayFencePlan {
            ticket,
            fences: Vec::new(),
        })
        .await;
    let Some(AccountDeliveryReceive::Delivery(delivery)) =
        timeout(Duration::from_secs(1), adapter.receive_account_delivery())
            .await
            .expect("the plan releases the held frame")
            .unwrap()
    else {
        panic!("the held frame arrives once");
    };
    assert_eq!(delivery.message.timestamp.0, created_at);
    adapter.release_account_delivery(&delivery.message.id);
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        candidate
    );
    plane.shutdown().await;
}

/// A held frame below the restart floor is the restart's already, and must
/// not hide one above it: the commit stops at the oldest held frame the
/// floor does not cover.
#[tokio::test]
async fn fence_held_frames_on_both_sides_of_the_floor_cap_at_the_upper() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = plane.account_adapter(account.clone(), relay.clone());
    adapter.open_transport_cursor(Some(OPENED_CURSOR));
    adapter.enable_replay_fencing().await;
    let endpoint = TransportEndpoint("wss://relay.example/".into());
    let transport_group_id = vec![0xD3; 32];
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3; 16]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(OPENED_CURSOR - 1_000)),
        })
        .await
        .unwrap();
    let group = issued_id(&relay, |subscription| {
        matches!(subscription, NostrSubscription::GroupBatch { .. })
    });
    let floor = OPENED_CURSOR - CURSOR_LOOKBACK;
    let below = floor - 500;
    let above = OPENED_CURSOR + 500;
    for (name, created_at) in [("fence-held-below", below), ("fence-held-above", above)] {
        let mut event = group_event(name, &transport_group_id);
        event.created_at = created_at;
        sign_group_event(&mut event);
        plane
            .inner
            .transport
            .adapter
            .observe_relay_event(
                &hex::decode(&event.id).unwrap(),
                &endpoint,
                Some(&group),
                created_at,
            )
            .await;
        plane
            .handle_relay_event_for_test(NostrRelayEvent {
                endpoint: endpoint.clone(),
                subscription_id: Some(group.clone()),
                event,
            })
            .await
            .unwrap();
    }
    let issued = relay.subscriptions.lock().unwrap().clone();
    for subscription in issued {
        relay
            .send_eose(&endpoint, subscription.subscription_id())
            .await;
    }
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(adapter.try_receive_account_delivery().is_none(), "held");
    {
        let status = adapter.replay_admission().await;
        assert_eq!(status.fence_held_since(0), Some(below));
        assert_eq!(status.fence_held_since(floor), Some(above));
    }
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 2_000), |_| true),
        Some(above + CURSOR_LOOKBACK),
        "the held frame above the floor caps the commit"
    );
    plane.shutdown().await;
}

/// Replacing an activation can discard ciphertext before its EOSE. The next
/// activation's complete coverage does not discharge that earlier loss, even
/// when the router has not yet consumed the coalesced loss notification.
#[tokio::test]
async fn seal_imports_replay_loss() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = plane.account_adapter(account.clone(), relay.clone());
    adapter.open_transport_cursor(Some(OPENED_CURSOR));
    let router = plane.inner.transport.router.lock().await.take().unwrap();
    router.abort();
    let _ = router.await;
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let transport_group_id = vec![0xD3; 32];
    let floor = OPENED_CURSOR - 1_000;
    let activation = TransportAccountActivation {
        account_id: account.clone(),
        inbox_endpoints: vec![endpoint.clone()],
        group_subscriptions: vec![TransportGroupSubscription {
            group_id: GroupId::new(vec![0xC3; 32]),
            transport_group_id: transport_group_id.clone(),
            endpoints: vec![endpoint.clone()],
            retained_since: None,
        }],
        since: Some(Timestamp(floor)),
    };
    adapter.activate_account(activation.clone()).await.unwrap();
    let group_id = issued_id(&relay, |subscription| {
        matches!(subscription, NostrSubscription::GroupBatch { .. })
    });
    plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: endpoint.clone(),
            subscription_id: Some(group_id),
            event: group_event("discarded-before-eose", &transport_group_id),
        })
        .await
        .unwrap();
    assert!(adapter.try_receive_account_delivery().is_none());
    assert!(adapter.pending_delivery_overflow().is_none());
    let first_issued = relay.subscriptions.lock().unwrap().len();
    adapter.activate_account(activation).await.unwrap();
    let replacement = relay.subscriptions.lock().unwrap()[first_issued..].to_vec();
    assert!(!replacement.is_empty());
    for subscription in replacement {
        relay
            .send_eose(&endpoint, subscription.subscription_id())
            .await;
    }
    assert!(
        plane
            .inner
            .transport
            .adapter
            .account_subscription_eose(&account)
            .await
            .complete(),
        "the replacement itself has no remaining replay"
    );
    assert!(adapter.pending_delivery_overflow().is_none());
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 2_000), |_| true),
        None
    );
    let loss = adapter
        .pending_delivery_overflow()
        .expect("seal imports the discard");
    assert_eq!(loss.dropped, 0);
    assert_eq!(loss.notification_losses, 1);
    assert!(
        loss.notification_floor.is_some_and(|since| since <= floor),
        "discard recovery must start no later than the staged group's REQ"
    );
    assert!(adapter.delivery_loss_blocks_cursor());
    assert_eq!(
        adapter
            .unpersisted_notification_loss()
            .unwrap()
            .notification_token,
        loss.notification_token
    );
    let Some(AccountDeliveryReceive::Overflow(signal)) = adapter.try_receive_account_delivery()
    else {
        panic!("the worker must receive the existing recovery control record");
    };
    assert_eq!(signal.notification_token, loss.notification_token);
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true),
        None
    );
    assert_eq!(
        adapter.notification_losses_for_test(),
        1,
        "loss imports once"
    );
    let health = plane
        .inner
        .transport
        .notification_forwarder_health
        .snapshot();
    assert_eq!(health.lag_incidents, 0);
    assert_eq!(health.lagged_notifications, 0);
    assert_eq!(health.restarts, 0);
    plane.shutdown().await;
}

/// The ciphertext a replaced activation discarded before its EOSE is owed,
/// not lost, while the replacement's REQ asks for it again. Once the
/// replacement replays it and the account admits it, nothing is lost and the
/// seal reaches the candidate.
#[tokio::test]
async fn seal_passes_a_discard_its_replacement_replays() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = plane.account_adapter(account.clone(), relay.clone());
    adapter.open_transport_cursor(Some(OPENED_CURSOR));
    // The test routes the replayed delivery itself, as the router would.
    let router = plane.inner.transport.router.lock().await.take().unwrap();
    router.abort();
    let _ = router.await;
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let transport_group_id = vec![0xD3; 32];
    let activation = TransportAccountActivation {
        account_id: account.clone(),
        inbox_endpoints: vec![endpoint.clone()],
        group_subscriptions: vec![TransportGroupSubscription {
            group_id: GroupId::new(vec![0xC3; 32]),
            transport_group_id: transport_group_id.clone(),
            endpoints: vec![endpoint.clone()],
            retained_since: None,
        }],
        since: Some(Timestamp(OPENED_CURSOR - 1_000)),
    };
    adapter.activate_account(activation.clone()).await.unwrap();
    let group_batch = |subscription: &NostrSubscription| {
        matches!(subscription, NostrSubscription::GroupBatch { .. })
    };
    let event = group_event("replayed-after-discard", &transport_group_id);
    plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: endpoint.clone(),
            subscription_id: Some(issued_id(&relay, group_batch)),
            event: event.clone(),
        })
        .await
        .unwrap();
    let first_issued = relay.subscriptions.lock().unwrap().len();
    adapter.activate_account(activation).await.unwrap();
    let replacement = relay.subscriptions.lock().unwrap()[first_issued..].to_vec();
    let fresh = replacement
        .iter()
        .find(|subscription| group_batch(subscription))
        .expect("the replacement asks for the group again")
        .subscription_id();
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 2_000), |_| true),
        None,
        "the owed copy holds the seal"
    );
    plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: endpoint.clone(),
            subscription_id: Some(fresh),
            event,
        })
        .await
        .unwrap();
    for subscription in replacement {
        relay
            .send_eose(&endpoint, subscription.subscription_id())
            .await;
    }
    let transport = &plane.inner.transport;
    let delivery = timeout(Duration::from_secs(5), transport.adapter.receive())
        .await
        .expect("the replacement releases the replayed copy")
        .unwrap()
        .unwrap();
    let id = delivery.message.id.clone();
    route_account_delivery(transport, delivery);
    transport.adapter.ack_replay_delivery(&account, &id).await;
    let Some(AccountDeliveryReceive::Delivery(delivery)) = adapter.try_receive_account_delivery()
    else {
        panic!("the replayed copy reaches the account once");
    };
    adapter.release_account_delivery(&delivery.message.id);
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 2_000), |_| true),
        Some(OPENED_CURSOR + 2_000)
    );
    assert!(adapter.pending_delivery_overflow().is_none());
    assert_eq!(
        adapter.notification_losses_for_test(),
        0,
        "nothing was lost"
    );
    plane.shutdown().await;
}

/// Notify permits coalesce, but the adapter retains loss for every account.
/// A router that starts after both losses must drain both without a cursor
/// seal, so idle accounts still persist their recovery obligation.
#[tokio::test(start_paused = true)]
async fn replay_loss_wakes_accounts() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let accounts = [MemberId::new(vec![0xA1; 32]), MemberId::new(vec![0xB2; 32])];
    let adapters = accounts
        .iter()
        .map(|account| plane.account_adapter(account.clone(), relay.clone()))
        .collect::<Vec<_>>();
    let router = plane.inner.transport.router.lock().await.take().unwrap();
    router.abort();
    let _ = router.await;
    let endpoint = TransportEndpoint("wss://relay.example".into());
    for (index, (account, adapter)) in accounts.iter().zip(&adapters).enumerate() {
        let transport_group_id = vec![0xD3 + index as u8; 32];
        let activation = TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: GroupId::new(vec![0xC3 + index as u8; 32]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: Some(Timestamp(OPENED_CURSOR - 1_000 - index as u64)),
        };
        adapter.activate_account(activation.clone()).await.unwrap();
        let group_id = issued_id(&relay, |subscription| {
            subscription.account_id() == account
                && matches!(subscription, NostrSubscription::GroupBatch { .. })
        });
        plane
            .handle_relay_event_for_test(NostrRelayEvent {
                endpoint: endpoint.clone(),
                subscription_id: Some(group_id),
                event: group_event("discarded-coalesced", &transport_group_id),
            })
            .await
            .unwrap();
        let first_issued = relay.subscriptions.lock().unwrap().len();
        adapter.activate_account(activation).await.unwrap();
        // The replacement's REQs end without the discarded copy: lost.
        let replacement = relay.subscriptions.lock().unwrap()[first_issued..].to_vec();
        for subscription in replacement {
            relay
                .send_eose(&endpoint, subscription.subscription_id())
                .await;
        }
        assert!(adapter.pending_delivery_overflow().is_none());
    }
    plane.spawn_router();
    for (index, adapter) in adapters.iter().enumerate() {
        let Some(AccountDeliveryReceive::Overflow(loss)) =
            timeout(Duration::from_secs(1), adapter.receive_account_delivery())
                .await
                .expect("one coalesced wake imports all registered accounts")
                .unwrap()
        else {
            panic!("replay loss reaches the worker without a cursor seal");
        };
        assert_eq!(loss.notification_losses, 1);
        assert!(
            loss.notification_floor
                .is_some_and(|since| since <= OPENED_CURSOR - 1_000 - index as u64)
        );
        assert!(adapter.unpersisted_notification_loss().is_some());
        assert!(adapter.delivery_loss_blocks_cursor());
        assert!(adapter.try_receive_account_delivery().is_none());
    }
    let health = plane
        .inner
        .transport
        .notification_forwarder_health
        .snapshot();
    assert_eq!(health.lag_incidents, 0);
    assert_eq!(health.lagged_notifications, 0);
    assert_eq!(health.restarts, 0);
    plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cursor_seal_stops_where_a_restart_still_fetches_every_queued_delivery() {
    let (store, kept) = recording_spill_store();
    let (relay_plane, adapter, alice) = cursor_floor_adapter(Some(store), None);
    let candidate = Some(OPENED_CURSOR + 2_000);
    for (id, created_at) in [
        // Already below the opened floor: a restart would not fetch it
        // whatever this commit does, so it holds nothing back.
        (1, OPENED_CURSOR - 1_000),
        (2, OPENED_CURSOR + 500),
        (3, OPENED_CURSOR + 1_990),
    ] {
        relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
            &alice,
            id,
            created_at,
            TransportDeliveryPlane::Group,
        ));
    }
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        Some(OPENED_CURSOR + 500 + CURSOR_LOOKBACK),
        "the oldest queued delivery a restart still fetches caps the commit"
    );
    let taken = (0..3).map(|_| take_queued(&adapter)).collect::<Vec<_>>();
    assert_eq!(
        taken
            .iter()
            .map(|delivery| delivery.message.timestamp.0)
            .collect::<Vec<_>>(),
        [
            OPENED_CURSOR - 1_000,
            OPENED_CURSOR + 500,
            OPENED_CURSOR + 1_990
        ]
    );
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        Some(OPENED_CURSOR + 500 + CURSOR_LOOKBACK),
        "a delivery taken but not yet ingested durably still caps a commit"
    );
    for delivery in &taken {
        adapter.release_account_delivery(&delivery.message.id);
    }
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        candidate,
        "a released delivery no longer caps a commit"
    );
    // A later, lower candidate reaches only itself, which its caller folds
    // into the higher cursor it persists; the restart floor stays put.
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 1_000), |_| true),
        Some(OPENED_CURSOR + 1_000)
    );
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        4,
        OPENED_CURSOR + 1_500,
        TransportDeliveryPlane::Group,
    ));
    wait_stored_spill_settled(&adapter).await;
    assert_eq!(kept.lock().unwrap().len(), 1);

    // An inbox wrap keeps the NIP-59 widening its REQ adds: two days older
    // than the group floor, it still caps only as far as a restart fetches.
    let inbox_created_at = OPENED_CURSOR - 100_000;
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        5,
        inbox_created_at,
        TransportDeliveryPlane::AccountInbox,
    ));
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 200_000), |_| true),
        Some(
            inbox_created_at
                + transport_nostr_adapter::NIP59_TIMESTAMP_TWEAK_SECS
                + CURSOR_LOOKBACK
        )
    );
}

/// Relays replay newest-first, so a drain has already remembered a newer
/// cursor when an older delivery's ingest fails. That delivery is never
/// released, so the checkpoint the failure runs, and every later commit,
/// stops where a restart fetches it again. A redelivery of the same event
/// takes over its pin, and once that redelivery is ingested nothing holds the
/// cursor back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delivery_whose_ingest_failed_caps_commits_until_a_redelivery_is_released() {
    let (store, _) = recording_spill_store();
    let (relay_plane, adapter, alice) = cursor_floor_adapter(Some(store), None);
    let route = |id: u8, created_at: u64| {
        relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
            &alice,
            id,
            created_at,
            TransportDeliveryPlane::Group,
        ));
    };
    let older_at = OPENED_CURSOR + 1_000;
    route(1, OPENED_CURSOR + 2_000);
    route(2, older_at);
    let newer = take_queued(&adapter);
    adapter.release_account_delivery(&newer.message.id);
    let failed = take_queued(&adapter);
    assert_eq!(failed.message.timestamp.0, older_at);

    let capped = Some(older_at + CURSOR_LOOKBACK);
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 2_000), |_| true),
        capped,
        "the failed ingest's checkpoint stops where a restart fetches it"
    );
    adapter.settle_transport_cursor(capped);
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true),
        capped,
        "so does every later commit"
    );
    // Releasing an event the queue holds no pin for changes nothing.
    adapter.release_account_delivery(&newer.message.id);
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true),
        capped
    );

    route(2, older_at);
    let redelivered = take_queued(&adapter);
    assert_eq!(redelivered.message.id, failed.message.id);
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true),
        capped,
        "the redelivery is not ingested yet"
    );
    adapter.release_account_delivery(&redelivered.message.id);
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true),
        Some(OPENED_CURSOR + 3_000),
        "one release frees the event, however many times it was taken"
    );
}

/// What a replaced queue's consumer took and never released went with that
/// queue: the new route's subscriptions fetch it again from a cursor it
/// capped. Its pin must not survive into the new generation, where the same
/// event's release would free the count of a different delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_queue_generation_drops_the_pins_of_the_last() {
    let (store, _) = recording_spill_store();
    let (relay_plane, first, alice) = cursor_floor_adapter(Some(store.clone()), None);
    let route = |id: u8, created_at: u64| {
        relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
            &alice,
            id,
            created_at,
            TransportDeliveryPlane::Group,
        ));
    };
    let key_at = OPENED_CURSOR + 1_000;
    route(1, key_at);
    let failed = take_queued(&first);
    let replacement = relay_plane.account_adapter_with_recovery_marker(
        alice.clone(),
        Arc::new(RecordingRelayClient::default()),
        None,
        Some(store),
    );
    route(1, key_at);
    route(2, key_at + 1);
    let again = take_queued(&replacement);
    assert_eq!(again.message.id, failed.message.id);
    let candidate = Some(OPENED_CURSOR + 4_000);
    first.release_account_delivery(&failed.message.id);
    assert_eq!(
        replacement.seal_transport_cursor(candidate, |_| true),
        Some(key_at + CURSOR_LOOKBACK),
        "the old queue's release cannot clear the new pin for the same ID"
    );
    replacement.release_account_delivery(&again.message.id);
    assert_eq!(
        replacement.seal_transport_cursor(candidate, |_| true),
        Some(key_at + 1 + CURSOR_LOOKBACK),
        "the next delivery, still queued, caps the commit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deliveries_placed_after_a_live_seal_spill_what_only_that_promotion_stopped_covering() {
    // The gate holds the spill writer, so the hand-offs are still unsettled
    // when the fence is checked, however soon the runtime runs the writer.
    let (store, kept, gate) = gated_recording_spill_store();
    let (relay_plane, adapter, alice) = cursor_floor_adapter(Some(store), None);
    let promoted = Some(OPENED_CURSOR + 2_000);
    assert_eq!(adapter.seal_transport_cursor(promoted, |_| true), promoted);

    // Everything below arrives while that promotion's save runs.
    let live_floor = OPENED_CURSOR + 2_000 - CURSOR_LOOKBACK;
    for (id, created_at, plane) in [
        (1, OPENED_CURSOR + 1_000, TransportDeliveryPlane::Group),
        (2, live_floor, TransportDeliveryPlane::Group),
        // Below the floor the account opened with: live promotion did not
        // expose it, so it is queued as before.
        (3, OPENED_CURSOR - 1_000, TransportDeliveryPlane::Group),
        (
            4,
            OPENED_CURSOR + 1_000 - transport_nostr_adapter::NIP59_TIMESTAMP_TWEAK_SECS,
            TransportDeliveryPlane::AccountInbox,
        ),
        (
            5,
            OPENED_CURSOR - 3_600,
            TransportDeliveryPlane::AccountInbox,
        ),
    ] {
        relay_plane
            .route_account_delivery_for_test(cursor_floor_delivery(&alice, id, created_at, plane));
    }
    assert!(
        adapter.delivery_loss_blocks_cursor(),
        "the spilled deliveries fence the cursor from their placement on"
    );
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true),
        None,
        "no commit passes a delivery still in the spill hand-off"
    );
    gate.open();
    wait_stored_spill_settled(&adapter).await;
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true),
        Some(live_floor + CURSOR_LOOKBACK),
        "once the spill holds them durably, only the queue caps a commit"
    );
    let mut spilled = kept
        .lock()
        .unwrap()
        .iter()
        .map(|delivery| delivery.message.id.as_slice()[0])
        .collect::<Vec<_>>();
    spilled.sort_unstable();
    assert_eq!(spilled, [1, 4]);
    assert_eq!(
        drain_queued_created_at(&adapter),
        [live_floor, OPENED_CURSOR - 1_000, OPENED_CURSOR - 3_600]
    );
    assert_eq!(relay_plane.relay_health().await.account_delivery_dropped, 0);
}

/// A drain checkpoint's seal raises the floor before its save, as a live
/// seal does, so an arrival during that save which the checkpoint stops a
/// restart from fetching is spilled. Once the save succeeds the settled floor
/// rises with it, and a later arrival below is queued as it always was. A
/// live promotion past that floor spills only what lies between the two.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settled_commit_spills_only_what_arrives_during_its_save() {
    let (store, kept) = recording_spill_store();
    let (relay_plane, adapter, alice) = cursor_floor_adapter(Some(store), None);
    let settles = || wait_stored_spill_settled(&adapter);
    let drained = Some(OPENED_CURSOR + 2_000);
    assert_eq!(adapter.seal_transport_cursor(drained, |_| true), drained);
    // Arrives while the checkpoint's save runs.
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        1,
        OPENED_CURSOR + 1_000,
        TransportDeliveryPlane::Group,
    ));
    settles().await;
    adapter.settle_transport_cursor(drained);
    // Arrives once the checkpoint is durable.
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        2,
        OPENED_CURSOR + 1_001,
        TransportDeliveryPlane::Group,
    ));
    let promoted = Some(OPENED_CURSOR + 3_000);
    assert_eq!(adapter.seal_transport_cursor(promoted, |_| true), promoted);
    for (id, created_at) in [(3, OPENED_CURSOR + 2_500), (4, OPENED_CURSOR + 1_500)] {
        relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
            &alice,
            id,
            created_at,
            TransportDeliveryPlane::Group,
        ));
    }
    settles().await;
    assert_eq!(
        kept.lock()
            .unwrap()
            .iter()
            .map(|delivery| delivery.message.timestamp.0)
            .collect::<Vec<_>>(),
        [OPENED_CURSOR + 1_000, OPENED_CURSOR + 2_500]
    );
    assert_eq!(
        drain_queued_created_at(&adapter),
        [OPENED_CURSOR + 1_001, OPENED_CURSOR + 1_500]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_spill_a_delivery_below_the_live_floor_becomes_bounded_loss() {
    let marked = Arc::new(StdMutex::new(Vec::new()));
    let marker_updated = Arc::new(tokio::sync::Notify::new());
    let recorded = marked.clone();
    let notify_marker = marker_updated.clone();
    let marker: AccountDeliveryRecoveryMarker = Arc::new(move |_, dropped, earliest, _| {
        recorded.lock().unwrap().push((dropped, earliest));
        notify_marker.notify_waiters();
        Ok(())
    });
    let (relay_plane, adapter, alice) = cursor_floor_adapter(None, Some(marker));
    let promoted = Some(OPENED_CURSOR + 2_000);
    assert_eq!(adapter.seal_transport_cursor(promoted, |_| true), promoted);
    let lost_at = OPENED_CURSOR + 1_000;
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        1,
        lost_at,
        TransportDeliveryPlane::Group,
    ));
    assert!(adapter.delivery_loss_blocks_cursor());
    assert_eq!(
        adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true),
        None,
        "pending loss holds every commit"
    );
    timeout(Duration::from_secs(5), async {
        loop {
            let notified = marker_updated.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !marked.lock().unwrap().is_empty() {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("the loss becomes a durable marker");
    assert_eq!(
        marked.lock().unwrap().last().copied(),
        Some((1, Some(lost_at))),
        "the marker bounds recovery at the lost delivery"
    );
    let received = timeout(Duration::from_secs(5), adapter.receive_account_delivery())
        .await
        .expect("the control record follows its durable marker")
        .unwrap();
    assert!(matches!(
        received,
        Some(AccountDeliveryReceive::Overflow(overflow))
            if overflow.dropped == 1 && overflow.earliest_dropped == Some(lost_at)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_save_lowers_the_floor_its_seal_raised() {
    let (store, kept) = recording_spill_store();
    let (relay_plane, adapter, alice) = cursor_floor_adapter(Some(store), None);
    let opened = Some(OPENED_CURSOR);
    let promoted = Some(OPENED_CURSOR + 2_000);
    assert_eq!(adapter.seal_transport_cursor(promoted, |_| true), promoted);
    // Placed while the save runs, below the promoted floor.
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        1,
        OPENED_CURSOR + 1_000,
        TransportDeliveryPlane::Group,
    ));
    // The save failed; the opened cursor is still what a restart uses.
    adapter.unseal_transport_cursor(opened);
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        2,
        OPENED_CURSOR + 1_001,
        TransportDeliveryPlane::Group,
    ));
    wait_stored_spill_settled(&adapter).await;
    assert_eq!(
        adapter.seal_transport_cursor(promoted, |_| true),
        Some(OPENED_CURSOR + 1_001 + CURSOR_LOOKBACK),
        "what the restored floor covers is queued, and caps the next commit"
    );
    assert_eq!(
        kept.lock()
            .unwrap()
            .iter()
            .map(|delivery| delivery.message.timestamp.0)
            .collect::<Vec<_>>(),
        [OPENED_CURSOR + 1_000],
        "a delivery spilled before the failure stays spilled"
    );
    assert_eq!(drain_queued_created_at(&adapter), [OPENED_CURSOR + 1_001]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_adapter_cannot_promote_the_cursor() {
    let (store, _) = recording_spill_store();
    let (relay_plane, first, alice) = cursor_floor_adapter(Some(store.clone()), None);
    let replacement = relay_plane.account_adapter_with_recovery_marker(
        alice,
        Arc::new(RecordingRelayClient::default()),
        None,
        Some(store),
    );
    let candidate = Some(OPENED_CURSOR + 2_000);
    assert_eq!(
        first.seal_transport_cursor(candidate, |_| true),
        None,
        "the queue it drains is not the one the router tracks"
    );
    assert_eq!(
        replacement.seal_transport_cursor(candidate, |_| true),
        candidate
    );
}

/// A settled commit a fence held reaches nothing of its own, so the cursor it
/// re-persists, which an earlier live promotion set, must not become the
/// settled floor: what only that promotion exposed is still spilled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fenced_settled_commit_keeps_spilling_what_live_promotion_exposed() {
    let (store, kept, gate) = gated_recording_spill_store();
    let (relay_plane, adapter, alice) = cursor_floor_adapter(Some(store), None);
    let promoted = Some(OPENED_CURSOR + 2_000);
    assert_eq!(adapter.seal_transport_cursor(promoted, |_| true), promoted);
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        1,
        OPENED_CURSOR + 1_000,
        TransportDeliveryPlane::Group,
    ));
    // A drain checkpoint while that hand-off is unsettled.
    let reached = adapter.seal_transport_cursor(Some(OPENED_CURSOR + 3_000), |_| true);
    assert_eq!(reached, None);
    adapter.settle_transport_cursor(reached);
    gate.open();
    wait_stored_spill_settled(&adapter).await;
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        2,
        OPENED_CURSOR + 1_001,
        TransportDeliveryPlane::Group,
    ));
    wait_stored_spill_settled(&adapter).await;
    assert_eq!(kept.lock().unwrap().len(), 2);
    assert!(drain_queued_created_at(&adapter).is_empty());
}

/// An account that never persisted a cursor has no floor at all. A delivery
/// queued before its first seal still caps it. Once that seal raised the
/// durable floor, every older arrival is spilled, however old, until a
/// settled cursor exists: before it, a restart relied on its comparison, not
/// the cursor, for everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn before_the_first_settled_cursor_a_seal_spills_every_older_arrival() {
    let (store, kept) = recording_spill_store();
    let (relay_plane, adapter, alice) = cursor_floor_adapter_opened(Some(store), None, None);
    let route = |id: u8, created_at: u64| {
        relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
            &alice,
            id,
            created_at,
            TransportDeliveryPlane::Group,
        ));
    };
    let settles = || wait_stored_spill_settled(&adapter);
    let candidate = Some(OPENED_CURSOR + 2_000);
    route(1, OPENED_CURSOR + 500);
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        Some(OPENED_CURSOR + 500 + CURSOR_LOOKBACK),
        "with no floor yet, every queued delivery caps the first seal"
    );
    assert_eq!(drain_queued_created_at(&adapter), [OPENED_CURSOR + 500]);
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        candidate
    );
    assert!(!adapter.transport_cursor_settled());

    route(2, OPENED_CURSOR - 50_000);
    route(3, OPENED_CURSOR + 2_000 - CURSOR_LOOKBACK);
    settles().await;
    assert_eq!(
        kept.lock()
            .unwrap()
            .iter()
            .map(|delivery| delivery.message.timestamp.0)
            .collect::<Vec<_>>(),
        [OPENED_CURSOR - 50_000],
        "an arrival below the durable floor is spilled with no settled floor under it"
    );
    assert_eq!(
        drain_queued_created_at(&adapter),
        [OPENED_CURSOR + 2_000 - CURSOR_LOOKBACK]
    );

    // A settled commit sets the settled floor, below which arrivals are
    // queued again, as they always were.
    adapter.settle_transport_cursor(candidate);
    assert!(adapter.transport_cursor_settled());
    route(4, OPENED_CURSOR - 40_000);
    assert_eq!(drain_queued_created_at(&adapter), [OPENED_CURSOR - 40_000]);
    assert_eq!(kept.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn account_queue_overflow_invalidates_eose_without_blocking_other_accounts() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let bob = MemberId::new(vec![0xB2; 32]);
    let alice_group_id = GroupId::new(vec![0xC3; 32]);
    let bob_group_id = GroupId::new(vec![0xC4; 32]);
    let alice_transport_group_id = vec![0xD3; 32];
    let bob_transport_group_id = vec![0xD4; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let marker_persisted = Arc::new(AtomicBool::new(false));
    let marker_attempts = Arc::new(AtomicUsize::new(0));
    let marker_flag = marker_persisted.clone();
    let attempts = marker_attempts.clone();
    let recovery_marker: AccountDeliveryRecoveryMarker = Arc::new(move |_, _, _, _| {
        if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(AccountDeliveryRecoveryMarkerError::Retryable);
        }
        marker_flag.store(true, Ordering::SeqCst);
        Ok(())
    });
    let alice_adapter = relay_plane.account_adapter_with_recovery_marker(
        alice.clone(),
        relay.clone(),
        Some(recovery_marker),
        None,
    );
    let bob_adapter = relay_plane.account_adapter(bob.clone(), relay.clone());

    for (adapter, account_id, group_id, transport_group_id) in [
        (
            &alice_adapter,
            alice.clone(),
            alice_group_id.clone(),
            alice_transport_group_id.clone(),
        ),
        (
            &bob_adapter,
            bob.clone(),
            bob_group_id.clone(),
            bob_transport_group_id.clone(),
        ),
    ] {
        adapter
            .activate_account(TransportAccountActivation {
                account_id,
                inbox_endpoints: vec![endpoint.clone()],
                group_subscriptions: vec![TransportGroupSubscription {
                    group_id,
                    transport_group_id,
                    endpoints: vec![endpoint.clone()],
                    retained_since: None,
                }],
                since: Some(Timestamp(1_699_999_900)),
            })
            .await
            .unwrap();
    }

    // Newest-first stored history fills Alice's deliberately undrained queue.
    // At least one older delivery is then omitted from that queue while the
    // shared router must remain available to Bob.
    for index in 0..=ACCOUNT_DELIVERY_BUFFER {
        let mut event = group_event(&format!("alice-{index}"), &alice_transport_group_id);
        event.created_at = 1_700_100_000_u64.saturating_sub(index as u64);
        event.id = event.computed_id();
        relay_plane.route_account_delivery_for_test(router_group_delivery(
            &alice,
            alice_group_id.clone(),
            event,
        ));
    }

    relay_plane.route_account_delivery_for_test(router_group_delivery(
        &bob,
        bob_group_id.clone(),
        group_event("bob-after-alice-overflow", &bob_transport_group_id),
    ));
    let bob_delivery = timeout(Duration::from_secs(1), bob_adapter.receive())
        .await
        .expect("Alice's full queue must not block Bob")
        .unwrap()
        .unwrap();
    assert_eq!(bob_delivery.account_id, bob);
    assert_eq!(bob_delivery.group_id_hint, Some(bob_group_id));

    let bob_subscription_ids = relay
        .subscriptions
        .lock()
        .unwrap()
        .iter()
        .filter(|subscription| subscription.account_id() == &bob)
        .map(NostrSubscription::subscription_id)
        .collect::<Vec<_>>();
    assert!(!bob_subscription_ids.is_empty());
    for subscription_id in bob_subscription_ids {
        relay.send_eose(&endpoint, subscription_id).await;
    }
    assert!(
        bob_adapter.account_subscription_eose().await.complete(),
        "Alice's full queue must not block Bob's EOSE"
    );

    let alice_subscription_ids = relay
        .subscriptions
        .lock()
        .unwrap()
        .iter()
        .filter(|subscription| subscription.account_id() == &alice)
        .map(NostrSubscription::subscription_id)
        .collect::<Vec<_>>();
    assert!(!alice_subscription_ids.is_empty());
    for subscription_id in alice_subscription_ids {
        relay.send_eose(&endpoint, subscription_id).await;
    }

    assert!(
        !alice_adapter.account_subscription_eose().await.complete(),
        "EOSE must stay incomplete while Alice has an unresolved delivery gap"
    );
    let health = relay_plane.relay_health().await;
    assert!(health.account_delivery_queue_depth >= ACCOUNT_DELIVERY_BUFFER);
    assert!(health.account_delivery_max_queue_depth >= ACCOUNT_DELIVERY_BUFFER as u64);
    assert!(health.account_delivery_dropped >= 1);
    assert_eq!(health.account_delivery_recovery_attempts, 0);

    let (retained, overflow) = timeout(Duration::from_secs(1), async {
        let mut retained = 0_usize;
        loop {
            match alice_adapter
                .receive_account_delivery()
                .await
                .unwrap()
                .expect("Alice's route stays open")
            {
                AccountDeliveryReceive::Delivery(_) => retained += 1,
                AccountDeliveryReceive::Overflow(overflow) => break (retained, overflow),
            }
        }
    })
    .await
    .expect("the reserved overflow record must follow the retained prefix");
    assert_eq!(retained, ACCOUNT_DELIVERY_BUFFER);
    assert!(
        marker_persisted.load(Ordering::SeqCst),
        "the overflow control record is released only after durable marking"
    );
    assert!(
        marker_attempts.load(Ordering::SeqCst) >= 2,
        "the single marker worker must retry without retaining omitted deliveries"
    );
    assert!(overflow.dropped >= 1);
    assert!(overflow.queue_depth >= ACCOUNT_DELIVERY_BUFFER);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_and_runtime_kind_445_shape_rejection_are_both_malformed() {
    let transport_group_id = vec![0xD4; 32];
    let mut event = group_event("extra-tag", &transport_group_id);
    event.tags.push(vec!["e".into(), "11".repeat(32)]);
    event.id = event.computed_id();

    assert!(matches!(
        event.to_transport_message(),
        Err(NostrPeelerError::Malformed(_))
    ));

    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay);
    let runtime_error = relay_plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: TransportEndpoint("wss://relay.example".into()),
            subscription_id: Some("group-sub".into()),
            event,
        })
        .await
        .expect_err("runtime seam must reject the same malformed fixture");

    assert!(
        matches!(runtime_error, TransportAdapterError::InvalidInboundEncoding),
        "runtime rejection must preserve the malformed classification"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn published_group_event_is_fanned_out_to_matching_local_accounts() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let alice = MemberId::new(vec![0xA1; 32]);
    let bob = MemberId::new(vec![0xB2; 32]);
    let group_id = GroupId::new(vec![0xC3; 32]);
    let transport_group_id = vec![0xD4; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let alice_adapter = relay_plane.account_adapter(alice.clone(), relay.clone());
    let bob_adapter = relay_plane.account_adapter(bob.clone(), relay.clone());
    let subscription = TransportGroupSubscription {
        group_id: group_id.clone(),
        transport_group_id: transport_group_id.clone(),
        endpoints: vec![endpoint.clone()],
        retained_since: None,
    };

    alice_adapter
        .activate_account(TransportAccountActivation {
            account_id: alice.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![subscription.clone()],
            since: None,
        })
        .await
        .unwrap();
    bob_adapter
        .activate_account(TransportAccountActivation {
            account_id: bob.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![subscription],
            since: None,
        })
        .await
        .unwrap();

    let message = group_event("33", &transport_group_id)
        .to_transport_message()
        .unwrap();
    alice_adapter
        .publish(TransportPublishRequest {
            account_id: alice,
            message: message.clone(),
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id,
                endpoints: vec![endpoint],
            },
            required_acks: 0,
        })
        .await
        .unwrap();

    let bob_delivery = bob_adapter.receive().await.unwrap().unwrap();
    assert_eq!(bob_delivery.account_id, bob);
    assert_eq!(bob_delivery.group_id_hint, Some(group_id));
    assert_eq!(bob_delivery.message, message);
    assert_eq!(
        bob_delivery.source.subscription_id.as_deref(),
        Some("local-publish")
    );
    // Empty acceptance fails the at-least-one rule even when required_acks is 0,
    // while the historical local-delivery fallback above stays in place.
    let metrics = relay_plane.relay_telemetry().await.metrics;
    assert_eq!(
        (
            metrics.publish_attempts,
            metrics.publish_successes,
            metrics.publish_failures
        ),
        (1, 0, 1)
    );
}

async fn directory_plane_with_active_subscription(
    subscription_id: &str,
    authors: Vec<String>,
    kinds: Vec<u64>,
) -> DirectoryRelayPlane {
    let directory = DirectoryRelayPlane::new(Arc::new(RecordingDirectoryFetcher::default()));
    let mut desired = HashMap::new();
    desired.insert(
        subscription_id.to_owned(),
        DirectorySubscriptionFilter::new(authors, kinds),
    );
    directory
        .replace_subscriptions(desired)
        .await
        .expect("active subscription is recorded");
    directory
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_sync_keeps_filter_for_subscription_created_before_later_error() {
    let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let relay_plane = MarmotRelayPlane::full_history_with_loopback(true);
    let author = "11".repeat(32);
    let subscription_id = "directory_users_0_first".to_owned();
    let plan = DirectorySyncPlan {
        endpoints: vec![TransportEndpoint(relay_url)],
        watched_user_count: 2,
        batches: vec![
            DirectorySyncBatch {
                subscription_id: subscription_id.clone(),
                authors: vec![author.clone()],
                kinds: vec![0],
                reference: None,
                since: None,
            },
            DirectorySyncBatch {
                subscription_id: "directory_users_1_invalid".to_owned(),
                authors: vec!["not-a-public-key".to_owned()],
                kinds: vec![0],
                reference: None,
                since: None,
            },
        ],
    };

    let err = relay_plane
        .sync_directory_user_subscriptions(plan, false)
        .await
        .expect_err("the invalid later batch must fail the sync");
    assert_eq!(err, "invalid directory author");

    let sdk_subscriptions = relay_plane
        .inner
        .transport
        .directory_client
        .as_ref()
        .unwrap()
        .subscriptions()
        .await;
    assert!(
        sdk_subscriptions.contains_key(&SubscriptionId::new(subscription_id.clone())),
        "the first SDK subscription must be live before the later batch fails"
    );
    assert!(
        !relay_plane
            .inner
            .transport
            .sdk_relay_client
            .as_ref()
            .unwrap()
            .client()
            .subscriptions()
            .await
            .contains_key(&SubscriptionId::new(subscription_id.clone())),
        "directory read filters must never be installed on the account transport client"
    );
    assert!(
        relay_plane
            .inner
            .directory
            .accepts_live_event(&subscription_id, &author, 0)
            .await,
        "the validation filter must be committed for every live SDK subscription"
    );

    relay_plane
        .sync_directory_user_subscriptions(
            DirectorySyncPlan {
                endpoints: Vec::new(),
                watched_user_count: 0,
                batches: Vec::new(),
            },
            false,
        )
        .await
        .expect("empty plan removes stale directory interests");
    assert!(
        !relay_plane
            .inner
            .transport
            .directory_client
            .as_ref()
            .unwrap()
            .subscriptions()
            .await
            .contains_key(&SubscriptionId::new(subscription_id.clone()))
    );
    assert!(
        !relay_plane
            .inner
            .directory
            .accepts_live_event(&subscription_id, &author, 0)
            .await
    );

    relay_plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_endpoint_change_retries_a_batch_left_pending_by_partial_failure() {
    use nostr::prelude::{EventBuilder, Keys};

    let old_relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let new_relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
    let old_url = old_relay.url().await.to_string();
    let new_url = new_relay.url().await.to_string();
    let alice = Keys::generate();
    let bob = Keys::generate();
    let relay_plane = MarmotRelayPlane::full_history_with_loopback(true);
    let mut events = relay_plane.subscribe_directory_events();
    let plan = |endpoint: &str, bob_author: String| DirectorySyncPlan {
        endpoints: vec![TransportEndpoint(endpoint.to_owned())],
        watched_user_count: 2,
        batches: vec![
            DirectorySyncBatch {
                subscription_id: "directory_users_alice".to_owned(),
                authors: vec![alice.public_key().to_hex()],
                kinds: vec![0],
                reference: None,
                since: None,
            },
            DirectorySyncBatch {
                subscription_id: "directory_users_bob".to_owned(),
                authors: vec![bob_author],
                kinds: vec![0],
                reference: None,
                since: None,
            },
        ],
    };

    relay_plane
        .sync_directory_user_subscriptions(plan(&old_url, bob.public_key().to_hex()), false)
        .await
        .unwrap();
    assert_eq!(
        relay_plane
            .inner
            .directory
            .stats()
            .await
            .active_subscriptions,
        2
    );

    assert_eq!(
        relay_plane
            .sync_directory_user_subscriptions(plan(&new_url, "invalid-pubkey".to_owned()), false)
            .await
            .unwrap_err(),
        "invalid directory author"
    );
    let desired = [
        "directory_users_alice".to_owned(),
        "directory_users_bob".to_owned(),
    ]
    .into_iter()
    .collect();
    let (to_add, _) = relay_plane
        .inner
        .directory
        .subscription_diff(&desired)
        .await;
    assert_eq!(
        to_add,
        ["directory_users_bob".to_owned()].into_iter().collect()
    );
    assert_eq!(
        relay_plane
            .inner
            .directory
            .stats()
            .await
            .active_subscriptions,
        1
    );

    relay_plane
        .sync_directory_user_subscriptions(plan(&new_url, bob.public_key().to_hex()), false)
        .await
        .unwrap();
    assert_eq!(
        relay_plane
            .inner
            .directory
            .stats()
            .await
            .active_subscriptions,
        2
    );

    let writer = NostrSdkClient::default();
    let relay_url = RelayUrl::parse(&new_url).unwrap();
    writer.add_relay(relay_url.clone()).await.unwrap();
    writer
        .try_connect_relay(relay_url.clone())
        .timeout(Duration::from_secs(5))
        .await
        .unwrap();
    let profile = EventBuilder::new(Kind::Metadata, r#"{"name":"bob"}"#)
        .finalize(&bob)
        .unwrap();
    writer.send_event(&profile).to([relay_url]).await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if let DirectoryRelayPlaneEvent::Record(record) = events.recv().await.unwrap()
                && record.event().id == profile.id.to_hex()
            {
                break;
            }
        }
    })
    .await
    .expect("Bob's retried subscription must deliver from the new relay");
    writer.shutdown().await;
    relay_plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_subscribe_error_restores_filter_and_keeps_rebuild_pending() {
    let id = "directory_users_retry";
    let old_author = "11".repeat(32);
    let new_author = "22".repeat(32);
    let directory =
        directory_plane_with_active_subscription(id, vec![old_author.clone()], vec![0]).await;
    let endpoint = RelayUrl::parse("wss://relay.example").unwrap();
    directory.set_subscription_endpoints(&[endpoint]).await;
    directory
        .mark_rebuild_pending(&[id.to_owned()].into_iter().collect())
        .await;
    let previous = directory
        .record_subscription_filter(
            id.to_owned(),
            DirectorySubscriptionFilter::new(vec![new_author.clone()], vec![0]),
        )
        .await;
    directory
        .restore_failed_subscription_filter(id, previous)
        .await;

    let (to_add, _) = directory
        .subscription_diff(&[id.to_owned()].into_iter().collect())
        .await;
    assert!(to_add.contains(id));
    assert_eq!(directory.stats().await.active_subscriptions, 0);
    assert!(directory.accepts_live_event(id, &old_author, 0).await);
    assert!(!directory.accepts_live_event(id, &new_author, 0).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_forwards_immediate_event_while_rebuild_is_pending() {
    use nostr::prelude::{EventBuilder, Keys};

    let keys = Keys::generate();
    let id = "directory_users_immediate";
    let endpoint = RelayUrl::parse("wss://relay.example").unwrap();
    let directory =
        directory_plane_with_active_subscription(id, vec![keys.public_key().to_hex()], vec![0])
            .await;
    directory
        .set_subscription_endpoints(std::slice::from_ref(&endpoint))
        .await;
    directory
        .mark_rebuild_pending(&[id.to_owned()].into_iter().collect())
        .await;
    let previous = directory
        .record_subscription_filter(
            id.to_owned(),
            DirectorySubscriptionFilter::new(vec![keys.public_key().to_hex()], vec![0]),
        )
        .await;
    let source = Arc::new(TestNotificationSource {
        sender: broadcast::channel(8).0,
        subscriptions: AtomicUsize::new(0),
        preload_lag: false,
        panic_first: AtomicBool::new(false),
        lag_floor: NostrNotificationLossFloor::Unbounded,
        shutdown: AtomicBool::new(false),
    });
    let (sender, mut events) = broadcast::channel(8);
    let forwarder = spawn_directory_notification_forwarder(
        source.client_notifications(),
        sender,
        directory.clone(),
    );
    timeout(Duration::from_secs(2), async {
        while source.subscriptions.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let profile = EventBuilder::new(Kind::Metadata, r#"{"name":"immediate"}"#)
        .finalize(&keys)
        .unwrap();
    source.send(RelayPoolNotification::Message {
        relay_url: endpoint.clone(),
        message: Box::new(RelayMessage::Event {
            subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(id)),
            event: std::borrow::Cow::Owned(profile.clone()),
        }),
    });
    let record = timeout(Duration::from_secs(2), events.recv())
        .await
        .unwrap()
        .unwrap();
    let DirectoryRelayPlaneEvent::Record(record) = record else {
        panic!("immediate matching event must be forwarded while subscribe is still pending");
    };
    assert_eq!(record.event().id, profile.id.to_hex());
    assert_eq!(directory.stats().await.active_subscriptions, 0);

    directory
        .restore_failed_subscription_filter(id, previous)
        .await;
    let (to_add, _) = directory
        .subscription_diff(&[id.to_owned()].into_iter().collect())
        .await;
    assert!(to_add.contains(id));
    assert_eq!(directory.stats().await.active_subscriptions, 0);
    assert!(directory.mark_auth_required(id, endpoint.as_str()).await);
    source.send(RelayPoolNotification::Message {
        relay_url: endpoint,
        message: Box::new(RelayMessage::Event {
            subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(id)),
            event: std::borrow::Cow::Owned(profile),
        }),
    });
    source.send(RelayPoolNotification::Shutdown);
    timeout(Duration::from_secs(2), forwarder)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_forwarder_verifies_each_notification_independently() {
    let keys = Keys::generate();
    let id = "directory_identity";
    let endpoint = RelayUrl::parse("wss://relay.example").unwrap();
    let directory =
        directory_plane_with_active_subscription(id, vec![keys.public_key().to_hex()], vec![0])
            .await;
    let other_endpoint = RelayUrl::parse("wss://relay-two.example").unwrap();
    directory
        .set_subscription_endpoints(&[endpoint.clone(), other_endpoint.clone()])
        .await;
    let valid = EventBuilder::new(Kind::Metadata, r#"{"name":"authentic"}"#)
        .finalize(&keys)
        .unwrap();
    let mut tampered = valid.clone();
    tampered.content = r#"{"name":"forged"}"#.into();
    let mut invalid_signature = valid.clone();
    invalid_signature.sig = nostr::event::Signature::from_byte_array([0; 64]);
    assert!(!tampered.verify_id());
    assert!(invalid_signature.verify_id());
    assert!(!invalid_signature.verify_signature());
    // Exercise the real forwarder after SDK admission:
    // 1. First-seen `ClientNotification::Event` is ignored (no double delivery).
    // 2. Per-message `RelayMessage::Event` verifies supplied bytes on every copy
    //    (mdk#2521) and forwards copies from a second relay without SDK
    //    `seen_event_ids` hiding them (#2897).
    let notifications = vec![
        NotificationUpdate::Notification(ClientNotification::Event {
            relay_url: endpoint.clone(),
            subscription_id: SubscriptionId::new(id),
            event: Box::new(valid.clone()),
        }),
        NotificationUpdate::Notification(ClientNotification::Message {
            relay_url: endpoint.clone(),
            message: Box::new(RelayMessage::Event {
                subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(id)),
                event: std::borrow::Cow::Owned(tampered),
            }),
        }),
        NotificationUpdate::Notification(ClientNotification::Message {
            relay_url: endpoint.clone(),
            message: Box::new(RelayMessage::Event {
                subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(id)),
                event: std::borrow::Cow::Owned(invalid_signature),
            }),
        }),
        NotificationUpdate::Notification(ClientNotification::Message {
            relay_url: endpoint.clone(),
            message: Box::new(RelayMessage::Event {
                subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(id)),
                event: std::borrow::Cow::Owned(valid.clone()),
            }),
        }),
        NotificationUpdate::Notification(ClientNotification::Message {
            relay_url: other_endpoint.clone(),
            message: Box::new(RelayMessage::Event {
                subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(id)),
                event: std::borrow::Cow::Owned(valid.clone()),
            }),
        }),
    ];
    let (sender, mut events) = broadcast::channel(8);
    let forwarder = spawn_directory_notification_forwarder(
        Box::pin(futures::stream::iter(notifications)),
        sender,
        directory,
    );
    timeout(Duration::from_secs(2), forwarder)
        .await
        .unwrap()
        .unwrap();
    let mut forwarded = Vec::new();
    while let Ok(DirectoryRelayPlaneEvent::Record(record)) = events.try_recv() {
        let record = record.into_record();
        forwarded.push((record.endpoints, record.event));
    }
    let expected = NostrTransportEvent::from_nostr_event(&valid).unwrap();
    assert_eq!(
        forwarded,
        vec![
            (
                vec![TransportEndpoint(endpoint.to_string())],
                expected.clone()
            ),
            (
                vec![TransportEndpoint(other_endpoint.to_string())],
                expected
            ),
        ],
        "only authentic per-message copies cross the directory notification boundary, with each relay's endpoint preserved"
    );
}

#[test]
fn verified_event_signature_cache_enforces_verify_id_caches_schnorr_and_evicts_fifo() {
    assert_eq!(VERIFIED_SIGNATURE_CACHE_CAPACITY, 4096);

    let keys = Keys::generate();
    let e1 = EventBuilder::new(Kind::Metadata, r#"{"name":"one"}"#)
        .finalize(&keys)
        .unwrap();
    let e2 = EventBuilder::new(Kind::Metadata, r#"{"name":"two"}"#)
        .finalize(&keys)
        .unwrap();
    let e3 = EventBuilder::new(Kind::Metadata, r#"{"name":"three"}"#)
        .finalize(&keys)
        .unwrap();

    let mut cache = VerifiedEventSignatureCache::new(2);
    assert!(cache.verify(&e1));
    assert_eq!(cache.schnorr_verifications(), 1);
    assert_eq!(cache.len(), 1);
    assert!(cache.contains_event(&e1));

    // Cache hit verifies ID hash again without repeating Schnorr verification.
    assert!(cache.verify(&e1));
    assert_eq!(cache.schnorr_verifications(), 1);

    // Forged content reusing cached (id, pubkey, sig) must fail verify_id()
    // before consulting the signature cache (mdk#2521 / mdk#709).
    let mut forged = e1.clone();
    forged.content = r#"{"name":"forged"}"#.into();
    assert!(cache.contains_event(&forged));
    assert!(!cache.verify(&forged));
    assert_eq!(cache.schnorr_verifications(), 1);

    // Zeroed signature on a valid ID fails Schnorr and is not cached.
    let mut bad_sig = e2.clone();
    bad_sig.sig = nostr::event::Signature::from_byte_array([0; 64]);
    assert!(bad_sig.verify_id());
    assert!(!cache.verify(&bad_sig));
    assert_eq!(cache.schnorr_verifications(), 2);
    assert!(!cache.contains_event(&bad_sig));
    assert!(!cache.verify(&bad_sig));
    assert_eq!(cache.schnorr_verifications(), 3);

    // Filling past capacity=2 evicts the oldest entry FIFO.
    assert!(cache.verify(&e2));
    assert!(cache.verify(&e3));
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.schnorr_verifications(), 5);
    assert!(!cache.contains_event(&e1));
    assert!(cache.contains_event(&e2));
    assert!(cache.contains_event(&e3));

    // Re-verifying evicted e1 triggers a fresh Schnorr check and evicts e2.
    assert!(cache.verify(&e1));
    assert_eq!(cache.schnorr_verifications(), 6);
    assert_eq!(cache.len(), 2);
    assert!(cache.contains_event(&e1));
    assert!(!cache.contains_event(&e2));
    assert!(cache.contains_event(&e3));

    // Zero-capacity cache still verifies without storing entries.
    let mut zero_cache = VerifiedEventSignatureCache::new(0);
    assert!(zero_cache.verify(&e1));
    assert_eq!(zero_cache.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_forwarder_filters_before_crypto_verify_and_preserves_per_relay_endpoints() {
    let keys = Keys::generate();
    let other_keys = Keys::generate();
    let sub_id = "directory_identity";
    let tag_sub_id = "directory_deletions";
    let endpoint_a = RelayUrl::parse("wss://relay-a.example").unwrap();
    let endpoint_b = RelayUrl::parse("wss://relay-b.example").unwrap();
    let auth_blocked_endpoint = RelayUrl::parse("wss://relay-auth.example").unwrap();
    let unknown_endpoint = RelayUrl::parse("wss://relay-unknown.example").unwrap();

    let directory = DirectoryRelayPlane::new(Arc::new(RecordingDirectoryFetcher::default()));
    let mut tag_filter =
        DirectorySubscriptionFilter::new(vec![keys.public_key().to_hex()], vec![5]);
    tag_filter.reference = Some(('k', "30443".to_owned()));
    let mut desired = HashMap::new();
    desired.insert(
        sub_id.to_owned(),
        DirectorySubscriptionFilter::new(vec![keys.public_key().to_hex()], vec![0]),
    );
    desired.insert(tag_sub_id.to_owned(), tag_filter);
    directory.replace_subscriptions(desired).await.unwrap();
    directory
        .set_subscription_endpoints(&[
            endpoint_a.clone(),
            endpoint_b.clone(),
            auth_blocked_endpoint.clone(),
        ])
        .await;
    assert!(
        directory
            .mark_auth_required(sub_id, auth_blocked_endpoint.as_str())
            .await
    );

    let valid = EventBuilder::new(Kind::Metadata, r#"{"name":"authentic"}"#)
        .finalize(&keys)
        .unwrap();
    let wrong_author = EventBuilder::new(Kind::Metadata, r#"{"name":"stranger"}"#)
        .finalize(&other_keys)
        .unwrap();
    let wrong_kind = EventBuilder::new(Kind::TextNote, "unsolicited")
        .finalize(&keys)
        .unwrap();
    let wrong_tag = EventBuilder::new(Kind::from(5), "")
        .tag(nostr_sdk::prelude::Tag::parse(["k", "0"]).unwrap())
        .finalize(&keys)
        .unwrap();
    let matching_tag = EventBuilder::new(Kind::from(5), "")
        .tag(nostr_sdk::prelude::Tag::parse(["k", "30443"]).unwrap())
        .finalize(&keys)
        .unwrap();

    let (sender, mut events) = broadcast::channel(16);
    let mut cache = VerifiedEventSignatureCache::new(VERIFIED_SIGNATURE_CACHE_CAPACITY);

    // Every rejected filter case must exit BEFORE hashing/Schnorr-verifying.
    let sub = SubscriptionId::new(sub_id);
    let other_sub = SubscriptionId::new("unknown_sub");
    let tag_sub = SubscriptionId::new(tag_sub_id);
    forward_directory_relay_event(
        &directory,
        &sender,
        &mut cache,
        &sub,
        &endpoint_a,
        &wrong_author,
    )
    .await;
    forward_directory_relay_event(
        &directory,
        &sender,
        &mut cache,
        &sub,
        &endpoint_a,
        &wrong_kind,
    )
    .await;
    forward_directory_relay_event(
        &directory,
        &sender,
        &mut cache,
        &other_sub,
        &endpoint_a,
        &valid,
    )
    .await;
    forward_directory_relay_event(
        &directory,
        &sender,
        &mut cache,
        &sub,
        &unknown_endpoint,
        &valid,
    )
    .await;
    forward_directory_relay_event(
        &directory,
        &sender,
        &mut cache,
        &sub,
        &auth_blocked_endpoint,
        &valid,
    )
    .await;
    forward_directory_relay_event(
        &directory,
        &sender,
        &mut cache,
        &tag_sub,
        &endpoint_a,
        &wrong_tag,
    )
    .await;
    assert_eq!(
        cache.schnorr_verifications(),
        0,
        "unrequested notifications must be filtered before any Schnorr check"
    );
    assert_eq!(cache.len(), 0);
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));

    // Admitted copies from two relays trigger Schnorr verification once and preserve each endpoint.
    forward_directory_relay_event(&directory, &sender, &mut cache, &sub, &endpoint_a, &valid).await;
    forward_directory_relay_event(&directory, &sender, &mut cache, &sub, &endpoint_b, &valid).await;
    assert_eq!(cache.schnorr_verifications(), 1);

    // Tampered copy on a matching filter fails verify_id() even when (id, pubkey, sig) is cached.
    let mut forged = valid.clone();
    forged.content = r#"{"name":"tampered"}"#.into();
    forward_directory_relay_event(&directory, &sender, &mut cache, &sub, &endpoint_b, &forged)
        .await;
    assert_eq!(cache.schnorr_verifications(), 1);

    // Matching referenced tag copy also passes filter and verifies once.
    forward_directory_relay_event(
        &directory,
        &sender,
        &mut cache,
        &tag_sub,
        &endpoint_a,
        &matching_tag,
    )
    .await;
    assert_eq!(cache.schnorr_verifications(), 2);

    let mut forwarded = Vec::new();
    while let Ok(DirectoryRelayPlaneEvent::Record(record)) = events.try_recv() {
        let record = record.into_record();
        forwarded.push((record.endpoints, record.event));
    }
    assert_eq!(
        forwarded,
        vec![
            (
                vec![TransportEndpoint(endpoint_a.to_string())],
                NostrTransportEvent::from_nostr_event(&valid).unwrap(),
            ),
            (
                vec![TransportEndpoint(endpoint_b.to_string())],
                NostrTransportEvent::from_nostr_event(&valid).unwrap(),
            ),
            (
                vec![TransportEndpoint(endpoint_a.to_string())],
                NostrTransportEvent::from_nostr_event(&matching_tag).unwrap(),
            ),
        ]
    );
}

#[test]
fn verified_directory_relay_event_record_rejects_forged_events() {
    let keys = Keys::generate();
    let valid = EventBuilder::new(Kind::Metadata, r#"{"name":"authentic"}"#)
        .finalize(&keys)
        .unwrap();
    let endpoints = vec![TransportEndpoint("wss://relay.example".into())];

    let verified =
        VerifiedDirectoryRelayEventRecord::try_from_nostr_event(endpoints.clone(), &valid)
            .expect("valid signed event wraps cleanly");
    assert_eq!(
        verified.event(),
        &NostrTransportEvent::from_nostr_event(&valid).unwrap()
    );
    assert_eq!(verified.as_record().endpoints, endpoints);
    assert_eq!(
        verified.into_record().event,
        NostrTransportEvent::from_nostr_event(&valid).unwrap()
    );

    let mut forged_body = valid.clone();
    forged_body.content = r#"{"name":"forged"}"#.into();
    assert!(
        VerifiedDirectoryRelayEventRecord::try_from_nostr_event(endpoints.clone(), &forged_body)
            .is_err()
    );

    let mut invalid_sig = valid;
    invalid_sig.sig = nostr::event::Signature::from_byte_array([0; 64]);
    assert!(
        VerifiedDirectoryRelayEventRecord::try_from_nostr_event(endpoints, &invalid_sig).is_err()
    );
}

async fn directory_live_auth_challenge(deny_read: bool) {
    use futures::{SinkExt, StreamExt};
    use nostr::prelude::{EventBuilder, Keys};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    let keys = Keys::generate();
    let profile = EventBuilder::new(Kind::Metadata, r#"{"name":"jack"}"#)
        .finalize(&keys)
        .unwrap();
    let expected_id = profile.id.to_hex();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
    let requests = Arc::new(AtomicUsize::new(0));
    let auth_responses = Arc::new(AtomicUsize::new(0));
    let server = {
        let requests = requests.clone();
        let auth_responses = auth_responses.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = socket.next().await {
                let Message::Text(text) = message else {
                    continue;
                };
                let request: serde_json::Value = serde_json::from_str(&text).unwrap();
                if request[0] == "AUTH" {
                    auth_responses.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                if request[0] != "REQ" {
                    continue;
                }
                requests.fetch_add(1, Ordering::SeqCst);
                let subscription = request[1].as_str().unwrap();
                socket
                    .send(Message::Text(r#"["AUTH","optional-challenge"]"#.into()))
                    .await
                    .unwrap();
                let reply = if deny_read {
                    serde_json::json!([
                        "CLOSED",
                        subscription,
                        "auth-required: read requires login"
                    ])
                } else {
                    serde_json::json!(["EVENT", subscription, profile])
                };
                socket
                    .send(Message::Text(reply.to_string().into()))
                    .await
                    .unwrap();
                if !deny_read {
                    socket
                        .send(Message::Text(
                            serde_json::json!(["EOSE", subscription]).to_string().into(),
                        ))
                        .await
                        .unwrap();
                }
            }
        })
    };

    let relay_plane = MarmotRelayPlane::full_history_with_loopback(true);
    let mut events = relay_plane.subscribe_directory_events();
    relay_plane
        .sync_directory_user_subscriptions(
            DirectorySyncPlan {
                endpoints: vec![endpoint],
                watched_user_count: 1,
                batches: vec![DirectorySyncBatch {
                    subscription_id: "directory_users_auth".to_owned(),
                    authors: vec![keys.public_key().to_hex()],
                    kinds: vec![0],
                    reference: None,
                    since: None,
                }],
            },
            false,
        )
        .await
        .unwrap();

    if deny_read {
        timeout(Duration::from_secs(5), async {
            loop {
                let stats = relay_plane.inner.directory.stats().await;
                if stats.auth_required_routes == 1 && stats.active_subscriptions == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("auth-required CLOSE must remove healthy directory coverage");
        assert!(
            timeout(Duration::from_millis(200), events.recv())
                .await
                .is_err(),
            "auth-required must not trigger a rebuild loop"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    } else {
        let record = timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        let DirectoryRelayPlaneEvent::Record(record) = record else {
            panic!("optional AUTH must not trigger a recovery rebuild");
        };
        assert_eq!(record.event().id, expected_id);
        let stats = relay_plane.inner.directory.stats().await;
        assert_eq!(stats.auth_required_routes, 0);
        assert_eq!(stats.active_subscriptions, 1);
    }
    assert_eq!(auth_responses.load(Ordering::SeqCst), 0);
    relay_plane.shutdown().await;
    server.abort();
    let _ = server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anonymous_live_directory_auth_required_is_visible_without_retry_loop() {
    directory_live_auth_challenge(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anonymous_live_directory_accepts_event_after_optional_auth() {
    directory_live_auth_challenge(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_notification_lag_requests_refresh() {
    let source = TestNotificationSource::lag_once();
    let (sender, mut receiver) = broadcast::channel(4);
    let directory = DirectoryRelayPlane::new(Arc::new(RecordingDirectoryFetcher::default()));
    let task =
        spawn_directory_notification_forwarder(source.client_notifications(), sender, directory);
    assert!(matches!(
        timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap(),
        DirectoryRelayPlaneEvent::RecoveryRequired
    ));
    task.abort();
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_auth_required_blocks_only_the_rejecting_endpoint() {
    let keys = Keys::generate();
    let author = keys.public_key().to_hex();
    let profile = EventBuilder::new(Kind::Metadata, r#"{"name":"auth-check"}"#)
        .finalize(&keys)
        .unwrap();
    let id = "directory_users_shared";
    let directory = directory_plane_with_active_subscription(id, vec![author], vec![0]).await;
    let blocked = RelayUrl::parse("wss://blocked.example").unwrap();
    let healthy = RelayUrl::parse("wss://healthy.example").unwrap();
    assert!(
        directory
            .set_subscription_endpoints(&[blocked.clone(), healthy.clone()])
            .await
    );
    assert!(
        !directory
            .set_subscription_endpoints(&[blocked.clone(), healthy.clone()])
            .await
    );
    assert!(directory.mark_auth_required(id, blocked.as_str()).await);
    assert!(
        !directory
            .accepts_live_nostr_event_from(id, blocked.as_str(), &profile)
            .await
    );
    assert!(
        directory
            .accepts_live_nostr_event_from(id, healthy.as_str(), &profile)
            .await
    );
    let stats = directory.stats().await;
    assert_eq!(stats.auth_required_routes, 1);
    assert_eq!(stats.active_subscriptions, 1);

    assert!(directory.mark_auth_required(id, healthy.as_str()).await);
    let stats = directory.stats().await;
    assert_eq!(stats.auth_required_routes, 2);
    assert_eq!(stats.active_subscriptions, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_live_event_matching_active_subscription_is_accepted() {
    let author = "11".repeat(32);
    let directory = directory_plane_with_active_subscription(
        "directory_users_0_abc",
        vec![author.clone()],
        vec![0],
    )
    .await;

    assert!(
        directory
            .accepts_live_event("directory_users_0_abc", &author, 0)
            .await,
        "an event matching the active subscription id, author, and kind must be accepted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_live_event_with_unknown_subscription_id_is_rejected() {
    let author = "11".repeat(32);
    let directory = directory_plane_with_active_subscription(
        "directory_users_0_abc",
        vec![author.clone()],
        vec![0],
    )
    .await;

    assert!(
        !directory
            .accepts_live_event("directory_users_0_stale", &author, 0)
            .await,
        "an unknown/stale subscription id must be rejected even with a matching author and kind"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_live_event_with_wrong_author_is_rejected() {
    let author = "11".repeat(32);
    let other_author = "22".repeat(32);
    let directory =
        directory_plane_with_active_subscription("directory_users_0_abc", vec![author], vec![0])
            .await;

    assert!(
        !directory
            .accepts_live_event("directory_users_0_abc", &other_author, 0)
            .await,
        "an author the subscription never requested must be rejected (mdk#709)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_live_event_with_wrong_kind_is_rejected() {
    let author = "11".repeat(32);
    let directory = directory_plane_with_active_subscription(
        "directory_users_0_abc",
        vec![author.clone()],
        vec![0],
    )
    .await;

    // Kind 3 (contact list) is the unsolicited write the issue calls out: a
    // subscription requesting only kind 0 must never admit a kind-3 event.
    assert!(
        !directory
            .accepts_live_event("directory_users_0_abc", &author, 3)
            .await,
        "a kind outside the subscription filter must be rejected (mdk#709)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_live_event_rejected_after_subscription_removed() {
    let author = "11".repeat(32);
    let directory = directory_plane_with_active_subscription(
        "directory_users_0_abc",
        vec![author.clone()],
        vec![0],
    )
    .await;
    directory
        .replace_subscriptions(HashMap::new())
        .await
        .expect("subscriptions can be cleared");

    assert!(
        !directory
            .accepts_live_event("directory_users_0_abc", &author, 0)
            .await,
        "once a subscription is no longer active, its events must not be admitted to the cache"
    );
}

fn group_event(id_prefix: &str, transport_group_id: &[u8]) -> NostrTransportEvent {
    let mut event = NostrTransportEvent {
        id: String::new(),
        pubkey: "22".repeat(32),
        created_at: 1_700_000_000,
        kind: KIND_MARMOT_GROUP_MESSAGE,
        tags: vec![vec!["h".into(), hex::encode(transport_group_id)]],
        content: format!("encrypted {id_prefix}"),
        sig: None,
    };
    sign_group_event(&mut event);
    event
}

fn sign_group_event(event: &mut NostrTransportEvent) {
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};

    let signed = EventBuilder::new(Kind::MlsGroupMessage, event.content.clone())
        .tags(
            event
                .tags
                .iter()
                .map(|tag| Tag::parse(tag.clone()).unwrap()),
        )
        .custom_created_at(Timestamp::from_secs(event.created_at))
        .finalize(&Keys::parse(&"11".repeat(32)).unwrap())
        .unwrap();
    *event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
}

#[tokio::test(start_paused = true)]
async fn supervised_notification_lag_delivers_later_inbound_exactly_once() {
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys, Tag};

    // This test runs the plane's shared notification consumer itself.
    let relay = Arc::new(RecordingRelayClient::without_relay_messages());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let group_id = GroupId::new(vec![0xC3; 32]);
    let transport_group_id = vec![0xD4; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let adapter = relay_plane.account_adapter(account.clone(), relay.clone());
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint.clone()],
                retained_since: None,
            }],
            since: None,
        })
        .await
        .unwrap();
    let subscriptions = relay.subscriptions.lock().unwrap().len();

    let source = Arc::new(TestNotificationSource::lag_once());
    let supervisor =
        spawn_relay_notification_supervisor(source.clone(), relay_plane.inner.transport.clone());

    timeout(Duration::from_secs(2), async {
        while relay_plane
            .inner
            .transport
            .notification_forwarder_health
            .snapshot()
            .lag_incidents
            == 0
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the deterministic overrun should be recorded as a lag");
    assert!(
        matches!(
            timeout(Duration::from_secs(1), adapter.receive_account_delivery())
                .await
                .unwrap()
                .unwrap(),
            Some(AccountDeliveryReceive::Overflow(overflow)) if overflow.notification_losses == 1
        ),
        "the lag reaches the account as a control record on its open route"
    );

    let outbound = group_event("outbound-still-available", &transport_group_id)
        .to_transport_message()
        .unwrap();
    adapter
        .publish(TransportPublishRequest {
            account_id: account.clone(),
            message: outbound,
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![endpoint],
            },
            required_acks: 0,
        })
        .await
        .expect("outbound publishing remains available after a lag");

    let group_subscription = issued_id(&relay, |subscription| {
        matches!(subscription, NostrSubscription::GroupBatch { .. })
    });
    let later = EventBuilder::new(Kind::MlsGroupMessage, "encrypted recovery after-lag")
        .tags([Tag::custom("h", [hex::encode(&transport_group_id)])])
        .custom_created_at(NostrTimestamp::from_secs(1_700_000_001))
        .finalize(&Keys::generate())
        .unwrap();
    let expected_message_id = NostrTransportEvent::from_nostr_event(&later)
        .unwrap()
        .to_transport_message()
        .unwrap()
        .id;
    // Recording the injected lag does not mean its surviving preload notice
    // has left the one-slot source. Do not overwrite that notice with the
    // later event and accidentally create another real notification loss.
    timeout(Duration::from_secs(1), async {
        while !source.sender.is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the resumed consumer takes the surviving preload notice");
    source.send(RelayPoolNotification::Message {
        relay_url: RelayUrl::parse("wss://relay.example").unwrap(),
        message: Box::new(RelayMessage::Event {
            subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(&group_subscription)),
            event: std::borrow::Cow::Owned(later),
        }),
    });
    // Waiting replay sources already make admission pending before this event
    // arrives. Wait for actual inbound admission, not that pre-existing fence,
    // before putting EOSE into the one-slot source.
    timeout(Duration::from_secs(1), async {
        while relay_plane
            .inner
            .transport
            .adapter
            .metrics()
            .await
            .inbound_events_delivered
            == 0
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the resumed consumer stages the exact later ciphertext");
    source.send(RelayPoolNotification::Message {
        relay_url: RelayUrl::parse("wss://relay.example").unwrap(),
        message: Box::new(RelayMessage::eose(SubscriptionId::new(group_subscription))),
    });
    let first_delivery = timeout(Duration::from_secs(1), adapter.receive())
        .await
        .expect("the resumed consumer should deliver later inbound")
        .unwrap()
        .unwrap();
    let mut deliveries = vec![first_delivery];
    loop {
        match timeout(Duration::from_millis(50), adapter.receive()).await {
            Err(_) => break,
            Ok(Ok(Some(delivery))) => deliveries.push(delivery),
            Ok(Ok(None)) => panic!("account delivery stream closed after a lag"),
            Ok(Err(error)) => panic!("account delivery stream failed: {error}"),
        }
    }
    let matching = deliveries
        .iter()
        .filter(|delivery| delivery.message.id == expected_message_id)
        .collect::<Vec<_>>();
    assert_eq!(
        matching.len(),
        1,
        "later inbound must be delivered exactly once"
    );
    assert_eq!(matching[0].account_id, account);
    assert_eq!(matching[0].group_id_hint, Some(group_id));
    assert_eq!(
        relay_plane
            .inner
            .transport
            .notification_forwarder_health
            .snapshot()
            .lag_incidents,
        1,
        "only the deliberately injected notification loss occurs"
    );
    assert_eq!(
        relay.subscriptions.lock().unwrap().len(),
        subscriptions,
        "a lag issues no new subscription"
    );

    source.send(RelayPoolNotification::Shutdown);
    timeout(Duration::from_secs(1), supervisor)
        .await
        .expect("supervisor should stop on normal SDK shutdown")
        .unwrap();
}

#[test]
fn publish_report_preserves_fallback_message_id() {
    let request = TransportPublishRequest {
        account_id: MemberId::new(vec![0xA1; 32]),
        message: TransportMessage {
            id: MessageId::new(vec![0x55; 32]),
            payload: Vec::new(),
            timestamp: Timestamp(1),
            causal_deps: Vec::new(),
            source: TransportSource(NOSTR_SOURCE.into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![0x11],
            },
        },
        target: cgka_traits::TransportPublishTarget::Group {
            group_id: GroupId::new(vec![0x22; 32]),
            transport_group_id: vec![0x11],
            endpoints: Vec::new(),
        },
        required_acks: 2,
    };
    let report = publish_report_from_outcome(
        NostrPublishOutcome {
            message_id: None,
            accepted: Vec::new(),
            failed: Vec::new(),
        },
        request,
    );
    assert_eq!(report.message_id.as_slice(), vec![0x55; 32].as_slice());
    assert_eq!(report.required_acks, 2);
}

#[test]
fn loss_authority_notification_cannot_claim_the_queue_writer() {
    let overflow = AccountDeliveryOverflowState::default();
    overflow.record_notification_loss(&NostrNotificationLossBounds::account_wide(
        NostrNotificationLossFloor::Unbounded,
    ));
    assert!(
        !overflow.start_marker_persistence(),
        "notification incidents must be persisted by the account worker"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loss_authority_persists_count_growth_after_the_first_queue_write() {
    let overflow = AccountDeliveryOverflowState::default();
    overflow.record_drop(1, Some(1), None);
    assert!(overflow.start_marker_persistence());
    overflow
        .persist_marker_before_drop(Arc::new(|_, _, _, _| Ok(())))
        .await;
    let original = overflow.pending_snapshot().unwrap();
    overflow.record_drop(1, Some(1), None);
    assert!(
        overflow.start_marker_persistence(),
        "new count must reach durable evidence"
    );
    let observed = Arc::new(AtomicUsize::new(0));
    let count = observed.clone();
    overflow
        .persist_marker_before_drop(Arc::new(move |token, dropped, _, _| {
            assert_eq!(token, original.marker_token);
            count.store(dropped as usize, Ordering::SeqCst);
            Ok(())
        }))
        .await;
    assert_eq!(observed.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loss_authority_normal_close_does_not_invent_notification_loss() {
    let relay = Arc::new(RecordingRelayClient::default());
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let adapter = plane.account_adapter_with_recovery_marker(
        MemberId::new(vec![0xA2; 32]),
        relay,
        None,
        None,
    );
    recover_relay_notification_forwarder(
        &plane.inner.transport,
        RelayNotificationConsumerExit::Closed,
    );
    assert!(adapter.pending_delivery_overflow().is_none());
    plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loss_authority_router_updates_a_marker_with_its_control_already_queued() {
    let overflow = Arc::new(AccountDeliveryOverflowState::default());
    let (sender, mut receiver) = mpsc::channel(2);
    let latest = Arc::new(AtomicUsize::new(0));
    let observed = latest.clone();
    let marker: AccountDeliveryRecoveryMarker = Arc::new(move |_, count, _, _| {
        observed.store(count as usize, Ordering::SeqCst);
        Ok(())
    });
    let signal = overflow.record_drop(1, Some(1), None);
    persist_queue_loss(&sender, &overflow, marker.clone(), signal, None);
    timeout(Duration::from_secs(2), async {
        while sender.capacity() == 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let signal = overflow.record_drop(1, Some(1), None);
    assert!(signal.is_none(), "existing control record remains queued");
    persist_queue_loss(&sender, &overflow, marker, signal, None);
    timeout(Duration::from_secs(2), async {
        while latest.load(Ordering::SeqCst) != 2 || !overflow.marker_barrier_complete() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let AccountDeliveryEvent::Overflow { generation } = receiver.recv().await.unwrap() else {
        panic!("control record")
    };
    assert_eq!(overflow.consume_signal(generation).dropped, 2);
    assert!(
        receiver.try_recv().is_err(),
        "count updates do not enqueue duplicate controls"
    );
}

/// A reopen cancelled mid-retirement leaves nothing running. The reaper
/// retires the context, and a replacement registered afterwards keeps its
/// SDK context.
#[tokio::test(flavor = "current_thread")]
async fn cancelled_reopen_retirement_cannot_remove_a_replacement_context() {
    use futures::FutureExt;
    use nostr_sdk::prelude::Keys;

    let plane = MarmotRelayPlane::from_sdk(None, RelaySafetyPolicy::with_allow_loopback(true));
    let sdk = plane.sdk_relay_client_for_test().unwrap();
    let keys = Keys::generate();
    let alice = MemberId::new(keys.public_key().to_bytes().to_vec());
    sdk.register_account(alice.clone(), Arc::new(keys.clone()))
        .await
        .unwrap();
    // A forwarder still winding down: running blocking work ignores abort, so
    // the retirement is still waiting on it at its first poll, however soon
    // another runtime thread handles the abort. Dropping `release` ends it.
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let forwarder = tokio::task::spawn_blocking(move || {
        let _ = started.send(());
        let _ = released.recv();
    });
    running.await.unwrap();
    plane
        .inner
        .transport
        .account_notification_forwarders
        .lock()
        .await
        .insert(alice.clone(), forwarder);

    tokio::time::pause();
    // The reopening worker is cancelled after its first poll.
    assert!(
        plane
            .retire_account_session_transport(&alice)
            .now_or_never()
            .is_none()
    );
    plane.deactivate_account_context(&alice).await.unwrap();
    // The reopened session brings a new signer handle for the same identity.
    sdk.register_account(alice.clone(), Arc::new(keys))
        .await
        .expect("the reaper retired the old context");
    tokio::time::advance(RELAY_PLANE_TASK_ABORT_WAIT * 2).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    assert!(
        sdk.notification_loss_for_account(&alice).await.is_ok(),
        "no retirement outlives the cancelled worker"
    );
    drop(release);
    sdk.shutdown_accounts().await;
}

#[derive(Debug, Clone)]
struct PublicAckGate(Arc<tokio::sync::Semaphore>);

use nostr_sdk::local_relay::WritePolicyResult;
impl nostr_sdk::local_relay::WritePolicy for PublicAckGate {
    fn admit_event<'a>(
        &'a self,
        _: &'a nostr::prelude::Event,
        _: &'a std::net::SocketAddr,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = WritePolicyResult> + Send + 'a>> {
        Box::pin(async move {
            timeout(Duration::from_secs(5), self.0.acquire())
                .await
                .expect("test must release public acknowledgement")
                .unwrap()
                .forget();
            WritePolicyResult::Accept
        })
    }
}

/// Below-quorum pending endpoints share one publication deadline.
// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn publish_signed_event_shares_one_deadline_across_pending_relays() {
    use nostr_sdk::local_relay::LocalRelay;
    use nostr_sdk::local_relay::WritePolicy;

    #[derive(Debug, Clone)]
    struct HoldUntilReleased(Arc<tokio::sync::Semaphore>);

    impl WritePolicy for HoldUntilReleased {
        fn admit_event<'a>(
            &'a self,
            _: &'a nostr::prelude::Event,
            _: &'a std::net::SocketAddr,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = WritePolicyResult> + Send + 'a>>
        {
            Box::pin(async move {
                if let Ok(permit) = self.0.acquire().await {
                    permit.forget();
                }
                WritePolicyResult::Accept
            })
        }
    }

    let gate = HoldUntilReleased(Arc::new(tokio::sync::Semaphore::new(0)));
    let held_first = LocalRelay::builder().write_policy(gate.clone()).build();
    let held_second = LocalRelay::builder().write_policy(gate.clone()).build();
    let public = LocalRelay::builder().build();
    public.run().await.unwrap();
    held_first.run().await.unwrap();
    held_second.run().await.unwrap();
    let public_url = public.url().await;
    let endpoints = vec![
        TransportEndpoint(public_url.to_string()),
        TransportEndpoint(held_first.url().await.to_string()),
        TransportEndpoint(held_second.url().await.to_string()),
    ];
    let plane = MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(30), true);
    let account_id = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
    let adapter = plane.account_adapter(account_id, Arc::new(RecordingRelayClient::default()));
    let mut notifications = adapter
        .anonymous_publish_client
        .as_ref()
        .unwrap()
        .client()
        .notifications();
    let signed = EventBuilder::new(Kind::TextNote, "one total deadline")
        .finalize(&Keys::generate())
        .unwrap();
    let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
    let targets = endpoints.clone();
    let started = tokio::time::Instant::now();
    let publication =
        tokio::spawn(async move { adapter.publish_signed_event(&targets, &event, 2).await });
    timeout(Duration::from_secs(5), async {
        loop {
            if let RelayPoolNotification::Message {
                relay_url, message, ..
            } = notifications.next().await.unwrap()
                && matches!(*message, RelayMessage::Ok { status: true, .. })
                && relay_url.as_str() == public_url.as_str()
            {
                break;
            }
        }
    })
    .await
    .expect("the public relay must acknowledge before the deadline");
    assert!(
        !publication.is_finished(),
        "a public receipt below quorum must wait for remaining relays until the deadline"
    );
    tokio::time::pause();
    tokio::time::advance(
        ACCOUNT_PUBLISH_WAIT.saturating_sub(started.elapsed()) + Duration::from_millis(10),
    )
    .await;
    tokio::task::yield_now().await;
    assert!(
        publication.is_finished(),
        "pending relays must share one publication deadline"
    );
    let error = publication.await.unwrap().unwrap_err();
    tokio::time::resume();
    assert_eq!(
        error.publish_message_id(),
        Some(&MessageId::new(signed.id.to_bytes().to_vec()))
    );
    assert!(error.to_string().contains("accepted 1 of required 2"));
    let failures = error.publish_endpoint_failures();
    assert_eq!(failures.len(), 2);
    for endpoint in endpoints.into_iter().skip(1) {
        let failure = failures
            .iter()
            .find(|failure| failure.endpoint == endpoint)
            .unwrap();
        assert_eq!(failure.kind, TransportEndpointFailureKind::PossiblyExposed);
        assert_eq!(failure.rejection_category, None);
    }
    gate.0.add_permits(2);
    plane.shutdown().await;
}

/// mdk#2255: a public relay still pending when quorum is met may yet store
/// the event. Report it with unknown-acknowledgement evidence so the caller's
/// durable fanout keeps it owed instead of silently dropping it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_quorum_reports_cancelled_public_relay_as_unknown() {
    use nostr_sdk::local_relay::LocalRelay;

    let gate = PublicAckGate(Arc::new(tokio::sync::Semaphore::new(0)));
    let held = LocalRelay::builder().write_policy(gate.clone()).build();
    let open = LocalRelay::builder().build();
    held.run().await.unwrap();
    open.run().await.unwrap();
    let endpoints = vec![
        TransportEndpoint(held.url().await.to_string()),
        TransportEndpoint(open.url().await.to_string()),
    ];
    let plane = MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(30), true);
    let account_id = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
    let adapter = plane.account_adapter(account_id, Arc::new(RecordingRelayClient::default()));
    let signed = EventBuilder::new(Kind::TextNote, "quorum before a held relay")
        .finalize(&Keys::generate())
        .unwrap();
    let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();

    let outcome = timeout(
        Duration::from_secs(4),
        adapter.publish_signed_event(&endpoints, &event, 1),
    )
    .await
    .expect("met quorum must not wait for the held relay")
    .unwrap();
    gate.0.add_permits(1);

    assert_eq!(outcome.accepted.len(), 1);
    assert_eq!(outcome.accepted[0].endpoint, endpoints[1]);
    assert_eq!(outcome.failed.len(), 1, "{:?}", outcome.failed);
    assert_eq!(outcome.failed[0].endpoint, endpoints[0]);
    assert_eq!(
        outcome.failed[0].kind,
        TransportEndpointFailureKind::PossiblyExposed
    );
    plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::disallowed_methods,
    reason = "the fallback client is a bare SDK client against a local relay, outside the proxy policy"
)]
async fn publish_allows_independent_account_registration() {
    use nostr_sdk::local_relay::LocalRelay;
    use nostr_sdk::prelude::{EventBuilder, Keys};
    use tokio::sync::Semaphore;

    let gate = PublicAckGate(Arc::new(Semaphore::new(0)));
    let relay = LocalRelay::builder().write_policy(gate.clone()).build();
    relay.run().await.unwrap();
    let endpoints = vec![TransportEndpoint(relay.url().await.to_string())];
    let plane = MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(30), true);
    let first = Arc::new(Keys::generate());
    let account = MemberId::new(first.public_key().to_bytes().to_vec());
    let fallback = NostrSdkRelayClient::new(NostrSdkClient::builder().build());
    fallback.client().shutdown().await;
    let mut liveness = plane.relay_liveness_changes().unwrap();
    let adapter = plane.account_adapter(account.clone(), Arc::new(fallback.clone()));
    plane
        .set_transport_signer(&account, first.clone())
        .await
        .unwrap();
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: endpoints.clone(),
            group_subscriptions: Vec::new(),
            since: None,
        })
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            liveness.borrow_and_update();
            if plane.relay_health().await.connected == 1 {
                break;
            }
            liveness.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let signed = EventBuilder::new(Kind::TextNote, "independent publisher")
        .finalize(&Keys::generate())
        .unwrap();
    let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
    let publication = adapter.publish_signed_event(&endpoints, &event, 1);
    tokio::pin!(publication);
    assert!(futures::poll!(&mut publication).is_pending());

    let second = Arc::new(Keys::generate());
    let second_id = MemberId::new(second.public_key().to_bytes().to_vec());
    let second_adapter = plane.account_adapter(second_id.clone(), Arc::new(fallback.clone()));
    timeout(
        Duration::from_secs(5),
        plane.set_transport_signer(&second_id, second.clone()),
    )
    .await
    .expect("an in-flight public write must not block another account's signer")
    .unwrap();

    gate.0.add_permits(1);
    let outcome = timeout(Duration::from_secs(5), publication)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(outcome.accepted.len(), 1);
    let sdk = plane.inner.transport.sdk_relay_client.as_ref().unwrap();
    sdk.register_account(account.clone(), first.clone())
        .await
        .expect("the first account must retain its immutable signer");
    sdk.register_account(second_id.clone(), second.clone())
        .await
        .expect("the second account must retain its own immutable signer");
    assert!(sdk.register_account(account.clone(), second).await.is_err());
    assert!(
        sdk.register_account(second_id.clone(), first)
            .await
            .is_err()
    );
    assert!(
        plane
            .inner
            .transport
            .directory_client
            .as_ref()
            .unwrap()
            .relays()
            .await
            .is_empty(),
        "account publication must not connect the anonymous directory client"
    );

    // Returning to one account must retain its anonymous publisher after
    // another account registered its independent receive context.
    second_adapter.deactivate_account(&second_id).await.unwrap();
    gate.0.add_permits(1);
    let outcome = timeout(
        Duration::from_secs(5),
        adapter.publish_signed_event(&endpoints, &event, 1),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(outcome.accepted.len(), 1);
    plane.shutdown().await;
}

/// The account relay plane's live notification consumer, not only the
/// adapter crate's standalone forwarder, hands a relay's `CLOSED` to the
/// adapter: the refusal reaches the account's reports and settles its inbox
/// replay without completing it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_notification_consumer_reports_relay_closed() {
    let relay = Arc::new(RecordingRelayClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), relay.clone());
    let account = MemberId::new(vec![0xA2; 32]);
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let adapter = relay_plane.account_adapter(account.clone(), relay.clone());
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: Vec::new(),
            since: None,
        })
        .await
        .unwrap();
    let inbox_id = issued_id(&relay, |subscription| {
        matches!(subscription, NostrSubscription::AccountInbox { .. })
    });
    let source = Arc::new(TestNotificationSource::steady());
    let supervisor = spawn_relay_notification_supervisor_scoped(
        source.clone(),
        relay_plane.inner.transport.clone(),
        Some(account.clone()),
    );
    timeout(Duration::from_secs(2), async {
        while source.subscriptions.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the supervised consumer subscribes");
    source.send(RelayPoolNotification::Message {
        relay_url: RelayUrl::parse(endpoint.as_str()).unwrap(),
        message: Box::new(RelayMessage::Closed {
            subscription_id: std::borrow::Cow::Owned(SubscriptionId::new(inbox_id)),
            message: std::borrow::Cow::Borrowed("restricted: members only"),
        }),
    });
    let reports = timeout(Duration::from_secs(2), async {
        loop {
            let reports = relay_plane.take_subscription_refusals(&account);
            if !reports.reports.is_empty() {
                break reports;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the live consumer reports the refusal");
    let report = &reports.reports[0];
    assert_eq!(
        report.route_kind,
        transport_nostr_adapter::SubscriptionRouteKind::Inbox
    );
    assert_eq!(
        report.category,
        Some(cgka_traits::TransportEndpointRejectionCategory::Restricted)
    );
    assert_eq!(
        report.disposition,
        transport_nostr_adapter::SubscriptionRefusalDisposition::Dropped
    );
    let progress = adapter.account_subscription_eose().await;
    assert!(progress.settled());
    assert!(!progress.complete());
    supervisor.abort();
    let _ = supervisor.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_wire_rejects_forgery_when_verified_ids_outlive_seen_state() {
    use futures::SinkExt;
    use nostr_sdk::prelude::{DatabaseEventStatus, Event};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    let keys = Keys::generate();
    let seed = EventBuilder::new(Kind::Metadata, r#"{"name":"authentic"}"#)
        .finalize(&keys)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
    let (frames, mut batches) = mpsc::channel::<Vec<Event>>(4);
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = accept_async(stream).await.unwrap();
        let subscription = loop {
            let Message::Text(text) = socket.next().await.unwrap().unwrap() else {
                continue;
            };
            let request: serde_json::Value = serde_json::from_str(&text).unwrap();
            if request[0] == "REQ" {
                break request[1].as_str().unwrap().to_owned();
            }
        };
        socket
            .send(Message::Text(
                serde_json::json!(["EOSE", subscription]).to_string().into(),
            ))
            .await
            .unwrap();
        while let Some(batch) = batches.recv().await {
            for event in batch {
                socket
                    .send(Message::Text(
                        serde_json::json!(["EVENT", subscription, event])
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
            }
        }
    });
    let plane = MarmotRelayPlane::full_history_with_loopback(true);
    let mut events = plane.subscribe_directory_events();
    plane
        .sync_directory_user_subscriptions(
            DirectorySyncPlan {
                endpoints: vec![endpoint],
                watched_user_count: 1,
                batches: vec![DirectorySyncBatch {
                    subscription_id: "directory_cache_divergence".into(),
                    authors: vec![keys.public_key().to_hex()],
                    kinds: vec![0],
                    reference: None,
                    since: None,
                }],
            },
            false,
        )
        .await
        .unwrap();
    frames.send(vec![seed.clone()]).await.unwrap();
    let DirectoryRelayPlaneEvent::Record(record) = timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected initial profile")
    };
    assert_eq!(record.event().id, seed.id.to_hex());
    let client = plane.inner.transport.directory_client.as_ref().unwrap();
    assert_eq!(
        client.database().check_id(&seed.id).await.unwrap(),
        DatabaseEventStatus::Saved
    );
    for clear_seen in [false, true] {
        if clear_seen {
            // The production default tracker has 35,000 IDs, versus 128,000
            // verification entries. Its public wipe gives the same lost-seen,
            // retained-verification state as eviction, without 35,000 fillers.
            client.database().wipe().await.unwrap();
            assert_eq!(
                client.database().check_id(&seed.id).await.unwrap(),
                DatabaseEventStatus::NotExistent
            );
        }
        let mut tampered = seed.clone();
        tampered.content = r#"{"name":"forged"}"#.into();
        let mut invalid_signature = seed.clone();
        invalid_signature.sig = nostr::event::Signature::from_byte_array([0; 64]);
        let fence = EventBuilder::new(Kind::Metadata, format!("fence-{clear_seen}"))
            .finalize(&keys)
            .unwrap();
        frames
            .send(vec![
                tampered,
                invalid_signature,
                seed.clone(),
                fence.clone(),
            ])
            .await
            .unwrap();
        // Per-message `RelayMessage::Event` admission rejects every forged copy
        // and forwards the authentic `seed` copy regardless of SDK seen-state.
        for event in [&seed, &fence] {
            let DirectoryRelayPlaneEvent::Record(record) =
                timeout(Duration::from_secs(5), events.recv())
                    .await
                    .unwrap()
                    .unwrap()
            else {
                panic!("expected authenticated profile")
            };
            assert_eq!(
                record.event(),
                &NostrTransportEvent::from_nostr_event(event).unwrap()
            );
        }
    }
    plane.shutdown().await;
    server.abort();
    let _ = server.await;
}

/// A plane dropped without its explicit shutdown must not stay alive through
/// its own router and forwarder tasks. `wnd` builds one `MarmotApp` (and so one
/// plane with three SDK clients) per Execute request and drops it; before this,
/// each request kept ~3 MB and its relay connections until the process exited.
/// Freeing the transport is enough to close them: an SDK pool shuts down when
/// it drops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_last_plane_handle_releases_its_transport() {
    use futures::SinkExt;
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
    let (subscribed, is_subscribed) = tokio::sync::oneshot::channel();
    let relay = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = accept_async(stream).await.unwrap();
        let subscription = loop {
            let Message::Text(text) = socket.next().await.unwrap().unwrap() else {
                continue;
            };
            let request: serde_json::Value = serde_json::from_str(&text).unwrap();
            if request[0] == "REQ" {
                break request[1].as_str().unwrap().to_owned();
            }
        };
        socket
            .send(Message::Text(
                serde_json::json!(["EOSE", subscription]).to_string().into(),
            ))
            .await
            .unwrap();
        subscribed.send(()).unwrap();
        // Resolves once the plane's client closes the connection.
        while let Some(Ok(message)) = socket.next().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }
    });

    let plane = MarmotRelayPlane::full_history_with_loopback(true);
    let keys = nostr::prelude::Keys::generate();
    let account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
    plane
        .set_transport_signer(&account_id, Arc::new(keys.clone()))
        .await
        .unwrap();
    plane
        .sync_directory_user_subscriptions(
            DirectorySyncPlan {
                endpoints: vec![endpoint],
                watched_user_count: 1,
                batches: vec![DirectorySyncBatch {
                    subscription_id: "dropped_plane".into(),
                    authors: vec![keys.public_key().to_hex()],
                    kinds: vec![0],
                    reference: None,
                    since: None,
                }],
            },
            false,
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(5), is_subscribed)
        .await
        .expect("the plane subscribes at the relay")
        .unwrap();
    let transport = Arc::downgrade(&plane.inner.transport);
    assert!(
        plane.inner.transport.router.lock().await.is_some(),
        "construction inside a runtime spawns the router this test is about"
    );
    assert!(
        plane
            .inner
            .transport
            .account_notification_forwarders
            .lock()
            .await
            .contains_key(&account_id),
        "the signer starts the account forwarder this test is about"
    );

    drop(plane);
    timeout(Duration::from_secs(5), async {
        while transport.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the router and forwarders kept a dropped plane's transport alive");
    timeout(Duration::from_secs(5), relay)
        .await
        .expect("a dropped plane kept its relay connection open")
        .unwrap();
}

/// Each relay's known event limit, by endpoint.
struct KnownLimits(Vec<(TransportEndpoint, usize)>);

#[async_trait]
impl RelayEventLimits for KnownLimits {
    async fn max_event_bytes(
        &self,
        endpoint: &TransportEndpoint,
        _event_bytes: usize,
    ) -> Option<usize> {
        self.cached_max_event_bytes(endpoint)
    }

    fn cached_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        self.0
            .iter()
            .find(|(known, _)| known == endpoint)
            .map(|(_, limit)| *limit)
    }
}

/// [`KnownLimits`] whose cache learns a limit only when it is looked up, as
/// a relay document is (mdk#3499).
struct LookedUpLimits {
    known: KnownLimits,
    cached: StdMutex<Vec<(TransportEndpoint, usize)>>,
}

#[async_trait]
impl RelayEventLimits for LookedUpLimits {
    async fn max_event_bytes(
        &self,
        endpoint: &TransportEndpoint,
        event_bytes: usize,
    ) -> Option<usize> {
        let limit = self.known.max_event_bytes(endpoint, event_bytes).await?;
        self.cached.lock().unwrap().push((endpoint.clone(), limit));
        Some(limit)
    }

    fn cached_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        KnownLimits(self.cached.lock().unwrap().clone()).cached_max_event_bytes(endpoint)
    }
}

/// mdk#3499: the cached limits know only what a warm-up looked up. Before it
/// an event over every relay's limit is admitted, as with unknown limits;
/// after it the same event fits none of them. Nothing is sent either way.
#[tokio::test]
async fn the_cached_limits_know_what_the_warm_up_looked_up() {
    let over: Vec<_> = (0..2)
        .map(|n| TransportEndpoint(format!("wss://over-{n}.example")))
        .collect();
    let client = Arc::new(SizeRefusingClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), client.clone());
    let adapter = relay_plane
        .account_adapter(MemberId::new(vec![0xA1; 32]), client.clone())
        .with_event_limits(Arc::new(LookedUpLimits {
            known: KnownLimits(
                over.iter()
                    .map(|endpoint| (endpoint.clone(), 100))
                    .collect(),
            ),
            cached: StdMutex::default(),
        }));
    let message = welcome_message();
    let TransportEnvelope::Welcome { recipient } = message.envelope.clone() else {
        panic!("a gift wrap is a Welcome");
    };
    let inbox = TransportPublishTarget::Inbox {
        recipient,
        endpoints: over.clone(),
    };
    let event_len = adapter.event_len(&message).unwrap();

    assert_eq!(
        adapter
            .event_size_limits()
            .size_class_over(event_len, &inbox),
        None
    );
    adapter.warm_event_limits(&over).await;
    assert_eq!(
        adapter
            .event_size_limits()
            .size_class_over(event_len, &inbox),
        Some(cgka_traits::EventSizeClass::of_bytes(event_len))
    );
    assert!(client.sent_to.lock().unwrap().is_empty());
}

/// Accepts the event everywhere except at relays that refuse it for size,
/// answering below quorum as the SDK client does, and records every relay it
/// was asked to send to.
#[derive(Default)]
struct SizeRefusingClient {
    too_large: Vec<TransportEndpoint>,
    sent_to: StdMutex<Vec<TransportEndpoint>>,
    /// Relays it cannot connect to (mdk#2332).
    unreachable: Vec<TransportEndpoint>,
    /// Every relay a connect-only probe asked about.
    probed: StdMutex<Vec<TransportEndpoint>>,
}

#[async_trait]
impl NostrRelayClient for SizeRefusingClient {
    async fn subscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn connect_for_publish(
        &self,
        endpoint: &TransportEndpoint,
    ) -> Result<(), TransportEndpointFailure> {
        self.probed.lock().unwrap().push(endpoint.clone());
        if self.unreachable.contains(endpoint) {
            return Err(unreachable_relay(endpoint));
        }
        Ok(())
    }

    async fn unsubscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn unsubscribe_account(
        &self,
        _: &MemberId,
        _: &[NostrSubscription],
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        self.sent_to.lock().unwrap().extend_from_slice(endpoints);
        let (refusing, accepting): (Vec<_>, Vec<_>) = endpoints
            .iter()
            .partition(|endpoint| self.too_large.contains(endpoint));
        let failed = refusing
            .into_iter()
            .map(|endpoint| TransportEndpointFailure {
                pre_send: false,
                endpoint: endpoint.clone(),
                reason: "relay rejected event (too-large)".into(),
                kind: TransportEndpointFailureKind::TerminalRejected,
                rejection_category: Some(TransportEndpointRejectionCategory::TooLarge),
                size_class: Some(cgka_traits::EventSizeClass::of_bytes(event_json_bytes(
                    event,
                ))),
                required_pow_difficulty: None,
            })
            .collect::<Vec<_>>();
        let accepted = accepting
            .into_iter()
            .map(|endpoint| TransportEndpointReceipt {
                endpoint: endpoint.clone(),
                accepted_at: None,
                ack_kind: None,
            })
            .collect::<Vec<_>>();
        if accepted.len() >= required_acks.max(1) {
            return Ok(NostrPublishOutcome {
                message_id: None,
                accepted,
                failed,
            });
        }
        let mut failure = TransportPublishFailure::with_endpoint_failures("refused", failed);
        if accepted.is_empty() {
            failure.event_size_class = cgka_traits::EventSizeClass::from_rejected_targets(
                endpoints,
                &failure.endpoint_failures,
            );
        }
        Err(TransportAdapterError::PublishEndpoints(failure))
    }

    async fn publish_event_for_account(
        &self,
        _: &MemberId,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        self.publish_event(endpoints, event, required_acks).await
    }
}

/// Publish one group event through an account adapter that knows `limits`,
/// to `endpoints` in order. Also returns the plane's counted publish
/// attempts, successes and failures.
async fn publish_with_limits(
    client: Arc<SizeRefusingClient>,
    limits: Vec<(TransportEndpoint, usize)>,
    endpoints: Vec<TransportEndpoint>,
    required_acks: usize,
) -> (
    NostrTransportEvent,
    Result<TransportPublishReport, TransportAdapterError>,
    (usize, usize, usize),
) {
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), client.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = relay_plane
        .account_adapter(account.clone(), client)
        .with_event_limits(Arc::new(KnownLimits(limits)));
    let transport_group_id = vec![0xD4; 32];
    let event = group_event("44", &transport_group_id);
    let result = adapter
        .publish(TransportPublishRequest {
            account_id: account,
            message: event.to_transport_message().unwrap(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC3; 16]),
                transport_group_id,
                endpoints,
            },
            required_acks,
        })
        .await;
    let metrics = relay_plane.relay_telemetry().await.metrics;
    let counted = (
        metrics.publish_attempts,
        metrics.publish_successes,
        metrics.publish_failures,
    );
    (event, result, counted)
}

/// mdk#2334: an event over every relay's known limit is sent nowhere, and the
/// refusal proves its size like the relays' own size answers would.
#[tokio::test]
async fn an_event_over_every_known_limit_is_refused_unsent() {
    let a = TransportEndpoint("wss://a.example".into());
    let b = TransportEndpoint("wss://b.example".into());
    let client = Arc::new(SizeRefusingClient::default());
    let (event, result, counted) = publish_with_limits(
        client.clone(),
        vec![(a.clone(), 100), (b.clone(), 200)],
        vec![a.clone(), b.clone()],
        1,
    )
    .await;

    let Err(TransportAdapterError::PublishEndpoints(failure)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    let bytes = event_json_bytes(&event);
    assert_eq!(
        failure.endpoint_failures,
        [
            TransportEndpointFailure::over_known_limit(a, bytes),
            TransportEndpointFailure::over_known_limit(b, bytes),
        ]
    );
    assert_eq!(
        failure.event_size_class,
        Some(cgka_traits::EventSizeClass::of_bytes(bytes))
    );
    assert_eq!(
        failure.message_id,
        hex::decode(&event.id).ok().map(MessageId::new)
    );
    assert!(client.sent_to.lock().unwrap().is_empty());
    assert_eq!(counted, (0, 0, 0), "no relay was contacted");
}

fn unreachable_relay(endpoint: &TransportEndpoint) -> TransportEndpointFailure {
    TransportEndpointFailure {
        endpoint: endpoint.clone(),
        reason: "connect relay failed".into(),
        kind: TransportEndpointFailureKind::RetryableUnavailable,
        rejection_category: None,
        size_class: None,
        required_pow_difficulty: None,
        pre_send: true,
    }
}

/// A signed group event whose serialized JSON is exactly `bytes` long.
fn group_event_of_bytes(transport_group_id: &[u8], bytes: usize) -> NostrTransportEvent {
    let sized = |content_bytes: usize| {
        let mut event = group_event("44", transport_group_id);
        event.content = "x".repeat(content_bytes);
        sign_group_event(&mut event);
        event
    };
    let base = event_json_bytes(&sized(0));
    let event = sized(bytes - base);
    assert_eq!(event_json_bytes(&event), bytes);
    event
}

/// An account adapter over `client` whose only known limit is `known`, and a
/// group publish request of `event` to `endpoints`.
fn floor_adapter(
    client: Arc<SizeRefusingClient>,
    known: Vec<(TransportEndpoint, usize)>,
) -> (
    MarmotRelayPlaneAccountAdapter,
    impl Fn(&NostrTransportEvent, Vec<TransportEndpoint>) -> TransportPublishRequest,
) {
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), client.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = relay_plane
        .account_adapter(account.clone(), client)
        .with_event_limits(Arc::new(KnownLimits(known)));
    let request = move |event: &NostrTransportEvent, endpoints| TransportPublishRequest {
        account_id: account.clone(),
        message: event.to_transport_message().unwrap(),
        target: TransportPublishTarget::Group {
            group_id: GroupId::new(vec![0xC3; 16]),
            transport_group_id: vec![0xD4; 32],
            endpoints,
        },
        required_acks: 1,
    };
    (adapter, request)
}

/// mdk#2332: a commit over the floor is refused unsent at a relay whose limit
/// is unknown, before and at its publication alike. Other events over the
/// floor (an application message and a Welcome), commits up to it, and commits to a
/// relay whose known limit fits are sent as before. Refusals name each relay
/// as the request spelled it.
#[tokio::test]
async fn a_commit_over_the_floor_is_refused_unsent_where_the_limit_is_unknown() {
    let unknown = TransportEndpoint("wss://unknown.example".into());
    let roomy = TransportEndpoint("wss://roomy.example".into());
    let client = Arc::new(SizeRefusingClient::default());
    let (adapter, request) = floor_adapter(client.clone(), vec![(roomy.clone(), usize::MAX)]);
    let transport_group_id = vec![0xD4; 32];
    let over = group_event_of_bytes(&transport_group_id, COMMIT_SIZE_FLOOR_BYTES + 1);
    let at_floor = group_event_of_bytes(&transport_group_id, COMMIT_SIZE_FLOOR_BYTES);
    let over_bytes = event_json_bytes(&over);

    let Err(TransportAdapterError::PublishEndpoints(failure)) = adapter
        .publish_commit(request(&over, vec![unknown.clone()]))
        .await
    else {
        panic!("the commit is refused");
    };
    assert_eq!(
        failure.endpoint_failures,
        [TransportEndpointFailure::over_known_limit(
            unknown.clone(),
            over_bytes
        )]
    );
    assert_eq!(
        failure.event_size_class,
        Some(cgka_traits::EventSizeClass::of_bytes(over_bytes))
    );
    assert!(
        client.sent_to.lock().unwrap().is_empty(),
        "nothing was sent"
    );

    let spelled = TransportEndpoint("wss://Unknown.Example:443".into());
    assert_eq!(
        adapter
            .commit_size_refusals(
                &over.to_transport_message().unwrap(),
                &request(&over, vec![spelled.clone(), roomy.clone()]).target,
            )
            .await,
        [TransportEndpointFailure::over_known_limit(
            spelled, over_bytes
        )]
    );
    assert!(client.sent_to.lock().unwrap().is_empty());

    for (event, endpoint, commit) in [
        (&at_floor, &unknown, true),
        (&over, &roomy, true),
        (&over, &unknown, false),
    ] {
        let message = request(event, vec![endpoint.clone()]);
        let report = if commit {
            adapter.publish_commit(message).await
        } else {
            adapter.publish(message).await
        }
        .unwrap_or_else(|error| panic!("{commit} to {endpoint} is sent: {error}"));
        assert_eq!(report.accepted.len(), 1);
    }
    let welcome = large_welcome_message();
    assert!(
        event_json_bytes(&NostrTransportEvent::from_transport_message(&welcome).unwrap())
            > COMMIT_SIZE_FLOOR_BYTES
    );
    let TransportEnvelope::Welcome { recipient } = welcome.envelope.clone() else {
        panic!("a gift wrap is a Welcome");
    };
    let report = adapter
        .publish(TransportPublishRequest {
            target: TransportPublishTarget::Inbox {
                recipient,
                endpoints: vec![unknown.clone()],
            },
            message: welcome,
            ..request(&over, Vec::new())
        })
        .await
        .expect("a Welcome over the floor is sent");
    assert_eq!(report.accepted.len(), 1);
    assert_eq!(
        *client.sent_to.lock().unwrap(),
        [unknown.clone(), roomy, unknown.clone(), unknown.clone()]
    );
    assert_eq!(
        client.probed.lock().unwrap().len(),
        2,
        "only a commit over the floor to a relay of unknown limit asks for a connection"
    );

    // Without a limits source the adapter enforces no limit, the floor included.
    let client = Arc::new(SizeRefusingClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), client.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let unlimited = relay_plane.account_adapter(account.clone(), client.clone());
    let mut message = request(&over, vec![unknown.clone()]);
    message.account_id = account;
    unlimited.publish_commit(message).await.unwrap();
    assert_eq!(*client.sent_to.lock().unwrap(), [unknown]);
}

/// mdk#2332 (D9): whether a relay of unknown limit is offline is judged by its
/// connection. One the device cannot connect to holds a commit over the floor
/// unsent and retryable, never refused as too large; one it can connect to
/// refuses it.
#[tokio::test]
async fn a_commit_over_the_floor_waits_for_a_relay_it_cannot_reach() {
    let offline = TransportEndpoint("wss://offline.example".into());
    let online = TransportEndpoint("wss://online.example".into());
    let client = Arc::new(SizeRefusingClient {
        unreachable: vec![offline.clone()],
        ..SizeRefusingClient::default()
    });
    let (adapter, request) = floor_adapter(client.clone(), Vec::new());
    let over = group_event_of_bytes(&[0xD4; 32], COMMIT_SIZE_FLOOR_BYTES + 1);

    let Err(TransportAdapterError::PublishEndpoints(failure)) = adapter
        .publish_commit(request(&over, vec![offline.clone()]))
        .await
    else {
        panic!("the commit cannot be sent");
    };
    assert_eq!(failure.endpoint_failures, [unreachable_relay(&offline)]);
    assert!(failure.endpoint_failures[0].proves_nothing_sent());
    assert_eq!(failure.event_size_class, None, "no size proof");

    assert_eq!(
        adapter
            .commit_size_refusals(
                &over.to_transport_message().unwrap(),
                &request(&over, vec![offline.clone(), online.clone()]).target,
            )
            .await,
        [TransportEndpointFailure::over_known_limit(
            online,
            event_json_bytes(&over)
        )],
        "the offline relay is held, not refused"
    );
    assert!(client.sent_to.lock().unwrap().is_empty());
}

/// mdk#2334: the size preflight counts every relay a publish can reach. Group
/// fanouts and Welcome retries publish to one relay per request, so an unsafe
/// relay, never sent to, does not hide a refusal, and an inbox longer than a
/// route's relay cap still counts all its relays.
#[tokio::test]
async fn the_size_preflight_counts_every_relay_a_publish_can_reach() {
    let unsafe_relay = TransportEndpoint("ws://plaintext.example".into());
    let over: Vec<_> = (0..17)
        .map(|n| TransportEndpoint(format!("wss://over-{n}.example")))
        .collect();
    let unknown = TransportEndpoint("wss://unknown.example".into());
    let client = Arc::new(SizeRefusingClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), client.clone());
    let adapter = relay_plane
        .account_adapter(MemberId::new(vec![0xA1; 32]), client.clone())
        .with_event_limits(Arc::new(KnownLimits(
            over.iter()
                .map(|endpoint| (endpoint.clone(), 100))
                .collect(),
        )));
    let transport_group_id = vec![0xD4; 32];
    let event = group_event("44", &transport_group_id);
    let message = event.to_transport_message().unwrap();
    let group = |endpoints: Vec<TransportEndpoint>| TransportPublishTarget::Group {
        group_id: GroupId::new(vec![0xC3; 16]),
        transport_group_id: transport_group_id.clone(),
        endpoints,
    };
    let inbox = |endpoints| TransportPublishTarget::Inbox {
        recipient: MemberId::new(vec![0xB2; 32]),
        endpoints,
    };
    let too_large = Some(cgka_traits::EventSizeClass::of_bytes(event_json_bytes(
        &event,
    )));

    let mixed = vec![unsafe_relay.clone(), over[0].clone()];
    let long_inbox = [vec![unsafe_relay], over.clone()].concat();
    let with_unknown = vec![over[0].clone(), unknown];
    for (target, expected) in [
        (group(mixed.clone()), too_large),
        (inbox(mixed), too_large),
        (inbox(long_inbox), too_large),
        (group(with_unknown.clone()), None),
        (inbox(with_unknown), None),
    ] {
        assert_eq!(
            adapter
                .event_size_limits()
                .size_class_over(adapter.event_len(&message).unwrap(), &target),
            expected,
            "{target:?}"
        );
    }
    assert!(client.sent_to.lock().unwrap().is_empty());
}

/// mdk#2334: the size preflight judges exactly the relays publish reaches,
/// sending the event or refusing it over a known limit. Requests take the
/// shapes the session sends: a group event one relay per request
/// (`drive_outbound_fanout`), and a Welcome first to its whole inbox list
/// (`prepare_legacy_publish`), then one relay per request on retry
/// (`finish_transport_fanout`).
#[tokio::test]
async fn the_size_preflight_judges_the_relays_publish_reaches() {
    let relay = |url: &str| TransportEndpoint(url.into());
    let over = relay("wss://over.example");
    let fits = relay("wss://fits.example");
    let unknown = relay("wss://unknown.example");
    let unsafe_relay = relay("ws://plaintext.example");
    let inbox_relays: Vec<_> = (0..17)
        .map(|n| relay(&format!("wss://inbox-{n}.example")))
        .collect();
    let client = Arc::new(SizeRefusingClient::default());
    let relay_plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), client.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = relay_plane
        .account_adapter(account.clone(), client.clone())
        .with_event_limits(Arc::new(KnownLimits(vec![
            (over.clone(), 100),
            (fits.clone(), usize::MAX),
            (inbox_relays[0].clone(), 100),
        ])));

    let transport_group_id = vec![0xD4; 32];
    let group_message = group_event("44", &transport_group_id)
        .to_transport_message()
        .unwrap();
    let group = TransportPublishTarget::Group {
        group_id: GroupId::new(vec![0xC3; 16]),
        transport_group_id,
        endpoints: vec![over, unsafe_relay.clone(), fits, unknown],
    };
    let welcome_message = welcome_message();
    let TransportEnvelope::Welcome { recipient } = welcome_message.envelope.clone() else {
        panic!("a gift wrap is a Welcome");
    };
    let inbox = TransportPublishTarget::Inbox {
        recipient,
        endpoints: [vec![unsafe_relay], inbox_relays].concat(),
    };

    let one_per_relay = |target: &TransportPublishTarget| {
        target
            .endpoints()
            .iter()
            .map(|endpoint| vec![endpoint.clone()])
            .collect::<Vec<_>>()
    };
    let group_requests = one_per_relay(&group);
    let welcome_requests = [vec![inbox.endpoints().to_vec()], one_per_relay(&inbox)].concat();
    for (message, target, requests) in [
        (group_message, group, group_requests),
        (welcome_message, inbox, welcome_requests),
    ] {
        client.sent_to.lock().unwrap().clear();
        let mut reached = Vec::new();
        for endpoints in requests {
            let result = adapter
                .publish(TransportPublishRequest {
                    account_id: account.clone(),
                    message: message.clone(),
                    target: with_endpoints(&target, endpoints),
                    required_acks: 1,
                })
                .await;
            let failures = match &result {
                Ok(report) => report.failed.clone(),
                Err(error) => error.publish_endpoint_failures().to_vec(),
            };
            reached.extend(
                failures
                    .into_iter()
                    .filter(|failure| {
                        failure.reason == TransportEndpointFailure::OVER_KNOWN_LIMIT_REASON
                    })
                    .map(|failure| failure.endpoint),
            );
        }
        reached.append(&mut client.sent_to.lock().unwrap());
        reached.sort();
        reached.dedup();
        let mut judged = adapter.event_size_limits().publish_endpoints(&target);
        judged.sort();
        assert_eq!(judged, reached, "{target:?}");
    }
}

/// `target` with `endpoints` in place of its own.
fn with_endpoints(
    target: &TransportPublishTarget,
    endpoints: Vec<TransportEndpoint>,
) -> TransportPublishTarget {
    match target {
        TransportPublishTarget::Group {
            group_id,
            transport_group_id,
            ..
        } => TransportPublishTarget::Group {
            group_id: group_id.clone(),
            transport_group_id: transport_group_id.clone(),
            endpoints,
        },
        TransportPublishTarget::Inbox { recipient, .. } => TransportPublishTarget::Inbox {
            recipient: recipient.clone(),
            endpoints,
        },
    }
}

/// A Welcome's gift wrap to a fresh recipient, as a transport message.
fn welcome_message() -> TransportMessage {
    welcome_message_of("sealed welcome".to_owned())
}

/// A Welcome's gift wrap over the 64 KiB commit floor.
fn large_welcome_message() -> TransportMessage {
    welcome_message_of("x".repeat(COMMIT_SIZE_FLOOR_BYTES))
}

fn welcome_message_of(content: String) -> TransportMessage {
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};

    let recipient = Keys::parse(&"33".repeat(32)).unwrap().public_key();
    let signed = EventBuilder::new(Kind::GiftWrap, content)
        .tags([Tag::public_key(recipient)])
        .finalize(&Keys::parse(&"11".repeat(32)).unwrap())
        .unwrap();
    NostrTransportEvent::from_nostr_event(&signed)
        .unwrap()
        .to_transport_message()
        .unwrap()
}

/// A refused relay joins the result of the relays the event was sent to. A
/// refusal mixed with relay size answers still proves size, but not once any
/// relay accepted the event.
#[tokio::test]
async fn refused_relays_join_the_result_of_relays_sent_to() {
    let over = TransportEndpoint("wss://over.example".into());
    let fits = TransportEndpoint("wss://fits.example".into());
    let unknown = TransportEndpoint("wss://unknown.example".into());
    let refuses = TransportEndpoint("wss://refuses.example".into());
    let limits = || vec![(over.clone(), 100), (fits.clone(), usize::MAX)];

    let client = Arc::new(SizeRefusingClient::default());
    let (event, result, counted) = publish_with_limits(
        client.clone(),
        limits(),
        vec![over.clone(), fits.clone(), unknown.clone()],
        3,
    )
    .await;
    let refusal =
        TransportEndpointFailure::over_known_limit(over.clone(), event_json_bytes(&event));
    let report = result.unwrap();
    assert_eq!(*client.sent_to.lock().unwrap(), [fits.clone(), unknown]);
    assert_eq!(report.accepted.len(), 2);
    assert_eq!(report.failed, [refusal]);
    assert_eq!(report.required_acks, 3, "the refused relay still counts");
    assert!(!report.met_required_acks());
    assert_eq!(counted, (1, 0, 1), "the publish fell short of its goal");

    let client = Arc::new(SizeRefusingClient {
        too_large: vec![refuses.clone()],
        ..SizeRefusingClient::default()
    });
    let (event, result, _) =
        publish_with_limits(client, limits(), vec![over.clone(), refuses.clone()], 1).await;
    let Err(TransportAdapterError::PublishEndpoints(failure)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert_eq!(failure.endpoint_failures.len(), 2);
    assert_eq!(
        failure.event_size_class,
        Some(cgka_traits::EventSizeClass::of_bytes(event_json_bytes(
            &event
        )))
    );

    let client = Arc::new(SizeRefusingClient {
        too_large: vec![refuses.clone()],
        ..SizeRefusingClient::default()
    });
    let (_, result, _) = publish_with_limits(client, limits(), vec![over, refuses, fits], 3).await;
    let Err(TransportAdapterError::PublishEndpoints(failure)) = result else {
        panic!("expected a failure below quorum, got {result:?}");
    };
    assert_eq!(failure.event_size_class, None, "a relay accepted the event");
}

/// Local refusals and relay size answers are classed by one measure: the
/// signed event JSON a relay receives.
#[test]
fn the_refusal_measure_is_the_relays_measure() {
    let mut event = group_event("55", &[0xD4; 32]);
    event.content = "quote \" backslash \\ newline \n snow \u{2603} nul \u{0}".to_owned();
    sign_group_event(&mut event);
    let signed = event.to_verified_nostr_event().unwrap();
    assert_eq!(event_json_bytes(&event), signed.as_json().len());
    event.sig = None;
    assert_eq!(event_json_bytes(&event), signed.as_json().len());
}

/// An account publish client over a recording relay client, knowing `limits`.
fn known_limit_client(
    limits: Vec<(TransportEndpoint, usize)>,
    too_large: Vec<TransportEndpoint>,
) -> (Arc<SizeRefusingClient>, KnownLimitPublishClient) {
    let inner = Arc::new(SizeRefusingClient {
        too_large,
        ..SizeRefusingClient::default()
    });
    let client = KnownLimitPublishClient::new(inner.clone(), Arc::new(KnownLimits(limits)));
    (inner, client)
}

/// mdk#2334: an account publish sends no event to a relay over its known
/// limit. An event over every limit is sent nowhere and proves its size; a
/// refused relay otherwise joins the result of the relays sent to and counts
/// against the required acknowledgements.
#[tokio::test]
async fn account_publishes_send_no_event_over_a_known_limit() {
    let over = TransportEndpoint("wss://over.example".into());
    let fits = TransportEndpoint("wss://fits.example".into());
    let unknown = TransportEndpoint("wss://unknown.example".into());
    let refuses = TransportEndpoint("wss://refuses.example".into());
    let limits = || vec![(over.clone(), 100), (fits.clone(), usize::MAX)];
    let account = MemberId::new(vec![0xA1; 32]);
    let event = group_event("44", &[0xD4; 32]);
    let bytes = event_json_bytes(&event);
    let refusal = TransportEndpointFailure::over_known_limit(over.clone(), bytes);
    let too_large = Some(cgka_traits::EventSizeClass::of_bytes(bytes));

    let (inner, client) = known_limit_client(limits(), Vec::new());
    let result = client
        .publish_event_for_account(&account, std::slice::from_ref(&over), &event, 1)
        .await;
    let Err(TransportAdapterError::PublishEndpoints(failure)) = result else {
        panic!("expected a refusal, got {result:?}");
    };
    assert_eq!(failure.endpoint_failures, std::slice::from_ref(&refusal));
    assert_eq!(failure.event_size_class, too_large);
    assert_eq!(
        failure.message_id,
        hex::decode(&event.id).ok().map(MessageId::new)
    );
    assert!(inner.sent_to.lock().unwrap().is_empty(), "sent nowhere");

    let outcome = client
        .publish_event(&[over.clone(), fits.clone(), unknown.clone()], &event, 2)
        .await
        .unwrap();
    assert_eq!(*inner.sent_to.lock().unwrap(), [fits.clone(), unknown]);
    assert_eq!(outcome.accepted.len(), 2);
    assert_eq!(outcome.failed, std::slice::from_ref(&refusal));

    let (_, client) = known_limit_client(limits(), Vec::new());
    let result = client
        .publish_event(&[over.clone(), fits.clone()], &event, 2)
        .await;
    let Err(TransportAdapterError::PublishEndpoints(failure)) = result else {
        panic!("the refused relay counts against the quorum, got {result:?}");
    };
    assert_eq!(failure.endpoint_failures, std::slice::from_ref(&refusal));
    assert_eq!(failure.event_size_class, None, "a relay accepted the event");

    let (_, client) = known_limit_client(limits(), vec![refuses.clone()]);
    let result = client.publish_event(&[over, refuses], &event, 1).await;
    let Err(TransportAdapterError::PublishEndpoints(failure)) = result else {
        panic!("expected a size refusal, got {result:?}");
    };
    assert_eq!(failure.endpoint_failures.len(), 2);
    assert_eq!(
        failure.event_size_class, too_large,
        "a local refusal and a relay's size answer prove size together"
    );
}

/// mdk#2334: a batch refuses each request on its own. A request over every
/// limit is answered unsent, and the rest go out together, in order.
#[tokio::test]
async fn an_account_publish_batch_refuses_each_request_on_its_own() {
    let over = TransportEndpoint("wss://over.example".into());
    let fits = TransportEndpoint("wss://fits.example".into());
    let account = MemberId::new(vec![0xA1; 32]);
    let event = group_event("44", &[0xD4; 32]);
    let refusal =
        TransportEndpointFailure::over_known_limit(over.clone(), event_json_bytes(&event));
    let (inner, client) = known_limit_client(vec![(over.clone(), 100)], Vec::new());
    let request =
        |endpoints: Vec<TransportEndpoint>| transport_nostr_adapter::NostrEventPublishRequest {
            endpoints,
            event: event.clone(),
            required_acks: 1,
        };
    let requests = [
        request(vec![over.clone()]),
        request(vec![over.clone(), fits.clone()]),
        request(vec![fits.clone()]),
    ];

    let batch = client
        .publish_events_for_account_with_timings(&account, &requests)
        .await;

    assert_eq!(batch.outcomes.len(), 3);
    assert_eq!(batch.request_durations.len(), 3);
    let Err(TransportAdapterError::PublishEndpoints(failure)) = &batch.outcomes[0] else {
        panic!("expected a refusal, got {:?}", batch.outcomes[0]);
    };
    assert_eq!(failure.endpoint_failures, std::slice::from_ref(&refusal));
    assert!(failure.event_size_class.is_some());
    assert_eq!(batch.request_durations[0], Duration::ZERO);
    assert_eq!(batch.outcomes[1].as_ref().unwrap().failed, [refusal]);
    assert!(batch.outcomes[2].as_ref().unwrap().failed.is_empty());
    assert_eq!(*inner.sent_to.lock().unwrap(), [fits.clone(), fits]);
}

/// mdk#2334: account publishes and the account adapter refuse the same
/// relays for the same event and send it to the same others, whether some
/// relays or every relay refuses it.
#[tokio::test]
async fn account_publishes_and_the_adapter_refuse_the_same_relays() {
    let relay = |url: &str| TransportEndpoint(url.into());
    let over = relay("wss://over.example");
    let also_over = relay("wss://also-over.example");
    let fits = relay("wss://fits.example");
    let unknown = relay("wss://unknown.example");
    let limits = || {
        Arc::new(KnownLimits(vec![
            (over.clone(), 100),
            (also_over.clone(), 200),
            (fits.clone(), usize::MAX),
        ]))
    };
    let account = MemberId::new(vec![0xA1; 32]);
    let welcome = welcome_message();
    let TransportEnvelope::Welcome { recipient } = welcome.envelope.clone() else {
        panic!("a gift wrap is a Welcome");
    };
    let event = NostrTransportEvent::from_transport_message(&welcome).unwrap();

    for endpoints in [
        vec![over.clone(), fits.clone(), unknown.clone()],
        vec![over.clone(), also_over.clone()],
    ] {
        let adapter_client = Arc::new(SizeRefusingClient::default());
        let relay_plane =
            MarmotRelayPlane::new(Some(Duration::from_secs(30)), adapter_client.clone());
        let adapter = relay_plane
            .account_adapter(account.clone(), adapter_client.clone())
            .with_event_limits(limits());
        let adapter_result = adapter
            .publish(TransportPublishRequest {
                account_id: account.clone(),
                message: welcome.clone(),
                target: TransportPublishTarget::Inbox {
                    recipient: recipient.clone(),
                    endpoints: endpoints.clone(),
                },
                required_acks: 1,
            })
            .await;

        let account_client = Arc::new(SizeRefusingClient::default());
        let client = KnownLimitPublishClient::new(account_client.clone(), limits());
        let result = client
            .publish_event_for_account(&account, &endpoints, &event, 1)
            .await;

        assert_eq!(
            *account_client.sent_to.lock().unwrap(),
            *adapter_client.sent_to.lock().unwrap(),
            "{endpoints:?}"
        );
        match (adapter_result, result) {
            (Ok(report), Ok(outcome)) => assert_eq!(report.failed, outcome.failed),
            (
                Err(TransportAdapterError::PublishEndpoints(adapter_failure)),
                Err(TransportAdapterError::PublishEndpoints(failure)),
            ) => {
                assert_eq!(adapter_failure.endpoint_failures, failure.endpoint_failures);
                assert_eq!(adapter_failure.event_size_class, failure.event_size_class);
                assert!(failure.event_size_class.is_some());
            }
            (adapter_result, result) => {
                panic!("the paths disagree: {adapter_result:?} against {result:?}")
            }
        }
    }
}

#[tokio::test]
async fn known_limit_publish_client_checks_content_limit_separately_from_event_len() {
    struct SeparateLimits {
        max_event: usize,
        max_content: usize,
    }
    #[async_trait::async_trait]
    impl RelayEventLimits for SeparateLimits {
        async fn max_event_bytes(
            &self,
            _endpoint: &TransportEndpoint,
            _event_bytes: usize,
        ) -> Option<usize> {
            Some(self.max_event)
        }
        fn cached_max_event_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
            Some(self.max_event)
        }
        async fn max_content_bytes(
            &self,
            _endpoint: &TransportEndpoint,
            _content_bytes: usize,
        ) -> Option<usize> {
            Some(self.max_content)
        }
        fn cached_max_content_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
            Some(self.max_content)
        }
    }

    let keys = Keys::generate();
    let account = MemberId::new(keys.public_key().to_bytes().to_vec());
    let endpoints = vec![TransportEndpoint("wss://content-capped.example".to_owned())];
    let limits: Arc<dyn RelayEventLimits> = Arc::new(SeparateLimits {
        max_event: 131_072,
        max_content: 65_536,
    });

    // 65,400 bytes of content + JSON envelope exceeds 65,536 total bytes,
    // but content <= 65,536 and event <= 131,072 so the publish MUST succeed.
    let fits_nostr = EventBuilder::new(Kind::TextNote, "a".repeat(65_400))
        .finalize(&keys)
        .unwrap();
    let fits_event = NostrTransportEvent::from_nostr_event(&fits_nostr).unwrap();
    assert!(event_json_bytes(&fits_event) > 65_536);
    let inner_ok = Arc::new(SizeRefusingClient::default());
    let client_ok = KnownLimitPublishClient::new(inner_ok.clone(), limits.clone());
    client_ok
        .publish_event_for_account(&account, &endpoints, &fits_event, 1)
        .await
        .expect("event whose content fits max_content_length must not be refused locally");
    assert_eq!(inner_ok.sent_to.lock().unwrap().len(), 1);

    // 40,000 multi-byte Unicode characters (80,000 UTF-8 bytes) fit NIP-11's
    // character-based max_content_length (65,536) and max_event_bytes (131,072).
    let unicode_nostr = EventBuilder::new(Kind::TextNote, "é".repeat(40_000))
        .finalize(&keys)
        .unwrap();
    let unicode_event = NostrTransportEvent::from_nostr_event(&unicode_nostr).unwrap();
    assert!(unicode_event.content.len() > 65_536);
    assert_eq!(unicode_event.content.chars().count(), 40_000);
    let inner_unicode = Arc::new(SizeRefusingClient::default());
    let client_unicode = KnownLimitPublishClient::new(inner_unicode.clone(), limits.clone());
    client_unicode
        .publish_event_for_account(&account, &endpoints, &unicode_event, 1)
        .await
        .expect("multi-byte UTF-8 content within max_content_length chars must not be refused");
    assert_eq!(inner_unicode.sent_to.lock().unwrap().len(), 1);

    // 65,600 bytes of content exceeds max_content_length (65,536) even though
    // total event size fits max_event_bytes (131,072): MUST be refused locally.
    let over_nostr = EventBuilder::new(Kind::TextNote, "a".repeat(65_600))
        .finalize(&keys)
        .unwrap();
    let over_event = NostrTransportEvent::from_nostr_event(&over_nostr).unwrap();
    let inner_refused = Arc::new(SizeRefusingClient::default());
    let client_refused = KnownLimitPublishClient::new(inner_refused.clone(), limits);
    let err = client_refused
        .publish_event_for_account(&account, &endpoints, &over_event, 1)
        .await
        .expect_err("event whose content exceeds max_content_length must be refused locally");
    assert!(matches!(err, TransportAdapterError::PublishEndpoints(_)));
    assert!(inner_refused.sent_to.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_clients_shut_down_on_eviction_replacement_deactivation_and_plane_shutdown() {
    let plane = MarmotRelayPlane::full_history();
    let alice_keys = Keys::generate();
    let bob_keys = Keys::generate();
    let carol_keys = Keys::generate();
    let dave_keys = Keys::generate();
    let alice_hex = alice_keys.public_key().to_hex();
    let bob_hex = bob_keys.public_key().to_hex();
    let carol_hex = carol_keys.public_key().to_hex();
    let dave_hex = dave_keys.public_key().to_hex();
    let alice_id = MemberId::new(alice_keys.public_key().to_bytes().to_vec());
    let bob_id = MemberId::new(bob_keys.public_key().to_bytes().to_vec());
    let carol_id = MemberId::new(carol_keys.public_key().to_bytes().to_vec());

    let alice_pub_dyn = plane.account_publish_client(&alice_hex, Arc::new(alice_keys.clone()));
    let bob_pub_dyn = plane.account_publish_client(&bob_hex, Arc::new(bob_keys));
    let carol_pub_dyn = plane.account_publish_client(&carol_hex, Arc::new(carol_keys));
    let dave_pub_dyn = plane.account_publish_client(&dave_hex, Arc::new(dave_keys));
    // Also cache a client whose only strong reference lives in `account_publish_clients`
    // so `plane.shutdown()` exercises dropping the last `Arc<ManagedSdkPublishClient>`.
    let eve_keys = Keys::generate();
    let eve_hex = eve_keys.public_key().to_hex();
    let _ = plane.account_publish_client(&eve_hex, Arc::new(eve_keys));
    let (alice_pub, bob_pub, carol_pub, dave_pub, eve_pub) = {
        let guard = plane.inner.publish_clients.lock().unwrap();
        (
            guard.account[&alice_hex].inner().clone(),
            guard.account[&bob_hex].inner().clone(),
            guard.account[&carol_hex].inner().clone(),
            guard.account[&dave_hex].inner().clone(),
            guard.account[&eve_hex].inner().clone(),
        )
    };
    assert!(!alice_pub.client().is_shutdown());
    assert!(!bob_pub.client().is_shutdown());
    assert!(!carol_pub.client().is_shutdown());
    assert!(!dave_pub.client().is_shutdown());
    assert!(!eve_pub.client().is_shutdown());

    // Evicting Carol after all caller refs drop outside a Tokio runtime queues
    // her shutdown in `pending_client_shutdowns`; deactivating Carol right away
    // (before any unrelated runtime drop drains that queue) must shut her SDK
    // client down immediately without touching other accounts.
    drop(carol_pub_dyn);
    let plane_for_sync_evict = plane.clone();
    let carol_hex_for_sync_evict = carol_hex.clone();
    std::thread::spawn(move || {
        plane_for_sync_evict.evict_account_publish_client(&carol_hex_for_sync_evict);
    })
    .join()
    .expect("sync eviction thread should join");
    assert!(
        !carol_pub.client().is_shutdown(),
        "off-runtime eviction should queue shutdown rather than skipping it"
    );
    plane.deactivate_account_context(&carol_id).await.unwrap();
    assert!(
        carol_pub.client().is_shutdown(),
        "deactivating an account must drain its pending off-runtime publish-client shutdowns"
    );
    assert!(!alice_pub.client().is_shutdown());
    assert!(!bob_pub.client().is_shutdown());

    // Evicting Alice while an account worker still holds its `Arc` must keep
    // that working pool alive (e.g. across `pin_external_signer` reattach) and
    // only shut it down once the caller drops its `Arc`.
    plane.evict_account_publish_client(&alice_hex);
    tokio::task::yield_now().await;
    assert!(
        !alice_pub.client().is_shutdown(),
        "evicting a cached publish client must not shut down a pool still held by a caller"
    );
    let alice_replacement_dyn =
        plane.account_publish_client(&alice_hex, Arc::new(alice_keys.clone()));
    let alice_replacement = plane.inner.publish_clients.lock().unwrap().account[&alice_hex]
        .inner()
        .clone();
    drop(alice_pub_dyn);
    timeout(Duration::from_secs(5), async {
        while !alice_pub.client().is_shutdown() || !carol_pub.client().is_shutdown() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropped evicted publish client and pending off-runtime eviction must shut down");
    assert!(!bob_pub.client().is_shutdown());

    // Evict Alice's replacement while still held, then create a third cached
    // client for Alice so deactivation exercises BOTH a held retired client and
    // a cached active client for Alice without affecting Bob or Dave.
    plane.evict_account_publish_client(&alice_hex);
    let alice_cached_dyn = plane.account_publish_client(&alice_hex, Arc::new(alice_keys));
    let alice_cached = plane.inner.publish_clients.lock().unwrap().account[&alice_hex]
        .inner()
        .clone();
    assert!(!alice_replacement.client().is_shutdown());
    assert!(!alice_cached.client().is_shutdown());

    // Evicting Dave while held keeps Dave alive until `plane.shutdown()`.
    plane.evict_account_publish_client(&dave_hex);
    tokio::task::yield_now().await;
    assert!(!dave_pub.client().is_shutdown());

    // Anonymous group and inbox publish clients stay alive while an adapter
    // clone is held (including across receive-plane `shutdown()`), shut down
    // once the last adapter clone drops, and shut down immediately on account
    // deactivation.
    let adapter_a1 = plane.account_adapter(alice_id.clone(), alice_cached_dyn.clone());
    let anon_a1 = adapter_a1
        .anonymous_publish_client
        .as_ref()
        .expect("SDK plane creates anonymous publish client")
        .inner()
        .clone();
    let anon_inbox_a1 = adapter_a1
        .anonymous_inbox_publish_client
        .as_ref()
        .expect("SDK plane creates anonymous inbox publish client")
        .inner()
        .clone();
    let adapter_a2 = plane.account_adapter(alice_id.clone(), alice_cached_dyn.clone());
    let anon_a2 = adapter_a2
        .anonymous_publish_client
        .as_ref()
        .expect("replacement adapter creates fresh anonymous publish client")
        .inner()
        .clone();
    let anon_inbox_a2 = adapter_a2
        .anonymous_inbox_publish_client
        .as_ref()
        .expect("replacement adapter creates fresh anonymous inbox publish client")
        .inner()
        .clone();
    tokio::task::yield_now().await;
    assert!(
        !anon_a1.client().is_shutdown() && !anon_inbox_a1.client().is_shutdown(),
        "replacing an adapter must not shut down anonymous clients still held by an earlier clone"
    );
    drop(adapter_a1);
    timeout(Duration::from_secs(5), async {
        while !anon_a1.client().is_shutdown() || !anon_inbox_a1.client().is_shutdown() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropped replaced anonymous publish clients must shut down");
    assert!(!anon_a2.client().is_shutdown() && !anon_inbox_a2.client().is_shutdown());

    let adapter_a3 = plane.account_adapter(alice_id.clone(), alice_cached_dyn.clone());
    let anon_a3 = adapter_a3
        .anonymous_publish_client
        .as_ref()
        .expect("second replacement adapter creates fresh anonymous publish client")
        .inner()
        .clone();
    let anon_inbox_a3 = adapter_a3
        .anonymous_inbox_publish_client
        .as_ref()
        .expect("second replacement adapter creates fresh anonymous inbox publish client")
        .inner()
        .clone();

    let adapter_b = plane.account_adapter(bob_id.clone(), bob_pub_dyn);
    let anon_b = adapter_b
        .anonymous_publish_client
        .as_ref()
        .expect("Bob adapter creates anonymous publish client")
        .inner()
        .clone();
    let anon_inbox_b = adapter_b
        .anonymous_inbox_publish_client
        .as_ref()
        .expect("Bob adapter creates anonymous inbox publish client")
        .inner()
        .clone();

    // Retaining Alice's cached + retired signer-bound publish clients and both
    // `adapter_a2` and `adapter_a3` across account deactivation must tear down
    // every live publish pool for Alice without touching Bob or Dave.
    plane.deactivate_account_context(&alice_id).await.unwrap();
    assert!(
        alice_cached.client().is_shutdown(),
        "deactivating an account must shut down its cached signer-bound publish client even while held"
    );
    assert!(
        alice_replacement.client().is_shutdown(),
        "deactivating an account must shut down its retired signer-bound publish clients even while held"
    );
    assert!(
        anon_a2.client().is_shutdown() && anon_inbox_a2.client().is_shutdown(),
        "deactivating an account must shut down retained earlier anonymous publish clients"
    );
    assert!(
        anon_a3.client().is_shutdown() && anon_inbox_a3.client().is_shutdown(),
        "deactivating an account must shut down its current anonymous publish clients"
    );
    assert!(
        !bob_pub.client().is_shutdown(),
        "deactivating Alice must not shut down Bob's cached publish client"
    );
    assert!(
        !dave_pub.client().is_shutdown(),
        "deactivating Alice must not shut down Dave's retired publish client"
    );
    assert!(!anon_b.client().is_shutdown() && !anon_inbox_b.client().is_shutdown());
    drop(alice_replacement_dyn);
    drop(alice_cached_dyn);
    drop(adapter_a2);
    drop(adapter_a3);

    plane.shutdown().await;
    assert!(
        bob_pub.client().is_shutdown(),
        "plane shutdown must shut down remaining account publish clients"
    );
    assert!(
        dave_pub.client().is_shutdown(),
        "plane shutdown must shut down retired publish clients still held by callers"
    );
    assert!(
        eve_pub.client().is_shutdown(),
        "plane shutdown must shut down cached publish clients whose last Arc lived in the map"
    );
    assert!(
        !anon_b.client().is_shutdown() && !anon_inbox_b.client().is_shutdown(),
        "plane shutdown must leave a held adapter's anonymous publish clients live"
    );
    drop(adapter_b);
    timeout(Duration::from_secs(5), async {
        while !anon_b.client().is_shutdown() || !anon_inbox_b.client().is_shutdown() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropping the last adapter clone after plane shutdown must shut down its anonymous publish clients");
    drop(dave_pub_dyn);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_joins_in_flight_delivery_spill_and_loss_marker_tasks() {
    let plane = MarmotRelayPlane::full_history();
    let account = MemberId::new(vec![0x5B; 32]);
    let publish_client = Arc::new(RecordingRelayClient::default());

    let spill_started = Arc::new(Notify::new());
    let (spill_release_tx, spill_release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let spill_release_rx = Arc::new(std::sync::Mutex::new(spill_release_rx));
    let spill_finished = Arc::new(AtomicBool::new(false));
    let marker_started = Arc::new(Notify::new());
    let (marker_release_tx, marker_release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let marker_release_rx = Arc::new(std::sync::Mutex::new(marker_release_rx));
    let marker_finished = Arc::new(AtomicBool::new(false));

    let spill_started_clone = spill_started.clone();
    let spill_finished_clone = spill_finished.clone();
    let spill_store: AccountDeliverySpillStore = Arc::new(move |batch| {
        spill_started_clone.notify_one();
        let _ = spill_release_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .recv();
        spill_finished_clone.store(true, Ordering::SeqCst);
        // Returning Full forces the spill writer to omit into retired queue
        // loss after `shutdown()` clears `account_deliveries`, spawning a
        // `persist_marker_before_drop` task that `shutdown()` must also join.
        Ok(vec![DeliverySpillDisposition::Full; batch.len()])
    });

    let marker_started_clone = marker_started.clone();
    let marker_finished_clone = marker_finished.clone();
    let marker: AccountDeliveryRecoveryMarker = Arc::new(move |_, _, _, _| {
        marker_started_clone.notify_one();
        let _ = marker_release_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .recv();
        marker_finished_clone.store(true, Ordering::SeqCst);
        Ok(())
    });

    let _adapter = plane.account_adapter_with_recovery_marker(
        account.clone(),
        publish_client,
        Some(marker),
        Some(spill_store),
    );

    let make_delivery = |index: u64| TransportDelivery {
        account_id: account.clone(),
        group_id_hint: None,
        message: TransportMessage {
            id: MessageId::new(vec![index as u8; 32]),
            timestamp: Timestamp(1_700_000_000 + index),
            envelope: TransportEnvelope::Welcome {
                recipient: account.clone(),
            },
            payload: vec![0xAA; 16],
            causal_deps: Vec::new(),
            source: TransportSource("nostr".into()),
        },
        received_at: Timestamp(1_700_000_000 + index),
        source: TransportDeliverySource {
            transport: TransportSource("nostr".into()),
            plane: TransportDeliveryPlane::AccountInbox,
            endpoint: Some(TransportEndpoint("wss://relay.example".into())),
            subscription_id: None,
            wire: None,
        },
    };

    for index in 0..=ACCOUNT_DELIVERY_BUFFER {
        plane.route_account_delivery_for_test(make_delivery(index as u64));
    }

    timeout(Duration::from_secs(2), spill_started.notified())
        .await
        .expect("spill writer must start once queue fills");
    let plane_for_shutdown = plane.clone();
    let shutdown_task = tokio::spawn(async move {
        plane_for_shutdown.shutdown().await;
    });
    timeout(Duration::from_secs(2), async {
        while !plane.is_shutting_down() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown should begin");
    assert!(
        !shutdown_task.is_finished(),
        "shutdown() must wait for in-flight spill writer"
    );
    spill_release_tx.send(()).expect("release spill writer");

    timeout(Duration::from_secs(2), marker_started.notified())
        .await
        .expect("spill omission must spawn loss-marker persistence");
    assert!(
        !shutdown_task.is_finished(),
        "shutdown() must wait for spawned loss-marker task"
    );
    marker_release_tx.send(()).expect("release loss marker");

    timeout(Duration::from_secs(5), shutdown_task)
        .await
        .expect("shutdown() must finish once tasks complete")
        .expect("shutdown task must not panic");

    assert!(
        spill_finished.load(Ordering::SeqCst),
        "shutdown() must join in-flight delivery_spill writers"
    );
    assert!(
        marker_finished.load(Ordering::SeqCst),
        "shutdown() must join loss-marker persistence tasks spawned before/during spill drain"
    );
}

#[tokio::test]
async fn shutdown_preserves_below_cursor_spill_deliveries_when_store_exceeds_deadline() {
    let spill_started = Arc::new(Notify::new());
    let (spill_release_tx, spill_release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let spill_release_rx = Arc::new(std::sync::Mutex::new(spill_release_rx));
    let recorded_markers = Arc::new(std::sync::Mutex::new(Vec::<(u64, Option<u64>)>::new()));

    let spill_started_clone = spill_started.clone();
    let spill_store: AccountDeliverySpillStore = Arc::new(move |_batch| {
        spill_started_clone.notify_one();
        // Block past `RELAY_PLANE_SHUTDOWN_WAIT` so shutdown hits its timeout
        // path before this blocking store call returns.
        let _ = spill_release_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .recv();
        Err(AccountDeliveryRecoveryMarkerError::Retryable)
    });

    let recorded_markers_clone = recorded_markers.clone();
    let marker: AccountDeliveryRecoveryMarker = Arc::new(move |_, dropped, earliest, _| {
        recorded_markers_clone
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((dropped, earliest));
        Ok(())
    });

    let (relay_plane, adapter, alice) =
        cursor_floor_adapter_opened(Some(spill_store), Some(marker), None);
    let candidate = Some(OPENED_CURSOR + 2_000);
    assert_eq!(
        adapter.seal_transport_cursor(candidate, |_| true),
        candidate
    );

    // First delivery starts the blocking spill writer below the saved restart
    // floor; the second stays queued in `handoff.items` with an even earlier
    // timestamp.
    let first_below = OPENED_CURSOR - 50_000;
    let second_below = OPENED_CURSOR - 60_000;
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        1,
        first_below,
        TransportDeliveryPlane::Group,
    ));
    timeout(Duration::from_secs(2), spill_started.notified())
        .await
        .expect("in-flight spill writer must start");
    relay_plane.route_account_delivery_for_test(cursor_floor_delivery(
        &alice,
        2,
        second_below,
        TransportDeliveryPlane::Group,
    ));

    // Pause time while `spill_store` is blocked, advance past the spill
    // shutdown deadline so `shutdown()` transfers both the in-flight batch and
    // queued handoff into durable retired queue loss before aborting the
    // writer, then resume real time while `shutdown()` joins the marker task.
    tokio::time::pause();
    let plane_for_shutdown = relay_plane.clone();
    let shutdown_task = tokio::spawn(async move {
        plane_for_shutdown.shutdown().await;
    });
    while !relay_plane.is_shutting_down() {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(RELAY_PLANE_SHUTDOWN_WAIT + Duration::from_millis(50)).await;
    tokio::time::resume();

    timeout(Duration::from_secs(5), shutdown_task)
        .await
        .expect("shutdown() must complete after transferring unfinished spills to queue loss")
        .expect("shutdown task must not panic");

    let markers = recorded_markers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let (dropped, earliest) = markers
        .last()
        .copied()
        .expect("shutdown() must persist recovery debt for unfinished below-cursor spills");
    assert!(
        dropped >= 2,
        "both in-flight and queued spill deliveries must be counted as loss: {markers:?}"
    );
    assert_eq!(
        earliest,
        Some(second_below),
        "durable recovery floor must reach back to the earliest unfinished below-cursor spill"
    );

    let _ = spill_release_tx.send(());
}

/// Real WebSocket relay that challenges every connection with NIP-42 `AUTH`,
/// rejects every `EVENT` with `auth-required:`, and records every `EVENT` and
/// `AUTH` frame it ever receives across all connections.
struct AuthChallengingWriteRelay {
    endpoint: TransportEndpoint,
    received_events: Arc<Mutex<Vec<(u64, String)>>>,
    received_auth_pubkeys: Arc<Mutex<Vec<String>>>,
    server: tokio::task::JoinHandle<()>,
}

impl AuthChallengingWriteRelay {
    async fn start() -> Self {
        use futures::{SinkExt, StreamExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = TransportEndpoint(format!("ws://{}", listener.local_addr().unwrap()));
        let received_events = Arc::new(Mutex::new(Vec::new()));
        let received_auth_pubkeys = Arc::new(Mutex::new(Vec::new()));
        let events_sink = received_events.clone();
        let auth_sink = received_auth_pubkeys.clone();
        let server = tokio::spawn(async move {
            let mut sockets = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let events_sink = events_sink.clone();
                let auth_sink = auth_sink.clone();
                sockets.spawn(async move {
                    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let mut authenticated = false;
                    let challenge = serde_json::json!(["AUTH", "write-auth-challenge-4428"]);
                    if socket.send(challenge.to_string().into()).await.is_err() {
                        return;
                    }
                    while let Some(Ok(message)) = socket.next().await {
                        let Ok(text) = message.into_text() else {
                            continue;
                        };
                        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                            continue;
                        };
                        match value[0].as_str() {
                            Some("AUTH") => {
                                let id = value[1]["id"].as_str().unwrap_or_default().to_owned();
                                let pubkey =
                                    value[1]["pubkey"].as_str().unwrap_or_default().to_owned();
                                let kind = value[1]["kind"].as_u64().unwrap_or_default();
                                if kind == 22242 {
                                    authenticated = true;
                                }
                                auth_sink.lock().await.push(pubkey);
                                let ok = serde_json::json!(["OK", id, true, ""]);
                                if socket.send(ok.to_string().into()).await.is_err() {
                                    return;
                                }
                            }
                            Some("EVENT") => {
                                let id = value[1]["id"].as_str().unwrap_or_default().to_owned();
                                let kind = value[1]["kind"].as_u64().unwrap_or_default();
                                events_sink.lock().await.push((kind, id.clone()));
                                let ok = if authenticated {
                                    serde_json::json!(["OK", id, true, ""])
                                } else {
                                    serde_json::json!([
                                        "OK",
                                        id,
                                        false,
                                        "auth-required: write authentication required"
                                    ])
                                };
                                if socket.send(ok.to_string().into()).await.is_err() {
                                    return;
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
        Self {
            endpoint,
            received_events,
            received_auth_pubkeys,
            server,
        }
    }

    fn stop(self) {
        self.server.abort();
    }
}

/// Regression for #4428: ephemeral-key-signed `kind:445` group events and
/// `kind:1059` inbox events (Welcomes / group recovery) must never answer a
/// relay's NIP-42 `AUTH` challenge or fall back to the signer-bound account
/// publisher when a relay returns `OK false "auth-required: ..."`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_group_and_inbox_publishes_never_send_nip42_auth() {
    use nostr_sdk::local_relay::LocalRelay;
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};

    let auth_relay = AuthChallengingWriteRelay::start().await;
    let public_relay = LocalRelay::builder().build();
    public_relay.run().await.unwrap();
    let public_endpoint = TransportEndpoint(public_relay.url().await.to_string());

    let plane = MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(30), true);
    let account_keys = Arc::new(Keys::generate());
    let account_hex = account_keys.public_key().to_hex();
    let account_id = MemberId::new(account_keys.public_key().to_bytes().to_vec());
    plane
        .set_transport_signer(&account_id, account_keys.clone())
        .await
        .unwrap();
    let account_publisher = plane.account_publish_client(&account_hex, account_keys.clone());
    let adapter = plane.account_adapter(account_id.clone(), account_publisher);

    // 1. Ephemeral kind:445 group publish to an auth-required relay alone must
    // fail with typed AuthRequired and send zero kind:22242 AUTH events.
    let transport_group_id = vec![0xD4; 32];
    let group_signed = EventBuilder::new(Kind::MlsGroupMessage, "ephemeral group payload")
        .tags([Tag::custom("h", [hex::encode(&transport_group_id)])])
        .finalize(&Keys::generate())
        .unwrap();
    let group_message = NostrTransportEvent::from_nostr_event(&group_signed)
        .unwrap()
        .to_transport_message()
        .unwrap();
    let group_err = timeout(
        Duration::from_secs(10),
        adapter.publish(TransportPublishRequest {
            account_id: account_id.clone(),
            message: group_message.clone(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![auth_relay.endpoint.clone()],
            },
            required_acks: 1,
        }),
    )
    .await
    .expect("group publish must finish within deadline")
    .expect_err("auth-required group publish must not silently authenticate");
    let group_failures = group_err.publish_endpoint_failures();
    assert_eq!(group_failures.len(), 1, "{group_failures:?}");
    assert_eq!(group_failures[0].endpoint, auth_relay.endpoint);
    assert_eq!(
        group_failures[0].rejection_category,
        Some(TransportEndpointRejectionCategory::AuthRequired)
    );
    assert_eq!(
        group_failures[0].kind,
        TransportEndpointFailureKind::RetryableUnavailable
    );
    assert!(!group_failures[0].pre_send);

    // 2. Mixed [public, auth-required] group fanout: required_acks=1 succeeds
    // via public without authenticating; required_acks=2 fails with AuthRequired.
    let mixed_endpoints = vec![public_endpoint.clone(), auth_relay.endpoint.clone()];
    let mixed_ok = timeout(
        Duration::from_secs(10),
        adapter.publish(TransportPublishRequest {
            account_id: account_id.clone(),
            message: group_message.clone(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: transport_group_id.clone(),
                endpoints: mixed_endpoints.clone(),
            },
            required_acks: 1,
        }),
    )
    .await
    .expect("mixed group publish must finish")
    .expect("public relay satisfies required_acks=1");
    assert_eq!(mixed_ok.accepted.len(), 1);
    assert_eq!(mixed_ok.accepted[0].endpoint, public_endpoint);

    let mixed_err = timeout(
        Duration::from_secs(10),
        adapter.publish(TransportPublishRequest {
            account_id: account_id.clone(),
            message: group_message,
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id,
                endpoints: mixed_endpoints,
            },
            required_acks: 2,
        }),
    )
    .await
    .expect("mixed quorum=2 group publish must finish")
    .expect_err("auth-required relay must not satisfy quorum via NIP-42 fallback");
    assert!(mixed_err.publish_endpoint_failures().iter().any(|failure| {
        failure.endpoint == auth_relay.endpoint
            && failure.rejection_category == Some(TransportEndpointRejectionCategory::AuthRequired)
    }));

    // 3. Ephemeral kind:1059 inbox publish (Welcomes / group recovery) to an
    // auth-required relay must fail with typed AuthRequired and send zero
    // kind:22242 AUTH events.
    let recipient_keys = Keys::generate();
    let recipient_id = MemberId::new(recipient_keys.public_key().to_bytes().to_vec());
    let inbox_signed = EventBuilder::new(Kind::GiftWrap, "sealed welcome or recovery")
        .tags([Tag::public_key(recipient_keys.public_key())])
        .finalize(&Keys::generate())
        .unwrap();
    let inbox_message = NostrTransportEvent::from_nostr_event(&inbox_signed)
        .unwrap()
        .to_transport_message()
        .unwrap();
    let inbox_err = timeout(
        Duration::from_secs(10),
        adapter.publish(TransportPublishRequest {
            account_id,
            message: inbox_message,
            target: TransportPublishTarget::Inbox {
                recipient: recipient_id,
                endpoints: vec![auth_relay.endpoint.clone()],
            },
            required_acks: 1,
        }),
    )
    .await
    .expect("inbox publish must finish within deadline")
    .expect_err("auth-required inbox publish must not silently authenticate");
    let inbox_failures = inbox_err.publish_endpoint_failures();
    assert_eq!(inbox_failures.len(), 1, "{inbox_failures:?}");
    assert_eq!(inbox_failures[0].endpoint, auth_relay.endpoint);
    assert_eq!(
        inbox_failures[0].rejection_category,
        Some(TransportEndpointRejectionCategory::AuthRequired)
    );
    assert_eq!(
        inbox_failures[0].kind,
        TransportEndpointFailureKind::RetryableUnavailable
    );
    assert!(!inbox_failures[0].pre_send);

    let received_events = auth_relay.received_events.lock().await.clone();
    assert!(
        received_events.iter().any(|(kind, _)| *kind == 445),
        "relay must have observed kind:445 publish attempt: {received_events:?}"
    );
    assert!(
        received_events.iter().any(|(kind, _)| *kind == 1059),
        "relay must have observed kind:1059 publish attempt: {received_events:?}"
    );
    let received_auth = auth_relay.received_auth_pubkeys.lock().await.clone();
    assert!(
        received_auth.is_empty(),
        "ephemeral group/inbox publishes must never send NIP-42 AUTH (saw pubkeys: {received_auth:?}, account={account_hex})"
    );

    plane.shutdown().await;
    auth_relay.stop();
}

/// Regression for #4428: outbound kind:1059 inbox publishes run on an
/// independent unauthenticated pool so a blocked inbox write cannot stall a
/// concurrent kind:445 group publish even on the same relay URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_inbox_publish_does_not_stall_group_publish() {
    use nostr_sdk::local_relay::LocalRelay;
    use nostr_sdk::local_relay::WritePolicy;
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};
    use std::net::SocketAddr;

    #[derive(Clone, Debug)]
    struct BlockGiftWrapPolicy {
        inbox_entered: Arc<Notify>,
        release_inbox: Arc<tokio::sync::Semaphore>,
        inbox_addrs: Arc<Mutex<Vec<SocketAddr>>>,
        group_addrs: Arc<Mutex<Vec<SocketAddr>>>,
    }

    impl WritePolicy for BlockGiftWrapPolicy {
        fn admit_event<'a>(
            &'a self,
            event: &'a nostr::prelude::Event,
            addr: &'a SocketAddr,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = WritePolicyResult> + Send + 'a>>
        {
            Box::pin(async move {
                if event.kind == nostr::prelude::Kind::GiftWrap {
                    self.inbox_addrs.lock().await.push(*addr);
                    self.inbox_entered.notify_one();
                    let _ = timeout(Duration::from_secs(5), self.release_inbox.acquire()).await;
                } else if event.kind == nostr::prelude::Kind::MlsGroupMessage {
                    self.group_addrs.lock().await.push(*addr);
                }
                WritePolicyResult::Accept
            })
        }
    }

    let policy = BlockGiftWrapPolicy {
        inbox_entered: Arc::new(Notify::new()),
        release_inbox: Arc::new(tokio::sync::Semaphore::new(0)),
        inbox_addrs: Arc::new(Mutex::new(Vec::new())),
        group_addrs: Arc::new(Mutex::new(Vec::new())),
    };
    let relay = LocalRelay::builder().write_policy(policy.clone()).build();
    relay.run().await.unwrap();
    let endpoint = TransportEndpoint(relay.url().await.to_string());

    let plane = MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(30), true);
    let account_keys = Arc::new(Keys::generate());
    let account_hex = account_keys.public_key().to_hex();
    let account_id = MemberId::new(account_keys.public_key().to_bytes().to_vec());
    let account_publisher = plane.account_publish_client(&account_hex, account_keys);
    let adapter = plane.account_adapter(account_id.clone(), account_publisher);

    let recipient_keys = Keys::generate();
    let recipient_id = MemberId::new(recipient_keys.public_key().to_bytes().to_vec());
    let inbox_signed = EventBuilder::new(Kind::GiftWrap, "blocked welcome")
        .tags([Tag::public_key(recipient_keys.public_key())])
        .finalize(&Keys::generate())
        .unwrap();
    let inbox_request = TransportPublishRequest {
        account_id: account_id.clone(),
        message: NostrTransportEvent::from_nostr_event(&inbox_signed)
            .unwrap()
            .to_transport_message()
            .unwrap(),
        target: TransportPublishTarget::Inbox {
            recipient: recipient_id,
            endpoints: vec![endpoint.clone()],
        },
        required_acks: 1,
    };

    let inbox_entered = policy.inbox_entered.notified();
    tokio::pin!(inbox_entered);
    inbox_entered.as_mut().enable();
    let inbox_adapter = adapter.clone();
    let inbox_task = tokio::spawn(async move { inbox_adapter.publish(inbox_request).await });
    timeout(Duration::from_secs(5), inbox_entered)
        .await
        .expect("inbox publish must reach the relay");

    let transport_group_id = vec![0xD4; 32];
    let group_signed = EventBuilder::new(Kind::MlsGroupMessage, "concurrent group message")
        .tags([Tag::custom("h", [hex::encode(&transport_group_id)])])
        .finalize(&Keys::generate())
        .unwrap();
    let group_report = timeout(
        Duration::from_secs(5),
        adapter.publish(TransportPublishRequest {
            account_id,
            message: NostrTransportEvent::from_nostr_event(&group_signed)
                .unwrap()
                .to_transport_message()
                .unwrap(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id,
                endpoints: vec![endpoint],
            },
            required_acks: 1,
        }),
    )
    .await
    .expect("group publish must not stall behind a blocked inbox write")
    .expect("group publish must succeed");
    assert!(group_report.met_required_acks());

    policy.release_inbox.add_permits(1);
    let inbox_report = timeout(Duration::from_secs(5), inbox_task)
        .await
        .expect("inbox publish must finish after release")
        .unwrap()
        .expect("inbox publish must succeed");
    assert!(inbox_report.met_required_acks());

    let inbox_addrs = policy.inbox_addrs.lock().await.clone();
    let group_addrs = policy.group_addrs.lock().await.clone();
    assert_eq!(inbox_addrs.len(), 1);
    assert_eq!(group_addrs.len(), 1);
    assert_ne!(
        inbox_addrs[0], group_addrs[0],
        "inbox and group anonymous publish pools must keep isolated sockets"
    );

    plane.shutdown().await;
}

/// Publishing a Welcome to a content-capped relay plus a larger `auth_required`
/// relay refuses the content-capped relay unsent and still classifies the
/// combined failure as `event_size_class = Some(...)` when the `auth_required`
/// relay rejects with `auth-required`, while an all-`auth_required` target does
/// not misclassify access rejection as oversized.
#[tokio::test]
async fn welcome_publish_classifies_content_limit_refusal_despite_auth_required_relay() {
    struct ContentAndAuthLimits {
        content_capped: TransportEndpoint,
        auth_required: TransportEndpoint,
    }

    #[async_trait]
    impl RelayEventLimits for ContentAndAuthLimits {
        async fn max_event_bytes(
            &self,
            _endpoint: &TransportEndpoint,
            _event_bytes: usize,
        ) -> Option<usize> {
            Some(2_097_152)
        }

        fn cached_max_event_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
            Some(2_097_152)
        }

        async fn max_content_bytes(
            &self,
            endpoint: &TransportEndpoint,
            _content_bytes: usize,
        ) -> Option<usize> {
            (endpoint == &self.content_capped).then_some(8)
        }

        fn cached_max_content_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
            (endpoint == &self.content_capped).then_some(8)
        }

        fn cached_welcome_auth_required(&self, endpoint: &TransportEndpoint) -> bool {
            endpoint == &self.auth_required
        }
    }

    struct ScriptedAuthRelayClient {
        sent_to: std::sync::Mutex<Vec<TransportEndpoint>>,
        failure_kind: std::sync::Mutex<TransportEndpointFailureKind>,
        rejection_category: std::sync::Mutex<Option<TransportEndpointRejectionCategory>>,
    }

    #[async_trait]
    impl NostrRelayClient for ScriptedAuthRelayClient {
        async fn subscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn unsubscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn unsubscribe_account(
            &self,
            _: &MemberId,
            _: &[NostrSubscription],
        ) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn publish_event(
            &self,
            endpoints: &[TransportEndpoint],
            _event: &NostrTransportEvent,
            _required_acks: usize,
        ) -> Result<NostrPublishOutcome, TransportAdapterError> {
            self.sent_to
                .lock()
                .unwrap()
                .extend(endpoints.iter().cloned());
            let kind = *self.failure_kind.lock().unwrap();
            let rejection_category = *self.rejection_category.lock().unwrap();
            let failed = endpoints
                .iter()
                .cloned()
                .map(|endpoint| TransportEndpointFailure {
                    endpoint,
                    reason: match kind {
                        TransportEndpointFailureKind::PossiblyExposed => {
                            "relay publish timed out after write".into()
                        }
                        _ => "auth-required: must authenticate".into(),
                    },
                    kind,
                    rejection_category,
                    pre_send: false,
                    size_class: None,
                    required_pow_difficulty: None,
                })
                .collect();
            Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure::with_endpoint_failures("relay failure", failed),
            ))
        }

        async fn publish_event_for_account(
            &self,
            _: &MemberId,
            endpoints: &[TransportEndpoint],
            event: &NostrTransportEvent,
            required_acks: usize,
        ) -> Result<NostrPublishOutcome, TransportAdapterError> {
            self.publish_event(endpoints, event, required_acks).await
        }
    }

    let content_capped = TransportEndpoint("wss://content-capped.example".into());
    let auth_required = TransportEndpoint("wss://auth-big.example".into());
    let limits = Arc::new(ContentAndAuthLimits {
        content_capped: content_capped.clone(),
        auth_required: auth_required.clone(),
    });
    let client = Arc::new(ScriptedAuthRelayClient {
        sent_to: std::sync::Mutex::new(Vec::new()),
        failure_kind: std::sync::Mutex::new(TransportEndpointFailureKind::TerminalRejected),
        rejection_category: std::sync::Mutex::new(Some(
            TransportEndpointRejectionCategory::AuthRequired,
        )),
    });
    let plane = MarmotRelayPlane::new(Some(Duration::from_secs(30)), client.clone());
    let account = MemberId::new(vec![0xA1; 32]);
    let adapter = plane
        .account_adapter(account.clone(), client.clone())
        .with_event_limits(limits);
    let welcome = welcome_message();
    let TransportEnvelope::Welcome { recipient } = welcome.envelope.clone() else {
        panic!("expected Welcome envelope");
    };

    let err = adapter
        .publish(TransportPublishRequest {
            account_id: account.clone(),
            message: welcome.clone(),
            target: TransportPublishTarget::Inbox {
                recipient: recipient.clone(),
                endpoints: vec![content_capped.clone(), auth_required.clone()],
            },
            required_acks: 1,
        })
        .await
        .unwrap_err();
    let TransportAdapterError::PublishEndpoints(failure) = err else {
        panic!("expected PublishEndpoints, got {err:?}");
    };
    assert_eq!(*client.sent_to.lock().unwrap(), vec![auth_required.clone()]);
    assert!(
        failure.event_size_class.is_some(),
        "auth_required relay must not mask content-limit refusal on the only eligible relay: {failure:?}"
    );

    // Ambiguous publish outcome on the auth_required relay (PossiblyExposed)
    // must NOT be classified as a definitive size refusal.
    *client.failure_kind.lock().unwrap() = TransportEndpointFailureKind::PossiblyExposed;
    *client.rejection_category.lock().unwrap() = None;
    let ambiguous_err = adapter
        .publish(TransportPublishRequest {
            account_id: account.clone(),
            message: welcome.clone(),
            target: TransportPublishTarget::Inbox {
                recipient: recipient.clone(),
                endpoints: vec![content_capped, auth_required.clone()],
            },
            required_acks: 1,
        })
        .await
        .unwrap_err();
    let TransportAdapterError::PublishEndpoints(ambiguous_failure) = ambiguous_err else {
        panic!("expected PublishEndpoints, got {ambiguous_err:?}");
    };
    assert_eq!(
        ambiguous_failure.event_size_class, None,
        "unresolved PossiblyExposed outcome on auth_required relay must prevent definitive size classification"
    );

    // All-ineligible fallback: when only the auth_required relay is targeted,
    // an AuthRequired rejection is NOT misclassified as EventTooLarge.
    *client.failure_kind.lock().unwrap() = TransportEndpointFailureKind::TerminalRejected;
    *client.rejection_category.lock().unwrap() =
        Some(TransportEndpointRejectionCategory::AuthRequired);
    let all_auth_err = adapter
        .publish(TransportPublishRequest {
            account_id: account,
            message: welcome,
            target: TransportPublishTarget::Inbox {
                recipient,
                endpoints: vec![auth_required],
            },
            required_acks: 1,
        })
        .await
        .unwrap_err();
    let TransportAdapterError::PublishEndpoints(all_auth_failure) = all_auth_err else {
        panic!("expected PublishEndpoints, got {all_auth_err:?}");
    };
    assert_eq!(all_auth_failure.event_size_class, None);
}

//! The publish gate of an account whose device group unlinked this device
//! (mdk#2628 D67).
//!
//! Every account-signed publication this crate makes goes through
//! [`crate::MarmotApp::relay_client_for_account_id`], the account adapter's
//! included. The client it hands out refuses every publish once the account
//! is unlinked here, whichever path the publish came from: a retained
//! client, a catch-up still admitting input, or maintenance. Subscriptions
//! and reads still pass, so the account's transport can be torn down.
//!
//! The engine stores a removal before the app marks the account unlinked,
//! so a crash between the two leaves a removal no record shows. Before it
//! hands out a publisher for an account the first time in a process, the
//! app looks for one; a client open notes it before it returns.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use cgka_traits::{MemberId, TransportAdapterError, TransportEndpoint, TransportEndpointFailure};
use transport_nostr_adapter::{
    NostrEventPublishRequest, NostrNotificationLoss, NostrNotificationLossError, NostrPublishBatch,
    NostrPublishOutcome, NostrRelayClient, NostrSubscribeReport, NostrSubscription,
    RelayConnection,
};
use transport_nostr_peeler::NostrTransportEvent;

#[derive(Default)]
struct PublishStopState {
    /// Whether this process has resolved the account's on-disk unlinked flag
    /// and any stored device-group removal cleanly.
    checked: bool,
    /// Whether an explicit stop (in-process unlink, on-disk `unlinked`, stored
    /// device-group removal, or sign-out removal hold) is currently active.
    explicit_stop: bool,
}

/// One account's publish stop while this app is open.
#[derive(Clone, Default)]
pub(crate) struct AccountPublishStop {
    stop: Arc<AtomicBool>,
    /// Set when a transient lookup error failed closed without resolving
    /// `state.checked`, so an existing `UnlinkedPublishGate` retries the
    /// lookup on its next publish attempt instead of staying stuck closed
    /// (mdk#3801).
    pending_recheck: Arc<AtomicBool>,
    /// Held while looking for an on-disk unlink or stored removal and across
    /// explicit stop/lift transitions, so one look runs at a time and cannot
    /// race an explicit stop or lift.
    state: Arc<Mutex<PublishStopState>>,
    #[cfg(test)]
    checks: Arc<std::sync::atomic::AtomicUsize>,
}

impl crate::MarmotApp {
    /// The stop every publisher of this account checks: set once its device
    /// group unlinked this device (D67), or, until a client open tells it
    /// apart, once a removal the engine stored is found here.
    ///
    /// Always returns the account's shared `entry.stop` handle, even on
    /// transient lookup errors (failing closed while uncertain without
    /// permanently bricking handed-out handles once the error clears, a clean
    /// device-removal probe succeeds, or a failed-link undo lifts the stop).
    /// Once resolved cleanly for an open account, subsequent calls reuse the
    /// cached handle without rescanning `account.json` from disk (mdk#3801).
    pub(crate) fn account_publish_stop(&self, account_id_hex: &str) -> Arc<AtomicBool> {
        self.account_publish_stop_entry_resolved(account_id_hex)
            .stop
    }

    pub(crate) fn account_publish_stop_entry_resolved(
        &self,
        account_id_hex: &str,
    ) -> AccountPublishStop {
        let entry = self.account_publish_stop_entry(account_id_hex);
        self.resolve_publish_stop_entry(account_id_hex, &entry);
        entry
    }

    fn resolve_publish_stop_entry(&self, account_id_hex: &str, entry: &AccountPublishStop) {
        let mut state = entry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.checked {
            entry.pending_recheck.store(false, Ordering::Release);
            return;
        }
        // A label is not an account id, so find the record among them all once
        // until resolved cleanly.
        let Ok(accounts) = self.account_home().accounts() else {
            entry.pending_recheck.store(true, Ordering::Release);
            entry.stop.store(true, Ordering::Release);
            return;
        };
        let Some(account) = accounts
            .into_iter()
            .find(|account| account.account_id_hex == account_id_hex)
        else {
            entry.pending_recheck.store(false, Ordering::Release);
            entry.stop.store(state.explicit_stop, Ordering::Release);
            return;
        };
        // An account unlinked before this app opened has no stop set here yet.
        if account.unlinked {
            state.explicit_stop = true;
            state.checked = true;
            entry.pending_recheck.store(false, Ordering::Release);
            entry.stop.store(true, Ordering::Release);
            return;
        }
        if !self.device_groups_enabled() {
            state.checked = true;
            entry.pending_recheck.store(false, Ordering::Release);
            entry.stop.store(state.explicit_stop, Ordering::Release);
            return;
        }
        #[cfg(test)]
        entry.checks.fetch_add(1, Ordering::Relaxed);
        match self.removed_device_group(&account.label) {
            Ok(Some(_)) => {
                state.explicit_stop = true;
                state.checked = true;
                entry.pending_recheck.store(false, Ordering::Release);
                entry.stop.store(true, Ordering::Release);
            }
            Ok(None) => {
                state.checked = true;
                entry.pending_recheck.store(false, Ordering::Release);
                entry.stop.store(state.explicit_stop, Ordering::Release);
            }
            Err(error) => {
                // Fail closed on the shared stop and keep `pending_recheck = true`
                // (`checked = false`) so retrying on an existing publisher, a
                // clean device-removal probe, or `lift_failed_link_publish_stop`
                // recovers every existing handle.
                entry.pending_recheck.store(true, Ordering::Release);
                entry.stop.store(true, Ordering::Release);
                tracing::warn!(
                    target: "marmot_app::unlinked_publish_gate",
                    method = "check_stored_device_group_removal",
                    error_kind = error.privacy_safe_kind(),
                    "could not look for this device's removal; refusing to publish"
                );
            }
        }
    }

    /// Record that a live probe (`note_device_group_removal_live`) cleanly
    /// observed no stored device-group removal for `label`. If an earlier
    /// transient lookup error left this account's publish stop unresolved,
    /// settle it now so existing publishers recover (mdk#3801).
    pub(crate) fn note_no_stored_device_group_removal(&self, account_id_hex: &str, label: &str) {
        let entry = self
            .inner
            .unlinked_publish_stops
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account_id_hex)
            .cloned();
        let Some(entry) = entry else {
            return;
        };
        if !entry.pending_recheck.load(Ordering::Acquire) {
            return;
        }
        let mut state = entry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.checked {
            entry.pending_recheck.store(false, Ordering::Release);
            return;
        }
        let Ok(account) = self.account_home().account(label) else {
            return;
        };
        if account.account_id_hex != account_id_hex {
            return;
        }
        if account.unlinked {
            state.explicit_stop = true;
            state.checked = true;
            entry.pending_recheck.store(false, Ordering::Release);
            entry.stop.store(true, Ordering::Release);
        } else {
            state.checked = true;
            entry.pending_recheck.store(false, Ordering::Release);
            entry.stop.store(state.explicit_stop, Ordering::Release);
        }
    }

    /// Whether this device may no longer publish for the account. For
    /// publishers that do not come from
    /// [`crate::MarmotApp::relay_client_for_account_id`].
    pub(crate) fn account_publishing_stopped(&self, account_id_hex: &str) -> bool {
        self.account_publish_stop(account_id_hex)
            .load(Ordering::Acquire)
    }

    fn account_publish_stop_entry(&self, account_id_hex: &str) -> AccountPublishStop {
        self.inner
            .unlinked_publish_stops
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(account_id_hex.to_owned())
            .or_default()
            .clone()
    }

    /// This account's trusted device group, when its stored copy records
    /// this device's removal.
    pub(crate) fn removed_device_group(
        &self,
        label: &str,
    ) -> Result<Option<cgka_traits::GroupId>, crate::AppError> {
        use cgka_traits::storage::{GroupStorage as _, StorageError};
        // An account with no database yet holds no device group, so the look
        // answers without opening one, which would create it (and, for an
        // external signer, its database secret). Creating it early no longer
        // misleads the KeyPackage cutover (mdk#3486). A path it cannot tell is
        // absent fails the look, so publishing stays refused.
        if !self.account_storage_path(label).try_exists()? {
            return Ok(None);
        }
        let storage = self.account_storage(label)?;
        let Some(record) = storage
            .app_storage()
            .device_groups()?
            .into_iter()
            .find(|record| record.trust.is_trusted())
        else {
            return Ok(None);
        };
        let group_id = cgka_traits::GroupId::new(hex::decode(record.group_id_hex)?);
        match storage.get_group(&group_id) {
            Ok(group) if group.removed => Ok(Some(group_id)),
            Ok(_) | Err(StorageError::NotFound) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Refuse every publish of this account on this device from now on: its
    /// device group unlinked this device (mdk#2628 D67).
    pub(crate) fn stop_unlinked_account_publishing(&self, account_id_hex: &str) {
        let entry = self.account_publish_stop_entry(account_id_hex);
        let mut state = entry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.explicit_stop = true;
        state.checked = true;
        entry.pending_recheck.store(false, Ordering::Release);
        entry.stop.store(true, Ordering::Release);
    }

    /// Lift the stop a stored removal set: a client found that the removal
    /// undid a failed link (D40), which stops nothing.
    pub(crate) fn lift_failed_link_publish_stop(&self, account_id_hex: &str) {
        let entry = self.account_publish_stop_entry(account_id_hex);
        let mut state = entry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.explicit_stop = false;
        state.checked = true;
        entry.pending_recheck.store(false, Ordering::Release);
        entry.stop.store(false, Ordering::Release);
    }

    /// Forget a removed account's publish stop. Publishers already handed
    /// out keep it and stop rechecking against later re-imports.
    pub(crate) fn forget_unlinked_publish_stop(&self, account_id_hex: &str) {
        if let Some(entry) = self
            .inner
            .unlinked_publish_stops
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(account_id_hex)
        {
            let mut state = entry
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.checked = true;
            entry.pending_recheck.store(false, Ordering::Release);
        }
    }

    /// A publish gate callback enforcing the same unlinked refusal (including
    /// transient lookup recovery and `SIGN_OUT_STEP` permits) on the account
    /// adapter's anonymous SDK publish pools (mdk#2628 D67).
    pub(crate) fn account_publish_gate(
        &self,
        account_id_hex: &str,
    ) -> Arc<dyn Fn() -> Result<(), TransportAdapterError> + Send + Sync> {
        let entry = self.account_publish_stop_entry_resolved(account_id_hex);
        let check = PublishStopCheck::for_account(self.clone(), account_id_hex.to_owned(), entry);
        Arc::new(move || {
            if check.stopped() {
                Err(unlinked_refusal())
            } else {
                Ok(())
            }
        })
    }

    /// How many times this process has looked for the account's stored
    /// removal.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) fn stored_device_group_checks(&self, account_id_hex: &str) -> usize {
        self.account_publish_stop_entry(account_id_hex)
            .checks
            .load(Ordering::Relaxed)
    }
}

tokio::task_local! {
    /// The publish stop the sign-out step being polled may pass (mdk#2628
    /// D67). It is set only while that step's own future is polled, so no
    /// task it spawns and no future polled beside it passes.
    static SIGN_OUT_STEP: Arc<AtomicBool>;
}

/// Run `step`, one step of a sign-out that its device group's removal of
/// this device interrupted, so that its own publishes pass `stop` while the
/// account's other publishers stay refused.
pub(crate) async fn publish_as_sign_out_step<F: std::future::Future>(
    stop: Arc<AtomicBool>,
    step: F,
) -> F::Output {
    SIGN_OUT_STEP.scope(stop, step).await
}

struct PublishStopRecheck {
    app: crate::MarmotApp,
    account_id_hex: String,
    entry: AccountPublishStop,
}

struct PublishStopCheck {
    unlinked: Arc<AtomicBool>,
    recheck: Option<PublishStopRecheck>,
}

impl PublishStopCheck {
    fn for_account(
        app: crate::MarmotApp,
        account_id_hex: String,
        entry: AccountPublishStop,
    ) -> Self {
        let unlinked = entry.stop.clone();
        Self {
            unlinked,
            recheck: Some(PublishStopRecheck {
                app,
                account_id_hex,
                entry,
            }),
        }
    }

    /// Whether this publish is refused: the stop is set and no sign-out
    /// step that may pass it is being polled. Read once per publish: a
    /// failed link's undo lifts the stop (D40), so a batch is refused whole
    /// or not at all. If an earlier transient lookup error left resolution
    /// pending, retry it once here so existing publishers recover when
    /// storage becomes healthy (mdk#3801).
    fn stopped(&self) -> bool {
        if let Some(recheck) = &self.recheck
            && recheck.entry.pending_recheck.load(Ordering::Acquire)
        {
            recheck
                .app
                .resolve_publish_stop_entry(&recheck.account_id_hex, &recheck.entry);
        }
        self.unlinked.load(Ordering::Acquire)
            && !SIGN_OUT_STEP
                .try_with(|stop| Arc::ptr_eq(stop, &self.unlinked))
                .unwrap_or(false)
    }
}

/// An account publisher that refuses to publish once `unlinked` is set.
pub(crate) struct UnlinkedPublishGate {
    inner: Arc<dyn NostrRelayClient>,
    check: PublishStopCheck,
}

impl UnlinkedPublishGate {
    #[cfg(test)]
    pub(crate) fn new(inner: Arc<dyn NostrRelayClient>, unlinked: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            check: PublishStopCheck {
                unlinked,
                recheck: None,
            },
        }
    }

    pub(crate) fn for_account(
        inner: Arc<dyn NostrRelayClient>,
        app: crate::MarmotApp,
        account_id_hex: String,
        entry: AccountPublishStop,
    ) -> Self {
        Self {
            inner,
            check: PublishStopCheck::for_account(app, account_id_hex, entry),
        }
    }
}

#[async_trait]
impl NostrRelayClient for UnlinkedPublishGate {
    /// A connect sends nothing, so the gate leaves it alone.
    async fn connect_for_publish(
        &self,
        endpoint: &TransportEndpoint,
    ) -> Result<(), TransportEndpointFailure> {
        self.inner.connect_for_publish(endpoint).await
    }

    fn relay_connection(
        &self,
        account: &MemberId,
        endpoint: &TransportEndpoint,
    ) -> Option<RelayConnection> {
        self.inner.relay_connection(account, endpoint)
    }

    async fn reply_sent_nothing(
        &self,
        account: Option<&MemberId>,
        endpoint: &TransportEndpoint,
        subscription_id: &str,
    ) -> bool {
        self.inner
            .reply_sent_nothing(account, endpoint, subscription_id)
            .await
    }

    fn notification_loss(
        &self,
    ) -> Result<
        tokio::sync::watch::Receiver<Option<NostrNotificationLoss>>,
        NostrNotificationLossError,
    > {
        self.inner.notification_loss()
    }

    async fn notification_loss_for_account(
        &self,
        account_id: &MemberId,
    ) -> Result<
        tokio::sync::watch::Receiver<Option<NostrNotificationLoss>>,
        NostrNotificationLossError,
    > {
        self.inner.notification_loss_for_account(account_id).await
    }

    async fn subscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        self.inner.subscribe(subscription).await
    }

    async fn subscribe_reporting(
        &self,
        subscription: NostrSubscription,
    ) -> Result<NostrSubscribeReport, TransportAdapterError> {
        self.inner.subscribe_reporting(subscription).await
    }

    async fn unsubscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        self.inner.unsubscribe(subscription).await
    }

    async fn unsubscribe_account(
        &self,
        account_id: &MemberId,
        replacements: &[NostrSubscription],
    ) -> Result<(), TransportAdapterError> {
        self.inner
            .unsubscribe_account(account_id, replacements)
            .await
    }

    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        if self.check.stopped() {
            return Err(unlinked_refusal());
        }
        self.inner
            .publish_event(endpoints, event, required_acks)
            .await
    }

    async fn publish_event_for_account(
        &self,
        account_id: &MemberId,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        if self.check.stopped() {
            return Err(unlinked_refusal());
        }
        self.inner
            .publish_event_for_account(account_id, endpoints, event, required_acks)
            .await
    }

    async fn publish_events_for_account(
        &self,
        account_id: &MemberId,
        requests: &[NostrEventPublishRequest],
    ) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
        if self.check.stopped() {
            return refuse_all(requests);
        }
        self.inner
            .publish_events_for_account(account_id, requests)
            .await
    }

    async fn publish_events_for_account_with_timings(
        &self,
        account_id: &MemberId,
        requests: &[NostrEventPublishRequest],
    ) -> NostrPublishBatch {
        if self.check.stopped() {
            return refused_batch(requests);
        }
        self.inner
            .publish_events_for_account_with_timings(account_id, requests)
            .await
    }

    async fn publish_events(
        &self,
        requests: &[NostrEventPublishRequest],
    ) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
        if self.check.stopped() {
            return refuse_all(requests);
        }
        self.inner.publish_events(requests).await
    }

    async fn publish_events_with_timings(
        &self,
        requests: &[NostrEventPublishRequest],
    ) -> NostrPublishBatch {
        if self.check.stopped() {
            return refused_batch(requests);
        }
        self.inner.publish_events_with_timings(requests).await
    }
}

fn unlinked_refusal() -> TransportAdapterError {
    TransportAdapterError::Publish("this device is unlinked".to_owned())
}

fn refuse_all(
    requests: &[NostrEventPublishRequest],
) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
    requests.iter().map(|_| Err(unlinked_refusal())).collect()
}

fn refused_batch(requests: &[NostrEventPublishRequest]) -> NostrPublishBatch {
    NostrPublishBatch {
        request_durations: vec![std::time::Duration::ZERO; requests.len()],
        outcomes: refuse_all(requests),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::ScriptedPushRelayClient;

    /// A batch is refused whole or published whole, though a failed link's
    /// undo lifts the stop while the batch is decided (D40).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_batch_is_refused_whole_while_the_stop_lifts() {
        let unlinked = Arc::new(AtomicBool::new(true));
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let gate = UnlinkedPublishGate::new(relay.clone(), unlinked.clone());
        let endpoint = TransportEndpoint("wss://relay.example".into());
        let requests: Vec<_> = (0..64)
            .map(|i| NostrEventPublishRequest {
                endpoints: vec![endpoint.clone()],
                event: sample_event(i.to_string()),
                required_acks: 1,
            })
            .collect();
        let accepted = NostrPublishOutcome::accepted([endpoint]);
        let check = |outcomes: &[Result<NostrPublishOutcome, TransportAdapterError>]| {
            assert_eq!(outcomes.len(), requests.len());
            let stopped = outcomes[0].is_err();
            for outcome in outcomes {
                if stopped {
                    assert!(
                        matches!(outcome, Err(TransportAdapterError::Publish(reason)) if reason == "this device is unlinked")
                    );
                } else {
                    assert_eq!(outcome.as_ref().unwrap(), &accepted);
                }
            }
            stopped
        };
        let ids = requests
            .iter()
            .map(|request| request.event.id.clone())
            .collect::<Vec<_>>();
        // Stop again after the first delivery. The rest of an admitted batch must still go out.
        *relay.on_published.lock().unwrap() = Some(Box::new({
            let unlinked = unlinked.clone();
            move |_| unlinked.store(true, Ordering::Release)
        }));
        for timed in [false, true] {
            for stopped in [true, false] {
                unlinked.store(stopped, Ordering::Release);
                let outcomes = if timed {
                    let batch = gate.publish_events_with_timings(&requests).await;
                    assert_eq!(batch.request_durations.len(), requests.len());
                    batch.outcomes
                } else {
                    gate.publish_events(&requests).await
                };
                assert_eq!(check(&outcomes), stopped);
                let attempts = relay.attempted_event_ids();
                let prior = if timed { requests.len() } else { 0 };
                assert_eq!(
                    &attempts[prior..],
                    if stopped { &[][..] } else { ids.as_slice() }
                );
            }
        }
        *relay.on_published.lock().unwrap() = None;
        let done = Arc::new(AtomicBool::new(false));
        let toggler = std::thread::spawn({
            let (unlinked, done) = (unlinked.clone(), done.clone());
            move || {
                while !done.load(Ordering::Relaxed) {
                    unlinked.fetch_xor(true, Ordering::AcqRel);
                }
            }
        });
        for _ in 0..2_000 {
            check(&gate.publish_events(&requests).await);
            check(&gate.publish_events_with_timings(&requests).await.outcomes);
        }
        done.store(true, Ordering::Relaxed);
        toggler.join().unwrap();
    }

    fn sample_event(content: String) -> NostrTransportEvent {
        NostrTransportEvent::new_unsigned(
            "00".repeat(32),
            1,
            Vec::new(),
            content,
            &cgka_traits::SystemWallClock,
        )
    }

    #[cfg(unix)]
    fn publisher_fixture(
        dir: &tempfile::TempDir,
        relay: &Arc<ScriptedPushRelayClient>,
    ) -> (
        crate::MarmotApp,
        marmot_account::AccountSummary,
        marmot_account::AccountSummary,
        NostrTransportEvent,
        Vec<TransportEndpoint>,
    ) {
        let app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(true)
                .with_device_groups(true),
        )
        .with_test_relay_client(relay.clone());
        let alice = app.account_home().create_account("alice").unwrap();
        let bob = app.account_home().create_account("bob").unwrap();
        let sample_event = sample_event(String::new());
        let endpoints = vec![TransportEndpoint("wss://relay.example".to_owned())];
        (app, alice, bob, sample_event, endpoints)
    }

    /// A handle handed out during a transient storage/filesystem lookup failure
    /// must share `entry.stop` so publishing recovers once the error clears or
    /// `lift_failed_link_publish_stop` runs, and subsequent lookups reuse the
    /// cached per-account entry without rescanning `account.json` from disk.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn publish_gate_recovers_after_transient_error_and_caches_resolved_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (app, alice, bob, sample_event, endpoints) = publisher_fixture(&dir, &relay);

        // 1. Transient failure on alice: symlink loop makes DB existence check fail.
        let alice_db = app.account_storage_path(&alice.label);
        std::os::unix::fs::symlink(&alice_db, &alice_db).unwrap();
        let alice_stop = app.account_publish_stop(&alice.account_id_hex);
        let alice_gate = UnlinkedPublishGate::new(relay.clone(), alice_stop.clone());
        let err = alice_gate
            .publish_event(&endpoints, &sample_event, 1)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("unlinked"),
            "transient error must fail closed: {err}"
        );

        // Once the transient error clears, rechecking updates the shared stop so
        // the ALREADY-HANDED-OUT gate recovers without being permanently bricked.
        std::fs::remove_file(&alice_db).unwrap();
        assert!(
            !app.account_publishing_stopped(&alice.account_id_hex),
            "recheck after transient error clears must succeed"
        );
        assert!(
            Arc::ptr_eq(
                &alice_stop,
                &app.account_publish_stop(&alice.account_id_hex)
            ),
            "transient failure must return the shared entry.stop"
        );
        alice_gate
            .publish_event(&endpoints, &sample_event, 1)
            .await
            .expect("existing gate handle must recover once transient error clears");

        // 2. Cached resolution avoids rescanning `account.json` or re-checking
        // storage (works even when tests run as root).
        let checks_before = app
            .account_publish_stop_entry(&alice.account_id_hex)
            .checks
            .load(Ordering::Relaxed);
        let account_json = app.account_dir(&alice.label).join("account.json");
        let original_mode = std::fs::metadata(&account_json).unwrap().permissions();
        std::fs::set_permissions(&account_json, std::fs::Permissions::from_mode(0o000)).unwrap();
        let cached_stopped = app.account_publishing_stopped(&alice.account_id_hex);
        std::fs::set_permissions(&account_json, original_mode).unwrap();
        assert!(
            !cached_stopped,
            "resolved publish stop must be served from cache without rereading account.json"
        );
        assert_eq!(
            app.account_publish_stop_entry(&alice.account_id_hex)
                .checks
                .load(Ordering::Relaxed),
            checks_before,
            "resolved publish stop must not re-run stored removal checks"
        );

        // 3. `lift_failed_link_publish_stop` also unblocks a handle handed out during a transient error.
        let bob_db = app.account_storage_path(&bob.label);
        std::os::unix::fs::symlink(&bob_db, &bob_db).unwrap();
        let bob_stop = app.account_publish_stop(&bob.account_id_hex);
        let bob_gate = UnlinkedPublishGate::new(relay.clone(), bob_stop);
        assert!(
            bob_gate
                .publish_event(&endpoints, &sample_event, 1)
                .await
                .is_err()
        );
        app.lift_failed_link_publish_stop(&bob.account_id_hex);
        bob_gate
            .publish_event(&endpoints, &sample_event, 1)
            .await
            .expect("lift_failed_link_publish_stop must unblock an existing handle");
        std::fs::remove_file(&bob_db).unwrap();
    }

    /// Retrying a publish on the SAME `UnlinkedPublishGate` adapter handed out
    /// during a transient lookup error must recover once storage is healthy
    /// without requiring a separate explicit lookup, and a clean
    /// `note_device_group_removal_live` probe must likewise clear a pending
    /// transient stop (mdk#3801).
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_publisher_recovers_on_retry_and_clean_removal_probe_after_transient_error() {
        let dir = tempfile::tempdir().unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (app, alice, bob, sample_event, endpoints) = publisher_fixture(&dir, &relay);

        // 1. Same publisher adapter retries after transient lookup failure.
        let alice_db = app.account_storage_path(&alice.label);
        std::os::unix::fs::symlink(&alice_db, &alice_db).unwrap();
        let signer = app
            .account_signer_for_summary(&alice)
            .unwrap()
            .as_nostr_signer();
        let publisher = app.relay_client_for_account_id(&alice.account_id_hex, signer);
        let err = publisher
            .publish_event(&endpoints, &sample_event, 1)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("unlinked"),
            "transient lookup failure must fail closed: {err}"
        );
        // Clear the transient error and retry directly on the SAME publisher
        // without calling `account_publish_stop` / `account_publishing_stopped`.
        std::fs::remove_file(&alice_db).unwrap();
        publisher
            .publish_event(&endpoints, &sample_event, 1)
            .await
            .expect("retrying on the same publisher must recover once storage is healthy");

        // 2. Clean `note_device_group_removal_live` clears a pending transient stop
        // without opening a fresh client or calling `account_publish_stop`.
        let mut bob_client = app.client(&bob.label).await.unwrap();
        app.forget_unlinked_publish_stop(&bob.account_id_hex);
        let bob_db = app.account_storage_path(&bob.label);
        let bob_db_backup = bob_db.with_extension("sqlite.bak");
        std::fs::rename(&bob_db, &bob_db_backup).unwrap();
        std::os::unix::fs::symlink(&bob_db, &bob_db).unwrap();
        let bob_stop = app.account_publish_stop(&bob.account_id_hex);
        assert!(
            bob_stop.load(Ordering::Acquire),
            "transient failure must arm the stop bit"
        );
        std::fs::remove_file(&bob_db).unwrap();
        std::fs::rename(&bob_db_backup, &bob_db).unwrap();
        bob_client
            .drive_device_pairing_at(crate::unix_now_seconds())
            .await;
        assert!(
            !bob_stop.load(Ordering::Acquire),
            "clean device-removal probe must clear the pending transient stop bit"
        );
    }
}

#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use super::*;
use crate::runtime::{
    OnboardingAction, OnboardingIssue, OnboardingOptions, OnboardingSnapshot, OnboardingStatus,
    OnboardingStep, OnboardingStepState,
};
use ::nostr::prelude::{Event, Filter, PublicKey, ToBech32, nip44};
use ::nostr_sdk::prelude::{Client, ClientNotification};
use cgka_traits::TransportAdapterError;
use futures::StreamExt;
use marmot_account::{AccountHomeResult, AccountSecretStore, LocalFileSecretStore};
use parking_lot::Mutex as FixtureMutex;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use transport_nostr::{DirectoryFetchRequest, DirectoryRelayEventRecord, DirectoryRelayFetcher};

const DEFAULT_RELAY: &str = "wss://default.example";
const DISCOVERY_RELAY: &str = "wss://index.example";

fn step_state(snapshot: &OnboardingSnapshot, step: OnboardingStep) -> &OnboardingStepState {
    snapshot
        .steps
        .iter()
        .find(|state| state.step == step)
        .unwrap_or_else(|| panic!("missing onboarding step {step:?}"))
}

fn onboarding_options() -> OnboardingOptions {
    OnboardingOptions {
        default_relays: vec![DEFAULT_RELAY.into()],
        discovery_relays: vec![DISCOVERY_RELAY.into()],
        inbox_relays: Vec::new(),
        create_missing_inbox_list: false,
        pass_device_notice_when_none_found: false,
    }
}

#[derive(Default)]
struct OnboardingMockRelay {
    events: FixtureMutex<Vec<NostrTransportEvent>>,
    published: FixtureMutex<Vec<NostrTransportEvent>>,
    messages: Arc<transport_nostr::test_support::ScriptedRelayMessages>,
}

#[async_trait]
impl DirectoryRelayFetcher for OnboardingMockRelay {
    async fn fetch_directory_events(
        &self,
        request: DirectoryFetchRequest,
    ) -> Result<Vec<DirectoryRelayEventRecord>, String> {
        let events = self.events.lock().clone();
        Ok(events
            .into_iter()
            .filter(|event| {
                request
                    .queries
                    .iter()
                    .any(|query| query.kind == event.kind && query.authors.contains(&event.pubkey))
            })
            .map(|event| DirectoryRelayEventRecord {
                endpoints: request.endpoints.clone(),
                event,
            })
            .collect())
    }

    async fn inspect_directory_events(
        &self,
        request: DirectoryFetchRequest,
        _signer: Option<Arc<dyn transport_nostr_peeler::MarmotNostrSigner>>,
    ) -> Result<Vec<DirectoryRelayEventRecord>, transport_nostr::DirectoryInspectionError> {
        self.fetch_directory_events(request)
            .await
            .map_err(|_| transport_nostr::DirectoryInspectionError::TimedOut)
    }
}

#[async_trait]
impl NostrRelayClient for OnboardingMockRelay {
    fn relay_notification_source(
        &self,
    ) -> Option<Arc<dyn transport_nostr_adapter::NostrRelayNotificationSource>> {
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

    async fn subscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        let id = subscription.subscription_id();
        for endpoint in subscription.endpoints() {
            self.messages.eose(endpoint, &id);
        }
        Ok(())
    }

    async fn unsubscribe(
        &self,
        _subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn unsubscribe_account(
        &self,
        _account_id: &MemberId,
        _replacements: &[NostrSubscription],
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        _required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        self.events.lock().push(event.clone());
        self.published.lock().push(event.clone());
        Ok(NostrPublishOutcome::accepted(endpoints.to_vec()))
    }
}

struct BunkerPeer {
    relay: nostr_relay_builder::LocalRelay,
    client: Client,
    task: Option<tokio::task::JoinHandle<()>>,
    url: String,
    user: Keys,
    remote: Keys,
    reject_kinds: Arc<std::sync::Mutex<HashSet<u64>>>,
    auth_challenge_kind: Arc<std::sync::Mutex<Option<u64>>>,
    auth_seen: Arc<tokio::sync::Notify>,
    auth_release: Arc<tokio::sync::Notify>,
}

impl BunkerPeer {
    async fn new_for_user(user: Keys) -> Self {
        let relay = nostr_relay_builder::LocalRelay::new(
            nostr_relay_builder::RelayBuilder::default().rate_limit(
                nostr_relay_builder::builder::RateLimit {
                    notes_per_minute: 10_000,
                    ..Default::default()
                },
            ),
        );
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();
        let client = transport_nostr_adapter::network_proxy::nostr_builder(Ok(None)).build();
        let mut notifications = client.notifications();
        client.add_relay(url.as_str()).await.unwrap();
        client.connect().and_wait(Duration::from_secs(5)).await;
        let remote = Keys::generate();
        client
            .subscribe(
                Filter::new()
                    .kind(Kind::NostrConnect)
                    .pubkey(remote.public_key()),
            )
            .await
            .unwrap();
        let reject_kinds = Arc::new(std::sync::Mutex::new(HashSet::<u64>::new()));
        let auth_challenge_kind = Arc::new(std::sync::Mutex::new(None::<u64>));
        let auth_seen = Arc::new(tokio::sync::Notify::new());
        let auth_release = Arc::new(tokio::sync::Notify::new());
        let task = {
            let client = client.clone();
            let remote = remote.clone();
            let user = user.clone();
            let url = url.clone();
            let reject_kinds = reject_kinds.clone();
            let auth_challenge_kind = auth_challenge_kind.clone();
            let auth_seen = auth_seen.clone();
            let auth_release = auth_release.clone();
            tokio::spawn(async move {
                let mut seen = HashSet::new();
                while let Some(notification) = notifications.next().await {
                    let ClientNotification::Event { event, .. } = notification else {
                        continue;
                    };
                    if !seen.insert(event.id) {
                        continue;
                    }
                    let Ok(plaintext) =
                        nip44::decrypt(remote.secret_key(), &event.pubkey, &event.content)
                    else {
                        continue;
                    };
                    let Ok(request) = serde_json::from_str::<serde_json::Value>(&plaintext) else {
                        continue;
                    };
                    let Some(method) = request["method"].as_str() else {
                        continue;
                    };
                    let client = client.clone();
                    let remote = remote.clone();
                    let user = user.clone();
                    let url = url.clone();
                    let reject_kinds = reject_kinds.clone();
                    let auth_challenge_kind = auth_challenge_kind.clone();
                    let auth_seen = auth_seen.clone();
                    let auth_release = auth_release.clone();
                    let method = method.to_owned();
                    tokio::spawn(async move {
                        let send_reply = |payload: serde_json::Value| {
                            let client = client.clone();
                            let remote = remote.clone();
                            let recipient = event.pubkey;
                            async move {
                                let content = nip44::encrypt(
                                    remote.secret_key(),
                                    &recipient,
                                    payload.to_string(),
                                    nip44::Version::V2,
                                )
                                .unwrap();
                                let reply = EventBuilder::new(Kind::NostrConnect, content)
                                    .tag(Tag::public_key(recipient))
                                    .finalize(&remote)
                                    .unwrap();
                                let _ = client.send_event(&reply).await;
                            }
                        };
                        let id = request["id"].clone();
                        let params = request["params"].as_array().cloned().unwrap_or_default();
                        match method.as_str() {
                            "connect" | "logout" => {
                                send_reply(serde_json::json!({"id": id, "result": "ack"})).await;
                            }
                            "ping" => {
                                send_reply(serde_json::json!({"id": id, "result": "pong"})).await;
                            }
                            "get_public_key" => {
                                send_reply(serde_json::json!({
                                    "id": id,
                                    "result": user.public_key().to_hex(),
                                }))
                                .await;
                            }
                            "switch_relays" => {
                                send_reply(serde_json::json!({
                                    "id": id,
                                    "result": serde_json::json!([url]).to_string(),
                                }))
                                .await;
                            }
                            "sign_event" => {
                                let unsigned: serde_json::Value =
                                    serde_json::from_str(params[0].as_str().unwrap()).unwrap();
                                let kind_num = unsigned["kind"].as_u64().unwrap();
                                if reject_kinds.lock().unwrap().contains(&kind_num) {
                                    send_reply(serde_json::json!({
                                        "id": id,
                                        "error": "user rejected request",
                                    }))
                                    .await;
                                    return;
                                }
                                let challenge = {
                                    let mut slot = auth_challenge_kind.lock().unwrap();
                                    if *slot == Some(kind_num) {
                                        *slot = None;
                                        true
                                    } else {
                                        false
                                    }
                                };
                                if challenge {
                                    send_reply(serde_json::json!({
                                        "id": id,
                                        "result": "auth_url",
                                        "error": "https://signer.example/approve",
                                    }))
                                    .await;
                                    auth_seen.notify_one();
                                    auth_release.notified().await;
                                }
                                let signed = EventBuilder::new(
                                    serde_json::from_value::<Kind>(unsigned["kind"].clone())
                                        .unwrap(),
                                    unsigned["content"].as_str().unwrap(),
                                )
                                .tags(
                                    serde_json::from_value::<::nostr::prelude::Tags>(
                                        unsigned["tags"].clone(),
                                    )
                                    .unwrap(),
                                )
                                .custom_created_at(
                                    serde_json::from_value::<::nostr::prelude::Timestamp>(
                                        unsigned["created_at"].clone(),
                                    )
                                    .unwrap(),
                                )
                                .finalize(&user)
                                .unwrap();
                                send_reply(serde_json::json!({
                                    "id": id,
                                    "result": signed.as_json(),
                                }))
                                .await;
                            }
                            "nip44_encrypt" => {
                                let ct = nip44::encrypt(
                                    user.secret_key(),
                                    &PublicKey::from_hex(params[0].as_str().unwrap()).unwrap(),
                                    params[1].as_str().unwrap(),
                                    nip44::Version::V2,
                                )
                                .unwrap();
                                send_reply(serde_json::json!({"id": id, "result": ct})).await;
                            }
                            "nip44_decrypt" => {
                                let pt = nip44::decrypt(
                                    user.secret_key(),
                                    &PublicKey::from_hex(params[0].as_str().unwrap()).unwrap(),
                                    params[1].as_str().unwrap(),
                                )
                                .unwrap();
                                send_reply(serde_json::json!({"id": id, "result": pt})).await;
                            }
                            other => panic!("unexpected NIP-46 method: {other}"),
                        }
                    });
                }
            })
        };
        Self {
            relay,
            client,
            task: Some(task),
            url,
            user,
            remote,
            reject_kinds,
            auth_challenge_kind,
            auth_seen,
            auth_release,
        }
    }

    async fn new() -> Self {
        Self::new_for_user(Keys::generate()).await
    }

    fn session(&self, app: &MarmotApp) -> Nip46Session {
        let mut uri = url::Url::parse(&format!("bunker://{}", self.remote.public_key())).unwrap();
        uri.query_pairs_mut()
            .append_pair("relay", &self.url)
            .append_pair("secret", "onboarding-fixture");
        let session =
            Nip46Session::new(app, &serde_json::json!({"uri": uri.as_str()}).to_string()).unwrap();
        let grants = session.review_permissions();
        session
            .approve_permissions(grants.version, grants.grants)
            .unwrap();
        session
    }

    async fn ready_session(&self, app: &MarmotApp) -> Nip46Session {
        let session = self.session(app);
        let pubkey = session.connect_async().await.unwrap();
        assert_eq!(pubkey, self.user.public_key().to_hex());
        assert_eq!(session.status().state, crate::Nip46State::Ready);
        session
    }

    async fn close(mut self) {
        self.auth_release.notify_waiters();
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        self.client.disconnect().await;
        self.relay.shutdown();
    }
}

impl Drop for BunkerPeer {
    fn drop(&mut self) {
        self.auth_release.notify_waiters();
        if let Some(task) = &self.task {
            task.abort();
        }
        self.relay.shutdown();
    }
}

fn open_onboarding_app(
    root: &std::path::Path,
    home: AccountHome,
    relay: Arc<OnboardingMockRelay>,
) -> MarmotApp {
    let config = MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_open_ranking_provider(None, Vec::new());
    let mut app = MarmotApp::with_relays_and_account_home_and_config(
        root,
        vec![DEFAULT_RELAY.into()],
        home,
        config,
    )
    .with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        Some(Duration::from_secs(120)),
        relay.clone(),
        relay,
        false,
    );
    app
}

struct WriteFaultSecretStore {
    inner: LocalFileSecretStore,
    fail_nip46_writes: AtomicBool,
}

impl AccountSecretStore for WriteFaultSecretStore {
    fn write_secret(&self, account: &AccountSummary, keys: &Keys) -> AccountHomeResult<()> {
        if self.fail_nip46_writes.load(Ordering::SeqCst)
            && account.label.starts_with(".nip46-client/")
        {
            return Err(AccountHomeError::SecretStore("injected write fault".into()));
        }
        self.inner.write_secret(account, keys)
    }

    fn load_secret(&self, account: &AccountSummary) -> AccountHomeResult<Keys> {
        self.inner.load_secret(account)
    }

    fn remove_secret(&self, account: &AccountSummary) -> AccountHomeResult<()> {
        self.inner.remove_secret(account)
    }

    fn has_secret_for_label(&self, label: &str) -> AccountHomeResult<bool> {
        self.inner.has_secret_for_label(label)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip46_onboarding_full_flow_to_ready() {
    let peer = BunkerPeer::new().await;
    let id = peer.user.public_key().to_hex();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(OnboardingMockRelay::default());
    let app = open_onboarding_app(dir.path(), home.clone(), relay.clone());
    let runtime = app.runtime();

    let session = peer.ready_session(&app).await;
    let begun = runtime
        .begin_nip46_onboarding(session, onboarding_options())
        .await
        .unwrap();
    assert_eq!(begun.account_id_hex, id);
    assert!(!begun.ready);
    assert!(relay.published.lock().is_empty());

    // Account is persisted, signed in, and has its NIP-46 session, but stays
    // gated out of normal worker startup until onboarding completes.
    let managed = runtime.accounts().managed_accounts().unwrap();
    assert!(managed.iter().any(|entry| {
        entry.account_id_hex == id && entry.external_signing && !entry.signed_out && !entry.running
    }));
    assert!(home.load_nip46_session(&id).unwrap().is_some());
    assert!(runtime.nip46_resume(&id).await.is_ok());

    let setup = runtime.account_setup();
    let s = setup.run_onboarding(&id).await.unwrap();
    assert_eq!(
        step_state(&s, OnboardingStep::Profile).status,
        OnboardingStatus::NeedsInput
    );

    // Optional profile publish signed by the NIP-46 remote signer.
    let proposed_profile = setup
        .propose_onboarding_profile(
            &id,
            crate::UserProfileMetadata {
                name: Some("alice".into()),
                display_name: Some("Alice".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let s = setup
        .approve_onboarding_repair(&id, proposed_profile.revision)
        .await
        .unwrap();
    assert_eq!(
        step_state(&s, OnboardingStep::Profile).status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        step_state(&s, OnboardingStep::Follows).status,
        OnboardingStatus::NeedsInput
    );

    // Skip optional Follows -> advances to Relays (NeedsInput).
    let s = setup
        .continue_onboarding_without(&id, OnboardingStep::Follows)
        .await
        .unwrap();
    assert_eq!(
        step_state(&s, OnboardingStep::Relays).status,
        OnboardingStatus::NeedsInput
    );

    // Consent-gated NIP-65 relay repair signed via NIP-46.
    let proposed_relays = setup
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    let s = setup
        .approve_onboarding_repair(&id, proposed_relays.revision)
        .await
        .unwrap();
    assert_eq!(
        step_state(&s, OnboardingStep::Relays).status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        step_state(&s, OnboardingStep::InboxRelays).status,
        OnboardingStatus::NeedsInput
    );

    // Consent-gated kind-10050 inbox relay repair signed via NIP-46.
    let proposed_inbox = setup
        .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
        .await
        .unwrap();
    let s = setup
        .approve_onboarding_repair(&id, proposed_inbox.revision)
        .await
        .unwrap();
    assert_eq!(
        step_state(&s, OnboardingStep::InboxRelays).status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        step_state(&s, OnboardingStep::SingleDevice).status,
        OnboardingStatus::NeedsInput
    );
    assert!(!s.ready);

    // Acknowledge SingleDevice -> publishes KeyPackage via NIP-46 -> ready!
    let ready = setup
        .acknowledge_onboarding_single_device(&id, s.revision)
        .await
        .unwrap();
    assert!(ready.ready);
    assert_eq!(
        step_state(&ready, OnboardingStep::KeyPackage).status,
        OnboardingStatus::Passed
    );
    assert!(home.account_setup_state(&id).unwrap().is_none());

    // Verify all published events (kind 0, 10002, 10050, 30443) verify under user's key.
    let published = relay.published.lock().clone();
    for expected_kind in [0u64, 10002, 10050, 30443] {
        let raw = published
            .iter()
            .find(|event| event.kind == expected_kind)
            .unwrap_or_else(|| panic!("expected kind {expected_kind} event to be published"));
        let signed: Event = serde_json::from_str(&serde_json::to_string(raw).unwrap()).unwrap();
        signed.verify().unwrap();
        assert_eq!(signed.pubkey, peer.user.public_key());
    }

    // Normal managed account worker is now running.
    let managed = runtime.accounts().managed_accounts().unwrap();
    assert!(
        managed
            .iter()
            .any(|entry| entry.account_id_hex == id && entry.running && !entry.signed_out)
    );

    runtime.shutdown_and_close().await.unwrap();
    peer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip46_onboarding_restart_mid_flow_restores_session_and_completes() {
    let peer = BunkerPeer::new().await;
    let id = peer.user.public_key().to_hex();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(OnboardingMockRelay::default());

    let repair_revision = {
        let app = open_onboarding_app(dir.path(), home.clone(), relay.clone());
        let runtime = app.runtime();
        let session = peer.ready_session(&app).await;
        runtime
            .begin_nip46_onboarding(session, onboarding_options())
            .await
            .unwrap();
        let setup = runtime.account_setup();
        setup.run_onboarding(&id).await.unwrap();
        setup
            .continue_onboarding_without(&id, OnboardingStep::Profile)
            .await
            .unwrap();
        let s = setup
            .continue_onboarding_without(&id, OnboardingStep::Follows)
            .await
            .unwrap();
        assert_eq!(
            step_state(&s, OnboardingStep::Relays).status,
            OnboardingStatus::NeedsInput
        );
        let proposed = setup
            .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
            .await
            .unwrap();
        runtime.shutdown_and_close().await.unwrap();
        proposed.revision
    };

    // Cold restart on the same directory.
    let app = open_onboarding_app(dir.path(), home.clone(), relay.clone());
    let runtime = app.runtime();
    runtime.start().await.unwrap();

    // Session is restored & pinned, account stays gated out of normal worker startup.
    assert!(app.has_external_signer(&id));
    let managed = runtime.accounts().managed_accounts().unwrap();
    assert!(managed.iter().any(|entry| {
        entry.account_id_hex == id && entry.external_signing && !entry.signed_out && !entry.running
    }));

    // Trigger an auth_url challenge on kind-10002 repair signing after restart
    // BEFORE calling nip46_resume. The host calls nip46_resume only after the
    // signer emits its challenge while approve_onboarding_repair holds the
    // foreground onboarding transaction; resume must return the restored
    // session without blocking behind the signing request so authorization can
    // complete well before the signing timeout.
    *peer.auth_challenge_kind.lock().unwrap() = Some(10002);
    let approve_runtime = runtime.clone();
    let approve_id = id.clone();
    let approve_task = tokio::spawn(async move {
        approve_runtime
            .account_setup()
            .approve_onboarding_repair(&approve_id, repair_revision)
            .await
    });

    tokio::time::timeout(Duration::from_secs(10), peer.auth_seen.notified())
        .await
        .expect("bunker should receive kind-10002 signing request after restart");
    let resumed = tokio::time::timeout(Duration::from_secs(5), runtime.nip46_resume(&id))
        .await
        .expect("nip46_resume must not block behind the foreground onboarding transaction")
        .unwrap();
    assert_eq!(resumed.public_key().unwrap(), peer.user.public_key());
    tokio::time::timeout(Duration::from_secs(5), async {
        while resumed.status().auth_url.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("resumed session should surface auth_url challenge mid-onboarding");
    let status = resumed.status();
    assert_eq!(status.state, crate::Nip46State::Approval);
    assert_eq!(
        status.auth_url.as_deref(),
        Some("https://signer.example/approve")
    );
    let req_id = status.request_id.expect("request_id present");
    resumed.complete_auth(&req_id).unwrap();
    peer.auth_release.notify_one();

    let after_relays = tokio::time::timeout(Duration::from_secs(10), approve_task)
        .await
        .expect("repair approval should complete promptly after challenge authorization")
        .unwrap()
        .unwrap();
    assert_eq!(
        step_state(&after_relays, OnboardingStep::Relays).status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        step_state(&after_relays, OnboardingStep::InboxRelays).status,
        OnboardingStatus::NeedsInput
    );

    // Finish remaining steps cleanly after cold restart.
    let setup = runtime.account_setup();
    let proposed_inbox = setup
        .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
        .await
        .unwrap();
    let after_inbox = setup
        .approve_onboarding_repair(&id, proposed_inbox.revision)
        .await
        .unwrap();
    let ready = setup
        .acknowledge_onboarding_single_device(&id, after_inbox.revision)
        .await
        .unwrap();
    assert!(ready.ready);

    let managed = runtime.accounts().managed_accounts().unwrap();
    assert!(
        managed
            .iter()
            .any(|entry| entry.account_id_hex == id && entry.running)
    );

    runtime.shutdown_and_close().await.unwrap();
    peer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip46_onboarding_cancel_and_recover_teardown_session_and_allow_reentry() {
    let peer = BunkerPeer::new().await;
    let id = peer.user.public_key().to_hex();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(OnboardingMockRelay::default());

    let app = open_onboarding_app(dir.path(), home.clone(), relay.clone());
    let runtime = app.runtime();

    // 1. Begin -> cancel_onboarding tears down NIP-46 session & credentials.
    let session_1 = peer.ready_session(&app).await;
    runtime
        .begin_nip46_onboarding(session_1.clone(), onboarding_options())
        .await
        .unwrap();
    assert!(runtime.nip46_resume(&id).await.is_ok());

    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(home.account(&id).unwrap().signed_out);
    assert!(home.load_nip46_session(&id).unwrap().is_none());
    assert!(!app.has_external_signer(&id));
    assert_eq!(session_1.status().state, crate::Nip46State::LoggedOut);
    assert!(matches!(
        runtime.nip46_resume(&id).await,
        Err(AppError::Nip46(crate::Nip46Error::Unavailable))
    ));

    // 2. Re-entering with a fresh session works without Busy and clears signed_out.
    let session_2 = peer.ready_session(&app).await;
    let client_key_2 = session_2.client_public_key().unwrap();
    let restarted = runtime
        .begin_nip46_onboarding(session_2, onboarding_options())
        .await
        .unwrap();
    assert!(!restarted.ready);
    assert!(!home.account(&id).unwrap().signed_out);
    assert_eq!(
        runtime
            .nip46_resume(&id)
            .await
            .unwrap()
            .client_public_key()
            .unwrap(),
        client_key_2
    );
    runtime.shutdown_and_close().await.unwrap();

    // 3. Cold restart after re-entry restores session_2 and keeps account gated.
    let app = open_onboarding_app(dir.path(), home.clone(), relay.clone());
    let runtime = app.runtime();
    runtime.start().await.unwrap();
    assert_eq!(
        runtime
            .nip46_resume(&id)
            .await
            .unwrap()
            .client_public_key()
            .unwrap(),
        client_key_2
    );
    assert!(
        runtime
            .accounts()
            .managed_accounts()
            .unwrap()
            .iter()
            .any(|entry| entry.account_id_hex == id && !entry.running && !entry.signed_out)
    );

    // 4. Corrupt checkpoint -> recover_onboarding tears down NIP-46 session & allows fresh begin.
    let path = home.account_dir(&id).join("onboarding.json");
    let mut checkpoint_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    checkpoint_json["version"] = serde_json::json!(999);
    std::fs::write(&path, serde_json::to_vec(&checkpoint_json).unwrap()).unwrap();
    assert!(
        runtime
            .account_setup()
            .onboarding_recovery_required(&id)
            .unwrap()
    );

    let resumed_before_recovery = runtime.nip46_resume(&id).await.unwrap();
    let epoch = runtime
        .account_setup()
        .recover_onboarding(&id, true)
        .await
        .unwrap();
    assert!(home.account(&id).unwrap().signed_out);
    assert!(home.load_nip46_session(&id).unwrap().is_none());
    assert!(!app.has_external_signer(&id));
    assert_eq!(
        resumed_before_recovery.status().state,
        crate::Nip46State::LoggedOut
    );
    assert!(matches!(
        runtime.nip46_resume(&id).await,
        Err(AppError::Nip46(crate::Nip46Error::Unavailable))
    ));

    let session_3 = peer.ready_session(&app).await;
    let recovered_begin = runtime
        .begin_nip46_onboarding(session_3, onboarding_options())
        .await
        .unwrap();
    assert_eq!(
        recovered_begin.recovery_epoch.as_deref(),
        Some(epoch.as_str())
    );
    assert!(!recovered_begin.ready);
    assert!(!home.account(&id).unwrap().signed_out);
    assert!(runtime.nip46_resume(&id).await.is_ok());

    runtime.shutdown_and_close().await.unwrap();
    peer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip46_onboarding_preserves_a_racing_public_login() {
    let peer = BunkerPeer::new().await;
    let id = peer.user.public_key().to_hex();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(WriteFaultSecretStore {
        inner: LocalFileSecretStore::new(dir.path()),
        fail_nip46_writes: AtomicBool::new(false),
    });
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let relay = Arc::new(OnboardingMockRelay::default());
    let app = open_onboarding_app(dir.path(), home.clone(), relay.clone());
    let runtime = app.runtime();

    let ready = peer.ready_session(&app).await;
    store.fail_nip46_writes.store(true, Ordering::SeqCst);
    let writer = home.clone();
    let public_key = id.clone();
    *runtime
        .shared_services()
        .after_external_setup_lookup
        .lock()
        .unwrap() = Some(Box::new(move || {
        writer.add_public_account(&public_key).unwrap();
    }));
    let result = runtime
        .begin_nip46_onboarding(ready, onboarding_options())
        .await;
    let tracked = home.account(&id).expect("public login owns this account");
    assert!(!tracked.external_signing && !tracked.local_signing);
    assert!(home.account_setup_state(&id).unwrap().is_none());
    assert!(home.account_onboarding(&id).unwrap().is_none());
    assert!(!app.has_external_signer(&id));
    assert!(matches!(
        result,
        Err(AppError::AccountHome(AccountHomeError::AccountExists(_)))
    ));
    runtime.shutdown_and_close().await.unwrap();
    peer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip46_onboarding_rejects_invalid_sessions_accounts_and_rolls_back_on_failure() {
    let peer = BunkerPeer::new().await;
    let id = peer.user.public_key().to_hex();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(WriteFaultSecretStore {
        inner: LocalFileSecretStore::new(dir.path()),
        fail_nip46_writes: AtomicBool::new(false),
    });
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let relay = Arc::new(OnboardingMockRelay::default());
    let app = open_onboarding_app(dir.path(), home.clone(), relay.clone());
    let runtime = app.runtime();

    // 1. Fresh unpaired session is rejected without creating an account.
    let unpaired = peer.session(&app);
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(unpaired.clone(), onboarding_options())
            .await,
        Err(AppError::Nip46(crate::Nip46Error::Unavailable))
    ));
    unpaired.cancel();
    assert!(matches!(
        home.account(&id),
        Err(AccountHomeError::UnknownAccount(_))
    ));

    // 2. Disconnected session is rejected without creating an account.
    let disconnected = peer.ready_session(&app).await;
    disconnected.disconnect();
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(disconnected.clone(), onboarding_options())
            .await,
        Err(AppError::Nip46(crate::Nip46Error::Unavailable))
    ));
    disconnected.cancel();
    assert!(matches!(
        home.account(&id),
        Err(AccountHomeError::UnknownAccount(_))
    ));

    // 3. Session from a different app instance is rejected with Mismatch.
    let other_dir = tempfile::tempdir().unwrap();
    let other_app = open_onboarding_app(
        other_dir.path(),
        AccountHome::open(other_dir.path()),
        relay.clone(),
    );
    let foreign_session = peer.ready_session(&other_app).await;
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(foreign_session.clone(), onboarding_options())
            .await,
        Err(AppError::Nip46(crate::Nip46Error::Mismatch))
    ));
    foreign_session.cancel();
    other_app.close_storage().unwrap();
    assert!(matches!(
        home.account(&id),
        Err(AccountHomeError::UnknownAccount(_))
    ));

    // 4. Invalid OnboardingOptions (empty defaults) is rejected before creating an account.
    let ready_session = peer.ready_session(&app).await;
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(ready_session.clone(), OnboardingOptions::default())
            .await,
        Err(AppError::OnboardingActionUnavailable)
    ));
    assert!(matches!(
        home.account(&id),
        Err(AccountHomeError::UnknownAccount(_))
    ));

    // 5. Rollback on new-account binding storage failure leaves no account or signer.
    store.fail_nip46_writes.store(true, Ordering::SeqCst);
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(ready_session.clone(), onboarding_options())
            .await,
        Err(AppError::Nip46(crate::Nip46Error::Storage))
    ));
    assert!(matches!(
        home.account(&id),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    assert!(!app.has_external_signer(&id));
    assert!(
        !store
            .has_secret_for_label(&format!(".nip46-client/{id}"))
            .unwrap()
    );
    store.fail_nip46_writes.store(false, Ordering::SeqCst);

    // 6. Rollback on existing signed-out external account binding failure restores signed_out
    //    and deletes the uncommitted onboarding checkpoint.
    runtime
        .begin_nip46_onboarding(ready_session, onboarding_options())
        .await
        .unwrap();
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(home.account(&id).unwrap().signed_out);
    assert!(
        runtime
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );

    let retry_session = peer.ready_session(&app).await;
    store.fail_nip46_writes.store(true, Ordering::SeqCst);
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(retry_session.clone(), onboarding_options())
            .await,
        Err(AppError::Nip46(crate::Nip46Error::Storage))
    ));
    assert!(home.account(&id).unwrap().signed_out);
    assert!(
        runtime
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(!app.has_external_signer(&id));
    assert!(home.load_nip46_session(&id).unwrap().is_none());

    // After storage recovers, re-entering succeeds cleanly.
    store.fail_nip46_writes.store(false, Ordering::SeqCst);
    runtime
        .begin_nip46_onboarding(retry_session, onboarding_options())
        .await
        .unwrap();
    assert!(!home.account(&id).unwrap().signed_out);
    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();

    // 7. Unlinked account is refused without mutating state.
    home.mark_account_unlinked(&id).unwrap();
    let unlinked_session = peer.ready_session(&app).await;
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(unlinked_session.clone(), onboarding_options())
            .await,
        Err(AppError::AccountHome(AccountHomeError::AccountUnlinked(_)))
    ));
    unlinked_session.cancel();
    assert!(home.account(&id).unwrap().unlinked);
    assert!(home.load_nip46_session(&id).unwrap().is_none());

    // 8. Existing local_signing account (active and signed-out) is refused without mutation.
    let local_keys = Keys::generate();
    let local_id = local_keys.public_key().to_hex();
    let local_peer = BunkerPeer::new_for_user(local_keys.clone()).await;
    home.import_nostr_account_idempotent(&local_keys.secret_key().to_bech32().unwrap())
        .unwrap();
    let local_before = home.account(&local_id).unwrap();
    let local_session = local_peer.ready_session(&app).await;
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(local_session.clone(), onboarding_options())
            .await,
        Err(AppError::OnboardingActionUnavailable)
    ));
    assert_eq!(home.account(&local_id).unwrap(), local_before);
    assert!(home.load_nip46_session(&local_id).unwrap().is_none());

    // Even when signed out, a local_signing account must never be overwritten or gated by NIP-46.
    home.set_account_signed_out(&local_id, true).unwrap();
    assert!(matches!(
        runtime
            .begin_nip46_onboarding(local_session.clone(), onboarding_options())
            .await,
        Err(AppError::OnboardingActionUnavailable)
    ));
    assert!(home.account(&local_id).unwrap().local_signing);
    assert!(home.account(&local_id).unwrap().signed_out);
    assert!(
        runtime
            .account_setup()
            .onboarding_snapshot(&local_id)
            .unwrap()
            .is_none()
    );
    assert!(home.load_nip46_session(&local_id).unwrap().is_none());
    local_session.cancel();

    runtime.shutdown_and_close().await.unwrap();
    local_peer.close().await;
    peer.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip46_onboarding_signer_failures_surface_actions_and_recover() {
    let peer = BunkerPeer::new().await;
    let id = peer.user.public_key().to_hex();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(OnboardingMockRelay::default());
    let app = open_onboarding_app(dir.path(), home.clone(), relay.clone());
    let runtime = app.runtime();

    let session = peer.ready_session(&app).await;
    runtime
        .begin_nip46_onboarding(session.clone(), onboarding_options())
        .await
        .unwrap();
    let setup = runtime.account_setup();
    setup.run_onboarding(&id).await.unwrap();
    setup
        .continue_onboarding_without(&id, OnboardingStep::Profile)
        .await
        .unwrap();
    setup
        .continue_onboarding_without(&id, OnboardingStep::Follows)
        .await
        .unwrap();

    // 1. Remote rejection during relay-list repair (kind 10002) surfaces WaitingForSigner +
    //    SignerRejected + ReconnectSigner/Retry without losing approval.
    let proposed_relays = setup
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    peer.reject_kinds.lock().unwrap().insert(10002);
    let rejected_relays = setup
        .approve_onboarding_repair(&id, proposed_relays.revision)
        .await
        .unwrap();
    let relays_state = step_state(&rejected_relays, OnboardingStep::Relays);
    assert_eq!(relays_state.status, OnboardingStatus::WaitingForSigner);
    assert_eq!(
        relays_state.findings[0].issue,
        OnboardingIssue::SignerRejected
    );
    assert!(
        relays_state
            .actions
            .contains(&OnboardingAction::ReconnectSigner)
    );
    assert!(relays_state.actions.contains(&OnboardingAction::Retry));
    assert!(rejected_relays.proposal.is_some());

    // Clear rejection and retry the approved repair cleanly.
    peer.reject_kinds.lock().unwrap().remove(&10002);
    let retried_relays = setup
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    assert_eq!(
        step_state(&retried_relays, OnboardingStep::Relays).status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        step_state(&retried_relays, OnboardingStep::InboxRelays).status,
        OnboardingStatus::NeedsInput
    );

    // 2. Disconnection during kind-10050 inbox repair surfaces WaitingForSigner +
    //    SignerUnavailable + ReconnectSigner/Retry, and recovers after reconnect.
    let proposed_inbox = setup
        .propose_onboarding_relays(&id, OnboardingStep::InboxRelays, None)
        .await
        .unwrap();
    session.disconnect();
    let disconnected_inbox = setup
        .approve_onboarding_repair(&id, proposed_inbox.revision)
        .await
        .unwrap();
    let inbox_state = step_state(&disconnected_inbox, OnboardingStep::InboxRelays);
    assert_eq!(inbox_state.status, OnboardingStatus::WaitingForSigner);
    assert_eq!(
        inbox_state.findings[0].issue,
        OnboardingIssue::SignerUnavailable
    );
    assert!(
        inbox_state
            .actions
            .contains(&OnboardingAction::ReconnectSigner)
    );
    assert!(inbox_state.actions.contains(&OnboardingAction::Retry));
    assert!(disconnected_inbox.proposal.is_some());

    // Reconnect session and retry inbox repair.
    session.connect_async().await.unwrap();
    let retried_inbox = setup
        .retry_onboarding_step(&id, OnboardingStep::InboxRelays)
        .await
        .unwrap();
    assert_eq!(
        step_state(&retried_inbox, OnboardingStep::InboxRelays).status,
        OnboardingStatus::Passed
    );
    assert_eq!(
        step_state(&retried_inbox, OnboardingStep::SingleDevice).status,
        OnboardingStatus::NeedsInput
    );

    // 3. Rejection during KeyPackage signing (kind 450/490/30443) surfaces WaitingForSigner +
    //    SignerRejected and keeps the account gated out of normal worker startup.
    {
        let mut rejected = peer.reject_kinds.lock().unwrap();
        rejected.insert(450);
        rejected.insert(490);
        rejected.insert(30443);
    }
    let rejected_kp = setup
        .acknowledge_onboarding_single_device(&id, retried_inbox.revision)
        .await
        .unwrap();
    assert!(!rejected_kp.ready);
    let kp_state = step_state(&rejected_kp, OnboardingStep::KeyPackage);
    assert_eq!(kp_state.status, OnboardingStatus::WaitingForSigner);
    assert_eq!(kp_state.findings[0].issue, OnboardingIssue::SignerRejected);
    assert!(
        kp_state
            .actions
            .contains(&OnboardingAction::ReconnectSigner)
    );
    assert!(kp_state.actions.contains(&OnboardingAction::Retry));
    assert!(
        runtime
            .accounts()
            .managed_accounts()
            .unwrap()
            .iter()
            .any(|entry| entry.account_id_hex == id && !entry.running)
    );

    // 4. Disconnection during KeyPackage signing surfaces WaitingForSigner + SignerUnavailable.
    peer.reject_kinds.lock().unwrap().clear();
    session.disconnect();
    let disconnected_kp = setup
        .retry_onboarding_step(&id, OnboardingStep::KeyPackage)
        .await
        .unwrap();
    assert!(!disconnected_kp.ready);
    let kp_state = step_state(&disconnected_kp, OnboardingStep::KeyPackage);
    assert_eq!(kp_state.status, OnboardingStatus::WaitingForSigner);
    assert_eq!(
        kp_state.findings[0].issue,
        OnboardingIssue::SignerUnavailable
    );
    assert!(
        kp_state
            .actions
            .contains(&OnboardingAction::ReconnectSigner)
    );
    assert!(kp_state.actions.contains(&OnboardingAction::Retry));

    // Reconnect and retry KeyPackage -> completes onboarding cleanly.
    session.connect_async().await.unwrap();
    let ready = setup
        .retry_onboarding_step(&id, OnboardingStep::KeyPackage)
        .await
        .unwrap();
    assert!(ready.ready);
    assert_eq!(
        step_state(&ready, OnboardingStep::KeyPackage).status,
        OnboardingStatus::Passed
    );

    runtime.shutdown_and_close().await.unwrap();
    peer.close().await;
}

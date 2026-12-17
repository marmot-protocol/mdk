#[path = "../support/openmls_state.rs"]
mod openmls_state;
use crate::storage_fixture;

use storage_fixture::relaxed_storage_dir;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_traits::OutboundWelcome;
use cgka_traits::app_components::{
    AppComponentData, GROUP_MESSAGE_RETENTION_COMPONENT_ID, default_group_components,
};
use cgka_traits::app_event::{
    AppMessageRetentionDecision, MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent,
};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CreateGroupRequest, GroupEvent, SendIntent};
use cgka_traits::error::PeelerError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::peeler::{InboxSealer, TransportPeeler};
use cgka_traits::storage::{KeyPackageBundleStorage, MaintenanceStorage, OutboundFanoutStorage};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::{
    CommitRefusalCause, EpochId, FanoutMlsState, FanoutTargetStatus, GroupId, MemberId, MessageId,
    OutboundApplicationMessage, OutboundFanout, RefusedTarget, TransportAccountActivation,
    TransportAdapter, TransportAdapterError, TransportDelivery, TransportDeliveryPlane,
    TransportDeliverySource, TransportEndpoint, TransportEndpointFailure,
    TransportEndpointFailureKind, TransportEndpointReceipt, TransportEndpointRejectionCategory,
    TransportGroupSync, TransportPublishFailure, TransportPublishReport, TransportPublishRequest,
    TransportPublishTarget, TransportReadBack,
};
use marmot_session::{
    AccountDeviceEffects, AccountDeviceRuntime, AccountDeviceSession, AccountError, EntropySource,
    ForeignSlotOutcome, ForeignSlotPublication, KeyPackageEventDeletion, KeyPackagePublication,
    KeyPackagePublishError, KeyPackagePublishReceipt, KeyPackagePublisher,
    KeyPackageSlotWithdrawal, MaintenanceTiming, MonotonicClock, NoopKeyPackagePublisher,
    PendingCommit, PendingCommitState, PendingResolution, PublishWork, PublishedApplicationMessage,
    SessionConfig, SessionError, StaticTransportRouting, TransportRoutingError,
    TransportRoutingPolicy, WallClock, WelcomeRouteLookup, WelcomeRouteLookupPlan,
    WelcomeWithdrawal,
};
use nostr::prelude::FinalizeEvent;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

fn pad32(name: &[u8]) -> Vec<u8> {
    deterministic_nostr_keys(name)
        .public_key()
        .to_bytes()
        .to_vec()
}

fn deterministic_nostr_keys(name: &[u8]) -> nostr::prelude::Keys {
    use sha2::{Digest, Sha256};
    let mut counter = 0u64;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(b"marmot-account-runtime-test-key-v1");
        hasher.update(name);
        hasher.update(counter.to_be_bytes());
        let secret = hasher.finalize();
        if let Ok(keys) = nostr::prelude::Keys::parse(&hex::encode(secret)) {
            return keys;
        }
        counter += 1;
    }
}

#[derive(Clone)]
struct NostrAccountIdentityProofSigner {
    keys: nostr::prelude::Keys,
}

impl AccountIdentityProofSigner for NostrAccountIdentityProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match marmot-account test key".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

struct MockPeeler;

#[derive(Debug)]
struct TestWallClock(AtomicU64);

impl TestWallClock {
    fn new(now: u64) -> Self {
        Self(AtomicU64::new(now))
    }

    fn set(&self, now: u64) {
        self.0.store(now, Ordering::Relaxed);
    }
}

impl WallClock for TestWallClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::Relaxed))
    }

    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed).saturating_mul(1_000)
    }
}

#[derive(Debug, Default)]
struct TestMonotonicClock(AtomicU64);

impl TestMonotonicClock {
    fn set_millis(&self, elapsed: u64) {
        self.0.store(elapsed, Ordering::Relaxed);
    }
}

impl MonotonicClock for TestMonotonicClock {
    fn elapsed(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
}

#[derive(Debug)]
struct TestRandom(AtomicU64);

impl TestRandom {
    fn new(next: u64) -> Self {
        Self(AtomicU64::new(next))
    }
}

impl EntropySource for TestRandom {
    fn fill_bytes(&self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let value = self.0.fetch_add(1, Ordering::Relaxed);
            chunk.copy_from_slice(&value.to_le_bytes()[..chunk.len()]);
        }
    }
}

impl TransportPeeler for MockPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        Ok(PeeledMessage {
            id: msg.message.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::MlsMessage {
                bytes: msg.message.payload.clone(),
            },
            origin: msg.message.clone(),
        })
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: hash_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("marmot-account-test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

/// Pass-through account inbox: a sealed Welcome is its ciphertext, addressed
/// to the recipient. Recovery control has no authenticated channel here.
struct MockSealer;

#[async_trait]
impl InboxSealer for MockSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        Ok(PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::Welcome {
                created_at: None,
                bytes: msg.payload.clone(),
                key_package_event_id: None,
                ratchet_tree_reference: None,
                key_package_ref: None,
                pq_welcome: None,
            },
            origin: msg.clone(),
        })
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        let mut id_material = welcome.payload.ciphertext.clone();
        id_material.extend_from_slice(welcome.recipient.as_slice());
        Ok(TransportMessage {
            id: hash_id(&id_material),
            payload: welcome.payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("marmot-account-test".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: welcome.recipient.clone(),
            },
        })
    }

    async fn seal_group_recovery(
        &self,
        _message: &cgka_traits::GroupRecoveryMessage,
        _recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        Err(PeelerError::WrapFailed(
            "pass-through fixture has no authenticated account channel".into(),
        ))
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        welcome.payload.ciphertext.len()
    }
}

/// [`MockSealer`] whose Welcome sealing fails while `fail` is set and never
/// finishes while `park` is set, as a remote signer left waiting; `parked`
/// is notified when a seal parks.
#[derive(Default)]
struct SwitchableSealer {
    fail: AtomicBool,
    park: AtomicBool,
    parked: tokio::sync::Notify,
}

#[async_trait]
impl InboxSealer for SwitchableSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        MockSealer.unseal(msg).await
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        if self.park.load(Ordering::SeqCst) {
            self.parked.notify_one();
            std::future::pending::<()>().await;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(PeelerError::WrapFailed(
                "test sealer refuses Welcomes".into(),
            ));
        }
        MockSealer.seal_welcome(welcome).await
    }

    async fn seal_group_recovery(
        &self,
        message: &cgka_traits::GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        MockSealer.seal_group_recovery(message, recipient).await
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        MockSealer.sealed_welcome_len(welcome)
    }
}

/// Seal and bind Welcomes the way the runtime does, for tests that drive the
/// session directly and deliver its Welcomes.
async fn seal_and_bind(
    session: &mut AccountDeviceSession,
    welcomes: &[OutboundWelcome],
) -> Vec<TransportMessage> {
    let sealed = session.seal_welcomes(welcomes).await.unwrap();
    session.bind_sealed_welcomes(&sealed, None).unwrap();
    sealed.into_iter().map(|sealed| sealed.message).collect()
}

fn session(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
) -> AccountDeviceSession {
    session_with_registry(path, key, identity, FeatureRegistry::new())
}

fn deferred_session(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
) -> AccountDeviceSession {
    let keys = deterministic_nostr_keys(identity);
    AccountDeviceSession::open(
        SessionConfig::new(
            path,
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            pad32(identity),
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .legacy_compatibility_profile()
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
        .defer_group_hydration(),
    )
    .unwrap()
}

fn current_session(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
) -> AccountDeviceSession {
    AccountDeviceSession::open(mock_session_config(
        path,
        key,
        identity,
        Arc::new(MockSealer),
    ))
    .unwrap()
}

fn mock_session_config(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
    sealer: Arc<dyn InboxSealer>,
) -> SessionConfig {
    let keys = deterministic_nostr_keys(identity);
    SessionConfig::new(
        path,
        SqlCipherKey::new(key.as_secret_str()).unwrap(),
        keys.public_key().to_bytes().to_vec(),
        Box::new(MockPeeler),
        sealer,
    )
    .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
}

/// [`current_session`] with the app runtime's deferred group hydration, so a
/// reopen seeds stored groups without promoting them.
fn deferred_current_session(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
) -> AccountDeviceSession {
    let keys = deterministic_nostr_keys(identity);
    AccountDeviceSession::open(
        SessionConfig::new(
            path,
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            pad32(identity),
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
        .protocol_profile(ProtocolProfile::Current)
        .defer_group_hydration(),
    )
    .unwrap()
}

fn session_with_registry(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
    registry: FeatureRegistry,
) -> AccountDeviceSession {
    session_with_registry_and_components(path, key, identity, registry, default_group_components())
}

fn session_with_registry_and_components(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
    registry: FeatureRegistry,
    supported_app_components: std::collections::BTreeSet<
        cgka_traits::app_components::AppComponentId,
    >,
) -> AccountDeviceSession {
    let keys = deterministic_nostr_keys(identity);
    AccountDeviceSession::open(
        SessionConfig::new(
            path,
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            pad32(identity),
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .legacy_compatibility_profile()
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
        .feature_registry(registry)
        .supported_app_components(supported_app_components),
    )
    .unwrap()
}

async fn welcome_for_key_package(
    inviter: &mut AccountDeviceSession,
    recipient: &MemberId,
    key_package: cgka_traits::engine::KeyPackage,
    name: &str,
) -> TransportMessage {
    welcome_for_key_package_with_admins(
        inviter,
        recipient,
        key_package,
        name,
        Vec::new(),
        Vec::new(),
    )
    .await
}

/// [`welcome_for_key_package`] for a group whose admins are `initial_admins`
/// besides the inviter, and that requires `required_features`.
async fn welcome_for_key_package_with_admins(
    inviter: &mut AccountDeviceSession,
    recipient: &MemberId,
    key_package: cgka_traits::engine::KeyPackage,
    name: &str,
    initial_admins: Vec<MemberId>,
    required_features: Vec<Feature>,
) -> TransportMessage {
    let created = inviter
        .create_group(CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members: vec![key_package],
            required_features,
            app_components: Vec::new(),
            initial_admins,
        })
        .await
        .unwrap();
    let welcomes = match created.effects.publish.into_iter().next().unwrap() {
        PublishWork::GroupCreated { welcomes, pending } => {
            let welcomes = seal_and_bind(inviter, &welcomes).await;
            inviter.confirm_published(pending).await.unwrap();
            welcomes
        }
        PublishWork::FoundingGroupCreated { welcomes } => welcomes,
        _ => panic!("expected group creation publish work"),
    };
    welcomes
        .iter()
        .find(|message| {
            matches!(
                &message.envelope,
                TransportEnvelope::Welcome { recipient: addressed } if addressed == recipient
            )
        })
        .expect("welcome addressed to key package owner")
        .clone()
}

/// MIP-03 self-remove feature registration, mirroring the session
/// lifecycle test. Sending `SendIntent::Leave` as a non-last-admin produces a
/// remove **proposal**; when the admin ingests it, the engine auto-commits the
/// removal and emits a `PublishWork::AutoPublish` carrying a real pending ref.
fn selfremove_registry() -> FeatureRegistry {
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    registry
}

#[derive(Clone, Default)]
struct RecordingAdapter {
    inner: Arc<RecordingAdapterInner>,
}

#[derive(Default)]
struct RecordingAdapterInner {
    activations: Mutex<Vec<TransportAccountActivation>>,
    syncs: Mutex<Vec<TransportGroupSync>>,
    publishes: Mutex<Vec<TransportPublishRequest>>,
    accepted_counts: Mutex<VecDeque<usize>>,
    accept_policy: Mutex<Option<Vec<TransportEndpoint>>>,
    error_endpoints: Mutex<Vec<TransportEndpoint>>,
    error_kind: Mutex<Option<TransportEndpointFailureKind>>,
    error_category: Mutex<Option<TransportEndpointRejectionCategory>>,
    error_reasons: Mutex<Vec<(TransportEndpoint, String)>>,
    publish_errors: Mutex<VecDeque<bool>>,
    reported_message_ids: Mutex<VecDeque<MessageId>>,
    welcome_gate: Mutex<Option<Arc<WelcomePublishGate>>>,
    endpoint_gate: Mutex<Option<(TransportEndpoint, Arc<tokio::sync::Semaphore>)>>,
    /// A fair lock each publish to the endpoint takes and releases once
    /// it is past any gate, as a real adapter takes its shared state.
    endpoint_lock: Mutex<Option<(TransportEndpoint, Arc<tokio::sync::Mutex<()>>)>>,
    /// Each publish to the endpoint adds a permit to the semaphore.
    publish_releases: Mutex<Option<(TransportEndpoint, Arc<tokio::sync::Semaphore>)>>,
    /// Endpoints that refuse every commit for its size, unsent: over a known
    /// limit, or over the commit size floor (mdk#2332).
    commit_too_large: Mutex<Vec<TransportEndpoint>>,
    /// Inbox relays whose limit every Welcome is over, once a warm-up has
    /// looked it up.
    welcome_too_large: Mutex<Vec<TransportEndpoint>>,
    /// The relays whose limits warm-ups have looked up (mdk#3499).
    looked_up: Mutex<Vec<TransportEndpoint>>,
    /// Those relays' limit: none of an event's bytes fit unless a test
    /// raises it.
    welcome_limit: Mutex<usize>,
    /// Each warm-up's endpoints, in order.
    warm_ups: Mutex<Vec<Vec<TransportEndpoint>>>,
    /// Fail every warm-up's lookups, leaving the limits unknown.
    fail_warm_ups: AtomicBool,
    /// Each commit size check's target endpoints, in order.
    commit_size_checks: Mutex<Vec<Vec<TransportEndpoint>>>,
    commit_size_check_gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// Holds each commit size check that covers the endpoint.
    commit_size_check_endpoint_gate:
        Mutex<Option<(TransportEndpoint, Arc<tokio::sync::Semaphore>)>>,
    /// Every request the commit entry point received, sent or refused.
    commit_publishes: Mutex<Vec<TransportPublishRequest>>,
    /// Exact failures each endpoint answers its next publishes with, in order.
    scripted_failures:
        Mutex<std::collections::HashMap<TransportEndpoint, VecDeque<TransportEndpointFailure>>>,
    /// Like `scripted_failures`, answered only by the commit entry point.
    scripted_commit_failures:
        Mutex<std::collections::HashMap<TransportEndpoint, VecDeque<TransportEndpointFailure>>>,
    /// Each read-back's event id and endpoints, in order (mdk#2332).
    read_backs: Mutex<Vec<(MessageId, Vec<TransportEndpoint>)>>,
    /// What each endpoint answers every read-back; any other answers nothing.
    read_back_answers: Mutex<std::collections::HashMap<TransportEndpoint, TransportReadBack>>,
    /// Whether a read-back, once recorded, never answers, as if the process
    /// stopped while it was in flight.
    stall_read_backs: AtomicBool,
    slow_commit_size_check: Mutex<Option<(Arc<TestWallClock>, u64)>>,
}

struct WelcomePublishGate {
    active: AtomicUsize,
    max_active: AtomicUsize,
    release: tokio::sync::Semaphore,
}

impl Default for WelcomePublishGate {
    fn default() -> Self {
        Self {
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}

impl RecordingAdapter {
    fn gate_welcome_publishes(&self) -> Arc<WelcomePublishGate> {
        let gate = Arc::new(WelcomePublishGate::default());
        *self.inner.welcome_gate.lock().unwrap() = Some(gate.clone());
        gate
    }

    fn accept_only_next(&self, accepted_count: usize) {
        self.accept_next(accepted_count);
    }

    fn accept_next(&self, accepted_count: usize) {
        self.inner
            .accepted_counts
            .lock()
            .unwrap()
            .push_back(accepted_count);
    }

    /// Persistent endpoint accept policy: every publish call accepts exactly
    /// the intersection of its target endpoints with this set. Deterministic
    /// under concurrent single-endpoint publishes, unlike the FIFO knobs.
    fn accept_only_endpoints(&self, endpoints: Vec<TransportEndpoint>) {
        *self.inner.accept_policy.lock().unwrap() = Some(endpoints);
    }

    /// Persistent whole-call error policy: a publish call whose target
    /// endpoints all sit in this set returns `Err` instead of a report.
    fn error_for_endpoints(&self, endpoints: Vec<TransportEndpoint>) {
        *self.inner.error_endpoints.lock().unwrap() = endpoints;
        *self.inner.error_kind.lock().unwrap() = None;
    }

    fn fail_endpoints_as(
        &self,
        endpoints: Vec<TransportEndpoint>,
        kind: TransportEndpointFailureKind,
    ) {
        *self.inner.error_endpoints.lock().unwrap() = endpoints;
        *self.inner.error_kind.lock().unwrap() = Some(kind);
        *self.inner.error_category.lock().unwrap() = None;
        self.inner.error_reasons.lock().unwrap().clear();
    }

    /// Like [`Self::fail_endpoints_as`], as the relays' own refusal of
    /// `category`.
    fn refuse_at_endpoints(
        &self,
        endpoints: Vec<TransportEndpoint>,
        kind: TransportEndpointFailureKind,
        category: TransportEndpointRejectionCategory,
    ) {
        self.fail_endpoints_as(endpoints, kind);
        *self.inner.error_category.lock().unwrap() = Some(category);
    }

    /// Like [`Self::fail_endpoints_as`], with a fixed adapter reason phrase
    /// per endpoint.
    fn fail_endpoints_with_reasons(
        &self,
        kind: TransportEndpointFailureKind,
        reasons: Vec<(TransportEndpoint, &str)>,
    ) {
        self.fail_endpoints_as(
            reasons
                .iter()
                .map(|(endpoint, _)| endpoint.clone())
                .collect(),
            kind,
        );
        *self.inner.error_reasons.lock().unwrap() = reasons
            .into_iter()
            .map(|(endpoint, reason)| (endpoint, reason.to_owned()))
            .collect();
    }

    fn report_message_id_next(&self, message_id: MessageId) {
        self.inner
            .reported_message_ids
            .lock()
            .unwrap()
            .push_back(message_id);
    }

    fn error_next(&self) {
        self.inner.publish_errors.lock().unwrap().push_back(true);
    }

    fn activations(&self) -> Vec<TransportAccountActivation> {
        self.inner.activations.lock().unwrap().clone()
    }

    fn publishes(&self) -> Vec<TransportPublishRequest> {
        self.inner.publishes.lock().unwrap().clone()
    }

    /// Refuse every commit to `endpoints` for its size, unsent, in the size
    /// check and in the commit entry point alike.
    fn refuse_commits_as_too_large(&self, endpoints: Vec<TransportEndpoint>) {
        *self.inner.commit_too_large.lock().unwrap() = endpoints;
    }

    /// Give every Welcome a known limit at `endpoints` that it is over, once
    /// a warm-up looks it up, so a Welcome whose inbox relays are all among
    /// them fits none. A relay left out of `endpoints` forgets its limit.
    fn refuse_welcomes_as_too_large(&self, endpoints: Vec<TransportEndpoint>) {
        self.inner
            .looked_up
            .lock()
            .unwrap()
            .retain(|endpoint| endpoints.contains(endpoint));
        *self.inner.welcome_too_large.lock().unwrap() = endpoints;
    }

    /// Raise the limit of each relay [`Self::refuse_welcomes_as_too_large`]
    /// names to `max_event_bytes`, so only larger Welcomes are over it.
    fn limit_welcomes_to(&self, max_event_bytes: usize) {
        *self.inner.welcome_limit.lock().unwrap() = max_event_bytes;
    }

    /// Each warm-up's endpoints, in order.
    fn warm_ups(&self) -> Vec<Vec<TransportEndpoint>> {
        self.inner.warm_ups.lock().unwrap().clone()
    }

    /// Hold every commit size check until the returned gate gets a permit.
    fn gate_commit_size_checks(&self) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        *self.inner.commit_size_check_gate.lock().unwrap() = Some(gate.clone());
        gate
    }

    /// Hold every commit size check that covers `endpoint` until the returned
    /// gate gets a permit, as a connection probe to a relay of unknown limit
    /// can stall.
    fn gate_commit_size_checks_at(
        &self,
        endpoint: TransportEndpoint,
    ) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        *self.inner.commit_size_check_endpoint_gate.lock().unwrap() =
            Some((endpoint, gate.clone()));
        gate
    }

    fn commit_size_checks(&self) -> Vec<Vec<TransportEndpoint>> {
        self.inner.commit_size_checks.lock().unwrap().clone()
    }

    fn commit_publishes(&self) -> Vec<TransportPublishRequest> {
        self.inner.commit_publishes.lock().unwrap().clone()
    }

    /// Answer every read-back at `endpoint` with `answer` (mdk#2332).
    fn answer_read_backs(&self, endpoint: TransportEndpoint, answer: TransportReadBack) {
        self.inner
            .read_back_answers
            .lock()
            .unwrap()
            .insert(endpoint, answer);
    }

    fn read_backs(&self) -> Vec<(MessageId, Vec<TransportEndpoint>)> {
        self.inner.read_backs.lock().unwrap().clone()
    }

    /// Make every later read-back, once recorded, never answer.
    fn stall_read_backs(&self, stall: bool) {
        self.inner.stall_read_backs.store(stall, Ordering::SeqCst);
    }

    /// Make the next commit size check take `secs` on `wall`.
    fn slow_next_commit_size_check(&self, wall: Arc<TestWallClock>, secs: u64) {
        *self.inner.slow_commit_size_check.lock().unwrap() = Some((wall, secs));
    }

    /// Answer the next publishes to `endpoint` with `failures`, in order.
    fn script_failures(
        &self,
        endpoint: TransportEndpoint,
        failures: Vec<TransportEndpointFailure>,
    ) {
        self.inner
            .scripted_failures
            .lock()
            .unwrap()
            .entry(endpoint)
            .or_default()
            .extend(failures);
    }

    /// Like [`Self::script_failures`], for commits only: other events
    /// published to `endpoint` are answered as before.
    fn script_commit_failures(
        &self,
        endpoint: TransportEndpoint,
        failures: Vec<TransportEndpointFailure>,
    ) {
        self.inner
            .scripted_commit_failures
            .lock()
            .unwrap()
            .entry(endpoint)
            .or_default()
            .extend(failures);
    }

    fn commit_size_refusal(endpoint: &TransportEndpoint) -> TransportEndpointFailure {
        TransportEndpointFailure::over_known_limit(endpoint.clone(), 70_000)
    }
}

#[async_trait]
impl TransportAdapter for RecordingAdapter {
    async fn activate_account(
        &self,
        activation: TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        self.inner.activations.lock().unwrap().push(activation);
        Ok(())
    }

    async fn sync_account_groups(
        &self,
        sync: TransportGroupSync,
    ) -> Result<(), TransportAdapterError> {
        self.inner.syncs.lock().unwrap().push(sync);
        Ok(())
    }

    async fn deactivate_account(
        &self,
        _account_id: &MemberId,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn publish(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        self.inner.publishes.lock().unwrap().push(request.clone());
        let release = self.inner.publish_releases.lock().unwrap().clone();
        if let Some((endpoint, gate)) = release
            && request.target.endpoints().contains(&endpoint)
        {
            gate.add_permits(1);
        }
        let endpoint_gate = self.inner.endpoint_gate.lock().unwrap().clone();
        if let Some((endpoint, gate)) = endpoint_gate
            && request.target.endpoints().contains(&endpoint)
        {
            gate.acquire().await.unwrap().forget();
        }
        let endpoint_lock = self.inner.endpoint_lock.lock().unwrap().clone();
        if let Some((endpoint, lock)) = endpoint_lock
            && request.target.endpoints().contains(&endpoint)
        {
            drop(lock.lock().await);
        }
        let welcome_gate = if matches!(&request.message.envelope, TransportEnvelope::Welcome { .. })
        {
            self.inner.welcome_gate.lock().unwrap().clone()
        } else {
            None
        };
        if let Some(gate) = welcome_gate {
            let active = gate.active.fetch_add(1, Ordering::SeqCst) + 1;
            gate.max_active.fetch_max(active, Ordering::SeqCst);
            let permit = gate.release.acquire().await.unwrap();
            permit.forget();
            gate.active.fetch_sub(1, Ordering::SeqCst);
        }
        let scripted = match request.target.endpoints() {
            [endpoint] => self
                .inner
                .scripted_failures
                .lock()
                .unwrap()
                .get_mut(endpoint)
                .and_then(VecDeque::pop_front),
            _ => None,
        };
        if let Some(failure) = scripted {
            return Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure::with_endpoint_failures(
                    "scripted endpoint failure",
                    vec![failure],
                )
                .with_message_id(request.message.id),
            ));
        }
        let ambiguous_error = self
            .inner
            .publish_errors
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(false);
        if ambiguous_error {
            return Err(TransportAdapterError::Publish(
                "injected ambiguous adapter failure".into(),
            ));
        }
        {
            let error_endpoints = self.inner.error_endpoints.lock().unwrap();
            if !error_endpoints.is_empty()
                && request
                    .target
                    .endpoints()
                    .iter()
                    .all(|endpoint| error_endpoints.contains(endpoint))
            {
                if let Some(kind) = *self.inner.error_kind.lock().unwrap() {
                    let reasons = self.inner.error_reasons.lock().unwrap().clone();
                    let failures = request
                        .target
                        .endpoints()
                        .iter()
                        .cloned()
                        .map(|endpoint| TransportEndpointFailure {
                            // An injected unavailable failure is a connect
                            // failure: nothing was sent.
                            pre_send: kind == TransportEndpointFailureKind::RetryableUnavailable,
                            size_class: None,
                            required_pow_difficulty: None,
                            reason: reasons
                                .iter()
                                .find(|(reasoned, _)| reasoned == &endpoint)
                                .map_or_else(
                                    || "injected typed endpoint failure".into(),
                                    |(_, reason)| reason.clone(),
                                ),
                            endpoint,
                            kind,
                            rejection_category: *self.inner.error_category.lock().unwrap(),
                        })
                        .collect();
                    let message_id = self
                        .inner
                        .reported_message_ids
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(request.message.id);
                    return Err(TransportAdapterError::PublishEndpoints(
                        TransportPublishFailure::with_endpoint_failures(
                            "injected typed endpoint failure",
                            failures,
                        )
                        .with_message_id(message_id),
                    ));
                }
                return Err(TransportAdapterError::Publish(
                    "endpoint-policy adapter error".into(),
                ));
            }
        }
        let accepted_endpoints = self.inner.accept_policy.lock().unwrap().clone();
        if let Some(accepted_endpoints) = accepted_endpoints {
            return Ok(TransportPublishReport {
                message_id: self
                    .inner
                    .reported_message_ids
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(request.message.id),
                accepted: request
                    .target
                    .endpoints()
                    .iter()
                    .filter(|endpoint| accepted_endpoints.contains(endpoint))
                    .cloned()
                    .map(|endpoint| TransportEndpointReceipt {
                        endpoint,
                        accepted_at: None,
                        ack_kind: None,
                    })
                    .collect(),
                failed: request
                    .target
                    .endpoints()
                    .iter()
                    .filter(|endpoint| !accepted_endpoints.contains(endpoint))
                    .cloned()
                    .map(|endpoint| TransportEndpointFailure {
                        pre_send: false,
                        size_class: None,
                        required_pow_difficulty: None,
                        endpoint,
                        reason: "injected explicit relay rejection".into(),
                        kind: TransportEndpointFailureKind::TerminalRejected,
                        rejection_category: Some(TransportEndpointRejectionCategory::Blocked),
                    })
                    .collect(),
                required_acks: request.required_acks,
            });
        }
        let accepted_count = self
            .inner
            .accepted_counts
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| request.target.endpoints().len());
        Ok(TransportPublishReport {
            message_id: self
                .inner
                .reported_message_ids
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(request.message.id),
            accepted: request
                .target
                .endpoints()
                .iter()
                .take(accepted_count)
                .cloned()
                .map(|endpoint| TransportEndpointReceipt {
                    endpoint,
                    accepted_at: None,
                    ack_kind: None,
                })
                .collect(),
            failed: Vec::new(),
            required_acks: request.required_acks,
        })
    }

    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        Ok(None)
    }

    /// Measured only once a test gives Welcomes limits to be judged by, so
    /// no other test's audit gains `welcome_event_size` rows.
    fn event_len(&self, message: &TransportMessage) -> Option<usize> {
        let judged = !self.inner.welcome_too_large.lock().unwrap().is_empty();
        judged.then_some(message.payload.len())
    }

    async fn warm_event_limits(&self, endpoints: &[TransportEndpoint]) {
        self.inner.warm_ups.lock().unwrap().push(endpoints.to_vec());
        if self.inner.fail_warm_ups.load(Ordering::SeqCst) {
            return;
        }
        let too_large = self.inner.welcome_too_large.lock().unwrap();
        self.inner.looked_up.lock().unwrap().extend(
            endpoints
                .iter()
                .filter(|endpoint| too_large.contains(endpoint))
                .cloned(),
        );
    }

    fn event_size_limits(&self) -> Arc<dyn cgka_traits::EventSizeLimits> {
        Arc::new(LookedUpLimits(
            self.inner.looked_up.lock().unwrap().clone(),
            *self.inner.welcome_limit.lock().unwrap(),
        ))
    }

    async fn read_back(
        &self,
        _account_id: &MemberId,
        message: &TransportMessage,
        endpoints: &[TransportEndpoint],
    ) -> Vec<TransportReadBack> {
        self.inner
            .read_backs
            .lock()
            .unwrap()
            .push((message.id.clone(), endpoints.to_vec()));
        if self.inner.stall_read_backs.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let answers = self.inner.read_back_answers.lock().unwrap();
        endpoints
            .iter()
            .map(|endpoint| {
                answers
                    .get(endpoint)
                    .copied()
                    .unwrap_or(TransportReadBack::NoAnswer)
            })
            .collect()
    }

    async fn commit_size_refusals(
        &self,
        _commit: &TransportMessage,
        target: &TransportPublishTarget,
    ) -> Vec<TransportEndpointFailure> {
        self.inner
            .commit_size_checks
            .lock()
            .unwrap()
            .push(target.endpoints().to_vec());
        let slow = self.inner.slow_commit_size_check.lock().unwrap().take();
        if let Some((wall, secs)) = slow {
            wall.set(wall.now().0 + secs);
        }
        let gate = self.inner.commit_size_check_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        let endpoint_gate = self
            .inner
            .commit_size_check_endpoint_gate
            .lock()
            .unwrap()
            .clone();
        if let Some((endpoint, gate)) = endpoint_gate
            && target.endpoints().contains(&endpoint)
        {
            gate.acquire().await.unwrap().forget();
        }
        let too_large = self.inner.commit_too_large.lock().unwrap().clone();
        target
            .endpoints()
            .iter()
            .filter(|endpoint| too_large.contains(endpoint))
            .map(Self::commit_size_refusal)
            .collect()
    }

    async fn publish_commit(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        self.inner
            .commit_publishes
            .lock()
            .unwrap()
            .push(request.clone());
        let too_large = self.inner.commit_too_large.lock().unwrap().clone();
        let refused = request
            .target
            .endpoints()
            .iter()
            .filter(|endpoint| too_large.contains(endpoint))
            .map(Self::commit_size_refusal)
            .collect::<Vec<_>>();
        if !refused.is_empty() && refused.len() == request.target.endpoints().len() {
            return Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure::with_endpoint_failures("refused unsent", refused)
                    .with_message_id(request.message.id),
            ));
        }
        let scripted = match request.target.endpoints() {
            [endpoint] => self
                .inner
                .scripted_commit_failures
                .lock()
                .unwrap()
                .get_mut(endpoint)
                .and_then(VecDeque::pop_front),
            _ => None,
        };
        if let Some(failure) = scripted {
            self.inner.publishes.lock().unwrap().push(request.clone());
            return Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure::with_endpoint_failures(
                    "scripted commit failure",
                    vec![failure],
                )
                .with_message_id(request.message.id),
            ));
        }
        self.publish(request).await
    }
}

/// Keep one actual publish pending while observing another adapter result.
/// This controls transport completion only; the runtime owns row settlement.
#[derive(Clone)]
struct OutOfOrderWelcomeAdapter {
    inner: RecordingAdapter,
    held: Arc<Mutex<Option<MessageId>>>,
    release: Arc<tokio::sync::Semaphore>,
    completed: tokio::sync::mpsc::UnboundedSender<MessageId>,
}

#[async_trait]
impl TransportAdapter for OutOfOrderWelcomeAdapter {
    async fn activate_account(
        &self,
        activation: TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        self.inner.activate_account(activation).await
    }

    async fn sync_account_groups(
        &self,
        sync: TransportGroupSync,
    ) -> Result<(), TransportAdapterError> {
        self.inner.sync_account_groups(sync).await
    }

    async fn deactivate_account(&self, account_id: &MemberId) -> Result<(), TransportAdapterError> {
        self.inner.deactivate_account(account_id).await
    }

    async fn publish(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        let held = self.held.lock().unwrap().as_ref() == Some(&request.message.id);
        if held {
            self.release.acquire().await.unwrap().forget();
        }
        let message_id = request.message.id.clone();
        let result = self.inner.publish(request).await;
        self.completed.send(message_id).unwrap();
        result
    }

    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        self.inner.receive().await
    }
}

#[derive(Clone)]
struct MismatchedPendingGroupRouting {
    wrong_group_id: GroupId,
    endpoint: TransportEndpoint,
}

impl TransportRoutingPolicy for MismatchedPendingGroupRouting {
    fn local_inbox_endpoints(&self) -> Vec<TransportEndpoint> {
        vec![self.endpoint.clone()]
    }

    fn key_package_endpoints(&self) -> Vec<TransportEndpoint> {
        vec![self.endpoint.clone()]
    }

    fn group_subscriptions(&self) -> Vec<cgka_traits::TransportGroupSubscription> {
        Vec::new()
    }

    fn publish_target(
        &self,
        message: &TransportMessage,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        let transport_group_id = match &message.envelope {
            TransportEnvelope::GroupMessage { transport_group_id } => transport_group_id.clone(),
            TransportEnvelope::Welcome { recipient } => return self.inbox_target(recipient),
        };
        Ok(TransportPublishTarget::Group {
            group_id: self.wrong_group_id.clone(),
            transport_group_id,
            endpoints: vec![self.endpoint.clone()],
        })
    }

    fn inbox_target(
        &self,
        _recipient: &MemberId,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        Err(TransportRoutingError::MissingInboxRoute(
            marmot_session::MissingInboxRouteCause::NoList,
        ))
    }

    fn required_acks(&self, _target: &TransportPublishTarget) -> usize {
        1
    }
}

#[tokio::test]
async fn invite_seal_failure_rolls_back_staged_commit() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("invite seal failure key").unwrap();
    let sealer = Arc::new(SwitchableSealer::default());
    let alice = AccountDeviceSession::open(mock_session_config(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice",
        sealer.clone(),
    ))
    .unwrap();
    let mut bob = current_session(dir.path().join("bob.sqlite"), &key, b"bob");
    let bob_id = bob.self_id();
    let key_package = bob.fresh_key_package().await.unwrap();
    let adapter = RecordingAdapter::default();
    let routing = SharedRouting(Arc::new(Mutex::new(StaticTransportRouting::new(vec![]))));
    let mut runtime = AccountDeviceRuntime::new(
        alice,
        adapter.clone(),
        routing.clone(),
        RecordingKeyPackages::default(),
    );
    let (group, _) = runtime
        .create_group(CreateGroupRequest {
            name: "invite seal failure".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let relay = TransportEndpoint("wss://group.example".into());
    let inbox = TransportEndpoint("wss://bob-inbox.example".into());
    routing.update(|_| {
        staged_invite_routing(&group, &relay).with_inbox_route(bob_id.clone(), vec![inbox])
    });
    let members = runtime.members(&group).unwrap();
    let invite = SendIntent::Invite {
        group_id: group.clone(),
        key_packages: vec![key_package],
        initial_admins: Vec::new(),
    };
    sealer.fail.store(true, Ordering::SeqCst);
    let error = runtime.send(invite.clone()).await.unwrap_err();
    assert!(matches!(
        error.as_engine_error(),
        Some(cgka_traits::EngineError::Peeler(PeelerError::WrapFailed(reason)))
            if reason == "test sealer refuses Welcomes"
    ));
    assert!(adapter.publishes().is_empty());
    assert!(adapter.inner.commit_publishes.lock().unwrap().is_empty());
    assert_eq!(runtime.members(&group).unwrap(), members);

    sealer.fail.store(false, Ordering::SeqCst);
    let sent = runtime.send(invite).await.unwrap();
    assert!(matches!(
        sent.pending.as_slice(),
        [PendingResolution::Confirmed { .. }]
    ));
    assert!(
        runtime
            .members(&group)
            .unwrap()
            .iter()
            .any(|member| member.id == bob_id)
    );
    assert_eq!(staged_welcome_publishes(&adapter).len(), 1);
}

/// A send dropped while its Welcomes are sealed (a remote signer can hold
/// the seal for minutes) leaves its commit staged with no fanout. Maintenance
/// rolls it back, so the group takes a new change again, even after another
/// group's invite sealed in the meantime.
#[tokio::test]
async fn invite_dropped_mid_seal_is_rolled_back_by_maintenance() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("invite dropped mid seal key").unwrap();
    let sealer = Arc::new(SwitchableSealer::default());
    let alice = AccountDeviceSession::open(mock_session_config(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice",
        sealer.clone(),
    ))
    .unwrap();
    let mut bob = current_session(dir.path().join("bob.sqlite"), &key, b"bob");
    let mut carol = current_session(dir.path().join("carol.sqlite"), &key, b"carol");
    let bob_id = bob.self_id();
    let carol_id = carol.self_id();
    let key_package = bob.fresh_key_package().await.unwrap();
    let adapter = RecordingAdapter::default();
    let routing = SharedRouting(Arc::new(Mutex::new(StaticTransportRouting::new(vec![]))));
    let mut runtime = AccountDeviceRuntime::new(
        alice,
        adapter.clone(),
        routing.clone(),
        RecordingKeyPackages::default(),
    );
    let mut groups = Vec::new();
    for name in ["invite dropped mid seal", "invite sealed meanwhile"] {
        let (group, _) = runtime
            .create_group(CreateGroupRequest {
                name: name.into(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components: Vec::new(),
                initial_admins: Vec::new(),
            })
            .await
            .unwrap();
        groups.push(group);
    }
    let [group, other] = <[GroupId; 2]>::try_from(groups).unwrap();
    let relay = TransportEndpoint("wss://group.example".into());
    let other_relay = TransportEndpoint("wss://other-group.example".into());
    routing.update(|_| {
        staged_invite_routing(&group, &relay)
            .with_group_route(other.clone(), other.as_slice().to_vec(), vec![other_relay])
            .with_inbox_route(
                bob_id.clone(),
                vec![TransportEndpoint("wss://bob-inbox.example".into())],
            )
            .with_inbox_route(
                carol_id.clone(),
                vec![TransportEndpoint("wss://carol-inbox.example".into())],
            )
    });
    let members = runtime.members(&group).unwrap();
    let invite = SendIntent::Invite {
        group_id: group.clone(),
        key_packages: vec![key_package],
        initial_admins: Vec::new(),
    };
    runtime.pause_maintenance();
    runtime.run_due_maintenance().await.unwrap();
    assert!(!runtime.maintenance_due(&[]).unwrap().retry_while_owed);
    sealer.park.store(true, Ordering::SeqCst);
    // Drop the send once its seal parks.
    tokio::select! {
        _ = runtime.send(invite.clone()) => panic!("the parked seal holds the send"),
        () = sealer.parked.notified() => {}
    }
    assert!(adapter.inner.commit_publishes.lock().unwrap().is_empty());
    assert!(runtime.maintenance_due(&[]).unwrap().retry_while_owed);

    sealer.park.store(false, Ordering::SeqCst);
    // Another group's seal starts and finishes before maintenance runs.
    runtime
        .send(SendIntent::Invite {
            group_id: other.clone(),
            key_packages: vec![carol.fresh_key_package().await.unwrap()],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert!(runtime.maintenance_due(&[]).unwrap().retry_while_owed);
    let maintained = runtime.run_due_maintenance().await.unwrap();
    assert!(
        maintained
            .pending
            .iter()
            .any(|resolution| matches!(resolution, PendingResolution::RolledBack { .. }))
    );
    assert_eq!(runtime.members(&group).unwrap(), members);

    let sent = runtime.send(invite).await.unwrap();
    assert!(matches!(
        sent.pending.as_slice(),
        [PendingResolution::Confirmed { .. }]
    ));
    assert!(
        runtime
            .members(&group)
            .unwrap()
            .iter()
            .any(|member| member.id == bob_id)
    );
    assert_eq!(staged_welcome_publishes(&adapter).len(), 2);
}

/// [`RecordingAdapter`]'s cached limits: each looked-up relay's is the
/// second field (0 unless a test raises it), and every other limit is
/// unknown.
struct LookedUpLimits(Vec<TransportEndpoint>, usize);

impl cgka_traits::EventSizeLimits for LookedUpLimits {
    fn max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        self.0.contains(endpoint).then_some(self.1)
    }
}

/// mdk#3499: a create is judged by the limits its warm-up looked up before
/// the engine ran. With the inbox relay's limit found, a founder's Welcome
/// over it refuses the create and writes nothing; when the lookup fails the
/// limit is unknown, and the same create is admitted.
#[tokio::test]
async fn a_create_is_judged_by_the_limits_its_warm_up_found() {
    for warm_up_fails in [false, true] {
        let dir = relaxed_storage_dir().unwrap();
        let key = SqlCipherKey::new("create warm-up key").unwrap();
        let alice = current_session(dir.path().join("alice.sqlite"), &key, b"warm-up-alice");
        let mut bob = current_session(dir.path().join("bob.sqlite"), &key, b"warm-up-bob");
        let bob_inbox = TransportEndpoint("wss://bob-inbox.example".into());
        let routing = StaticTransportRouting::new(vec![TransportEndpoint(
            "wss://alice-inbox.example".into(),
        )])
        .with_inbox_route(bob.self_id(), vec![bob_inbox.clone()]);
        let adapter = RecordingAdapter::default();
        adapter.refuse_welcomes_as_too_large(vec![bob_inbox.clone()]);
        adapter
            .inner
            .fail_warm_ups
            .store(warm_up_fails, Ordering::SeqCst);
        let mut runtime = AccountDeviceRuntime::new(
            alice,
            adapter.clone(),
            routing,
            RecordingKeyPackages::default(),
        );

        let created = runtime
            .prepare_create_group_with_optional_app_components_and_audit_context(
                CreateGroupRequest {
                    name: "create warm-up".into(),
                    description: String::new(),
                    members: vec![bob.fresh_key_package().await.unwrap()],
                    required_features: Vec::new(),
                    app_components: Vec::new(),
                    initial_admins: Vec::new(),
                },
                Vec::new(),
                Default::default(),
            )
            .await;

        assert_eq!(adapter.warm_ups(), [vec![bob_inbox]]);
        if warm_up_fails {
            created.unwrap();
            assert_eq!(runtime.live_group_ids().unwrap().len(), 1);
        } else {
            let error = created.unwrap_err();
            assert!(
                matches!(
                    error.as_engine_error(),
                    Some(cgka_traits::EngineError::EventTooLarge {
                        artifact: cgka_traits::OversizedArtifact::Welcome,
                        ..
                    })
                ),
                "{error:?}"
            );
            assert!(runtime.live_group_ids().unwrap().is_empty());
        }
    }
}

/// mdk#3499: an invite warms the limits of the group route its commit goes to
/// and of each invitee's inbox, before the command; so does a convergence
/// pass that drains a queued invite, which is then judged by those limits.
#[tokio::test]
async fn an_invite_warms_its_group_route_and_each_invitee_inbox() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("invite warm-up key").unwrap();
    let mut alice = current_session(dir.path().join("alice.sqlite"), &key, b"warm-up-alice");
    let mut carol = current_session(dir.path().join("carol.sqlite"), &key, b"warm-up-carol");
    let group = alice
        .create_group(CreateGroupRequest {
            name: "invite warm-up".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap()
        .group_id;
    // An earlier durable intent queues the invite behind it.
    alice
        .queue_app_message_with_audit_context(
            group.clone(),
            b"earlier message".to_vec(),
            None,
            Default::default(),
        )
        .await
        .unwrap();
    let group_relay = TransportEndpoint("wss://group.example".into());
    let carol_inbox = TransportEndpoint("wss://carol-inbox.example".into());
    let routing = staged_invite_routing(&group, &group_relay)
        .with_inbox_route(carol.self_id(), vec![carol_inbox.clone()]);
    let adapter = RecordingAdapter::default();
    adapter.refuse_welcomes_as_too_large(vec![carol_inbox.clone()]);
    let mut runtime = AccountDeviceRuntime::new(
        alice,
        adapter.clone(),
        routing,
        RecordingKeyPackages::default(),
    );

    let prepared = runtime
        .confirm_commit_without_publish_with_audit_context(
            SendIntent::Invite {
                group_id: group.clone(),
                key_packages: vec![carol.fresh_key_package().await.unwrap()],
                initial_admins: Vec::new(),
            },
            Default::default(),
        )
        .await
        .unwrap();
    let marmot_session::PreparedSessionSend::Queued(effects) = prepared else {
        panic!("the invite queues behind the earlier message");
    };
    let [queued] = effects.queued.as_slice() else {
        panic!("expected one queued invite")
    };
    let warmed = vec![group_relay, carol_inbox];
    assert_eq!(adapter.warm_ups(), std::slice::from_ref(&warmed));

    let drained = runtime.advance_convergence(&group).await.unwrap();
    assert_eq!(adapter.warm_ups(), [warmed.clone(), warmed]);
    assert!(
        drained.events.iter().any(|event| matches!(
            event,
            GroupEvent::QueuedIntentRefused { intent_id, .. } if *intent_id == queued.intent_id
        )),
        "{:?}",
        drained.events
    );
    assert!(!runtime.session().is_queued_outbound_intent(queued).unwrap());
}

include!("runtime/frozen_fanout.rs");
include!("runtime/interrupted_attempt.rs");
include!("runtime/commit_floor.rs");
include!("runtime/commit_refusal.rs");
include!("runtime/own_echo.rs");
include!("runtime/read_back.rs");
include!("runtime/abandon.rs");
include!("runtime/change_not_delivered.rs");
include!("runtime/drained_message_intent.rs");
include!("runtime/hydrated_welcome.rs");
include!("../support/recovery_challenge.rs");
include!("runtime/key_package_generation_upgrade.rs");
include!("runtime/component_migration.rs");
include!("runtime/multi_device_welcome.rs");
include!("runtime/tagged_siblings.rs");
include!("runtime/key_package_slot.rs");
include!("runtime/key_package_slot_withdrawal.rs");
include!("runtime/own_slot.rs");
include!("runtime/recovery_eligibility.rs");
include!("runtime/rejoin_budget.rs");
include!("runtime/account_devices_advertising.rs");
include!("runtime/account_devices_auto_activation.rs");
include!("runtime/reinit_auto_upgrade.rs");
include!("runtime/welcome_withdrawal.rs");
include!("runtime/detached_welcome_waves.rs");
include!("runtime/staged_invite_welcome.rs");
include!("runtime/welcome_delivery.rs");

#[derive(Clone, Default)]
struct RecordingKeyPackages {
    publications: Arc<Mutex<Vec<KeyPackagePublication>>>,
}

#[async_trait]
impl KeyPackagePublisher for RecordingKeyPackages {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        Ok(Some(test_key_package_slot(account_id)))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        Ok(test_key_package_artifact(&publication))
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        _artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        self.publications.lock().unwrap().push(publication.clone());
        Ok(KeyPackagePublishReceipt {
            accepted: publication.endpoints.clone(),
            failed: Vec::new(),
        })
    }
}

impl RecordingKeyPackages {
    fn publications(&self) -> Vec<KeyPackagePublication> {
        self.publications.lock().unwrap().clone()
    }
}

#[derive(Clone, Default)]
struct PartialFanoutKeyPackages {
    publications: Arc<
        Mutex<
            Vec<(
                KeyPackagePublication,
                cgka_traits::SignedPublicationArtifact,
            )>,
        >,
    >,
}

impl PartialFanoutKeyPackages {
    fn publications(
        &self,
    ) -> Vec<(
        KeyPackagePublication,
        cgka_traits::SignedPublicationArtifact,
    )> {
        self.publications.lock().unwrap().clone()
    }
}

#[async_trait]
impl KeyPackagePublisher for PartialFanoutKeyPackages {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        Ok(Some(test_key_package_slot(account_id)))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        Ok(test_key_package_artifact(&publication))
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        let call_index = self.publications.lock().unwrap().len();
        self.publications
            .lock()
            .unwrap()
            .push((publication.clone(), artifact.clone()));
        if call_index == 0 {
            Ok(KeyPackagePublishReceipt {
                accepted: publication.endpoints.iter().take(1).cloned().collect(),
                failed: publication.endpoints.iter().skip(1).cloned().collect(),
            })
        } else {
            Ok(KeyPackagePublishReceipt {
                accepted: publication.endpoints.clone(),
                failed: Vec::new(),
            })
        }
    }
}

#[derive(Clone, Default)]
struct PrepareFailsKeyPackages {
    preparations: Arc<Mutex<Vec<KeyPackagePublication>>>,
}

impl PrepareFailsKeyPackages {
    fn preparations(&self) -> Vec<KeyPackagePublication> {
        self.preparations.lock().unwrap().clone()
    }
}

#[async_trait]
impl KeyPackagePublisher for PrepareFailsKeyPackages {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        Ok(Some(test_key_package_slot(account_id)))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        self.preparations.lock().unwrap().push(publication);
        Err(KeyPackagePublishError::unexposed(
            "injected pre-signing failure",
        ))
    }

    async fn publish_prepared_key_package(
        &self,
        _publication: &KeyPackagePublication,
        _artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        panic!("an unsigned replacement must never reach the network")
    }
}

/// Publisher that fails the first `fail_first` publish attempts, then succeeds,
/// recording every publication it is asked to send (including failed ones).
#[derive(Clone)]
struct FlakyKeyPackages {
    publications: Arc<Mutex<Vec<KeyPackagePublication>>>,
    remaining_failures: Arc<Mutex<usize>>,
}

impl FlakyKeyPackages {
    fn new(fail_first: usize) -> Self {
        Self {
            publications: Arc::new(Mutex::new(Vec::new())),
            remaining_failures: Arc::new(Mutex::new(fail_first)),
        }
    }

    fn publications(&self) -> Vec<KeyPackagePublication> {
        self.publications.lock().unwrap().clone()
    }
}

#[async_trait]
impl KeyPackagePublisher for FlakyKeyPackages {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        Ok(Some(test_key_package_slot(account_id)))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        Ok(test_key_package_artifact(&publication))
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        _artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        self.publications.lock().unwrap().push(publication.clone());
        let mut remaining = self.remaining_failures.lock().unwrap();
        if *remaining > 0 {
            *remaining -= 1;
            return Err(KeyPackagePublishError::unexposed(
                "injected publish failure",
            ));
        }
        Ok(KeyPackagePublishReceipt {
            accepted: publication.endpoints.clone(),
            failed: Vec::new(),
        })
    }
}

/// Publisher that simulates the production `AppKeyPackagePublisher` failure
/// shape: it "publishes" to an external transport first and only then performs
/// a local step that fails. The returned error is therefore `externally_exposed`
/// — the KeyPackage may already be discoverable on a relay, so the runtime must
/// NOT prune the private bundle (mdk#160 adversarial review).
#[derive(Clone, Default)]
struct ExposedThenFailsKeyPackages {
    publications: Arc<Mutex<Vec<KeyPackagePublication>>>,
}

impl ExposedThenFailsKeyPackages {
    fn publications(&self) -> Vec<KeyPackagePublication> {
        self.publications.lock().unwrap().clone()
    }
}

#[async_trait]
impl KeyPackagePublisher for ExposedThenFailsKeyPackages {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        Ok(Some(test_key_package_slot(account_id)))
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        Ok(test_key_package_artifact(&publication))
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        _artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        self.publications.lock().unwrap().push(publication.clone());
        // External publish succeeded; a subsequent local step (e.g. cache write)
        // failed. The KeyPackage is already exposed.
        Err(KeyPackagePublishError::exposed(
            "injected post-exposure failure (e.g. local cache write)",
        ))
    }
}

fn test_key_package_artifact(
    publication: &KeyPackagePublication,
) -> cgka_traits::SignedPublicationArtifact {
    use sha2::{Digest, Sha256};
    let mut bytes = publication.key_package.bytes().to_vec();
    bytes.extend_from_slice(publication.slot_id.as_bytes());
    bytes.extend_from_slice(&publication.created_at.0.to_be_bytes());
    cgka_traits::SignedPublicationArtifact {
        id: MessageId::new(Sha256::digest(&bytes).to_vec()),
        created_at: publication.created_at,
        bytes,
    }
}

fn test_key_package_slot(account_id: &MemberId) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"marmot-account-test-key-package-slot-v1");
    hasher.update(account_id.as_slice());
    hex::encode(hasher.finalize())
}

#[tokio::test]
async fn activate_transport_uses_session_identity_and_policy() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot account activation key").unwrap();
    let session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let adapter = RecordingAdapter::default();
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())]);
    let runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    runtime
        .activate_transport(Some(Timestamp(10)))
        .await
        .unwrap();

    let activations = adapter.activations();
    assert_eq!(activations.len(), 1);
    assert_eq!(activations[0].account_id, runtime.session().self_id());
    assert_eq!(
        activations[0].inbox_endpoints,
        vec![TransportEndpoint("wss://inbox.example".into())]
    );
    assert_eq!(activations[0].since, Some(Timestamp(10)));
}

/// The host's transport is built only once the session is open, and never
/// when the open fails: building it can register the account's delivery route.
#[tokio::test]
async fn open_builds_the_transport_only_after_the_session_opens() {
    let dir = relaxed_storage_dir().unwrap();
    let path = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot account open key").unwrap();
    let config = || {
        SessionConfig::new(
            path.clone(),
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            pad32(b"alice"),
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: deterministic_nostr_keys(b"alice"),
        }))
    };
    let transport = || {
        (
            RecordingAdapter::default(),
            StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())]),
            RecordingKeyPackages::default(),
        )
    };

    // Strict cutover refuses a legacy-profile session before storage opens.
    let mut built = false;
    let refused =
        AccountDeviceRuntime::open(config().protocol_profile(ProtocolProfile::Legacy), || {
            built = true;
            Ok::<_, SessionError>(transport())
        });
    assert!(matches!(
        refused,
        Err(SessionError::Engine(cgka_traits::EngineError::Other(_)))
    ));
    assert!(!built, "a failed open must not build the transport");

    let mut opened_first = false;
    let (adapter, routing, key_packages) = transport();
    let runtime =
        AccountDeviceRuntime::open(config().protocol_profile(ProtocolProfile::Current), || {
            opened_first = path.exists();
            Ok::<_, SessionError>((adapter.clone(), routing, key_packages))
        })
        .unwrap();
    assert!(
        opened_first,
        "the session opens before the transport is built"
    );
    runtime.activate_transport(None).await.unwrap();
    assert_eq!(adapter.activations()[0].account_id, runtime.self_id());
}

#[tokio::test]
async fn publish_fresh_key_package_uses_directory_boundary() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot key package key").unwrap();
    let session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let publisher = RecordingKeyPackages::default();
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        session,
        RecordingAdapter::default(),
        policy,
        publisher.clone(),
    );

    let key_package = runtime.publish_fresh_key_package().await.unwrap();

    assert!(!key_package.bytes().is_empty());
    let publications = publisher.publications();
    assert_eq!(publications.len(), 1);
    assert_eq!(publications[0].account_id, runtime.session().self_id());
    assert_eq!(publications[0].key_package, key_package);
    assert_eq!(
        publications[0].endpoints,
        vec![TransportEndpoint("wss://keys.example".into())]
    );
    assert_eq!(
        runtime.durably_owned_key_packages().unwrap(),
        vec![key_package],
        "a generated package is local only when its OpenMLS private bundle is present"
    );
}

#[tokio::test]
async fn automatic_maintenance_publication_preserves_private_material_ownership() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot automatic kp ownership key").unwrap();
    let publisher = RecordingKeyPackages::default();
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        publisher.clone(),
    );

    runtime.run_due_maintenance().await.unwrap();

    let activity = runtime.take_maintenance_activity();
    assert_eq!(activity.key_package_attempts, 1);
    assert_eq!(activity.attempt_durations.len(), 1);
    assert!(activity.attempt_durations[0].key_package);
    assert!(!activity.attempt_durations[0].failed);
    assert!(
        runtime
            .take_maintenance_activity()
            .attempt_durations
            .is_empty()
    );
    let published = publisher.publications();
    assert_eq!(published.len(), 1);
    assert_eq!(
        runtime.durably_owned_key_packages().unwrap(),
        vec![published[0].key_package.clone()]
    );
}

#[tokio::test]
async fn publication_without_durable_slot_authority_fails_before_bundle_generation() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot missing slot key").unwrap();
    let session = session(database.clone(), &key, b"alice");
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://keys.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        session,
        RecordingAdapter::default(),
        policy,
        NoopKeyPackagePublisher,
    );

    let error = runtime.publish_fresh_key_package().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("provision a durable slot before publication")
    );
    drop(runtime);

    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    assert!(storage.stored_key_package_bundles().unwrap().is_empty());
    assert!(
        storage
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn publish_fresh_key_package_retries_the_same_durable_replacement() {
    // A prepared replacement is a durable publication obligation. A failed
    // attempt retains both the exact artifact and its private init key so a
    // retry cannot create a different externally visible package.
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp cleanup key").unwrap();
    let session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    // Fail the first attempt, succeed thereafter.
    let publisher = FlakyKeyPackages::new(1);
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        session,
        RecordingAdapter::default(),
        policy,
        publisher.clone(),
    );

    // First attempt: publisher fails, error propagates.
    let err = runtime
        .publish_fresh_key_package()
        .await
        .expect_err("publish failure must propagate");
    assert!(matches!(err, AccountError::KeyPackage(_)), "got {err:?}");

    // Retry: publication succeeds with the same prepared package.
    let key_package = runtime
        .publish_fresh_key_package()
        .await
        .expect("retry should publish successfully");
    assert!(!key_package.bytes().is_empty());

    let publications = publisher.publications();
    // One failed attempt + one successful attempt carry the same package,
    // slot, timestamp, and therefore the same signed artifact identity.
    assert_eq!(publications.len(), 2);
    assert_eq!(publications[0], publications[1]);
    assert_eq!(publications[1].key_package, key_package);
    assert_eq!(
        runtime.durably_owned_key_packages().unwrap(),
        vec![key_package],
        "publish failure and retry must retain the staged private bundle"
    );
}

#[tokio::test]
async fn unsigned_key_package_replacement_recovers_after_restart_without_changing_authorship() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot kp unsigned crash key").unwrap();
    let failing = PrepareFailsKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(10_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let random = Arc::new(TestRandom::new(7));
    let policy = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        policy.clone(),
        failing.clone(),
    )
    .with_maintenance_sources(wall.clone(), monotonic.clone(), random.clone());

    runtime
        .publish_fresh_key_package()
        .await
        .expect_err("injected signing failure must propagate");
    let prepared_before_crash = failing.preparations();
    assert_eq!(prepared_before_crash.len(), 1);
    let pending_before_crash = runtime
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .pending_replacement
        .unwrap();
    assert_eq!(
        runtime.durably_owned_key_packages().unwrap(),
        vec![pending_before_crash.key_package.clone()],
        "a failed publication remains locally owned"
    );
    assert!(pending_before_crash.signed_event.is_none());
    assert_eq!(
        pending_before_crash.authored_created_at,
        prepared_before_crash[0].created_at
    );
    drop(runtime);

    let succeeding = RecordingKeyPackages::default();
    let mut restarted = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        policy,
        succeeding.clone(),
    )
    .with_maintenance_sources(wall, monotonic, random);
    restarted
        .publish_fresh_key_package()
        .await
        .expect("restart must sign and publish the durable pending replacement");

    let published = succeeding.publications();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0], prepared_before_crash[0]);
    assert!(
        restarted
            .key_package_maintenance_status()
            .unwrap()
            .unwrap()
            .pending_replacement
            .is_none()
    );
    assert_eq!(
        restarted.durably_owned_key_packages().unwrap(),
        vec![published[0].key_package.clone()],
        "restart must preserve the private bundle used by the published event"
    );
}

#[tokio::test]
async fn missing_or_corrupt_private_bundle_is_not_reported_as_owned() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot missing private bundle key").unwrap();
    let mut runtime = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    );
    runtime.publish_fresh_key_package().await.unwrap();
    assert_eq!(runtime.durably_owned_key_packages().unwrap().len(), 1);
    drop(runtime);

    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let bundles = storage.stored_key_package_bundles().unwrap();
    assert_eq!(bundles.len(), 1);
    storage
        .delete_stored_key_package_bundle(&bundles[0].storage_key)
        .unwrap();
    drop(storage);

    let reopened = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    );
    assert!(
        reopened.durably_owned_key_packages().unwrap().is_empty(),
        "lifecycle metadata alone must not imply local ownership"
    );

    let corrupt_database = dir.path().join("corrupt.sqlite");
    let corrupt_key_text = "marmot corrupt private bundle key";
    let corrupt_key = SqlCipherKey::new(corrupt_key_text).unwrap();
    let mut corrupt_runtime = AccountDeviceRuntime::new(
        session(corrupt_database.clone(), &corrupt_key, b"corrupt-alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    );
    corrupt_runtime.publish_fresh_key_package().await.unwrap();
    assert_eq!(
        corrupt_runtime.durably_owned_key_packages().unwrap().len(),
        1
    );
    drop(corrupt_runtime);

    let connection = rusqlite::Connection::open(&corrupt_database).unwrap();
    connection
        .pragma_update(None, "key", corrupt_key_text)
        .unwrap();
    assert_eq!(
        connection
            .execute(
                "UPDATE openmls_values
                 SET value = x'00'
                 WHERE label = x'4b65795061636b616765'",
                [],
            )
            .unwrap(),
        1
    );
    drop(connection);

    let reopened_corrupt = AccountDeviceRuntime::new(
        session(corrupt_database, &corrupt_key, b"corrupt-alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    );
    assert!(
        reopened_corrupt
            .durably_owned_key_packages()
            .unwrap()
            .is_empty(),
        "corrupt private material must fail closed instead of inheriting lifecycle ownership"
    );
}

#[tokio::test]
async fn key_package_rotation_reuses_stable_slot_and_monotonically_advances_created_at() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp stable slot key").unwrap();
    let publisher = RecordingKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(20_000));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall,
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(11)),
    );

    let first = runtime.publish_fresh_key_package().await.unwrap();
    let second = runtime.publish_fresh_key_package().await.unwrap();
    let publications = publisher.publications();
    assert_eq!(publications.len(), 2);
    assert_eq!(publications[0].slot_id, publications[1].slot_id);
    assert_eq!(
        publications[1].created_at.0,
        publications[0].created_at.0 + 1
    );
    assert_ne!(first, second);

    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(lifecycle.retained_private_material.len(), 1);
    assert_eq!(
        lifecycle.retained_private_material[0].key_package,
        publications[0].key_package
    );
}

#[tokio::test]
async fn an_unannounced_key_package_never_reaches_the_slot() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp announcement gate key").unwrap();
    let publisher = RecordingKeyPackages::default();
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        publisher.clone(),
    );
    // A device group this device cannot read: nothing can announce there.
    runtime.set_key_package_announcement_group(Some(GroupId::new(vec![7; 16])));
    let error = runtime.publish_fresh_key_package().await.unwrap_err();
    assert!(matches!(error, AccountError::KeyPackageAnnouncementPending));
    assert!(publisher.publications().is_empty());
    let staged = runtime
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .pending_replacement
        .unwrap();
    // Maintenance makes no announcement it cannot, and publishes nothing.
    runtime.run_due_maintenance().await.unwrap();
    assert!(publisher.publications().is_empty());

    // With no device group, the same staged KeyPackage goes out.
    runtime.set_key_package_announcement_group(None);
    let published = runtime.publish_fresh_key_package().await.unwrap();
    assert_eq!(published, staged.key_package);
    assert_eq!(publisher.publications().len(), 1);
}

#[tokio::test]
async fn key_package_first_ack_promotes_then_paused_maintenance_finishes_exact_fanout() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp independent fanout key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let publisher = PartialFanoutKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(70_000));
    let routing = StaticTransportRouting::new(vec![]).key_package_endpoints(vec![
        TransportEndpoint("wss://keys-a.example".into()),
        TransportEndpoint("wss://keys-b.example".into()),
    ]);
    let mut runtime = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        routing.clone(),
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );

    runtime
        .publish_fresh_key_package()
        .await
        .expect("first relay acknowledgement promotes the replacement");
    let promoted = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert!(promoted.pending_replacement.is_none());
    assert_eq!(
        promoted
            .publication_targets
            .iter()
            .filter(|target| { target.state == cgka_traits::TransportFanoutAttemptState::Accepted })
            .count(),
        1
    );
    assert_eq!(
        promoted
            .publication_targets
            .iter()
            .filter(|target| {
                target.state == cgka_traits::TransportFanoutAttemptState::AttemptedFailed
            })
            .count(),
        1
    );

    drop(runtime);
    let mut restarted = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        routing,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );
    restarted.pause_maintenance();
    wall.set(70_030);
    restarted.run_due_maintenance().await.unwrap();
    let calls = publisher.publications();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].1, calls[1].1);
    assert_eq!(calls[0].0.slot_id, calls[1].0.slot_id);
    assert_eq!(calls[0].0.created_at, calls[1].0.created_at);
    assert_eq!(
        calls[1].0.endpoints,
        vec![TransportEndpoint("wss://keys-b.example".into())]
    );
    let completed = restarted.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(completed.phase, cgka_traits::MaintenancePhase::Complete);
    assert!(
        completed
            .publication_targets
            .iter()
            .all(|target| { target.state == cgka_traits::TransportFanoutAttemptState::Accepted })
    );
}

#[tokio::test]
async fn republish_key_package_resends_exact_authored_event_and_finishes_partial_fanout() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp republish key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let publisher = PartialFanoutKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(70_000));
    let routing = StaticTransportRouting::new(vec![]).key_package_endpoints(vec![
        TransportEndpoint("wss://keys-a.example".into()),
        TransportEndpoint("wss://keys-b.example".into()),
    ]);
    let mut runtime = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        routing.clone(),
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );

    runtime
        .publish_fresh_key_package()
        .await
        .expect("initial rotation promotes a current package");
    let promoted = runtime.key_package_maintenance_status().unwrap().unwrap();
    let authored_event = promoted.authored_signed_event.clone().unwrap();
    let current_ref = promoted.current_key_package_ref.clone().unwrap();
    let durable_bundle_count = runtime.durably_owned_key_packages().unwrap().len();
    wall.set(promoted.current_not_before.unwrap().0);

    runtime
        .republish_key_package()
        .await
        .expect("explicit republish must reuse the current authored event");
    let after_republish = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(after_republish.stable_slot_id, promoted.stable_slot_id);
    assert_eq!(
        after_republish.authored_signed_event,
        Some(authored_event.clone())
    );
    assert_eq!(
        after_republish.authored_event_id,
        promoted.authored_event_id
    );
    assert_eq!(
        after_republish.authored_event_created_at,
        promoted.authored_event_created_at
    );
    assert_eq!(
        after_republish.current_key_package_ref,
        Some(current_ref.clone())
    );
    assert!(after_republish.pending_replacement.is_none());
    assert_eq!(
        after_republish.retained_private_material,
        promoted.retained_private_material
    );
    assert_eq!(
        runtime.durably_owned_key_packages().unwrap().len(),
        durable_bundle_count,
        "republish must not mint or prune durable private bundles"
    );

    let calls = publisher.publications();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].1, calls[1].1);
    assert_eq!(calls[0].0.slot_id, calls[1].0.slot_id);
    assert_eq!(calls[0].0.created_at, calls[1].0.created_at);
    assert_eq!(
        calls[1].0.endpoints,
        vec![
            TransportEndpoint("wss://keys-a.example".into()),
            TransportEndpoint("wss://keys-b.example".into()),
        ]
    );
    let completed = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(completed.phase, cgka_traits::MaintenancePhase::Complete);
    assert!(
        completed
            .publication_targets
            .iter()
            .all(|target| { target.state == cgka_traits::TransportFanoutAttemptState::Accepted })
    );

    drop(runtime);
    let mut restarted = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        routing,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );
    restarted
        .republish_key_package()
        .await
        .expect("restart republish must reuse the durable authored event");
    let calls = publisher.publications();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].1, authored_event);
    assert_eq!(
        calls[2].0.endpoints,
        vec![
            TransportEndpoint("wss://keys-a.example".into()),
            TransportEndpoint("wss://keys-b.example".into()),
        ]
    );
    let after_restart = restarted.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(after_restart.stable_slot_id, promoted.stable_slot_id);
    assert_eq!(after_restart.authored_signed_event, Some(authored_event));
    assert_eq!(after_restart.authored_event_id, promoted.authored_event_id);
    assert_eq!(
        after_restart.authored_event_created_at,
        promoted.authored_event_created_at
    );
    assert_eq!(after_restart.current_key_package_ref, Some(current_ref));
    assert_eq!(
        after_restart.retained_private_material,
        promoted.retained_private_material
    );
    assert_eq!(
        restarted.durably_owned_key_packages().unwrap().len(),
        durable_bundle_count,
        "restart republish must not mint or prune durable private bundles"
    );
}

#[tokio::test]
async fn republish_key_package_rejects_pending_replacement_without_publishing() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot kp pending republish key").unwrap();
    let policy = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let initial_publisher = RecordingKeyPackages::default();
    let mut initial = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        policy.clone(),
        initial_publisher,
    );
    initial.publish_fresh_key_package().await.unwrap();
    drop(initial);

    let flaky = FlakyKeyPackages::new(1);
    let mut runtime = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        policy,
        flaky.clone(),
    );
    runtime
        .publish_fresh_key_package()
        .await
        .expect_err("replacement attempt must fail before acknowledgement");
    let before = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert!(before.pending_replacement.is_some());
    let durable_before = runtime.durably_owned_key_packages().unwrap();

    let error = runtime
        .republish_key_package()
        .await
        .expect_err("republish must not advance a pending replacement");
    assert!(matches!(error, AccountError::KeyPackageRotationInProgress));
    assert_eq!(
        flaky.publications().len(),
        1,
        "only the failed rotation attempt may publish"
    );
    let after = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(after, before);
    assert_eq!(
        runtime.durably_owned_key_packages().unwrap(),
        durable_before
    );
}

#[tokio::test]
async fn republish_key_package_falls_back_when_no_current_artifact_exists() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot kp no artifact republish key").unwrap();
    let publisher = RecordingKeyPackages::default();
    let policy = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let session = session(database, &key, b"alice");
    let slot = publisher
        .legacy_slot_id(&session.self_id())
        .unwrap()
        .unwrap();
    session
        .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(slot))
        .unwrap();
    let mut runtime = AccountDeviceRuntime::new(
        session,
        RecordingAdapter::default(),
        policy,
        publisher.clone(),
    );

    let key_package = runtime
        .republish_key_package()
        .await
        .expect("republish must fall back to fresh publication");
    assert!(!key_package.bytes().is_empty());
    let publications = publisher.publications();
    assert_eq!(publications.len(), 1);
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(
        lifecycle.current_key_package_ref,
        Some(
            hex::decode(
                cgka_engine::key_package::key_package_metadata(&key_package)
                    .unwrap()
                    .key_package_ref_hex
            )
            .unwrap()
        )
    );
    assert!(lifecycle.pending_replacement.is_none());
    assert!(lifecycle.authored_signed_event.is_some());
}

#[tokio::test]
async fn republish_key_package_reuses_current_artifact_when_refresh_is_due() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp refresh due republish key").unwrap();
    let publisher = RecordingKeyPackages::default();
    // The KeyPackage's lifetime comes from the system clock.
    let wall = Arc::new(TestWallClock::new(unix_now()));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(17)),
    );

    let first = runtime.publish_fresh_key_package().await.unwrap();
    let before = runtime.key_package_maintenance_status().unwrap().unwrap();
    let durable_before = runtime.durably_owned_key_packages().unwrap();
    let refresh_at = before.refresh_at.unwrap();
    wall.set(refresh_at.0);

    let second = runtime.republish_key_package().await.unwrap();
    let publications = publisher.publications();
    assert_eq!(publications.len(), 2);
    assert_eq!(first, second);
    assert_eq!(publications[0], publications[1]);
    let after = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(
        after.current_key_package_ref,
        before.current_key_package_ref
    );
    assert_eq!(after.authored_event_id, before.authored_event_id);
    assert_eq!(
        after.authored_event_created_at,
        before.authored_event_created_at
    );
    assert_eq!(after.authored_signed_event, before.authored_signed_event);
    assert_eq!(
        after.retained_private_material,
        before.retained_private_material
    );
    assert_eq!(
        runtime.durably_owned_key_packages().unwrap(),
        durable_before,
        "refresh-due republish must not mint or prune durable private bundles"
    );
}

#[tokio::test]
async fn republish_key_package_falls_back_when_current_ref_is_consumed() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp consumed republish key").unwrap();
    let publisher = RecordingKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(90_000));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(17)),
    );

    let first = runtime.publish_fresh_key_package().await.unwrap();
    let mut lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    let consumed_ref = lifecycle.current_key_package_ref.clone().unwrap();
    lifecycle.last_consumed_key_package_ref = Some(consumed_ref.clone());
    lifecycle.last_consumed_at = Some(Timestamp(42));
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();
    wall.set(lifecycle.current_not_before.unwrap().0);

    let second = runtime.republish_key_package().await.unwrap();
    let publications = publisher.publications();
    assert_eq!(publications.len(), 2);
    assert_ne!(first, second);
    let after = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_ne!(after.current_key_package_ref, Some(consumed_ref.clone()));
    assert!(after.last_consumed_key_package_ref.is_none());
    let [retained] = after.retained_private_material.as_slice() else {
        panic!("the consumed package is retained for its retention window");
    };
    assert_eq!(retained.key_package_ref, consumed_ref);
    assert!(retained.consumed);
    assert_eq!(
        retained.delete_at().0,
        retained.replaced_at.0 + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS
    );
}

#[tokio::test]
async fn republish_key_package_reconciles_authoritative_targets_across_restart() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp routing reconcile key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let publisher = PartialFanoutKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(70_000));
    let initial_routing = StaticTransportRouting::new(vec![]).key_package_endpoints(vec![
        TransportEndpoint("wss://keys-a.example".into()),
        TransportEndpoint("wss://keys-b.example".into()),
    ]);
    let mut runtime = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        initial_routing,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );

    runtime.publish_fresh_key_package().await.unwrap();
    let promoted = runtime.key_package_maintenance_status().unwrap().unwrap();
    wall.set(promoted.current_not_before.unwrap().0);
    let authored_event = promoted.authored_signed_event.clone().unwrap();
    drop(runtime);

    let updated_routing = StaticTransportRouting::new(vec![]).key_package_endpoints(vec![
        TransportEndpoint("wss://keys-a.example".into()),
        TransportEndpoint("wss://keys-c.example".into()),
    ]);
    let mut restarted = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        updated_routing,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall,
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );
    restarted.republish_key_package().await.unwrap();

    let calls = publisher.publications();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].1, authored_event);
    assert_eq!(
        calls[1].0.endpoints,
        vec![
            TransportEndpoint("wss://keys-a.example".into()),
            TransportEndpoint("wss://keys-c.example".into()),
        ]
    );
    let completed = restarted.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(completed.phase, cgka_traits::MaintenancePhase::Complete);
    let removed = completed
        .publication_targets
        .iter()
        .find(|target| target.endpoint == TransportEndpoint("wss://keys-b.example".into()))
        .expect("removed endpoint history must be retained");
    assert_eq!(
        removed.state,
        cgka_traits::TransportFanoutAttemptState::PolicyProhibited
    );
    let reauthorized = completed
        .publication_targets
        .iter()
        .find(|target| target.endpoint == TransportEndpoint("wss://keys-c.example".into()))
        .expect("new authoritative endpoint must be tracked");
    assert_eq!(
        reauthorized.state,
        cgka_traits::TransportFanoutAttemptState::Accepted
    );
}

#[tokio::test]
async fn republish_key_package_reauthorizes_previously_removed_endpoint() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp routing reauthorize key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let publisher = RecordingKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(70_000));
    let two_targets = StaticTransportRouting::new(vec![]).key_package_endpoints(vec![
        TransportEndpoint("wss://keys-a.example".into()),
        TransportEndpoint("wss://keys-b.example".into()),
    ]);
    let mut runtime = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        two_targets,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );
    runtime.publish_fresh_key_package().await.unwrap();
    let promoted = runtime.key_package_maintenance_status().unwrap().unwrap();
    wall.set(promoted.current_not_before.unwrap().0);
    drop(runtime);

    let one_target = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys-a.example".into())]);
    let mut removed = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        one_target,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );
    removed.republish_key_package().await.unwrap();
    let prohibited = removed
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .publication_targets
        .iter()
        .find(|target| target.endpoint == TransportEndpoint("wss://keys-b.example".into()))
        .expect("removed endpoint must remain durable")
        .state;
    assert_eq!(
        prohibited,
        cgka_traits::TransportFanoutAttemptState::PolicyProhibited
    );
    drop(removed);

    let mut restored = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]).key_package_endpoints(vec![
            TransportEndpoint("wss://keys-a.example".into()),
            TransportEndpoint("wss://keys-b.example".into()),
        ]),
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall,
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );
    restored.republish_key_package().await.unwrap();
    let restored_lifecycle = restored.key_package_maintenance_status().unwrap().unwrap();
    let reauthorized = restored_lifecycle
        .publication_targets
        .iter()
        .find(|target| target.endpoint == TransportEndpoint("wss://keys-b.example".into()))
        .expect("reauthorized endpoint must be retained");
    assert_eq!(
        reauthorized.state,
        cgka_traits::TransportFanoutAttemptState::Accepted
    );
    assert_eq!(reauthorized.attempt_count, 1);
    assert!(reauthorized.failure_code.is_none());
}

#[tokio::test]
async fn republish_key_package_persists_policy_removal_when_no_targets_remain() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp empty routing republish key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let publisher = RecordingKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(70_000));
    let initial_routing = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        initial_routing,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );
    runtime.publish_fresh_key_package().await.unwrap();
    let promoted = runtime.key_package_maintenance_status().unwrap().unwrap();
    wall.set(promoted.current_not_before.unwrap().0);
    drop(runtime);

    let mut no_targets = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]).key_package_endpoints(vec![]),
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall,
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(23)),
    );

    no_targets
        .republish_key_package()
        .await
        .expect_err("republish without authoritative targets must fail");
    assert_eq!(
        publisher.publications().len(),
        1,
        "empty policy must not trigger a publication"
    );
    let lifecycle = no_targets
        .key_package_maintenance_status()
        .unwrap()
        .unwrap();
    assert!(lifecycle.publication_targets.iter().all(|target| {
        target.state == cgka_traits::TransportFanoutAttemptState::PolicyProhibited
            && target.failure_code.as_deref() == Some("endpoint_removed_from_policy")
    }));
}

#[tokio::test]
async fn key_package_expiry_sweep_deletes_private_material_while_network_maintenance_is_paused() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp paused expiry key").unwrap();
    let wall = Arc::new(TestWallClock::new(80_000));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(29)),
    );

    runtime.publish_fresh_key_package().await.unwrap();
    let not_after = runtime
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .current_not_after
        .unwrap();

    runtime.pause_maintenance();
    wall.set(not_after.0);
    assert_eq!(
        runtime
            .sweep_expired_key_package_private_material()
            .unwrap(),
        1
    );

    let expired = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert!(expired.current_key_package.is_none());
    assert!(expired.current_key_package_ref.is_none());
    assert!(expired.authored_signed_event.is_none());
    assert!(expired.publication_targets.is_empty());
    assert!(runtime.key_package_network_maintenance_due().unwrap());
}

#[tokio::test]
async fn key_package_rotation_blocks_when_clock_rollback_exceeds_future_skew_allowance() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp rollback key").unwrap();
    let publisher = RecordingKeyPackages::default();
    let wall = Arc::new(TestWallClock::new(50_000));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(19)),
    );

    runtime.publish_fresh_key_package().await.unwrap();
    wall.set(1);
    let error = runtime
        .publish_fresh_key_package()
        .await
        .expect_err("large rollback must not escape through a new routine slot");
    assert!(matches!(error, AccountError::ClockSkewBlocked));
    assert_eq!(publisher.publications().len(), 1);
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(
        lifecycle.phase,
        cgka_traits::MaintenancePhase::ClockSkewBlocked
    );
    assert!(lifecycle.pending_replacement.is_none());
}

#[tokio::test]
async fn consumed_last_resort_private_material_outlives_replacement_for_retention_window() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot consumed kp lifecycle key").unwrap();
    let initial_publisher = RecordingKeyPackages::default();
    let initial_policy = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let mut initial = AccountDeviceRuntime::new(
        session(alice_database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        initial_policy.clone(),
        initial_publisher.clone(),
    );
    let old_key_package = initial.publish_fresh_key_package().await.unwrap();
    let alice_id = initial.session().self_id();
    drop(initial);

    // These invites are all prepared while the old last-resort KeyPackage is
    // still publicly discoverable.
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let mut carol = session(dir.path().join("carol.sqlite"), &key, b"carol");
    let mut dave = session(dir.path().join("dave.sqlite"), &key, b"dave");
    let mut erin = session(dir.path().join("erin.sqlite"), &key, b"erin");
    let bob_welcome =
        welcome_for_key_package(&mut bob, &alice_id, old_key_package.clone(), "bob invite").await;
    let carol_welcome = welcome_for_key_package(
        &mut carol,
        &alice_id,
        old_key_package.clone(),
        "carol invite",
    )
    .await;
    let dave_welcome =
        welcome_for_key_package(&mut dave, &alice_id, old_key_package.clone(), "dave invite").await;
    let erin_welcome =
        welcome_for_key_package(&mut erin, &alice_id, old_key_package.clone(), "erin invite").await;

    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let replacement_publisher = FlakyKeyPackages::new(1);
    let mut runtime = AccountDeviceRuntime::new(
        session(alice_database, &key, b"alice"),
        RecordingAdapter::default(),
        initial_policy,
        replacement_publisher,
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(31)),
    );
    runtime.session_mut().ingest(bob_welcome).await.unwrap();
    runtime
        .publish_fresh_key_package()
        .await
        .expect_err("first replacement attempt is intentionally unacknowledged");

    // A Welcome already in flight remains processable for as long as the
    // replacement publication has not been acknowledged.
    runtime
        .session_mut()
        .ingest(carol_welcome)
        .await
        .expect("old private material must survive a pending replacement");

    runtime
        .publish_fresh_key_package()
        .await
        .expect("replacement acknowledgement must promote atomically");
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert!(lifecycle.last_consumed_key_package_ref.is_none());
    let retained = lifecycle
        .retained_private_material
        .iter()
        .find(|material| material.key_package == old_key_package)
        .expect("consumed material outlives its acknowledged replacement");
    assert!(retained.consumed);
    assert_eq!(
        retained.delete_at().0,
        now + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS
    );

    // An inviter that fetched the old publication before the replacement
    // reached it can still be joined inside the retention window (mdk#2344).
    wall.set(now + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS - 1);
    assert_eq!(
        runtime
            .sweep_expired_key_package_private_material()
            .unwrap(),
        0
    );
    let late = runtime
        .session_mut()
        .ingest(dave_welcome)
        .await
        .expect("a late Welcome is processed inside the retention window");
    assert!(matches!(
        late.outcome,
        cgka_traits::IngestOutcome::Processed
    ));

    // Once the window has passed the old init key is deleted, so another
    // prebuilt Welcome cannot consume it.
    wall.set(now + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS);
    assert_eq!(
        runtime
            .sweep_expired_key_package_private_material()
            .unwrap(),
        1
    );
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert!(
        lifecycle
            .retained_private_material
            .iter()
            .all(|material| material.key_package != old_key_package)
    );
    assert!(
        !runtime
            .durably_owned_key_packages()
            .unwrap()
            .contains(&old_key_package),
        "the sweep deletes the private bundle, not only its lifecycle entry"
    );
    let rejected = runtime
        .session_mut()
        .ingest(erin_welcome)
        .await
        .expect("missing private material is a classified rejection");
    assert!(matches!(
        rejected.outcome,
        cgka_traits::IngestOutcome::Ignored {
            category: cgka_traits::ingest::InputRejectionCategory::MissingWelcomeKeyPackage
        }
    ));
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key_package_ref(key_package: &cgka_traits::engine::KeyPackage) -> Vec<u8> {
    hex::decode(
        cgka_engine::key_package::key_package_metadata(key_package)
            .unwrap()
            .key_package_ref_hex,
    )
    .unwrap()
}

fn retained_entry(
    lifecycle: &cgka_traits::KeyPackageLifecycleState,
    key_package: &cgka_traits::engine::KeyPackage,
) -> cgka_traits::RetainedKeyPackagePrivateMaterial {
    lifecycle
        .retained_private_material
        .iter()
        .find(|material| &material.key_package == key_package)
        .expect("replaced package is retained")
        .clone()
}

#[tokio::test]
async fn delayed_welcome_for_replaced_key_package_keeps_current_consumption() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp delayed retained welcome key").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(37)),
    );
    let alice_id = runtime.session().self_id();
    let first = runtime.publish_fresh_key_package().await.unwrap();
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let late_welcome =
        welcome_for_key_package(&mut bob, &alice_id, first.clone(), "late invite").await;
    let second = runtime.publish_fresh_key_package().await.unwrap();
    let mut carol = session(dir.path().join("carol.sqlite"), &key, b"carol");
    let current_welcome =
        welcome_for_key_package(&mut carol, &alice_id, second.clone(), "current invite").await;

    // The current package is consumed first, then a Welcome built from the
    // replaced one arrives, both before the next replacement is acknowledged.
    for welcome in [current_welcome, late_welcome] {
        let ingested = runtime.session_mut().ingest(welcome).await.unwrap();
        assert!(matches!(
            ingested.outcome,
            cgka_traits::IngestOutcome::Processed
        ));
    }
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(
        lifecycle.last_consumed_key_package_ref,
        Some(key_package_ref(&second)),
        "the delayed Welcome must not replace the current package's marker"
    );
    assert!(retained_entry(&lifecycle, &first).consumed);
    let due_at = runtime
        .maintenance_due(&[])
        .unwrap()
        .at
        .expect("consumed current KeyPackage must schedule a jittered replacement");
    wall.set(due_at.0);
    assert!(runtime.key_package_network_maintenance_due().unwrap());

    let replace_at = due_at.0;
    runtime.publish_fresh_key_package().await.unwrap();
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    let replaced = retained_entry(&lifecycle, &second);
    assert!(replaced.consumed);
    assert_eq!(
        replaced.delete_at().0,
        replace_at + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS
    );

    wall.set(replace_at + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS);
    assert_eq!(
        runtime
            .sweep_expired_key_package_private_material()
            .unwrap(),
        2
    );
    let owned = runtime.durably_owned_key_packages().unwrap();
    assert!(!owned.contains(&first));
    assert!(!owned.contains(&second));
}

#[tokio::test]
async fn publish_migrates_a_legacy_retained_consumption_marker_before_clearing_it() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp legacy marker key").unwrap();
    let now = unix_now();
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(now)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(41)),
    );
    let first = runtime.publish_fresh_key_package().await.unwrap();
    let second = runtime.publish_fresh_key_package().await.unwrap();

    // Before retained packages recorded their own consumption, a delayed
    // Welcome for one left the shared marker naming it.
    let mut lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    lifecycle.last_consumed_key_package_ref = Some(key_package_ref(&first));
    lifecycle.last_consumed_at = Some(Timestamp(now));
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();

    runtime.publish_fresh_key_package().await.unwrap();
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    let migrated = retained_entry(&lifecycle, &first);
    assert!(migrated.consumed);
    assert_eq!(
        migrated.delete_at().0,
        migrated.replaced_at.0 + cgka_traits::KEY_PACKAGE_REPLACEMENT_GRACE_SECS
    );
    assert!(!retained_entry(&lifecycle, &second).consumed);
    assert!(lifecycle.last_consumed_key_package_ref.is_none());
}

#[tokio::test]
async fn welcome_for_current_package_migrates_a_legacy_retained_marker_first() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp legacy marker ingest key").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(43)),
    );
    let alice_id = runtime.session().self_id();
    let first = runtime.publish_fresh_key_package().await.unwrap();
    let second = runtime.publish_fresh_key_package().await.unwrap();
    let mut lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    lifecycle.last_consumed_key_package_ref = Some(key_package_ref(&first));
    lifecycle.last_consumed_at = Some(Timestamp(now));
    runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();

    // A Welcome for the current package lands before any sweep or
    // publication could migrate the old record's marker.
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let welcome = welcome_for_key_package(&mut bob, &alice_id, second.clone(), "current").await;
    runtime.session_mut().ingest(welcome).await.unwrap();
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert!(retained_entry(&lifecycle, &first).consumed);
    assert_eq!(
        lifecycle.last_consumed_key_package_ref,
        Some(key_package_ref(&second))
    );

    let delete_at = retained_entry(&lifecycle, &first).delete_at();
    wall.set(delete_at.0);
    assert_eq!(
        runtime
            .sweep_expired_key_package_private_material()
            .unwrap(),
        1
    );
    assert!(
        !runtime
            .durably_owned_key_packages()
            .unwrap()
            .contains(&first)
    );
}

#[tokio::test]
async fn pending_replacement_consumed_before_acknowledgement_is_due_after_promotion() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot kp consumed pending key").unwrap();
    let policy = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let mut initial = AccountDeviceRuntime::new(
        session(alice_database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        policy.clone(),
        RecordingKeyPackages::default(),
    );
    let first = initial.publish_fresh_key_package().await.unwrap();
    let alice_id = initial.session().self_id();
    drop(initial);

    let wall = Arc::new(TestWallClock::new(unix_now()));
    let mut runtime = AccountDeviceRuntime::new(
        session(alice_database, &key, b"alice"),
        RecordingAdapter::default(),
        policy,
        FlakyKeyPackages::new(1),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    runtime
        .publish_fresh_key_package()
        .await
        .expect_err("first replacement attempt is intentionally unacknowledged");
    let pending = runtime
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .pending_replacement
        .unwrap()
        .key_package;

    // The unacknowledged replacement may already be on a relay.
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let welcome = welcome_for_key_package(&mut bob, &alice_id, pending.clone(), "pending").await;
    runtime.session_mut().ingest(welcome).await.unwrap();
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert!(lifecycle.last_consumed_key_package_ref.is_none());
    assert!(
        lifecycle
            .pending_replacement
            .as_ref()
            .unwrap()
            .consumed_at
            .is_some()
    );

    runtime.publish_fresh_key_package().await.unwrap();
    let lifecycle = runtime.key_package_maintenance_status().unwrap().unwrap();
    assert_eq!(
        lifecycle.last_consumed_key_package_ref,
        Some(key_package_ref(&pending))
    );
    assert!(!retained_entry(&lifecycle, &first).consumed);
    let due_at = runtime
        .maintenance_due(&[])
        .unwrap()
        .at
        .expect("promoted consumed KeyPackage must schedule a jittered replacement");
    wall.set(due_at.0);
    assert!(runtime.key_package_network_maintenance_due().unwrap());
}

#[tokio::test]
async fn publish_fresh_key_package_retains_bundle_when_publish_fails_after_exposure() {
    // mdk#160 adversarial review: the orphan-cleanup must NOT prune the
    // private bundle when the publisher fails *after* the KeyPackage may already
    // be externally exposed (e.g. the production AppKeyPackagePublisher publishes
    // to a relay first, then fails on a local cache write). Pruning there would
    // leave a remotely discoverable but unjoinable KeyPackage: an inviter could
    // build a Welcome against the published event, but this account could never
    // join because the matching private bundle was deleted.
    //
    // This test proves retention end-to-end: after an exposed publish failure,
    // a peer builds a real group + Welcome against the just-generated KeyPackage,
    // and the account successfully joins it — which is only possible if the
    // private bundle survived in storage.
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp exposed retain key").unwrap();
    let publisher = ExposedThenFailsKeyPackages::default();
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let mut alice_runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        policy,
        publisher.clone(),
    );

    // Publication fails after exposure; the error propagates but the bundle is
    // retained rather than pruned.
    let err = alice_runtime
        .publish_fresh_key_package()
        .await
        .expect_err("exposed publish failure must propagate");
    assert!(matches!(err, AccountError::KeyPackage(_)), "got {err:?}");

    // Recover the exact KeyPackage that was generated (and exposed). The
    // publisher recorded it on the failed attempt.
    let publications = publisher.publications();
    assert_eq!(publications.len(), 1);
    let alice_kp = publications[0].key_package.clone();

    // A peer builds a real group + Welcome against Alice's published KeyPackage.
    let mut bob_session = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let created = bob_session
        .create_group(CreateGroupRequest {
            name: "retained-bundle group".into(),
            description: "".into(),
            members: vec![alice_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome = match &created.effects.publish[0] {
        PublishWork::GroupCreated { welcomes, pending } => {
            let welcomes = seal_and_bind(&mut bob_session, welcomes).await;
            bob_session.confirm_published(*pending).await.unwrap();
            welcomes
                .iter()
                .find(|msg| {
                    matches!(
                        &msg.envelope,
                        TransportEnvelope::Welcome { recipient }
                            if recipient == &alice_runtime.session().self_id()
                    )
                })
                .cloned()
                .expect("welcome addressed to alice")
        }
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };

    // Alice joins via the Welcome. This succeeds ONLY because the private bundle
    // was retained: if the cleanup had pruned it, OpenMLS would find no matching
    // KeyPackage for the Welcome's hash ref and the join would fail.
    let joined = alice_runtime
        .session_mut()
        .ingest(welcome)
        .await
        .expect("join must succeed because the private bundle was retained");
    assert!(
        joined.effects.events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupJoined { group_id, .. } if group_id == &created.group_id
        )),
        "expected GroupJoined event, got {:?}",
        joined.effects.events
    );
    assert_eq!(
        alice_runtime
            .session()
            .members(&created.group_id)
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn post_join_rotation_does_not_block_application_send_and_returns_disposition() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot post join send key").unwrap();
    let mut alice = session(alice_database.clone(), &key, b"alice");
    let alice_kp = alice.fresh_key_package().await.unwrap();
    let alice_id = alice.self_id();
    let alice_hex = hex::encode(alice_id.as_slice());
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let created = bob
        .create_group(CreateGroupRequest {
            name: "post-join pending send".into(),
            description: String::new(),
            members: vec![alice_kp],
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let welcome = match &created.effects.publish[0] {
        PublishWork::GroupCreated { welcomes, pending } => {
            let welcomes = seal_and_bind(&mut bob, welcomes).await;
            bob.confirm_published(*pending).await.unwrap();
            welcomes
                .iter()
                .find(|message| {
                    matches!(
                        &message.envelope,
                        TransportEnvelope::Welcome { recipient } if recipient == &alice_id
                    )
                })
                .unwrap()
                .clone()
        }
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.ingest(welcome.clone()).await.unwrap();
    alice
        .ingest(welcome)
        .await
        .expect("Welcome replay is classified without duplicating maintenance");
    let group_id = created.group_id;
    let obligations = alice.maintenance_obligations().unwrap();
    assert_eq!(obligations.len(), 1);
    assert_eq!(
        obligations[0].trigger,
        cgka_traits::MaintenanceTrigger::PostJoin
    );
    assert_eq!(obligations[0].phase, cgka_traits::MaintenancePhase::CatchUp);
    let joined_at = obligations[0].created_at.0;
    drop(alice);

    let wall = Arc::new(TestWallClock::new(joined_at.saturating_add(1)));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let mut runtime = AccountDeviceRuntime::new(
        session(alice_database, &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]).with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![TransportEndpoint("wss://group.example".into())],
        ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(31)),
    );
    runtime
        .mark_post_join_subscription_installed(&group_id)
        .unwrap();
    let first_deadline = runtime.maintenance_status(&group_id).unwrap().obligations[0]
        .eose_deadline_at
        .unwrap();
    wall.set(joined_at.saturating_add(100));
    runtime
        .mark_post_join_subscription_installed(&group_id)
        .unwrap();
    assert_eq!(
        runtime.maintenance_status(&group_id).unwrap().obligations[0].eose_deadline_at,
        Some(first_deadline),
        "restart/reinstallation must not extend the persisted EOSE deadline"
    );

    wall.set(first_deadline.0);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.maintenance_status(&group_id).unwrap().obligations[0].phase,
        cgka_traits::MaintenancePhase::EoseTimeout
    );

    let effects = runtime
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice_hex, b"send while rotation is pending"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .expect("post-join maintenance must not block application sends");
    assert_eq!(
        effects.maintenance_disposition,
        cgka_traits::SendMaintenanceDisposition::PostJoinRotationPendingRetryable
    );
    assert_eq!(effects.published_app_messages.len(), 1);

    runtime.mark_post_join_eose(&group_id).unwrap();
    let grace = runtime.maintenance_status(&group_id).unwrap().obligations[0].clone();
    assert_eq!(grace.phase, cgka_traits::MaintenancePhase::Grace);
    wall.set(grace.grace_until.unwrap().0);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.maintenance_status(&group_id).unwrap().obligations[0].phase,
        cgka_traits::MaintenancePhase::Quiet
    );

    monotonic.set_millis(60_000);
    wall.set(wall.now().0.saturating_add(60));
    runtime.run_due_maintenance().await.unwrap();
    let jitter = runtime.maintenance_status(&group_id).unwrap().obligations[0].clone();
    assert_eq!(jitter.phase, cgka_traits::MaintenancePhase::Jitter);
    wall.set(jitter.not_before.unwrap().0);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.maintenance_status(&group_id).unwrap().obligations[0].phase,
        cgka_traits::MaintenancePhase::Complete
    );
}

/// A Welcome join owes a history fetch named by its post-join obligation; a
/// created group owes none. A commit neither ends the fetch nor is changed by
/// it, and an unfetched fetch ends only once the deadline its installation
/// set has passed.
#[tokio::test]
async fn a_post_join_history_fetch_outlives_commits_until_its_deadline() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot post join history key").unwrap();
    let mut alice = session(alice_database.clone(), &key, b"alice");
    let alice_kp = alice.fresh_key_package().await.unwrap();
    let alice_id = alice.self_id();
    let mut bob = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let created = bob
        .create_group(CreateGroupRequest {
            name: "post-join history".into(),
            description: String::new(),
            members: vec![alice_kp],
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();
    let welcome = match &created.effects.publish[0] {
        PublishWork::GroupCreated { welcomes, pending } => {
            let welcomes = seal_and_bind(&mut bob, welcomes).await;
            bob.confirm_published(*pending).await.unwrap();
            welcomes
                .iter()
                .find(|message| {
                    matches!(
                        &message.envelope,
                        TransportEnvelope::Welcome { recipient } if recipient == &alice_id
                    )
                })
                .unwrap()
                .clone()
        }
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    assert_eq!(
        bob.group_maintenance(&group_id)
            .unwrap()
            .and_then(|state| state.post_join_history),
        None,
        "a created group fetches no history"
    );
    alice.ingest(welcome).await.unwrap();
    let obligation = alice.maintenance_obligations().unwrap().remove(0);
    drop(alice);

    let wall = Arc::new(TestWallClock::new(
        obligation.created_at.0.saturating_add(1),
    ));
    let mut runtime = AccountDeviceRuntime::new(
        session(alice_database, &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]).with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![TransportEndpoint("wss://group.example".into())],
        ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(31)),
    );
    assert_eq!(
        runtime.post_join_history_fetch(&group_id).unwrap(),
        Some(cgka_traits::PostJoinHistoryFetch::new(
            obligation.id.clone()
        ))
    );

    // A commit before the fetch's subscription is installed.
    runtime.note_valid_state_bearing_input(&group_id).unwrap();
    let quiet = runtime.maintenance_status(&group_id).unwrap().obligations[0].clone();
    assert_eq!(quiet.phase, cgka_traits::MaintenancePhase::Quiet);
    assert_eq!(
        runtime.start_post_join_history_fetch(&group_id).unwrap(),
        Some(obligation.id.clone())
    );
    let deadline = runtime
        .post_join_history_fetch(&group_id)
        .unwrap()
        .unwrap()
        .deadline_at
        .unwrap();
    assert_eq!(
        deadline.0,
        wall.now()
            .0
            .saturating_add(MaintenanceTiming::default().eose_timeout.as_secs())
    );
    assert_eq!(
        runtime
            .expire_post_join_history_fetch(&group_id, &obligation.id)
            .unwrap(),
        None,
        "an unfetched fetch goes on until its deadline"
    );
    assert_eq!(
        runtime
            .finish_post_join_history_fetch(&group_id, &MessageId::new(vec![1; 32]))
            .unwrap(),
        None,
        "another copy's fetch cannot end this one"
    );

    wall.set(deadline.0);
    let completion = runtime
        .expire_post_join_history_fetch(&group_id, &obligation.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        completion,
        cgka_traits::PostJoinHistoryFetchCompletion {
            outcome: cgka_traits::PostJoinHistoryFetchOutcome::DeadlineExpired,
            completed_at_ms: deadline.0.saturating_mul(1_000),
        }
    );
    assert_eq!(
        runtime.start_post_join_history_fetch(&group_id).unwrap(),
        None,
        "an ended fetch is not installed again"
    );
    assert_eq!(
        runtime
            .finish_post_join_history_fetch(&group_id, &obligation.id)
            .unwrap(),
        None
    );
    assert_eq!(
        runtime
            .post_join_history_fetch(&group_id)
            .unwrap()
            .unwrap()
            .completion,
        Some(completion)
    );
    assert_eq!(
        runtime.maintenance_status(&group_id).unwrap().obligations[0],
        quiet,
        "the fetch leaves the self-update obligation alone"
    );
}

#[tokio::test]
async fn create_group_publishes_welcome_and_confirms_pending_on_ack() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot create group key").unwrap();
    let mut bob_session = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let bob_id = bob_session.self_id();
    let session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let adapter = RecordingAdapter::default();
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_inbox_route(
                bob_id,
                vec![TransportEndpoint("wss://bob-inbox.example".into())],
            );
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    let (group_id, effects) = runtime
        .create_group(CreateGroupRequest {
            name: "runtime group".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    assert_eq!(effects.failures, Vec::new());
    assert_eq!(effects.pending.len(), 1);
    assert!(matches!(
        effects.pending[0],
        PendingResolution::Confirmed { .. }
    ));
    assert_eq!(
        effects.events,
        vec![GroupEvent::GroupCreated {
            group_id: group_id.clone()
        }]
    );
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 1);
    assert_eq!(runtime.own_leaf_index(&group_id).unwrap(), 0);
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 1);
    assert_eq!(
        publishes[0].target.endpoints(),
        &[TransportEndpoint("wss://bob-inbox.example".into())]
    );
}

/// A group the engine cannot serve yet must not stop periodic maintenance for
/// every group behind it in the listing. A deferred open seeds every stored
/// group into `live_group_ids` while `group_maintenance` still fails closed
/// with the retryable `GroupNotHydrated`, so the per-group leg has to skip
/// that group and keep sweeping.
#[tokio::test]
async fn unhydrated_group_does_not_abort_periodic_maintenance_for_other_groups() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot unhydrated sweep key").unwrap();
    let mut initial = AccountDeviceRuntime::new(
        current_session(database.clone(), &key, b"alice-unhydrated-sweep"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    for name in ["first enrolled group", "second enrolled group"] {
        initial
            .create_group(CreateGroupRequest {
                name: name.into(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components: Vec::new(),
                initial_admins: Vec::new(),
            })
            .await
            .unwrap();
    }
    drop(initial);

    // Promote only the second listed group, so the sweep meets a
    // seeded-but-unhydrated group ahead of one whose rotation it owes.
    let mut reopened = deferred_current_session(&database, &key, b"alice-unhydrated-sweep");
    let listed = reopened.live_group_ids().unwrap();
    assert_eq!(listed.len(), 2);
    let (unhydrated, live) = (listed[0].clone(), listed[1].clone());
    assert!(reopened.ensure_group_hydrated(&live).unwrap());
    assert_eq!(reopened.unhydrated_group_ids(), vec![unhydrated]);

    let mut runtime = AccountDeviceRuntime::new(
        reopened,
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(31)),
    );

    runtime.run_due_maintenance().await.unwrap();

    assert!(
        runtime
            .session()
            .group_maintenance(&live)
            .unwrap()
            .unwrap()
            .next_periodic_rotation_at
            .is_some(),
        "the sweep must still schedule the live group's next rotation"
    );
}

/// The obligation leg of the sweep reads an account-wide table with no
/// liveness filter, and both of its group-scoped reads (the paused
/// prepared-evolution probe and the `PendingPublication`/`Retry` lookup) go
/// through the engine's live gate. An obligation minted against a group the
/// engine will not serve — a seeded-but-unhydrated copy, or a permanently
/// quarantined one — must therefore skip, not abort the leg for every
/// obligation sorted behind it.
#[tokio::test]
async fn unhydrated_group_obligation_does_not_abort_the_sweep_for_other_groups() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot unhydrated obligation key").unwrap();
    let mut initial = AccountDeviceRuntime::new(
        current_session(database.clone(), &key, b"alice-unhydrated-obligation"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    for name in ["first enrolled group", "second enrolled group"] {
        initial
            .create_group(CreateGroupRequest {
                name: name.into(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components: Vec::new(),
                initial_admins: Vec::new(),
            })
            .await
            .unwrap();
    }
    drop(initial);

    let mut reopened = deferred_current_session(&database, &key, b"alice-unhydrated-obligation");
    let listed = reopened.live_group_ids().unwrap();
    assert_eq!(listed.len(), 2);
    let (unhydrated, live) = (listed[0].clone(), listed[1].clone());
    assert!(reopened.ensure_group_hydrated(&live).unwrap());
    assert_eq!(reopened.unhydrated_group_ids(), vec![unhydrated.clone()]);

    // The stuck obligation is created first, so the created_at sort puts it
    // ahead of the one the sweep owes real work.
    let stuck = cgka_traits::MessageId::new(vec![9; 32]);
    let advancing = cgka_traits::MessageId::new(vec![11; 32]);
    reopened
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: stuck.clone(),
            group_id: unhydrated.clone(),
            trigger: cgka_traits::MaintenanceTrigger::Periodic,
            phase: cgka_traits::MaintenancePhase::Retry,
            created_at: cgka_traits::Timestamp(100),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: None,
            sampled_jitter_ms: 0,
            not_before: None,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();
    reopened
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: advancing.clone(),
            group_id: live.clone(),
            trigger: cgka_traits::MaintenanceTrigger::Manual,
            phase: cgka_traits::MaintenancePhase::Quiet,
            created_at: cgka_traits::Timestamp(200),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: Some(cgka_traits::Timestamp(0)),
            own_leaf_baseline_hash: Some(reopened.own_leaf_hash(&live).unwrap()),
            sampled_jitter_ms: 0,
            not_before: None,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();

    let mut runtime = AccountDeviceRuntime::new(
        reopened,
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(31)),
    );

    runtime.run_due_maintenance().await.unwrap();

    assert_eq!(
        obligation_phase(&runtime, &advancing),
        cgka_traits::MaintenancePhase::Jitter,
        "the live group's obligation must advance past the stuck one"
    );
    assert_eq!(
        obligation_phase(&runtime, &stuck),
        cgka_traits::MaintenancePhase::Retry,
        "the skipped obligation keeps its phase and retries on a later tick"
    );

    // Paused maintenance takes the other gated read, on the same table.
    runtime.pause_maintenance();
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        obligation_phase(&runtime, &stuck),
        cgka_traits::MaintenancePhase::Retry
    );
}

fn obligation_phase(
    runtime: &SelfUpdateRuntime,
    id: &cgka_traits::MessageId,
) -> cgka_traits::MaintenancePhase {
    runtime
        .session()
        .maintenance_obligation(id)
        .unwrap()
        .expect("the obligation must stay durable")
        .phase
}

/// Lifecycle announcements describe intermediate states; maintenance follows the
/// final canonical local leaf, including a restoration without an epoch event.
#[tokio::test]
async fn maintenance_reconciles_restored_copy_from_final_canonical_membership() {
    for terminated_first in [true, false] {
        for leaf_rotated in [false, true] {
            let (_dir, mut runtime, group_id, _) =
                manual_only_group_runtime(MaintenanceTiming::default()).await;
            let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
            let mut obligation = runtime
                .session()
                .maintenance_obligation(&obligation_id)
                .unwrap()
                .unwrap();
            if leaf_rotated {
                // Model an obligation captured before the selected branch's leaf.
                obligation.own_leaf_baseline_hash = Some(vec![0; 32]);
                assert_ne!(
                    obligation.own_leaf_baseline_hash.as_ref().unwrap(),
                    &runtime.session().own_leaf_hash(&group_id).unwrap()
                );
                runtime
                    .session()
                    .put_maintenance_obligation(&obligation)
                    .unwrap();
            }
            let mut failed = obligation.clone();
            failed.id = MessageId::new(vec![0x77; 32]);
            failed.phase = cgka_traits::MaintenancePhase::Failed;
            failed.last_failure_code = Some("local_member_removed".into());
            runtime
                .session()
                .put_maintenance_obligation(&failed)
                .unwrap();
            let mut enrolled = runtime
                .session()
                .group_maintenance(&group_id)
                .unwrap()
                .unwrap();
            enrolled.periodic_enrolled = true;
            enrolled.next_periodic_rotation_at = Some(Timestamp(200_000));
            runtime.session().put_group_maintenance(&enrolled).unwrap();
            assert!(
                runtime
                    .session()
                    .canonical_group_membership(&group_id)
                    .unwrap()
                    .local_leaf_active
            );

            let mut events = Vec::new();
            if terminated_first {
                events.push(GroupEvent::LocalGroupCopyTerminated {
                    group_id: group_id.clone(),
                    voluntary: false,
                });
            }
            events.push(GroupEvent::LocalGroupCopyRestored {
                group_id: group_id.clone(),
            });
            runtime
                .publish_session_effects(marmot_session::SessionEffects {
                    events,
                    publish: Vec::new(),
                    queued: Vec::new(),
                    pending_convergence: Vec::new(),
                })
                .await
                .unwrap();

            let after = runtime
                .session()
                .maintenance_obligation(&obligation_id)
                .unwrap()
                .unwrap();
            if leaf_rotated {
                assert_eq!(after.phase, cgka_traits::MaintenancePhase::Complete);
                assert_eq!(after.last_failure_code, None);
            } else {
                assert_eq!(
                    after, obligation,
                    "an unchanged active leaf still owes its rotation"
                );
            }
            let state = runtime
                .session()
                .group_maintenance(&group_id)
                .unwrap()
                .unwrap();
            assert!(
                state.periodic_enrolled,
                "intermediate termination must not disenroll the restored copy"
            );
            assert!(state.next_periodic_rotation_at.is_some());
            if !leaf_rotated {
                assert_eq!(state, enrolled);
            }
            assert_eq!(
                runtime
                    .session()
                    .maintenance_obligation(&failed.id)
                    .unwrap()
                    .unwrap(),
                failed,
                "a previously terminal failure must never be revived by restoration"
            );
        }
    }
}

/// The obligation leg mints its work while the copy is live, and disenrollment
/// is event-driven only. A removal this device never saw as an event therefore
/// leaves a non-terminal obligation against a copy whose durable record is
/// `removed`, and driving it calls a `SelfUpdate` the removed-copy send gate is
/// guaranteed to refuse: `Retry` + `maintenance_send_failed`, uncapped, every
/// tick forever. That is the field's `UseAfterEviction` self-update loop. The
/// leg has to read the record and fail the obligation terminally instead — and
/// nothing may mint a fresh one.
#[tokio::test]
async fn maintenance_fails_an_obligation_left_on_a_removed_copy() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot removed obligation key").unwrap();
    let mut alice = current_session(dir.path().join("alice.sqlite"), &key, b"alice-removed-obl");
    let mut bob = current_session(dir.path().join("bob.sqlite"), &key, b"bob-removed-obl");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "removed obligation".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();
    let welcome = match &created.effects.publish[0] {
        PublishWork::FoundingGroupCreated { welcomes } => welcomes[0].clone(),
        other => panic!("expected FoundingGroupCreated publish work, got {other:?}"),
    };
    bob.ingest(welcome).await.unwrap();

    let mut bob_runtime = AccountDeviceRuntime::new(
        bob,
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(5)),
    );
    // Bob's join already owes a post-join rotation, so a manual schedule while
    // the copy is live returns that obligation's id rather than minting a
    // second — and being accepted at all is the point.
    let obligation_id = bob_runtime.schedule_manual_self_update(&group_id).unwrap();
    let bob_id = bob_runtime.session().self_id();

    // Alice removes bob, and bob's copy applies the commit through the raw
    // session — so the runtime's event-driven disenrollment never sees it.
    let removal = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob_id],
        })
        .await
        .unwrap();
    let commit = match &removal.publish[0] {
        PublishWork::GroupEvolution { msg, .. } => msg.clone(),
        other => panic!("expected GroupEvolution publish work, got {other:?}"),
    };
    bob_runtime
        .session_mut()
        .ingest(TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..commit
        })
        .await
        .unwrap();
    // Settle through the session, not the runtime: the runtime's own drain is
    // what runs the event-driven disenrollment, and the hazard is precisely a
    // removal that reached the durable record without it.
    tokio::time::sleep(std::time::Duration::from_millis(
        cgka_engine::canonicalization::V1_SETTLEMENT_QUIESCENCE_MS + 200,
    ))
    .await;
    bob_runtime
        .session_mut()
        .advance_convergence(&group_id)
        .await
        .unwrap();

    // The hazard is reachable: a terminal durable record under a live
    // obligation.
    assert!(
        bob_runtime
            .session()
            .group_record(&group_id)
            .unwrap()
            .removed,
        "the removal commit must have marked bob's local copy removed"
    );
    let phase_before = obligation_phase(&bob_runtime, &obligation_id);
    assert!(
        !matches!(
            phase_before,
            cgka_traits::MaintenancePhase::Complete | cgka_traits::MaintenancePhase::Failed
        ),
        "the obligation minted before the removal is still live: {phase_before:?}"
    );

    bob_runtime.run_due_maintenance().await.unwrap();

    let obligation = bob_runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        obligation.phase,
        cgka_traits::MaintenancePhase::Failed,
        "a rotation no leaf can ever satisfy is terminal, not retryable"
    );
    assert_eq!(
        obligation.last_failure_code.as_deref(),
        Some("local_member_removed"),
        "the sweep must reach the same verdict as the event-driven cleanup"
    );
    assert_eq!(
        obligation.attempt_count, 0,
        "the refusal must precede the send, not count as an attempt"
    );
    let error = bob_runtime
        .schedule_manual_self_update(&group_id)
        .expect_err("a manual rotation on a terminal copy must be refused, not persisted");
    assert!(matches!(
        error.as_engine_error(),
        Some(cgka_traits::EngineError::InvalidTransition(transition))
            if transition.from == "Removed"
                && transition.to == "SelfUpdate"
                && transition.reason == "terminal local group copy has no leaf to rotate"
    ));
}

/// A pending leave gates every send but the leave itself, and the record stays
/// live until someone commits the removal — so driving the obligation meanwhile
/// is a `SelfUpdate` the leave gate is guaranteed to refuse: `Retry` +
/// `maintenance_send_failed`, uncapped, every tick. Failing it instead would
/// strand a device whose leave never lands, so the leg has to leave the
/// obligation untouched until the departure resolves either way.
#[tokio::test]
async fn maintenance_waits_on_an_obligation_while_a_leave_is_pending() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot leaving obligation key").unwrap();
    let mut alice = current_session(dir.path().join("alice.sqlite"), &key, b"alice-leaving-obl");
    let mut bob = current_session(dir.path().join("bob.sqlite"), &key, b"bob-leaving-obl");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "leaving obligation".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();
    let welcome = match &created.effects.publish[0] {
        PublishWork::FoundingGroupCreated { welcomes } => welcomes[0].clone(),
        other => panic!("expected FoundingGroupCreated publish work, got {other:?}"),
    };
    bob.ingest(welcome).await.unwrap();

    let mut bob_runtime = AccountDeviceRuntime::new(
        bob,
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(5)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    let obligation_id = bob_runtime.schedule_manual_self_update(&group_id).unwrap();
    bob_runtime
        .mark_post_join_subscription_installed(&group_id)
        .unwrap();

    // Nobody commits bob's removal, so the leave stays pending.
    bob_runtime
        .session_mut()
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    let before = bob_runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();

    // Zero windows walk a live obligation one phase per sweep, so this is
    // enough sweeps to reach the send several times over.
    for _ in 0..6 {
        bob_runtime.run_due_maintenance().await.unwrap();
    }

    let after = bob_runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        after.last_failure_code, None,
        "a send the leave gate refuses must never be attempted"
    );
    assert_eq!(after.attempt_count, 0);
    assert_eq!(
        after, before,
        "the obligation waits untouched until the leave resolves"
    );
}

/// The disband twin of the pending-leave wait: a disband in progress gates
/// every send but its own terminal Commit, yet the group stays live until that
/// Commit converges — and an acknowledged failure returns it to live. The leg
/// has to wait on the obligation rather than drive a refused `SelfUpdate` every
/// tick or fail a rotation the group may still owe.
#[tokio::test]
async fn maintenance_waits_on_an_obligation_while_a_disband_is_in_progress() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot disbanding obligation key").unwrap();
    let mut runtime = AccountDeviceRuntime::new(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice-disband-obl"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(5)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    let (group_id, _) = runtime
        .create_group(CreateGroupRequest {
            name: "disbanding obligation".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();

    // The request alone: nothing advances convergence to prepare its Commit.
    // It clears the group's existing maintenance rows, so the owed rotation is
    // one scheduled while the disband is pending.
    runtime
        .session_mut()
        .send(SendIntent::Disband {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    assert!(runtime.session().disbanding_in_progress(&group_id).unwrap());
    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
    let before = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();

    for _ in 0..6 {
        runtime.run_due_maintenance().await.unwrap();
    }

    let after = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        after.last_failure_code, None,
        "a send the disband gate refuses must never be attempted"
    );
    assert_eq!(after.attempt_count, 0);
    assert_eq!(
        after, before,
        "the obligation waits untouched until the disband resolves"
    );
}

fn v5_audit_recorder(path: &std::path::Path) -> Box<marmot_forensics::JsonlRecorder> {
    Box::new(
        marmot_forensics::JsonlRecorder::open_v5_with_account_ref(
            path,
            "11".repeat(16),
            Some("22".repeat(16)),
            marmot_forensics::v5::Producer {
                mdk_revision: None,
                build_profile: marmot_forensics::v5::BuildProfile::Debug,
                platform: marmot_forensics::v5::Platform::Other,
                host_build: None,
            },
        )
        .unwrap(),
    )
}

fn v5_audit_rows(path: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).expect("strict v5 row");
            serde_json::from_str::<serde_json::Value>(line).unwrap()
        })
        .collect()
}

/// The `pending_commit_changed` rows in the v5 audit at `path`, as each row's
/// change and `pending_secs`, after checking that each names `group_id` and
/// `commit` by their hashed references, as the commit's publish rows do
/// (mdk#3460).
fn pending_commit_changes(
    path: &std::path::Path,
    group_id: &GroupId,
    commit: &MessageId,
) -> Vec<(String, u64)> {
    let message_ref =
        marmot_forensics::v5::EngineMessageRef::from_message_id(commit.as_slice()).unwrap();
    let group_ref = marmot_forensics::v5::GroupRef::from_group_id(group_id.as_slice()).unwrap();
    v5_audit_rows(path)
        .into_iter()
        .filter(|row| row["event"]["type"] == "pending_commit_changed")
        .map(|row| {
            assert_eq!(row["event"]["message_ref"], message_ref.as_str(), "{row}");
            assert_eq!(row["group_ref"], group_ref.as_str(), "{row}");
            (
                row["event"]["change"].as_str().unwrap().to_owned(),
                row["event"]["pending_secs"].as_u64().unwrap(),
            )
        })
        .collect()
}

/// mdk#2255: a self-update commit confirms on its first relay acknowledgement,
/// then keeps retrying every group relay that missed it through the same
/// durable frozen fanout as every other commit, auditing each retry pass.
#[tokio::test]
async fn manual_self_update_confirms_on_first_ack_and_retries_unacked_relays_audibly() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let audit_path = dir.path().join("alice-audit.jsonl");
    let key = SqlCipherKey::new("marmot manual maintenance key").unwrap();
    let initial_runtime = AccountDeviceRuntime::new(
        current_session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    let mut initial_runtime = initial_runtime;
    let (group_id, created) = initial_runtime
        .create_group(CreateGroupRequest {
            name: "manual-only group".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert!(created.failures.is_empty());
    let mut maintenance_state = initial_runtime
        .session()
        .group_maintenance(&group_id)
        .unwrap()
        .unwrap();
    maintenance_state.periodic_enrolled = false;
    maintenance_state.next_periodic_rotation_at = None;
    initial_runtime
        .session()
        .put_group_maintenance(&maintenance_state)
        .unwrap();
    let source_epoch = initial_runtime.session().epoch(&group_id).unwrap();
    drop(initial_runtime);

    let relay_a = TransportEndpoint("wss://group-a.example".into());
    let relay_b = TransportEndpoint("wss://group-b.example".into());
    let adapter = RecordingAdapter::default();
    // Relay B is unreachable for the first pass: the adapter cannot say
    // whether it saw the event, as in the mdk#2254 incident.
    adapter.error_for_endpoints(vec![relay_b.clone()]);
    let wall = Arc::new(TestWallClock::new(100_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let session = current_session(database, &key, b"alice");
    session
        .audit_recorder()
        .swap(v5_audit_recorder(&audit_path));
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        StaticTransportRouting::new(vec![]).with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![relay_a.clone(), relay_b.clone()],
        ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(0)),
    );

    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
    assert_eq!(
        runtime.schedule_manual_self_update(&group_id).unwrap(),
        obligation_id,
        "an active semantic leaf-rotation obligation must coalesce manual requests"
    );
    assert_eq!(
        runtime
            .maintenance_status(&group_id)
            .unwrap()
            .obligations
            .len(),
        1
    );
    runtime.pause_maintenance();
    assert_eq!(
        runtime.maintenance_status(&group_id).unwrap().obligations[0].phase,
        cgka_traits::MaintenancePhase::Paused
    );
    runtime.resume_maintenance();
    assert_eq!(
        runtime.maintenance_status(&group_id).unwrap().obligations[0].phase,
        cgka_traits::MaintenancePhase::Quiet,
        "pause projection must not overwrite the durable resumable phase"
    );
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), source_epoch);

    monotonic.set_millis(60_000);
    wall.set(100_060);
    runtime.run_due_maintenance().await.unwrap();
    let jittered = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(jittered.phase, cgka_traits::MaintenancePhase::Jitter);
    wall.set(jittered.not_before.unwrap().0);

    let effects = runtime.run_due_maintenance().await.unwrap();
    assert!(
        effects
            .pending
            .iter()
            .any(|resolution| matches!(resolution, PendingResolution::Confirmed { .. })),
        "the first relay acknowledgement confirms the self-update"
    );
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap().0,
        source_epoch.0 + 1
    );
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::Complete
    );
    assert!(
        !runtime
            .session()
            .group_maintenance(&group_id)
            .unwrap()
            .unwrap()
            .periodic_enrolled,
        "manual success must not enroll an existing/manual-only group"
    );
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 2, "one single-endpoint publish per relay");
    let commit = publishes[0].message.clone();
    assert!(
        runtime.session().transport_fanouts().unwrap().is_empty(),
        "self-update commits no longer use the legacy transport fanout"
    );
    let fanout = runtime
        .session()
        .outbound_fanouts_for_group(&group_id)
        .unwrap()
        .into_iter()
        .find(|fanout| fanout.message_id() == &commit.id)
        .expect("self-update commit is a durable frozen fanout");
    assert!(matches!(
        fanout.mls_state(),
        cgka_traits::FanoutMlsState::Confirmed
    ));
    assert_eq!(fanout.outcome().accepted_targets, 1);
    assert_eq!(
        fanout.outcome().outstanding_targets,
        1,
        "relay B stays owed after confirmation"
    );

    // Relay B recovers. The exact commit is retried once its backoff expires.
    adapter.error_for_endpoints(Vec::new());
    runtime.drain().await.unwrap();
    assert_eq!(
        adapter.publishes().len(),
        2,
        "the ambiguous relay waits out its backoff"
    );
    wall.set(wall.now().0.saturating_add(30));
    runtime.drain().await.unwrap();
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 3);
    assert_eq!(publishes[2].message, commit);
    assert_eq!(
        publishes[2].target.endpoints(),
        std::slice::from_ref(&relay_b)
    );
    assert!(
        runtime
            .session()
            .outbound_fanouts_for_group(&group_id)
            .unwrap()
            .into_iter()
            .all(|fanout| fanout.message_id() != &commit.id),
        "a fully delivered confirmed commit retires its fanout"
    );

    drop(runtime);
    let rows = v5_audit_rows(&audit_path);
    let attempts = rows
        .iter()
        .filter(|row| row["event"]["type"] == "publish_attempt")
        .collect::<Vec<_>>();
    let outcomes = rows
        .iter()
        .filter(|row| row["event"]["type"] == "publish_outcome")
        .collect::<Vec<_>>();
    assert_eq!(
        attempts.len(),
        2,
        "first pass and secondary retry: {rows:#?}"
    );
    assert_eq!(
        outcomes.len(),
        2,
        "first pass and secondary retry: {rows:#?}"
    );
    let endpoint_refs = |row: &serde_json::Value, field: &str| {
        row["event"][field]
            .as_array()
            .map(|refs| refs.len())
            .unwrap_or(0)
    };
    assert_eq!(endpoint_refs(attempts[0], "endpoint_refs"), 2);
    assert_eq!(endpoint_refs(attempts[1], "endpoint_refs"), 1);
    assert_eq!(endpoint_refs(outcomes[0], "accepted_endpoint_refs"), 1);
    assert_eq!(endpoint_refs(outcomes[0], "failed_relays"), 1);
    assert_eq!(endpoint_refs(outcomes[1], "accepted_endpoint_refs"), 1);
    assert_eq!(endpoint_refs(outcomes[1], "failed_relays"), 0);
}

/// mdk#2255: a confirmed commit some group relay still owes is reported, and
/// holds the next automatic rotation for at most an hour while retries run.
#[tokio::test]
async fn undelivered_commit_is_reported_and_holds_the_next_self_update_for_an_hour() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot undelivered commit key").unwrap();
    let mut initial = current_session(database.clone(), &key, b"alice");
    let group_id = initial
        .create_group(CreateGroupRequest {
            name: "undelivered commit".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap()
        .group_id;
    drop(initial);

    let relay_a = TransportEndpoint("wss://group-a.example".into());
    let relay_b = TransportEndpoint("wss://group-b.example".into());
    let adapter = RecordingAdapter::default();
    adapter.error_for_endpoints(vec![relay_b.clone()]);
    let wall = Arc::new(TestWallClock::new(100_000));
    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        adapter.clone(),
        StaticTransportRouting::new(vec![]).with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![relay_a.clone(), relay_b.clone()],
        ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    assert_eq!(runtime.undelivered_commit(&group_id).unwrap(), None);

    let first = runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    runtime.run_due_maintenance().await.unwrap();
    let phase = |runtime: &SelfUpdateRuntime, id| {
        runtime
            .session()
            .maintenance_obligation(id)
            .unwrap()
            .unwrap()
    };
    assert_eq!(
        phase(&runtime, &first).phase,
        cgka_traits::MaintenancePhase::Complete
    );
    let commit = adapter.publishes()[0].message.clone();
    let undelivered = runtime
        .undelivered_commit(&group_id)
        .unwrap()
        .expect("relay B still owes the confirmed commit");
    assert_eq!(undelivered.message_id, commit.id);
    assert_eq!(undelivered.owed_endpoints, vec![relay_b.clone()]);
    assert_eq!(undelivered.endpoint_count, 2);
    assert_eq!(undelivered.since, cgka_traits::Timestamp(100_000));

    // The next rotation waits while the previous commit is still owed.
    let second = runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    runtime.run_due_maintenance().await.unwrap();
    let held = phase(&runtime, &second);
    assert_eq!(held.phase, cgka_traits::MaintenancePhase::Retry);
    assert_eq!(
        held.last_failure_code.as_deref(),
        Some("commit_delivery_hold")
    );
    // mdk#3265: the held rotation waits for the hold, which ends an hour
    // after the first acknowledgement, not every 15 s. The group's
    // 10-minute component recheck comes first here, so the due time is
    // later than now but no later than the hold's end.
    let due = runtime.maintenance_due(&[]).unwrap();
    assert!(!due.retry_while_owed, "{due:?}");
    assert!(
        due.at
            .is_some_and(|at| at.0 > 100_000 && at.0 <= 100_000 + 60 * 60),
        "{due:?}"
    );
    assert!(
        adapter
            .publishes()
            .iter()
            .all(|publish| publish.message == commit),
        "no new commit is authored while the last one is owed"
    );

    // A relay that never answers must not suppress rotation: after an hour
    // the rotation proceeds, and the owed relay keeps being retried.
    wall.set(100_000 + 60 * 60);
    runtime.run_due_maintenance().await.unwrap();
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        phase(&runtime, &second).phase,
        cgka_traits::MaintenancePhase::Complete
    );
    assert!(
        adapter
            .publishes()
            .iter()
            .any(|publish| publish.message != commit),
        "the held rotation proceeds after the bound"
    );

    // Once every relay accepts, nothing is owed.
    adapter.error_for_endpoints(Vec::new());
    wall.set(wall.now().0 + 2 * 60 * 60);
    runtime.drain().await.unwrap();
    assert_eq!(runtime.undelivered_commit(&group_id).unwrap(), None);
}

/// mdk#2255 review: the delivery grace and the self-update hold run from the
/// first relay acknowledgement, not from staging. A commit that waited hours
/// for its first acknowledgement still gives the other relays their retry.
#[tokio::test]
async fn undelivered_commit_is_measured_from_its_first_acknowledgement() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot late first ack key").unwrap();
    let mut initial = current_session(database.clone(), &key, b"alice");
    let group_id = initial
        .create_group(CreateGroupRequest {
            name: "late first ack".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap()
        .group_id;
    drop(initial);

    let relay_a = TransportEndpoint("wss://group-a.example".into());
    let relay_b = TransportEndpoint("wss://group-b.example".into());
    let adapter = RecordingAdapter::default();
    adapter.error_for_endpoints(vec![relay_a.clone(), relay_b.clone()]);
    let wall = Arc::new(TestWallClock::new(100_000));
    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        adapter.clone(),
        StaticTransportRouting::new(vec![]).with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![relay_a.clone(), relay_b.clone()],
        ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    let first = runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.undelivered_commit(&group_id).unwrap(), None);

    // Two hours later relay A finally accepts; relay B is still unreachable.
    let accepted_at = 100_000 + 2 * 60 * 60;
    wall.set(accepted_at);
    adapter.error_for_endpoints(vec![relay_b.clone()]);
    runtime.drain().await.unwrap();
    let undelivered = runtime
        .undelivered_commit(&group_id)
        .unwrap()
        .expect("relay B owes the commit A just accepted");
    assert_eq!(undelivered.since, cgka_traits::Timestamp(accepted_at));
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&first)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::Complete
    );

    // The next rotation is held from the acknowledgement, not from staging.
    let second = runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&second)
            .unwrap()
            .unwrap()
            .last_failure_code
            .as_deref(),
        Some("commit_delivery_hold")
    );
}

/// mdk#2255 review: the delivery query answers for a stored group the engine
/// has not hydrated yet instead of failing with `GroupNotHydrated`.
#[tokio::test]
async fn undelivered_commit_answers_for_an_unhydrated_group() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot unhydrated delivery key").unwrap();
    let mut initial = current_session(database.clone(), &key, b"alice-unhydrated-delivery");
    initial
        .create_group(CreateGroupRequest {
            name: "unhydrated delivery".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    drop(initial);

    let reopened = deferred_current_session(&database, &key, b"alice-unhydrated-delivery");
    let group_id = reopened.live_group_ids().unwrap().remove(0);
    assert_eq!(reopened.unhydrated_group_ids(), vec![group_id.clone()]);
    let runtime = AccountDeviceRuntime::new(
        reopened,
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    assert_eq!(runtime.undelivered_commit(&group_id).unwrap(), None);
}

/// mdk#2255 review: a commit convergence withdrew no longer gates the group,
/// even while a relay still owes it, including after a restart.
#[tokio::test]
async fn withdrawn_commit_is_not_reported_as_undelivered() {
    use cgka_traits::MessageStorage;

    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot withdrawn owed commit key").unwrap();
    let mut initial = current_session(database.clone(), &key, b"alice");
    let group_id = initial
        .create_group(CreateGroupRequest {
            name: "withdrawn owed commit".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap()
        .group_id;
    drop(initial);

    let relay_a = TransportEndpoint("wss://group-a.example".into());
    let relay_b = TransportEndpoint("wss://group-b.example".into());
    let adapter = RecordingAdapter::default();
    adapter.error_for_endpoints(vec![relay_b.clone()]);
    let routing = StaticTransportRouting::new(vec![]).with_group_route(
        group_id.clone(),
        group_id.as_slice().to_vec(),
        vec![relay_a, relay_b],
    );
    let open = |database: std::path::PathBuf| {
        AccountDeviceRuntime::new(
            current_session(database, &key, b"alice"),
            adapter.clone(),
            routing.clone(),
            RecordingKeyPackages::default(),
        )
        .with_maintenance_sources(
            Arc::new(TestWallClock::new(100_000)),
            Arc::new(TestMonotonicClock::default()),
            Arc::new(TestRandom::new(0)),
        )
        .with_maintenance_timing(MaintenanceTiming::immediate())
    };
    let mut runtime = open(database.clone());
    runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    runtime.run_due_maintenance().await.unwrap();
    let commit_id = runtime
        .undelivered_commit(&group_id)
        .unwrap()
        .expect("relay B owes the confirmed commit")
        .message_id;
    drop(runtime);

    // Convergence parked the commit off the selected branch.
    SqliteAccountStorage::open_encrypted(&database, &key)
        .unwrap()
        .update_message_state(&commit_id, cgka_traits::MessageState::ConvergenceDeferred)
        .unwrap();
    let runtime = open(database);
    assert_eq!(runtime.undelivered_commit(&group_id).unwrap(), None);
}

/// mdk#2255: a self-update staged before the frozen-fanout migration keeps
/// its legacy record. If the best-effort `evolution_confirmed` write failed
/// after confirmation, the remaining relays must still be retried (and
/// audited) instead of waiting out the 24 h retention window.
#[tokio::test]
async fn legacy_self_update_fanout_retries_after_lost_confirmation_marker() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let audit_path = dir.path().join("alice-audit.jsonl");
    let key = SqlCipherKey::new("marmot legacy marker key").unwrap();
    let mut initial = current_session(database.clone(), &key, b"alice");
    let group_id = initial
        .create_group(CreateGroupRequest {
            name: "legacy marker".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap()
        .group_id;
    drop(initial);

    let relay_a = TransportEndpoint("wss://group-a.example".into());
    let relay_b = TransportEndpoint("wss://group-b.example".into());
    let adapter = RecordingAdapter::default();
    let session = current_session(database, &key, b"alice");
    session
        .audit_recorder()
        .swap(v5_audit_recorder(&audit_path));
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        StaticTransportRouting::new(vec![]).with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![relay_a.clone(), relay_b.clone()],
        ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    runtime.run_due_maintenance().await.unwrap();
    let evolution = runtime
        .session()
        .group_evolutions_for_group(&group_id)
        .unwrap()
        .into_iter()
        .find(|evolution| evolution.phase == cgka_traits::GroupEvolutionPhase::Confirmed)
        .expect("confirmed self-update evolution");
    let commit = adapter.publishes()[0].message.clone();
    assert_eq!(evolution.signed_message_id.as_ref(), Some(&commit.id));

    // The pre-migration shape: relay A acknowledged, relay B failed, and the
    // post-confirmation marker write was lost.
    let target = |endpoint: TransportEndpoint, state| cgka_traits::TransportFanoutTarget {
        endpoint,
        state,
        attempt_count: 1,
        last_attempt_at: Some(cgka_traits::Timestamp(1)),
        failure_code: None,
    };
    runtime
        .session()
        .put_transport_fanout(&cgka_traits::DurableTransportFanout {
            id: commit.id.clone(),
            group_id: Some(group_id.clone()),
            evolution_id: Some(evolution.id.clone()),
            exact_message: commit.clone(),
            pow_message: None,
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id: group_id.as_slice().to_vec(),
                endpoints: vec![relay_a.clone(), relay_b.clone()],
            },
            targets: vec![
                target(relay_a, cgka_traits::TransportFanoutAttemptState::Accepted),
                target(
                    relay_b.clone(),
                    cgka_traits::TransportFanoutAttemptState::AttemptedFailed,
                ),
            ],
            required_acks: 1,
            evolution_confirmed: false,
            possible_exposure: true,
            created_at: cgka_traits::Timestamp(1),
            bounded_until: Some(cgka_traits::Timestamp(200_000)),
        })
        .unwrap();
    let before = adapter.publishes().len();

    runtime.run_due_maintenance().await.unwrap();
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), before + 1, "relay B is retried");
    let retry = publishes.last().unwrap();
    assert_eq!(retry.message, commit);
    assert_eq!(retry.target.endpoints(), std::slice::from_ref(&relay_b));
    let fanout = runtime
        .session()
        .transport_fanout(&commit.id)
        .unwrap()
        .unwrap();
    assert!(fanout.evolution_confirmed, "the marker is repaired");
    assert!(
        fanout
            .targets
            .iter()
            .all(|target| target.state == cgka_traits::TransportFanoutAttemptState::Accepted)
    );

    drop(runtime);
    let rows = v5_audit_rows(&audit_path);
    let last_attempt = rows
        .iter()
        .rfind(|row| row["event"]["type"] == "publish_attempt")
        .expect("secondary retry attempt is audited");
    let last_outcome = rows
        .iter()
        .rfind(|row| row["event"]["type"] == "publish_outcome")
        .expect("secondary retry outcome is audited");
    assert_eq!(last_attempt["event"]["target_kind"], "group");
    assert_eq!(
        last_attempt["event"]["endpoint_refs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(last_outcome["event"]["target_kind"], "group");
    assert_eq!(
        last_outcome["event"]["accepted_endpoint_refs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // mdk#2256: the retry resends the commit's wrap-time `created_at` (0 from
    // the test peeler); the row says how old it is on the publisher's clock.
    assert_eq!(commit.timestamp, Timestamp(0));
    assert_eq!(last_outcome["event"]["event_age_secs"], 100_000);
}

/// mdk#3305: a pre-mdk#2255 self-update whose legacy fanout records no
/// exposure stays pending when a retry's error proves nothing reached any
/// relay. A crash between an earlier send and its bookkeeping leaves no
/// record of that send, so this attempt's proof cannot show no member has
/// the commit, and only an accepting relay or the retention window ends it.
#[tokio::test]
async fn legacy_self_update_stays_pending_when_a_retry_reaches_no_relay() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot legacy unsent retry key").unwrap();
    let mut initial = current_session(database.clone(), &key, b"alice");
    let group_id = initial
        .create_group(CreateGroupRequest {
            name: "legacy unsent retry".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap()
        .group_id;
    drop(initial);

    let relay = TransportEndpoint("wss://group.example".into());
    let adapter = RecordingAdapter::default();
    struct InvitationRouting {
        routes: StaticTransportRouting,
        pending: Arc<std::sync::atomic::AtomicBool>,
    }

    impl TransportRoutingPolicy for InvitationRouting {
        fn local_inbox_endpoints(&self) -> Vec<TransportEndpoint> {
            self.routes.local_inbox_endpoints()
        }
        fn key_package_endpoints(&self) -> Vec<TransportEndpoint> {
            TransportRoutingPolicy::key_package_endpoints(&self.routes)
        }
        fn group_subscriptions(&self) -> Vec<cgka_traits::TransportGroupSubscription> {
            self.routes.group_subscriptions()
        }
        fn publish_target(
            &self,
            message: &TransportMessage,
        ) -> Result<TransportPublishTarget, TransportRoutingError> {
            self.routes.publish_target(message)
        }
        fn inbox_target(
            &self,
            recipient: &MemberId,
        ) -> Result<TransportPublishTarget, TransportRoutingError> {
            self.routes.inbox_target(recipient)
        }
        fn required_acks(&self, target: &TransportPublishTarget) -> usize {
            TransportRoutingPolicy::required_acks(&self.routes, target)
        }
        fn group_awaits_confirmation(&self, _: &GroupId) -> bool {
            self.pending.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    let pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        adapter.clone(),
        InvitationRouting {
            routes: StaticTransportRouting::new(vec![]).with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![relay.clone()],
            ),
            pending: pending.clone(),
        },
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    )
    .with_maintenance_timing(MaintenanceTiming::immediate());
    // The first send leaves the self-update pending on its frozen fanout.
    adapter.fail_endpoints_as(
        vec![relay.clone()],
        TransportEndpointFailureKind::RetryableUnavailable,
    );
    runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    runtime.run_due_maintenance().await.unwrap();
    let commit = adapter.publishes()[0].message.clone();
    let evolution = runtime
        .session()
        .group_evolutions_for_group(&group_id)
        .unwrap()
        .into_iter()
        .find(|evolution| evolution.signed_message_id.as_ref() == Some(&commit.id))
        .expect("the self-update evolution");
    assert!(matches!(
        runtime.epoch_state(&group_id),
        Some(cgka_traits::EpochState::PendingPublish(_))
    ));

    // The pre-migration shape a crash after the send leaves: the legacy
    // record of the exact commit, with no attempt or exposure recorded.
    runtime
        .session()
        .delete_outbound_fanout(&commit.id)
        .unwrap();
    runtime
        .session()
        .put_transport_fanout(&cgka_traits::DurableTransportFanout {
            id: commit.id.clone(),
            group_id: Some(group_id.clone()),
            evolution_id: Some(evolution.id.clone()),
            exact_message: commit.clone(),
            pow_message: None,
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id: group_id.as_slice().to_vec(),
                endpoints: vec![relay.clone()],
            },
            targets: vec![cgka_traits::TransportFanoutTarget {
                endpoint: relay.clone(),
                state: cgka_traits::TransportFanoutAttemptState::Unattempted,
                attempt_count: 0,
                last_attempt_at: None,
                failure_code: None,
            }],
            required_acks: 1,
            evolution_confirmed: false,
            possible_exposure: false,
            created_at: cgka_traits::Timestamp(100_000),
            bounded_until: Some(cgka_traits::Timestamp(200_000)),
        })
        .unwrap();
    adapter.fail_endpoints_with_reasons(
        TransportEndpointFailureKind::NotExposed,
        vec![(
            relay.clone(),
            "relay endpoint refused by the host-safety rule",
        )],
    );
    let before = adapter.publishes().len();

    pending.store(true, std::sync::atomic::Ordering::Relaxed);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(adapter.publishes().len(), before);
    assert!(matches!(
        runtime.epoch_state(&group_id),
        Some(cgka_traits::EpochState::PendingPublish(_))
    ));
    pending.store(false, std::sync::atomic::Ordering::Relaxed);
    let effects = runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        adapter.publishes().len(),
        before + 1,
        "the commit is retried"
    );
    assert_eq!(adapter.publishes().last().unwrap().message, commit);
    assert!(
        !effects
            .pending
            .iter()
            .any(|resolution| matches!(resolution, PendingResolution::RolledBack { .. })),
        "{:?}",
        effects.pending
    );
    assert!(matches!(
        runtime.epoch_state(&group_id),
        Some(cgka_traits::EpochState::PendingPublish(_))
    ));
    let fanout = runtime
        .session()
        .transport_fanout(&commit.id)
        .unwrap()
        .unwrap();
    assert!(!fanout.possible_exposure, "the refusal reached no relay");
}

/// mdk#2264: a legacy publish that fails on every relay must keep each relay's
/// cause in the audit log and on the durable fanout, instead of one
/// `unclassified` adapter row with no relay detail. Founding Welcomes still
/// publish through the legacy path; self-update commits moved to the frozen
/// fanout (mdk#2255), which records per-relay causes in its own outcome rows.
#[tokio::test]
async fn adapter_publish_failure_records_per_relay_causes() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot adapter failure cause key").unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let mut bob_session = current_session(dir.path().join("bob.sqlite"), &key, b"bob");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let bob_id = bob_session.self_id();

    let session = current_session(dir.path().join("alice.sqlite"), &key, b"alice");
    session.audit_recorder().swap(Box::new(
        marmot_forensics::JsonlRecorder::open_v5_with_account_ref(
            &audit_path,
            "11".repeat(16),
            Some("22".repeat(16)),
            marmot_forensics::v5::Producer {
                mdk_revision: None,
                build_profile: marmot_forensics::v5::BuildProfile::Debug,
                platform: marmot_forensics::v5::Platform::Other,
                host_build: None,
            },
        )
        .unwrap(),
    ));
    let timed_out = TransportEndpoint("wss://bob-timed-out.example".into());
    let refused = TransportEndpoint("wss://bob-refused.example".into());
    let adapter = RecordingAdapter::default();
    adapter.fail_endpoints_with_reasons(
        TransportEndpointFailureKind::RetryableUnavailable,
        vec![
            (timed_out.clone(), "connect relay timed out"),
            (refused.clone(), "connect relay failed"),
        ],
    );
    let routing =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_inbox_route(bob_id, vec![timed_out.clone(), refused.clone()]);
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        routing,
        RecordingKeyPackages::default(),
    );

    runtime
        .create_group(CreateGroupRequest {
            name: "adapter failure causes".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    // The Welcome asks each relay on its own.
    assert_eq!(adapter.publishes().len(), 2);
    assert!(adapter.publishes().iter().all(|request| {
        matches!(request.message.envelope, TransportEnvelope::Welcome { .. })
            && request.target.endpoints().len() == 1
    }));

    let fanout = runtime.session().transport_fanouts().unwrap().remove(0);
    assert_eq!(fanout.targets.len(), 2);
    for target in &fanout.targets {
        assert_eq!(
            target.state,
            cgka_traits::TransportFanoutAttemptState::AttemptedFailed
        );
        assert_eq!(target.attempt_count, 1);
        assert_ne!(
            target.failure_code.as_deref(),
            Some("adapter_error"),
            "each relay's reported failure must reach its fanout target"
        );
    }
    drop(runtime);

    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!audit.contains("wss://"));
    let rows = audit
        .lines()
        .map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).expect("strict v5 row");
            serde_json::from_str::<serde_json::Value>(line).unwrap()
        })
        .collect::<Vec<_>>();
    let failure = rows
        .iter()
        .find(|row| row["event"]["type"] == "publish_failure")
        .expect("adapter publish failure row");
    assert_eq!(failure["event"]["stage"], "adapter");
    assert_eq!(
        failure["event"]["reason"], "insufficient_publish_acknowledgements",
        "the adapter failure reason must survive the v5 allowlist"
    );
    let outcome = rows
        .iter()
        .find(|row| row["event"]["type"] == "publish_outcome")
        .expect("per-relay publish outcome row");
    assert_eq!(outcome["event"]["met_required_acks"], false);
    let failed_relays = outcome["event"]["failed_relays"].as_array().unwrap();
    assert_eq!(failed_relays.len(), 2);
    for (endpoint, reason) in [
        (&timed_out, "connect_relay_timed_out"),
        (&refused, "connect_relay_failed"),
    ] {
        let endpoint_ref =
            marmot_forensics::v5::EndpointRef::from_normalized_url(&endpoint.0).unwrap();
        let relay = failed_relays
            .iter()
            .find(|relay| relay["endpoint_ref"] == endpoint_ref.as_str())
            .unwrap_or_else(|| panic!("missing relay row: {failed_relays:?}"));
        assert_eq!(relay["reason"], reason, "{failed_relays:?}");
    }
}

#[tokio::test]
async fn ambiguous_self_update_exposure_survives_restart_and_respects_retry_backoff() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot ambiguous self update key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let mut initial = current_session(database.clone(), &key, b"alice");
    let created = initial
        .create_group(CreateGroupRequest {
            name: "ambiguous self update".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let group_id = created.group_id;
    let source_epoch = initial.epoch(&group_id).unwrap();
    drop(initial);

    let adapter = RecordingAdapter::default();
    adapter.error_next();
    let routing =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![TransportEndpoint("wss://group.example".into())],
            );
    let wall = Arc::new(TestWallClock::new(120_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let mut runtime = AccountDeviceRuntime::new(
        current_session(database.clone(), &key, b"alice"),
        adapter.clone(),
        routing.clone(),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(0)),
    );

    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    monotonic.set_millis(60_000);
    wall.set(120_060);
    runtime.run_due_maintenance().await.unwrap();
    let jittered = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    wall.set(jittered.not_before.unwrap().0);
    let effects = runtime.run_due_maintenance().await.unwrap();

    assert_eq!(adapter.publishes().len(), 1);
    assert!(runtime.session().transport_fanouts().unwrap().is_empty());
    let fanout = runtime
        .session()
        .outbound_fanouts_for_group(&group_id)
        .unwrap()
        .remove(0);
    assert!(fanout.possible_exposure());
    assert!(matches!(
        fanout.mls_state(),
        cgka_traits::FanoutMlsState::Pending(_)
    ));
    assert_eq!(
        fanout.target_status(0),
        Some(cgka_traits::FanoutTargetStatus::PossiblyExposed)
    );
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::PendingPublication
    );
    let summary = runtime.maintenance_run_summary(&effects).unwrap();
    assert_eq!(summary.deferred, 1);
    assert_eq!(summary.ambiguous_exposure, 1);
    runtime.note_valid_state_bearing_input(&group_id).unwrap();
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::PendingPublication,
        "valid inbound state must not demote exact-event recovery to a fresh quiet window"
    );
    drop(runtime);

    let mut restarted = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        adapter.clone(),
        routing,
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );

    restarted.run_due_maintenance().await.unwrap();
    assert_eq!(
        adapter.publishes().len(),
        1,
        "persisted backoff must prevent an immediate restart retry, and the \
         pending exact commit must not be replaced by a fresh rotation"
    );
    let fanout = restarted
        .session()
        .outbound_fanouts_for_group(&group_id)
        .unwrap()
        .remove(0);
    assert!(fanout.possible_exposure());
    assert!(matches!(
        fanout.mls_state(),
        cgka_traits::FanoutMlsState::Pending(_)
    ));

    wall.set(wall.now().0.saturating_add(30));
    restarted.run_due_maintenance().await.unwrap();
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 2);
    assert_eq!(publishes[0].message, publishes[1].message);
    assert_eq!(
        restarted.session().epoch(&group_id).unwrap().0,
        source_epoch.0 + 1
    );
    assert_eq!(
        restarted
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::Complete
    );
}

/// mdk#2255/mdk#2264: a self-update commit that fails on every group relay
/// keeps each relay's own cause on its frozen fanout target and in the
/// `publish_outcome` audit row. The frozen fanout sends one single-endpoint
/// request per relay, and each failed relay waits out its backoff before the
/// exact commit is retried.
#[tokio::test]
async fn frozen_self_update_publish_failure_records_per_relay_causes() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot frozen failure cause key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let audit_path = dir.path().join("audit.jsonl");
    let mut initial = current_session(database.clone(), &key, b"alice");
    let created = initial
        .create_group(CreateGroupRequest {
            name: "frozen failure causes".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let group_id = created.group_id;
    drop(initial);

    let session = current_session(database, &key, b"alice");
    session.audit_recorder().swap(Box::new(
        marmot_forensics::JsonlRecorder::open_v5_with_account_ref(
            &audit_path,
            "11".repeat(16),
            Some("22".repeat(16)),
            marmot_forensics::v5::Producer {
                mdk_revision: None,
                build_profile: marmot_forensics::v5::BuildProfile::Debug,
                platform: marmot_forensics::v5::Platform::Other,
                host_build: None,
            },
        )
        .unwrap(),
    ));
    let timed_out = TransportEndpoint("wss://group-timed-out.example".into());
    let refused = TransportEndpoint("wss://group-refused.example".into());
    let adapter = RecordingAdapter::default();
    adapter.fail_endpoints_with_reasons(
        TransportEndpointFailureKind::RetryableUnavailable,
        vec![
            (timed_out.clone(), "connect relay timed out"),
            (refused.clone(), "connect relay failed"),
        ],
    );
    let routing =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![timed_out.clone(), refused.clone()],
            );
    let wall = Arc::new(TestWallClock::new(120_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        routing,
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(0)),
    );

    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    monotonic.set_millis(60_000);
    wall.set(120_060);
    runtime.run_due_maintenance().await.unwrap();
    let jittered = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    wall.set(jittered.not_before.unwrap().0);
    runtime.run_due_maintenance().await.unwrap();

    // One pass: the exact commit goes to each relay as its own request.
    let single_endpoints = |publishes: &[TransportPublishRequest]| {
        let mut endpoints = publishes
            .iter()
            .map(|publish| {
                assert_eq!(publish.required_acks, 1);
                let [endpoint] = publish.target.endpoints() else {
                    panic!("one endpoint per request: {:?}", publish.target);
                };
                endpoint.clone()
            })
            .collect::<Vec<_>>();
        endpoints.sort_by(|left, right| left.0.cmp(&right.0));
        endpoints
    };
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 2);
    assert_eq!(publishes[0].message, publishes[1].message);
    assert_eq!(
        single_endpoints(&publishes),
        vec![refused.clone(), timed_out.clone()]
    );

    assert!(runtime.session().transport_fanouts().unwrap().is_empty());
    let fanout = runtime
        .session()
        .outbound_fanouts_for_group(&group_id)
        .unwrap()
        .remove(0);
    let endpoints = fanout.request().target.endpoints().to_vec();
    assert_eq!(endpoints.len(), 2);
    for (index, endpoint) in endpoints.iter().enumerate() {
        assert_eq!(
            fanout.target_status(index),
            Some(cgka_traits::FanoutTargetStatus::RetryableUnavailable)
        );
        assert_eq!(fanout.target_attempt_count(index), 1);
        let expected = if endpoint == &timed_out {
            "connect relay timed out"
        } else {
            "connect relay failed"
        };
        assert_eq!(
            fanout
                .target_failure(index)
                .map(|failure| failure.reason.as_str()),
            Some(expected),
            "each relay's reported failure must reach its fanout target"
        );
    }
    assert!(matches!(
        fanout.mls_state(),
        cgka_traits::FanoutMlsState::Pending(_)
    ));
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::PendingPublication
    );

    // A relay that just failed waits for its backoff before the exact retry.
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(adapter.publishes().len(), 2);
    let failed_at = wall.now().0;
    wall.set(failed_at + 4);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(adapter.publishes().len(), 2, "backoff has not elapsed");
    wall.set(failed_at + 5);
    runtime.run_due_maintenance().await.unwrap();
    let publishes = adapter.publishes();
    assert_eq!(
        publishes.len(),
        4,
        "the exact retry runs once backoff elapses"
    );
    assert!(
        publishes
            .iter()
            .all(|publish| publish.message == publishes[0].message)
    );
    assert_eq!(
        single_endpoints(&publishes[2..]),
        vec![refused.clone(), timed_out.clone()],
        "the retry reaches every failed relay"
    );
    drop(runtime);

    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!audit.contains("wss://"));
    let rows = audit
        .lines()
        .map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).expect("strict v5 row");
            serde_json::from_str::<serde_json::Value>(line).unwrap()
        })
        .collect::<Vec<_>>();
    let attempts = rows
        .iter()
        .filter(|row| row["event"]["type"] == "publish_attempt")
        .collect::<Vec<_>>();
    assert_eq!(attempts.len(), 2, "both passes are audited");
    assert_eq!(
        attempts[0]["event"]["endpoint_refs"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let outcomes = rows
        .iter()
        .filter(|row| row["event"]["type"] == "publish_outcome")
        .collect::<Vec<_>>();
    assert_eq!(outcomes.len(), 2, "both passes are audited");
    let outcome = outcomes[0];
    assert_eq!(outcome["event"]["met_required_acks"], false);
    assert!(
        outcome["event"]["accepted_endpoint_refs"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );
    let failed_relays = outcome["event"]["failed_relays"].as_array().unwrap();
    assert_eq!(failed_relays.len(), 2);
    for (endpoint, reason) in [
        (&timed_out, "connect_relay_timed_out"),
        (&refused, "connect_relay_failed"),
    ] {
        let endpoint_ref =
            marmot_forensics::v5::EndpointRef::from_normalized_url(&endpoint.0).unwrap();
        let relay = failed_relays
            .iter()
            .find(|relay| relay["endpoint_ref"] == endpoint_ref.as_str())
            .unwrap_or_else(|| panic!("missing relay row: {failed_relays:?}"));
        assert_eq!(relay["reason"], reason, "{failed_relays:?}");
    }
    assert!(
        rows.iter()
            .all(|row| row["event"]["reason"] != "unclassified"),
        "no publish row may fall back to an unclassified cause"
    );
}

#[tokio::test]
async fn create_group_rolls_back_pending_when_publish_acks_are_insufficient() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot rollback key").unwrap();
    let mut bob_session = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let bob_id = bob_session.self_id();
    let session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let adapter = RecordingAdapter::default();
    adapter.accept_only_endpoints(Vec::new());
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_inbox_route(
                bob_id,
                vec![TransportEndpoint("wss://bob-inbox.example".into())],
            );
    let mut runtime =
        AccountDeviceRuntime::new(session, adapter, policy, RecordingKeyPackages::default());

    let (group_id, effects) = runtime
        .create_group(CreateGroupRequest {
            name: "runtime rollback".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    assert_eq!(effects.pending.len(), 1);
    assert!(matches!(
        effects.pending[0],
        PendingResolution::RolledBack { .. }
    ));
    assert_eq!(effects.failures.len(), 1);
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 0);
    assert_eq!(runtime.session().members(&group_id).unwrap().len(), 1);
}

// A "best effort" routing policy (`required_acks == 0`) must still fail a
// publish that no endpoint accepted: confirming it would advance the local
// epoch/membership past a welcome that reached no relay (#375).
#[tokio::test]
async fn create_group_with_best_effort_acks_rolls_back_when_nothing_accepted() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot best effort key").unwrap();
    let mut bob_session = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let bob_id = bob_session.self_id();
    let session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let adapter = RecordingAdapter::default();
    adapter.accept_only_endpoints(Vec::new());
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .required_acks(0)
            .with_inbox_route(
                bob_id,
                vec![TransportEndpoint("wss://bob-inbox.example".into())],
            );
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    let (group_id, effects) = runtime
        .create_group(CreateGroupRequest {
            name: "runtime best effort".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    assert_eq!(effects.pending.len(), 1);
    assert!(matches!(
        effects.pending[0],
        PendingResolution::RolledBack { .. }
    ));
    assert_eq!(effects.failures.len(), 1);
    assert_eq!(effects.reports.len(), 1);
    assert_eq!(effects.reports[0].accepted_count(), 0);
    assert!(!effects.reports[0].met_required_acks());
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 0);
    assert_eq!(runtime.session().members(&group_id).unwrap().len(), 1);
}

#[tokio::test]
async fn create_group_stops_welcome_publish_after_unexposed_failure() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot create stop key").unwrap();
    let mut bob_session = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let mut carol_session = session(dir.path().join("carol.sqlite"), &key, b"carol");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let carol_kp = carol_session.fresh_key_package().await.unwrap();
    let bob_id = bob_session.self_id();
    let carol_id = carol_session.self_id();
    let session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let adapter = RecordingAdapter::default();
    adapter.accept_only_endpoints(Vec::new());
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_inbox_route(
                bob_id,
                vec![TransportEndpoint("wss://bob-inbox.example".into())],
            )
            .with_inbox_route(
                carol_id,
                vec![TransportEndpoint("wss://carol-inbox.example".into())],
            );
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    let (group_id, effects) = runtime
        .create_group(CreateGroupRequest {
            name: "runtime unexposed failure".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    assert_eq!(effects.pending.len(), 1);
    assert!(matches!(
        effects.pending[0],
        PendingResolution::RolledBack { .. }
    ));
    assert_eq!(effects.failures.len(), 1);
    assert_eq!(effects.reports.len(), 1);
    assert_eq!(effects.reports[0].accepted_count(), 0);
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 0);
    assert_eq!(runtime.session().members(&group_id).unwrap().len(), 1);
    assert_eq!(adapter.publishes().len(), 1);
}

#[tokio::test]
async fn current_founding_welcomes_publish_with_bounded_concurrency() {
    for recipient_count in [1usize, 5, 20] {
        let dir = relaxed_storage_dir().unwrap();
        let key = SqlCipherKey::new(format!("bounded Welcome key {recipient_count}")).unwrap();
        let mut members = Vec::with_capacity(recipient_count);
        let mut policy = StaticTransportRouting::new(vec![TransportEndpoint(
            "wss://alice-inbox.example".into(),
        )]);
        for index in 0..recipient_count {
            let identity = format!("recipient-{recipient_count}-{index}");
            let mut recipient = current_session(
                dir.path().join(format!("recipient-{index}.sqlite")),
                &key,
                identity.as_bytes(),
            );
            members.push(recipient.fresh_key_package().await.unwrap());
            policy = policy.with_inbox_route(
                recipient.self_id(),
                vec![TransportEndpoint(format!(
                    "wss://recipient-{index}.example"
                ))],
            );
        }
        let adapter = RecordingAdapter::default();
        let gate = adapter.gate_welcome_publishes();
        let session = current_session(
            dir.path().join("alice.sqlite"),
            &key,
            format!("alice-{recipient_count}").as_bytes(),
        );
        let mut runtime = AccountDeviceRuntime::new(
            session,
            adapter.clone(),
            policy,
            RecordingKeyPackages::default(),
        );
        let create = tokio::spawn(async move {
            runtime
                .create_group(CreateGroupRequest {
                    name: format!("bounded {recipient_count}"),
                    description: String::new(),
                    members,
                    required_features: Vec::new(),
                    app_components: Vec::new(),
                    initial_admins: Vec::new(),
                })
                .await
        });

        let expected_parallelism = recipient_count.min(8);
        tokio::time::timeout(Duration::from_secs(5), async {
            while gate.max_active.load(Ordering::SeqCst) < expected_parallelism {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Welcome publishes should fill the bounded worker set");
        assert_eq!(gate.max_active.load(Ordering::SeqCst), expected_parallelism);
        gate.release.add_permits(recipient_count);

        let (_, effects) = create.await.unwrap().unwrap();
        assert_eq!(effects.reports.len(), recipient_count);
        assert_eq!(adapter.publishes().len(), recipient_count);
        assert!(gate.max_active.load(Ordering::SeqCst) <= 8);
    }
}

#[tokio::test]
async fn current_founding_welcomes_survive_restart_before_publication() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot current founding prepare crash key").unwrap();
    let mut bob_session =
        current_session(dir.path().join("bob-prepare.sqlite"), &key, b"bob-prepare");
    let mut carol_session = current_session(
        dir.path().join("carol-prepare.sqlite"),
        &key,
        b"carol-prepare",
    );
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let carol_kp = carol_session.fresh_key_package().await.unwrap();
    let alice_path = dir.path().join("alice-prepare.sqlite");
    let session = current_session(&alice_path, &key, b"alice-prepare");
    let adapter = RecordingAdapter::default();
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter,
        policy.clone(),
        RecordingKeyPackages::default(),
    );

    let prepared = runtime
        .session_mut()
        .create_group(CreateGroupRequest {
            name: "prepared current founding".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let expected_ids = match &prepared.effects.publish[..] {
        [PublishWork::FoundingGroupCreated { welcomes }] => welcomes
            .iter()
            .map(|welcome| welcome.id.clone())
            .collect::<Vec<_>>(),
        other => panic!("expected founding Welcome work, got {other:?}"),
    };
    assert_eq!(expected_ids.len(), 2);
    drop(runtime);

    let restarted = AccountDeviceRuntime::new(
        current_session(&alice_path, &key, b"alice-prepare"),
        RecordingAdapter::default(),
        policy,
        RecordingKeyPackages::default(),
    );
    let mut recovered_ids = restarted
        .outstanding_welcome_deliveries()
        .unwrap()
        .into_iter()
        .map(|(_, welcome)| welcome.id)
        .collect::<Vec<_>>();
    recovered_ids.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let mut expected_ids = expected_ids;
    expected_ids.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    assert_eq!(recovered_ids, expected_ids);
    assert_eq!(
        restarted.session().epoch(&prepared.group_id).unwrap().0,
        1,
        "recovery discovers delivery work without creating or merging the group again"
    );
}

#[tokio::test]
async fn current_founding_create_keeps_group_when_every_welcome_delivery_fails() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot current founding delivery key").unwrap();
    let mut bob_session = current_session(dir.path().join("bob.sqlite"), &key, b"bob-current");
    let mut carol_session =
        current_session(dir.path().join("carol.sqlite"), &key, b"carol-current");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let carol_kp = carol_session.fresh_key_package().await.unwrap();
    let bob_id = bob_session.self_id();
    let carol_id = carol_session.self_id();
    let alice_path = dir.path().join("alice.sqlite");
    let session = current_session(&alice_path, &key, b"alice-current");
    let adapter = RecordingAdapter::default();
    adapter.accept_next(0);
    adapter.accept_next(0);
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_inbox_route(
                bob_id.clone(),
                vec![TransportEndpoint("wss://bob-inbox.example".into())],
            )
            .with_inbox_route(
                carol_id.clone(),
                vec![TransportEndpoint("wss://carol-inbox.example".into())],
            );
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    let (group_id, effects) = runtime
        .create_group(CreateGroupRequest {
            name: "canonical current founding".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    assert!(
        effects.pending.is_empty(),
        "founding creation has no transport-gated pending commit"
    );
    assert!(matches!(
        effects.events.as_slice(),
        [GroupEvent::GroupCreated { group_id: created }] if created == &group_id
    ));
    assert_eq!(effects.reports.len(), 2);
    assert_eq!(effects.failures.len(), 2);
    assert_eq!(effects.welcome_failures.len(), 2);
    assert_eq!(adapter.publishes().len(), 2);
    assert!(
        adapter
            .publishes()
            .iter()
            .all(|request| matches!(request.message.envelope, TransportEnvelope::Welcome { .. })),
        "founding creation must not publish an ordinary group commit"
    );
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 1);
    assert_eq!(runtime.session().members(&group_id).unwrap().len(), 3);

    let mut failed_recipients = effects
        .welcome_failures
        .iter()
        .map(|failure| failure.recipient.clone())
        .collect::<Vec<_>>();
    failed_recipients.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let mut expected_recipients = vec![bob_id.clone(), carol_id.clone()];
    expected_recipients.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    assert_eq!(failed_recipients, expected_recipients);
    assert_ne!(
        effects.welcome_failures[0].message_id, effects.welcome_failures[1].message_id,
        "each invitee has an independent durable Welcome artifact"
    );
    for failure in &effects.welcome_failures {
        assert_eq!(failure.group_id, Some(group_id.clone()));
        let (stored_group, stored_welcome) = runtime
            .session()
            .stored_sent_welcome(&failure.message_id)
            .unwrap();
        assert_eq!(stored_group, group_id);
        assert_eq!(stored_welcome.id, failure.message_id);
    }
    assert_eq!(
        runtime.outstanding_welcome_deliveries().unwrap().len(),
        2,
        "both failed founding Welcomes remain discoverable without in-process failure handles"
    );

    // Restart before retrying exactly one stored Welcome. It succeeds without
    // merging or publishing another commit, and leaves the other failed
    // delivery independently addressable by its own message id.
    drop(runtime);
    let restarted_adapter = RecordingAdapter::default();
    let restarted_policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_inbox_route(
                bob_id,
                vec![TransportEndpoint("wss://bob-inbox.example".into())],
            )
            .with_inbox_route(
                carol_id,
                vec![TransportEndpoint("wss://carol-inbox.example".into())],
            );
    // An hour on, past the backoff of the failed attempts.
    let mut runtime = AccountDeviceRuntime::new(
        current_session(&alice_path, &key, b"alice-current"),
        restarted_adapter.clone(),
        restarted_policy,
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(unix_now() + 60 * 60)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    let retried = runtime
        .redeliver_welcome(&effects.welcome_failures[0].message_id)
        .await
        .unwrap();
    assert!(retried.failures.is_empty());
    assert!(retried.welcome_failures.is_empty());
    assert_eq!(retried.reports.len(), 1);
    assert_eq!(adapter.publishes().len(), 2);
    assert_eq!(restarted_adapter.publishes().len(), 1);
    assert_eq!(
        restarted_adapter.publishes()[0].message.id,
        effects.welcome_failures[0].message_id
    );
    let outstanding_after_retry = runtime.outstanding_welcome_deliveries().unwrap();
    assert_eq!(outstanding_after_retry.len(), 1);
    assert_eq!(
        outstanding_after_retry[0].1.id,
        effects.welcome_failures[1].message_id
    );
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 1);

    // The startup API supplies no group context. Its failed attempt must
    // recover that context from this same retained native Welcome, without
    // manufacturing a new repair obligation or losing the remaining debt.
    restarted_adapter.accept_next(0);
    let groupless = runtime
        .retry_welcome_messages_with_audit_context(
            vec![outstanding_after_retry[0].1.clone()],
            Default::default(),
        )
        .await
        .unwrap();
    let [failure] = groupless.welcome_failures.as_slice() else {
        panic!("one failed retained Welcome");
    };
    assert!(
        failure.message_id == effects.welcome_failures[1].message_id,
        "startup failure keeps its exact Welcome handle"
    );
    assert!(
        failure.group_id.as_ref() == Some(&group_id),
        "groupless startup retry must recover the stored Welcome group context"
    );
    assert_eq!(runtime.outstanding_welcome_deliveries().unwrap().len(), 1);
}

#[tokio::test]
async fn current_founding_welcome_finish_failure_still_reconciles_later_recipients() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot current founding finish failure key").unwrap();
    let mut bob_session =
        current_session(dir.path().join("bob-finish.sqlite"), &key, b"bob-finish");
    let mut carol_session = current_session(
        dir.path().join("carol-finish.sqlite"),
        &key,
        b"carol-finish",
    );
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let carol_kp = carol_session.fresh_key_package().await.unwrap();
    let bob_id = bob_session.self_id();
    let carol_id = carol_session.self_id();
    let alice_path = dir.path().join("alice-finish.sqlite");
    let session = current_session(&alice_path, &key, b"alice-finish");
    let adapter = RecordingAdapter::default();
    let held = Arc::new(Mutex::new(None));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let (completed, mut completion_order) = tokio::sync::mpsc::unbounded_channel();
    let controlled_adapter = OutOfOrderWelcomeAdapter {
        inner: adapter.clone(),
        held: held.clone(),
        release: release.clone(),
        completed,
    };
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_inbox_route(
                bob_id.clone(),
                vec![TransportEndpoint("wss://bob-inbox.example".into())],
            )
            .with_inbox_route(
                carol_id.clone(),
                vec![TransportEndpoint("wss://carol-inbox.example".into())],
            );
    let mut runtime = AccountDeviceRuntime::new(
        session,
        controlled_adapter,
        policy.clone(),
        RecordingKeyPackages::default(),
    );

    // Prepare the founding create without transport side effects so the
    // finish-stage failure can be armed for exactly one exposed Welcome.
    let prepared = runtime
        .session_mut()
        .create_group(CreateGroupRequest {
            name: "founding finish failure".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcomes = match &prepared.effects.publish[..] {
        [PublishWork::FoundingGroupCreated { welcomes }] => welcomes.clone(),
        other => panic!("expected founding Welcome work, got {other:?}"),
    };
    assert_eq!(welcomes.len(), 2);
    let welcome_id_for = |recipient: &MemberId| {
        welcomes
            .iter()
            .find(|welcome| {
                matches!(
                    &welcome.envelope,
                    TransportEnvelope::Welcome { recipient: addressed } if addressed == recipient
                )
            })
            .map(|welcome| welcome.id.clone())
            .expect("welcome addressed to recipient")
    };
    let bob_welcome_id = welcome_id_for(&bob_id);
    let carol_welcome_id = welcome_id_for(&carol_id);

    // Bob's Welcome is published to the network, but its completion
    // bookkeeping fails as if the durable fanout persist lost the database
    // lock. Carol's identical work must still be reconciled.
    runtime.arm_finish_stage_failure(bob_welcome_id.clone());
    *held.lock().unwrap() = Some(welcomes[0].id.clone());
    let error = {
        let publication = runtime.publish_session_effects(prepared.effects);
        tokio::pin!(publication);
        let completed = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = &mut publication => panic!("publish finished while the first Welcome was held"),
                completed = completion_order.recv() => completed.expect("second publish completed"),
            }
        })
        .await
        .expect("the other Welcome must publish while the first is held");
        assert_eq!(completed, welcomes[1].id);
        release.add_permits(1);
        publication
            .await
            .expect_err("the armed finish-stage failure must surface")
    };
    assert_eq!(completion_order.try_recv().unwrap(), welcomes[0].id);
    assert!(
        matches!(error, AccountError::Session(_)),
        "expected the injected session failure, got {error:?}"
    );
    assert_eq!(
        adapter.publishes().len(),
        2,
        "both Welcomes were exposed to the network before the failure"
    );

    // Carol's completion bookkeeping still ran: her fanout record carries the
    // delivered acknowledgement instead of the pre-publication snapshot.
    let carol_fanout = runtime
        .session()
        .transport_fanout(&carol_welcome_id)
        .unwrap()
        .expect("carol fanout persisted");
    assert!(
        carol_fanout.targets.iter().all(|target| matches!(
            target.state,
            cgka_traits::maintenance::TransportFanoutAttemptState::Accepted
        )),
        "carol's exposed Welcome retained its delivered fanout state"
    );
    assert!(
        carol_fanout.exact_message.payload.is_empty() && carol_fanout.pow_message.is_none(),
        "carol's settled Welcome fanout compacted its payload bytes"
    );
    let bob_fanout = runtime
        .session()
        .transport_fanout(&bob_welcome_id)
        .unwrap()
        .expect("bob fanout persisted");
    assert!(
        bob_fanout.targets.iter().all(|target| matches!(
            target.state,
            cgka_traits::maintenance::TransportFanoutAttemptState::Unattempted
        )),
        "bob's failed finish leaves the pre-publication fanout snapshot retryable"
    );

    // Across a restart only bob's Welcome remains an outstanding delivery
    // obligation; carol's already-delivered Welcome is not republished, and
    // passing it again through `publish_welcome_messages_with_audit_context`
    // returns idempotently without re-sending or erroring on compacted payload.
    drop(runtime);
    let restarted_adapter = RecordingAdapter::default();
    let mut restarted = AccountDeviceRuntime::new(
        current_session(&alice_path, &key, b"alice-finish"),
        restarted_adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );
    let outstanding = restarted.outstanding_welcome_deliveries().unwrap();
    assert_eq!(outstanding.len(), 1);
    assert_eq!(outstanding[0].0, prepared.group_id);
    assert_eq!(outstanding[0].1.id, bob_welcome_id);

    let replayed = restarted
        .publish_welcome_messages_with_audit_context(
            vec![welcomes[1].clone()],
            Some(prepared.group_id.clone()),
            marmot_forensics::AuditEventContext::default(),
        )
        .await
        .expect("re-publishing a compacted settled Welcome must succeed idempotently");
    assert!(replayed.failures.is_empty());
    assert!(restarted_adapter.publishes().is_empty());
    let carol_after = restarted
        .session()
        .transport_fanout(&carol_welcome_id)
        .unwrap()
        .expect("carol fanout stays persisted");
    assert!(carol_after.exact_message.payload.is_empty());
}

#[tokio::test]
async fn create_group_confirms_pending_when_welcome_was_partially_exposed() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot partial create key").unwrap();
    let mut bob_session = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let bob_id = bob_session.self_id();
    let session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let adapter = RecordingAdapter::default();
    adapter.accept_only_endpoints(vec![TransportEndpoint("wss://bob-inbox-a.example".into())]);
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .required_acks(2)
            .with_inbox_route(
                bob_id.clone(),
                vec![
                    TransportEndpoint("wss://bob-inbox-a.example".into()),
                    TransportEndpoint("wss://bob-inbox-b.example".into()),
                ],
            );
    let mut runtime = AccountDeviceRuntime::new(
        session,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    let (group_id, effects) = runtime
        .create_group(CreateGroupRequest {
            name: "runtime partial create".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    assert_eq!(effects.pending.len(), 1);
    assert!(matches!(
        effects.pending[0],
        PendingResolution::Confirmed { .. }
    ));
    assert_eq!(effects.failures.len(), 1);
    assert_eq!(effects.reports.len(), 1);
    assert_eq!(effects.reports[0].accepted_count(), 1);
    assert!(!effects.reports[0].met_required_acks());
    // The confirmed create left bob's welcome under-acked: the structured
    // record pairs the failure with its recipient and group for re-delivery
    // (mdk#352).
    assert_eq!(effects.welcome_failures.len(), 1);
    assert_eq!(effects.welcome_failures[0].recipient, bob_id);
    assert_eq!(
        effects.welcome_failures[0].message_id,
        effects.failures[0].message_id
    );
    assert_eq!(effects.welcome_failures[0].group_id, Some(group_id.clone()));
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 1);
    assert_eq!(runtime.session().members(&group_id).unwrap().len(), 2);

    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 2);
    assert!(
        publishes
            .iter()
            .all(|publish| matches!(publish.message.envelope, TransportEnvelope::Welcome { .. }))
    );
    assert_eq!(publishes[0].message, publishes[1].message);
}

#[tokio::test]
async fn group_evolution_confirms_commit_when_welcome_publish_fails() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot evolution partial publish key").unwrap();
    let mut alice_session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let mut bob_session = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let mut carol_session = session(dir.path().join("carol.sqlite"), &key, b"carol");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let carol_kp = carol_session.fresh_key_package().await.unwrap();
    let carol_id = carol_session.self_id();

    let created = alice_session
        .create_group(CreateGroupRequest {
            name: "runtime evolution".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let create_pending = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, .. } => *pending,
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice_session
        .confirm_published(create_pending)
        .await
        .unwrap();

    let adapter = RecordingAdapter::default();
    adapter.accept_next(1);
    adapter.accept_next(0);
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .with_group_route(
                created.group_id.clone(),
                created.group_id.as_slice().to_vec(),
                vec![TransportEndpoint("wss://group.example".into())],
            )
            .with_inbox_route(
                carol_id.clone(),
                vec![TransportEndpoint("wss://carol-inbox.example".into())],
            );
    let mut runtime = AccountDeviceRuntime::new(
        alice_session,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    let effects = runtime
        .send(SendIntent::Invite {
            group_id: created.group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    assert_eq!(effects.pending.len(), 1);
    assert!(matches!(
        effects.pending[0],
        PendingResolution::Confirmed { .. }
    ));
    assert_eq!(effects.failures.len(), 1);
    // The commit is confirmed, so carol's undelivered welcome surfaces as a
    // structured re-delivery handle rather than only a flat failure string
    // (mdk#352).
    assert_eq!(effects.welcome_failures.len(), 1);
    assert_eq!(effects.welcome_failures[0].recipient, carol_id);
    assert_eq!(
        effects.welcome_failures[0].message_id,
        effects.failures[0].message_id
    );
    assert_eq!(
        effects.welcome_failures[0].group_id,
        Some(created.group_id.clone())
    );
    assert_eq!(runtime.session().epoch(&created.group_id).unwrap().0, 2);
    assert_eq!(
        runtime.session().members(&created.group_id).unwrap().len(),
        3
    );

    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 2);
    assert!(matches!(
        publishes[0].message.envelope,
        TransportEnvelope::GroupMessage { .. }
    ));
    assert!(matches!(
        publishes[1].message.envelope,
        TransportEnvelope::Welcome { .. }
    ));

    // Re-delivery repairs carol's join from the stored welcome: the adapter
    // (now accepting) receives the same welcome id again and the epoch does
    // not advance — no re-commit.
    let redelivered = runtime
        .redeliver_welcome(&effects.welcome_failures[0].message_id)
        .await
        .unwrap();
    assert_eq!(redelivered.reports.len(), 1);
    assert!(redelivered.reports[0].met_required_acks());
    assert!(redelivered.failures.is_empty());
    assert!(redelivered.welcome_failures.is_empty());
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 3);
    assert!(matches!(
        publishes[2].message.envelope,
        TransportEnvelope::Welcome { .. }
    ));
    assert_eq!(
        publishes[2].message.id,
        effects.welcome_failures[0].message_id
    );
    assert_eq!(runtime.session().epoch(&created.group_id).unwrap().0, 2);

    // A non-welcome message id is rejected without publishing anything.
    let commit_id = publishes[0].message.id.clone();
    let error = runtime.redeliver_welcome(&commit_id).await.unwrap_err();
    assert!(matches!(
        error.as_engine_error(),
        Some(cgka_traits::EngineError::Backend(reason))
            if reason == "stored message is not an outbound sent record"
    ));
    assert_eq!(adapter.publishes().len(), 3);
}

// mdk#499 regression: an explicit group-evolution commit that a relay
// accepted but that missed `required_acks` has already been exposed to peers.
// Rolling it back locally diverges the sender from recipients; mirror the
// `publish_pending`/group-created exposure rule and keep the commit, then still
// publish the invite welcome.
#[tokio::test]
async fn group_evolution_confirms_pending_when_commit_was_partially_exposed() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot evolution partial commit key").unwrap();
    let mut alice_session = session(dir.path().join("alice.sqlite"), &key, b"alice");
    let mut bob_session = session(dir.path().join("bob.sqlite"), &key, b"bob");
    let mut carol_session = session(dir.path().join("carol.sqlite"), &key, b"carol");
    let bob_kp = bob_session.fresh_key_package().await.unwrap();
    let carol_kp = carol_session.fresh_key_package().await.unwrap();
    let carol_id = carol_session.self_id();

    let created = alice_session
        .create_group(CreateGroupRequest {
            name: "runtime partial evolution commit".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let create_pending = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, .. } => *pending,
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice_session
        .confirm_published(create_pending)
        .await
        .unwrap();

    let adapter = RecordingAdapter::default();
    // Endpoint policy: group-a accepts the commit, group-b does not, and both
    // carol inbox endpoints accept the welcome.
    adapter.accept_only_endpoints(vec![
        TransportEndpoint("wss://group-a.example".into()),
        TransportEndpoint("wss://carol-inbox-a.example".into()),
        TransportEndpoint("wss://carol-inbox-b.example".into()),
    ]);
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .required_acks(2)
            .with_group_route(
                created.group_id.clone(),
                created.group_id.as_slice().to_vec(),
                vec![
                    TransportEndpoint("wss://group-a.example".into()),
                    TransportEndpoint("wss://group-b.example".into()),
                ],
            )
            .with_inbox_route(
                carol_id,
                vec![
                    TransportEndpoint("wss://carol-inbox-a.example".into()),
                    TransportEndpoint("wss://carol-inbox-b.example".into()),
                ],
            );
    let mut runtime = AccountDeviceRuntime::new(
        alice_session,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    let effects = runtime
        .send(SendIntent::Invite {
            group_id: created.group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    assert_eq!(effects.pending.len(), 1);
    assert!(
        matches!(effects.pending[0], PendingResolution::Confirmed { .. }),
        "relay-accepted group evolution commit must be confirmed, got {:?}",
        effects.pending[0]
    );
    assert_eq!(effects.failures.len(), 1);
    assert_eq!(effects.reports.len(), 2);
    assert_eq!(effects.reports[0].accepted_count(), 1);
    assert!(!effects.reports[0].met_required_acks());
    assert_eq!(effects.reports[1].accepted_count(), 2);
    assert!(effects.reports[1].met_required_acks());
    // The under-acked message here is the commit, not the welcome — the
    // commit's ack-miss must not be misclassified as a welcome-delivery
    // failure.
    assert!(effects.welcome_failures.is_empty());
    assert_eq!(runtime.session().epoch(&created.group_id).unwrap().0, 2);
    assert_eq!(
        runtime.session().members(&created.group_id).unwrap().len(),
        3
    );

    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 3);
    assert!(matches!(
        publishes[0].message.envelope,
        TransportEnvelope::GroupMessage { .. }
    ));
    assert!(matches!(
        publishes[1].message.envelope,
        TransportEnvelope::GroupMessage { .. }
    ));
    assert!(matches!(
        publishes[2].message.envelope,
        TransportEnvelope::Welcome { .. }
    ));
}

// mdk#426 regression: hydration-quarantine events must reach the
// app/account layer through the no-inbound `drain()` path, not only when an
// unrelated relay delivery happens to trigger an engine drain. Build a session
// DB with a group whose Marmot metadata exists but whose OpenMLS state is
// missing, reopen it (which quarantines the group during hydration), and assert
// `AccountDeviceRuntime::drain()` surfaces `GroupHydrationQuarantined` with no
// inbound traffic at all.
#[tokio::test]
async fn drain_surfaces_hydration_quarantine_without_inbound_delivery() {
    use cgka_traits::GroupCapabilities;
    use cgka_traits::engine::GroupHydrationQuarantineReason;
    use cgka_traits::group::Group;
    use cgka_traits::types::{EpochId, GroupId};
    use storage_sqlite::SqliteAccountStorage;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot drain quarantine key").unwrap();
    let db_path = dir.path().join("alice.sqlite");

    // Create a healthy account DB so the schema exists, then close it.
    drop(session(&db_path, &key, b"alice"));

    // Inject a Marmot group record with no backing OpenMLS state directly into
    // the same encrypted DB. On reopen this group is quarantined with
    // `OpenMlsGroupMissing` instead of aborting account open (#151 / #417).
    let broken_group = GroupId::new(b"missing-openmls-state".to_vec());
    {
        let storage = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
        storage
            .put_group(&Group {
                id: broken_group.clone(),
                name: "broken".into(),
                description: String::new(),
                members: Vec::new(),
                epoch: EpochId(9),
                required_capabilities: GroupCapabilities::default(),
                protocol_profile: cgka_traits::group::ProtocolProfile::Legacy,
                removed: false,
                unrecoverable: false,
                disbanded: None,
                join_epoch: EpochId(0),
                local_copy_install_epoch: EpochId(0),
                self_removed_sibling_slots: Default::default(),
                local_copy_welcome_created_at: None,
                local_copy_welcome_created_at_is_lower_bound: false,
                device_roster_departures: Vec::new(),
                leaf_incarnations: Default::default(),
                reinit_offers: Vec::new(),
                reinitialized: None,
                reinit_origin: None,
            })
            .unwrap();
    }

    // Reopen the session (hydration quarantines the bad group) and wrap it in a
    // runtime. No transport delivery is ingested.
    let reopened = session(&db_path, &key, b"alice");
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        reopened,
        RecordingAdapter::default(),
        policy,
        RecordingKeyPackages::default(),
    );

    // The group is queryable via the recovery surface...
    let quarantined = runtime.quarantined_groups();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].0, broken_group);
    assert_eq!(
        quarantined[0].1,
        GroupHydrationQuarantineReason::OpenMlsGroupMissing
    );

    // ...and the typed event reaches subscribers through drain() with no
    // inbound relay traffic — the bug this fixes.
    let effects = runtime.drain().await.unwrap();
    assert!(
        effects.events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupHydrationQuarantined {
                group_id,
                reason: GroupHydrationQuarantineReason::OpenMlsGroupMissing,
            } if group_id == &broken_group
        )),
        "quarantine event missing from drain(): {:?}",
        effects.events
    );

    // A second drain is empty: the queued event was consumed, not replayed.
    let drained_again = runtime.drain().await.unwrap();
    assert!(
        !drained_again
            .events
            .iter()
            .any(|event| matches!(event, GroupEvent::GroupHydrationQuarantined { .. })),
        "quarantine event should not replay on a second drain: {:?}",
        drained_again.events
    );
}

// mdk#483 regression: an auto-published commit (here, the admin's
// auto-commit of a peer self-remove proposal) that a relay *accepted* but that
// did not meet `required_acks` must be CONFIRMED, not rolled back. Rolling it
// back leaves the sender's local row falsely failed while peers already have
// the message — a resend then duplicates it in-group and convergence retry is a
// no-op. This mirrors the welcome-exposure handling already covered by
// `create_group_confirms_pending_when_welcome_was_partially_exposed`, but for
// the `PublishWork::AutoPublish` path through `publish_pending`.
#[tokio::test]
async fn auto_publish_confirms_pending_when_commit_was_partially_exposed() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot auto publish partial key").unwrap();

    // Build alice (admin) and bob with the MIP-03 self-remove feature so a
    // `Leave` from bob becomes a remove *proposal* that alice auto-commits.
    let mut alice = session_with_registry(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice",
        selfremove_registry(),
    );
    let mut bob = session_with_registry(
        dir.path().join("bob.sqlite"),
        &key,
        b"bob",
        selfremove_registry(),
    );
    let bob_kp = bob.fresh_key_package().await.unwrap();

    // Create the group through the raw session and confirm the welcome so alice
    // is at a clean, settled epoch before the proposal arrives.
    let created = alice
        .create_group(CreateGroupRequest {
            name: "auto publish partial".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();
    let (create_pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(create_pending).await.unwrap();
    bob.ingest(welcome).await.unwrap();

    // Bob leaves -> remove proposal that alice will auto-commit on ingest.
    let leave = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    let proposal = match &leave.publish[0] {
        PublishWork::Proposal { msg, .. } => msg.clone(),
        other => panic!("expected proposal publish work, got {other:?}"),
    };

    // Wrap alice's session in a runtime whose adapter accepts the auto-published
    // commit on only ONE of the group's two endpoints, with required_acks=2.
    // That is "accepted by a relay but below the ack threshold": the bug rolled
    // this back; the fix must confirm it.
    let adapter = RecordingAdapter::default();
    adapter.accept_only_next(1);
    adapter.accept_next(0);
    let alice_id = alice.self_id();
    let policy =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example".into())])
            .required_acks(2)
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![
                    TransportEndpoint("wss://group-a.example".into()),
                    TransportEndpoint("wss://group-b.example".into()),
                ],
            );
    let mut runtime = AccountDeviceRuntime::new(
        alice,
        adapter.clone(),
        policy,
        RecordingKeyPackages::default(),
    );

    let delivery = TransportDelivery {
        account_id: alice_id,
        group_id_hint: Some(group_id.clone()),
        message: proposal,
        received_at: Timestamp(0),
        source: TransportDeliverySource {
            transport: TransportSource("marmot-account-test".into()),
            plane: TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: None,
            wire: None,
        },
    };

    let mut phases = Vec::new();
    let ingested = runtime
        .ingest_delivery_with_observer(&delivery, |phase, _elapsed, success| {
            phases.push((phase, success));
        })
        .await
        .unwrap();
    assert_eq!(
        phases,
        vec![
            (marmot_session::AccountIngestPhase::Engine, true),
            (marmot_session::AccountIngestPhase::EffectPublication, true),
        ]
    );
    assert_eq!(ingested.effects.pending_convergence, vec![group_id.clone()]);
    assert!(
        ingested.effects.pending.is_empty(),
        "ingest should schedule the delayed auto-commit, not publish it immediately"
    );

    tokio::time::sleep(std::time::Duration::from_millis(2_050)).await;
    let advanced = runtime.advance_convergence(&group_id).await.unwrap();

    // The auto-published commit was accepted by a relay but missed required_acks
    // — it must be confirmed (kept), not rolled back.
    assert_eq!(advanced.pending.len(), 1);
    assert!(
        matches!(advanced.pending[0], PendingResolution::Confirmed { .. }),
        "relay-accepted auto-publish must be confirmed, got {:?}",
        advanced.pending[0]
    );
    // The commit publish was attempted and reported under-threshold acceptance.
    assert_eq!(advanced.reports.len(), 1);
    assert_eq!(advanced.reports[0].accepted_count(), 1);
    assert!(!advanced.reports[0].met_required_acks());
    // The removal was applied locally: epoch advanced and bob is gone.
    assert_eq!(runtime.session().epoch(&group_id).unwrap().0, 2);
    assert_eq!(runtime.session().members(&group_id).unwrap().len(), 1);
}

fn app_payload_for(sender_hex: &str, payload: impl AsRef<[u8]>) -> Vec<u8> {
    MarmotAppEvent::new(
        sender_hex,
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        String::from_utf8(payload.as_ref().to_vec()).expect("test app payload is utf8"),
    )
    .encode()
    .expect("test app event encodes")
}

#[tokio::test]
async fn published_app_messages_carry_exact_source_state_and_adapter_identity() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot published app metadata key").unwrap();
    let mut supported = default_group_components();
    supported.insert(GROUP_MESSAGE_RETENTION_COMPONENT_ID);
    let alice_path = dir.path().join("alice-published-app.sqlite");
    let mut alice = session_with_registry_and_components(
        &alice_path,
        &key,
        b"alice-published-app",
        selfremove_registry(),
        supported.clone(),
    );
    let mut bob = session_with_registry_and_components(
        dir.path().join("bob-published-app.sqlite"),
        &key,
        b"bob-published-app",
        selfremove_registry(),
        supported.clone(),
    );
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let alice_hex = hex::encode(alice.self_id().as_slice());
    let created = alice
        .create_group(CreateGroupRequest {
            name: "published app metadata".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: GROUP_MESSAGE_RETENTION_COMPONENT_ID,
                data: 90u64.to_be_bytes().to_vec(),
            }],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();
    let (create_pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(create_pending).await.unwrap();
    bob.ingest(welcome).await.unwrap();

    let adapter = RecordingAdapter::default();
    let reported_message_id = MessageId::new(b"adapter-visible-app-message".to_vec());
    adapter.report_message_id_next(reported_message_id.clone());
    let adapter_handle = adapter.clone();
    let policy = StaticTransportRouting::new(vec![TransportEndpoint(
        "wss://published-app-inbox.example".into(),
    )])
    .with_group_route(
        group_id.clone(),
        group_id.as_slice().to_vec(),
        vec![TransportEndpoint(
            "wss://published-app-group.example".into(),
        )],
    );
    let mut runtime = AccountDeviceRuntime::new(
        alice,
        adapter.clone(),
        policy.clone(),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(42_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(1)),
    );

    let payload = app_payload_for(&alice_hex, b"typed metadata");
    let app_event_id = MarmotAppEvent::decode(&payload).unwrap().id;
    let effects = runtime
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    assert_ne!(
        effects.reports[0].message_id,
        adapter_handle.publishes()[0].message.id,
        "test adapter must exercise transport id replacement"
    );
    let expected_publication = PublishedApplicationMessage {
        publication_observation: Some(cgka_traits::PublicationObservation { at_ms: 42_000_000 }),
        authority: None,
        group_id: group_id.clone(),
        app_event_id: app_event_id.clone(),
        message_id: reported_message_id,
        source_epoch: EpochId(1),
        retention: cgka_traits::AppMessageRetentionDecision::new(1_700_000_000, 90),
    };
    assert_eq!(
        effects.published_app_messages,
        vec![expected_publication.clone()]
    );
    assert_eq!(
        runtime.session().outbound_fanouts().unwrap().len(),
        1,
        "an accepted app fanout must remain durable until app projection acknowledges it"
    );
    assert!(
        runtime.has_pending_outbound_fanouts(&group_id).unwrap(),
        "terminal accepted app fanout must remain scheduler-visible until cleanup acknowledgement"
    );
    assert_eq!(
        runtime.outbound_fanout_retry_delay_ms(&group_id).unwrap(),
        None,
        "local-only acknowledgement cleanup uses the scheduler's ordinary delay"
    );

    // Simulate termination after relay acceptance was persisted but before the
    // app finalized its optimistic timeline row. Reopening must replay the
    // exact publication metadata instead of deleting the only recovery record.
    drop(runtime);
    let reopened = session_with_registry_and_components(
        &alice_path,
        &key,
        b"alice-published-app",
        selfremove_registry(),
        supported.clone(),
    );
    let mut runtime =
        AccountDeviceRuntime::new(reopened, adapter, policy, RecordingKeyPackages::default());
    let recovered = runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(
        recovered.published_app_messages,
        vec![expected_publication],
        "restart recovery must replay an accepted app publication for idempotent projection"
    );
    runtime
        .acknowledge_published_app_messages(&recovered.published_app_messages)
        .unwrap();
    assert!(
        runtime.session().outbound_fanouts().unwrap().is_empty(),
        "app projection acknowledgement must retire the terminal recovery record"
    );
    assert!(
        runtime
            .resume_outbound_fanouts()
            .await
            .unwrap()
            .published_app_messages
            .is_empty(),
        "an acknowledged app publication must not replay again"
    );

    let leave = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    let proposal = match &leave.publish[0] {
        PublishWork::Proposal { msg, .. } => msg.clone(),
        other => panic!("expected Proposal publish work, got {other:?}"),
    };
    let proposal_effects = runtime
        .publish_session_effects(marmot_session::SessionEffects {
            events: Vec::new(),
            publish: vec![PublishWork::Proposal {
                msg: proposal,
                queued_intent: None,
            }],
            queued: Vec::new(),
            pending_convergence: Vec::new(),
        })
        .await
        .unwrap();
    assert!(
        proposal_effects.published_app_messages.is_empty(),
        "proposal reports must not be mislabeled as application publications"
    );
}

#[tokio::test]
async fn fanout_staging_failure_rolls_back_pending_mls_state() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot fanout staging rollback key").unwrap();
    let mut alice = session(
        dir.path().join("alice-stage-rollback.sqlite"),
        &key,
        b"alice-stage-rollback",
    );
    let created = alice
        .create_group(CreateGroupRequest {
            name: "before failed staging".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();
    let create_pending = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, .. } => *pending,
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(create_pending).await.unwrap();
    let baseline_epoch = alice.epoch(&group_id).unwrap();

    let adapter = RecordingAdapter::default();
    let routing = MismatchedPendingGroupRouting {
        wrong_group_id: GroupId::new(b"wrong-pending-group".to_vec()),
        endpoint: TransportEndpoint("wss://stage-rollback.example".into()),
    };
    let mut runtime = AccountDeviceRuntime::new(
        alice,
        adapter.clone(),
        routing,
        RecordingKeyPackages::default(),
    );

    let error = runtime
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("must roll back".into()),
            description: None,
        })
        .await
        .expect_err("mismatched pending group must fail fanout staging");
    assert!(matches!(
        error,
        AccountError::Transport(TransportAdapterError::PublishTargetMismatch { .. })
    ));
    assert!(
        adapter.publishes().is_empty(),
        "staging failure happens before any transport side effect"
    );
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), baseline_epoch);
    assert_eq!(
        runtime.session().group_record(&group_id).unwrap().name,
        "before failed staging",
        "failed pre-publish staging must roll back the projected group update"
    );

    // A second commit can stage and reaches the same routing validation,
    // proving the first pending state did not wedge the group.
    assert!(matches!(
        runtime
            .send(SendIntent::UpdateGroupData {
                group_id,
                name: Some("second attempt".into()),
                description: None,
            })
            .await,
        Err(AccountError::Transport(
            TransportAdapterError::PublishTargetMismatch { .. }
        ))
    ));
}

#[tokio::test]
async fn rejected_self_update_publication_rolls_back_instead_of_holding_pending_publish() {
    // Field incidents blamed a stalled self-update publication for wedging a
    // group in `PendingPublish` (and, before app payloads were retained across
    // that state, for failing user sends). This pins the bound that makes the
    // rejection case terminal: one complete attempt where every endpoint
    // rejected the event is an unambiguous all-failed publication, so the
    // pending publish rolls back on that attempt rather than waiting out the
    // 30s→1h per-target backoff — which never terminates on its own.
    //
    // Its counterpart is
    // `ambiguous_self_update_exposure_survives_restart_and_respects_retry_backoff`:
    // when the adapter *errors*, a relay may hold the event, so the same staged
    // commit deliberately keeps its obligation instead of risking a fork.
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot rejected self update key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let mut initial = current_session(database.clone(), &key, b"alice");
    let created = initial
        .create_group(CreateGroupRequest {
            name: "rejected self update".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let group_id = created.group_id;
    let source_epoch = initial.epoch(&group_id).unwrap();
    drop(initial);

    let adapter = RecordingAdapter::default();
    // Every endpoint rejects: an `Ok` report whose only endpoint answered with
    // an explicit terminal `OK false`. An endpoint missing from both lists is
    // an unknown acknowledgement, not a rejection.
    adapter.accept_only_endpoints(Vec::new());
    let routing =
        StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![TransportEndpoint("wss://group.example".into())],
            );
    let wall = Arc::new(TestWallClock::new(120_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        adapter.clone(),
        routing,
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(0)),
    );

    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    monotonic.set_millis(60_000);
    wall.set(120_060);
    runtime.run_due_maintenance().await.unwrap();
    let jittered = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    wall.set(jittered.not_before.unwrap().0);
    let effects = runtime.run_due_maintenance().await.unwrap();

    assert_eq!(adapter.publishes().len(), 1);
    assert!(runtime.session().transport_fanouts().unwrap().is_empty());
    assert!(
        runtime
            .session()
            .outbound_fanouts_for_group(&group_id)
            .unwrap()
            .is_empty(),
        "a rejection is a definite non-delivery, so the rolled-back fanout retires"
    );
    assert!(
        effects
            .pending
            .iter()
            .any(|resolution| matches!(resolution, PendingResolution::RolledBack { .. })),
        "a completely rejected publication must resolve its pending publish, not defer it; got {:?}",
        effects.pending
    );
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap(),
        source_epoch,
        "rollback must restore the epoch the self-update was staged from"
    );
    // Rollback compensated the staged evolution in the same transaction, so the
    // obligation has nothing left to re-publish and must re-stage rather than
    // cling to an event that reached no one. That is the liveness half of the
    // bound: without it a rejected publication leaves the rotation permanently
    // owed.
    //
    // The very next maintenance run must do it, with the clock exactly where
    // the rejection left it, and asserting that is the point. Nothing on this
    // path can legitimately delay the re-stage: `not_before` is only written by
    // the quiet-period arm, which a due obligation in `PendingPublication` never
    // reaches, and the re-staged commit gets a fresh fanout whose targets have
    // no `last_attempt_at`, so the 30s→1h per-target retry backoff has nothing
    // to measure from. Pinning the immediate re-stage means any future backoff
    // introduced here fails loudly instead of hiding behind a clock the test
    // advanced for it.
    adapter.accept_only_endpoints(vec![TransportEndpoint("wss://group.example".into())]);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap().0,
        source_epoch.0 + 1,
        "the obligation must re-stage and land a fresh self-update after the rejected one rolled back"
    );
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::Complete,
        "the rotation the rejected publication owed must end up satisfied"
    );
}

type SelfUpdateRuntime =
    AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, RecordingKeyPackages>;

/// Stage a self-update whose exact commit is durably published-but-unconfirmed:
/// the obligation sits in `PendingPublication`, the evolution is non-terminal,
/// and the commit has not merged, so the local leaf still matches the
/// evolution's `own_leaf_before_hash`.
async fn staged_self_update_awaiting_publication(
    database: std::path::PathBuf,
    key: &SqlCipherKey,
    adapter: RecordingAdapter,
    wall: Arc<TestWallClock>,
    monotonic: Arc<TestMonotonicClock>,
) -> (SelfUpdateRuntime, GroupId, MessageId) {
    let mut initial = current_session(database.clone(), key, b"alice");
    let created = initial
        .create_group(CreateGroupRequest {
            name: "crash-lost withdrawal".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let group_id = created.group_id;
    drop(initial);

    // The publish attempt errors after the bytes crossed the adapter boundary,
    // so exposure cannot be disproved and the exact event is retained instead of
    // rolled back. That is what leaves a live, non-terminal evolution behind.
    adapter.error_next();
    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, key, b"alice"),
        adapter,
        self_update_routing(&group_id),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(0)),
    );

    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
    runtime.run_due_maintenance().await.unwrap();
    monotonic.set_millis(60_000);
    wall.set(wall.now().0.saturating_add(60));
    runtime.run_due_maintenance().await.unwrap();
    let jittered = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    wall.set(jittered.not_before.unwrap().0);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::PendingPublication
    );
    (runtime, group_id, obligation_id)
}

fn self_update_routing(group_id: &GroupId) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
        .with_group_route(
            group_id.clone(),
            group_id.as_slice().to_vec(),
            vec![TransportEndpoint("wss://group.example".into())],
        )
}

fn sole_evolution(
    runtime: &SelfUpdateRuntime,
    group_id: &GroupId,
) -> cgka_traits::maintenance::DurableGroupEvolution {
    let mut evolutions = runtime
        .session()
        .group_evolutions_for_group(group_id)
        .unwrap();
    assert_eq!(
        evolutions.len(),
        1,
        "the harness stages exactly one evolution"
    );
    evolutions.remove(0)
}

// A convergence pass commits a superseded commit's disposition inside its apply
// transaction, and only afterwards does the account layer publish the pass's
// outbound work and reconcile `GroupStateInvalidated`. Engine events are
// in-memory, so a crash — or any error — in that window drops the announcement,
// and announce-once means no later pass repeats it. Without a state-derived
// repair the evolution stays non-terminal forever and `run_due_maintenance`
// keeps acting on a commit convergence already withdrew.
//
// The headline shape, and the costliest one. The publish acknowledgement already
// promoted this evolution to `Confirmed` and merged its commit `Processed`, so
// the obligation behind it is one `run_due_maintenance` away from completing
// outright. Convergence then parks that commit off the selected branch and rolls
// this device back onto the branch that won, which did not touch its leaf: after
// the rollback `own_leaf_hash` reads exactly the evolution's
// `own_leaf_before_hash` again, the same relation the staged harness holds
// pre-merge. Lose the announcement there and the obligation completes off a
// rotation convergence took back, dropping the leaf rotation it owed and
// rescheduling `next_periodic_rotation_at` from a leaf that never changed.
#[tokio::test]
async fn maintenance_supersedes_an_evolution_whose_withdrawal_announcement_was_lost() {
    use cgka_traits::MessageStorage;
    use cgka_traits::maintenance::GroupEvolutionPhase;
    use storage_sqlite::SqliteAccountStorage;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot crash-lost withdrawal key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let adapter = RecordingAdapter::default();
    let wall = Arc::new(TestWallClock::new(120_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let (runtime, group_id, obligation_id) = staged_self_update_awaiting_publication(
        database.clone(),
        &key,
        adapter.clone(),
        wall.clone(),
        monotonic.clone(),
    )
    .await;

    let mut evolution = sole_evolution(&runtime, &group_id);
    assert_ne!(
        evolution.phase,
        GroupEvolutionPhase::SupersededByConvergence
    );
    let commit_id = evolution.signed_message_id.clone().unwrap();
    // The publish acknowledgement that promotes the evolution is durable; the
    // obligation loop that would have settled the obligation behind it is not.
    // That is the record pair a process death between the two leaves.
    evolution.phase = GroupEvolutionPhase::Confirmed;
    runtime.session().put_group_evolution(&evolution).unwrap();
    assert_eq!(
        runtime.session().own_leaf_hash(&group_id).unwrap(),
        evolution.own_leaf_before_hash.clone().unwrap(),
        "the rollback onto the winning branch leaves this device's leaf exactly \
         where the evolution found it, so nothing satisfied the rotation"
    );
    drop(runtime);

    // The pass's apply transaction parked the commit off the selected branch and
    // committed. The `GroupStateInvalidated` it emitted was never consumed.
    {
        let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
        storage
            .update_message_state(&commit_id, cgka_traits::MessageState::ConvergenceDeferred)
            .unwrap();
    }

    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        adapter.clone(),
        self_update_routing(&group_id),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );

    runtime.run_due_maintenance().await.unwrap();

    assert_eq!(
        sole_evolution(&runtime, &group_id).phase,
        GroupEvolutionPhase::SupersededByConvergence,
        "a maintenance run must re-derive the supersession from the stored disposition"
    );
    let rearmed = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_ne!(
        rearmed.phase,
        cgka_traits::MaintenancePhase::Complete,
        "the obligation must not complete off a rotation convergence took back"
    );
    assert_eq!(
        rearmed.phase,
        cgka_traits::MaintenancePhase::Quiet,
        "the rotation the withdrawn commit owed must be re-armed, not settled by it"
    );
    assert_eq!(rearmed.semantic_rearm_count, 1);
    assert_eq!(
        rearmed.last_failure_code.as_deref(),
        Some("superseded_by_convergence"),
        "the repair must settle the obligation exactly as the event path does"
    );

    // Fixed point: a second run has nothing left to disagree about.
    let publishes_before = adapter.publishes().len();
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        sole_evolution(&runtime, &group_id).phase,
        GroupEvolutionPhase::SupersededByConvergence
    );
    let settled = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        settled.semantic_rearm_count, 1,
        "re-running the repair must not re-arm an obligation it already settled"
    );
    assert_eq!(settled.phase, cgka_traits::MaintenancePhase::Quiet);
    assert_eq!(
        adapter.publishes().len(),
        publishes_before,
        "a withdrawn commit must not be republished by the obligation behind it"
    );
}

// The mirror case, and the one that keeps the repair from being a blanket
// retirement: a commit whose stored disposition is not a withdrawal is still on
// the selected branch (or still in flight), so its evolution must be left alone
// and its obligation must keep driving the exact-event retry.
#[tokio::test]
async fn maintenance_leaves_an_evolution_alone_while_its_commit_is_still_live() {
    use cgka_traits::maintenance::GroupEvolutionPhase;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot live commit evolution key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let adapter = RecordingAdapter::default();
    let wall = Arc::new(TestWallClock::new(120_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let (mut runtime, group_id, obligation_id) = staged_self_update_awaiting_publication(
        database,
        &key,
        adapter.clone(),
        wall.clone(),
        monotonic.clone(),
    )
    .await;

    let before = sole_evolution(&runtime, &group_id);
    assert_ne!(before.phase, GroupEvolutionPhase::SupersededByConvergence);

    // No convergence pass withdrew anything, so the durable disposition still
    // says the commit is live and the retry past the backoff lands it.
    wall.set(wall.now().0.saturating_add(30));
    runtime.run_due_maintenance().await.unwrap();

    assert_eq!(
        sole_evolution(&runtime, &group_id).phase,
        GroupEvolutionPhase::Confirmed,
        "a live commit's evolution must reach Confirmed, not be retired by the state-derived sweep"
    );
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .semantic_rearm_count,
        0,
        "nothing superseded this obligation, so it must not be re-armed"
    );
}

// The other `run_due_maintenance` hazard behind the same repair: an evolution
// still in flight, whose obligation would otherwise keep republishing the exact
// commit convergence withdrew.
//
// The storage pairing staged here is synthetic, and says so: an `Attempting`
// evolution whose commit is still `Sent`. A real pass cannot park a `Sent` own
// commit — that state means a publish is outstanding, and a convergence pass
// only opens while the epoch is stable — so production reaches this arm one
// publish resolution later, with a `Prepared`/`Attempting` evolution whose
// commit has since been parked. What the case pins is the code path, not the
// pairing: the repair keys on the stored disposition alone, so an in-flight
// evolution is retired and its obligation re-armed exactly as a confirmed one
// is, and the commit is not republished.
#[tokio::test]
async fn maintenance_supersedes_an_in_flight_evolution_whose_commit_reads_parked() {
    use cgka_traits::MessageStorage;
    use cgka_traits::maintenance::GroupEvolutionPhase;
    use storage_sqlite::SqliteAccountStorage;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot in-flight withdrawal key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let adapter = RecordingAdapter::default();
    let wall = Arc::new(TestWallClock::new(120_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let (runtime, group_id, obligation_id) = staged_self_update_awaiting_publication(
        database.clone(),
        &key,
        adapter.clone(),
        wall.clone(),
        monotonic.clone(),
    )
    .await;

    let evolution = sole_evolution(&runtime, &group_id);
    assert_ne!(
        evolution.phase,
        GroupEvolutionPhase::SupersededByConvergence
    );
    let commit_id = evolution.signed_message_id.clone().unwrap();
    drop(runtime);

    {
        let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
        storage
            .update_message_state(&commit_id, cgka_traits::MessageState::ConvergenceDeferred)
            .unwrap();
    }

    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        adapter.clone(),
        self_update_routing(&group_id),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );

    let publishes_before = adapter.publishes().len();
    runtime.run_due_maintenance().await.unwrap();

    assert_eq!(
        sole_evolution(&runtime, &group_id).phase,
        GroupEvolutionPhase::SupersededByConvergence,
        "an in-flight evolution behind a parked commit must be retired too"
    );
    let rearmed = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(rearmed.phase, cgka_traits::MaintenancePhase::Quiet);
    assert_eq!(rearmed.semantic_rearm_count, 1);
    assert_eq!(
        adapter.publishes().len(),
        publishes_before,
        "the withdrawn commit must not be republished by the obligation behind it"
    );
}

// `reconcile_confirmed_own_leaf_rotations` fails every live obligation in a
// group whose epoch change shows this device is no longer a member, stamping
// `local_member_removed`. That verdict is terminal by construction: there is no
// local leaf left to rotate, so no self-update can ever satisfy the obligation.
//
// The evolution behind it is still non-terminal, and its commit can perfectly
// well read `ConvergenceDeferred` — the fork that removed this device is exactly
// the kind of adjudication that parks its commits. So the state-derived sweep
// reaches the same obligation, and without a terminal guard
// `mark_evolution_superseded` flips it `Failed` -> `Quiet`. `run_due_maintenance`
// then attempts a `SelfUpdate` in a group this device has left, once per tick
// forever — and invisibly, because `MaintenanceRunSummary.failures` counts only
// obligations sitting in `Failed`.
#[tokio::test]
async fn maintenance_supersession_leaves_a_failed_obligation_terminal() {
    use cgka_traits::MessageStorage;
    use cgka_traits::maintenance::GroupEvolutionPhase;
    use storage_sqlite::SqliteAccountStorage;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot failed obligation key").unwrap();
    let database = dir.path().join("alice.sqlite");
    let adapter = RecordingAdapter::default();
    let wall = Arc::new(TestWallClock::new(120_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let (runtime, group_id, obligation_id) = staged_self_update_awaiting_publication(
        database.clone(),
        &key,
        adapter.clone(),
        wall.clone(),
        monotonic.clone(),
    )
    .await;

    let evolution = sole_evolution(&runtime, &group_id);
    assert_ne!(
        evolution.phase,
        GroupEvolutionPhase::SupersededByConvergence
    );
    let commit_id = evolution.signed_message_id.clone().unwrap();

    // The fork removed this device, so the leaf-rotation reconciler failed the
    // obligation terminally.
    let mut failed = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    failed.phase = cgka_traits::MaintenancePhase::Failed;
    failed.last_failure_code = Some("local_member_removed".into());
    runtime
        .session()
        .put_maintenance_obligation(&failed)
        .unwrap();
    drop(runtime);

    // ... and the same pass parked the commit behind it, with the
    // `GroupStateInvalidated` never consumed.
    {
        let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
        storage
            .update_message_state(&commit_id, cgka_traits::MessageState::ConvergenceDeferred)
            .unwrap();
    }

    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        adapter.clone(),
        self_update_routing(&group_id),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );

    let publishes_before = adapter.publishes().len();
    for _ in 0..60 {
        runtime.run_due_maintenance().await.unwrap();
    }
    let activity = runtime.take_maintenance_activity();
    assert_eq!(
        activity.failed_transitions, 0,
        "restored failure is state, not sixty new edges"
    );
    assert_eq!(
        activity.self_update_attempts, 0,
        "terminal obligations do not execute"
    );

    assert_eq!(
        sole_evolution(&runtime, &group_id).phase,
        GroupEvolutionPhase::SupersededByConvergence,
        "the evolution is still retired: the commit behind it really was withdrawn"
    );
    let settled = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        settled.phase,
        cgka_traits::MaintenancePhase::Failed,
        "a terminally failed obligation must not be re-armed by a supersession"
    );
    assert_eq!(
        settled.last_failure_code.as_deref(),
        Some("local_member_removed"),
        "the terminal verdict must keep naming why it is terminal"
    );
    assert_eq!(
        settled.semantic_rearm_count, 0,
        "nothing re-armed, so nothing counted a semantic re-arm"
    );

    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::Failed
    );
    assert_eq!(
        adapter.publishes().len(),
        publishes_before,
        "no self-update may be attempted in a group this device has left"
    );
}

/// One single-member group with periodic rotation disabled, reopened under
/// `timing` with clocks that never advance. Returns the reopened runtime, the
/// group, and its epoch before any maintenance.
async fn manual_only_group_runtime(
    timing: MaintenanceTiming,
) -> (
    tempfile::TempDir,
    AccountDeviceRuntime<RecordingAdapter, StaticTransportRouting, RecordingKeyPackages>,
    cgka_traits::GroupId,
    cgka_traits::EpochId,
) {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot maintenance timing group key").unwrap();
    let mut initial_runtime = AccountDeviceRuntime::new(
        current_session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    let (group_id, created) = initial_runtime
        .create_group(CreateGroupRequest {
            name: "timing group".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert!(created.failures.is_empty());
    let mut maintenance_state = initial_runtime
        .session()
        .group_maintenance(&group_id)
        .unwrap()
        .unwrap();
    maintenance_state.periodic_enrolled = false;
    maintenance_state.next_periodic_rotation_at = None;
    initial_runtime
        .session()
        .put_group_maintenance(&maintenance_state)
        .unwrap();
    let source_epoch = initial_runtime.session().epoch(&group_id).unwrap();
    drop(initial_runtime);

    let runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .required_acks(1)
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![TransportEndpoint("wss://group-a.example".into())],
            ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        Arc::new(TestWallClock::new(100_000)),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    )
    .with_maintenance_timing(timing);
    (dir, runtime, group_id, source_epoch)
}

#[tokio::test]
async fn immediate_maintenance_timing_publishes_a_manual_self_update_without_waiting() {
    let (_dir, mut runtime, group_id, source_epoch) =
        manual_only_group_runtime(MaintenanceTiming::immediate()).await;
    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();

    // Sweep one: the zero quiet window is already satisfied, so the
    // obligation moves straight to its zero-length jitter.
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::Jitter
    );
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), source_epoch);

    // Sweep two: the jitter deadline is already due, so the rotation publishes
    // and confirms without either clock having moved.
    let effects = runtime.run_due_maintenance().await.unwrap();
    assert!(
        effects
            .pending
            .iter()
            .any(|resolution| matches!(resolution, PendingResolution::Confirmed { .. })),
        "{effects:?}"
    );
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap().0,
        source_epoch.0 + 1
    );
}

/// mdk#2258: a self-update authored from an epoch the group already left forks
/// the group. A caller that knows the group is behind holds it; the rotation
/// stays owed and publishes once the hold lifts.
#[tokio::test]
async fn held_group_defers_a_due_self_update_until_the_hold_lifts() {
    let (_dir, mut runtime, group_id, source_epoch) =
        manual_only_group_runtime(MaintenanceTiming::immediate()).await;
    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
    let held = [group_id.clone()];
    for _ in 0..3 {
        runtime.run_due_maintenance_holding(&held).await.unwrap();
    }
    let obligation = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(obligation.phase, cgka_traits::MaintenancePhase::Retry);
    assert_eq!(
        obligation.last_failure_code.as_deref(),
        Some("epoch_gap_hold")
    );
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), source_epoch);
    // mdk#3265: held, the rotation is due exactly when its hold ends, a
    // minute from now and before anything else here, not every 15 s;
    // unheld, it retries every 15 s like any send failure.
    let hold_ends = cgka_traits::Timestamp(100_060);
    let due = runtime
        .maintenance_due(&[(group_id.clone(), hold_ends)])
        .unwrap();
    assert_eq!(due.at, Some(hold_ends), "{due:?}");
    assert!(!due.retry_while_owed, "{due:?}");
    assert!(runtime.maintenance_due(&[]).unwrap().retry_while_owed);

    let effects = runtime.run_due_maintenance().await.unwrap();
    assert!(
        effects
            .pending
            .iter()
            .any(|resolution| matches!(resolution, PendingResolution::Confirmed { .. })),
        "{effects:?}"
    );
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap().0,
        source_epoch.0 + 1
    );
}

#[tokio::test]
async fn default_maintenance_timing_holds_a_manual_self_update_in_its_quiet_window() {
    let (_dir, mut runtime, group_id, source_epoch) =
        manual_only_group_runtime(MaintenanceTiming::default()).await;
    let obligation_id = runtime.schedule_manual_self_update(&group_id).unwrap();
    for _ in 0..3 {
        runtime.run_due_maintenance().await.unwrap();
    }
    assert_eq!(
        runtime
            .session()
            .maintenance_obligation(&obligation_id)
            .unwrap()
            .unwrap()
            .phase,
        cgka_traits::MaintenancePhase::Quiet,
        "sixty seconds of quiet have not elapsed, so nothing may rotate"
    );
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), source_epoch);
}

#[tokio::test]
async fn immediate_maintenance_timing_walks_a_post_join_obligation_without_waiting() {
    let (_dir, mut runtime, group_id, source_epoch) =
        manual_only_group_runtime(MaintenanceTiming::immediate()).await;
    // A post-join obligation as the engine creates it at join: waiting on the
    // retained-history subscription, with the full 30-second jitter sampled.
    let obligation_id = cgka_traits::MessageId::new(vec![7; 32]);
    runtime
        .session()
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: obligation_id.clone(),
            group_id: group_id.clone(),
            trigger: cgka_traits::MaintenanceTrigger::PostJoin,
            phase: cgka_traits::MaintenancePhase::CatchUp,
            created_at: cgka_traits::Timestamp(100_000),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: Some(runtime.session().own_leaf_hash(&group_id).unwrap()),
            sampled_jitter_ms: 30_000,
            not_before: None,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();
    runtime
        .mark_post_join_subscription_installed(&group_id)
        .unwrap();

    let mut phases = Vec::new();
    for _ in 0..3 {
        runtime.run_due_maintenance().await.unwrap();
        phases.push(
            runtime
                .session()
                .maintenance_obligation(&obligation_id)
                .unwrap()
                .unwrap()
                .phase,
        );
    }
    assert_eq!(
        phases,
        [
            cgka_traits::MaintenancePhase::EoseTimeout,
            cgka_traits::MaintenancePhase::Quiet,
            cgka_traits::MaintenancePhase::Jitter,
        ],
        "zero EOSE timeout, grace, and quiet windows advance one phase per sweep"
    );
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), source_epoch);

    let effects = runtime.run_due_maintenance().await.unwrap();
    assert!(
        effects
            .pending
            .iter()
            .any(|resolution| matches!(resolution, PendingResolution::Confirmed { .. })),
        "the sampled 30-second jitter is bounded by the zero window: {effects:?}"
    );
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap().0,
        source_epoch.0 + 1
    );
}

/// A later retained-history restoration resumes policy without reviving failed work.
#[tokio::test]
async fn later_restoration_reschedules_periodic_maintenance_without_reviving_failed_ids() {
    use cgka_traits::GroupStorage;
    for enrolled in [false, true] {
        for last_rotation in [None, Some(Timestamp(10))] {
            let (dir, runtime, group, _) =
                manual_only_group_runtime(MaintenanceTiming::default()).await;
            let wall = Arc::new(TestWallClock::new(100_000));
            let mut runtime = runtime.with_maintenance_sources(
                wall.clone(),
                Arc::new(TestMonotonicClock::default()),
                Arc::new(TestRandom::new(0)),
            );
            let storage = SqliteAccountStorage::open_encrypted(
                dir.path().join("alice.sqlite"),
                &SqlCipherKey::new("marmot maintenance timing group key").unwrap(),
            )
            .unwrap();
            let mut state = runtime
                .session()
                .group_maintenance(&group)
                .unwrap()
                .unwrap();
            state.periodic_enrolled = enrolled;
            state.last_own_leaf_rotation_at = last_rotation;
            state.next_periodic_rotation_at = Some(Timestamp(100_000));
            runtime.session().put_group_maintenance(&state).unwrap();
            let failed_id = runtime.schedule_manual_self_update(&group).unwrap();
            let live = storage.get_group(&group).unwrap();
            let mut removed = live.clone();
            removed.removed = true;
            storage.put_group(&removed).unwrap();
            let effects = |event| marmot_session::SessionEffects {
                events: vec![event],
                publish: vec![],
                queued: vec![],
                pending_convergence: vec![],
            };
            runtime
                .publish_session_effects(effects(GroupEvent::LocalGroupCopyTerminated {
                    group_id: group.clone(),
                    voluntary: false,
                }))
                .await
                .unwrap();
            let failed = runtime
                .session()
                .maintenance_obligation(&failed_id)
                .unwrap()
                .unwrap();
            assert_eq!(failed.phase, cgka_traits::MaintenancePhase::Failed);
            let terminal_state = runtime
                .session()
                .group_maintenance(&group)
                .unwrap()
                .unwrap();
            assert_eq!(terminal_state.periodic_enrolled, enrolled);
            assert_eq!(terminal_state.next_periodic_rotation_at, None);
            runtime.run_due_maintenance().await.unwrap();
            assert_eq!(
                runtime
                    .session()
                    .maintenance_obligations_for_group(&group)
                    .unwrap()
                    .len(),
                1
            );
            // Retained-history repair has restored canonical membership before
            // its notification reaches this account runtime, in a later batch.
            storage.put_group(&live).unwrap();
            runtime = runtime.with_maintenance_sources(
                wall.clone(),
                Arc::new(TestMonotonicClock::default()),
                Arc::new(TestRandom::new(0)),
            );
            runtime
                .publish_session_effects(effects(GroupEvent::LocalGroupCopyRestored {
                    group_id: group.clone(),
                }))
                .await
                .unwrap();
            let mut restored = runtime
                .session()
                .group_maintenance(&group)
                .unwrap()
                .unwrap();
            let failed_periodic = if let Some(deadline) = restored.next_periodic_rotation_at {
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(b"marmot-periodic-self-update-v1");
                hasher.update((group.as_slice().len() as u64).to_be_bytes());
                hasher.update(group.as_slice());
                hasher.update(deadline.0.to_be_bytes());
                let mut periodic = failed.clone();
                periodic.id = cgka_traits::MessageId::new(hasher.finalize().to_vec());
                periodic.trigger = cgka_traits::MaintenanceTrigger::Periodic;
                runtime
                    .session()
                    .put_maintenance_obligation(&periodic)
                    .unwrap();
                storage.put_group(&removed).unwrap();
                runtime
                    .publish_session_effects(effects(GroupEvent::LocalGroupCopyTerminated {
                        group_id: group.clone(),
                        voluntary: false,
                    }))
                    .await
                    .unwrap();
                storage.put_group(&live).unwrap();
                // Repeat the same sampled deadline: its failed ID cannot be reused.
                runtime = runtime.with_maintenance_sources(
                    wall.clone(),
                    Arc::new(TestMonotonicClock::default()),
                    Arc::new(TestRandom::new(0)),
                );
                runtime
                    .publish_session_effects(effects(GroupEvent::LocalGroupCopyRestored {
                        group_id: group.clone(),
                    }))
                    .await
                    .unwrap();
                restored = runtime
                    .session()
                    .group_maintenance(&group)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    restored.next_periodic_rotation_at,
                    Some(Timestamp(deadline.0 + 1))
                );
                Some(periodic)
            } else {
                None
            };
            assert_eq!(restored.periodic_enrolled, enrolled);
            assert_eq!(restored.next_periodic_rotation_at.is_some(), enrolled);
            if let Some(deadline) = restored.next_periodic_rotation_at {
                assert!(deadline.0 > 100_000);
                wall.set(deadline.0);
                runtime.run_due_maintenance().await.unwrap();
                let obligations = runtime
                    .session()
                    .maintenance_obligations_for_group(&group)
                    .unwrap();
                assert!(obligations.iter().any(|item| item.id != failed_id
                    && item.trigger == cgka_traits::MaintenanceTrigger::Periodic
                    && item.phase != cgka_traits::MaintenancePhase::Failed));
            }
            if let Some(periodic) = failed_periodic {
                assert_eq!(
                    runtime
                        .session()
                        .maintenance_obligation(&periodic.id)
                        .unwrap(),
                    Some(periodic)
                );
            }
            assert_eq!(
                runtime
                    .session()
                    .maintenance_obligation(&failed_id)
                    .unwrap()
                    .unwrap(),
                failed
            );
        }
    }
}

/// A committed restoration is not rolled back by its secondary deadline write.
/// Quiet recovery must also work after losing both the announcement and runtime.
#[tokio::test]
async fn restore_fault_keeps_effects() {
    use cgka_traits::GroupStorage;
    use sha2::{Digest, Sha256};

    const MIN_PERIOD_SECS: u64 = 24 * 24 * 60 * 60;
    const MAX_PERIOD_SECS: u64 = 36 * 24 * 60 * 60;

    for (announce, reopen) in [(true, false), (true, true), (false, true)] {
        for (last_rotation, period_offset) in [
            (None, 0),
            (Some(Timestamp(10)), 0),
            (None, MAX_PERIOD_SECS - MIN_PERIOD_SECS),
            (Some(Timestamp(10)), MAX_PERIOD_SECS - MIN_PERIOD_SECS),
        ] {
            let (dir, mut runtime, group, epoch) =
                manual_only_group_runtime(MaintenanceTiming::default()).await;
            let database = dir.path().join("alice.sqlite");
            storage_sqlite::expect_uncounted_writes_for_test(&database);
            let key_text = "marmot maintenance timing group key";
            let key = SqlCipherKey::new(key_text).unwrap();
            let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
            let wall = Arc::new(TestWallClock::new(100_000));
            runtime = runtime.with_maintenance_sources(
                wall.clone(),
                Arc::new(TestMonotonicClock::default()),
                Arc::new(TestRandom::new(period_offset)),
            );

            let candidate = 100_000u64 + MIN_PERIOD_SECS + period_offset;
            let mut state = runtime
                .session()
                .group_maintenance(&group)
                .unwrap()
                .unwrap();
            state.periodic_enrolled = true;
            state.last_own_leaf_rotation_at = last_rotation;
            state.next_periodic_rotation_at = Some(Timestamp(candidate));
            runtime.session().put_group_maintenance(&state).unwrap();
            let manual_id = runtime.schedule_manual_self_update(&group).unwrap();
            let mut periodic = runtime
                .session()
                .maintenance_obligation(&manual_id)
                .unwrap()
                .unwrap();
            let mut hasher = Sha256::new();
            hasher.update(b"marmot-periodic-self-update-v1");
            hasher.update((group.as_slice().len() as u64).to_be_bytes());
            hasher.update(group.as_slice());
            hasher.update(candidate.to_be_bytes());
            periodic.id = MessageId::new(hasher.finalize().to_vec());
            periodic.trigger = cgka_traits::MaintenanceTrigger::Periodic;
            runtime
                .session()
                .put_maintenance_obligation(&periodic)
                .unwrap();

            let live = storage.get_group(&group).unwrap();
            let mut removed = live.clone();
            removed.removed = true;
            storage.put_group(&removed).unwrap();
            runtime
                .publish_session_effects(marmot_session::SessionEffects {
                    events: vec![GroupEvent::LocalGroupCopyTerminated {
                        group_id: group.clone(),
                        voluntary: false,
                    }],
                    publish: vec![],
                    queued: vec![],
                    pending_convergence: vec![],
                })
                .await
                .unwrap();
            let failed = runtime
                .session()
                .maintenance_obligations_for_group(&group)
                .unwrap();
            assert_eq!(failed.len(), 2);
            assert!(
                failed
                    .iter()
                    .all(|item| item.phase == cgka_traits::MaintenancePhase::Failed)
            );
            assert_eq!(
                runtime
                    .session()
                    .group_maintenance(&group)
                    .unwrap()
                    .unwrap()
                    .next_periodic_rotation_at,
                None
            );

            // Existing retained-history fixture: the durable marker has already
            // restored membership before the runtime observes the announcement.
            storage.put_group(&live).unwrap();
            runtime = runtime.with_maintenance_sources(
                wall.clone(),
                Arc::new(TestMonotonicClock::default()),
                Arc::new(TestRandom::new(period_offset)),
            );
            if announce {
                let connection = rusqlite::Connection::open(&database).unwrap();
                connection.pragma_update(None, "key", key_text).unwrap();
                connection
                    .execute_batch(
                        "CREATE TRIGGER fail_restoration_deadline
                     BEFORE INSERT ON cgka_group_maintenance
                     BEGIN SELECT RAISE(FAIL, 'injected restoration deadline fault'); END;",
                    )
                    .unwrap();

                // Carry a real accepted rename through the same batch so this
                // proves consumer-visible committed effects, not just an echo.
                let mut effects = runtime
                    .session_mut()
                    .send(SendIntent::UpdateGroupData {
                        group_id: group.clone(),
                        name: Some("restored committed name".into()),
                        description: None,
                    })
                    .await
                    .unwrap();
                effects.events.push(GroupEvent::LocalGroupCopyRestored {
                    group_id: group.clone(),
                });
                let published = runtime.publish_session_effects(effects).await.unwrap();
                assert!(
                    published
                        .pending
                        .iter()
                        .any(|item| matches!(item, PendingResolution::Confirmed { .. }))
                );
                assert!(published.events.iter().any(|event| matches!(event,
                    GroupEvent::LocalGroupCopyRestored { group_id } if group_id == &group)));
                assert_eq!(
                    runtime.group_record(&group).unwrap().name,
                    "restored committed name"
                );
                assert_eq!(runtime.session().epoch(&group).unwrap().0, epoch.0 + 1);
                assert!(!runtime.group_record(&group).unwrap().removed);
                assert!(
                    runtime
                        .session()
                        .canonical_group_membership(&group)
                        .unwrap()
                        .local_leaf_active
                );
                assert_eq!(
                    runtime
                        .session()
                        .group_maintenance(&group)
                        .unwrap()
                        .unwrap()
                        .next_periodic_rotation_at,
                    None
                );

                // While the fault remains, the owned secondary action does not
                // undo membership or allow new maintenance work for this group.
                runtime.run_due_maintenance().await.unwrap();
                assert_eq!(
                    runtime
                        .session()
                        .maintenance_obligations_for_group(&group)
                        .unwrap(),
                    failed
                );
                connection
                    .execute_batch("DROP TRIGGER fail_restoration_deadline;")
                    .unwrap();
            }

            // Repeat the old periodic deadline exactly; collision avoidance,
            // rather than a different random sample, must give it a fresh ID.
            runtime = runtime.with_maintenance_sources(
                wall.clone(),
                Arc::new(TestMonotonicClock::default()),
                Arc::new(TestRandom::new(period_offset)),
            );
            if reopen {
                drop(runtime);
                runtime = AccountDeviceRuntime::new(
                    current_session(&database, &key, b"alice"),
                    RecordingAdapter::default(),
                    StaticTransportRouting::new(vec![]).with_group_route(
                        group.clone(),
                        group.as_slice().to_vec(),
                        vec![TransportEndpoint("wss://group-a.example".into())],
                    ),
                    RecordingKeyPackages::default(),
                )
                .with_maintenance_sources(
                    wall.clone(),
                    Arc::new(TestMonotonicClock::default()),
                    Arc::new(TestRandom::new(period_offset)),
                );
            }
            runtime.run_due_maintenance().await.unwrap();
            let restored = runtime
                .session()
                .group_maintenance(&group)
                .unwrap()
                .unwrap();
            assert!(restored.periodic_enrolled);
            assert_eq!(restored.last_own_leaf_rotation_at, last_rotation);
            let deadline = restored
                .next_periodic_rotation_at
                .expect("restored enrollment must have a deadline")
                .0;
            assert!((100_000 + MIN_PERIOD_SECS..=100_000 + MAX_PERIOD_SECS).contains(&deadline));
            assert_eq!(
                runtime
                    .session()
                    .maintenance_obligations_for_group(&group)
                    .unwrap(),
                failed
            );

            wall.set(deadline);
            runtime.run_due_maintenance().await.unwrap();
            let obligations = runtime
                .session()
                .maintenance_obligations_for_group(&group)
                .unwrap();
            assert!(obligations.iter().any(|item| item.trigger
                == cgka_traits::MaintenanceTrigger::Periodic
                && item.phase != cgka_traits::MaintenancePhase::Failed
                && item.id != periodic.id));
            for original in failed {
                assert_eq!(
                    runtime
                        .session()
                        .maintenance_obligation(&original.id)
                        .unwrap(),
                    Some(original)
                );
            }
        }
    }
}

#[tokio::test]
async fn epoch_keeps_periodic_baseline() {
    let (_dir, mut runtime, group, _) =
        manual_only_group_runtime(MaintenanceTiming::default()).await;
    let deadline = 10u64 + 24 * 24 * 60 * 60;
    let wall = Arc::new(TestWallClock::new(deadline + 100));
    runtime = runtime.with_maintenance_sources(
        wall,
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    let mut state = runtime
        .session()
        .group_maintenance(&group)
        .unwrap()
        .unwrap();
    state.periodic_enrolled = true;
    state.last_own_leaf_rotation_at = Some(Timestamp(10));
    state.next_periodic_rotation_at = None;
    runtime.session().put_group_maintenance(&state).unwrap();

    let effects = runtime
        .send(SendIntent::UpdateGroupData {
            group_id: group.clone(),
            name: Some("ordinary committed rename".into()),
            description: None,
        })
        .await
        .unwrap();
    assert!(
        effects
            .pending
            .iter()
            .any(|resolution| matches!(resolution, PendingResolution::Confirmed { .. }))
    );
    assert_eq!(
        runtime.group_record(&group).unwrap().name,
        "ordinary committed rename"
    );
    assert_eq!(
        runtime
            .session()
            .group_maintenance(&group)
            .unwrap()
            .unwrap()
            .next_periodic_rotation_at,
        Some(Timestamp(deadline))
    );

    runtime.run_due_maintenance().await.unwrap();
    assert!(
        runtime
            .session()
            .maintenance_obligations_for_group(&group)
            .unwrap()
            .iter()
            .any(
                |obligation| obligation.trigger == cgka_traits::MaintenanceTrigger::Periodic
                    && obligation.phase == cgka_traits::MaintenancePhase::Quiet
            )
    );
}

#[tokio::test]
async fn periodic_fault_keeps_effects() {
    for reopen in [false, true] {
        let (dir, mut runtime, group, epoch) =
            manual_only_group_runtime(MaintenanceTiming::immediate()).await;
        let database = dir.path().join("alice.sqlite");
        storage_sqlite::expect_uncounted_writes_for_test(&database);
        let key_text = "marmot maintenance timing group key";
        let key = SqlCipherKey::new(key_text).unwrap();
        let wall = Arc::new(TestWallClock::new(100_000));
        runtime = runtime.with_maintenance_sources(
            wall.clone(),
            Arc::new(TestMonotonicClock::default()),
            Arc::new(TestRandom::new(0)),
        );
        let mut state = runtime
            .session()
            .group_maintenance(&group)
            .unwrap()
            .unwrap();
        state.periodic_enrolled = true;
        state.last_own_leaf_rotation_at = Some(Timestamp(10));
        state.next_periodic_rotation_at = Some(Timestamp(100_000));
        runtime.session().put_group_maintenance(&state).unwrap();
        runtime.run_due_maintenance().await.unwrap();
        let before = runtime
            .session()
            .maintenance_obligations_for_group(&group)
            .unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].phase, cgka_traits::MaintenancePhase::Jitter);
        let id = before[0].id.clone();
        let confirmed_at = before[0].not_before.unwrap();
        wall.set(confirmed_at.0);

        let connection = rusqlite::Connection::open(&database).unwrap();
        connection.pragma_update(None, "key", key_text).unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER fail_completed_rotation
             BEFORE INSERT ON cgka_group_maintenance
             BEGIN SELECT RAISE(FAIL, 'injected completion state fault'); END;",
            )
            .unwrap();
        let effects = runtime.run_due_maintenance().await.unwrap();
        assert!(
            effects
                .pending
                .iter()
                .any(|resolution| matches!(resolution, PendingResolution::Confirmed { .. }))
        );
        assert_eq!(runtime.session().epoch(&group).unwrap().0, epoch.0 + 1);
        assert_ne!(
            runtime
                .session()
                .maintenance_obligation(&id)
                .unwrap()
                .unwrap()
                .phase,
            cgka_traits::MaintenancePhase::Complete
        );
        connection
            .execute_batch("DROP TRIGGER fail_completed_rotation;")
            .unwrap();

        if reopen {
            drop(runtime);
            runtime = AccountDeviceRuntime::new(
                current_session(&database, &key, b"alice"),
                RecordingAdapter::default(),
                StaticTransportRouting::new(vec![]).with_group_route(
                    group.clone(),
                    group.as_slice().to_vec(),
                    vec![TransportEndpoint("wss://group-a.example".into())],
                ),
                RecordingKeyPackages::default(),
            )
            .with_maintenance_sources(
                wall.clone(),
                Arc::new(TestMonotonicClock::default()),
                Arc::new(TestRandom::new(0)),
            )
            .with_maintenance_timing(MaintenanceTiming::immediate());
        }
        runtime.run_due_maintenance().await.unwrap();
        let complete = runtime
            .session()
            .maintenance_obligation(&id)
            .unwrap()
            .unwrap();
        assert_eq!(complete.phase, cgka_traits::MaintenancePhase::Complete);
        let repaired = runtime
            .session()
            .group_maintenance(&group)
            .unwrap()
            .unwrap();
        assert_eq!(repaired.last_own_leaf_rotation_at, Some(confirmed_at));
        let deadline = repaired.next_periodic_rotation_at.unwrap();
        assert!(deadline.0 >= confirmed_at.0 + 24 * 24 * 60 * 60);
        assert!(deadline.0 <= confirmed_at.0 + 36 * 24 * 60 * 60);
        runtime.run_due_maintenance().await.unwrap();
        assert_eq!(runtime.session().epoch(&group).unwrap().0, epoch.0 + 1);
        assert_eq!(
            runtime
                .session()
                .maintenance_obligations_for_group(&group)
                .unwrap(),
            vec![complete]
        );
    }
}

/// mdk#3265: an offline account with KeyPackage relays retries a failed
/// publication at its stored backoff, 30 s after the first attempt and 60 s
/// after the second, not every 15 s.
#[tokio::test]
async fn an_offline_key_package_publication_is_due_at_its_backoff() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp offline backoff key").unwrap();
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]);
    let wall = Arc::new(TestWallClock::new(100_000));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        policy,
        ExposedThenFailsKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    runtime
        .publish_fresh_key_package()
        .await
        .expect_err("no relay acknowledges the KeyPackage");
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(cgka_traits::Timestamp(100_030)), "{due:?}");
    assert!(!due.retry_while_owed, "{due:?}");

    wall.set(100_030);
    runtime.run_due_maintenance().await.unwrap();
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(cgka_traits::Timestamp(100_090)), "{due:?}");
    assert!(!due.retry_while_owed, "{due:?}");
}

/// mdk#3265: work owed with no stored time is reported as owed, never as due
/// now, which the worker would read as new work on every re-read. A fresh
/// account owes its first KeyPackage; paused maintenance prepares none, so
/// it owes nothing.
#[tokio::test]
async fn owed_work_has_no_due_time_and_a_pause_owes_no_new_key_package() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot owed without time key").unwrap();
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        RecordingKeyPackages::default(),
    );
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, None, "{due:?}");
    assert!(due.retry_while_owed, "{due:?}");

    runtime.pause_maintenance();
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, None, "{due:?}");
    assert!(!due.retry_while_owed, "{due:?}");
}

/// mdk#3265: the 10-minute component recheck is the one due time computed
/// from now. A wait still to come is rounded up to the next second, and once
/// the recheck is overdue it is owed, not due now: a group kept from
/// rechecking would otherwise read as new work on every re-read, and the
/// worker would run maintenance about once a second.
#[tokio::test]
async fn an_overdue_component_recheck_is_owed_not_due_now() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot overdue recheck key").unwrap();
    let start = 100_000u64;
    let wall = Arc::new(TestWallClock::new(start));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(0)),
    );
    let (group_id, _) = runtime
        .create_group(CreateGroupRequest {
            name: "rechecked".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    // No periodic rotation stands in for the recheck.
    if let Some(mut state) = runtime.session().group_maintenance(&group_id).unwrap() {
        state.periodic_enrolled = false;
        state.next_periodic_rotation_at = None;
        runtime.session().put_group_maintenance(&state).unwrap();
    }
    // The run publishes the KeyPackage and checks the group's components.
    runtime.run_due_maintenance().await.unwrap();
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(cgka_traits::Timestamp(start + 600)), "{due:?}");
    assert!(!due.retry_while_owed, "{due:?}");

    // 0.4 s before the recheck, it is due in a second, not now.
    monotonic.set_millis(599_600);
    wall.set(start + 599);
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(cgka_traits::Timestamp(start + 600)), "{due:?}");
    assert!(!due.retry_while_owed, "{due:?}");

    // Ten minutes on, with no run to recheck the group, it is owed. The only
    // time left is the group's stored fanout bound, which is later.
    for (elapsed_ms, now) in [(600_000, start + 600), (601_500, start + 601)] {
        monotonic.set_millis(elapsed_ms);
        wall.set(now);
        let due = runtime.maintenance_due(&[]).unwrap();
        assert!(due.retry_while_owed, "{due:?}");
        assert!(due.at.is_none_or(|at| at.0 > now), "not due now: {due:?}");
    }
}

/// mdk#3265: a published KeyPackage one relay refused is due again at that
/// relay's stored backoff, 30 s after the attempt, not every 15 s.
#[tokio::test]
async fn a_published_key_package_with_a_refused_relay_is_due_at_its_backoff() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp partial backoff key").unwrap();
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())])
        .key_package_endpoints(vec![
            TransportEndpoint("wss://keys-a.example".into()),
            TransportEndpoint("wss://keys-b.example".into()),
        ]);
    let wall = Arc::new(TestWallClock::new(100_000));
    let mut runtime = AccountDeviceRuntime::new(
        session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        policy,
        PartialFanoutKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );
    runtime
        .publish_fresh_key_package()
        .await
        .expect("one relay acknowledges it");
    assert!(runtime.key_package_has_pending_fanout().unwrap());
    let due = runtime.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(cgka_traits::Timestamp(100_030)), "{due:?}");
    assert!(!due.retry_while_owed, "{due:?}");
}
include!("runtime/welcome_delivery_record.rs");
include!("runtime/welcome_deadline.rs");

#[tokio::test]
async fn runtime_ciphersuite_accessors_and_chosen_id_group_creation() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot runtime ciphersuites").unwrap();
    let policy = StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        RecordingAdapter::default(),
        policy,
        NoopKeyPackagePublisher,
    );

    assert_eq!(
        runtime.supported_ciphersuite_ids(),
        vec![DEFAULT_CIPHERSUITE_ID]
    );
    assert_eq!(
        runtime
            .own_signature_key_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
            .unwrap(),
        runtime.own_signature_key()
    );
    assert!(runtime.own_signature_key_for_ciphersuite(0x0020).is_err());

    let gid = GroupId::new(vec![0xd1; 16]);
    let created = runtime
        .prepare_create_group_with_chosen_id_and_ciphersuite_and_audit_context(
            CreateGroupRequest {
                name: String::new(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components: Vec::new(),
                initial_admins: Vec::new(),
            },
            gid.clone(),
            DEFAULT_CIPHERSUITE_ID,
            None,
            Timestamp(u64::MAX),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(created.group_id, gid);
    assert_eq!(
        runtime.group_ciphersuite_id(&gid).unwrap(),
        DEFAULT_CIPHERSUITE_ID
    );
    assert!(
        runtime
            .prepare_create_group_with_chosen_id_and_ciphersuite_and_audit_context(
                CreateGroupRequest {
                    name: String::new(),
                    description: String::new(),
                    members: Vec::new(),
                    required_features: Vec::new(),
                    app_components: Vec::new(),
                    initial_admins: Vec::new(),
                },
                GroupId::new(vec![0xd2; 16]),
                0x0020,
                None,
                Timestamp(u64::MAX),
                Default::default(),
            )
            .await
            .is_err()
    );
}

/// mdk#2102: a retrying maintenance obligation with no in-flight evolution must
/// reset back to `Quiet` when a peer's valid state-bearing input arrives, so
/// held or failed committers do not keep hammering every 15 s behind peer traffic.
#[tokio::test]
async fn retrying_maintenance_obligation_resets_to_quiet_on_peer_state_bearing_input() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("marmot retry quiet reset key").unwrap();
    let mut initial = AccountDeviceRuntime::new(
        current_session(database.clone(), &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![]),
        RecordingKeyPackages::default(),
    );
    let (group_id, created) = initial
        .create_group(CreateGroupRequest {
            name: "retry quiet reset".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    assert!(created.failures.is_empty());
    let mut maintenance_state = initial
        .session()
        .group_maintenance(&group_id)
        .unwrap()
        .unwrap();
    maintenance_state.periodic_enrolled = false;
    maintenance_state.next_periodic_rotation_at = None;
    initial
        .session()
        .put_group_maintenance(&maintenance_state)
        .unwrap();
    let source_epoch = initial.session().epoch(&group_id).unwrap();
    drop(initial);

    let wall = Arc::new(TestWallClock::new(100_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"alice"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .required_acks(1)
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![TransportEndpoint("wss://group-a.example".into())],
            ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(0)),
    )
    .with_maintenance_timing(MaintenanceTiming::default());

    let obligation_id = cgka_traits::MessageId::new(vec![0x41; 32]);
    runtime
        .session()
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: obligation_id.clone(),
            group_id: group_id.clone(),
            trigger: cgka_traits::MaintenanceTrigger::PostJoin,
            phase: cgka_traits::MaintenancePhase::Retry,
            created_at: cgka_traits::Timestamp(99_000),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: Some(runtime.session().own_leaf_hash(&group_id).unwrap()),
            sampled_jitter_ms: 15_000,
            not_before: None,
            attempt_count: 1,
            semantic_rearm_count: 0,
            last_failure_code: Some("epoch_gap_hold".into()),
        })
        .unwrap();

    // A valid peer commit/proposal resets the retrying obligation back to Quiet.
    runtime.note_valid_state_bearing_input(&group_id).unwrap();
    let after_reset = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(after_reset.phase, cgka_traits::MaintenancePhase::Quiet);
    assert_eq!(after_reset.quiet_since, Some(wall.now()));
    assert_eq!(after_reset.not_before, None);

    // Maintenance does not send a SelfUpdate while the fresh 60 s quiet window lasts.
    wall.set(100_015);
    monotonic.set_millis(15_000);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), source_epoch);
    assert_eq!(
        obligation_phase(&runtime, &obligation_id),
        cgka_traits::MaintenancePhase::Quiet
    );

    // A retrying obligation that already owns an in-flight Attempting SelfUpdate
    // evolution must remain in Retry so it keeps resuming until convergence supersedes it.
    let in_flight_id = cgka_traits::MessageId::new(vec![0x43; 32]);
    runtime
        .session()
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: in_flight_id.clone(),
            group_id: group_id.clone(),
            trigger: cgka_traits::MaintenanceTrigger::PostJoin,
            phase: cgka_traits::MaintenancePhase::Retry,
            created_at: cgka_traits::Timestamp(99_000),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: Some(runtime.session().own_leaf_hash(&group_id).unwrap()),
            sampled_jitter_ms: 15_000,
            not_before: None,
            attempt_count: 1,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();
    runtime
        .session()
        .put_group_evolution(&cgka_traits::maintenance::DurableGroupEvolution {
            id: cgka_traits::MessageId::new(vec![0x44; 32]),
            group_id: group_id.clone(),
            source_epoch,
            target_epoch: cgka_traits::EpochId(source_epoch.0 + 1),
            phase: cgka_traits::GroupEvolutionPhase::Attempting,
            semantic: cgka_traits::GroupEvolutionSemantic::SelfUpdate {
                trigger: cgka_traits::MaintenanceTrigger::PostJoin,
                obligation_id: Some(in_flight_id.clone()),
            },
            own_leaf_before_hash: Some(runtime.session().own_leaf_hash(&group_id).unwrap()),
            removal_members: Vec::new(),
            signed_message_id: None,
            pending_ref: None,
        })
        .unwrap();
    runtime.note_valid_state_bearing_input(&group_id).unwrap();
    assert_eq!(
        obligation_phase(&runtime, &in_flight_id),
        cgka_traits::MaintenancePhase::Retry,
        "in-flight Attempting SelfUpdate must not be reset to Quiet"
    );
}

/// mdk#2102: in groups larger than 10 members, post-join contention jitter
/// scales beyond the 30 s small-group window and stale jitter deadlines from an
/// offline gap re-arm instead of firing simultaneously on reopen.
#[tokio::test]
async fn large_group_post_join_jitter_scales_with_member_count_and_rearms_when_stale() {
    let dir = relaxed_storage_dir().unwrap();
    let database = dir.path().join("founder.sqlite");
    let key = SqlCipherKey::new("marmot large post join jitter key").unwrap();
    let mut founder = AccountDeviceRuntime::new(
        current_session(database.clone(), &key, b"founder"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![TransportEndpoint("wss://inbox.example".into())]),
        RecordingKeyPackages::default(),
    );
    let mut peers = Vec::new();
    let mut peer_kps = Vec::new();
    for idx in 1..=14u8 {
        let peer_db = dir.path().join(format!("peer-{idx}.sqlite"));
        let mut peer = current_session(peer_db, &key, &[idx; 8]);
        peer_kps.push(peer.fresh_key_package().await.unwrap());
        peers.push(peer);
    }
    let (group_id, _created) = founder
        .create_group(CreateGroupRequest {
            name: "fifteen members".into(),
            description: String::new(),
            members: peer_kps,
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let mut maintenance_state = founder
        .session()
        .group_maintenance(&group_id)
        .unwrap()
        .unwrap();
    maintenance_state.periodic_enrolled = false;
    maintenance_state.next_periodic_rotation_at = None;
    founder
        .session()
        .put_group_maintenance(&maintenance_state)
        .unwrap();
    let source_epoch = founder.session().epoch(&group_id).unwrap();
    assert_eq!(founder.group_record(&group_id).unwrap().members.len(), 15);
    drop(founder);

    let wall = Arc::new(TestWallClock::new(100_000));
    let monotonic = Arc::new(TestMonotonicClock::default());
    let mut runtime = AccountDeviceRuntime::new(
        current_session(database, &key, b"founder"),
        RecordingAdapter::default(),
        StaticTransportRouting::new(vec![])
            .required_acks(1)
            .with_group_route(
                group_id.clone(),
                group_id.as_slice().to_vec(),
                vec![TransportEndpoint("wss://group-a.example".into())],
            ),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        monotonic.clone(),
        Arc::new(TestRandom::new(0)),
    )
    .with_maintenance_timing(MaintenanceTiming::default());

    let obligation_id = cgka_traits::MessageId::new(vec![0x42; 32]);
    runtime
        .session()
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: obligation_id.clone(),
            group_id: group_id.clone(),
            trigger: cgka_traits::MaintenanceTrigger::PostJoin,
            phase: cgka_traits::MaintenancePhase::Quiet,
            created_at: cgka_traits::Timestamp(99_000),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: Some(cgka_traits::Timestamp(99_900)),
            own_leaf_baseline_hash: Some(runtime.session().own_leaf_hash(&group_id).unwrap()),
            sampled_jitter_ms: cgka_traits::maintenance::POST_JOIN_CONTENTION_JITTER_MAX_MS,
            not_before: None,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();

    // Quiet -> Jitter for 15 members scales max jitter to 15 * 3 s = 45 s (> 30 s).
    runtime.run_due_maintenance().await.unwrap();
    let jitter = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(jitter.phase, cgka_traits::MaintenancePhase::Jitter);
    let expected_not_before = cgka_traits::Timestamp(100_000 + 45);
    assert_eq!(jitter.not_before, Some(expected_not_before));

    // Simulate a 2-minute offline/restart gap where `not_before` expired > 30 s ago:
    // tick 1 must re-arm into the future instead of firing at t = 0.
    wall.set(expected_not_before.0 + 120);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(runtime.session().epoch(&group_id).unwrap(), source_epoch);
    let rearmed = runtime
        .session()
        .maintenance_obligation(&obligation_id)
        .unwrap()
        .unwrap();
    assert_eq!(rearmed.phase, cgka_traits::MaintenancePhase::Jitter);
    assert_eq!(
        rearmed.not_before,
        Some(cgka_traits::Timestamp(wall.now().0 + 45))
    );

    // A second stale wake (for example under a coarse 60 s cadence where each
    // pass lands > 30 s past the re-armed deadline) must NOT re-arm again — it
    // executes and completes instead of postponing forever.
    wall.set(rearmed.not_before.unwrap().0 + 60);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        obligation_phase(&runtime, &obligation_id),
        cgka_traits::MaintenancePhase::Complete
    );
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap().0,
        source_epoch.0 + 1
    );

    // An overdue obligation (`operational_target_at <= now`) never re-arms on a
    // stale wake, even on its very first stale pass in this runtime.
    let overdue_id = cgka_traits::MessageId::new(vec![0x45; 32]);
    let overdue_now = wall.now().0 + 1_000;
    wall.set(overdue_now);
    runtime
        .session()
        .put_maintenance_obligation(&cgka_traits::maintenance::MaintenanceObligation {
            id: overdue_id.clone(),
            group_id: group_id.clone(),
            trigger: cgka_traits::MaintenanceTrigger::PostJoin,
            phase: cgka_traits::MaintenancePhase::Jitter,
            created_at: cgka_traits::Timestamp(99_000),
            operational_target_at: Some(cgka_traits::Timestamp(overdue_now - 1)),
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: Some(runtime.session().own_leaf_hash(&group_id).unwrap()),
            sampled_jitter_ms: cgka_traits::maintenance::POST_JOIN_CONTENTION_JITTER_MAX_MS,
            not_before: Some(cgka_traits::Timestamp(overdue_now - 120)),
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })
        .unwrap();
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        obligation_phase(&runtime, &overdue_id),
        cgka_traits::MaintenancePhase::Complete
    );
    assert_eq!(
        runtime.session().epoch(&group_id).unwrap().0,
        source_epoch.0 + 2
    );
}

/// Paused prepared-only publication and paused `run_due_maintenance` must
/// enforce the expiry check inside the session before staging: if the wall
/// clock reaches `pending.not_after` between the eligibility read and
/// preparation, no fresh private material is staged until `resume_maintenance`
/// (`mdk#2923`).
#[tokio::test]
async fn paused_prepared_only_publish_and_maintenance_defer_when_clock_hits_not_after_between_reads()
 {
    use std::collections::VecDeque;

    #[derive(Debug)]
    struct ScriptedWallClock {
        default_now: AtomicU64,
        queued: Mutex<VecDeque<u64>>,
        reads: AtomicU64,
    }

    impl ScriptedWallClock {
        fn new(now: u64) -> Self {
            Self {
                default_now: AtomicU64::new(now),
                queued: Mutex::new(VecDeque::new()),
                reads: AtomicU64::new(0),
            }
        }

        fn set_script(&self, queued: Vec<u64>, default_now: u64) {
            *self.queued.lock().unwrap() = queued.into_iter().collect();
            self.default_now.store(default_now, Ordering::Relaxed);
            self.reads.store(0, Ordering::Relaxed);
        }

        fn reads(&self) -> u64 {
            self.reads.load(Ordering::Relaxed)
        }
    }

    impl WallClock for ScriptedWallClock {
        fn now(&self) -> Timestamp {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if let Some(next) = self.queued.lock().unwrap().pop_front() {
                Timestamp(next)
            } else {
                Timestamp(self.default_now.load(Ordering::Relaxed))
            }
        }

        fn now_ms(&self) -> u64 {
            self.now().0.saturating_mul(1_000)
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("marmot kp paused prepared-only boundary").unwrap();
    let database = dir.path().join("alice.sqlite");
    let publisher = FlakyKeyPackages::new(1);
    let start = unix_now();
    let wall = Arc::new(ScriptedWallClock::new(start));
    let routing = StaticTransportRouting::new(vec![])
        .key_package_endpoints(vec![TransportEndpoint("wss://keys-a.example".into())]);
    let mut runtime = AccountDeviceRuntime::new(
        session(database, &key, b"alice"),
        RecordingAdapter::default(),
        routing,
        publisher.clone(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(29)),
    );

    // Stage one pending replacement whose initial publish fails so its private
    // material stays persisted awaiting retry, then give it a short expiry
    // (`start + 300`) well past retry backoff and well before any newly
    // generated KeyPackage's lifetime.
    assert!(
        runtime.publish_fresh_key_package().await.is_err(),
        "initial publish failure stages a pending replacement"
    );
    assert_eq!(publisher.publications().len(), 1);
    let mut lifecycle = runtime
        .key_package_maintenance_status()
        .unwrap()
        .expect("lifecycle staged");
    let not_after = start + 300;
    let old_ref = {
        let staged = lifecycle
            .pending_replacement
            .as_mut()
            .expect("pending replacement staged");
        staged.not_after = Timestamp(not_after);
        staged.key_package_ref.clone()
    };
    runtime
        .session()
        .put_key_package_lifecycle_for(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();
    let owned_before = runtime.durably_owned_key_packages().unwrap();
    assert_eq!(owned_before.len(), 1);

    runtime.pause_maintenance();

    // 1) Direct caller: `has_prepared_key_package_replacement_for` reads
    //    `not_after - 1` (eligible), then `publish_prepared_key_package` reads
    //    `not_after` (expired) and returns `Ok(None)` without staging fresh
    //    private material.
    wall.set_script(vec![not_after - 1], not_after);
    assert!(
        runtime
            .has_prepared_key_package_replacement_for(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap(),
        "prepared replacement is still usable at not_after - 1"
    );
    let retried = runtime
        .publish_prepared_key_package()
        .await
        .expect("prepared-only publish defers cleanly when expired");
    assert!(
        retried.is_none(),
        "prepared-only publish must return Ok(None) instead of staging fresh material"
    );
    assert_eq!(publisher.publications().len(), 1);
    assert_eq!(
        runtime.durably_owned_key_packages().unwrap(),
        owned_before,
        "no fresh private material staged while paused"
    );
    assert_eq!(
        runtime
            .key_package_maintenance_status()
            .unwrap()
            .expect("lifecycle")
            .pending_replacement
            .as_ref()
            .map(|pending| pending.key_package_ref.as_slice()),
        Some(old_ref.as_slice()),
        "expired pending replacement stays untouched while paused"
    );

    // 2) Scheduled `run_due_maintenance()` while paused: start with the clock
    //    at `not_after - 1` for the initial expiry sweep (so the staged
    //    replacement is not swept) and `not_after` thereafter to record the
    //    baseline read count when `has_prepared_key_package_replacement_for`
    //    skips publication. Then step the flip point forward one `now()` read
    //    at a time until `has_prepared_key_package_replacement_for` reads
    //    `not_after - 1` and `prepare_key_package_replacement_for` reads
    //    `not_after` (observing one extra clock read without publishing or
    //    staging fresh private material).
    wall.set_script(vec![not_after - 1], not_after);
    runtime.run_due_maintenance().await.unwrap();
    let mut prev_reads = wall.reads();
    assert_eq!(publisher.publications().len(), 1);

    let mut hit_boundary = false;
    for flip_after in 2..=prev_reads + 4 {
        wall.set_script(vec![not_after - 1; flip_after as usize], not_after);
        runtime.run_due_maintenance().await.unwrap();
        assert_eq!(
            publisher.publications().len(),
            1,
            "paused run_due_maintenance must not publish after clock hits not_after (flip_after={flip_after})"
        );
        assert_eq!(
            runtime.durably_owned_key_packages().unwrap(),
            owned_before,
            "paused run_due_maintenance must not stage fresh private material (flip_after={flip_after})"
        );
        assert_eq!(
            runtime
                .key_package_maintenance_status()
                .unwrap()
                .expect("lifecycle")
                .pending_replacement
                .as_ref()
                .map(|pending| pending.key_package_ref.as_slice()),
            Some(old_ref.as_slice()),
            "paused run_due_maintenance must leave staged ref unchanged (flip_after={flip_after})"
        );
        let reads = wall.reads();
        if reads > prev_reads {
            hit_boundary = true;
            break;
        }
        prev_reads = reads;
    }
    assert!(
        hit_boundary,
        "expected paused run_due_maintenance to enter PreparedOnly preparation at not_after"
    );

    // 3) Resuming maintenance allows fresh staging and publication at `not_after`.
    runtime.resume_maintenance();
    wall.set_script(vec![], not_after);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.publications().len(), 2);
    let resumed = runtime
        .key_package_maintenance_status()
        .unwrap()
        .expect("lifecycle after resume");
    assert!(resumed.pending_replacement.is_none());
    assert_ne!(
        resumed.current_key_package_ref.as_deref(),
        Some(old_ref.as_slice()),
        "resumed maintenance staged and published a fresh KeyPackage"
    );
}

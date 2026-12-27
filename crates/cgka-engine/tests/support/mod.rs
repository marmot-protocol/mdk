#![allow(
    dead_code,
    reason = "shared by multiple integration test targets that each use a subset of helpers"
)]

pub mod committed_roster;
pub mod disband;
pub mod epoch_sealed_peeler;
pub mod raw_inbox;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::openmls_projection::project_mls_message;
use cgka_engine::{Ciphersuite, Engine, EngineBuilder, OsEntropy};
use cgka_traits::app_components::{ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{
    CgkaEngine, ChosenGroup, CreateGroupOptions, CreateGroupRequest, FoundingLink, KeyPackage,
    OutboundWelcome, SendIntent, SendResult,
};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::error::PeelerError;

use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::maintenance::{MonotonicClock, WallClock};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::StorageProvider;
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use k256::schnorr::{SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;

/// Deterministic, spec-valid x-only secp256k1 identity derived from a label.
pub fn pad32(seed: &[u8]) -> Vec<u8> {
    signing_key(seed).verifying_key().to_bytes().to_vec()
}

pub fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

pub fn sha256_id(bytes: &[u8]) -> MessageId {
    MessageId::new(Sha256::digest(bytes).to_vec())
}

/// Mock peeler: wraps `EncryptedPayload` bytes verbatim into a
/// `TransportMessage` with a hash-derived id. No real crypto. Peel paths
/// unwrap the payload back out.
pub struct MockPeeler<F = fn(&[u8]) -> MessageId> {
    source: &'static str,
    message_id: F,
    use_group_route: bool,
}

impl MockPeeler {
    pub const DEFAULT: Self = Self::with_source("mock");

    pub const fn with_source(source: &'static str) -> Self {
        Self {
            source,
            message_id: hash_id,
            use_group_route: false,
        }
    }

    pub const fn with_id<F>(self, message_id: F) -> MockPeeler<F> {
        MockPeeler {
            source: self.source,
            message_id,
            use_group_route: self.use_group_route,
        }
    }

    pub const fn routed(self) -> Self {
        Self {
            use_group_route: true,
            ..self
        }
    }
}

impl<F> MockPeeler<F> {
    pub fn wrap_with_id(
        &self,
        payload: &EncryptedPayload,
        id: MessageId,
        transport_group_id: Vec<u8>,
    ) -> TransportMessage {
        TransportMessage {
            id,
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource(self.source.into()),
            envelope: TransportEnvelope::GroupMessage { transport_group_id },
        }
    }
}

impl<F: Fn(&[u8]) -> MessageId + Send + Sync> TransportPeeler for MockPeeler<F> {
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
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        let route = if self.use_group_route {
            ctx.transport_group_id().unwrap_or_default().to_vec()
        } else {
            vec![]
        };
        Ok(self.wrap_with_id(payload, (self.message_id)(&payload.ciphertext), route))
    }
}

pub struct EpochGatePeeler;

impl TransportPeeler for EpochGatePeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if let Ok(projection) = project_mls_message(&msg.message.payload)
            && let Some(source_epoch) = projection.source_epoch
            && ctx.epoch().0 < source_epoch
        {
            return Err(PeelerError::DecryptFailed);
        }
        MockPeeler::DEFAULT.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler::DEFAULT.wrap_group_message(payload, ctx)
    }
}

pub struct StubPeeler;

impl TransportPeeler for StubPeeler {
    fn peel_group_message(
        &self,
        _msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        Err(PeelerError::Backend("test peeler".into()))
    }

    fn wrap_group_message(
        &self,
        _payload: &EncryptedPayload,
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Err(PeelerError::Backend("test peeler".into()))
    }
}

#[derive(Clone, Default)]
pub struct FixedClock(Arc<AtomicU64>);

impl FixedClock {
    pub fn at(ts: u64) -> Self {
        Self(Arc::new(AtomicU64::new(ts)))
    }

    pub fn set(&self, ts: u64) {
        self.0.store(ts, Ordering::SeqCst);
    }
}

impl WallClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::SeqCst))
    }

    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst).saturating_mul(1_000)
    }
}

pub fn selfremove_registry() -> FeatureRegistry {
    let mut r = FeatureRegistry::new();
    r.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    r
}

pub fn encode_admin_policy_for_test(admins: &[Vec<u8>]) -> Vec<u8> {
    let mut admins = admins.to_vec();
    admins.sort();
    admins.dedup();
    let mut admin_bytes = Vec::with_capacity(admins.len() * 32);
    for admin in admins {
        assert_eq!(admin.len(), 32);
        admin_bytes.extend_from_slice(&admin);
    }
    let mut out = Vec::new();
    cgka_traits::app_components::encode_quic_varint(admin_bytes.len() as u64, &mut out).unwrap();
    out.extend_from_slice(&admin_bytes);
    out
}

pub fn group_request(name: impl Into<String>, members: Vec<KeyPackage>) -> CreateGroupRequest {
    CreateGroupRequest {
        name: name.into(),
        description: String::new(),
        members,
        required_features: vec![],
        app_components: vec![],
        initial_admins: vec![],
    }
}

/// Found the group in `suite`, whatever the engine's own is.
pub fn in_suite(suite: Ciphersuite) -> CreateGroupOptions {
    CreateGroupOptions {
        ciphersuite: Some(suite.into()),
        ..Default::default()
    }
}

/// Found the group under `group_id`, as a device link does.
pub fn under_id(
    group_id: GroupId,
    roster_update: Option<Vec<u8>>,
    welcome_deliver_until: Timestamp,
) -> CreateGroupOptions {
    CreateGroupOptions {
        chosen: Some(ChosenGroup {
            group_id,
            link: Some(FoundingLink {
                welcome_deliver_until,
                roster_update,
            }),
        }),
        ..Default::default()
    }
}

#[track_caller]
pub fn stage_group(
    creator: &mut Engine<SqliteAccountStorage>,
    name: impl Into<String>,
    members: Vec<KeyPackage>,
    initial_admins: Vec<MemberId>,
) -> (GroupId, PendingStateRef, Vec<OutboundWelcome>) {
    let (group_id, result) = creator
        .create_group(CreateGroupRequest {
            initial_admins,
            ..group_request(name, members)
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = result else {
        panic!("expected GroupCreated, got {result:?}");
    };
    (group_id, pending, welcomes)
}

#[track_caller]
pub fn create_with_single_welcome(
    creator: &mut Engine<SqliteAccountStorage>,
    name: impl Into<String>,
    member: KeyPackage,
    initial_admins: Vec<MemberId>,
) -> (GroupId, TransportMessage) {
    let (group_id, mut welcomes) =
        create_with_welcomes(creator, name, vec![member], initial_admins);
    (group_id, welcomes.remove(0))
}

#[track_caller]
pub fn invite(group_id: &GroupId, key_package: KeyPackage) -> SendIntent {
    SendIntent::Invite {
        group_id: group_id.clone(),
        key_packages: vec![key_package],
        initial_admins: vec![],
    }
}

#[track_caller]
pub fn self_update(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
) -> TransportMessage {
    commit_and_confirm(
        engine,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    )
}

#[track_caller]
pub fn buffer_at(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    message: TransportMessage,
    monotonic_ms: u64,
) {
    engine
        .buffer_openmls_convergence_message_at(group_id, message, monotonic_ms)
        .unwrap();
}

#[track_caller]
pub fn converge_at(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    monotonic_ms: u64,
) -> cgka_engine::canonicalization::CanonicalizationResult {
    engine
        .converge_stored_openmls_messages_at(group_id, monotonic_ms)
        .unwrap()
}

pub fn create_with_welcomes(
    creator: &mut Engine<SqliteAccountStorage>,
    name: impl Into<String>,
    members: Vec<KeyPackage>,
    initial_admins: Vec<MemberId>,
) -> (GroupId, Vec<TransportMessage>) {
    let (group_id, pending, welcomes) = stage_group(creator, name, members, initial_admins);
    let welcomes = raw_inbox::seal_and_bind(creator, &welcomes);
    creator.confirm_published(pending).unwrap();
    (group_id, welcomes)
}

pub fn send_invite(
    sender: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    key_package: KeyPackage,
) -> SendResult {
    sender.send(invite(group_id, key_package)).unwrap()
}

pub fn invite_with_welcome(
    sender: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    key_package: KeyPackage,
) -> (TransportMessage, TransportMessage) {
    match send_invite(sender, group_id, key_package) {
        SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } => {
            let welcome = raw_inbox::seal_and_bind(sender, &welcomes).remove(0);
            sender.confirm_published(pending).unwrap();
            (msg, welcome)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    }
}

pub fn commit_and_confirm(
    engine: &mut Engine<SqliteAccountStorage>,
    intent: SendIntent,
) -> TransportMessage {
    let (msg, pending) = evolution(engine.send(intent).unwrap());
    engine.confirm_published(pending).unwrap();
    msg
}

pub fn route_group_message(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
    TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    }
}

#[track_caller]
pub fn evolution(
    result: SendResult,
) -> (TransportMessage, cgka_traits::engine_state::PendingStateRef) {
    match result {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    }
}

pub fn welcome_for(welcomes: &[TransportMessage], name: &[u8]) -> TransportMessage {
    let recipient = MemberId::new(pad32(name));
    welcomes
        .iter()
        .find(|message| {
            matches!(
                &message.envelope,
                TransportEnvelope::Welcome { recipient: actual } if *actual == recipient
            )
        })
        .expect("welcome exists")
        .clone()
}

pub fn route(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
    match msg.envelope {
        TransportEnvelope::Welcome { .. } => msg,
        TransportEnvelope::GroupMessage { .. } => route_group_message(msg, group_id),
    }
}

pub fn app_payload_for(engine: &impl CgkaEngine, payload: impl AsRef<[u8]>) -> Vec<u8> {
    let content = String::from_utf8(payload.as_ref().to_vec()).expect("test app payload is utf8");
    MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        content,
    )
    .encode()
    .expect("test app event encodes")
}

pub fn app_content(payload: &[u8]) -> Vec<u8> {
    MarmotAppEvent::decode(payload)
        .expect("test app event decodes")
        .content
        .into_bytes()
}

pub fn proof_signer(seed: &[u8]) -> Arc<dyn AccountIdentityProofSigner> {
    Arc::new(TestAccountIdentityProofSigner(signing_key(seed)))
}

pub fn v3_proof_signer(seed: &[u8]) -> Arc<dyn AccountIdentityProofV3Signer> {
    Arc::new(TestAccountIdentityProofV3Signer {
        classical: signing_key(seed),
        pq: ml_dsa_keypair(seed),
    })
}

fn ml_dsa_keypair(seed: &[u8]) -> MlDsa44ProofKeyPair {
    let mut hasher = Sha256::new();
    hasher.update(b"cgka-engine-test-mldsa44-v1");
    hasher.update(seed);
    let material: [u8; 32] = hasher.finalize().into();
    MlDsa44ProofKeyPair::from_seed(material)
}

struct TestAccountIdentityProofV3Signer {
    classical: SigningKey,
    pq: MlDsa44ProofKeyPair,
}

impl AccountIdentityProofV3Signer for TestAccountIdentityProofV3Signer {
    fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
        self.pq.public_key()
    }

    fn sign_classical_v3_proof(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        if self.classical.verifying_key().to_bytes().as_slice()
            != request.account_identity.as_slice()
        {
            return Err("request account identity does not match test key".into());
        }
        let signature = self
            .classical
            .sign_prehash(&request.proof_event_id()?)
            .map_err(|e| e.to_string())?;
        Ok(signature.to_bytes())
    }

    fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
        self.pq.sign_hedged(tbs, &OsEntropy)
    }
}

fn signing_key(seed: &[u8]) -> SigningKey {
    let mut counter = 0u64;
    loop {
        let mut material = [0u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-test-identity-v1");
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        material.copy_from_slice(&hasher.finalize());
        if let Ok(sk) = SigningKey::from_slice(&material) {
            return sk;
        }
        counter += 1;
    }
}

struct TestAccountIdentityProofSigner(SigningKey);

impl AccountIdentityProofSigner for TestAccountIdentityProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.0.verifying_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match test key".into());
        }
        let signature = self
            .0
            .sign_prehash(&request.proof_event_id()?)
            .map_err(|e| e.to_string())?;
        Ok(signature.to_bytes())
    }
}

pub fn test_audit_source_ref(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    hex::encode(&digest[..16])
}

pub fn test_audit_producer() -> marmot_forensics::v5::Producer {
    marmot_forensics::v5::Producer {
        mdk_revision: None,
        build_profile: marmot_forensics::v5::BuildProfile::Debug,
        platform: marmot_forensics::v5::Platform::Other,
        host_build: None,
    }
}

pub fn open_test_audit_recorder(
    path: &std::path::Path,
    seed: &str,
) -> marmot_forensics::JsonlRecorder {
    marmot_forensics::JsonlRecorder::open_v5_with_account_ref(
        path,
        test_audit_source_ref(seed),
        None,
        test_audit_producer(),
    )
    .expect("open v5 test audit recorder")
}

#[derive(Debug, Clone)]
pub struct OperationalAuditRow {
    pub seq: u64,
    pub source_ref: String,
    pub group_ref: Option<marmot_forensics::v5::GroupRef>,
    pub context: Option<marmot_forensics::AuditEventContext>,
    pub kind: marmot_forensics::AuditEventKind,
}

pub fn read_v5_audit_records(path: &std::path::Path) -> Vec<marmot_forensics::v5::Record> {
    std::fs::read_to_string(path)
        .expect("read audit log")
        .lines()
        .map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).expect("parse v5 audit record")
        })
        .collect()
}

pub fn read_operational_audit_rows(path: &std::path::Path) -> Vec<OperationalAuditRow> {
    read_v5_audit_records(path)
        .into_iter()
        .filter_map(|record| {
            let fields = record.fields();
            match &fields.event {
                marmot_forensics::v5::Event::Operational(op) => Some(OperationalAuditRow {
                    seq: fields.seq.get(),
                    source_ref: fields.source_ref.as_str().to_owned(),
                    group_ref: fields.group_ref.clone(),
                    context: op.context.clone(),
                    kind: op.kind.clone(),
                }),
                _ => None,
            }
        })
        .collect()
}

pub fn v5_msg_ref(msg_id: &cgka_traits::types::MessageId) -> String {
    marmot_forensics::v5::EngineMessageRef::from_message_id(msg_id.as_slice())
        .expect("valid v5 message ref")
        .as_str()
        .to_owned()
}

pub fn v5_group_ref(group_id: &cgka_traits::types::GroupId) -> marmot_forensics::v5::GroupRef {
    marmot_forensics::v5::GroupRef::from_group_id(group_id.as_slice()).expect("valid v5 group ref")
}

pub fn v5_protect_transport(
    transport: &marmot_forensics::AuditTransportContext,
) -> marmot_forensics::AuditTransportContext {
    let op = marmot_forensics::v5::OperationalEvent::from_audit(
        marmot_forensics::AuditRecord::new(
            None,
            marmot_forensics::AuditEventKind::SendEntry {
                intent_kind: "probe".into(),
            },
        )
        .with_context(marmot_forensics::AuditEventContext {
            transport: Some(transport.clone()),
            ..Default::default()
        }),
    );
    let wire = serde_json::to_value(&op).expect("serialize v5 operational event");
    let decoded: marmot_forensics::v5::OperationalEvent =
        serde_json::from_value(wire).expect("decode v5 operational event");
    decoded
        .context
        .and_then(|ctx| ctx.transport)
        .expect("protected transport context")
}

/// Monotonic clock that moves only when a test advances it.
#[derive(Default)]
pub struct ManualMonotonicClock(AtomicU64);

impl ManualMonotonicClock {
    pub fn advance_ms(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl MonotonicClock for ManualMonotonicClock {
    fn elapsed(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

pub fn signed_builder<S: StorageProvider>(storage: S, seed: &[u8]) -> EngineBuilder<S> {
    let key = signing_key(seed);
    EngineBuilder::new(storage)
        .identity(key.verifying_key().to_bytes().to_vec())
        .account_identity_proof_signer(Arc::new(TestAccountIdentityProofSigner(key)))
}

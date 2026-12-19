//! Criterion benchmarks for group creation, Welcome joins, and canonical
//! state advances.
//!
//! These benches drive the real OpenMLS-backed engine over in-memory SQLite
//! storage with the same pass-through peeler style the Tier-2 tests use, so
//! the measured work is the engine's own CPU + storage cost: KeyPackage
//! parsing/validation, commit/Welcome production, staging, and
//! the join transaction. Transport crypto is deliberately excluded.
//!
//! Run:
//!
//! ```sh
//! cargo bench -p cgka-engine --bench group_lifecycle
//! ```
//!
//! It also runs the
//! `pq_group_lifecycle` cases, which repeat create, join, send, ingest and a
//! blanked-tree self-update on `0x0020`
//! (`MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`) beside
//! `0x0001`, so the two suites' costs compare on one machine (mdk#4238).
//! `MDK_PQ_LIFECYCLE_ONLY=1` runs only those:
//!
//! ```sh
//! MDK_PQ_LIFECYCLE_ONLY=1 cargo bench -p cgka-engine --bench group_lifecycle \
//! ```

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::app_components::{
    AppComponentData, GROUP_MESSAGE_RETENTION_COMPONENT_ID, default_group_components,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::{
    CgkaEngine, CreateGroupRequest, KeyPackage, OutboundWelcome, SealedWelcome, SendIntent,
    SendResult,
};
use cgka_traits::error::PeelerError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, PeeledContent, PeeledMessage};
use cgka_traits::message::MessageState;
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::{DeferredPeelGeneration, DeferredPeelGenerationStorage, MessageStorage};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{EpochId, GroupId, MessageId};
use criterion::{BatchSize, BenchmarkId, Criterion};
use k256::schnorr::{SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;

// ── Deterministic identities (mirrors tests/support) ────────────────────────

fn proof_signer(seed: &[u8]) -> Arc<dyn AccountIdentityProofSigner> {
    Arc::new(TestAccountIdentityProofSigner(signing_key(seed)))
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

fn pad32(name: &[u8]) -> Vec<u8> {
    signing_key(name).verifying_key().to_bytes().to_vec()
}

// ── Pass-through peeler (no transport crypto) ───────────────────────────────

fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

fn raw_seal(welcome: &OutboundWelcome) -> TransportMessage {
    let mut hasher = Sha256::new();
    hasher.update(welcome.local_id.as_slice());
    hasher.update(welcome.recipient.as_slice());
    hasher.update(&welcome.payload.ciphertext);
    TransportMessage {
        id: MessageId::new(hasher.finalize().to_vec()),
        payload: welcome.payload.ciphertext.clone(),
        timestamp: Timestamp(0),
        causal_deps: Vec::new(),
        source: TransportSource("raw-inbox".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: welcome.recipient.clone(),
        },
    }
}

fn raw_unseal(msg: &TransportMessage) -> PeeledMessage {
    PeeledMessage {
        id: msg.id.clone(),
        group_id: None,
        sender: None,
        content: PeeledContent::Welcome {
            created_at: (msg.timestamp.0 != 0).then_some(msg.timestamp),
            bytes: msg.payload.clone(),
            key_package_event_id: None,
            ratchet_tree_reference: None,
            key_package_ref: None,
            pq_welcome: None,
        },
        origin: msg.clone(),
    }
}

fn seal_and_bind(
    engine: &mut Engine<SqliteAccountStorage>,
    welcomes: &[OutboundWelcome],
) -> Vec<TransportMessage> {
    let sealed: Vec<SealedWelcome> = welcomes
        .iter()
        .map(|welcome| SealedWelcome {
            local_id: welcome.local_id.clone(),
            rewrap_material: None,
            message: raw_seal(welcome),
        })
        .collect();
    engine
        .bind_sealed_welcomes(&sealed, None)
        .expect("bind sealed Welcomes");
    sealed.into_iter().map(|sealed| sealed.message).collect()
}

struct BenchPeeler;

impl TransportPeeler for BenchPeeler {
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
        Ok(TransportMessage {
            id: hash_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("bench".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
            },
        })
    }
}

/// Peeler used by the #1176 outbound-preflight benchmark matrix. Synthetic
/// `deferred:` payloads stay opaque; ordinary MLS payloads keep the same
/// pass-through behavior as the established lifecycle rail.
#[derive(Clone)]
struct DeferredBenchPeeler {
    attempts: Arc<AtomicU64>,
}

impl DeferredBenchPeeler {
    fn new() -> Self {
        Self {
            attempts: Arc::new(AtomicU64::new(0)),
        }
    }

    fn reset(&self) {
        self.attempts.store(0, Ordering::SeqCst);
    }
}

impl TransportPeeler for DeferredBenchPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if msg.message.payload.starts_with(b"deferred:") {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            return Err(PeelerError::DecryptFailed);
        }
        BenchPeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        BenchPeeler.wrap_group_message(payload, ctx)
    }
}

// ── Engine construction ─────────────────────────────────────────────────────

fn build_client(identity: &[u8]) -> Engine<SqliteAccountStorage> {
    build_client_with_storage(identity, SqliteAccountStorage::in_memory().unwrap())
}

fn build_client_with_storage(
    identity: &[u8],
    storage: SqliteAccountStorage,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .identity(pad32(identity))
        .account_identity_proof_signer(proof_signer(identity))
        .protocol_profile(ProtocolProfile::Current)
        .peeler(Box::new(BenchPeeler))
        .build()
        .expect("build bench engine")
}

fn build_retention_client(identity: &[u8]) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(SqliteAccountStorage::in_memory().unwrap())
        .identity(pad32(identity))
        .account_identity_proof_signer(proof_signer(identity))
        .supported_app_components(
            default_group_components()
                .into_iter()
                .chain([GROUP_MESSAGE_RETENTION_COMPONENT_ID]),
        )
        .protocol_profile(ProtocolProfile::Current)
        .peeler(Box::new(BenchPeeler))
        .build()
        .expect("build retention bench engine")
}

fn build_deferred_bench_client(
    identity: &[u8],
    storage: SqliteAccountStorage,
    peeler: DeferredBenchPeeler,
    audit: &marmot_forensics::SharedRecorder,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .identity(pad32(identity))
        .account_identity_proof_signer(proof_signer(identity))
        .protocol_profile(ProtocolProfile::Current)
        .peeler(Box::new(peeler))
        .recorder(Box::new(audit.clone()))
        .build()
        .expect("build deferred benchmark engine")
}

// ── retained-anchor snapshot capture ───────────────────────────────────────

fn bench_retained_anchor_snapshot(c: &mut Criterion) {
    let mut group = c.benchmark_group("retained_anchor_snapshot");
    for invitees in [0_usize, 32] {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let mut alice = build_client_with_storage(
            format!("bench-alice-snapshot-{invitees}").as_bytes(),
            storage.clone(),
        );
        let key_packages = invitee_key_packages(invitees);
        let (group_id, _) = alice
            .create_group(create_request(key_packages))
            .expect("create_group succeeds");

        group.bench_function(
            BenchmarkId::from_parameter(format!("{invitees} invitees")),
            |b| {
                b.iter(|| {
                    storage
                        .create_group_state_snapshot(&group_id, "bench-retained-anchor")
                        .expect("snapshot capture succeeds")
                });
            },
        );
        group.bench_function(
            BenchmarkId::from_parameter(format!("{invitees} invitees, full rollback")),
            |b| {
                b.iter(|| {
                    storage
                        .create_group_snapshot(&group_id, "bench-full-rollback")
                        .expect("full snapshot capture succeeds")
                });
            },
        );
    }
    group.finish();
}

/// Mint one fresh KeyPackage per invitee identity. Each identity gets its own
/// throwaway engine because a KeyPackage binds the identity's MLS signer.
fn invitee_key_packages(count: usize) -> Vec<KeyPackage> {
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let identity = format!("bench-invitee-{index}");
        let mut engine = build_client(identity.as_bytes());
        out.push(
            engine
                .fresh_key_package()
                .expect("mint invitee key package"),
        );
    }
    out
}

fn retention_invitee_key_packages(count: usize) -> Vec<KeyPackage> {
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let identity = format!("bench-retention-invitee-{index}");
        let mut engine = build_retention_client(identity.as_bytes());
        out.push(
            engine
                .fresh_key_package()
                .expect("mint retention-aware invitee key package"),
        );
    }
    out
}

fn create_request(members: Vec<KeyPackage>) -> CreateGroupRequest {
    create_request_with_retention(members, None)
}

fn create_request_with_retention(
    members: Vec<KeyPackage>,
    disappearing_message_secs: Option<u64>,
) -> CreateGroupRequest {
    CreateGroupRequest {
        name: "bench".into(),
        description: "bench".into(),
        members,
        required_features: vec![],
        app_components: disappearing_message_secs
            .map(|seconds| AppComponentData {
                component_id: GROUP_MESSAGE_RETENTION_COMPONENT_ID,
                data: seconds.to_be_bytes().to_vec(),
            })
            .into_iter()
            .collect(),
        initial_admins: vec![],
    }
}

/// Emit stable logical-size anchors alongside Criterion's timing output. The
/// Welcome value counts the byte-bearing normalized row columns; SQLite page
/// overhead is captured separately by the startup-scaling database footprint.
fn report_storage_format_sizes(_: &mut Criterion) {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let mut alice = build_client_with_storage(b"bench-alice-format-sizes", storage.clone());
    let (group_id, result) = alice
        .create_group(create_request(invitee_key_packages(32)))
        .expect("create_group succeeds");
    let SendResult::FoundingGroupCreated { welcomes } = result else {
        panic!("expected FoundingGroupCreated");
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    let welcome = welcomes.first().expect("32-member group has Welcomes");
    let sizes = storage
        .storage_format_bench_sizes(&group_id, &welcome.id)
        .expect("read storage-format size anchors");
    let welcome_record_bytes = sizes.message_value_bytes;
    let founding_snapshot_bytes = sizes.largest_snapshot_bytes;
    println!(
        "MDK_BENCH storage_format_sizes members=32 welcome_record_bytes={welcome_record_bytes} \
         founding_snapshot_bytes={founding_snapshot_bytes}"
    );
}

fn confirm_group_evolution(
    engine: &mut Engine<SqliteAccountStorage>,
    result: SendResult,
) -> TransportMessage {
    let SendResult::GroupEvolution { msg, pending, .. } = result else {
        panic!("expected GroupEvolution");
    };
    engine
        .confirm_published(pending)
        .expect("confirm_published succeeds");
    msg
}

fn update_group_data(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    sequence: usize,
) -> TransportMessage {
    let result = engine
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some(format!("bench-{sequence}")),
            description: None,
        })
        .expect("UpdateGroupData succeeds");
    confirm_group_evolution(engine, result)
}

fn app_payload_for(engine: &Engine<SqliteAccountStorage>) -> Vec<u8> {
    MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "storage-format benchmark",
    )
    .encode()
    .expect("benchmark app event encodes")
}

// ── create_group ────────────────────────────────────────────────────────────

fn bench_create_group(c: &mut Criterion) {
    let mut group = c.benchmark_group("create_group");
    for invitees in [1_usize, 8, 32] {
        for (retention, disappearing_message_secs) in [("disabled", None), ("enabled", Some(300))] {
            let key_packages = retention_invitee_key_packages(invitees);
            group.bench_with_input(
                BenchmarkId::from_parameter(format!("{invitees} invitees, retention {retention}")),
                &key_packages,
                |b, key_packages| {
                    let mut alice = build_retention_client(b"bench-alice-create");
                    b.iter(|| {
                        let request = create_request_with_retention(
                            key_packages.clone(),
                            disappearing_message_secs,
                        );
                        let (group_id, result) =
                            alice.create_group(request).expect("create_group succeeds");
                        // Sanity: founding creation returns one Welcome per invitee.
                        debug_assert!(matches!(result, SendResult::FoundingGroupCreated { .. }));
                        group_id
                    });
                },
            );
        }
    }
    group.finish();
}

// ── join_welcome ────────────────────────────────────────────────────────────

fn bench_join_welcome(c: &mut Criterion) {
    let mut group = c.benchmark_group("join_welcome");
    // A join consumes its Welcome, so every iteration needs a fresh one.
    // Warm-up and measurement both draw from the same pre-generated pool;
    // keep the pool comfortably larger than the iteration count, and keep
    // the iteration count bounded so the joining engine does not accumulate
    // an unrealistic number of groups.
    group.warm_up_time(std::time::Duration::from_millis(200));
    group.measurement_time(std::time::Duration::from_millis(300));
    group.sample_size(10);
    const PREGENERATED_WELCOMES: usize = 800;
    for stored_key_packages in [1_usize, 8, 32] {
        let mut bob = build_client(b"bench-bob-join");
        // Persist `stored_key_packages` last-resort bundles for bob; the join
        // path must locate the one a Welcome references among them. Keep the
        // final one as the invite target.
        let mut bob_kp = None;
        for _ in 0..stored_key_packages {
            bob_kp = Some(bob.fresh_key_package().expect("mint bob key package"));
        }
        let bob_kp = bob_kp.expect("at least one key package");
        let mut alice = build_client(b"bench-alice-join");
        // Untimed setup: alice founds a fresh group inviting bob per Welcome.
        let mut welcomes = Vec::with_capacity(PREGENERATED_WELCOMES);
        for _ in 0..PREGENERATED_WELCOMES {
            let (_group_id, result) = alice
                .create_group(create_request(vec![bob_kp.clone()]))
                .expect("create_group succeeds");
            match result {
                SendResult::FoundingGroupCreated { welcomes: outbound } => {
                    welcomes.push(seal_and_bind(&mut alice, &outbound).remove(0));
                }
                other => panic!("expected FoundingGroupCreated, got {other:?}"),
            }
        }
        group.bench_function(
            BenchmarkId::from_parameter(format!("{stored_key_packages} stored key packages")),
            |b| {
                b.iter_batched(
                    || {
                        let welcome = welcomes.pop().expect("pre-generated welcome pool");
                        let unsealed = raw_unseal(&welcome);
                        (welcome, unsealed)
                    },
                    |(welcome, unsealed)| {
                        bob.join_welcome(welcome, unsealed).expect("join succeeds")
                    },
                    BatchSize::PerIteration,
                );
            },
        );
    }
    group.finish();
}

/// Joining a larger group: every join ends with a buffered-message replay
/// scan over the group's stored messages.
fn bench_join_welcome_large_group(c: &mut Criterion) {
    let mut group = c.benchmark_group("join_welcome_large_group");
    group.warm_up_time(std::time::Duration::from_millis(200));
    group.measurement_time(std::time::Duration::from_millis(300));
    group.sample_size(10);
    const PREGENERATED_WELCOMES: usize = 400;
    const OTHER_MEMBERS: usize = 31;
    let mut bob = build_client(b"bench-bob-join-large");
    let bob_kp = bob.fresh_key_package().expect("mint bob key package");
    let other_key_packages = invitee_key_packages(OTHER_MEMBERS);
    let mut alice = build_client(b"bench-alice-join-large");
    let mut welcomes = Vec::with_capacity(PREGENERATED_WELCOMES);
    for _ in 0..PREGENERATED_WELCOMES {
        let mut members = other_key_packages.clone();
        members.push(bob_kp.clone());
        let (_group_id, result) = alice
            .create_group(create_request(members))
            .expect("create_group succeeds");
        match result {
            SendResult::FoundingGroupCreated { welcomes: outbound } => {
                // bob's KeyPackage was last, so his Welcome is last.
                welcomes.push(seal_and_bind(&mut alice, &outbound).pop().unwrap());
            }
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        }
    }
    group.bench_function("32 members", |b| {
        b.iter_batched(
            || {
                let welcome = welcomes.pop().expect("pre-generated welcome pool");
                let unsealed = raw_unseal(&welcome);
                (welcome, unsealed)
            },
            |(welcome, unsealed)| bob.join_welcome(welcome, unsealed).expect("join succeeds"),
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

fn prepare_app_send() -> (Engine<SqliteAccountStorage>, GroupId, Vec<u8>) {
    let mut alice = build_client(b"bench-alice-app-send");
    let (group_id, create) = alice
        .create_group(create_request(vec![]))
        .expect("create_group succeeds");
    assert!(matches!(create, SendResult::FoundingGroupCreated { .. }));
    let payload = app_payload_for(&alice);
    (alice, group_id, payload)
}

/// Pure application-message encryption and normalized-row persistence.
fn bench_app_message_send(c: &mut Criterion) {
    let mut group = c.benchmark_group("send_app_message");
    group.warm_up_time(std::time::Duration::from_millis(200));
    group.measurement_time(std::time::Duration::from_millis(300));
    group.sample_size(10);
    group.bench_function("current profile", |b| {
        b.iter_batched(
            prepare_app_send,
            |(mut alice, group_id, payload)| {
                let result = alice
                    .send(SendIntent::AppMessage {
                        group_id,
                        payload,
                        expected_epoch: None,
                        only_to_members: None,
                    })
                    .expect("app send succeeds");
                assert!(matches!(result, SendResult::ApplicationMessage { .. }));
            },
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

#[derive(Clone, Copy, Debug)]
enum DeferredPreflightCase {
    Clean,
    UnchangedBacklog,
    ChangedContext,
    Contested,
    Restart,
    EpochChurn,
}

impl DeferredPreflightCase {
    const ALL: [Self; 6] = [
        Self::Clean,
        Self::UnchangedBacklog,
        Self::ChangedContext,
        Self::Contested,
        Self::Restart,
        Self::EpochChurn,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::UnchangedBacklog => "unchanged-backlog",
            Self::ChangedContext => "changed-context",
            Self::Contested => "contested",
            Self::Restart => "restart-resume",
            Self::EpochChurn => "epoch-churn",
        }
    }

    fn expects_queue(self) -> bool {
        !matches!(self, Self::Clean | Self::UnchangedBacklog)
    }
}

struct DeferredPreflightFixture {
    engine: Engine<SqliteAccountStorage>,
    group_id: GroupId,
    peeler: DeferredBenchPeeler,
    // Keep the recorder's parent alive until after the engine flushes it.
    _audit_dir: Option<tempfile::TempDir>,
}

fn seed_deferred_backlog(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    count: usize,
) {
    let transport_group_id = engine
        .group_context(group_id)
        .expect("group context")
        .transport_group_id()
        .expect("transport group id");
    for index in 0..count {
        let message = TransportMessage {
            id: MessageId::new(format!("deferred-matrix-{index}").into_bytes()),
            payload: format!("deferred:{index}").into_bytes(),
            timestamp: Timestamp(index as u64),
            causal_deps: vec![],
            source: TransportSource("bench".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: transport_group_id.clone(),
            },
        };
        assert!(matches!(
            engine
                .ingest(message)
                .expect("retain deferred benchmark row"),
            IngestOutcome::TransportDeferred { .. }
        ));
    }
}

fn mark_backlog_unchanged(engine: &mut Engine<SqliteAccountStorage>, group_id: &GroupId) {
    engine
        .retry_deferred_peels(group_id)
        .expect("complete one background fingerprint sweep");
}

fn reset_deferred_fingerprints(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    completed_prefix: usize,
) -> [u8; 32] {
    let mut deferred = storage
        .list_messages(group_id, EpochId(0))
        .expect("list deferred benchmark rows")
        .into_iter()
        .filter(|record| record.state == MessageState::PeelDeferred)
        .collect::<Vec<_>>();
    let fingerprint = deferred
        .first()
        .and_then(|record| record.deferred_peel.as_ref())
        .and_then(|lifecycle| lifecycle.last_context_fingerprint)
        .expect("background sweep persisted a fingerprint");
    for (index, record) in deferred.iter_mut().enumerate() {
        if index >= completed_prefix {
            record
                .deferred_peel
                .as_mut()
                .expect("deferred lifecycle")
                .last_context_fingerprint = None;
            storage
                .put_message(record)
                .expect("reset deferred fingerprint");
        }
    }
    fingerprint
}

/// Start recording only once the fixture is set up, through the handle the
/// engine was built with, as a host's audit switch does.
fn install_benchmark_recorder(
    audit: &marmot_forensics::SharedRecorder,
    enabled: bool,
) -> Option<tempfile::TempDir> {
    if !enabled {
        return None;
    }
    let dir = tempfile::tempdir().expect("create benchmark recorder directory");
    let recorder = marmot_forensics::JsonlRecorder::open_v5_with_account_ref(
        dir.path().join("deferred-preflight-v5.jsonl"),
        "11".repeat(16),
        None,
        marmot_forensics::v5::Producer {
            mdk_revision: None,
            build_profile: marmot_forensics::v5::BuildProfile::Debug,
            platform: marmot_forensics::v5::Platform::Other,
            host_build: None,
        },
    )
    .expect("open benchmark recorder");
    audit.swap(Box::new(recorder));
    Some(dir)
}

fn prepare_deferred_preflight_fixture(
    members: usize,
    recorder_enabled: bool,
    case: DeferredPreflightCase,
) -> DeferredPreflightFixture {
    const BACKLOG: usize = 64;

    let identity = format!(
        "bench-deferred-{}-{}-{}",
        members,
        recorder_enabled as u8,
        case.label()
    );
    let storage = SqliteAccountStorage::in_memory().expect("matrix storage");
    let peeler = DeferredBenchPeeler::new();
    let audit = marmot_forensics::SharedRecorder::disabled();
    let mut engine =
        build_deferred_bench_client(identity.as_bytes(), storage.clone(), peeler.clone(), &audit);
    let key_packages = invitee_key_packages(members.saturating_sub(1));
    let (group_id, result) = engine
        .create_group(create_request(key_packages))
        .expect("create matrix group");
    assert!(matches!(result, SendResult::FoundingGroupCreated { .. }));

    if matches!(case, DeferredPreflightCase::EpochChurn) {
        for sequence in 0..3 {
            update_group_data(&mut engine, &group_id, sequence);
        }
    }

    if !matches!(case, DeferredPreflightCase::Clean) {
        seed_deferred_backlog(&mut engine, &group_id, BACKLOG);
    }

    match case {
        DeferredPreflightCase::Clean | DeferredPreflightCase::ChangedContext => {}
        DeferredPreflightCase::UnchangedBacklog => {
            mark_backlog_unchanged(&mut engine, &group_id);
        }
        DeferredPreflightCase::Contested => {
            mark_backlog_unchanged(&mut engine, &group_id);
            let fingerprint = reset_deferred_fingerprints(&storage, &group_id, 0);
            storage
                .put_deferred_peel_generation(&DeferredPeelGeneration {
                    group_id: group_id.clone(),
                    context_fingerprint: fingerprint,
                })
                .expect("persist contested benchmark barrier");
        }
        DeferredPreflightCase::Restart => {
            mark_backlog_unchanged(&mut engine, &group_id);
            reset_deferred_fingerprints(&storage, &group_id, 4);
            drop(engine);
            engine =
                build_deferred_bench_client(identity.as_bytes(), storage, peeler.clone(), &audit);
            engine
                .hydrate_all_stored_groups()
                .expect("hydrate restarted benchmark engine");
        }
        DeferredPreflightCase::EpochChurn => {}
    }

    peeler.reset();
    let audit_dir = install_benchmark_recorder(&audit, recorder_enabled);
    DeferredPreflightFixture {
        engine,
        group_id,
        peeler,
        _audit_dir: audit_dir,
    }
}

fn assert_deferred_preflight_contract(
    fixture: &mut DeferredPreflightFixture,
    case: DeferredPreflightCase,
) {
    let payload = app_payload_for(&fixture.engine);
    let result = fixture
        .engine
        .send(SendIntent::AppMessage {
            group_id: fixture.group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("matrix probe send");
    if case.expects_queue() {
        assert!(matches!(result, SendResult::Queued { .. }));
        assert!(fixture.peeler.attempts.load(Ordering::SeqCst) <= 4);
        assert_eq!(
            fixture
                .engine
                .engine_metrics()
                .outbound_wire_prepare_ms
                .sample_count(),
            0
        );
    } else {
        assert!(matches!(result, SendResult::ApplicationMessage { .. }));
    }
}

/// #1176 foreground deferred-maintenance evidence rail. These timings are
/// compared on the same machine; they are not a shared-runner CI threshold.
fn bench_deferred_outbound_preflight_matrix(c: &mut Criterion) {
    let mut group = c.benchmark_group("deferred_outbound_preflight");
    group.warm_up_time(std::time::Duration::from_millis(200));
    group.measurement_time(std::time::Duration::from_millis(500));
    group.sample_size(10);

    for recorder_enabled in [false, true] {
        for members in [1_usize, 5, 9] {
            for case in DeferredPreflightCase::ALL {
                let label = format!(
                    "recorder={}/members={members}/{}",
                    if recorder_enabled { "on" } else { "off" },
                    case.label()
                );
                let mut probe = prepare_deferred_preflight_fixture(members, recorder_enabled, case);
                assert_deferred_preflight_contract(&mut probe, case);
                group.bench_function(label, |b| {
                    b.iter_batched(
                        || {
                            let fixture =
                                prepare_deferred_preflight_fixture(members, recorder_enabled, case);
                            let payload = app_payload_for(&fixture.engine);
                            (fixture, payload)
                        },
                        |(mut fixture, payload)| {
                            fixture
                                .engine
                                .send(SendIntent::AppMessage {
                                    group_id: fixture.group_id,
                                    payload,
                                    expected_epoch: None,
                                    only_to_members: None,
                                })
                                .expect("matrix send")
                        },
                        BatchSize::PerIteration,
                    );
                });
            }
        }
    }
    group.finish();
}

fn prepare_app_ingest() -> (Engine<SqliteAccountStorage>, TransportMessage) {
    let mut alice = build_client(b"bench-alice-app-ingest");
    let mut bob = build_client(b"bench-bob-app-ingest");
    let bob_kp = bob.fresh_key_package().expect("mint bob key package");
    let (group_id, create) = alice
        .create_group(create_request(vec![bob_kp]))
        .expect("create_group succeeds");
    let SendResult::FoundingGroupCreated { welcomes } = create else {
        panic!("expected FoundingGroupCreated");
    };
    let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
    let unsealed = raw_unseal(&welcome);
    bob.join_welcome(welcome, unsealed).expect("bob joins");
    let result = alice
        .send(SendIntent::AppMessage {
            group_id,
            payload: app_payload_for(&alice),
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("app send succeeds");
    let SendResult::ApplicationMessage { msg, .. } = result else {
        panic!("expected ApplicationMessage");
    };
    (bob, msg)
}

/// Peeling, MLS decryption, validation, and normalized-row persistence for an
/// inbound application message.
fn bench_app_message_ingest(c: &mut Criterion) {
    let mut group = c.benchmark_group("ingest_app_message");
    group.warm_up_time(std::time::Duration::from_millis(200));
    group.measurement_time(std::time::Duration::from_millis(300));
    group.sample_size(10);
    group.bench_function("current profile", |b| {
        b.iter_batched(
            prepare_app_ingest,
            |(mut bob, message)| bob.ingest(message).expect("ingest succeeds"),
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

fn prepare_rejoin_with_history(
    retained_commits: usize,
) -> (
    Engine<SqliteAccountStorage>,
    TransportMessage,
    PeeledMessage,
) {
    let mut alice = build_client(b"bench-alice-rejoin");
    let bob_storage = SqliteAccountStorage::in_memory().unwrap();
    let mut bob = build_client_with_storage(b"bench-bob-rejoin", bob_storage.clone());
    let bob_id = bob.self_id().clone();
    let bob_kp = bob
        .fresh_key_package()
        .expect("mint initial bob key package");
    let (group_id, create) = alice
        .create_group(create_request(vec![bob_kp]))
        .expect("create_group succeeds");
    let SendResult::FoundingGroupCreated { welcomes } = create else {
        panic!("expected FoundingGroupCreated");
    };
    let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
    let unsealed = raw_unseal(&welcome);
    bob.join_welcome(welcome, unsealed)
        .expect("initial join succeeds");

    // Build real canonical history on both peers. These commits become the
    // rows and retained checkpoints that the rejoin path must reconcile.
    for sequence in 0..retained_commits {
        let commit = update_group_data(&mut alice, &group_id, sequence);
        bob.ingest(commit).expect("bob ingests retained commit");
        bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .expect("retained commit converges");
    }
    assert!(
        bob_storage
            .list_messages(&group_id, EpochId(0))
            .expect("list retained rejoin history")
            .len()
            >= retained_commits,
        "fixture must retain the requested canonical history"
    );

    let removal = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob_id],
        })
        .expect("remove succeeds");
    let removal_commit = confirm_group_evolution(&mut alice, removal);
    bob.ingest(removal_commit).expect("bob ingests removal");
    bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("removal converges");

    let rejoin_kp = bob.fresh_key_package().expect("mint rejoin key package");
    let rejoin = alice
        .send(SendIntent::Invite {
            group_id,
            key_packages: vec![rejoin_kp],

            initial_admins: vec![],
        })
        .expect("re-invite succeeds");
    let SendResult::GroupEvolution {
        welcomes, pending, ..
    } = rejoin
    else {
        panic!("expected GroupEvolution");
    };
    let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
    let unsealed = raw_unseal(&welcome);
    alice
        .confirm_published(pending)
        .expect("confirm re-invite succeeds");
    (bob, welcome, unsealed)
}

/// Same-group rejoin after removal, scaled by the canonical commit history
/// retained by the joining device. Fixture construction is excluded from the
/// timed interval; only the second `join_welcome` call is measured.
fn bench_rejoin_welcome_with_history(c: &mut Criterion) {
    let mut group = c.benchmark_group("rejoin_welcome_with_history");
    group.warm_up_time(std::time::Duration::from_millis(200));
    group.measurement_time(std::time::Duration::from_millis(300));
    group.sample_size(10);
    for retained_commits in [0_usize, 8, 32] {
        group.bench_function(
            BenchmarkId::from_parameter(format!("{retained_commits} retained commits")),
            |b| {
                b.iter_batched(
                    || prepare_rejoin_with_history(retained_commits),
                    |(mut bob, welcome, unsealed)| {
                        bob.join_welcome(welcome, unsealed)
                            .expect("rejoin succeeds")
                    },
                    BatchSize::PerIteration,
                );
            },
        );
    }
    group.finish();
}

fn prepare_canonical_advance(
    retained_commits: usize,
) -> (Engine<SqliteAccountStorage>, GroupId, usize) {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let mut alice = build_client_with_storage(b"bench-alice-canonical-advance", storage.clone());
    let (group_id, create) = alice
        .create_group(create_request(vec![]))
        .expect("create_group succeeds");
    assert!(matches!(create, SendResult::FoundingGroupCreated { .. }));
    for sequence in 0..retained_commits {
        update_group_data(&mut alice, &group_id, sequence);
    }
    assert!(
        storage
            .list_messages(&group_id, EpochId(0))
            .expect("list retained canonical history")
            .len()
            >= retained_commits,
        "fixture must retain the requested canonical history"
    );
    (alice, group_id, retained_commits)
}

/// One canonical commit preparation + confirmation at fixed retained-history
/// depths. The setup commits are real state advances but are excluded from the
/// timed interval.
fn bench_canonical_advance_with_history(c: &mut Criterion) {
    let mut group = c.benchmark_group("canonical_advance_with_history");
    group.warm_up_time(std::time::Duration::from_millis(200));
    group.measurement_time(std::time::Duration::from_millis(300));
    group.sample_size(10);
    for retained_commits in [0_usize, 8, 32] {
        group.bench_function(
            BenchmarkId::from_parameter(format!("{retained_commits} retained commits")),
            |b| {
                b.iter_batched(
                    || prepare_canonical_advance(retained_commits),
                    |(mut alice, group_id, sequence)| {
                        update_group_data(&mut alice, &group_id, sequence)
                    },
                    BatchSize::PerIteration,
                );
            },
        );
    }
    group.finish();
}

// ── post-quantum (0x0020) ───────────────────────────────────────────────────

mod post_quantum {
    use super::*;
    use cgka_engine::account_identity_proof::{
        AccountIdentityProofV3Request, AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
    };
    use cgka_engine::{Ciphersuite, DEFAULT_CIPHERSUITE, OsEntropy};
    use cgka_traits::app_components::{ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN};

    const PQ: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    const SUITES: [(&str, Ciphersuite); 2] = [("0x0001", DEFAULT_CIPHERSUITE), ("0x0020", PQ)];

    struct BenchV3Signer {
        classical: SigningKey,
        pq: MlDsa44ProofKeyPair,
    }

    impl AccountIdentityProofV3Signer for BenchV3Signer {
        fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
            self.pq.public_key()
        }

        fn sign_classical_v3_proof(
            &self,
            request: &AccountIdentityProofV3Request,
        ) -> Result<[u8; 64], String> {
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

    /// An engine on `suite` carrying both account proofs, as a post-quantum
    /// chat requires.
    fn build(identity: &[u8], suite: Ciphersuite) -> Engine<SqliteAccountStorage> {
        let seed: [u8; 32] = Sha256::digest(identity).into();
        EngineBuilder::new(SqliteAccountStorage::in_memory().unwrap())
            .identity(pad32(identity))
            .account_identity_proof_signer(proof_signer(identity))
            .account_identity_proof_v3_signer(Arc::new(BenchV3Signer {
                classical: signing_key(identity),
                pq: MlDsa44ProofKeyPair::from_seed(seed),
            }))
            .protocol_profile(ProtocolProfile::Current)
            .ciphersuite(suite)
            .peeler(Box::new(BenchPeeler))
            .build()
            .expect("build bench engine")
    }

    fn key_packages(label: &str, suite: Ciphersuite, count: usize) -> Vec<KeyPackage> {
        (0..count)
            .map(|index| {
                build(format!("{label}-{index}").as_bytes(), suite)
                    .fresh_key_package_for_ciphersuite(suite)
                    .expect("mint invitee key package")
            })
            .collect()
    }

    fn create(
        engine: &mut Engine<SqliteAccountStorage>,
        suite: Ciphersuite,
        members: Vec<KeyPackage>,
    ) -> (GroupId, Vec<OutboundWelcome>) {
        let (group_id, result) = engine
            .create_group_with_ciphersuite(create_request(members), suite)
            .expect("create_group succeeds");
        let SendResult::FoundingGroupCreated { welcomes } = result else {
            panic!("expected FoundingGroupCreated");
        };
        (group_id, welcomes)
    }

    /// Alice and bob in a two-member group on `suite`.
    fn joined_pair(
        seed: &[u8],
        suite: Ciphersuite,
    ) -> (
        Engine<SqliteAccountStorage>,
        Engine<SqliteAccountStorage>,
        GroupId,
    ) {
        let mut alice = build(&[seed, b"-alice"].concat(), suite);
        let mut bob = build(&[seed, b"-bob"].concat(), suite);
        let bob_kp = bob
            .fresh_key_package_for_ciphersuite(suite)
            .expect("mint bob key package");
        let (group_id, outbound) = create(&mut alice, suite, vec![bob_kp]);
        let welcome = seal_and_bind(&mut alice, &outbound).remove(0);
        let unsealed = raw_unseal(&welcome);
        bob.join_welcome(welcome, unsealed).expect("bob joins");
        (alice, bob, group_id)
    }

    fn send_app_message(
        alice: &mut Engine<SqliteAccountStorage>,
        group_id: &GroupId,
    ) -> TransportMessage {
        let SendResult::ApplicationMessage { msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: app_payload_for(alice),
                expected_epoch: None,
                only_to_members: None,
            })
            .expect("app send succeeds")
        else {
            panic!("expected ApplicationMessage");
        };
        msg
    }

    fn short(group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>) {
        group.warm_up_time(std::time::Duration::from_millis(200));
        group.measurement_time(std::time::Duration::from_millis(500));
        group.sample_size(10);
    }

    pub(super) fn bench(c: &mut Criterion) {
        let mut group = c.benchmark_group("pq_group_lifecycle");
        short(&mut group);
        for (label, suite) in SUITES {
            for invitees in [1_usize, 8, 32] {
                let members = key_packages("bench-pq-invitee", suite, invitees);
                let mut alice = build(b"bench-pq-alice-create", suite);
                group.bench_function(format!("create_group/{label}/{invitees} invitees"), |b| {
                    b.iter(|| create(&mut alice, suite, members.clone()).0);
                });
            }

            // A join consumes its Welcome, so each iteration founds a fresh
            // group for bob outside the timed region.
            let mut bob = build(b"bench-pq-bob-join", suite);
            let bob_kp = bob
                .fresh_key_package_for_ciphersuite(suite)
                .expect("mint bob key package");
            let mut alice = build(b"bench-pq-alice-join", suite);
            group.bench_function(format!("join_welcome/{label}"), |b| {
                b.iter_batched(
                    || {
                        let (_, outbound) = create(&mut alice, suite, vec![bob_kp.clone()]);
                        let welcome = seal_and_bind(&mut alice, &outbound).remove(0);
                        let unsealed = raw_unseal(&welcome);
                        (welcome, unsealed)
                    },
                    |(welcome, unsealed)| {
                        bob.join_welcome(welcome, unsealed).expect("join succeeds")
                    },
                    BatchSize::PerIteration,
                );
            });

            // Sending alone runs alice's sender ratchet ahead of bob, so the
            // ingest case takes its own pair, where bob reads every message.
            let (mut alice, _bob, group_id) = joined_pair(b"bench-pq-app-send", suite);
            group.bench_function(format!("send_app_message/{label}"), |b| {
                b.iter(|| send_app_message(&mut alice, &group_id));
            });
            let (mut alice, mut bob, group_id) = joined_pair(b"bench-pq-app-ingest", suite);
            group.bench_function(format!("ingest_app_message/{label}"), |b| {
                b.iter_batched(
                    || send_app_message(&mut alice, &group_id),
                    |message| {
                        let outcome = bob.ingest(message).expect("ingest succeeds");
                        assert_eq!(outcome, IngestOutcome::Processed);
                    },
                    BatchSize::PerIteration,
                );
            });

            // Right after founding, alice's UpdatePath encrypts to every
            // other member: the largest Commit a group this size produces.
            for members in [16_usize, 64] {
                let mut alice = build(b"bench-pq-alice-commit", suite);
                let others = key_packages("bench-pq-commit-member", suite, members - 1);
                let (group_id, _) = create(&mut alice, suite, others);
                group.bench_function(
                    format!("self_update_blanked_tree/{label}/{members} members"),
                    |b| {
                        b.iter(|| {
                            let SendResult::GroupEvolution { pending, .. } = alice
                                .send(SendIntent::SelfUpdate {
                                    group_id: group_id.clone(),
                                })
                                .expect("self-update succeeds")
                            else {
                                panic!("expected GroupEvolution");
                            };
                            alice.publish_failed(pending).expect("roll back");
                        });
                    },
                );
            }
        }
        group.finish();
    }
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    // Release-profile CPU comparisons need a successful scoped create_group
    // invocation. Other groups in this file construct fixtures during
    // registration, so a Criterion filter alone still runs them.
    if std::env::var_os("MDK_RELEASE_PROFILE_CPU_ONLY").is_some() {
        bench_create_group(&mut criterion);
    } else if std::env::var_os("MDK_PQ_LIFECYCLE_ONLY").is_some() {
        post_quantum::bench(&mut criterion);
    } else {
        report_storage_format_sizes(&mut criterion);
        bench_create_group(&mut criterion);
        bench_retained_anchor_snapshot(&mut criterion);
        bench_join_welcome(&mut criterion);
        bench_join_welcome_large_group(&mut criterion);
        bench_app_message_send(&mut criterion);
        bench_deferred_outbound_preflight_matrix(&mut criterion);
        bench_app_message_ingest(&mut criterion);
        bench_rejoin_welcome_with_history(&mut criterion);
        bench_canonical_advance_with_history(&mut criterion);
        post_quantum::bench(&mut criterion);
    }
    criterion.final_summary();
}

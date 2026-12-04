//! Ingest tests for stale classifications and application-message round trips.

// Tests load OpenMLS state directly (see the crate clippy.toml).
#![allow(clippy::disallowed_methods)]

use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::OutboundWelcome;
use cgka_traits::app_components::{
    AppComponentData, GROUP_MESSAGE_RETENTION_COMPONENT_ID, default_group_components,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, GroupEvent, SendIntent, SendResult};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{
    IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage, StaleReason,
};
use cgka_traits::message::MessageState;
use cgka_traits::peeler::{GroupMessageMetadata, TransportPeeler};
use cgka_traits::storage::{MessageStorage, StorageError};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{EpochId, MemberId, MessageId};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

use crate::support;
use support::proof_signer;
use support::raw_inbox::{ingest_raw, join_raw, raw_seal, raw_unseal, seal_and_bind};

fn pad32(name: &[u8]) -> Vec<u8> {
    // Marmot credential identities MUST be a valid 32-byte x-only secp256k1
    // public key (spec/foundation/identity.md). Derive one deterministically
    // from the ergonomic label so admin/member tracking stays stable across a
    // run while the engine accepts the identity.
    use k256::schnorr::SigningKey;
    use sha2::{Digest, Sha256};
    let mut counter = 0u64;
    loop {
        let mut material = [0u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-test-identity-v1");
        hasher.update(name);
        hasher.update(counter.to_be_bytes());
        material.copy_from_slice(&hasher.finalize());
        if let Ok(sk) = SigningKey::from_slice(&material) {
            return sk.verifying_key().to_bytes().to_vec();
        }
        counter += 1;
    }
}

struct MockPeeler;
struct RecordingPeeler {
    seen_metadata: Arc<Mutex<Vec<GroupMessageMetadata>>>,
}
struct FailOncePeeler {
    failed: Mutex<HashSet<MessageId>>,
}
/// Structural minimum mirroring the production Nostr peeler's content-length
/// gate: a payload too short to carry a nonce-prefixed ciphertext classifies
/// as `Malformed` before any decryption attempt.
const STRUCTURAL_MIN_PAYLOAD_LEN: usize = 28;
struct MalformedShortPayloadPeeler;
#[derive(Clone, Copy)]
enum BoundaryRejection {
    InvalidSignature,
    WrongRecipient,
}
#[derive(Clone, Copy)]
enum InitialPeelFailure {
    DecryptFailed,
    StaleEpoch,
}
#[derive(Clone, Copy)]
enum BoundaryRejectionPath {
    Direct,
    SnapshotFallback {
        live_epoch: u64,
        initial_failure: InitialPeelFailure,
    },
}
struct BoundaryRejectionPeeler {
    rejection: BoundaryRejection,
    path: BoundaryRejectionPath,
}

const BOUNDARY_REJECTION_PAYLOAD: &[u8] = b"typed-boundary-rejection-payload";

impl BoundaryRejection {
    fn peeler_error(self) -> PeelerError {
        match self {
            Self::InvalidSignature => PeelerError::InvalidSignature,
            Self::WrongRecipient => PeelerError::WrongRecipient,
        }
    }
}

impl FailOncePeeler {
    fn new() -> Self {
        Self {
            failed: Mutex::new(HashSet::new()),
        }
    }
}

fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

fn content_id(msg: &TransportMessage) -> MessageId {
    use sha2::{Digest, Sha256};

    MessageId::new(Sha256::digest(&msg.payload).to_vec())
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
            source: TransportSource("mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

impl TransportPeeler for RecordingPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        MockPeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler.wrap_group_message(payload, ctx)
    }

    fn wrap_group_message_with_metadata(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
        metadata: &GroupMessageMetadata,
    ) -> Result<TransportMessage, PeelerError> {
        self.seen_metadata.lock().unwrap().push(*metadata);
        MockPeeler.wrap_group_message(payload, ctx)
    }
}

impl TransportPeeler for FailOncePeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        let should_fail = {
            let mut failed = self.failed.lock().unwrap();
            failed.insert(msg.message.id.clone())
        };
        if should_fail {
            return Err(PeelerError::DecryptFailed);
        }
        MockPeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler.wrap_group_message(payload, ctx)
    }
}

impl TransportPeeler for MalformedShortPayloadPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if msg.message.payload.len() < STRUCTURAL_MIN_PAYLOAD_LEN {
            return Err(PeelerError::Malformed(
                "content too short for nonce-prefixed ciphertext".into(),
            ));
        }
        MockPeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler.wrap_group_message(payload, ctx)
    }
}

impl TransportPeeler for BoundaryRejectionPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if msg.message.payload != BOUNDARY_REJECTION_PAYLOAD {
            return MockPeeler.peel_group_message(msg, ctx);
        }

        match self.path {
            BoundaryRejectionPath::Direct => Err(self.rejection.peeler_error()),
            BoundaryRejectionPath::SnapshotFallback {
                live_epoch,
                initial_failure,
            } if ctx.epoch().0 >= live_epoch => Err(match initial_failure {
                InitialPeelFailure::DecryptFailed => PeelerError::DecryptFailed,
                InitialPeelFailure::StaleEpoch => PeelerError::StaleEpoch {
                    message_epoch: EpochId(live_epoch.saturating_sub(1)),
                    context_epoch: ctx.epoch(),
                },
            }),
            BoundaryRejectionPath::SnapshotFallback { .. } => Err(self.rejection.peeler_error()),
        }
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler.wrap_group_message(payload, ctx)
    }
}

/// Garbage payload whose malformed verdict is context-dependent: it peels
/// `DecryptFailed` against the live epoch (so ingest falls through to the
/// retained-snapshot fallback) but `Malformed` against any older snapshot
/// context. This simulates a trait-permitted non-Nostr peeler: the production
/// Nostr peeler can never reach the fallback with a `Malformed` verdict, since
/// its malformed detection is a pure function of the message bytes and is
/// always caught by the direct peel first. The public `TransportPeeler`
/// contract, however, allows `StaleEpoch`-hint peelers whose malformed
/// detection is context-dependent, so the fallback seam must still treat that
/// verdict as terminal (mdk#707).
const SNAPSHOT_FALLBACK_GARBAGE: &[u8] = b"snapshot-fallback-garbage-payload";

struct SnapshotFallbackMalformedPeeler {
    malformed_below_epoch: u64,
}

impl TransportPeeler for SnapshotFallbackMalformedPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if msg.message.payload == SNAPSHOT_FALLBACK_GARBAGE {
            return if ctx.epoch().0 < self.malformed_below_epoch {
                Err(PeelerError::Malformed(
                    "malformed only against an older snapshot context".into(),
                ))
            } else {
                Err(PeelerError::DecryptFailed)
            };
        }
        MockPeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler.wrap_group_message(payload, ctx)
    }
}

/// Pass-through peeler (identical to [`MockPeeler`]) that counts how many times
/// `peel_group_message` is invoked, so a test can assert a retired raw row is
/// not wastefully re-peeled on later replay passes.
struct CountingPeeler {
    peels: Arc<Mutex<usize>>,
}

impl TransportPeeler for CountingPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        *self.peels.lock().unwrap() += 1;
        MockPeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler.wrap_group_message(payload, ctx)
    }
}

fn selfremove_registry() -> FeatureRegistry {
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

fn build_client(id: &[u8]) -> Engine<SqliteAccountStorage> {
    build_client_with_storage_and_peeler(
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        id,
        Box::new(MockPeeler),
    )
}

fn build_client_with_peeler(
    id: &[u8],
    peeler: Box<dyn TransportPeeler>,
) -> Engine<SqliteAccountStorage> {
    build_client_with_storage_and_peeler(
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        id,
        peeler,
    )
}

fn build_client_with_storage(
    storage: SqliteAccountStorage,
    id: &[u8],
) -> Engine<SqliteAccountStorage> {
    build_client_with_storage_and_peeler(storage, id, Box::new(MockPeeler))
}

fn build_client_with_storage_and_peeler(
    storage: SqliteAccountStorage,
    id: &[u8],
    peeler: Box<dyn TransportPeeler>,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(id))
        .account_identity_proof_signer(proof_signer(id))
        .feature_registry(selfremove_registry())
        .peeler(peeler)
        .build()
        .unwrap()
}

fn app_payload_for(engine: &Engine<SqliteAccountStorage>, payload: impl AsRef<[u8]>) -> Vec<u8> {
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

fn app_content(payload: &[u8]) -> Vec<u8> {
    MarmotAppEvent::decode(payload)
        .expect("test app event decodes")
        .content
        .into_bytes()
}

#[tokio::test]
async fn send_app_message_passes_retention_metadata_to_peeler() {
    let seen_metadata = Arc::new(Mutex::new(Vec::new()));
    let mut supported = default_group_components();
    supported.insert(GROUP_MESSAGE_RETENTION_COMPONENT_ID);
    let mut alice = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(pad32(b"alice"))
        .account_identity_proof_signer(proof_signer(b"alice"))
        .feature_registry(selfremove_registry())
        .supported_app_components(supported)
        .peeler(Box::new(RecordingPeeler {
            seen_metadata: seen_metadata.clone(),
        }))
        .build()
        .unwrap();

    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "retention".into(),
            description: "metadata".into(),
            members: vec![],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: GROUP_MESSAGE_RETENTION_COMPONENT_ID,
                data: 60u64.to_be_bytes().to_vec(),
            }],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let pending = match created {
        SendResult::GroupCreated { pending, .. } => pending,
        other => panic!("unexpected create result: {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    let payload = app_payload_for(&alice, b"expiring hello");
    let sent = alice
        .send(SendIntent::AppMessage {
            group_id,
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    assert!(matches!(sent, SendResult::ApplicationMessage { .. }));

    let seen = seen_metadata.lock().unwrap();
    assert_eq!(
        seen.as_slice(),
        &[GroupMessageMetadata::application(1_700_000_000, Some(60))]
    );
}

// ── Every StaleReason reachable ─────────────────────────────────────────────

/// Unknown-group input leaves no durable trace, and the engine says so.
///
/// `MlsGroup::load` missing with no group row behind it retains nothing (#740:
/// unknown-route floods must not consume storage), so the engine deliberately
/// keeps the id out of its seen cache and relay redelivery must process it
/// again. That disposition is reported, not left implicit: a caller holding its
/// own dedup index cannot derive it from the outcome, because the *same*
/// `Ignored { UnknownGroup }` is also returned for durably dedup-marked input:
/// the disband-tombstone branch in `ingest_group_message_from_sweep` calls
/// `put_ingress_dedup_marker` and does *not* set this flag, so its redelivery
/// short-circuits to `Ignored { Duplicate }` instead.
#[tokio::test]
async fn ingest_unknown_group_message_leaves_the_object_unpersisted() {
    let mut engine = build_client(b"a");
    let msg = TransportMessage {
        id: MessageId::new(vec![7; 4]),
        payload: vec![1, 2, 3],
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("test".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xBB; 32],
        },
    };

    let outcome = engine.ingest(msg.clone()).await.unwrap();
    assert!(matches!(
        outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::UnknownGroup
        }
    ));
    assert!(
        engine.last_ingest_left_object_unpersisted(),
        "an unknown-group ignore that retained nothing must report itself unpersisted",
    );

    // The contract the report exists to protect: same-id redelivery is not a
    // duplicate, because there is no durable record for it to duplicate.
    let redelivered = engine.ingest(msg).await.unwrap();
    assert!(
        matches!(
            redelivered,
            IngestOutcome::Ignored {
                category: InputRejectionCategory::UnknownGroup
            }
        ),
        "redelivery must be classified afresh, not as a duplicate: {redelivered:?}",
    );
    assert!(
        engine.last_ingest_left_object_unpersisted(),
        "and the redelivery is just as unpersisted as the first pass",
    );
}

#[tokio::test]
async fn malformed_peeled_welcome_is_terminal_and_restart_deduplicated() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = build_client_with_storage(storage.clone(), b"malformed-welcome");
    let message_id = MessageId::new(vec![0x67; 32]);
    let msg = TransportMessage {
        id: message_id.clone(),
        payload: b"not an MLS welcome".to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("test".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: engine.self_id(),
        },
    };

    let outcome = ingest_raw(&mut engine, msg.clone())
        .await
        .expect("malformed welcome is a per-message rejection outcome");
    assert!(matches!(
        outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding
        }
    ));
    assert!(storage.has_ingress_dedup_marker(&message_id).unwrap());
    drop(engine);

    let mut reopened = build_client_with_storage(storage, b"malformed-welcome");
    let replay = ingest_raw(&mut reopened, msg)
        .await
        .expect("poisoned welcome must not hard-error after restart");
    assert!(matches!(
        replay,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    ));
}

#[tokio::test]
async fn rewrapped_identical_welcome_uses_content_dedup() {
    let mut alice = build_client(b"alice-welcome-content-dedup");
    let mut bob = build_client(b"bob-welcome-content-dedup");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (_group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "content dedup".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome = match created {
        SendResult::GroupCreated { welcomes, pending } => {
            let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
            alice.confirm_published(pending).await.unwrap();
            welcome
        }
        other => panic!("expected group create, got {other:?}"),
    };

    assert!(matches!(
        ingest_raw(&mut bob, welcome.clone()).await.unwrap(),
        IngestOutcome::Processed
    ));
    bob.drain_events();

    let rewrapped = TransportMessage {
        id: MessageId::new(vec![0x68; 32]),
        ..welcome
    };
    let outcome = ingest_raw(&mut bob, rewrapped).await.unwrap();
    assert!(matches!(
        outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    ));
    assert!(
        bob.drain_events().is_empty(),
        "content-duplicate welcome must not emit a second join"
    );
}

#[tokio::test]
async fn peel_deferred_message_retries_instead_of_short_circuiting() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client_with_peeler(b"bob", Box::new(FailOncePeeler::new()));
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, bob_welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();

    let msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"retry after peel"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        _ => unreachable!(),
    };

    let first = bob.ingest(msg.clone()).await.unwrap();
    assert!(matches!(first, IngestOutcome::TransportDeferred { .. }));

    let second = bob.ingest(msg).await.unwrap();
    assert!(matches!(second, IngestOutcome::Processed));
    let events = bob.drain_events();
    assert!(
        events.iter().any(
            |event| matches!(event, GroupEvent::MessageReceived { payload, .. } if app_content(payload) == b"retry after peel")
        ),
        "expected retried message to emit after peel succeeds, got {events:?}"
    );
}

#[tokio::test]
async fn malformed_group_message_is_rejected_and_does_not_wedge_ingest() {
    let mut alice = build_client(b"alice");
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob = build_client_with_storage_and_peeler(
        storage.clone(),
        b"bob",
        Box::new(MalformedShortPayloadPeeler),
    );
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, bob_welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();

    // Anyone can publish to a group's cleartext routing tag without being a
    // member, so structurally-invalid content is ordinary hostile input. It
    // must classify as invalid encoding — never abort ingest, or one garbage event
    // starves every message queued behind it in a transport drain.
    let garbage = TransportMessage {
        id: hash_id(b"malformed garbage"),
        payload: b"too short".to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    let garbage_id = garbage.id.clone();
    let outcome = bob
        .ingest(garbage)
        .await
        .expect("malformed input must classify as rejected, not abort ingest");
    assert!(
        matches!(
            outcome,
            IngestOutcome::Ignored {
                category: InputRejectionCategory::InvalidEncoding
            }
        ),
        "expected invalid encoding for malformed content, got {outcome:?}"
    );
    assert!(
        !storage.has_processed_transport_id(&garbage_id).unwrap(),
        "a wrapper that never peeled must not enter the durable processed-id table"
    );
    assert!(
        !storage.has_ingress_dedup_marker(&garbage_id).unwrap(),
        "attacker-controlled group wrappers must not churn the bounded exceptional marker pool"
    );

    let msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"after the garbage"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        _ => unreachable!(),
    };
    let after = bob.ingest(msg).await.unwrap();
    assert!(matches!(after, IngestOutcome::Processed));
    let events = bob.drain_events();
    assert!(
        events.iter().any(
            |event| matches!(event, GroupEvent::MessageReceived { payload, .. } if app_content(payload) == b"after the garbage")
        ),
        "expected the message behind the garbage to still deliver, got {events:?}"
    );
}

async fn assert_typed_terminal_transport_rejection(
    rejection: BoundaryRejection,
    expected_outcome: IngestOutcome,
) {
    let mut alice = build_client(b"alice-terminal-rejection");
    let mut bob = build_client_with_peeler(
        b"bob-terminal-rejection",
        Box::new(BoundaryRejectionPeeler {
            rejection,
            path: BoundaryRejectionPath::Direct,
        }),
    );
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: String::new(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, bob_welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        other => panic!("expected group create, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();

    let rejected = TransportMessage {
        id: hash_id(b"terminal transport rejection"),
        payload: BOUNDARY_REJECTION_PAYLOAD.to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    let outcome = bob
        .ingest(rejected.clone())
        .await
        .expect("boundary rejection is terminal input, not a drain failure");
    assert_eq!(outcome, expected_outcome);

    let duplicate = bob
        .ingest(rejected)
        .await
        .expect("redelivery short-circuits after terminal rejection");
    assert!(matches!(
        duplicate,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    ));
}

async fn assert_snapshot_fallback_terminal_transport_rejection(
    rejection: BoundaryRejection,
    initial_failure: InitialPeelFailure,
    expected_outcome: IngestOutcome,
) {
    let mut alice = build_client(b"alice-snapshot-boundary-rejection");
    let live_epoch = 2u64;
    let mut bob = build_client_with_peeler(
        b"bob-snapshot-boundary-rejection",
        Box::new(BoundaryRejectionPeeler {
            rejection,
            path: BoundaryRejectionPath::SnapshotFallback {
                live_epoch,
                initial_failure,
            },
        }),
    );
    let mut carol = build_client(b"carol-snapshot-boundary-rejection");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: String::new(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, bob_welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        other => panic!("expected group create, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let invite = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).await.unwrap();
            TransportMessage {
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: group_id.as_slice().to_vec(),
                },
                ..msg
            }
        }
        other => panic!("expected invite commit, got {other:?}"),
    };
    bob.buffer_openmls_convergence_message_at(&group_id, invite, 1_000)
        .expect("invite commit buffered");
    bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("invite commit applies and retains the pre-commit anchor");
    assert_eq!(bob.epoch(&group_id).unwrap(), EpochId(live_epoch));

    let rejected = TransportMessage {
        id: hash_id(b"snapshot fallback terminal transport rejection"),
        payload: BOUNDARY_REJECTION_PAYLOAD.to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    let outcome = bob
        .ingest(rejected.clone())
        .await
        .expect("snapshot-fallback boundary rejection is terminal, not a drain failure");
    assert_eq!(outcome, expected_outcome);

    let duplicate = bob
        .ingest(rejected)
        .await
        .expect("redelivery short-circuits after snapshot-fallback rejection");
    assert_eq!(
        duplicate,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    );
}

#[tokio::test]
async fn invalid_transport_signature_is_typed_terminal_input() {
    assert_typed_terminal_transport_rejection(
        BoundaryRejection::InvalidSignature,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidSignature,
        },
    )
    .await;
}

#[tokio::test]
async fn wrong_transport_recipient_is_typed_terminal_input() {
    assert_typed_terminal_transport_rejection(
        BoundaryRejection::WrongRecipient,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::WrongRecipient,
        },
    )
    .await;
}

#[tokio::test]
async fn wrong_transport_welcome_recipient_is_typed_terminal_input() {
    let mut engine = build_client(b"welcome-wrong-recipient");
    let rejected = TransportMessage {
        id: hash_id(b"wrong transport welcome recipient"),
        payload: BOUNDARY_REJECTION_PAYLOAD.to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: MemberId::new(pad32(b"another-client")),
        },
    };

    let outcome = engine
        .ingest(rejected.clone())
        .await
        .expect("wrong-recipient welcome is terminal input, not a drain failure");
    assert_eq!(
        outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::WrongRecipient
        }
    );

    let duplicate = engine
        .ingest(rejected)
        .await
        .expect("redelivery short-circuits after wrong-recipient welcome");
    assert_eq!(
        duplicate,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    );
}

#[tokio::test]
async fn welcome_ingest_stops_before_unsealing() {
    let mut alice = build_client(b"sealed-inbox-alice");
    let mut bob = build_client(b"sealed-inbox-bob");
    let key_package = bob.fresh_key_package().await.unwrap();
    let (_, created) = alice
        .create_group(CreateGroupRequest {
            name: "sealed inbox".into(),
            description: String::new(),
            members: vec![key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("expected legacy group creation")
    };
    let message = seal_and_bind(&mut alice, &welcomes).remove(0);
    alice.confirm_published(pending).await.unwrap();

    for _ in 0..2 {
        assert_eq!(
            bob.ingest(message.clone()).await.unwrap(),
            IngestOutcome::InboxSealed
        );
    }
    let mut other = welcomes.into_iter().next().unwrap();
    other.recipient = alice.self_id();
    assert_eq!(
        bob.ingest(raw_seal(&other)).await.unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::WrongRecipient,
        }
    );
    let unsealed = raw_unseal(&message);
    assert_eq!(
        bob.ingest_unsealed(message, Ok(unsealed)).await.unwrap(),
        IngestOutcome::Processed
    );
}

#[tokio::test]
async fn unseal_errors_keep_peel_dispositions() {
    use InputRejectionCategory::{InvalidEncoding, InvalidSignature, WrongRecipient};

    let mut engine = build_client(b"failed-inbox-unseal");
    let cases = [
        (PeelerError::WrongRecipient, Some(WrongRecipient)),
        (PeelerError::InvalidSignature, Some(InvalidSignature)),
        (
            PeelerError::Malformed("invalid inbox bytes".into()),
            Some(InvalidEncoding),
        ),
        (PeelerError::DecryptFailed, Some(InvalidEncoding)),
        (
            PeelerError::StaleEpoch {
                message_epoch: EpochId(1),
                context_epoch: EpochId(2),
            },
            None,
        ),
        (
            PeelerError::MissingContext {
                label: "signer".into(),
            },
            None,
        ),
        (PeelerError::WrapFailed("wrap failure".into()), None),
        (PeelerError::Backend("inbox backend".into()), None),
    ];
    for (index, (error, rejection)) in cases.into_iter().enumerate() {
        let message = raw_seal(&OutboundWelcome {
            local_id: MessageId::new(index.to_be_bytes().to_vec()),
            recipient: engine.self_id(),
            payload: EncryptedPayload {
                ciphertext: vec![],
                aad: vec![],
            },
            metadata: None,
        });
        let expected_error = format!("{error:?}");
        let replay = matches!(error, PeelerError::WrongRecipient).then(|| message.clone());
        let outcome = engine.ingest_unsealed(message, Err(error)).await;
        if let Some(category) = rejection {
            assert_eq!(
                outcome.unwrap(),
                IngestOutcome::Ignored { category },
                "{expected_error}"
            );
        } else {
            let Err(EngineError::Peeler(actual)) = outcome else {
                panic!("expected {expected_error}, got {outcome:?}");
            };
            assert_eq!(format!("{actual:?}"), expected_error);
        }
        if let Some(message) = replay {
            assert_eq!(
                engine.ingest(message).await.unwrap(),
                IngestOutcome::Ignored {
                    category: InputRejectionCategory::Duplicate,
                }
            );
        }
    }
}

#[tokio::test]
async fn invalid_transport_signature_after_decrypt_failed_fallback_is_terminal() {
    assert_snapshot_fallback_terminal_transport_rejection(
        BoundaryRejection::InvalidSignature,
        InitialPeelFailure::DecryptFailed,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidSignature,
        },
    )
    .await;
}

#[tokio::test]
async fn wrong_transport_recipient_after_stale_epoch_fallback_is_terminal() {
    assert_snapshot_fallback_terminal_transport_rejection(
        BoundaryRejection::WrongRecipient,
        InitialPeelFailure::StaleEpoch,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::WrongRecipient,
        },
    )
    .await;
}

#[tokio::test]
async fn post_peel_invalid_mls_inputs_are_terminal_and_restart_deduplicated() {
    let mut alice = build_client(b"alice-post-peel");
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob = build_client_with_storage(storage.clone(), b"bob-post-peel");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: String::new(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, bob_welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        other => panic!("expected group create, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();

    // The pass-through test peeler represents a valid authenticated wrapper;
    // only the carried MLS bytes are malformed. This must be a per-message
    // terminal disposition, not an engine error that aborts the relay drain.
    let garbage = TransportMessage {
        id: hash_id(b"authenticated wrapper with malformed MLS bytes"),
        payload: b"not an MLS message".to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    let garbage_transport_id = garbage.id.clone();
    let garbage_content_id = content_id(&garbage);
    let outcome = bob
        .ingest(garbage)
        .await
        .expect("malformed post-peel MLS bytes must not abort ingest");
    assert!(matches!(
        outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding
        }
    ));
    assert_eq!(
        storage.get_message(&garbage_content_id).unwrap().state,
        MessageState::Failed,
        "the content-derived poison row must be durable and terminal"
    );
    assert!(
        storage
            .has_processed_transport_id(&garbage_transport_id)
            .unwrap(),
        "a successfully peeled wrapper must be associated with its durable content row"
    );

    // A syntactically valid MLS object with a non-message body follows a
    // separate terminal branch. Its exact wrapper needs the same durable alias
    // because replay cannot rely on historical peel context after restart.
    let key_package = bob.fresh_key_package().await.unwrap();
    let unsupported = TransportMessage {
        id: hash_id(b"authenticated wrapper with unsupported MLS body"),
        payload: key_package.bytes,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    let unsupported_transport_id = unsupported.id.clone();
    let unsupported_content_id = content_id(&unsupported);
    let unsupported_outcome = bob
        .ingest(unsupported.clone())
        .await
        .expect("unsupported post-peel MLS body must not abort ingest");
    assert!(matches!(
        unsupported_outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding
        }
    ));
    assert_eq!(
        storage.get_message(&unsupported_content_id).unwrap().state,
        MessageState::Failed
    );
    assert!(
        storage
            .has_processed_transport_id(&unsupported_transport_id)
            .unwrap(),
        "a successfully peeled unsupported body must retain its exact wrapper id"
    );

    let msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"after post-peel garbage"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        other => panic!("expected app message, got {other:?}"),
    };
    assert!(matches!(
        bob.ingest(msg).await.unwrap(),
        IngestOutcome::Processed
    ));
    assert!(bob.drain_events().iter().any(
        |event| matches!(event, GroupEvent::MessageReceived { payload, .. } if app_content(payload) == b"after post-peel garbage")
    ));

    drop(bob);
    let mut reopened = build_client_with_storage(storage, b"bob-post-peel");
    assert_eq!(
        reopened
            .ingest(unsupported)
            .await
            .expect("unsupported wrapper replay must short-circuit after restart"),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    );
}

#[tokio::test]
async fn malformed_message_buffered_during_pending_publish_lands_terminal_after_rollback() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_client_with_storage_and_peeler(
        storage.clone(),
        b"alice-pending",
        Box::new(MalformedShortPayloadPeeler),
    );
    let mut bob = build_client(b"bob-pending");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "original".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let pending = match result {
        SendResult::GroupCreated { pending, .. } => pending,
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();

    // Stage a commit so the group sits in PendingPublish — the window where
    // inbound input is persisted `Retryable` for replay BEFORE the peeler
    // ever classifies it.
    let staged = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("doomed".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => unreachable!(),
    };

    let garbage = TransportMessage {
        id: hash_id(b"malformed garbage during pending publish"),
        payload: b"too short".to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    let buffered = alice.ingest(garbage.clone()).await.unwrap();
    assert!(
        matches!(buffered, IngestOutcome::Buffered { .. }),
        "pre-peel buffering during PendingPublish is the tested entry \
         condition, got {buffered:?}"
    );
    let mut expected_row = storage.get_message(&garbage.id).unwrap();
    assert_eq!(expected_row.state, MessageState::Retryable);
    assert_eq!(
        cgka_traits::message::StoredMessagePayload::decode(&expected_row.payload)
            .unwrap()
            .as_raw_transport(),
        Some(&garbage)
    );

    // Rollback returns the group to Stable and replays the buffered backlog;
    // the garbage now peels `Malformed` for the first time. The terminal
    // contract: once classification has run, the attacker-keyed row must not
    // stay in a non-terminal state that re-enters replay forever.
    alice.publish_failed(staged).await.unwrap();
    expected_row.state = MessageState::Failed;
    assert_eq!(storage.get_message(&garbage.id).unwrap(), expected_row);
    let after_replay = alice.ingest(garbage).await.unwrap();
    assert_eq!(
        after_replay,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate,
        },
        "the retained malformed row must be terminal and suppress exact redelivery"
    );
}

#[tokio::test]
async fn malformed_via_snapshot_fallback_is_rejected_and_does_not_wedge_ingest() {
    // Simulates a trait-permitted non-Nostr peeler whose `Malformed` verdict is
    // context-dependent: the direct peel at the live epoch returns
    // `DecryptFailed`, driving ingest into the retained-snapshot fallback, where
    // the peel against the older snapshot context returns `Malformed`. The
    // production Nostr peeler cannot reach this branch (its malformed detection
    // is a pure function of the bytes, so the direct peel catches it first), but
    // the fallback seam must handle the verdict identically to the direct seam:
    // terminal stale, never an aborted drain (mdk#707).
    let mut alice = build_client(b"alice");
    // The group reaches epoch 2 below (create -> 1, invite -> 2), so the
    // retained epoch-1 anchor is the only past-peel snapshot older than live.
    let live_epoch = 2u64;
    let mut bob = build_client_with_peeler(
        b"bob",
        Box::new(SnapshotFallbackMalformedPeeler {
            malformed_below_epoch: live_epoch,
        }),
    );
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, bob_welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();

    // Alice invites Carol so a commit advances the group and Bob retains an
    // anchor snapshot at the pre-commit epoch — the snapshot the fallback rolls
    // back to and peels against below.
    let carol_kp = carol.fresh_key_package().await.unwrap();
    let invite = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).await.unwrap();
            TransportMessage {
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: group_id.as_slice().to_vec(),
                },
                ..msg
            }
        }
        _ => unreachable!(),
    };
    // Convergence settles a peer commit only after its quiescence window has
    // elapsed, so buffer at one instant and converge at a later one (mirroring
    // the retained-anchor convergence tests) to apply the commit and retain the
    // pre-commit epoch anchor.
    bob.buffer_openmls_convergence_message_at(&group_id, invite, 1_000)
        .expect("invite commit buffered");
    bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("invite commit applies and retains the pre-commit anchor");
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        EpochId(live_epoch),
        "Bob must advance to the live epoch so an older retained anchor exists"
    );

    // Garbage arrives: direct peel `DecryptFailed` -> snapshot fallback peels
    // `Malformed`. The terminal contract must hold on this seam too — classify
    // invalid encoding, do not abort the drain.
    let garbage = TransportMessage {
        id: hash_id(b"malformed via snapshot fallback"),
        payload: SNAPSHOT_FALLBACK_GARBAGE.to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    let outcome = bob
        .ingest(garbage)
        .await
        .expect("malformed snapshot-fallback peel must classify, not abort ingest");
    assert!(
        matches!(
            outcome,
            IngestOutcome::Ignored {
                category: InputRejectionCategory::InvalidEncoding
            }
        ),
        "expected invalid encoding for a malformed snapshot-fallback peel, got {outcome:?}"
    );

    // The drain is not wedged: a well-formed message queued behind the garbage
    // still processes.
    let msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"after the snapshot garbage"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        _ => unreachable!(),
    };
    let after = bob.ingest(msg).await.unwrap();
    assert!(matches!(after, IngestOutcome::Processed));
    let events = bob.drain_events();
    assert!(
        events.iter().any(
            |event| matches!(event, GroupEvent::MessageReceived { payload, .. } if app_content(payload) == b"after the snapshot garbage")
        ),
        "expected the message behind the garbage to still deliver, got {events:?}"
    );
}

#[tokio::test]
async fn ingest_own_created_message_returns_own_echo() {
    // Alice sends an app message, then ingests her own outbound message
    // (which might be echoed by the transport). The engine should classify
    // this as OwnEcho via the sent_message_ids set.
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "x".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let pending = match &create {
        SendResult::GroupCreated { pending, .. } => *pending,
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();

    let app_msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"hi"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => msg,
        _ => unreachable!(),
    };

    // Re-route so the envelope resolves to alice's group.
    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..app_msg
    };
    let outcome = alice.ingest(routed).await.unwrap();
    assert!(matches!(
        outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::OwnEcho
        }
    ));
    let _ = (bob, create);
}

/// A database created before durable sent-content markers existed can still
/// contain an outbound MLS message that OpenMLS itself recognizes as ours.
/// If that echo was buffered before peeling, the library-level `OwnPrivateMessage`
/// fallback must retire the raw retry row instead of leaving it replayable.
#[tokio::test]
async fn buffered_legacy_own_echo_retires_raw_retry_row() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_client_with_storage(storage.clone(), b"alice-legacy-own-echo");
    let mut bob = build_client(b"bob-legacy-own-echo");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "legacy own echo".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcomes) = match create {
        SendResult::GroupCreated { pending, welcomes } => (pending, welcomes),
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcome).await.unwrap();

    // Roll the local store back across the send to model a legacy database
    // that has the MLS group state but no durable sent-content marker.
    const SNAPSHOT: &str = "before-legacy-own-echo";
    storage.create_group_snapshot(&group_id, SNAPSHOT).unwrap();
    let own_message = match alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"legacy own echo"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => msg,
        other => panic!("expected ApplicationMessage, got {other:?}"),
    };
    let own_content_id = content_id(&own_message);
    assert_eq!(
        storage.get_message(&own_content_id).unwrap().state,
        MessageState::Sent,
        "the modern send path must first create the marker removed below"
    );
    storage
        .rollback_group_to_snapshot(&group_id, SNAPSHOT)
        .unwrap();
    storage.release_group_snapshot(&group_id, SNAPSHOT).unwrap();
    assert!(
        matches!(
            storage.get_message(&own_content_id),
            Err(StorageError::NotFound)
        ),
        "the simulated legacy store must not retain the sent-content marker"
    );

    // Rebuild to clear the hot-process sent-id cache as a real restart would.
    drop(alice);
    let mut alice = build_client_with_storage(storage.clone(), b"alice-legacy-own-echo");
    alice.hydrate_all_stored_groups().unwrap();

    // Buffer the echo before peeling while a local commit awaits publication.
    let staged = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("pending".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    let raw_id = MessageId::new(b"legacy-own-echo-wrapper".to_vec());
    let echoed = TransportMessage {
        id: raw_id.clone(),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..own_message
    };
    assert!(
        matches!(
            alice.ingest(echoed).await.unwrap(),
            IngestOutcome::Buffered { .. }
        ),
        "the own echo must enter through the raw retry lifecycle"
    );
    assert_eq!(
        storage.get_message(&raw_id).unwrap().state,
        MessageState::Retryable
    );

    alice.publish_failed(staged).await.unwrap();

    assert_eq!(
        storage.get_message(&own_content_id).unwrap().state,
        MessageState::Processed,
        "OpenMLS must classify and terminalize the legacy own content"
    );
    assert_eq!(
        storage.get_message(&raw_id).unwrap().state,
        MessageState::Failed,
        "the raw retry row must be retired by the OwnEcho fallback"
    );
    assert!(
        alice
            .drain_events()
            .into_iter()
            .all(|event| !matches!(event, GroupEvent::MessageReceived { .. })),
        "an own echo must not surface as an inbound application message"
    );
}

#[tokio::test]
async fn rewrapped_own_openmls_message_after_restart_returns_own_echo() {
    // Alice's hot-process sent-message cache is gone after restart. A re-wrapped
    // echo with a fresh transport id must still hit a durable content-derived
    // Sent marker and classify as OwnEcho instead of being processed again.
    let dir = tempfile::tempdir().unwrap();
    let alice_path = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::raw([0x71; 32]);

    let group_id;
    let app_msg;
    {
        let alice_store = SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap();
        let mut alice = build_client_with_storage(alice_store, b"alice-own-restart");
        let mut bob = build_client(b"bob-own-restart");
        let bob_kp = bob.fresh_key_package().await.unwrap();

        let (gid, create) = alice
            .create_group(CreateGroupRequest {
                name: "x".into(),
                description: "".into(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        group_id = gid.clone();
        let pending = match create {
            SendResult::GroupCreated { pending, .. } => pending,
            _ => unreachable!(),
        };
        alice.confirm_published(pending).await.unwrap();

        app_msg = match alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: app_payload_for(&alice, b"durable own echo"),
                expected_epoch: None,
                only_to_members: None,
            })
            .await
            .unwrap()
        {
            SendResult::ApplicationMessage { msg, .. } => msg,
            _ => unreachable!(),
        };
    }

    let sent_content_id = content_id(&app_msg);
    let reopened_store = SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap();
    let marker = reopened_store
        .get_message(&sent_content_id)
        .expect("outbound OpenMLS send must persist a content-derived Sent marker");
    assert_eq!(marker.state, MessageState::Sent);

    let mut alice = build_client_with_storage(reopened_store.clone(), b"alice-own-restart");
    alice.hydrate_all_stored_groups().unwrap();
    let rewrapped = TransportMessage {
        id: MessageId::new(b"fresh-own-echo-transport-id".to_vec()),
        timestamp: Timestamp(app_msg.timestamp.0 + 1),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..app_msg
    };

    let outcome = alice.ingest(rewrapped.clone()).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Ignored {
                category: InputRejectionCategory::OwnEcho
            }
        ),
        "re-wrapped own OpenMLS echo after restart must be OwnEcho, got {outcome:?}"
    );
    assert!(
        reopened_store
            .has_processed_transport_id(&rewrapped.id)
            .unwrap(),
        "a new wrapper whose content is already durable must retain its own alias"
    );
    drop(alice);
    drop(reopened_store);

    let twice_reopened = SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap();
    assert!(
        twice_reopened
            .has_processed_transport_id(&rewrapped.id)
            .unwrap(),
        "the new wrapper alias must survive a physical encrypted reopen"
    );
    assert_eq!(
        twice_reopened.get_message(&sent_content_id).unwrap(),
        marker
    );
    let mut alice = build_client_with_storage(twice_reopened, b"alice-own-restart");
    alice.hydrate_all_stored_groups().unwrap();
    assert!(matches!(
        alice.ingest(rewrapped).await.unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    ));
    assert!(
        alice
            .drain_events()
            .iter()
            .all(|event| !matches!(event, GroupEvent::MessageReceived { .. }))
    );
}

#[tokio::test]
async fn welcome_before_commit_yields_already_at_epoch() {
    // Post create_group-simplification (we no longer emit a commit for the
    // initial group, only welcomes — see group_lifecycle.rs), this scenario
    // plays out on INVITE commits instead: if a new member joins via
    // welcome at epoch N, and then ingests the invite commit that was for
    // epoch N-1 → N, MLS rejects WrongEpoch; we classify AlreadyAtEpoch.
    //
    // Reproduction:
    //   alice creates group with bob → bob joins welcome (epoch 1)
    //   alice invites carol → produces an invite commit (epoch 1→2)
    //   carol joins via welcome (epoch 2)
    //   carol ingests the invite commit → her MLS is at epoch 2, commit
    //   targets epoch 1 → WrongEpoch → AlreadyAtEpoch.
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "x".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (create_pending, bob_welcome) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(create_pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let invite = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (invite_commit, carol_welcome, invite_pending) = match invite {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => (msg, seal_and_bind(&mut alice, &welcomes).remove(0), pending),
        _ => unreachable!(),
    };
    alice.confirm_published(invite_pending).await.unwrap();

    // Carol joins via welcome (epoch 2).
    join_raw(&mut carol, carol_welcome).await.unwrap();

    // Carol ingests the invite commit (epoch 1 → 2) — her MLS is already
    // at epoch 2, so process_message returns WrongEpoch, which we classify
    // as AlreadyAtEpoch.
    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..invite_commit
    };
    let outcome = carol.ingest(routed).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Stale {
                reason: StaleReason::AlreadyAtEpoch { .. }
            }
        ),
        "got: {outcome:?}"
    );
}

// ── Happy path: send+ingest AppMessage ──────────────────────────────────────

#[tokio::test]
async fn send_app_message_round_trips_to_another_client() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let pending = match &result {
        SendResult::GroupCreated { pending, .. } => *pending,
        _ => unreachable!(),
    };
    let welcome = match result {
        SendResult::GroupCreated { welcomes, .. } => seal_and_bind(&mut alice, &welcomes).remove(0),
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcome).await.unwrap();
    bob.drain_events();

    // Alice sends an app message.
    let send_res = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"hello bob"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();

    let msg = match send_res {
        SendResult::ApplicationMessage { msg, .. } => msg,
        _ => panic!("expected ApplicationMessage"),
    };

    // Re-route the transport_group_id so bob resolves it.
    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    };

    let outcome = bob.ingest(routed).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Processed));

    let events = bob.drain_events();
    let got_it = events.iter().any(|e| {
        matches!(
            e,
            GroupEvent::MessageReceived { sender, payload, .. }
                if sender == &alice.self_id() && app_content(payload) == b"hello bob"
        )
    });
    assert!(got_it, "expected MessageReceived; got {events:?}");
}

#[tokio::test]
async fn pending_application_delivery_replays_after_restart_until_acknowledged() {
    let mut alice = build_client(b"alice-outbox");
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob = build_client_with_storage(bob_storage.clone(), b"bob-outbox");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();
    let welcome_id = welcome.id.clone();
    join_raw(&mut bob, welcome).await.unwrap();
    bob.drain_events();
    bob_storage
        .delete_pending_application_events(&[welcome_id])
        .unwrap();

    let msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"survive the projection crash"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        _ => unreachable!(),
    };

    assert!(matches!(
        bob.ingest(msg).await.unwrap(),
        IngestOutcome::Processed
    ));
    let pending_events = bob_storage.list_pending_application_events().unwrap();
    assert_eq!(pending_events.len(), 1);
    let pending_message_id = match &pending_events[0] {
        GroupEvent::MessageReceived { message_id, .. } => message_id.clone(),
        event => panic!("unexpected pending event: {event:?}"),
    };

    // Simulate process death after the protocol transition committed but before
    // the app drained/projected the event.
    drop(bob);
    let mut reopened = build_client_with_storage(bob_storage.clone(), b"bob-outbox");
    let recovered = reopened.drain_events();
    assert!(recovered.iter().any(
        |event| matches!(event, GroupEvent::MessageReceived { payload, .. }
            if app_content(payload) == b"survive the projection crash")
    ));

    bob_storage
        .delete_pending_application_events(&[pending_message_id])
        .unwrap();
    drop(reopened);
    let mut acknowledged = build_client_with_storage(bob_storage, b"bob-outbox");
    assert!(
        acknowledged
            .drain_events()
            .iter()
            .all(|event| !matches!(event, GroupEvent::MessageReceived { .. })),
        "acknowledged application events must not replay again",
    );
}

#[tokio::test]
async fn pending_group_join_replays_after_restart_until_acknowledged() {
    let mut alice = build_client(b"alice-join-outbox");
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob = build_client_with_storage(bob_storage.clone(), b"bob-join-outbox");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (_, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();
    let welcome_id = welcome.id.clone();
    join_raw(&mut bob, welcome).await.unwrap();
    assert!(bob.drain_events().iter().any(
        |event| matches!(event, GroupEvent::GroupJoined { via_welcome, .. }
                if via_welcome == &welcome_id)
    ));

    drop(bob);
    let mut reopened = build_client_with_storage(bob_storage.clone(), b"bob-join-outbox");
    assert!(reopened.drain_events().iter().any(
        |event| matches!(event, GroupEvent::GroupJoined { via_welcome, .. }
                if via_welcome == &welcome_id)
    ));

    bob_storage
        .delete_pending_application_events(&[welcome_id])
        .unwrap();
    drop(reopened);
    let mut acknowledged = build_client_with_storage(bob_storage, b"bob-join-outbox");
    assert!(
        acknowledged
            .drain_events()
            .iter()
            .all(|event| !matches!(event, GroupEvent::GroupJoined { .. })),
        "acknowledged group joins must not replay again",
    );
}

#[tokio::test]
async fn inbound_group_message_during_pending_publish_replays_after_rollback() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (create_pending, bob_welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(create_pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();
    alice.drain_events();
    bob.drain_events();

    let bob_msg = match bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&bob, b"arrived while alice was pending"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        _ => unreachable!(),
    };

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let invite_pending = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => unreachable!(),
    };

    let outcome = alice.ingest(bob_msg).await.unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "expected buffering while PendingPublish, got {outcome:?}"
    );
    assert!(
        alice
            .drain_events()
            .into_iter()
            .all(|e| !matches!(e, GroupEvent::MessageReceived { .. })),
        "buffered message must not emit before rollback"
    );

    alice.publish_failed(invite_pending).await.unwrap();
    let events = alice.drain_events();
    let replayed = events.iter().any(
        |e| matches!(e, GroupEvent::MessageReceived { payload, .. } if app_content(payload) == b"arrived while alice was pending"),
    );
    assert!(
        replayed,
        "expected buffered message after rollback; got {events:?}"
    );
}

/// A peer message that arrives during our own `PendingPublish` window is
/// buffered `Retryable` (persisted before any peel). Once the publish cycle
/// resolves and replay applies it, the raw transport wrapper MUST reach a
/// terminal state: the content-derived row now carries the real verdict, so
/// leaving the raw row `Retryable` only makes replay re-peel it wastefully on
/// every subsequent publish cycle.
#[tokio::test]
async fn buffered_retryable_peer_message_is_retired_terminal_after_replay() {
    let peels = Arc::new(Mutex::new(0usize));
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let alice_storage = storage.clone();
    let mut alice = build_client_with_storage_and_peeler(
        storage,
        b"alice-buffered-retire",
        Box::new(CountingPeeler {
            peels: peels.clone(),
        }),
    );
    let mut bob = build_client(b"bob-buffered-retire");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (create_pending, bob_welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(create_pending).await.unwrap();
    join_raw(&mut bob, bob_welcome).await.unwrap();
    alice.drain_events();
    bob.drain_events();

    let bob_msg = match bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&bob, b"arrived while alice was pending"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        _ => unreachable!(),
    };
    let raw_id = bob_msg.id.clone();

    // ── Cycle 1: buffer during PendingPublish, then replay on rollback. ──
    let staged = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("pending".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => unreachable!(),
    };

    let buffered = alice.ingest(bob_msg).await.unwrap();
    assert!(
        matches!(buffered, IngestOutcome::Buffered { .. }),
        "peer message during PendingPublish must buffer, got {buffered:?}"
    );
    assert_eq!(
        *peels.lock().unwrap(),
        0,
        "buffering is pre-peel: the PendingPublish window must not peel the row"
    );
    assert_eq!(
        alice_storage.get_message(&raw_id).unwrap().state,
        MessageState::Retryable,
        "the buffered raw transport row is persisted Retryable pending replay"
    );

    alice.publish_failed(staged).await.unwrap();
    assert!(
        alice.drain_events().iter().any(
            |e| matches!(e, GroupEvent::MessageReceived { payload, .. } if app_content(payload) == b"arrived while alice was pending"),
        ),
        "the buffered message must be delivered once replay runs"
    );
    assert_eq!(
        *peels.lock().unwrap(),
        1,
        "replay peels the buffered row exactly once"
    );
    assert_eq!(
        alice_storage.get_message(&raw_id).unwrap().state,
        MessageState::Processed,
        "after replay applies it, the raw transport wrapper must be terminal \
         (Processed) — not left Retryable to be re-peeled forever"
    );

    // ── Cycle 2: a second publish cycle must not re-peel the retired row. ──
    let staged_again = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("pending-again".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => unreachable!(),
    };
    alice.publish_failed(staged_again).await.unwrap();
    assert_eq!(
        *peels.lock().unwrap(),
        1,
        "a retired raw row is excluded from replay — no wasted re-peel on the \
         next publish cycle"
    );
    assert_eq!(
        alice_storage.get_message(&raw_id).unwrap().state,
        MessageState::Processed,
        "the retired raw row stays terminal across publish cycles"
    );
}

// ── Content-derived dedup id (#238) ──────────────────────────────────────────

/// Drive Alice + Bob into a shared group and return both engines plus the
/// group id, ready for app-message ingest assertions.
async fn alice_bob_in_group() -> (
    Engine<SqliteAccountStorage>,
    Engine<SqliteAccountStorage>,
    cgka_traits::types::GroupId,
) {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match result {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcome).await.unwrap();
    bob.drain_events();
    (alice, bob, group_id)
}

/// The same MLS message re-wrapped in a fresh transport envelope (a different
/// transport id, which any group member can produce by re-sealing the same
/// bytes under a new ephemeral key + nonce) MUST collapse to a single applied
/// outcome: the canonical dedup id is derived from the recovered MLS bytes, not
/// the outer transport event id (foundation/wire-envelopes.md,
/// protocol-core/inbound-processing.md "Message identity").
#[tokio::test]
async fn rewrapped_mls_message_with_new_transport_id_is_a_duplicate() {
    let (mut alice, mut bob, group_id) = alice_bob_in_group().await;

    let msg = match alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"only once"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => msg,
        _ => unreachable!(),
    };

    // First delivery: re-route so bob resolves the group. Applied once.
    let first = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg.clone()
    };
    assert!(matches!(
        bob.ingest(first).await.unwrap(),
        IngestOutcome::Processed
    ));
    let delivered = bob
        .drain_events()
        .iter()
        .filter(|e| {
            matches!(
                e,
                GroupEvent::MessageReceived { payload, .. } if app_content(payload) == b"only once"
            )
        })
        .count();
    assert_eq!(delivered, 1, "first delivery must be applied exactly once");

    // Second delivery: identical MLS payload, but a brand-new transport id and
    // a fresh nonce — exactly what a re-wrap into a new kind-445 envelope looks
    // like. The transport-id pre-filter cannot catch this; the content-derived
    // dedup id must.
    let rewrapped = TransportMessage {
        id: MessageId::new(b"a-completely-different-transport-event-id".to_vec()),
        timestamp: Timestamp(msg.timestamp.0 + 999),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    };
    assert!(
        matches!(
            bob.ingest(rewrapped).await.unwrap(),
            IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate
            }
        ),
        "re-wrapped duplicate MLS message must be classified AlreadySeen"
    );
    let after = bob.drain_events();
    assert!(
        after.iter().all(
            |e| !matches!(e, GroupEvent::MessageReceived { payload, .. } if app_content(payload) == b"only once")
        ),
        "re-wrapped duplicate must not be delivered a second time; got {after:?}"
    );
}

/// Two genuinely different MLS messages (different inner bytes) MUST NOT be
/// collapsed by content-derived dedup — only byte-identical re-wraps are
/// duplicates.
#[tokio::test]
async fn distinct_mls_messages_are_not_collapsed_by_content_dedup() {
    let (mut alice, mut bob, group_id) = alice_bob_in_group().await;

    for body in [b"first distinct".as_slice(), b"second distinct".as_slice()] {
        let msg = match alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: app_payload_for(&alice, body),
                expected_epoch: None,
                only_to_members: None,
            })
            .await
            .unwrap()
        {
            SendResult::ApplicationMessage { msg, .. } => msg,
            _ => unreachable!(),
        };
        let routed = TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        };
        assert!(
            matches!(bob.ingest(routed).await.unwrap(), IngestOutcome::Processed),
            "distinct message {body:?} must be applied, not deduped",
        );
    }

    let delivered: Vec<Vec<u8>> = bob
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            GroupEvent::MessageReceived { payload, .. } => Some(app_content(&payload)),
            _ => None,
        })
        .collect();
    assert!(
        delivered.iter().any(|p| p == b"first distinct")
            && delivered.iter().any(|p| p == b"second distinct"),
        "both distinct messages must be delivered; got {delivered:?}"
    );
}

/// Draining an oversized backlog (> RETAINED_EVENT_CAPACITY) hands the buffer
/// off to the caller while preserving ordered, once-only delivery and leaving
/// the engine able to ingest and drain subsequent messages.
#[tokio::test]
async fn oversized_drain_preserves_order_and_continues_delivering() {
    let (mut alice, mut bob, group_id) = alice_bob_in_group().await;
    const BACKLOG: usize = 256;

    for i in 0..=BACKLOG {
        let body = format!("m{i}");
        let SendResult::ApplicationMessage { msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: app_payload_for(&alice, body.as_bytes()),
                expected_epoch: None,
                only_to_members: None,
            })
            .await
            .unwrap()
        else {
            unreachable!();
        };
        let routed = TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        };
        assert!(matches!(
            bob.ingest(routed).await.unwrap(),
            IngestOutcome::Processed
        ));
        if i == BACKLOG - 1 {
            let drained: Vec<Vec<u8>> = bob
                .drain_events()
                .into_iter()
                .filter_map(|e| match e {
                    GroupEvent::MessageReceived { payload, .. } => Some(app_content(&payload)),
                    _ => None,
                })
                .collect();
            let expected: Vec<Vec<u8>> =
                (0..BACKLOG).map(|n| format!("m{n}").into_bytes()).collect();
            assert_eq!(drained, expected);
            assert!(bob.drain_events().is_empty());
        }
    }

    let after: Vec<Vec<u8>> = bob
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            GroupEvent::MessageReceived { payload, .. } => Some(app_content(&payload)),
            _ => None,
        })
        .collect();
    assert_eq!(after, vec![format!("m{BACKLOG}").into_bytes()]);
    assert!(bob.drain_events().is_empty());
}

/// Deterministic OpenMLS `process_message` rejections on direct ingest (for
/// example, a corrupted `PrivateMessage` application ciphertext hitting AEAD
/// decryption failure) MUST be terminalized per-group (`MessageState::Failed`,
/// `IngestOutcome::Ignored { category: InvalidEncoding }`) instead of returning
/// `Err(EngineError::Backend("process_message: ..."))` (mdk#4011).
#[tokio::test]
async fn corrupted_openmls_application_ciphertext_is_terminalized_without_backend_error() {
    use openmls::framing::{ContentType, MlsMessageBodyIn, MlsMessageIn};
    use tls_codec::Deserialize;

    let (mut alice, mut bob, group_id) = alice_bob_in_group().await;

    let SendResult::ApplicationMessage { msg: valid_msg, .. } = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"tamper-me"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    else {
        unreachable!();
    };

    // Flip the last byte of the TLS-encoded MLS PrivateMessage so it stays a
    // structurally valid `PrivateMessage` with `ContentType::Application` at
    // epoch 1, but fails OpenMLS AEAD decryption (`UnableToDecrypt(AeadError)`).
    let mut corrupted_bytes = valid_msg.payload.clone();
    *corrupted_bytes
        .last_mut()
        .expect("MLS PrivateMessage has ciphertext bytes") ^= 0xFF;
    let parsed = MlsMessageIn::tls_deserialize_exact(&corrupted_bytes)
        .expect("tampered ciphertext stays valid TLS MlsMessageIn");
    match parsed.extract() {
        MlsMessageBodyIn::PrivateMessage(private) => {
            assert_eq!(private.content_type(), ContentType::Application);
        }
        other => panic!("expected PrivateMessage, got {other:?}"),
    }

    let corrupted_msg = TransportMessage {
        id: hash_id(&corrupted_bytes),
        payload: corrupted_bytes,
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..valid_msg.clone()
    };

    let outcome = bob
        .ingest(corrupted_msg.clone())
        .await
        .expect("deterministic AEAD failure must terminalize per-group, not return Backend error");
    assert_eq!(
        outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding,
        }
    );

    // Re-ingesting the same corrupted message must dedup cleanly as Duplicate.
    let reingest = bob
        .ingest(corrupted_msg)
        .await
        .expect("re-ingesting terminalized bad message must not error");
    assert_eq!(
        reingest,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate,
        }
    );

    // Subsequent valid application traffic in the same group still succeeds.
    let SendResult::ApplicationMessage { msg: followup, .. } = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"healthy-after-bad"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    else {
        unreachable!();
    };
    let routed_followup = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..followup
    };
    assert_eq!(
        bob.ingest(routed_followup).await.unwrap(),
        IngestOutcome::Processed
    );
    let delivered: Vec<Vec<u8>> = bob
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            GroupEvent::MessageReceived { payload, .. } => Some(app_content(&payload)),
            _ => None,
        })
        .collect();
    assert_eq!(delivered, vec![b"healthy-after-bad".to_vec()]);
}

/// An out-of-order application message beyond OpenMLS's sender-ratchet forward
/// distance (`SecretTreeError::TooDistantInTheFuture`) is recoverable once
/// earlier generations advance the ratchet head, so direct ingest MUST keep it
/// retryable instead of terminalizing it to `Failed` / `Ignored` (mdk#4011).
#[tokio::test]
async fn out_of_order_application_beyond_forward_distance_remains_retryable_and_eventually_delivers()
 {
    let (mut alice, mut bob, group_id) = alice_bob_in_group().await;
    // OpenMLS default `maximum_forward_distance` is 1000. Sending 1002
    // messages puts generation 1001 past the forward window from generation 0.
    let mut sent = Vec::with_capacity(1002);
    for idx in 0..1002usize {
        let SendResult::ApplicationMessage { msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: app_payload_for(&alice, format!("gen-{idx}").as_bytes()),
                expected_epoch: None,
                only_to_members: None,
            })
            .await
            .unwrap()
        else {
            unreachable!();
        };
        sent.push(TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        });
    }

    let far_future = sent[1001].clone();
    let err = bob
        .ingest(far_future.clone())
        .await
        .expect_err("TooDistantInTheFuture must stay retryable, not terminalize");
    assert!(
        format!("{err:?}").contains("TooDistantInTheFuture"),
        "expected TooDistantInTheFuture error, got {err:?}"
    );

    // Advance Bob's sender ratchet head so generation 1001 falls inside the
    // forward window, then replay buffered/retryable messages via convergence:
    // the retained Retryable row must now decrypt and deliver cleanly.
    assert_eq!(
        bob.ingest(sent[10].clone()).await.unwrap(),
        IngestOutcome::Processed
    );
    bob.advance_convergence(&group_id).await.unwrap();

    let delivered: Vec<Vec<u8>> = bob
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            GroupEvent::MessageReceived { payload, .. } => Some(app_content(&payload)),
            _ => None,
        })
        .collect();
    assert_eq!(delivered, vec![b"gen-10".to_vec(), b"gen-1001".to_vec()]);
}

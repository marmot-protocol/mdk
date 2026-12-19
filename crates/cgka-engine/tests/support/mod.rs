#![allow(
    dead_code,
    reason = "shared by multiple integration test targets that each use a subset of helpers"
)]

pub mod committed_roster;
pub mod disband;
pub mod epoch_sealed_peeler;
pub mod raw_inbox;

use cgka_engine::{EngineBuilder, feature_registry::FeatureRegistry};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CgkaEngine as _, CreateGroupRequest, KeyPackage, SendResult};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::maintenance::WallClock;
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::StorageProvider;
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MessageId};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

use cgka_engine::OsEntropy;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
};
use cgka_traits::app_components::{ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN};
use k256::schnorr::{SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};

/// Deterministic, spec-valid x-only secp256k1 identity derived from a label.
pub fn pad32(seed: &[u8]) -> Vec<u8> {
    signing_key(seed).verifying_key().to_bytes().to_vec()
}

pub fn builder<S: StorageProvider>(storage: S, seed: &[u8]) -> EngineBuilder<S> {
    let key = signing_key(seed);
    EngineBuilder::new(storage)
        .identity(key.verifying_key().to_bytes().to_vec())
        .account_identity_proof_signer(Arc::new(TestAccountIdentityProofSigner(key)))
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

/// Feature registry advertising MIP-03 SelfRemove so the auto-committer fires
/// on a peer's leave proposal.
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

#[track_caller]
pub fn evolution(result: SendResult) -> (TransportMessage, cgka_traits::PendingStateRef) {
    match result {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    }
}

#[track_caller]
pub fn confirm_and_join<A: StorageProvider + 'static, B: StorageProvider + 'static>(
    alice: &mut cgka_engine::Engine<A>,
    bob: &mut cgka_engine::Engine<B>,
    pending: cgka_traits::PendingStateRef,
    welcomes: &[cgka_traits::OutboundWelcome],
) {
    let welcomes = raw_inbox::seal_and_bind(alice, welcomes);
    alice.confirm_published(pending).unwrap();
    raw_inbox::join_raw(bob, welcomes.into_iter().next().unwrap()).unwrap();
}

pub fn routed(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
    TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    }
}

pub fn open_observer(path: &std::path::Path, key: &SqlCipherKey) -> rusqlite::Connection {
    let connection = rusqlite::Connection::open(path).unwrap();
    open_hardened_sqlcipher(&connection, key, SqlCipherHardening::live_cache()).unwrap();
    connection
}

pub fn sha256_id(bytes: &[u8]) -> MessageId {
    MessageId::new(Sha256::digest(bytes).to_vec())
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

pub fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

pub enum MockPeeler {
    Unrouted(&'static str, fn(&[u8]) -> MessageId),
    Routed(&'static str),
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
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        let (source, id, transport_group_id) = match self {
            Self::Unrouted(source, hash) => (source, hash(&payload.ciphertext), vec![]),
            Self::Routed(source) => (
                source,
                sha256_id(&payload.ciphertext),
                ctx.transport_group_id().unwrap_or_default().to_vec(),
            ),
        };
        Ok(TransportMessage {
            id,
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource((*source).into()),
            envelope: TransportEnvelope::GroupMessage { transport_group_id },
        })
    }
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

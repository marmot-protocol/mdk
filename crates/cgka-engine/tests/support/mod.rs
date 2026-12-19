#![allow(
    dead_code,
    reason = "shared by multiple integration test targets that each use a subset of helpers"
)]

pub mod committed_roster;
pub mod disband;
pub mod epoch_sealed_peeler;
pub mod raw_inbox;

use std::sync::Arc;

use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
};
use cgka_engine::{EngineBuilder, OsEntropy};
use cgka_traits::app_components::{ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::StorageProvider;
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::MessageId;
use k256::schnorr::{SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};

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

pub fn pad32(seed: &[u8]) -> Vec<u8> {
    signing_key(seed).verifying_key().to_bytes().to_vec()
}

pub fn signed_builder<S: StorageProvider>(storage: S, seed: &[u8]) -> EngineBuilder<S> {
    let key = signing_key(seed);
    EngineBuilder::new(storage)
        .identity(key.verifying_key().to_bytes().to_vec())
        .account_identity_proof_signer(Arc::new(TestAccountIdentityProofSigner(key)))
}

pub struct MockPeeler;

pub fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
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

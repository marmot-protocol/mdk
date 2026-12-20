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

//! Shared unit-test identity and pass-through transport fixtures for engine tests.

use crate::Engine;
use crate::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
};
use cgka_traits::engine::{CgkaEngine, OutboundWelcome, SealedWelcome};
use cgka_traits::error::PeelerError;
use cgka_traits::group::{Group, ProtocolProfile};
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{EpochId, GroupId, MessageId};
use k256::schnorr::{SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;

pub(crate) fn legacy_group(group_id: &GroupId, epoch: u64, name: &str) -> Group {
    Group {
        id: group_id.clone(),
        name: name.into(),
        description: String::new(),
        epoch: EpochId(epoch),
        members: Vec::new(),
        required_capabilities: Default::default(),
        protocol_profile: ProtocolProfile::Legacy,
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
    }
}

pub(crate) fn signing_key(seed: &[u8]) -> SigningKey {
    for counter in 0u64.. {
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-test-identity-v1");
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        if let Ok(key) = SigningKey::from_slice(&hasher.finalize()) {
            return key;
        }
    }
    unreachable!("a signing key is found within u64 counters")
}

pub(crate) struct SeedProofSigner(pub(crate) SigningKey);

impl AccountIdentityProofSigner for SeedProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        Ok(self
            .0
            .sign_prehash(&request.proof_event_id()?)
            .map_err(|e| e.to_string())?
            .to_bytes())
    }
}

pub(crate) struct SeedV3ProofSigner(pub(crate) SigningKey, pub(crate) MlDsa44ProofKeyPair);

impl AccountIdentityProofV3Signer for SeedV3ProofSigner {
    fn pq_public_key(&self) -> [u8; 1312] {
        self.1.public_key()
    }

    fn sign_classical_v3_proof(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        Ok(self
            .0
            .sign_prehash(&request.proof_event_id()?)
            .map_err(|e| e.to_string())?
            .to_bytes())
    }

    fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; 2420], String> {
        self.1.sign_deterministic(tbs)
    }
}

pub(crate) fn carried(
    source: &'static str,
    payload: &[u8],
    envelope: TransportEnvelope,
) -> TransportMessage {
    TransportMessage {
        id: MessageId::new(Sha256::digest(payload).to_vec()),
        payload: payload.to_vec(),
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource(source.into()),
        envelope,
    }
}

/// Carries every message verbatim.
pub(crate) struct PassthroughPeeler;

impl TransportPeeler for PassthroughPeeler {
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
        Ok(carried(
            "engine-unit-test",
            &payload.ciphertext,
            TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        ))
    }
}

pub(crate) fn seal_and_bind(
    engine: &mut Engine<SqliteAccountStorage>,
    welcomes: &[OutboundWelcome],
) -> Vec<TransportMessage> {
    let sealed: Vec<_> = welcomes
        .iter()
        .map(|welcome| SealedWelcome {
            local_id: welcome.local_id.clone(),
            rewrap_material: None,
            message: TransportMessage {
                id: MessageId::new(
                    Sha256::new()
                        .chain_update(welcome.local_id.as_slice())
                        .chain_update(welcome.recipient.as_slice())
                        .chain_update(&welcome.payload.ciphertext)
                        .finalize()
                        .to_vec(),
                ),
                payload: welcome.payload.ciphertext.clone(),
                timestamp: Timestamp(0),
                causal_deps: vec![],
                source: TransportSource("engine-unit-test".into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: welcome.recipient.clone(),
                },
            },
        })
        .collect();
    engine.bind_sealed_welcomes(&sealed, None).unwrap();
    sealed.into_iter().map(|welcome| welcome.message).collect()
}

pub(crate) fn join_raw(engine: &mut Engine<SqliteAccountStorage>, welcome: TransportMessage) {
    let unsealed = PeeledMessage {
        id: welcome.id.clone(),
        group_id: None,
        sender: None,
        content: PeeledContent::Welcome {
            created_at: None,
            bytes: welcome.payload.clone(),
            key_package_event_id: None,
            ratchet_tree_reference: None,
            key_package_ref: None,
            pq_welcome: None,
        },
        origin: welcome.clone(),
    };
    engine.join_welcome(welcome, unsealed).unwrap();
}

//! Marmot account identity proofs carried by profile-specific LeafNode data.
//!
//! The MLS BasicCredential identity names a Marmot account, but the MLS
//! signature key is a separate leaf key. The proof binds those two public keys
//! with a Nostr-account Schnorr signature so account-scoped policy, such as
//! admin authorization, can safely trust the credential identity.
//!
//! Deployed legacy leaves carry the event-shaped proof in custom extension
//! `0xf2f1`. Current leaves carry the spec-defined 104-byte component `0x8009`
//! (`kind 450`), the 3,836-byte hybrid post-quantum component `0x8011`
//! (`kind 490` + Pure FIPS 204 `ML-DSA-44`), or both in
//! `app_data_dictionary`. A leaf or group must classify as exactly one
//! profile; hybrid-profile or carrier-free inputs are rejected.
//!
//! TODO(mdk#755, layering): this module currently depends on the `nostr` crate
//! (EventBuilder construction, `Event::from_json`, `add_signature`), which
//! breaks the cgka-engine "no Nostr SDK types" invariant (see this crate's
//! AGENTS.md). The engine should keep a neutral contract — canonical event
//! bytes/JSON plus the 32-byte event id and the 64-byte Schnorr signature — and
//! the event construction plus signature verification should move to the
//! app/session signer adapter boundary (marmot-app / marmot-uniffi), which
//! already depend on nostr. This was left as follow-up because verification
//! runs deep in the engine ingest paths (staged-commit and KeyPackage
//! validation) and must recompute the canonical event id from the request
//! fields, so a sound move needs either a proof-message-computer callback
//! threaded through those paths or an in-engine NIP-01 canonicalization that
//! does not pull in the SDK — neither is a clean lift.

pub use cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_EVENT_KIND;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_V3_CONTENT, ACCOUNT_IDENTITY_PROOF_V3_DOMAIN,
    ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN, ACCOUNT_IDENTITY_PROOF_V3_ML_DSA_CONTEXT,
    AccountIdentityProofV3, AccountIdentityProofV3TBS, ML_DSA_44_PUBLIC_KEY_LEN,
    ML_DSA_44_SIGNATURE_LEN, MarmotAuthorizationProof, decode_account_identity_proof_v3,
    decode_components_list, encode_account_identity_proof_v3, encode_account_identity_proof_v3_tbs,
    pq_pubkey_hash,
};
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::maintenance::EntropySource;
use cgka_traits::types::MemberId;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature as MlDsaSignature, SigningKey,
    VerifyingKey,
};
use nostr::prelude::{
    Event, EventBuilder, FinalizeUnsignedEvent, Kind, PublicKey, Signature, Tag, Timestamp,
    UnsignedEvent,
};
use openmls::extensions::{Extension, ExtensionType, Extensions, UnknownExtension};
use openmls::group::{GroupContext as OpenMlsGroupContext, MlsGroup, StagedCommit};
use openmls::prelude::{BasicCredential, LeafNode, Proposal, QueuedProposal, SignatureScheme};
use openmls_traits::types::Ciphersuite;
use zeroize::Zeroizing;

/// Deployed legacy custom LeafNode proof extension.
pub const ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE: u16 = 0xF2F1;
pub const ACCOUNT_IDENTITY_PROOF_EVENT_KIND: u16 = 450;

const LEGACY_ACCOUNT_IDENTITY_PROOF_VERSION: u8 = 2;
const ACCOUNT_IDENTITY_PROOF_DOMAIN: &str = "marmot.account-identity-proof.v2";
const ACCOUNT_IDENTITY_PROOF_CONTENT: &str = "Authorize this MLS leaf key for my Marmot account";
const SCHNORR_SIGNATURE_LEN: usize = 64;
const CURRENT_PROOF_LEN: usize = 32 + 8 + SCHNORR_SIGNATURE_LEN;
const MAX_NIP01_TIMESTAMP: u64 = (1_u64 << 53) - 1;

/// Values a Marmot account key signs to bind an MLS leaf to that account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountIdentityProofRequest {
    pub account_identity: Vec<u8>,
    pub mls_signature_public_key: Vec<u8>,
    pub ciphersuite: u16,
    pub signature_scheme: u16,
    pub created_at: u64,
    pub protocol_profile: ProtocolProfile,
}

impl AccountIdentityProofRequest {
    /// Construct the deployed legacy extension request.
    pub fn new(
        account_identity: impl Into<Vec<u8>>,
        mls_signature_public_key: impl Into<Vec<u8>>,
        ciphersuite: Ciphersuite,
        signature_scheme: SignatureScheme,
    ) -> Self {
        Self {
            account_identity: account_identity.into(),
            mls_signature_public_key: mls_signature_public_key.into(),
            ciphersuite: u16::from(ciphersuite),
            signature_scheme: signature_scheme as u16,
            created_at: 0,
            protocol_profile: ProtocolProfile::Legacy,
        }
    }

    /// Construct the current component request.
    pub fn current(
        account_identity: impl Into<Vec<u8>>,
        mls_signature_public_key: impl Into<Vec<u8>>,
        ciphersuite: Ciphersuite,
        signature_scheme: SignatureScheme,
        created_at: u64,
    ) -> Self {
        Self {
            account_identity: account_identity.into(),
            mls_signature_public_key: mls_signature_public_key.into(),
            ciphersuite: u16::from(ciphersuite),
            signature_scheme: signature_scheme as u16,
            created_at,
            protocol_profile: ProtocolProfile::Current,
        }
    }

    pub fn proof_event(&self) -> Result<UnsignedEvent, String> {
        let public_key = PublicKey::from_slice(&self.account_identity)
            .map_err(|err| format!("invalid account identity public key: {err}"))?;
        match self.protocol_profile {
            ProtocolProfile::Legacy => {
                let tags = [
                    Tag::custom("d", [ACCOUNT_IDENTITY_PROOF_DOMAIN.to_string()]),
                    Tag::custom(
                        "extension",
                        [format!("0x{ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE:04x}")],
                    ),
                    Tag::custom(
                        "version",
                        [LEGACY_ACCOUNT_IDENTITY_PROOF_VERSION.to_string()],
                    ),
                    Tag::custom("ciphersuite", [self.ciphersuite.to_string()]),
                    Tag::custom("signature_scheme", [self.signature_scheme.to_string()]),
                    Tag::custom(
                        "mls_signature_key",
                        [hex::encode(&self.mls_signature_public_key)],
                    ),
                ];
                let mut event =
                    EventBuilder::new(Kind::Custom(ACCOUNT_IDENTITY_PROOF_EVENT_KIND), "")
                        .tags(tags)
                        .custom_created_at(Timestamp::zero())
                        .finalize_unsigned(public_key);
                event.ensure_id();
                Ok(event)
            }
            ProtocolProfile::Current => {
                validate_current_timestamp(self.created_at)?;
                let tags = [
                    Tag::custom("d", [ACCOUNT_IDENTITY_PROOF_DOMAIN.to_string()]),
                    Tag::custom(
                        "component",
                        [format!("0x{ACCOUNT_IDENTITY_PROOF_COMPONENT_ID:04x}")],
                    ),
                    Tag::custom("ciphersuite", [format!("0x{:04x}", self.ciphersuite)]),
                    Tag::custom(
                        "signature_scheme",
                        [format!("0x{:04x}", self.signature_scheme)],
                    ),
                    Tag::custom(
                        "mls_signature_key",
                        [hex::encode(&self.mls_signature_public_key)],
                    ),
                ];
                let mut event = EventBuilder::new(
                    Kind::Custom(ACCOUNT_IDENTITY_PROOF_EVENT_KIND),
                    ACCOUNT_IDENTITY_PROOF_CONTENT,
                )
                .tags(tags)
                .custom_created_at(Timestamp::from_secs(self.created_at))
                .finalize_unsigned(public_key);
                event.ensure_id();
                Ok(event)
            }
        }
    }

    pub fn proof_event_json(&self) -> Result<String, String> {
        self.proof_event().map(|event| event.as_json())
    }

    pub fn proof_event_id(&self) -> Result<[u8; 32], String> {
        self.proof_event()?
            .id
            .map(|id| id.to_bytes())
            .ok_or_else(|| "proof event id was not set".to_string())
    }

    pub fn signature_from_signed_event(&self, event: Event) -> Result<[u8; 64], String> {
        let proof_event = self.proof_event()?;
        if event.pubkey.to_bytes().as_slice() != self.account_identity.as_slice() {
            return Err("proof event signer does not match account identity".into());
        }
        let proof_event_id = proof_event
            .id
            .ok_or_else(|| "proof event id was not set".to_string())?;
        if event.id != proof_event_id {
            return Err("signed proof event does not match proof request".into());
        }
        event
            .verify()
            .map_err(|err| format!("invalid signed proof event: {err}"))?;
        Ok(event.sig.to_bytes())
    }
}

/// Account-key signing hook supplied by the account/session layer.
///
/// Implementations sign `request.proof_event()` with the private key whose
/// x-only public key is `request.account_identity`, then return the event
/// signature bytes. The event is canonical and unpublished.
pub trait AccountIdentityProofSigner: Send + Sync {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; SCHNORR_SIGNATURE_LEN], String>;
}

/// Values a Marmot account binds in `marmot.member.account-identity-proof.v3` (`0x8011`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountIdentityProofV3Request {
    pub account_identity: Vec<u8>,
    pub mls_signature_public_key: Vec<u8>,
    pub ciphersuite: u16,
    pub signature_scheme: u16,
    pub created_at: u64,
    pub pq_pubkey: [u8; ML_DSA_44_PUBLIC_KEY_LEN],
}

fn validate_v3_mls_signature_key_len(mls_signature_public_key: &[u8]) -> Result<(), String> {
    if mls_signature_public_key.is_empty()
        || mls_signature_public_key.len() > ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN
    {
        return Err(format!(
            "mls_signature_key length must be in 1..={ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN}"
        ));
    }
    Ok(())
}

impl AccountIdentityProofV3Request {
    /// Construct a `0x8011` signing request for `ciphersuite`.
    pub fn new(
        account_identity: impl Into<Vec<u8>>,
        mls_signature_public_key: impl Into<Vec<u8>>,
        ciphersuite: Ciphersuite,
        signature_scheme: SignatureScheme,
        created_at: u64,
        pq_pubkey: [u8; ML_DSA_44_PUBLIC_KEY_LEN],
    ) -> Self {
        Self {
            account_identity: account_identity.into(),
            mls_signature_public_key: mls_signature_public_key.into(),
            ciphersuite: u16::from(ciphersuite),
            signature_scheme: signature_scheme as u16,
            created_at,
            pq_pubkey,
        }
    }

    #[must_use]
    pub fn pq_pubkey_hash(&self) -> [u8; 32] {
        pq_pubkey_hash(&self.pq_pubkey)
    }

    fn validated_account_identity(&self) -> Result<[u8; 32], String> {
        crate::identity::validate_credential_identity(&self.account_identity)
            .map_err(|err| err.to_string())?;
        self.account_identity
            .as_slice()
            .try_into()
            .map_err(|_| "invalid account identity length: expected 32 bytes".to_string())
    }

    pub fn tbs(&self) -> Result<AccountIdentityProofV3TBS, String> {
        validate_current_timestamp(self.created_at)?;
        let signer_pubkey = self.validated_account_identity()?;
        validate_v3_mls_signature_key_len(&self.mls_signature_public_key)?;
        Ok(AccountIdentityProofV3TBS {
            signer_pubkey,
            created_at: self.created_at,
            ciphersuite: self.ciphersuite,
            signature_scheme: self.signature_scheme,
            mls_signature_key: self.mls_signature_public_key.clone(),
            pq_pubkey_hash: self.pq_pubkey_hash(),
        })
    }

    pub fn tbs_bytes(&self) -> Result<Vec<u8>, String> {
        encode_account_identity_proof_v3_tbs(&self.tbs()?)
    }

    /// Construct the unpublished canonical local `kind 490` NIP-01 signing event.
    ///
    /// Note (`TODO(mdk#755)`): like the V2 signer API, callers needing neutral
    /// inputs without Nostr SDK types can use [`Self::proof_event_id`] and
    /// [`Self::proof_event_json`]; unifying V2/V3 behind a pure callback contract
    /// without `nostr` event types is tracked under `mdk#755` alongside PR 3.1b
    /// external signer integration.
    pub fn proof_event(&self) -> Result<UnsignedEvent, String> {
        let signer_pubkey = self.validated_account_identity()?;
        let public_key = PublicKey::from_slice(&signer_pubkey)
            .map_err(|err| format!("invalid account identity public key: {err}"))?;
        validate_current_timestamp(self.created_at)?;
        validate_v3_mls_signature_key_len(&self.mls_signature_public_key)?;
        let tags = [
            Tag::custom("d", [ACCOUNT_IDENTITY_PROOF_V3_DOMAIN.to_string()]),
            Tag::custom(
                "component",
                [format!("0x{ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID:04x}")],
            ),
            Tag::custom("ciphersuite", [format!("0x{:04x}", self.ciphersuite)]),
            Tag::custom(
                "signature_scheme",
                [format!("0x{:04x}", self.signature_scheme)],
            ),
            Tag::custom(
                "mls_signature_key",
                [hex::encode(&self.mls_signature_public_key)],
            ),
            Tag::custom("pq_pubkey_hash", [hex::encode(self.pq_pubkey_hash())]),
        ];
        let mut event = EventBuilder::new(
            Kind::Custom(ACCOUNT_IDENTITY_PROOF_V3_EVENT_KIND),
            ACCOUNT_IDENTITY_PROOF_V3_CONTENT,
        )
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(self.created_at))
        .finalize_unsigned(public_key);
        event.ensure_id();
        Ok(event)
    }

    pub fn proof_event_json(&self) -> Result<String, String> {
        self.proof_event().map(|event| event.as_json())
    }

    pub fn proof_event_id(&self) -> Result<[u8; 32], String> {
        self.proof_event()?
            .id
            .map(|id| id.to_bytes())
            .ok_or_else(|| "proof event id was not set".to_string())
    }

    pub fn signature_from_signed_event(
        &self,
        event: Event,
    ) -> Result<[u8; SCHNORR_SIGNATURE_LEN], String> {
        let proof_event = self.proof_event()?;
        if event.pubkey.to_bytes().as_slice() != self.account_identity.as_slice() {
            return Err("proof event signer does not match account identity".into());
        }
        let proof_event_id = proof_event
            .id
            .ok_or_else(|| "proof event id was not set".to_string())?;
        if event.id != proof_event_id {
            return Err("signed proof event does not match proof request".into());
        }
        event
            .verify()
            .map_err(|err| format!("invalid signed proof event: {err}"))?;
        Ok(event.sig.to_bytes())
    }
}

/// Account-level `ML-DSA-44` signing keypair for `0x8011` account proofs.
#[derive(Clone)]
pub struct MlDsa44ProofKeyPair {
    signing_key: SigningKey<MlDsa44>,
}

impl std::fmt::Debug for MlDsa44ProofKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa44ProofKeyPair")
            .finish_non_exhaustive()
    }
}

impl MlDsa44ProofKeyPair {
    /// Derive a keypair deterministically from a 32-byte FIPS 204 seed `xi`.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let seed = Zeroizing::new(seed);
        let ml_seed = Zeroizing::new(ml_dsa::B32::from(*seed));
        let signing_key = SigningKey::<MlDsa44>::from_seed(&ml_seed);
        Self { signing_key }
    }

    /// Generate a fresh keypair from a CSPRNG/entropy source.
    pub fn generate(entropy: &dyn EntropySource) -> Self {
        let mut seed = Zeroizing::new([0_u8; 32]);
        entropy.fill_bytes(&mut *seed);
        let ml_seed = Zeroizing::new(ml_dsa::B32::from(*seed));
        let signing_key = SigningKey::<MlDsa44>::from_seed(&ml_seed);
        Self { signing_key }
    }

    /// Fixed-width `1,312`-byte FIPS 204 `ML-DSA-44` verifying key.
    #[must_use]
    pub fn public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
        self.signing_key
            .as_ref()
            .encode()
            .as_slice()
            .try_into()
            .expect("ML-DSA-44 verifying key is always 1312 bytes")
    }

    /// Hedged (randomized) Pure FIPS 204 `ML-DSA-44` signature with
    /// `ctx = "marmot.account-identity-proof.v3"`.
    pub fn sign_hedged(
        &self,
        tbs: &[u8],
        entropy: &dyn EntropySource,
    ) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
        let ctx = ACCOUNT_IDENTITY_PROOF_V3_ML_DSA_CONTEXT;
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| "ML-DSA context exceeds 255 bytes")?;
        let domain_sep = [0x00_u8, ctx_len];
        let mut rnd_bytes = Zeroizing::new([0_u8; 32]);
        entropy.fill_bytes(&mut *rnd_bytes);
        let rnd = Zeroizing::new(ml_dsa::B32::from(*rnd_bytes));
        let sig = self
            .signing_key
            .expanded_key()
            .sign_internal(&[&domain_sep, ctx, tbs], &rnd);
        sig.encode()
            .as_slice()
            .try_into()
            .map_err(|_| "encoded ML-DSA-44 signature length mismatch".to_string())
    }

    /// Deterministic Pure FIPS 204 `ML-DSA-44` signature (`rnd = 0^32`) with
    /// `ctx = "marmot.account-identity-proof.v3"`. Useful for reproducible KATs.
    pub fn sign_deterministic(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
        let sig = self
            .signing_key
            .expanded_key()
            .sign_deterministic(tbs, ACCOUNT_IDENTITY_PROOF_V3_ML_DSA_CONTEXT)
            .map_err(|err| format!("deterministic ML-DSA-44 signing failed: {err}"))?;
        sig.encode()
            .as_slice()
            .try_into()
            .map_err(|_| "encoded ML-DSA-44 signature length mismatch".to_string())
    }
}

/// Account-key signing hook for hybrid `0x8011` (`kind 490` + Pure `ML-DSA-44`) proofs.
pub trait AccountIdentityProofV3Signer: Send + Sync {
    fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN];

    fn sign_classical_v3_proof(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; SCHNORR_SIGNATURE_LEN], String>;

    fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String>;
}

/// Classical secp256k1 counter-signature hook (`kind 490`) for hybrid `0x8011`
/// (`account-identity-proof.v3`) proofs, separated from local `ML-DSA-44`
/// signing so external Nostr signers need only sign local `kind 490` events.
pub trait AccountIdentityProofV3ClassicalSigner: Send + Sync {
    fn sign_account_identity_proof_v3(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; SCHNORR_SIGNATURE_LEN], String>;
}

/// Verify a Pure FIPS 204 `ML-DSA-44` signature with `ctx = "marmot.account-identity-proof.v3"`,
/// enforcing canonical `sigDecode` (`HintBitUnpack` ordering and zero padding).
pub fn verify_ml_dsa_44_v3_signature(
    pq_pubkey: &[u8; ML_DSA_44_PUBLIC_KEY_LEN],
    tbs: &[u8],
    pq_signature: &[u8; ML_DSA_44_SIGNATURE_LEN],
) -> Result<(), EngineError> {
    let enc_vk = EncodedVerifyingKey::<MlDsa44>::try_from(pq_pubkey.as_slice()).map_err(|_| {
        EngineError::InvalidAccountIdentityProof("invalid ML-DSA-44 public key length".into())
    })?;
    let enc_sig = EncodedSignature::<MlDsa44>::try_from(pq_signature.as_slice()).map_err(|_| {
        EngineError::InvalidAccountIdentityProof("invalid ML-DSA-44 signature length".into())
    })?;
    let sig = MlDsaSignature::<MlDsa44>::decode(&enc_sig).ok_or_else(|| {
        EngineError::InvalidAccountIdentityProof(
            "ML-DSA-44 signature fails canonical sigDecode".into(),
        )
    })?;
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    if !vk.verify_with_context(tbs, ACCOUNT_IDENTITY_PROOF_V3_ML_DSA_CONTEXT, &sig) {
        return Err(EngineError::InvalidAccountIdentityProof(
            "ML-DSA-44 proof signature does not verify".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AccountIdentityProof {
    request: AccountIdentityProofRequest,
    signature: [u8; SCHNORR_SIGNATURE_LEN],
}

#[derive(Clone, Debug)]
pub(crate) enum AccountIdentityProofMaterial {
    LegacyExtension(Extension),
    CurrentComponent(Vec<u8>),
}

pub fn account_identity_proof_extension(
    account_identity: &[u8],
    mls_signature_public_key: &[u8],
    ciphersuite: Ciphersuite,
    signature_scheme: SignatureScheme,
    proof_signer: &dyn AccountIdentityProofSigner,
) -> Result<Extension, EngineError> {
    let request = AccountIdentityProofRequest::new(
        account_identity.to_vec(),
        mls_signature_public_key.to_vec(),
        ciphersuite,
        signature_scheme,
    );
    let signature = proof_signer
        .sign_account_identity_proof(&request)
        .map_err(|e| EngineError::InvalidAccountIdentityProof(format!("signing failed: {e}")))?;
    Ok(Extension::Unknown(
        ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE,
        UnknownExtension(encode_proof(&AccountIdentityProof { request, signature })),
    ))
}

pub fn account_identity_proof_component(
    account_identity: &[u8],
    mls_signature_public_key: &[u8],
    ciphersuite: Ciphersuite,
    signature_scheme: SignatureScheme,
    created_at: u64,
    proof_signer: &dyn AccountIdentityProofSigner,
) -> Result<Vec<u8>, EngineError> {
    let request = AccountIdentityProofRequest::current(
        account_identity.to_vec(),
        mls_signature_public_key.to_vec(),
        ciphersuite,
        signature_scheme,
        created_at,
    );
    validate_current_timestamp(created_at).map_err(EngineError::InvalidAccountIdentityProof)?;
    let signature = proof_signer
        .sign_account_identity_proof(&request)
        .map_err(|e| EngineError::InvalidAccountIdentityProof(format!("signing failed: {e}")))?;
    let mut out = Vec::with_capacity(CURRENT_PROOF_LEN);
    out.extend_from_slice(account_identity);
    out.extend_from_slice(&created_at.to_be_bytes());
    out.extend_from_slice(&signature);
    if out.len() != CURRENT_PROOF_LEN {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "current proof must be exactly {CURRENT_PROOF_LEN} bytes"
        )));
    }
    Ok(out)
}

/// Produce a canonical 3,836-byte `0x8011` (`AccountIdentityProofV3`) payload
/// and self-verify it before returning.
pub fn account_identity_proof_v3_component(
    account_identity: &[u8],
    mls_signature_public_key: &[u8],
    ciphersuite: Ciphersuite,
    signature_scheme: SignatureScheme,
    created_at: u64,
    proof_signer: &dyn AccountIdentityProofV3Signer,
) -> Result<Vec<u8>, EngineError> {
    crate::identity::validate_credential_identity(account_identity)?;
    if signature_scheme != ciphersuite.signature_algorithm() {
        return Err(EngineError::InvalidAccountIdentityProof(
            "v3 proof signature scheme does not match ciphersuite".into(),
        ));
    }
    validate_mls_signature_key_for_v3(ciphersuite, mls_signature_public_key)?;
    validate_current_timestamp(created_at).map_err(EngineError::InvalidAccountIdentityProof)?;

    let pq_pubkey = proof_signer.pq_public_key();
    let request = AccountIdentityProofV3Request::new(
        account_identity.to_vec(),
        mls_signature_public_key.to_vec(),
        ciphersuite,
        signature_scheme,
        created_at,
        pq_pubkey,
    );
    let tbs_bytes = request
        .tbs_bytes()
        .map_err(EngineError::InvalidAccountIdentityProof)?;
    let classical_sig = proof_signer
        .sign_classical_v3_proof(&request)
        .map_err(|e| {
            EngineError::InvalidAccountIdentityProof(format!("v3 classical signing failed: {e}"))
        })?;
    let pq_signature = proof_signer.sign_pq_v3_proof(&tbs_bytes).map_err(|e| {
        EngineError::InvalidAccountIdentityProof(format!("v3 PQ signing failed: {e}"))
    })?;

    let signer_pubkey: [u8; 32] = account_identity
        .try_into()
        .expect("validated account_identity is 32 bytes");
    let proof = AccountIdentityProofV3 {
        classical_proof: MarmotAuthorizationProof {
            signer_pubkey,
            created_at,
            signature: classical_sig,
        },
        pq_pubkey,
        pq_signature,
    };
    let encoded = encode_account_identity_proof_v3(&proof)
        .map_err(EngineError::InvalidAccountIdentityProof)?;
    validate_v3_proof_for_key(
        &encoded,
        account_identity,
        mls_signature_public_key,
        ciphersuite,
    )?;
    Ok(encoded)
}

pub(crate) fn account_identity_proof_material(
    account_identity: &[u8],
    mls_signature_public_key: &[u8],
    ciphersuite: Ciphersuite,
    signature_scheme: SignatureScheme,
    protocol_profile: ProtocolProfile,
    created_at: u64,
    proof_signer: &dyn AccountIdentityProofSigner,
) -> Result<AccountIdentityProofMaterial, EngineError> {
    match protocol_profile {
        ProtocolProfile::Legacy => account_identity_proof_extension(
            account_identity,
            mls_signature_public_key,
            ciphersuite,
            signature_scheme,
            proof_signer,
        )
        .map(AccountIdentityProofMaterial::LegacyExtension),
        ProtocolProfile::Current => account_identity_proof_component(
            account_identity,
            mls_signature_public_key,
            ciphersuite,
            signature_scheme,
            created_at,
            proof_signer,
        )
        .map(AccountIdentityProofMaterial::CurrentComponent),
    }
}

/// Which current-profile account proof component(s) a leaf carries or a group requires.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AccountProofSet {
    pub(crate) v2: bool,
    pub(crate) v3: bool,
}

impl AccountProofSet {
    pub(crate) const fn any(self) -> bool {
        self.v2 || self.v3
    }

    pub(crate) const fn satisfies(self, required: Self) -> bool {
        (!required.v2 || self.v2) && (!required.v3 || self.v3)
    }

    /// What an actual KeyPackage must carry: `self` plus `0x8009`, which every
    /// current-profile KeyPackage carries whatever its group requires
    /// (`account-identity-proof-v2.md`, "Negotiation and presence"). Only a
    /// KeyPackage gets this: a tree leaf whose source is `key_package` may be
    /// a creator's initial leaf, which no KeyPackage introduced.
    pub(crate) const fn for_key_package(self) -> Self {
        Self { v2: true, ..self }
    }

    pub(crate) fn apply_to(self, components: &mut cgka_traits::app_components::AppComponentSet) {
        if self.v2 {
            components.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        } else {
            components.ids.remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        }
        if self.v3 {
            components.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        } else {
            components
                .ids
                .remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        }
    }
}

/// Which account-proof rules a leaf check applies (`app-components/README.md`,
/// "Unknown Data").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofScope {
    /// Shared validity: a verdict every member must reach alike on first
    /// receipt, branch replay and reopening stored state. `0x8011` data, its
    /// advertisement and their placement are opaque unless the group requires
    /// `0x8011`, so the verdict matches clients that do not implement it
    /// (every release up to 0.23.0). The `0xf2f1`/`0x8009` checks are the
    /// frozen baseline those clients already apply.
    Shared,
    /// Local trust: this device creates, selects, pins or relies on the leaf.
    /// Every carried proof must be well placed and verify.
    Local,
}

impl ProofScope {
    const fn checks_v3(self, required_proofs: AccountProofSet) -> bool {
        matches!(self, Self::Local) || required_proofs.v3
    }
}

pub(crate) fn validate_leaf_account_identity_proof(
    leaf: &LeafNode,
    ciphersuite: Ciphersuite,
) -> Result<ProtocolProfile, EngineError> {
    Ok(validate_leaf_account_identity_proof_details(leaf, ciphersuite)?.0)
}

struct LeafProofLayout<'a> {
    profile: ProtocolProfile,
    legacy_raw: Option<&'a [u8]>,
    v2_raw: Option<&'a [u8]>,
    v3_raw: Option<&'a [u8]>,
}

impl LeafProofLayout<'_> {
    fn carried(&self) -> AccountProofSet {
        match self.profile {
            ProtocolProfile::Legacy => AccountProofSet::default(),
            ProtocolProfile::Current => AccountProofSet {
                v2: self.v2_raw.is_some(),
                v3: self.v3_raw.is_some(),
            },
        }
    }
}

fn parse_leaf_basic_credential(leaf: &LeafNode) -> Result<BasicCredential, EngineError> {
    BasicCredential::try_from(leaf.credential().clone()).map_err(|e| {
        EngineError::InvalidCredentialIdentity(format!("not a BasicCredential: {e:?}"))
    })
}

fn validate_leaf_proof_structure<'a>(
    leaf: &'a LeafNode,
    credential: &BasicCredential,
    scope: ProofScope,
    checks_v3: bool,
) -> Result<LeafProofLayout<'a>, EngineError> {
    if credential.identity().len() != 32 {
        return Err(EngineError::InvalidCredentialIdentity(
            "credential identity must be 32 bytes".into(),
        ));
    }

    let legacy = leaf
        .extensions()
        .unknown(ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE);
    let dict = leaf
        .extensions()
        .app_data_dictionary()
        .map(|extension| extension.dictionary());
    let v2_raw = dict.and_then(|d| d.get(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    let v3_raw = dict
        .and_then(|d| d.get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID))
        .filter(|_| checks_v3);
    let advertised = crate::app_components::app_components_of_leaf(leaf)?;

    // Shared validity rejects a legacy leaf only for carrying `0x8009` data,
    // as every shipped release does; an advertisement alone is not checked.
    let touches_current_proof = v2_raw.is_some()
        || v3_raw.is_some()
        || (scope == ProofScope::Local
            && (advertised.contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
                || advertised.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)));

    if let Some(raw) = legacy {
        if touches_current_proof {
            return Err(EngineError::InvalidAccountIdentityProof(
                "LeafNode mixes legacy proof extension 0xf2f1 with current proof component 0x8009 or 0x8011"
                    .into(),
            ));
        }
        return Ok(LeafProofLayout {
            profile: ProtocolProfile::Legacy,
            legacy_raw: Some(raw.0.as_slice()),
            v2_raw: None,
            v3_raw: None,
        });
    }

    // 0x8011 advertisement and entry presence are strictly coupled on every
    // LeafNode whose 0x8011 data is in scope.
    if checks_v3 && advertised.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID) != v3_raw.is_some()
    {
        return Err(EngineError::InvalidAccountIdentityProof(
            "current proof component 0x8011 advertisement and data entry mismatch".into(),
        ));
    }
    if v2_raw.is_some() && !advertised.contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID) {
        return Err(EngineError::InvalidAccountIdentityProof(
            "current proof component 0x8009 is not advertised in leaf app_components".into(),
        ));
    }
    if v2_raw.is_none() && v3_raw.is_none() {
        return Err(EngineError::InvalidAccountIdentityProof(
            "LeafNode carries neither legacy proof extension 0xf2f1 nor current proof component 0x8009 or 0x8011"
                .into(),
        ));
    }

    Ok(LeafProofLayout {
        profile: ProtocolProfile::Current,
        legacy_raw: None,
        v2_raw,
        v3_raw,
    })
}

fn ensure_leaf_satisfies_required_proofs(
    actual_profile: ProtocolProfile,
    expected_profile: ProtocolProfile,
    carried: AccountProofSet,
    required_proofs: AccountProofSet,
    context: &str,
) -> Result<AccountProofSet, EngineError> {
    ensure_profile(actual_profile, expected_profile, context)?;
    if expected_profile == ProtocolProfile::Current && !carried.satisfies(required_proofs) {
        if required_proofs.v3 && !carried.v3 {
            return Err(EngineError::InvalidAccountIdentityProof(format!(
                "{context} lacks required 0x8011 account identity proof"
            )));
        }
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "{context} lacks required 0x8009 account identity proof"
        )));
    }
    Ok(carried)
}

/// Structural check for already-admitted tree leaves: verifies profile
/// separation, `app_components` coupling, and presence of required
/// `0x8009`/`0x8011` proof entries without re-running Schnorr or ML-DSA-44
/// signature checks.
pub(crate) fn validate_leaf_carries_required_account_proofs_structure(
    leaf: &LeafNode,
    expected_profile: ProtocolProfile,
    required_proofs: AccountProofSet,
    context: &str,
) -> Result<(), EngineError> {
    let credential = parse_leaf_basic_credential(leaf)?;
    let layout =
        validate_leaf_proof_structure(leaf, &credential, ProofScope::Shared, required_proofs.v3)?;
    let carried = layout.carried();
    ensure_leaf_satisfies_required_proofs(
        layout.profile,
        expected_profile,
        carried,
        required_proofs,
        context,
    )?;
    Ok(())
}

/// Verify every proof a KeyPackage's `leaf` carries, for local trust, and that
/// a current-profile KeyPackage carries `0x8009`
/// ([`AccountProofSet::for_key_package`]).
pub(crate) fn validate_key_package_account_identity_proof(
    leaf: &LeafNode,
    ciphersuite: Ciphersuite,
) -> Result<ProtocolProfile, EngineError> {
    let (profile, carried) = validate_leaf_account_identity_proof_details(leaf, ciphersuite)?;
    ensure_leaf_satisfies_required_proofs(
        profile,
        profile,
        carried,
        AccountProofSet::default().for_key_package(),
        "KeyPackage",
    )?;
    Ok(profile)
}

/// Verify every proof `leaf` carries, for local trust ([`ProofScope::Local`]).
pub(crate) fn validate_leaf_account_identity_proof_details(
    leaf: &LeafNode,
    ciphersuite: Ciphersuite,
) -> Result<(ProtocolProfile, AccountProofSet), EngineError> {
    validate_leaf_account_identity_proof_in_scope(
        leaf,
        ciphersuite,
        ProofScope::Local,
        AccountProofSet::default(),
    )
}

/// Verify `leaf`'s proofs under `scope`. Under [`ProofScope::Shared`] a
/// `0x8011` entry is checked only when `required_proofs` requires it, and
/// otherwise reported as not carried.
pub(crate) fn validate_leaf_account_identity_proof_in_scope(
    leaf: &LeafNode,
    ciphersuite: Ciphersuite,
    scope: ProofScope,
    required_proofs: AccountProofSet,
) -> Result<(ProtocolProfile, AccountProofSet), EngineError> {
    let credential = parse_leaf_basic_credential(leaf)?;
    let account_identity = credential.identity();
    crate::identity::validate_credential_identity(account_identity)?;
    let layout =
        validate_leaf_proof_structure(leaf, &credential, scope, scope.checks_v3(required_proofs))?;
    let carried = layout.carried();
    if let Some(raw) = layout.legacy_raw {
        validate_legacy_proof(raw, leaf, account_identity, ciphersuite)?;
        return Ok((ProtocolProfile::Legacy, carried));
    }
    if let Some(raw) = layout.v2_raw {
        validate_current_proof(raw, leaf, account_identity, ciphersuite)?;
    }
    if let Some(raw) = layout.v3_raw {
        validate_v3_proof_for_key(
            raw,
            account_identity,
            leaf.signature_key().as_slice(),
            ciphersuite,
        )?;
    }

    Ok((ProtocolProfile::Current, carried))
}

pub(crate) fn validate_leaf_satisfies_group_state_account_proofs(
    mls_group: &MlsGroup,
    leaf: &LeafNode,
    leaf_ciphersuite: Ciphersuite,
    scope: ProofScope,
    context: &str,
) -> Result<AccountProofSet, EngineError> {
    let (group_profile, required_proofs) =
        required_account_proofs_of_group_extensions(mls_group.extensions())?;
    validate_leaf_satisfies_group_account_proofs(
        leaf,
        leaf_ciphersuite,
        group_profile,
        required_proofs,
        scope,
        context,
    )
}

pub(crate) fn validate_leaf_satisfies_group_account_proofs(
    leaf: &LeafNode,
    ciphersuite: Ciphersuite,
    expected_profile: ProtocolProfile,
    required_proofs: AccountProofSet,
    scope: ProofScope,
    context: &str,
) -> Result<AccountProofSet, EngineError> {
    let (actual_profile, carried) =
        validate_leaf_account_identity_proof_in_scope(leaf, ciphersuite, scope, required_proofs)?;
    ensure_leaf_satisfies_required_proofs(
        actual_profile,
        expected_profile,
        carried,
        required_proofs,
        context,
    )
}

fn validate_legacy_proof(
    raw: &[u8],
    leaf: &LeafNode,
    account_identity: &[u8],
    ciphersuite: Ciphersuite,
) -> Result<(), EngineError> {
    let proof = decode_legacy_proof(raw)?;
    validate_proof_bindings(&proof.request, leaf, account_identity, ciphersuite)?;
    verify_proof_signature(&proof.request, &proof.signature)
}

fn validate_current_proof(
    raw: &[u8],
    leaf: &LeafNode,
    account_identity: &[u8],
    ciphersuite: Ciphersuite,
) -> Result<(), EngineError> {
    validate_current_proof_for_key(
        raw,
        account_identity,
        leaf.signature_key().as_slice(),
        ciphersuite,
    )
}

/// Verify durable current-profile material with the same rules as a member leaf.
/// Age never invalidates a binding; the original signed timestamp is preserved.
pub(crate) fn validate_current_proof_for_key(
    raw: &[u8],
    account_identity: &[u8],
    mls_signature_public_key: &[u8],
    ciphersuite: Ciphersuite,
) -> Result<(), EngineError> {
    if raw.len() != CURRENT_PROOF_LEN {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "current proof component must be exactly {CURRENT_PROOF_LEN} bytes"
        )));
    }
    let signer_pubkey = &raw[..32];
    let created_at = u64::from_be_bytes(
        raw[32..40]
            .try_into()
            .expect("current proof timestamp slice has exact length"),
    );
    validate_current_timestamp(created_at).map_err(EngineError::InvalidAccountIdentityProof)?;
    let mut signature = [0_u8; SCHNORR_SIGNATURE_LEN];
    signature.copy_from_slice(&raw[40..]);
    let request = AccountIdentityProofRequest::current(
        signer_pubkey.to_vec(),
        mls_signature_public_key.to_vec(),
        ciphersuite,
        ciphersuite.signature_algorithm(),
        created_at,
    );
    if signer_pubkey != account_identity {
        return Err(EngineError::InvalidAccountIdentityProof(
            "proof account identity does not match credential identity".into(),
        ));
    }
    verify_proof_signature(&request, &signature)
}

fn validate_pq_v3_mls_signature_key_len(
    mls_signature_public_key: &[u8],
    expected_len: usize,
    label: &str,
) -> Result<(), EngineError> {
    if mls_signature_public_key.len() != expected_len {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "v3 proof {label} leaf key must be {expected_len} bytes"
        )));
    }
    Ok(())
}

fn validate_mls_signature_key_for_v3(
    ciphersuite: Ciphersuite,
    mls_signature_public_key: &[u8],
) -> Result<(), EngineError> {
    validate_v3_mls_signature_key_len(mls_signature_public_key)
        .map_err(EngineError::InvalidAccountIdentityProof)?;
    let scheme = ciphersuite.signature_algorithm();
    match scheme {
        SignatureScheme::ED25519 => {
            let vk =
                ed25519_dalek::VerifyingKey::try_from(mls_signature_public_key).map_err(|err| {
                    EngineError::InvalidAccountIdentityProof(format!(
                        "v3 proof Ed25519 leaf key invalid for ciphersuite: {err}"
                    ))
                })?;
            if vk.is_weak() {
                return Err(EngineError::InvalidAccountIdentityProof(
                    "v3 proof Ed25519 leaf key is a weak small-order point".into(),
                ));
            }
            Ok(())
        }
        SignatureScheme::ECDSA_SECP256R1_SHA256 => {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(mls_signature_public_key).map_err(
                |err| {
                    EngineError::InvalidAccountIdentityProof(format!(
                        "v3 proof P-256 leaf key invalid for ciphersuite: {err}"
                    ))
                },
            )?;
            Ok(())
        }
        SignatureScheme::ECDSA_SECP384R1_SHA384 => {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(mls_signature_public_key).map_err(
                |err| {
                    EngineError::InvalidAccountIdentityProof(format!(
                        "v3 proof P-384 leaf key invalid for ciphersuite: {err}"
                    ))
                },
            )?;
            Ok(())
        }
        other => {
            // Match PQ ML-DSA signature scheme codepoints directly so non-PQ library builds (such
            // as `wasm32-unknown-unknown`) compile when `openmls_traits/draft-ietf-mls-pq-ciphersuites`
            // is disabled. FIPS 204 ML-DSA public keys (`rho || SimpleBitPack(t1)`) are uniformly
            // bit-packed across all bit patterns at their fixed sizes, so the exact-length check
            // is complete and RNG-free across all build configurations.
            match other as u16 {
                0x0904 => validate_pq_v3_mls_signature_key_len(
                    mls_signature_public_key,
                    ML_DSA_44_PUBLIC_KEY_LEN,
                    "ML-DSA-44",
                ),
                0x0905 => validate_pq_v3_mls_signature_key_len(
                    mls_signature_public_key,
                    1952,
                    "ML-DSA-65",
                ),
                0x0906 => validate_pq_v3_mls_signature_key_len(
                    mls_signature_public_key,
                    2592,
                    "ML-DSA-87",
                ),
                _ => Err(EngineError::InvalidAccountIdentityProof(
                    "v3 proof ciphersuite uses unsupported signature scheme".into(),
                )),
            }
        }
    }
}

/// Verify durable `0x8011` (`AccountIdentityProofV3`) material with the same rules
/// as a member leaf: exact 3,836-byte width, valid kind-490 BIP-340 signature,
/// and Pure FIPS 204 `ML-DSA-44` signature with `ctx = "marmot.account-identity-proof.v3"`.
pub fn validate_v3_proof_for_key(
    raw: &[u8],
    account_identity: &[u8],
    mls_signature_public_key: &[u8],
    ciphersuite: Ciphersuite,
) -> Result<AccountIdentityProofV3, EngineError> {
    crate::identity::validate_credential_identity(account_identity)?;
    validate_mls_signature_key_for_v3(ciphersuite, mls_signature_public_key)?;
    let proof =
        decode_account_identity_proof_v3(raw).map_err(EngineError::InvalidAccountIdentityProof)?;
    if proof.classical_proof.signer_pubkey.as_slice() != account_identity {
        return Err(EngineError::InvalidAccountIdentityProof(
            "proof account identity does not match credential identity".into(),
        ));
    }
    let request = AccountIdentityProofV3Request::new(
        proof.classical_proof.signer_pubkey.to_vec(),
        mls_signature_public_key.to_vec(),
        ciphersuite,
        ciphersuite.signature_algorithm(),
        proof.classical_proof.created_at,
        proof.pq_pubkey,
    );
    verify_v3_classical_proof_signature(&request, &proof.classical_proof.signature)?;
    let tbs = request
        .tbs_bytes()
        .map_err(EngineError::InvalidAccountIdentityProof)?;
    verify_ml_dsa_44_v3_signature(&proof.pq_pubkey, &tbs, &proof.pq_signature)?;
    Ok(proof)
}

fn verify_v3_classical_proof_signature(
    request: &AccountIdentityProofV3Request,
    signature_bytes: &[u8; SCHNORR_SIGNATURE_LEN],
) -> Result<(), EngineError> {
    let signature = Signature::from_slice(signature_bytes).map_err(|_| {
        EngineError::InvalidAccountIdentityProof(
            "proof signature is not a Nostr Schnorr signature".into(),
        )
    })?;
    let proof_event = request.proof_event().map_err(|err| {
        EngineError::InvalidAccountIdentityProof(format!("invalid v3 proof event: {err}"))
    })?;
    proof_event.add_signature(signature).map_err(|_| {
        EngineError::InvalidAccountIdentityProof(
            "proof signature does not verify for credential identity".into(),
        )
    })?;
    Ok(())
}

fn validate_proof_bindings(
    request: &AccountIdentityProofRequest,
    leaf: &LeafNode,
    account_identity: &[u8],
    ciphersuite: Ciphersuite,
) -> Result<(), EngineError> {
    let mls_signature_public_key = leaf.signature_key().as_slice();
    if request.account_identity.as_slice() != account_identity {
        return Err(EngineError::InvalidAccountIdentityProof(
            "proof account identity does not match credential identity".into(),
        ));
    }
    if request.mls_signature_public_key.as_slice() != mls_signature_public_key {
        return Err(EngineError::InvalidAccountIdentityProof(
            "proof MLS signature key does not match leaf signature key".into(),
        ));
    }
    if request.ciphersuite != u16::from(ciphersuite) {
        return Err(EngineError::InvalidAccountIdentityProof(
            "proof ciphersuite does not match expected ciphersuite".into(),
        ));
    }
    if request.signature_scheme != ciphersuite.signature_algorithm() as u16 {
        return Err(EngineError::InvalidAccountIdentityProof(
            "proof signature scheme does not match ciphersuite".into(),
        ));
    }
    Ok(())
}

fn verify_proof_signature(
    request: &AccountIdentityProofRequest,
    signature_bytes: &[u8; SCHNORR_SIGNATURE_LEN],
) -> Result<(), EngineError> {
    let signature = Signature::from_slice(signature_bytes).map_err(|_| {
        EngineError::InvalidAccountIdentityProof(
            "proof signature is not a Nostr Schnorr signature".into(),
        )
    })?;
    let proof_event = request.proof_event().map_err(|err| {
        EngineError::InvalidAccountIdentityProof(format!("invalid proof event: {err}"))
    })?;
    proof_event.add_signature(signature).map_err(|_| {
        EngineError::InvalidAccountIdentityProof(
            "proof signature does not verify for credential identity".into(),
        )
    })?;
    Ok(())
}

fn validate_current_timestamp(created_at: u64) -> Result<(), String> {
    // The adopted account-identity-proof-v2 profile constrains the NIP-01
    // integer range but explicitly gives proofs no receiver-side age limit.
    // Do not add past-age or future-skew rejection here.
    if !(1..=MAX_NIP01_TIMESTAMP).contains(&created_at) {
        return Err(format!(
            "current proof timestamp must be in 1..={MAX_NIP01_TIMESTAMP}"
        ));
    }
    Ok(())
}

pub(crate) fn protocol_profile_of_group(group: &MlsGroup) -> Result<ProtocolProfile, EngineError> {
    protocol_profile_of_group_extensions(group.extensions())
}

pub(crate) fn protocol_profile_of_group_extensions(
    extensions: &Extensions<OpenMlsGroupContext>,
) -> Result<ProtocolProfile, EngineError> {
    Ok(required_account_proofs_of_group_extensions(extensions)?.0)
}

pub(crate) fn required_account_proofs_of_group_extensions(
    extensions: &Extensions<OpenMlsGroupContext>,
) -> Result<(ProtocolProfile, AccountProofSet), EngineError> {
    let legacy_required = extensions.iter().any(|extension| {
        matches!(
            extension,
            Extension::RequiredCapabilities(required)
                if required.extension_types().contains(
                    &ExtensionType::Unknown(ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE)
                )
        )
    });
    let app_data = extensions.app_data_dictionary();
    if app_data.is_some_and(|extension| {
        extension
            .dictionary()
            .contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
    }) {
        return Err(EngineError::InvalidAccountIdentityProof(
            "GroupContext carries leaf-only proof component 0x8009 state".into(),
        ));
    }
    let components = app_data
        .and_then(|extension| {
            extension
                .dictionary()
                .get(&cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID)
        })
        .map(decode_components_list)
        .transpose()
        .map_err(|error| {
            EngineError::InvalidAccountIdentityProof(format!(
                "group app_components cannot classify proof profile: {error}"
            ))
        })?;
    let required_proofs = components.map_or_else(AccountProofSet::default, |set| AccountProofSet {
        v2: set.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
        v3: set.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
    });
    // A `0x8011` entry is opaque GroupContext state until the group requires
    // `0x8011`; activation must remove it in the same Commit.
    if required_proofs.v3
        && app_data.is_some_and(|extension| {
            extension
                .dictionary()
                .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        })
    {
        return Err(EngineError::InvalidAccountIdentityProof(
            "GroupContext carries leaf-only proof component 0x8011 state".into(),
        ));
    }
    match (legacy_required, required_proofs.any()) {
        (true, false) => Ok((ProtocolProfile::Legacy, AccountProofSet::default())),
        (false, true) => Ok((ProtocolProfile::Current, required_proofs)),
        (true, true) => Err(EngineError::InvalidAccountIdentityProof(
            "group mixes legacy proof requirement 0xf2f1 with current proof requirement 0x8009 or 0x8011"
                .into(),
        )),
        (false, false) => Err(EngineError::InvalidAccountIdentityProof(
            "group requires neither legacy proof extension 0xf2f1 nor current proof component 0x8009 or 0x8011"
                .into(),
        )),
    }
}

fn ensure_profile(
    actual: ProtocolProfile,
    expected: ProtocolProfile,
    context: &str,
) -> Result<(), EngineError> {
    if actual != expected {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "{context} uses {actual:?} proof in a {expected:?} group"
        )));
    };
    Ok(())
}

/// Shared validity of a replacement leaf from an existing member.
pub(crate) fn validate_leaf_account_identity_proof_for_member(
    leaf: &LeafNode,
    ciphersuite: Ciphersuite,
    expected_member_id: &MemberId,
    expected_profile: ProtocolProfile,
    required_proofs: AccountProofSet,
    context: &str,
) -> Result<(), EngineError> {
    let actual_member_id = crate::identity::validated_member_id_of_leaf(leaf)?;
    if actual_member_id != *expected_member_id {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "{context} credential identity does not match existing member identity"
        )));
    }
    validate_leaf_satisfies_group_account_proofs(
        leaf,
        ciphersuite,
        expected_profile,
        required_proofs,
        ProofScope::Shared,
        context,
    )?;
    Ok(())
}

pub(crate) fn key_package_carries_top_level_account_proof(
    key_package: &openmls::prelude::KeyPackage,
) -> bool {
    key_package
        .extensions()
        .app_data_dictionary()
        .is_some_and(|ext| {
            ext.dictionary()
                .contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
                || ext
                    .dictionary()
                    .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        })
}

/// Shared validity for an Added KeyPackage's own (KeyPackage-level)
/// dictionary. The dictionary never enters the tree, and no shipped release
/// checks proof entries in it, so only a group that requires `0x8011`, where
/// the v3 rules apply in full, rejects them. Senders refuse them regardless
/// (`key_package::parse_invitation_key_package`).
fn reject_key_package_level_proof(
    key_package: &openmls::prelude::KeyPackage,
    required_proofs: AccountProofSet,
    context: &str,
) -> Result<(), EngineError> {
    if required_proofs.v3 && key_package_carries_top_level_account_proof(key_package) {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "{context} KeyPackage-level dictionary cannot carry leaf-only account identity proof"
        )));
    }
    Ok(())
}

pub(crate) fn validate_staged_commit_account_identity_proofs(
    staged: &StagedCommit,
    group: &MlsGroup,
    committer: &MemberId,
    ciphersuite: Ciphersuite,
) -> Result<Vec<MemberId>, EngineError> {
    let mut added = Vec::new();
    let (profile, parent_proofs) = required_account_proofs_of_group_extensions(group.extensions())?;
    let (resulting_profile, resulting_proofs) =
        required_account_proofs_of_group_extensions(staged.group_context().extensions())?;
    if resulting_profile != profile {
        return Err(EngineError::InvalidAccountIdentityProof(
            "commit attempts to change the group's protocol profile".into(),
        ));
    }
    if profile == ProtocolProfile::Current && parent_proofs.v3 && !resulting_proofs.v3 {
        return Err(EngineError::InvalidAccountIdentityProof(
            "commit attempts to drop required 0x8011 account identity proof".into(),
        ));
    }

    for add in staged.add_proposals() {
        let key_package = add.add_proposal().key_package();
        reject_key_package_level_proof(key_package, resulting_proofs, "Add proposal")?;
        let leaf = key_package.leaf_node();
        validate_leaf_satisfies_group_account_proofs(
            leaf,
            key_package.ciphersuite(),
            profile,
            resulting_proofs.for_key_package(),
            ProofScope::Shared,
            "Add proposal",
        )?;
        added.push(crate::identity::validated_member_id_of_leaf(leaf)?);
    }

    for update in staged.update_proposals() {
        let expected =
            crate::identity::member_id_of_sender(update.sender(), group).ok_or_else(|| {
                EngineError::InvalidAccountIdentityProof(
                    "Update proposal has no authenticated member sender".into(),
                )
            })?;
        validate_leaf_account_identity_proof_for_member(
            update.update_proposal().leaf_node(),
            ciphersuite,
            &expected,
            profile,
            resulting_proofs,
            "Update proposal",
        )?;
    }

    if let Some(update_path_leaf) = staged.update_path_leaf_node() {
        validate_leaf_account_identity_proof_for_member(
            update_path_leaf,
            ciphersuite,
            committer,
            profile,
            resulting_proofs,
            "commit update path",
        )?;
    }

    Ok(added)
}

/// Validate the account identity carried by a standalone Add or Update before
/// the proposal is admitted to Marmot's durable pending set.
///
/// Commit validation performs the same checks again against the authenticated
/// candidate parent. Keeping this proposal seam separate is intentional: a
/// syntactically valid MLS proposal must not sit pending until a later Commit
/// discovers that its leaf proof or profile is invalid.
pub(crate) fn validate_standalone_proposal_account_identity_proof(
    proposal: &QueuedProposal,
    group: &MlsGroup,
    ciphersuite: Ciphersuite,
) -> Result<(), EngineError> {
    let (profile, required_proofs) =
        required_account_proofs_of_group_extensions(group.extensions())?;
    match proposal.proposal() {
        Proposal::Add(add) => {
            let key_package = add.key_package();
            reject_key_package_level_proof(
                key_package,
                required_proofs,
                "standalone Add proposal",
            )?;
            let leaf = key_package.leaf_node();
            validate_leaf_satisfies_group_account_proofs(
                leaf,
                key_package.ciphersuite(),
                profile,
                required_proofs.for_key_package(),
                ProofScope::Shared,
                "standalone Add proposal",
            )?;
            crate::identity::validated_member_id_of_leaf(leaf)?;
        }
        Proposal::Update(update) => {
            let expected = crate::identity::member_id_of_sender(proposal.sender(), group)
                .ok_or_else(|| {
                    EngineError::InvalidAccountIdentityProof(
                        "standalone Update proposal has no authenticated member sender".into(),
                    )
                })?;
            validate_leaf_account_identity_proof_for_member(
                update.leaf_node(),
                ciphersuite,
                &expected,
                profile,
                required_proofs,
                "standalone Update proposal",
            )?;
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn account_identity_proof_capability() -> ExtensionType {
    ExtensionType::Unknown(ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE)
}

fn encode_proof(proof: &AccountIdentityProof) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(LEGACY_ACCOUNT_IDENTITY_PROOF_VERSION);
    out.extend_from_slice(&proof.request.ciphersuite.to_be_bytes());
    out.extend_from_slice(&proof.request.signature_scheme.to_be_bytes());
    out.extend_from_slice(&proof.request.account_identity);
    out.extend_from_slice(&(proof.request.mls_signature_public_key.len() as u16).to_be_bytes());
    out.extend_from_slice(&proof.request.mls_signature_public_key);
    out.extend_from_slice(&proof.signature);
    out
}

fn decode_legacy_proof(bytes: &[u8]) -> Result<AccountIdentityProof, EngineError> {
    let mut cursor = bytes;
    let version = read_u8(&mut cursor, "version")?;
    if version != LEGACY_ACCOUNT_IDENTITY_PROOF_VERSION {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "unsupported proof version {version}"
        )));
    }
    let ciphersuite = read_u16(&mut cursor, "ciphersuite")?;
    let signature_scheme = read_u16(&mut cursor, "signature scheme")?;
    let account_identity = read_exact(&mut cursor, 32, "account identity")?.to_vec();
    let key_len = read_u16(&mut cursor, "MLS signature key length")? as usize;
    let mls_signature_public_key =
        read_exact(&mut cursor, key_len, "MLS signature public key")?.to_vec();
    let signature_bytes = read_exact(&mut cursor, SCHNORR_SIGNATURE_LEN, "signature")?;
    if !cursor.is_empty() {
        return Err(EngineError::InvalidAccountIdentityProof(
            "proof has trailing bytes".into(),
        ));
    }
    let mut signature = [0_u8; SCHNORR_SIGNATURE_LEN];
    signature.copy_from_slice(signature_bytes);
    Ok(AccountIdentityProof {
        request: AccountIdentityProofRequest {
            account_identity,
            mls_signature_public_key,
            ciphersuite,
            signature_scheme,
            created_at: 0,
            protocol_profile: ProtocolProfile::Legacy,
        },
        signature,
    })
}

fn read_u8(cursor: &mut &[u8], field: &str) -> Result<u8, EngineError> {
    if cursor.is_empty() {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "proof missing {field}"
        )));
    }
    let value = cursor[0];
    *cursor = &cursor[1..];
    Ok(value)
}

fn read_u16(cursor: &mut &[u8], field: &str) -> Result<u16, EngineError> {
    let bytes = read_exact(cursor, 2, field)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_exact<'a>(cursor: &mut &'a [u8], len: usize, field: &str) -> Result<&'a [u8], EngineError> {
    if cursor.len() < len {
        return Err(EngineError::InvalidAccountIdentityProof(format!(
            "proof {field} is truncated"
        )));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::FinalizeEvent;
    use openmls::prelude::CredentialType;

    struct FixedSigner([u8; 64]);

    impl AccountIdentityProofSigner for FixedSigner {
        fn sign_account_identity_proof(
            &self,
            _request: &AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            Ok(self.0)
        }
    }

    fn request(keys: &nostr::prelude::Keys, leaf_key: &[u8]) -> AccountIdentityProofRequest {
        AccountIdentityProofRequest {
            account_identity: keys.public_key().to_bytes().to_vec(),
            mls_signature_public_key: leaf_key.to_vec(),
            ciphersuite: 1,
            signature_scheme: 0x0807,
            created_at: 0,
            protocol_profile: ProtocolProfile::Legacy,
        }
    }

    #[test]
    fn legacy_proof_event_remains_the_deployed_zero_timestamp_shape() {
        let keys = nostr::prelude::Keys::generate();
        let request = request(&keys, b"leaf-key");
        let event = request.proof_event().unwrap();

        assert_eq!(event.pubkey, keys.public_key());
        assert_eq!(event.kind, Kind::Custom(ACCOUNT_IDENTITY_PROOF_EVENT_KIND));
        assert_eq!(event.created_at, Timestamp::zero());
        assert_eq!(event.content, "");
        assert!(event.id.is_some());
        assert_eq!(
            event
                .tags
                .iter()
                .map(|tag| tag.as_slice().to_vec())
                .collect::<Vec<_>>(),
            vec![
                vec!["d", "marmot.account-identity-proof.v2"],
                vec!["extension", "0xf2f1"],
                vec!["version", "2"],
                vec!["ciphersuite", "1"],
                vec!["signature_scheme", "2055"],
                vec!["mls_signature_key", "6c6561662d6b6579"],
            ]
        );
    }

    #[test]
    fn current_proof_event_is_the_exact_kind_450_spec_shape() {
        let keys = nostr::prelude::Keys::generate();
        let request = AccountIdentityProofRequest::current(
            keys.public_key().to_bytes(),
            [0xAB; 32],
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            SignatureScheme::ED25519,
            1_721_234_567,
        );

        let event = request.proof_event().unwrap();

        assert_eq!(event.pubkey, keys.public_key());
        assert_eq!(event.kind, Kind::Custom(ACCOUNT_IDENTITY_PROOF_EVENT_KIND));
        assert_eq!(event.created_at, Timestamp::from_secs(1_721_234_567));
        assert_eq!(event.content, ACCOUNT_IDENTITY_PROOF_CONTENT);
        let tags: Vec<Vec<String>> = event
            .tags
            .iter()
            .map(|tag| tag.as_slice().to_vec())
            .collect();
        assert_eq!(
            tags,
            vec![
                vec!["d".into(), ACCOUNT_IDENTITY_PROOF_DOMAIN.into()],
                vec!["component".into(), "0x8009".into()],
                vec!["ciphersuite".into(), "0x0001".into()],
                vec!["signature_scheme".into(), "0x0807".into()],
                vec!["mls_signature_key".into(), "ab".repeat(32)],
            ]
        );
    }

    #[test]
    fn current_proof_rejects_zero_and_out_of_range_timestamps() {
        let keys = nostr::prelude::Keys::generate();
        for created_at in [0, 9_007_199_254_740_992] {
            let request = AccountIdentityProofRequest::current(
                keys.public_key().to_bytes(),
                [0xAB; 32],
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                SignatureScheme::ED25519,
                created_at,
            );
            assert_eq!(
                request.proof_event().unwrap_err(),
                "current proof timestamp must be in 1..=9007199254740991"
            );
        }
        for created_at in [1, 9_007_199_254_740_991] {
            let request = AccountIdentityProofRequest::current(
                keys.public_key().to_bytes(),
                [0xAB; 32],
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                SignatureScheme::ED25519,
                created_at,
            );
            assert_eq!(
                request.proof_event().unwrap().created_at.as_secs(),
                created_at
            );
        }
    }

    #[test]
    fn current_proof_matches_the_adopted_signing_vector() {
        let account_identity =
            hex::decode("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
                .unwrap();
        let mls_signature_key: Vec<u8> = (0_u8..32).collect();
        let signature: [u8; 64] = hex::decode(
            "c5315d3c85b9d4907cb03395a2a97b3ba2eab393f8e45b13a5d5233acedac60a\
             51d2a295e1b1b5ee372d18a49bdb8041a7dba9dedce722c7c6f712f78bbdfb5d",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let request = AccountIdentityProofRequest::current(
            account_identity.clone(),
            mls_signature_key.clone(),
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            SignatureScheme::ED25519,
            1_700_000_000,
        );
        assert_eq!(
            hex::encode(request.proof_event_id().unwrap()),
            "b7e9a15dd85990fb0f49c33db3cc9875f73986207b038404ceb6b7fec4e0af6b"
        );

        let component = account_identity_proof_component(
            &account_identity,
            &mls_signature_key,
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            SignatureScheme::ED25519,
            1_700_000_000,
            &FixedSigner(signature),
        )
        .unwrap();
        assert_eq!(
            hex::encode(component),
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9\
             000000006553f100\
             c5315d3c85b9d4907cb03395a2a97b3ba2eab393f8e45b13a5d5233acedac60a\
             51d2a295e1b1b5ee372d18a49bdb8041a7dba9dedce722c7c6f712f78bbdfb5d"
        );
    }

    #[test]
    fn proof_signature_must_match_the_exact_request_event() {
        let keys = nostr::prelude::Keys::generate();
        let original = request(&keys, b"leaf-key-a");
        let tampered = request(&keys, b"leaf-key-b");
        let signed_tampered = tampered.proof_event().unwrap().finalize(&keys).unwrap();

        assert_eq!(
            original
                .signature_from_signed_event(signed_tampered)
                .unwrap_err(),
            "signed proof event does not match proof request"
        );
        let other_keys = nostr::prelude::Keys::generate();
        let other_request = request(&other_keys, b"leaf-key-a");
        let other_signed = other_request
            .proof_event()
            .unwrap()
            .finalize(&other_keys)
            .unwrap();
        assert_eq!(
            original
                .signature_from_signed_event(other_signed)
                .unwrap_err(),
            "proof event signer does not match account identity"
        );
    }
    #[test]
    fn signed_legacy_proofs_bind_each_leaf_field_and_require_exact_framing() {
        use openmls::prelude::{Capabilities, CredentialWithKey, KeyPackage};
        use openmls_basic_credential::SignatureKeyPair;
        let keys = nostr::prelude::Keys::generate();
        let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        let valid = AccountIdentityProofRequest::new(
            keys.public_key().to_bytes().to_vec(),
            signer.to_public_vec(),
            suite,
            suite.signature_algorithm(),
        );
        let encode_signed = |request: AccountIdentityProofRequest| {
            let event = request.proof_event().unwrap().finalize(&keys).unwrap();
            let signature = request.signature_from_signed_event(event).unwrap();
            encode_proof(&AccountIdentityProof { request, signature })
        };
        let leaf_with = |raw: Vec<u8>| {
            KeyPackage::builder()
                .leaf_node_capabilities(Capabilities::new(
                    None,
                    Some(&[suite]),
                    Some(&[account_identity_proof_capability()]),
                    None,
                    Some(&[CredentialType::Basic]),
                ))
                .leaf_node_extensions(
                    Extensions::single(Extension::Unknown(
                        ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE,
                        UnknownExtension(raw),
                    ))
                    .unwrap(),
                )
                .build(
                    suite,
                    &provider,
                    &signer,
                    CredentialWithKey {
                        credential: BasicCredential::new(keys.public_key().to_bytes().to_vec())
                            .into(),
                        signature_key: signer.public().into(),
                    },
                )
                .unwrap()
                .key_package()
                .leaf_node()
                .clone()
        };
        let raw = encode_signed(valid.clone());
        let leaf = leaf_with(raw.clone());
        assert_eq!(
            validate_leaf_account_identity_proof(&leaf, suite).unwrap(),
            ProtocolProfile::Legacy
        );
        for (change, expected) in [
            (
                0,
                "proof MLS signature key does not match leaf signature key",
            ),
            (1, "proof ciphersuite does not match expected ciphersuite"),
            (2, "proof signature scheme does not match ciphersuite"),
        ] {
            let mut request = valid.clone();
            match change {
                0 => request.mls_signature_public_key = vec![0x55; 32],
                1 => request.ciphersuite = 2,
                2 => request.signature_scheme = 0x0403,
                _ => unreachable!(),
            }
            // The account signature is valid for the deliberately different binding.
            // Skipping that binding guard must therefore admit the leaf.
            let leaf = leaf_with(encode_signed(request));
            assert!(matches!(validate_leaf_account_identity_proof(&leaf, suite),
                Err(EngineError::InvalidAccountIdentityProof(reason)) if reason == expected));
        }
        let mut wrong_version = raw.clone();
        wrong_version[0] = 3;
        let mut trailing = raw.clone();
        trailing.push(0);
        for (bytes, expected) in [
            (wrong_version, "unsupported proof version 3"),
            (trailing, "proof has trailing bytes"),
        ] {
            assert!(
                matches!(validate_leaf_account_identity_proof(&leaf_with(bytes), suite),
                Err(EngineError::InvalidAccountIdentityProof(reason)) if reason == expected)
            );
        }
        for (len, field) in [
            (0, "missing version"),
            (1, "ciphersuite is truncated"),
            (3, "signature scheme is truncated"),
            (5, "account identity is truncated"),
            (37, "MLS signature key length is truncated"),
            (39, "MLS signature public key is truncated"),
            (71, "signature is truncated"),
            (raw.len() - 1, "signature is truncated"),
        ] {
            assert!(matches!(decode_legacy_proof(&raw[..len]),
                Err(EngineError::InvalidAccountIdentityProof(reason)) if reason == format!("proof {field}")));
        }
    }

    const TEST_SK_3_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000003";
    const TEST_PQ_PUBKEY_HEX: &str = concat!(
        "2d28da01cec6d10754dbbfefd1edfdfbdec86323322ec8758374b97a928be376",
        "30b0b26695498fc91cc136a7d6ce54231669f323025cb9c1b5c854e22a605bd5",
        "c6a4269bea4da787abe376e458a43713563c9beb5bb03b0107819e9e1e3e54e1",
        "cbce1aaed51f1b89cd72f8904fd88dee86c0f9ea0cb666ec852e999264df1c48",
        "b8698b83118f37eeb550f49524d6c026173ff8a4ec66130ddac47e1a795befb9",
        "bc2f309e6620061986dc3fce195e9607388a571c25825d60697fa4a4c95b25dc",
        "1a1a7f5bef64dc8f025205f6800837867290f2951a840b2d9b766d1062845186",
        "2ddd9fe599aaf4e19aaa7a9d9c1d4f1271b2b49ea94d0bdb453ac01172b6629a",
        "1d5f824640c3734ade3571764a0f038372856fcede8ebe28659e3279ed2446d5",
        "60f455e3f00c79708c054fdf7c295c98ab1f07e3461a1376e5bd1463f1872720",
        "7dfbf0e821789d0de8739f6584c1b308ffc375d374f6f64742b2092309b33643",
        "e5a6b54058aa46cbd9aa1317b8fd3df7341d6bc1898b041c8ed67260844b6e3a",
        "865c44461967a61ec4ae26066be269f582c122c82e65e7180a26ecd083aa44ac",
        "b5f88a4c68c345eaa35fad4c348e05f1a80d1e867172876b08352924c1a88e5d",
        "7f4509cdb66c70c29581059e7029445225a2708a8cc990fd2d94ff79deaacbe0",
        "41d3c2c0b9802a14ffe80add0f9df2834c84fefb78d17b173575c38632fe40f7",
        "c9a4815b2897af7b23bc1da7e04e3886bc9028d6b50a7739a82440ec8ac789f9",
        "be5c0def786c47bf0a1c80155631f8e04fae1bd60fe6baee598815919b98a3b0",
        "5c10eba2af20744794dd7d997b6fd2a0563bffaa2fe7d5fed40ffcc9af0f0cb4",
        "1057d4450ef9b78a24fdaa7ae5fa7c9f1ac1ed978cc0c338115d1dcd89460a98",
        "43bad3bbe9ba74bbc9d424cb2242d868d0390682270598cbc161c1b13f84d9f4",
        "e820f4dce5996573da9718d8503f4142f0a25233183c77dd63538b6bd4e7b75f",
        "bab7f24024aa48b92fa95bdfc8e27f6f2c117e0a5d54bae917cc847cccb9ff20",
        "86bc3825b18717ac02f52e07fe6d0f64c64bd04950ebec4dd8ce0a9140703a7d",
        "5211d8a33e428a433f6eb20ac4f77d96d2c1b4014524230dbb9dd9cd54d00fcc",
        "bcd037513d13155abec007ed642e6e41bd7c715e85c3c8eb79bb072d8fa44fdd",
        "46eed9db5088c1a305b8f2096979663ff829571428e5e6b2726c1b81e7dcb49f",
        "f69841f417a12626d670a233df42d2cc53dd8f5b6858cb3d19b3040351f7ad55",
        "61f416ab597dc70647fcffb2727c8a449fbb65a054fbc892e6cf090e2522c482",
        "8282a8bb2a5bdab539dd5ee879a13f7ed182348ce567cc7163b33681ee23d246",
        "2213b9177e18d184847ea36f5f35a0992555dcfe95c14e89b040027e418286f6",
        "5aeb037bb7ab02dfe4bd83a5afdb77ae42c4d5efde0a6a99d365ef251bff17f6",
        "27868e3e36a943fe5508e8008640c9f218f60be9679c633008af6978ea9ceb68",
        "c9b6fcd1b25a6ebcf1fbe07b41149bf9f59dc1af3e903014fdb7751cc6ea7b41",
        "a4a431d09adba5c21e8ad736604720e1e922a6c94fea39133eedf6a9ec4db431",
        "fe9a52e6259d83a0950848f5ff6e276de98e8d32bd01deb87c53745c5bba638d",
        "c58700b9f4a8bc34563080ccf3eb04edc6936a9ecccf91dbc458eb687685999d",
        "fa3ee9262192a8ef1dbba0f9eb33913828720eefeb72a18f82a856c56f3d92af",
        "82269b23bbc7ab422441a0f9b4f10367602e05348c4c5132dc8c88c565a4a60c",
        "c3425aeba04b3700689dec33f2580c7f0bb8892d7b9d90a8028b124fb77623f8",
        "5d26f4a68770279b90d9ca1c28b85a08e71e7e3667f5eaed2ec9900ea25a64d7"
    );
    const FIXTURE1_PQ_SIG_HEX: &str = concat!(
        "7900347fcf0060ce831b03acec01a43ae4fbf1dd6b49ff5d8af172f175b7c00c",
        "7155bdfc7fe60c470409a5e8d7602abc795d5b96ac6baeff83e08e570002d8fd",
        "249e9f5c01937d2cdb74204ca542804cc6542ea90dd9ab7068b0113daf2156bb",
        "dbc15617dc84bb039148cdddb90b0725639255629c31c163147b5c75a311a959",
        "2d3124414023d5d4a2ad08c3343c22af217e6136db5d6d98fd216611ce2fd4b3",
        "611c745b428d6758e4fe84fad2df32c9190f5700030f852b57d5e6b0fe07451d",
        "2863933a4d9af17c62b53228568aa3162198977a1191404e4db816f0bed51456",
        "ddfddbf25f3861acc51025d57f0e8a0d70904aa93c24c1515df04b90356062f0",
        "37168565959bc5cdd939c87008f9a37f4cb6f1bc491aca4b9d07d2870102e524",
        "b875308f7dc0fc35651188cd412d467bdce5b6cacf51edb0b0429311b21e88d7",
        "52f551b575b40f1b7eef566380d5d0f4cc96440669fee2e52f2b2949031943a7",
        "0841eb071f0d76940ace4135cffa4b4e5ad88b06d0b220ed362b8780d2099887",
        "5b3bb0b2df48692d5050cac09c111fe82e7b35548ff0bc0c2a151de2ca816d06",
        "d886c3eda2aa7eb9a5e36e7cb40f1630cc3a11cdf715a4dcae7b6f59f2939d74",
        "4bf8137c7f3e4e1d2e4119d942fcfc49d1cadee9d894b422eb938ddd6b78c91c",
        "3a515c6c821814fafe916600a08c2d1b938b816623ec79e4686dcc39ae58c9c2",
        "0e38a2936c22475d12f0e8c16278c91a3420357c862e3a01e63081cc266c09b4",
        "c933571457aa03944392c476bb7a6461d174fc6480e746289403e6982d55c558",
        "35255a22f231b0402ba082e2676b1cb9989397a8fd8c51863b35db314c7df477",
        "5e2646feaaf130e819e46e7aa555daa013aba994eb517172d2b37584b740db32",
        "45a113723a24d4344735ff3d45e388cb3124a0a1d3fe318dd818d36cadcba225",
        "1abbae280319af039fe81b8cd4f2da41d579ce47d6d6cdf1ebc2bc33ef181762",
        "1248f9a8ed35682841889de514f2f69a5c2c9ac045ca6802df83ac6bb09f4b29",
        "184af2c452d8d39fe33dedadc26d79a855ecb9e6821a423b43bf639a852610e9",
        "b33bebdd103ff1cee01b58e11d5d53bc8157a0ac6fb571f8d4111fde250391e4",
        "d8176c23c53f35e14cc011a226fe7dfea479cef7b834fa34a8e52a3a46efbdcf",
        "2383d00bd81727710836620cf36fe76afdcf06727ecefb6f8226c6aa90656982",
        "cdc439d2337b48169b25da7083857b5c18c932459d63efff5d214bdeb39dbe76",
        "a7ee7a9d01222609f52d133e5ce3d825b0318e93759758eaf2d4286ea7693536",
        "061154edd2edef60f127014dbbd8bf0f41385f0b267344acce0261c16b62cbd2",
        "09d0968aac16d3818709d4f0b806a320826026bd0fb63bb5b7d1c86b96cbb3a9",
        "f35e9d7de9bf34f1ba6550838cfa97cd1aadaffe3ba594a7aafb538134f9ce78",
        "9efa516ab40514c0482c58e0ed19816c6ef5fdc7c7005824443d9ada1c36281f",
        "f23b7b54c794a79563892f004003e71aedf227d3784b282af9a523b478a7d392",
        "ae85c10847f9465a29d920411aea8fcb89196a1800a63927dce11731a221b619",
        "e89e9f4da654be5092a9721cce76c2a69c672fe5de03dc8310735ff569e60366",
        "83fc322c26acf565907d3aa0c807c1f823ed6fcbd5d656315be4b510e58c2d6c",
        "f23c6c5fbb294f853d03f290a6cb148f48b09945818199068e1f2646c7a0e3f6",
        "85aed5c6ccb6ef36172bfbc560df2a898f7d20bba9c10f71c124084239e0e884",
        "f3f746d2262ba1df368f7452e675de726605c658e7ee695be2d75b267ee68d11",
        "93ab8c296e88bc289819400b0f65b0f5d5c2cdccc5177d482ee40133e9d47fc5",
        "dadbbb2271ad4a08cf284a17377f8cfb88ff53753588875bfd74fad2b193ec75",
        "7352b110158f47f5847f9cdd9953c58a9bd9cf8f77f4b7e60a094d4f0ac794a3",
        "a818509cc48cd46bbd440a0ef3bb4e04526fc7bd4ed88646a25aadbbb202cd07",
        "907f41e2f85317e8ce16df33372caff497d951c1f7c01529556518385707e9a4",
        "405a570e8cf87e2aec5eaa135a4d501dca4eb5022cbe978d70e26fa9e6871f25",
        "420e1b23db6407f385a63f5a5cebb7e1b281e4d784d54808f660df894f79242a",
        "03f989951c424e8505586664a01a8ab2f214f8072f2609358e509d589b96b5a2",
        "52c20bc26e9a4f50e1cadf9cf5f1b8b5987c0f1661c7e00515f496f1dd630b85",
        "d64a743c5d91af0cc09e82ee121827d22d15a64a55d1f54c4740564eb7c532ce",
        "de5b23634bdd2e845261054056b6220bebe8e17ecdffa55a087dff18fc80016e",
        "0a050a733070b0989087784c6b4e6baeee03a1d862f86e7872308a084dab2a62",
        "33bac7168e71dd63af69c9ac99ab4376d864a53e04e06dcb63fc87c107501552",
        "aef97a12326e3dfd174966dca9d9140d49631bec7579da28e2d733639e3cc707",
        "da31c9c1533be9cbde46a88f43cc653d5c521a447cd1aff7aeb995af936746bb",
        "14f1041795313527898af7e6f85f7bbf418edcfe98a72fd5e4d3cd031494840c",
        "45a9976b742b2a6e6c05b67de07b12d6daa200e91b0895e55f7e59bdd6ac1f6e",
        "99b76a06d7cf5da250dec29b8f0b6af323d971afcbd151d1c8435053d861e7c9",
        "6855944cd14cdb86be3170ad476e2c9d6993050aa4ec9696c01d0f5c52d62e0d",
        "37ee1dc6dee0940f2dad04623a8bf4ba55e3a20b76bcbaac40c6066bcc3d36a9",
        "6abadff693c80af0bc8667d5445c06d0be646bc5011439b5bbaa36bc7490847b",
        "780dd1260eb91fa5630292f511a443bb1d347fb97cb9f88b6a3208097129f8d2",
        "54068792665610e3a8dcaf052ef2f4a2d0636ac89dcaf6d5b82bf578e01efaa5",
        "13181c00c747898853225d6012f1e91bf173bd03ccbd4c5dd41008f0b41b396a",
        "7d595cdbc4923b76c882d4fa3b245507361306aaf475f1b244d33e101b6040b6",
        "04e306a6331d22653de8e14417ded940e3bcc2651a19f59c5b9ae8b383044c37",
        "3313247c30e638e5c3d0e328607685fc925767382e1c892a3e353a5ea14577e1",
        "b5713af4edf44edcf9e2ee895a18098891857bf5bf45c6ea2e6f0bf2909a7453",
        "c282737afb1e98e18a563a11038a7a0f77ceb55f12deb2d344a6826501b0ef1a",
        "3af040d6fc01edb5a2535f536d214e2c65de29191b7b4d3ff6f445ed97a80da6",
        "249b3945b0d58fd515034858a6337e8c89a53daa47e4a4a037de05f397fc6902",
        "f02c6ec0e3908d57df145979e94402b5b357a009f9597e0d7d15d5901788ec20",
        "c4f9202438cf905a87aab007bdd8ecf96b716bd735e32c933dc5ee7e32c59fc2",
        "0409131e1f2944474a737c8897b0bac0c2c9f7021d4c506573798b8e9da3a9cf",
        "dffc001b1d6777919ca2a9c8cfdce2e8fe0207090c3a5b6571748099b4b6babb",
        "bcc0d9dae0eafcfeff0000000000000013223149"
    );

    fn kat_pq_keypair() -> MlDsa44ProofKeyPair {
        let mut seed = [0_u8; 32];
        seed[31] = 1;
        MlDsa44ProofKeyPair::from_seed(seed)
    }

    fn kat_classical_keys() -> nostr::prelude::Keys {
        let secret = nostr::prelude::SecretKey::from_hex(TEST_SK_3_HEX).unwrap();
        nostr::prelude::Keys::new(secret)
    }

    struct DeterministicTestV3Signer {
        signing_key: k256::schnorr::SigningKey,
        pq: MlDsa44ProofKeyPair,
    }

    impl AccountIdentityProofV3Signer for DeterministicTestV3Signer {
        fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
            self.pq.public_key()
        }

        fn sign_classical_v3_proof(
            &self,
            request: &AccountIdentityProofV3Request,
        ) -> Result<[u8; SCHNORR_SIGNATURE_LEN], String> {
            let sig = self
                .signing_key
                .sign_raw(&request.proof_event_id()?, &[0_u8; 32])
                .map_err(|e| format!("{e}"))?;
            Ok(sig.to_bytes())
        }

        fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
            self.pq.sign_deterministic(tbs)
        }
    }

    #[test]
    fn v3_matches_exact_openssl_3510_fixture1_and_fixture2() {
        use sha2::{Digest as _, Sha256};

        let pq = kat_pq_keypair();
        let expected_pq_pubkey: [u8; ML_DSA_44_PUBLIC_KEY_LEN] =
            hex::decode(TEST_PQ_PUBKEY_HEX).unwrap().try_into().unwrap();
        assert_eq!(pq.public_key(), expected_pq_pubkey);
        assert_eq!(
            hex::encode(pq_pubkey_hash(&pq.public_key())),
            "40e1dc0c5dabf496225cf8d8883d1862c899d15c4956c4805d52ec028fca5eee"
        );

        let keys = kat_classical_keys();
        let sk_bytes: [u8; 32] = hex::decode(TEST_SK_3_HEX).unwrap().try_into().unwrap();
        let signing_key = k256::schnorr::SigningKey::from_bytes((&sk_bytes).into()).unwrap();
        assert_eq!(
            keys.public_key().to_hex(),
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
        );
        let created_at = 1_796_000_000_u64;
        let signer = DeterministicTestV3Signer {
            signing_key,
            pq: pq.clone(),
        };

        // Fixture 1: 0x0001 / Ed25519 leaf (000102..1f)
        let suite1 = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let leaf_key1: Vec<u8> = (0_u8..32).collect();
        let req1 = AccountIdentityProofV3Request::new(
            keys.public_key().to_bytes(),
            leaf_key1.clone(),
            suite1,
            SignatureScheme::ED25519,
            created_at,
            pq.public_key(),
        );
        let unsigned1 = req1.proof_event().unwrap();
        assert_eq!(unsigned1.kind, Kind::Custom(490));
        assert_eq!(
            unsigned1.id.unwrap().to_hex(),
            "209e3a3219fe0bf441f32e636a8abe454c06f92e62c28807fd51243d31c66861"
        );
        let expected_sig1 = "1b95e1561b54e222fd765bfea5ee18857f817d073a0562b8de0aca13acb60c1f\
             a6939b5cac14016148e894e9c7cebdb7cef8968544464296f1eb336dcaee5314";
        let payload1 = account_identity_proof_v3_component(
            &keys.public_key().to_bytes(),
            &leaf_key1,
            suite1,
            SignatureScheme::ED25519,
            created_at,
            &signer,
        )
        .unwrap();
        assert_eq!(payload1.len(), 3836);
        let decoded1 = decode_account_identity_proof_v3(&payload1).unwrap();
        assert_eq!(
            hex::encode(decoded1.classical_proof.signature),
            expected_sig1
        );
        assert_eq!(hex::encode(decoded1.pq_signature), FIXTURE1_PQ_SIG_HEX);
        assert_eq!(
            hex::encode(Sha256::digest(decoded1.pq_signature)),
            "b9ddd130f2fba496aa518c4ee4cefe46938537d7941a36cddbed0d1d279c17bf"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&payload1)),
            "b2f23227816a8118687809f4d66e4568bdd3427f160f2ba20b0e90bf27c6bfd7"
        );
        validate_v3_proof_for_key(&payload1, &keys.public_key().to_bytes(), &leaf_key1, suite1)
            .unwrap();

        // Fixture 2: 0x0020 / ML-DSA-44 leaf (0x11 * 1312)
        let suite2 = Ciphersuite::try_from(0x0020_u16).unwrap();
        let leaf_key2 = vec![0x11_u8; 1312];
        let req2 = AccountIdentityProofV3Request::new(
            keys.public_key().to_bytes(),
            leaf_key2.clone(),
            suite2,
            SignatureScheme::MLDSA44,
            created_at,
            pq.public_key(),
        );
        let unsigned2 = req2.proof_event().unwrap();
        assert_eq!(
            unsigned2.id.unwrap().to_hex(),
            "623f172070a38aafcf6ffaa16437d1902e978f9fdb8fe1e01434c37d3ffae4a6"
        );
        let expected_sig2 = "2e2f2c462b4095b5722caa941cc76127760611030cb61353e301f096c3737ff4\
             849bbe45043398ebd917a784fcafe294038d262685997b33021a867e083f9849";
        let payload2 = account_identity_proof_v3_component(
            &keys.public_key().to_bytes(),
            &leaf_key2,
            suite2,
            SignatureScheme::MLDSA44,
            created_at,
            &signer,
        )
        .unwrap();
        assert_eq!(payload2.len(), 3836);
        let decoded2 = decode_account_identity_proof_v3(&payload2).unwrap();
        assert_eq!(
            hex::encode(decoded2.classical_proof.signature),
            expected_sig2
        );
        assert_eq!(
            hex::encode(Sha256::digest(decoded2.pq_signature)),
            "4c3b37545e87f7ecb0c744e65118f5c74d61199697d61ce07f53f5eb33711dca"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&payload2)),
            "94ea46c6d0471333af40e98eb49c072117e8423ea2e3b2d645b1e662bb873b99"
        );
        validate_v3_proof_for_key(&payload2, &keys.public_key().to_bytes(), &leaf_key2, suite2)
            .unwrap();
    }

    #[test]
    fn v3_hedged_signing_and_negative_crypto_validation() {
        struct FixedEntropy(u8);
        impl EntropySource for FixedEntropy {
            fn fill_bytes(&self, dest: &mut [u8]) {
                dest.fill(self.0);
            }
        }

        let keys = kat_classical_keys();
        let pq = kat_pq_keypair();
        let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let leaf_key: Vec<u8> = (0_u8..32).collect();
        let created_at = 1_796_000_000_u64;
        let req = AccountIdentityProofV3Request::new(
            keys.public_key().to_bytes(),
            leaf_key.clone(),
            suite,
            SignatureScheme::ED25519,
            created_at,
            pq.public_key(),
        );
        let tbs = req.tbs_bytes().unwrap();

        let hedged_a = pq.sign_hedged(&tbs, &FixedEntropy(0x01)).unwrap();
        let hedged_b = pq.sign_hedged(&tbs, &FixedEntropy(0x02)).unwrap();
        assert_ne!(hedged_a, hedged_b);
        verify_ml_dsa_44_v3_signature(&pq.public_key(), &tbs, &hedged_a).unwrap();
        verify_ml_dsa_44_v3_signature(&pq.public_key(), &tbs, &hedged_b).unwrap();

        // Build full 3,836-byte payload from Fixture 1 for mutation tests.
        let sk_bytes: [u8; 32] = hex::decode(TEST_SK_3_HEX).unwrap().try_into().unwrap();
        let signing_key = k256::schnorr::SigningKey::from_bytes((&sk_bytes).into()).unwrap();
        let signer = DeterministicTestV3Signer {
            signing_key,
            pq: pq.clone(),
        };
        let valid_payload = account_identity_proof_v3_component(
            &keys.public_key().to_bytes(),
            &leaf_key,
            suite,
            SignatureScheme::ED25519,
            created_at,
            &signer,
        )
        .unwrap();

        // Non-canonical HintBitUnpack padding: in Fixture 1, hint offset starts at 32 + 4*576 = 2336;
        // omega=80, cuts start at 2336+80=2416. The last cut (byte 2419) is < 80, so slot index 78
        // (byte 2336+78) lies after max_cut and must be 0x00 in valid encodings.
        let mut non_zero_hint_pad = valid_payload.clone();
        let sig_start = 104 + ML_DSA_44_PUBLIC_KEY_LEN;
        non_zero_hint_pad[sig_start + 2336 + 78] = 0x01;
        assert!(
            validate_v3_proof_for_key(
                &non_zero_hint_pad,
                &keys.public_key().to_bytes(),
                &leaf_key,
                suite,
            )
            .is_err()
        );

        // Hint cut decreasing (cuts[3] < cuts[2]) violates canonical HintBitUnpack.
        let mut bad_cuts = valid_payload.clone();
        bad_cuts[sig_start + 2416 + 3] = 0x00;
        assert!(
            validate_v3_proof_for_key(&bad_cuts, &keys.public_key().to_bytes(), &leaf_key, suite)
                .is_err()
        );

        // Wrong PQ signature bitflip in c_tilde.
        let mut flipped_c_tilde = valid_payload.clone();
        flipped_c_tilde[sig_start] ^= 0xff;
        assert!(
            validate_v3_proof_for_key(
                &flipped_c_tilde,
                &keys.public_key().to_bytes(),
                &leaf_key,
                suite,
            )
            .is_err()
        );

        // Classical kind-490 signature bitflip.
        let mut flipped_classical = valid_payload.clone();
        flipped_classical[50] ^= 0xff;
        assert!(
            validate_v3_proof_for_key(
                &flipped_classical,
                &keys.public_key().to_bytes(),
                &leaf_key,
                suite,
            )
            .is_err()
        );

        // Wrong leaf key fails both kind-490 and ML-DSA-44 verification.
        assert!(
            validate_v3_proof_for_key(
                &valid_payload,
                &keys.public_key().to_bytes(),
                &[0x99; 32],
                suite
            )
            .is_err()
        );

        // Wrong context string (empty ctx) fails verify_ml_dsa_44_v3_signature.
        let empty_ctx_sig: [u8; ML_DSA_44_SIGNATURE_LEN] = pq
            .signing_key
            .expanded_key()
            .sign_deterministic(&tbs, b"")
            .unwrap()
            .encode()
            .as_slice()
            .try_into()
            .unwrap();
        assert!(verify_ml_dsa_44_v3_signature(&pq.public_key(), &tbs, &empty_ctx_sig).is_err());

        // Weak / small-order Ed25519 points must be rejected before minting or verifying a V3 proof.
        for weak_ed25519 in [vec![0_u8; 32], {
            let mut id_pt = vec![0_u8; 32];
            id_pt[0] = 1;
            id_pt
        }] {
            assert!(
                validate_mls_signature_key_for_v3(suite, &weak_ed25519).is_err(),
                "weak Ed25519 key must be rejected"
            );
            assert!(
                account_identity_proof_v3_component(
                    &keys.public_key().to_bytes(),
                    &weak_ed25519,
                    suite,
                    SignatureScheme::ED25519,
                    created_at,
                    &signer,
                )
                .is_err(),
                "weak Ed25519 key must fail V3 proof generation"
            );
        }

        // Verify direct standalone payload rejection even if signed for a small-order key.
        let weak_key = [0_u8; 32];
        let weak_req = AccountIdentityProofV3Request::new(
            keys.public_key().to_bytes(),
            weak_key,
            suite,
            SignatureScheme::ED25519,
            created_at,
            pq.public_key(),
        );
        let weak_classical_sig = signer.sign_classical_v3_proof(&weak_req).unwrap();
        let weak_tbs = weak_req.tbs_bytes().unwrap();
        let weak_pq_sig = pq.sign_deterministic(&weak_tbs).unwrap();
        let weak_payload = cgka_traits::app_components::encode_account_identity_proof_v3(
            &cgka_traits::app_components::AccountIdentityProofV3 {
                classical_proof: cgka_traits::app_components::MarmotAuthorizationProof {
                    signer_pubkey: keys.public_key().to_bytes(),
                    created_at,
                    signature: weak_classical_sig,
                },
                pq_pubkey: pq.public_key(),
                pq_signature: weak_pq_sig,
            },
        )
        .unwrap();
        assert!(
            validate_v3_proof_for_key(
                &weak_payload,
                &keys.public_key().to_bytes(),
                &weak_key,
                suite
            )
            .is_err(),
            "small-order Ed25519 leaf key must be rejected by standalone verifier"
        );
    }

    #[test]
    fn leaf_carries_required_account_proofs_structure_checks_presence_without_resigning() {
        use cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID;
        use cgka_traits::storage::StorageProvider;
        use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension};
        use openmls::prelude::{Capabilities, CredentialWithKey, KeyPackage};
        use openmls_basic_credential::SignatureKeyPair;

        let crypto = crate::provider::new_crypto();
        let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let provider =
            crate::provider::EngineOpenMlsProvider::<storage_sqlite::SqliteAccountStorage>::new(
                &crypto,
                storage.mls_storage(),
            );
        let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(vec![0x12; 32]).into(),
            signature_key: signer.public().into(),
        };

        let make_kp_leaf = |comps: &[u16], entries: &[(u16, Vec<u8>)]| {
            let mut dict = AppDataDictionary::new();
            dict.insert(
                APP_COMPONENTS_COMPONENT_ID,
                cgka_traits::app_components::encode_components_list(
                    &comps.iter().copied().collect(),
                ),
            );
            for (k, v) in entries {
                dict.insert(*k, v.clone());
            }
            let exts = Extensions::from_vec(vec![Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(dict),
            )])
            .unwrap();
            let caps = Capabilities::new(
                None,
                Some(&[suite]),
                Some(&[ExtensionType::AppDataDictionary]),
                None,
                Some(&[openmls::prelude::CredentialType::Basic]),
            );
            KeyPackage::builder()
                .leaf_node_capabilities(caps)
                .leaf_node_extensions(exts)
                .build(suite, &provider, &signer, cred.clone())
                .unwrap()
                .key_package()
                .leaf_node()
                .clone()
        };

        // Dummy proof payloads suffice for structural verification (no Schnorr/ML-DSA check run).
        let dummy_v2 = (ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, vec![0xaa; 104]);
        let dummy_v3 = (ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, vec![0xbb; 3836]);

        let v2_leaf = make_kp_leaf(
            &[
                APP_COMPONENTS_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ],
            std::slice::from_ref(&dummy_v2),
        );
        let v3_leaf = make_kp_leaf(
            &[
                APP_COMPONENTS_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ],
            std::slice::from_ref(&dummy_v3),
        );
        let dual_leaf = make_kp_leaf(
            &[
                APP_COMPONENTS_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ],
            &[dummy_v2.clone(), dummy_v3],
        );

        let req_v2 = AccountProofSet {
            v2: true,
            v3: false,
        };
        let req_v3 = AccountProofSet {
            v2: false,
            v3: true,
        };
        let req_both = AccountProofSet { v2: true, v3: true };

        validate_leaf_carries_required_account_proofs_structure(
            &v2_leaf,
            ProtocolProfile::Current,
            req_v2,
            "test",
        )
        .unwrap();
        validate_leaf_carries_required_account_proofs_structure(
            &v3_leaf,
            ProtocolProfile::Current,
            req_v3,
            "test",
        )
        .unwrap();
        validate_leaf_carries_required_account_proofs_structure(
            &dual_leaf,
            ProtocolProfile::Current,
            req_both,
            "test",
        )
        .unwrap();

        assert!(
            validate_leaf_carries_required_account_proofs_structure(
                &v2_leaf,
                ProtocolProfile::Current,
                req_v3,
                "test",
            )
            .is_err()
        );
        assert!(
            validate_leaf_carries_required_account_proofs_structure(
                &v3_leaf,
                ProtocolProfile::Current,
                req_v2,
                "test",
            )
            .is_err()
        );

        // A 0x8011 advertisement without its entry is opaque in a group that
        // does not require 0x8011, and fails structurally in one that does.
        let uncoupled = make_kp_leaf(
            &[
                APP_COMPONENTS_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ],
            &[dummy_v2],
        );
        validate_leaf_carries_required_account_proofs_structure(
            &uncoupled,
            ProtocolProfile::Current,
            req_v2,
            "test",
        )
        .unwrap();
        assert!(
            validate_leaf_carries_required_account_proofs_structure(
                &uncoupled,
                ProtocolProfile::Current,
                req_both,
                "test",
            )
            .is_err()
        );
    }

    #[test]
    fn v3_request_rejects_invalid_secp256k1_account_identity() {
        let req = AccountIdentityProofV3Request::new(
            [0xff_u8; 32],
            vec![0x11_u8; 32],
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            SignatureScheme::ED25519,
            1_796_000_000_u64,
            [0x22_u8; ML_DSA_44_PUBLIC_KEY_LEN],
        );
        assert!(req.tbs().is_err());
        assert!(req.tbs_bytes().is_err());
        assert!(req.proof_event().is_err());
        assert!(req.proof_event_id().is_err());
        assert!(req.proof_event_json().is_err());
    }
}

//! Local client identity — per-`SignatureScheme` signers and per-`Ciphersuite`
//! credentials/proofs carried by the engine.
//!
//! Generated lazily per requested ciphersuite and persisted through the
//! configured storage backend so reopened account-device sessions keep the same
//! MLS signing keys and durable kind-450 proofs without generating unused
//! schemes on open.

use cgka_traits::error::EngineError;
use cgka_traits::group::{Group, ProtocolProfile};
use cgka_traits::storage::{
    AccountDeviceSignerBinding, StorageError, StorageProvider as CgkaStorageProvider,
};
use cgka_traits::transport::Timestamp;
use cgka_traits::types::MemberId;
use openmls::extensions::Extensions;
use openmls::group::MlsGroup;
use openmls::prelude::{
    BasicCredential, Credential, CredentialWithKey, LeafNode, LeafNodeIndex, ProcessedMessage,
    ProcessedMessageContent, Sender, SignatureScheme,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::Ciphersuite;
use std::collections::BTreeMap;

/// Bundle of per-`SignatureScheme` signers and per-`Ciphersuite` durable
/// account-identity proofs for the local account-device client.
///
/// Current proofs are durable and retain their signed timestamp across
/// account-device opens. Keys and proofs are generated lazily only for
/// ciphersuites explicitly requested via [`Self::load_or_generate`],
/// [`Self::load_or_generate_for_ciphersuites`], or
/// [`Self::ensure_ciphersuite`].
pub struct Identity {
    default_ciphersuite: Ciphersuite,
    protocol_profile: ProtocolProfile,
    pub(crate) self_id: MemberId,
    signers: BTreeMap<u16, SignatureKeyPair>,
    account_identity_proofs:
        BTreeMap<u16, crate::account_identity_proof::AccountIdentityProofMaterial>,
    account_identity_proofs_v3: BTreeMap<u16, Vec<u8>>,
}

#[derive(Clone, Copy)]
enum StoredProofSlot {
    V2,
    V3,
}

impl Identity {
    /// Load or create an identity with a basic credential whose `identity`
    /// field carries `identity_bytes` (opaque — typically a stable pubkey),
    /// initializing only `ciphersuite`.
    /// A proof signed here is dated `created_at`; a stored proof that still
    /// validates keeps its own timestamp.
    pub fn load_or_generate<S>(
        ciphersuite: Ciphersuite,
        identity_bytes: Vec<u8>,
        storage: &S,
        crypto: &impl OpenMlsCrypto,
        protocol_profile: ProtocolProfile,
        created_at: Timestamp,
        proof_signer: &dyn crate::account_identity_proof::AccountIdentityProofSigner,
    ) -> Result<Self, String>
    where
        S: CgkaStorageProvider,
    {
        Self::load_or_generate_for_ciphersuites(
            ciphersuite,
            &[],
            identity_bytes,
            storage,
            crypto,
            protocol_profile,
            created_at,
            proof_signer,
        )
    }

    /// Load or create an identity initializing `default_ciphersuite` plus each
    /// suite in `extra_ciphersuites`. Strictly lazy: never generates keys or
    /// requests proofs for unrequested ciphersuites.
    #[expect(
        clippy::too_many_arguments,
        reason = "public constructor; each input is a distinct identity, storage or proof dependency"
    )]
    pub fn load_or_generate_for_ciphersuites<S>(
        default_ciphersuite: Ciphersuite,
        extra_ciphersuites: &[Ciphersuite],
        identity_bytes: Vec<u8>,
        storage: &S,
        crypto: &impl OpenMlsCrypto,
        protocol_profile: ProtocolProfile,
        created_at: Timestamp,
        proof_signer: &dyn crate::account_identity_proof::AccountIdentityProofSigner,
    ) -> Result<Self, String>
    where
        S: CgkaStorageProvider,
    {
        Self::load_or_generate_for_ciphersuites_with_v3(
            default_ciphersuite,
            extra_ciphersuites,
            identity_bytes,
            storage,
            crypto,
            protocol_profile,
            created_at,
            Some(proof_signer),
            None,
        )
    }

    /// Load or create an identity initializing `default_ciphersuite` plus each
    /// suite in `extra_ciphersuites`, optionally including hybrid post-quantum
    /// `0x8011` (`AccountIdentityProofV3Signer`) proofs.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal constructor; pairs optional classical v2 and hybrid v3 account-proof signers"
    )]
    pub(crate) fn load_or_generate_for_ciphersuites_with_v3<S>(
        default_ciphersuite: Ciphersuite,
        extra_ciphersuites: &[Ciphersuite],
        identity_bytes: Vec<u8>,
        storage: &S,
        crypto: &impl OpenMlsCrypto,
        protocol_profile: ProtocolProfile,
        created_at: Timestamp,
        proof_signer: Option<&dyn crate::account_identity_proof::AccountIdentityProofSigner>,
        v3_signer: Option<&dyn crate::account_identity_proof::AccountIdentityProofV3Signer>,
    ) -> Result<Self, String>
    where
        S: CgkaStorageProvider,
    {
        // foundation/identity.md: the local Marmot identity is a 32-byte x-only
        // secp256k1 public key. Reject anything else before it can become a
        // credential other clients would also reject.
        validate_credential_identity(&identity_bytes).map_err(|e| e.to_string())?;
        if protocol_profile == ProtocolProfile::Legacy && proof_signer.is_none() {
            return Err(
                "legacy protocol profile requires an account identity proof v2 signer".into(),
            );
        }
        if proof_signer.is_none() && v3_signer.is_none() {
            return Err("at least one account identity proof signer (v2 or v3) is required".into());
        }
        let self_id = MemberId::new(identity_bytes);
        let mut identity = Self {
            default_ciphersuite,
            protocol_profile,
            self_id,
            signers: BTreeMap::new(),
            account_identity_proofs: BTreeMap::new(),
            account_identity_proofs_v3: BTreeMap::new(),
        };
        identity.ensure_ciphersuite_with_v3(
            default_ciphersuite,
            storage,
            crypto,
            created_at,
            proof_signer,
            v3_signer,
        )?;
        for &suite in extra_ciphersuites {
            identity.ensure_ciphersuite_with_v3(
                suite,
                storage,
                crypto,
                created_at,
                proof_signer,
                v3_signer,
            )?;
        }
        Ok(identity)
    }

    /// Lazily load or generate the MLS signing keypair (keyed by
    /// `ciphersuite.signature_algorithm()`) and durable account-identity proof
    /// (keyed by `ciphersuite`) needed for `ciphersuite`. Persists keys and
    /// proofs through atomic read/merge/write transactions against the latest
    /// stored `AccountDeviceSignerBinding`, while keeping external
    /// `proof_signer` calls strictly outside storage transactions.
    pub fn ensure_ciphersuite<S>(
        &mut self,
        ciphersuite: Ciphersuite,
        storage: &S,
        crypto: &impl OpenMlsCrypto,
        created_at: Timestamp,
        proof_signer: &dyn crate::account_identity_proof::AccountIdentityProofSigner,
    ) -> Result<(), String>
    where
        S: CgkaStorageProvider,
    {
        self.ensure_ciphersuite_with_v3(
            ciphersuite,
            storage,
            crypto,
            created_at,
            Some(proof_signer),
            None,
        )
    }

    pub(crate) fn ensure_ciphersuite_with_v3<S>(
        &mut self,
        ciphersuite: Ciphersuite,
        storage: &S,
        crypto: &impl OpenMlsCrypto,
        created_at: Timestamp,
        proof_signer: Option<&dyn crate::account_identity_proof::AccountIdentityProofSigner>,
        v3_signer: Option<&dyn crate::account_identity_proof::AccountIdentityProofV3Signer>,
    ) -> Result<(), String>
    where
        S: CgkaStorageProvider,
    {
        let scheme: SignatureScheme = ciphersuite.signature_algorithm();
        let scheme_id = scheme as u16;
        let suite_id = u16::from(ciphersuite);
        let want_v2 = proof_signer.is_some();
        let want_v3 = self.protocol_profile == ProtocolProfile::Current && v3_signer.is_some();
        if self.signers.contains_key(&scheme_id)
            && (!want_v2 || self.account_identity_proofs.contains_key(&suite_id))
            && (!want_v3 || self.account_identity_proofs_v3.contains_key(&suite_id))
        {
            return Ok(());
        }

        let expected_pq_pubkey = v3_signer.map(|signer| signer.pq_public_key());
        let LoadedSchemeSigner {
            public_key,
            new_signer,
            existing_proof,
            existing_proof_v3,
        } = self.load_or_create_scheme_signer(
            ciphersuite,
            scheme,
            storage,
            crypto,
            want_v2,
            expected_pq_pubkey.as_ref(),
        )?;

        let account_identity_proof = if let Some(signer) = proof_signer {
            if let Some(proof) = existing_proof {
                Some(proof)
            } else {
                let proof = crate::account_identity_proof::account_identity_proof_material(
                    self.self_id.as_slice(),
                    &public_key,
                    ciphersuite,
                    scheme,
                    self.protocol_profile,
                    created_at.0,
                    signer,
                )
                .map_err(|e| e.to_string())?;
                if let crate::account_identity_proof::AccountIdentityProofMaterial::CurrentComponent(
                    raw,
                ) = &proof
                {
                    crate::account_identity_proof::validate_current_proof_for_key(
                        raw,
                        self.self_id.as_slice(),
                        &public_key,
                        ciphersuite,
                    )
                    .map_err(|e| e.to_string())?;
                    self.persist_current_proof(
                        scheme_id,
                        suite_id,
                        &public_key,
                        raw,
                        StoredProofSlot::V2,
                        storage,
                    )?;
                }
                Some(proof)
            }
        } else {
            None
        };

        let account_identity_proof_v3 = if self.protocol_profile == ProtocolProfile::Current
            && let Some(signer) = v3_signer
        {
            if let Some(proof_v3) = existing_proof_v3 {
                Some(proof_v3)
            } else {
                let raw_v3 = crate::account_identity_proof::account_identity_proof_v3_component(
                    self.self_id.as_slice(),
                    &public_key,
                    ciphersuite,
                    scheme,
                    created_at.0,
                    signer,
                )
                .map_err(|e| e.to_string())?;
                self.persist_current_proof(
                    scheme_id,
                    suite_id,
                    &public_key,
                    &raw_v3,
                    StoredProofSlot::V3,
                    storage,
                )?;
                Some(raw_v3)
            }
        } else {
            None
        };

        if let Some(signer) = new_signer {
            self.signers.insert(scheme_id, signer);
        }
        if let Some(proof) = account_identity_proof {
            self.account_identity_proofs.insert(suite_id, proof);
        }
        if let Some(proof_v3) = account_identity_proof_v3 {
            self.account_identity_proofs_v3.insert(suite_id, proof_v3);
        }
        Ok(())
    }

    fn load_or_create_scheme_signer<S: CgkaStorageProvider>(
        &self,
        ciphersuite: Ciphersuite,
        scheme: SignatureScheme,
        storage: &S,
        crypto: &impl OpenMlsCrypto,
        load_v2: bool,
        expected_pq_pubkey: Option<&[u8; cgka_traits::app_components::ML_DSA_44_PUBLIC_KEY_LEN]>,
    ) -> Result<LoadedSchemeSigner, String> {
        let scheme_id = scheme as u16;
        let suite_id = u16::from(ciphersuite);
        storage
            .with_transaction(|tx| -> Result<_, IdentityTxError> {
                let mut binding = tx
                    .account_device_signer(&self.self_id)?
                    .unwrap_or_else(|| AccountDeviceSignerBinding::new(self.self_id.clone()));

                let (public_key, new_signer) = if let Some(existing) = self.signers.get(&scheme_id)
                {
                    let public_key = existing.to_public_vec();
                    match binding.signature_public_key(scheme_id) {
                        Some(stored_key) if stored_key != public_key.as_slice() => {
                            return Err(IdentityTxError(
                                "identity storage: stored MLS signer key does not match in-memory signer"
                                    .to_string(),
                            ));
                        }
                        None => {
                            binding.set_signature_public_key(scheme_id, public_key.clone());
                            tx.put_account_device_signer(&binding)?;
                        }
                        Some(_) => {}
                    }
                    (public_key, None)
                } else if let Some(stored_public_key) = binding.signature_public_key(scheme_id) {
                    let signer = SignatureKeyPair::read(tx.mls_storage(), stored_public_key, scheme)
                        .ok_or_else(|| {
                            IdentityTxError(
                                "identity storage: local signer record exists, but OpenMLS keypair is missing"
                                    .to_string(),
                            )
                        })?;
                    (stored_public_key.to_vec(), Some(signer))
                } else {
                    let (private, public) = crypto
                        .signature_key_gen(scheme)
                        .map_err(|e| IdentityTxError(format!("signer: {e}")))?;
                    let signer = SignatureKeyPair::from_raw(scheme, private, public);
                    signer
                        .store(tx.mls_storage())
                        .map_err(|e| IdentityTxError(format!("store signer: {e:?}")))?;
                    let public_key = signer.to_public_vec();
                    binding.set_signature_public_key(scheme_id, public_key.clone());
                    // Retain the key binding even when signing is cancelled. A retry
                    // acquires a proof for this key rather than creating another key.
                    tx.put_account_device_signer(&binding)?;
                    (public_key, Some(signer))
                };

                let retained = if load_v2 {
                    binding
                        .account_identity_proof(suite_id)
                        .filter(|proof| {
                            self.protocol_profile == ProtocolProfile::Current
                                && crate::account_identity_proof::validate_current_proof_for_key(
                                    proof,
                                    self.self_id.as_slice(),
                                    &public_key,
                                    ciphersuite,
                                )
                                .is_ok()
                        })
                        .map(|proof| {
                            crate::account_identity_proof::AccountIdentityProofMaterial::CurrentComponent(
                                proof.to_vec(),
                            )
                        })
                } else {
                    None
                };
                let retained_v3 = if let Some(expected_pq) = expected_pq_pubkey {
                    binding
                        .account_identity_proof_v3(suite_id)
                        .filter(|proof| {
                            self.protocol_profile == ProtocolProfile::Current
                                && crate::account_identity_proof::validate_v3_proof_for_key(
                                    proof,
                                    self.self_id.as_slice(),
                                    &public_key,
                                    ciphersuite,
                                )
                                .is_ok_and(|decoded| &decoded.pq_pubkey == expected_pq)
                        })
                        .map(|proof| proof.to_vec())
                } else {
                    None
                };
                Ok(LoadedSchemeSigner {
                    public_key,
                    new_signer,
                    existing_proof: retained,
                    existing_proof_v3: retained_v3,
                })
            })
            .map_err(|err| err.0)
    }

    /// Sign a new `0x8011` proof, under `v3_signer`'s `ML-DSA-44` key, for
    /// every ciphersuite this identity holds one for, keeping each MLS
    /// signing key and `0x8009` proof (mdk#4174). A stored proof that already
    /// names that key is kept. On failure the proofs held before stay in
    /// use; storage may already hold some new ones, which the next open under
    /// the same key reuses.
    pub(crate) fn replace_v3_proofs<S>(
        &mut self,
        storage: &S,
        crypto: &impl OpenMlsCrypto,
        created_at: Timestamp,
        v3_signer: &dyn crate::account_identity_proof::AccountIdentityProofV3Signer,
    ) -> Result<(), String>
    where
        S: CgkaStorageProvider,
    {
        if self.protocol_profile != ProtocolProfile::Current {
            return Err("account identity proof v3 requires the current protocol profile".into());
        }
        let previous = std::mem::take(&mut self.account_identity_proofs_v3);
        for &suite_id in previous.keys() {
            let replaced = Ciphersuite::try_from(suite_id)
                .map_err(|err| format!("stored ciphersuite: {err:?}"))
                .and_then(|ciphersuite| {
                    self.ensure_ciphersuite_with_v3(
                        ciphersuite,
                        storage,
                        crypto,
                        created_at,
                        None,
                        Some(v3_signer),
                    )
                });
            if let Err(err) = replaced {
                self.account_identity_proofs_v3 = previous;
                return Err(err);
            }
        }
        Ok(())
    }

    fn persist_current_proof<S: CgkaStorageProvider>(
        &self,
        scheme_id: u16,
        suite_id: u16,
        public_key: &[u8],
        raw_proof: &[u8],
        slot: StoredProofSlot,
        storage: &S,
    ) -> Result<(), String> {
        storage
            .with_transaction(|tx| -> Result<(), IdentityTxError> {
                let mut binding = tx
                    .account_device_signer(&self.self_id)?
                    .unwrap_or_else(|| AccountDeviceSignerBinding::new(self.self_id.clone()));
                match binding.signature_public_key(scheme_id) {
                    Some(stored_key) if stored_key != public_key => {
                        return Err(IdentityTxError(
                            "identity storage: stored MLS signer key changed concurrently before proof could be saved"
                                .to_string(),
                        ));
                    }
                    None => binding.set_signature_public_key(scheme_id, public_key.to_vec()),
                    Some(_) => {}
                }
                match slot {
                    StoredProofSlot::V2 => {
                        binding.set_account_identity_proof(suite_id, raw_proof.to_vec());
                    }
                    StoredProofSlot::V3 => {
                        binding.set_account_identity_proof_v3(suite_id, raw_proof.to_vec());
                    }
                }
                tx.put_account_device_signer(&binding)?;
                Ok(())
            })
            .map_err(|err| err.0)
    }

    pub fn self_id(&self) -> &MemberId {
        &self.self_id
    }

    pub fn default_ciphersuite(&self) -> Ciphersuite {
        self.default_ciphersuite
    }

    pub(crate) fn protocol_profile(&self) -> ProtocolProfile {
        self.protocol_profile
    }

    pub fn signer_for_scheme(&self, scheme: SignatureScheme) -> Option<&SignatureKeyPair> {
        self.signers.get(&(scheme as u16))
    }

    pub fn signer_for_ciphersuite(&self, ciphersuite: Ciphersuite) -> Option<&SignatureKeyPair> {
        self.signer_for_scheme(ciphersuite.signature_algorithm())
    }

    /// Public MLS leaf signature keys held across all loaded signature schemes.
    pub fn all_signature_keys(&self) -> Vec<Vec<u8>> {
        self.signers
            .values()
            .map(SignatureKeyPair::to_public_vec)
            .collect()
    }

    pub fn credential_with_key_for_scheme(
        &self,
        scheme: SignatureScheme,
    ) -> Option<CredentialWithKey> {
        let signer = self.signer_for_scheme(scheme)?;
        Some(CredentialWithKey {
            credential: BasicCredential::new(self.self_id.as_slice().to_vec()).into(),
            signature_key: signer.public().into(),
        })
    }

    pub fn credential_with_key_for_ciphersuite(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Option<CredentialWithKey> {
        self.credential_with_key_for_scheme(ciphersuite.signature_algorithm())
    }

    pub(crate) fn account_identity_proof_for(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Option<&crate::account_identity_proof::AccountIdentityProofMaterial> {
        self.account_identity_proofs.get(&u16::from(ciphersuite))
    }

    pub(crate) fn account_identity_proof_v3_for_ciphersuite(
        &self,
        ciphersuite: Ciphersuite,
    ) -> Option<&[u8]> {
        self.account_identity_proofs_v3
            .get(&u16::from(ciphersuite))
            .map(Vec::as_slice)
    }

    pub(crate) fn account_proof_set_for_ciphersuite(
        &self,
        ciphersuite: Ciphersuite,
    ) -> crate::account_identity_proof::AccountProofSet {
        let suite_id = u16::from(ciphersuite);
        let v2 = matches!(
            self.account_identity_proofs.get(&suite_id),
            Some(crate::account_identity_proof::AccountIdentityProofMaterial::CurrentComponent(_))
        );
        let v3 = self.account_identity_proofs_v3.contains_key(&suite_id);
        crate::account_identity_proof::AccountProofSet { v2, v3 }
    }

    pub(crate) fn signer(&self) -> &SignatureKeyPair {
        self.signer_for_ciphersuite(self.default_ciphersuite)
            .expect("default ciphersuite signer is initialized during Identity construction")
    }

    #[cfg(test)]
    pub(crate) fn account_identity_proof(
        &self,
    ) -> &crate::account_identity_proof::AccountIdentityProofMaterial {
        self.account_identity_proof_for(self.default_ciphersuite)
            .expect("default ciphersuite proof is initialized during Identity construction")
    }

    /// Extensions for a new own LeafNode for `ciphersuite`, carrying
    /// `device_tag` when this device can tag.
    pub(crate) fn leaf_extensions_for(
        &self,
        ciphersuite: Ciphersuite,
        supported_app_components: &cgka_traits::app_components::AppComponentSet,
        device_tag: Option<Vec<u8>>,
    ) -> Result<Extensions<LeafNode>, EngineError> {
        self.leaf_extensions_for_with_options(
            ciphersuite,
            supported_app_components,
            device_tag,
            None,
            None,
        )
    }

    /// Extensions for a new own `LeafNode` for `ciphersuite`, optionally
    /// embedding `LeafNode[0x8010]` and/or `LeafNode[0x8013]` (`LeafInstanceV1`).
    pub(crate) fn leaf_extensions_for_with_options(
        &self,
        ciphersuite: Ciphersuite,
        supported_app_components: &cgka_traits::app_components::AppComponentSet,
        device_tag: Option<Vec<u8>>,
        reinit_leaf_proof: Option<Vec<u8>>,
        leaf_instance: Option<cgka_traits::app_components::LeafInstanceV1>,
    ) -> Result<Extensions<LeafNode>, EngineError> {
        let extensions = match self.protocol_profile {
            ProtocolProfile::Legacy => {
                let Some(
                    crate::account_identity_proof::AccountIdentityProofMaterial::LegacyExtension(
                        extension,
                    ),
                ) = self.account_identity_proof_for(ciphersuite)
                else {
                    return Err(EngineError::Other(format!(
                        "missing legacy account identity proof for ciphersuite 0x{:04x}",
                        u16::from(ciphersuite)
                    )));
                };
                vec![
                    crate::app_components::leaf_app_components_extension_with_options(
                        supported_app_components,
                        None,
                        None,
                        device_tag,
                        reinit_leaf_proof,
                        leaf_instance,
                    )?,
                    extension.clone(),
                ]
            }
            ProtocolProfile::Current => {
                let v2_component = match self.account_identity_proof_for(ciphersuite) {
                    Some(
                        crate::account_identity_proof::AccountIdentityProofMaterial::CurrentComponent(
                            raw,
                        ),
                    ) => Some(raw.as_slice()),
                    Some(
                        crate::account_identity_proof::AccountIdentityProofMaterial::LegacyExtension(
                            _,
                        ),
                    ) => {
                        return Err(EngineError::Other(
                            "legacy proof material cannot back current-profile leaf".into(),
                        ));
                    }
                    None => None,
                };
                let v3_component = self.account_identity_proof_v3_for_ciphersuite(ciphersuite);
                if v2_component.is_none() && v3_component.is_none() {
                    return Err(EngineError::Other(format!(
                        "missing account identity proof for ciphersuite 0x{:04x}",
                        u16::from(ciphersuite)
                    )));
                }
                vec![
                    crate::app_components::leaf_app_components_extension_with_options(
                        supported_app_components,
                        v2_component,
                        v3_component,
                        device_tag,
                        reinit_leaf_proof,
                        leaf_instance,
                    )?,
                ]
            }
        };
        Extensions::from_vec(extensions)
            .map_err(|error| EngineError::Backend(format!("leaf extensions: {error:?}")))
    }
}

struct LoadedSchemeSigner {
    public_key: Vec<u8>,
    new_signer: Option<SignatureKeyPair>,
    existing_proof: Option<crate::account_identity_proof::AccountIdentityProofMaterial>,
    existing_proof_v3: Option<Vec<u8>>,
}

struct IdentityTxError(String);

impl From<StorageError> for IdentityTxError {
    fn from(error: StorageError) -> Self {
        Self(format!("identity storage: {error}"))
    }
}

/// Validate that `identity` is a valid Marmot member-leaf credential identity.
///
/// Per `spec/foundation/identity.md` and `spec/foundation/key-packages.md`,
/// the identity MUST be exactly 32 bytes AND those bytes MUST encode a valid
/// x-only secp256k1 (BIP-340) public key, i.e. a field element `x < p` that
/// lifts to a point on secp256k1.
///
/// We validate with `k256::schnorr::VerifyingKey::from_slice`, which performs
/// the BIP-340 `lift_x` decompaction and on-curve check. The explicit length
/// check comes first so the error names the length; `from_slice` would also
/// reject anything but 32 bytes.
pub(crate) fn validate_credential_identity(identity: &[u8]) -> Result<(), EngineError> {
    if identity.len() != 32 {
        return Err(EngineError::InvalidCredentialIdentity(format!(
            "credential identity must be exactly 32 bytes; got {}",
            identity.len()
        )));
    }
    k256::schnorr::VerifyingKey::from_slice(identity).map_err(|_| {
        EngineError::InvalidCredentialIdentity(
            "credential identity is not a valid x-only secp256k1 public key".to_string(),
        )
    })?;
    Ok(())
}

/// Extract the validated `MemberId` from an MLS `Credential`.
///
/// The credential MUST be a `BasicCredential` whose identity is a valid Marmot
/// account identity. Used at every credential ingress so a malformed identity
/// is rejected before it can be trusted as a member id.
pub(crate) fn validated_member_id(credential: &Credential) -> Result<MemberId, EngineError> {
    let basic = BasicCredential::try_from(credential.clone()).map_err(|e| {
        EngineError::InvalidCredentialIdentity(format!("not a BasicCredential: {e:?}"))
    })?;
    let identity = basic.identity();
    validate_credential_identity(identity)?;
    Ok(MemberId::new(identity.to_vec()))
}

/// Validate the credential identity carried by a `LeafNode` (KeyPackage leaf or
/// in-tree leaf). Returns the validated `MemberId`.
pub(crate) fn validated_member_id_of_leaf(leaf: &LeafNode) -> Result<MemberId, EngineError> {
    validated_member_id(leaf.credential())
}

/// Resolve a sender only after OpenMLS has authenticated the message.
///
/// Applications can arrive after removal or reuse of their sender's leaf. The
/// processed credential is authenticated against the message's source-epoch
/// tree; looking up that index in the live tree would lose or misattribute the
/// author. Keep non-member applications rejected and preserve the current-tree
/// lookup for proposals and commits, whose authorization uses that tree.
pub(crate) fn member_id_of_processed_message(
    processed: &ProcessedMessage,
    group: &MlsGroup,
) -> Option<MemberId> {
    if matches!(
        processed.content(),
        ProcessedMessageContent::ApplicationMessage(_)
    ) {
        match processed.sender() {
            Sender::Member(_) => validated_member_id(processed.credential()).ok(),
            _ => None,
        }
    } else {
        member_id_of_sender(processed.sender(), group)
    }
}

pub(crate) fn member_id_of_sender(sender: &Sender, group: &MlsGroup) -> Option<MemberId> {
    match sender {
        Sender::Member(leaf_idx) => member_id_at_leaf(group, *leaf_idx),
        _ => None,
    }
}

pub(crate) fn member_id_at_leaf(group: &MlsGroup, leaf_idx: LeafNodeIndex) -> Option<MemberId> {
    let member = group.member_at(leaf_idx)?;
    validated_member_id(&member.credential).ok()
}

/// The same MLS-local identity predicate serves removal healing and terminal-gated readers.
/// Durable group-record gates belong to the caller, since healing must ignore its old marker.
pub(crate) fn local_leaf_is_active(group: &MlsGroup, identity: &MemberId) -> bool {
    group.is_active()
        && group.own_leaf_node().is_some_and(|leaf| {
            BasicCredential::try_from(leaf.credential().clone())
                .is_ok_and(|credential| credential.identity() == identity.as_slice())
        })
}

/// Whether this device's local copy is still a member: its removal is not realized and the
/// record lists its account. `removed` is set exactly when this device's own leaf leaves,
/// while a sibling device's leaf keeps the account on the roster, so the roster alone never
/// answers this. A copy whose leaf is gone but whose removal is not yet realized still
/// counts, so realization can read its leave request.
pub(crate) fn local_copy_is_member(record: &Group, identity: &MemberId) -> bool {
    !record.removed && record.members.iter().any(|member| &member.id == identity)
}

#[cfg(test)]
mod tests {
    use super::validate_credential_identity;
    use cgka_traits::EngineError;
    use k256::schnorr::SigningKey;

    /// A deterministic valid x-only secp256k1 public key derived from a seed.
    fn valid_xonly(seed: &[u8]) -> [u8; 32] {
        let mut counter = 0u64;
        loop {
            let mut material = [0u8; 32];
            let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
            sha2::Digest::update(&mut hasher, b"cgka-engine-identity-test-v1");
            sha2::Digest::update(&mut hasher, seed);
            sha2::Digest::update(&mut hasher, counter.to_be_bytes());
            material.copy_from_slice(&sha2::Digest::finalize(hasher));
            if let Ok(sk) = SigningKey::from_slice(&material) {
                return sk.verifying_key().to_bytes().into();
            }
            counter += 1;
        }
    }

    #[test]
    fn accepts_valid_x_only_pubkey() {
        let pk = valid_xonly(b"alice");
        assert!(validate_credential_identity(&pk).is_ok());
    }

    #[test]
    fn rejects_wrong_length() {
        for bytes in [&[0u8; 31][..], &[0u8; 33][..], b"alice".as_slice()] {
            assert!(matches!(validate_credential_identity(bytes),
                Err(EngineError::InvalidCredentialIdentity(reason))
                if reason == format!("credential identity must be exactly 32 bytes; got {}", bytes.len())));
        }
    }

    #[test]
    fn rejects_invalid_curve_point() {
        // `pad32(b"david")` is 32 bytes but not a valid x-only point: a
        // zero-padded label is not a curve point in general.
        let mut padded = vec![0u8; 32];
        padded[..5].copy_from_slice(b"david");
        assert!(matches!(validate_credential_identity(&padded),
            Err(EngineError::InvalidCredentialIdentity(reason))
            if reason == "credential identity is not a valid x-only secp256k1 public key"));
    }

    #[test]
    fn rejects_all_zero_and_field_overflow() {
        // All-zero x is not a valid x-only point.
        assert!(matches!(validate_credential_identity(&[0u8; 32]),
            Err(EngineError::InvalidCredentialIdentity(reason))
            if reason == "credential identity is not a valid x-only secp256k1 public key"));
        // x >= field prime p must be rejected (all-0xFF overflows p).
        assert!(matches!(validate_credential_identity(&[0xFFu8; 32]),
            Err(EngineError::InvalidCredentialIdentity(reason))
            if reason == "credential identity is not a valid x-only secp256k1 public key"));
    }
}

#[cfg(test)]
#[path = "identity/proof_reuse_tests.rs"]
mod proof_reuse_tests;

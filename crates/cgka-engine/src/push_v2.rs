//! `marmot-push-v2` MLS leaf instance binding (`0x8013`), `0xf2e3` leaf
//! capability checks, and RFC 9420 §5.1.2 `SignWithLabel` (`"MarmotPushRecordV2"`)
//! owner authentication.
//!
//! No `nostr` types and zero `kind 451` Nostr events exist here: v2 token and
//! removal records are signed directly with the active group leaf's MLS
//! `signature_key` and evaluated against the current canonical ratchet tree +
//! `LeafNode[0x8013]`.

use crate::engine::Engine;
use cgka_traits::app_components::{
    LEAF_INSTANCE_COMPONENT_ID, LeafInstanceV1, decode_leaf_instance_v1,
};
use cgka_traits::error::EngineError;
use cgka_traits::push_notifications::{
    PUSH_NOTIFICATIONS_V2_CAPABILITY, PUSH_RECORD_V2_MAX_SIG_LEN, PushSignedRecordV2,
    PushSignedRecordV2Payload, push_record_v2_sign_content, record_digest_v2,
};
use cgka_traits::storage::StorageProvider;
use cgka_traits::types::GroupId;
use openmls::group::MlsGroup;
use openmls::prelude::{BasicCredential, LeafNode, LeafNodeIndex};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::signatures::Signer;
use openmls_traits::types::SignatureScheme;
use sha2::{Digest, Sha256};

/// Generate a fresh CSPRNG non-zero 32-byte `LeafInstanceV1`.
pub(crate) fn generate_leaf_instance_id<C: OpenMlsCrypto>(
    crypto: &C,
) -> Result<LeafInstanceV1, EngineError> {
    let candidate = crypto
        .random_array::<32>()
        .map_err(|e| EngineError::Backend(format!("leaf instance id rng: {e:?}")))?;
    LeafInstanceV1::new(candidate)
        .map_err(|_| EngineError::Backend("failed to generate non-zero leaf instance id".into()))
}

/// Read `LeafNode[0x8013]` as a strictly valid 32-byte non-zero [`LeafInstanceV1`].
///
/// Per `app-components/leaf-instance-v1.md`, absent, non-canonical length, or
/// all-zero bytes yield `None` without affecting MLS validity or inspecting
/// `leaf_node_source`.
pub fn leaf_instance_id_of_leaf(leaf: &LeafNode) -> Option<LeafInstanceV1> {
    let bytes = leaf
        .extensions()
        .app_data_dictionary()?
        .dictionary()
        .get(&LEAF_INSTANCE_COMPONENT_ID)?;
    decode_leaf_instance_v1(bytes).ok()
}

/// Whether `leaf` advertises `marmot.feature.push_notifications.v2` (`0xf2e3`).
pub fn leaf_advertises_push_v2(leaf: &LeafNode) -> bool {
    crate::capabilities::capabilities_of_leaf(leaf).contains(&PUSH_NOTIFICATIONS_V2_CAPABILITY)
}

/// Produce `SignWithLabel(signer, "MarmotPushRecordV2", canonical_encode(record))`.
pub fn sign_push_record_v2(
    signer: &impl Signer,
    record: &PushSignedRecordV2<'_>,
) -> Result<Vec<u8>, EngineError> {
    let sign_content = push_record_v2_sign_content(record).map_err(EngineError::Serialize)?;
    let signature = signer
        .sign(&sign_content)
        .map_err(|e| EngineError::Backend(format!("push v2 sign failed: {e:?}")))?;
    if signature.is_empty() || signature.len() > PUSH_RECORD_V2_MAX_SIG_LEN {
        return Err(EngineError::Serialize(
            "push v2 signature length out of bounds".into(),
        ));
    }
    Ok(signature)
}

/// Verify `VerifyWithLabel(leaf_signature_key, "MarmotPushRecordV2", canonical_encode(record), signature)`.
pub fn verify_push_record_v2<C: OpenMlsCrypto>(
    crypto: &C,
    signature_scheme: SignatureScheme,
    leaf_signature_key: &[u8],
    record: &PushSignedRecordV2<'_>,
    signature: &[u8],
) -> bool {
    if leaf_signature_key != record.leaf_signature_key
        || signature.is_empty()
        || signature.len() > PUSH_RECORD_V2_MAX_SIG_LEN
    {
        return false;
    }
    let Ok(sign_content) = push_record_v2_sign_content(record) else {
        return false;
    };
    crypto
        .verify_signature(
            signature_scheme,
            &sign_content,
            leaf_signature_key,
            signature,
        )
        .is_ok()
}

/// Caller-supplied fields of an inbound `marmot-push-v2` token or removal entry
/// evaluated against the active canonical ratchet tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushRecordV2VerificationInput<'a> {
    pub member_id: [u8; 32],
    pub leaf_index: u32,
    pub leaf_instance_id: LeafInstanceV1,
    pub platform: u8,
    pub server_pubkey: [u8; 32],
    pub token_fingerprint: [u8; 12],
    pub owner_ts: u64,
    pub payload: PushSignedRecordV2Payload<'a>,
}

/// Canonical digests computed from a tree-verified `marmot-push-v2` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedPushRecordV2 {
    pub record_digest_v2: [u8; 32],
    pub leaf_sig_key_hash: [u8; 32],
}

/// Result of signing a `marmot-push-v2` entry under the active own MLS leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPushRecordV2 {
    pub leaf_index: u32,
    pub leaf_instance_id: LeafInstanceV1,
    pub record_digest_v2: [u8; 32],
    pub leaf_sig_key_hash: [u8; 32],
    pub owner_sig: Vec<u8>,
}

/// Evaluate all four canonical ratchet-tree eligibility & `VerifyWithLabel` rules:
/// 1. `leaf_index` refers to a currently non-blank leaf `L`.
/// 2. `L`'s `BasicCredential.identity` equals `member_id`.
/// 3. `L`'s `LeafNode[0x8013]` decodes as valid non-zero `LeafInstanceV1` equal to `leaf_instance_id`.
/// 4. `VerifyWithLabel(L.signature_key, "MarmotPushRecordV2", canonical_encode(PushSignedRecordV2), signature)` succeeds.
pub fn verify_push_record_v2_in_tree<C: OpenMlsCrypto>(
    crypto: &C,
    mls_group: &MlsGroup,
    input: &PushRecordV2VerificationInput<'_>,
    signature: &[u8],
) -> Option<VerifiedPushRecordV2> {
    let leaf = mls_group
        .public_group()
        .leaf(LeafNodeIndex::new(input.leaf_index))?;
    let basic = BasicCredential::try_from(leaf.credential().clone()).ok()?;
    if basic.identity() != input.member_id.as_slice() {
        return None;
    }
    let active_instance = leaf_instance_id_of_leaf(leaf)?;
    if active_instance != input.leaf_instance_id {
        return None;
    }
    let leaf_sig_key = leaf.signature_key().as_slice();
    let record = PushSignedRecordV2 {
        group_id: mls_group.group_id().as_slice(),
        member_id: input.member_id,
        leaf_index: input.leaf_index,
        leaf_instance_id: active_instance,
        leaf_signature_key: leaf_sig_key,
        platform: input.platform,
        server_pubkey: input.server_pubkey,
        token_fingerprint: input.token_fingerprint,
        owner_ts: input.owner_ts,
        payload: input.payload,
    };
    if !verify_push_record_v2(
        crypto,
        mls_group.ciphersuite().signature_algorithm(),
        leaf_sig_key,
        &record,
        signature,
    ) {
        return None;
    }
    let digest = record_digest_v2(&record).ok()?;
    Some(VerifiedPushRecordV2 {
        record_digest_v2: digest,
        leaf_sig_key_hash: Sha256::digest(leaf_sig_key).into(),
    })
}

impl<S: StorageProvider> Engine<S> {
    /// Active non-zero `LeafNode[0x8013]` instance identifier of this device's own
    /// leaf in live group `group_id`, or `None` if absent/invalid.
    pub fn own_leaf_instance_id(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafInstanceV1>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |mls_group| {
            Ok(mls_group.own_leaf_node().and_then(leaf_instance_id_of_leaf))
        })
    }

    /// Active non-zero `LeafNode[0x8013]` instance identifier at `leaf_index` in
    /// live group `group_id`, or `None` if blank, out of range, or absent/invalid.
    pub fn member_leaf_instance_id(
        &self,
        group_id: &GroupId,
        leaf_index: u32,
    ) -> Result<Option<LeafInstanceV1>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |mls_group| {
            Ok(mls_group
                .public_group()
                .leaf(LeafNodeIndex::new(leaf_index))
                .and_then(leaf_instance_id_of_leaf))
        })
    }

    /// Sign a `PushSignedRecordV2` using the active own MLS leaf signing key.
    ///
    /// Refuses unless the own active leaf carries a valid non-zero
    /// `LeafNode[0x8013]`.
    pub fn sign_push_record_v2(
        &self,
        group_id: &GroupId,
        platform: u8,
        server_pubkey: [u8; 32],
        token_fingerprint: [u8; 12],
        owner_ts: u64,
        payload: PushSignedRecordV2Payload<'_>,
    ) -> Result<SignedPushRecordV2, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |mls_group| {
            let own_leaf = mls_group
                .own_leaf_node()
                .ok_or_else(|| EngineError::Backend("group has no local leaf".into()))?;
            let leaf_instance_id = leaf_instance_id_of_leaf(own_leaf).ok_or_else(|| {
                EngineError::Other(
                    "cannot sign push-v2 record without valid LeafNode[0x8013]".into(),
                )
            })?;
            let basic = BasicCredential::try_from(own_leaf.credential().clone())
                .map_err(|_| EngineError::Other("own leaf credential is not basic".into()))?;
            let member_id: [u8; 32] = basic
                .identity()
                .try_into()
                .map_err(|_| EngineError::Other("own leaf identity must be 32 bytes".into()))?;

            let leaf_index = mls_group.own_leaf_index().u32();
            let own_sig_key = own_leaf.signature_key().as_slice();
            let suite = mls_group.ciphersuite();
            let record = PushSignedRecordV2 {
                group_id: mls_group.group_id().as_slice(),
                member_id,
                leaf_index,
                leaf_instance_id,
                leaf_signature_key: own_sig_key,
                platform,
                server_pubkey,
                token_fingerprint,
                owner_ts,
                payload,
            };
            let digest = record_digest_v2(&record).map_err(EngineError::Serialize)?;
            let owner_sig = match self.signer_key_pair_for_ciphersuite(suite) {
                Ok(kp) if kp.public() == own_sig_key => {
                    sign_push_record_v2(&kp.signer(&self.crypto), &record)?
                }
                _ => {
                    let stored_kp = SignatureKeyPair::read(
                        self.storage.mls_storage(),
                        own_sig_key,
                        suite.signature_algorithm(),
                    )
                    .ok_or_else(|| {
                        EngineError::Other(
                            "active own leaf signature keypair is unavailable".into(),
                        )
                    })?;
                    sign_push_record_v2(&stored_kp.signer(&self.crypto), &record)?
                }
            };
            Ok(SignedPushRecordV2 {
                leaf_index,
                leaf_instance_id,
                record_digest_v2: digest,
                leaf_sig_key_hash: Sha256::digest(own_sig_key).into(),
                owner_sig,
            })
        })
    }

    /// Evaluate `input` + `signature` against the live group's current canonical
    /// ratchet tree + `LeafNode[0x8013]`.
    pub fn verify_push_record_v2(
        &self,
        group_id: &GroupId,
        input: &PushRecordV2VerificationInput<'_>,
        signature: &[u8],
    ) -> Result<Option<VerifiedPushRecordV2>, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |mls_group| {
            Ok(verify_push_record_v2_in_tree(
                &self.crypto,
                mls_group,
                input,
                signature,
            ))
        })
    }

    /// Whether at least one non-blank leaf exists and every non-blank leaf in
    /// live group `group_id`'s current canonical ratchet tree advertises `0xf2e3`.
    pub fn group_all_leaves_advertise_push_v2(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        self.ensure_group_live(group_id)?;
        self.with_mls_group(group_id, |mls_group| {
            let mut saw_leaf = false;
            for (_, leaf) in crate::app_components::group_tree_leaves(mls_group) {
                saw_leaf = true;
                if !leaf_advertises_push_v2(leaf) {
                    return Ok(false);
                }
            }
            Ok(saw_leaf)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::new_crypto;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use cgka_traits::push_notifications::PUSH_PLATFORM_APNS_BYTE;

    #[test]
    fn canonical_ed25519_removal_signing_vector_matches_spec() {
        let crypto = new_crypto();
        let group_id =
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();
        let member_id: [u8; 32] =
            hex::decode("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
                .unwrap()
                .try_into()
                .unwrap();
        let leaf_instance_id = decode_leaf_instance_v1(&[0xaa_u8; 32]).unwrap();
        let leaf_signature_key =
            hex::decode("c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242")
                .unwrap();
        let server_pubkey: [u8; 32] =
            hex::decode("2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4")
                .unwrap()
                .try_into()
                .unwrap();
        let token_fingerprint: [u8; 12] = hex::decode("000102030405060708090a0b")
            .unwrap()
            .try_into()
            .unwrap();

        let keypair = SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            [0x55_u8; 32].to_vec(),
            leaf_signature_key.clone(),
        );
        let signer = keypair.signer(&crypto);

        let record = PushSignedRecordV2 {
            group_id: &group_id,
            member_id,
            leaf_index: 3,
            leaf_instance_id,
            leaf_signature_key: &leaf_signature_key,
            platform: PUSH_PLATFORM_APNS_BYTE,
            server_pubkey,
            token_fingerprint,
            owner_ts: 1_700_000_000_000,
            payload: PushSignedRecordV2Payload::Removal,
        };

        let owner_sig = sign_push_record_v2(&signer, &record).unwrap();
        assert_eq!(
            hex::encode(&owner_sig),
            "6fdbbfc9522115490f3a57d3d14c96a19d70a64755818dc69e3d9b5ac169b1703fc67b1b14a0ff719297dabeef071dba8fbdbda73ef1f50eb6334912b2b5d10e"
        );
        assert_eq!(
            BASE64_STANDARD.encode(&owner_sig),
            "b9u/yVIhFUkPOlfT0UyWoZ1wpkdVgY3Gnj2bWsFpsXA/xnsbFKD/cZKX2r7vBx26j729pz7x9Q62M0kSsrXRDg=="
        );

        assert!(verify_push_record_v2(
            &crypto,
            SignatureScheme::ED25519,
            &leaf_signature_key,
            &record,
            &owner_sig,
        ));

        let mut flipped = owner_sig.clone();
        flipped[0] ^= 0x01;
        assert!(!verify_push_record_v2(
            &crypto,
            SignatureScheme::ED25519,
            &leaf_signature_key,
            &record,
            &flipped,
        ));

        assert!(!verify_push_record_v2(
            &crypto,
            SignatureScheme::ED25519,
            &leaf_signature_key,
            &PushSignedRecordV2 {
                leaf_index: 4,
                ..record
            },
            &owner_sig,
        ));

        let mut wrong_pk = leaf_signature_key.clone();
        wrong_pk[0] ^= 0x01;
        assert!(!verify_push_record_v2(
            &crypto,
            SignatureScheme::ED25519,
            &wrong_pk,
            &record,
            &owner_sig,
        ));
        let other_signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        let other_pk = other_signer.public().to_vec();
        let other_sig = sign_push_record_v2(&other_signer.signer(&crypto), &record).unwrap();
        assert!(
            !verify_push_record_v2(
                &crypto,
                SignatureScheme::ED25519,
                &other_pk,
                &record,
                &other_sig,
            ),
            "signature valid under another key must fail when record.leaf_signature_key differs"
        );
        assert!(!verify_push_record_v2(
            &crypto,
            SignatureScheme::ED25519,
            &leaf_signature_key,
            &record,
            &[],
        ));
        assert!(!verify_push_record_v2(
            &crypto,
            SignatureScheme::ED25519,
            &leaf_signature_key,
            &record,
            &vec![0_u8; PUSH_RECORD_V2_MAX_SIG_LEN + 1],
        ));
    }
}

//! Single-recipient Welcome extraction (marmot-protocol/mdk#3516, Rule R11).
//!
//! OpenMLS builds one `Welcome` carrying an `EncryptedGroupSecrets` entry for
//! every KeyPackage added in a Commit. Per RFC 9420 §12.4.3.1, each entry is
//! encrypted with `encrypted_group_info` as its HPKE context, not the `secrets`
//! vector, so keeping only the target recipient's entry preserves unmodified
//! receiver decryption and GroupInfo verification while removing the `O(k)`
//! secrets-list growth term from every Welcome delivery and giving each device
//! distinct Welcome bytes.
//!
//! Parsed once from OpenMLS's serialized `MlsMessageOut(Welcome)` using the
//! frozen RFC 9420 §6 / §12.4.3.1 TLS wire layout without modifying pinned
//! OpenMLS.

use std::collections::HashMap;

use cgka_traits::error::EngineError;
use openmls::prelude::{
    Ciphersuite, EncryptedGroupSecrets, MlsMessageBodyOut, MlsMessageOut, ProtocolVersion,
    WireFormat,
};
use tls_codec::{
    Deserialize as _, Serialize as _, TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice, VLBytes,
};

#[derive(TlsDeserialize, TlsSize)]
struct WelcomeMessageWire {
    version: ProtocolVersion,
    wire_format: WireFormat,
    cipher_suite: Ciphersuite,
    secrets: Vec<EncryptedGroupSecrets>,
    encrypted_group_info: VLBytes,
}

#[derive(TlsSerialize, TlsSize)]
struct SingleRecipientWelcomeWire<'a> {
    version: ProtocolVersion,
    wire_format: WireFormat,
    cipher_suite: Ciphersuite,
    secrets: &'a [EncryptedGroupSecrets],
    encrypted_group_info: VLByteSlice<'a>,
}

/// An OpenMLS `Welcome` split into per-recipient `EncryptedGroupSecrets`
/// entries keyed by `KeyPackageRef`.
pub(crate) struct SplitWelcome {
    version: ProtocolVersion,
    cipher_suite: Ciphersuite,
    secrets_by_ref: HashMap<Vec<u8>, EncryptedGroupSecrets>,
    encrypted_group_info: VLBytes,
}

impl SplitWelcome {
    /// Parse `welcome_out` once and index each `EncryptedGroupSecrets` entry
    /// by its target `KeyPackageRef`.
    pub(crate) fn from_mls_message(welcome_out: &MlsMessageOut) -> Result<Self, EngineError> {
        if !matches!(welcome_out.body(), MlsMessageBodyOut::Welcome(_)) {
            return Err(EngineError::Serialize(
                "MLS message did not carry a Welcome".into(),
            ));
        }
        let raw = welcome_out
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("{e:?}")))?;
        let wire = WelcomeMessageWire::tls_deserialize_exact(raw.as_slice())
            .map_err(|e| EngineError::Serialize(format!("welcome deserialize: {e:?}")))?;
        if wire.wire_format != WireFormat::Welcome {
            return Err(EngineError::Serialize(
                "MLS message did not carry a Welcome".into(),
            ));
        }
        let mut secrets_by_ref = HashMap::with_capacity(wire.secrets.len());
        for secret in wire.secrets {
            let reference = secret.new_member().as_slice().to_vec();
            if secrets_by_ref.insert(reference, secret).is_some() {
                return Err(EngineError::Backend(
                    "Welcome contained duplicate KeyPackageRef entries".into(),
                ));
            }
        }
        Ok(Self {
            version: wire.version,
            cipher_suite: wire.cipher_suite,
            secrets_by_ref,
            encrypted_group_info: wire.encrypted_group_info,
        })
    }

    /// Serialize an `MLSMessage(Welcome)` carrying only the
    /// `EncryptedGroupSecrets` entry targeting `key_package_ref`.
    pub(crate) fn for_key_package_ref(
        &self,
        key_package_ref: &[u8],
    ) -> Result<Vec<u8>, EngineError> {
        let entry = self.secrets_by_ref.get(key_package_ref).ok_or_else(|| {
            EngineError::Backend(
                "Welcome is missing encrypted group secrets for target KeyPackage".into(),
            )
        })?;
        SingleRecipientWelcomeWire {
            version: self.version,
            wire_format: WireFormat::Welcome,
            cipher_suite: self.cipher_suite,
            secrets: std::slice::from_ref(entry),
            encrypted_group_info: VLByteSlice(self.encrypted_group_info.as_slice()),
        }
        .tls_serialize_detached()
        .map_err(|e| EngineError::Serialize(format!("welcome serialize: {e:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_CIPHERSUITE;
    use crate::wire_format::PURE_PLAINTEXT_WIRE_FORMAT_POLICY;
    use openmls::prelude::{
        BasicCredential, Capabilities, CredentialType, CredentialWithKey, KeyPackage, MlsGroup,
        MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
        OpenMlsProvider as _, ProcessedWelcome,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use tls_codec::Size as _;

    fn build_member_kp(
        id: &[u8],
        provider: &OpenMlsRustCrypto,
    ) -> (openmls::prelude::KeyPackageBundle, Vec<u8>) {
        let signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm()).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(id.to_vec()).into(),
            signature_key: signer.public().into(),
        };
        let caps = Capabilities::new(
            None,
            Some(&[DEFAULT_CIPHERSUITE]),
            None,
            None,
            Some(&[CredentialType::Basic]),
        );
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(caps)
            .build(DEFAULT_CIPHERSUITE, provider, &signer, cred)
            .unwrap();
        let kp_ref = bundle
            .key_package()
            .hash_ref(provider.crypto())
            .unwrap()
            .as_slice()
            .to_vec();
        (bundle, kp_ref)
    }

    fn build_group_and_welcome(
        member_count: usize,
    ) -> (
        MlsMessageOut,
        Vec<(OpenMlsRustCrypto, Vec<u8>)>,
        MlsMessageOut,
    ) {
        let creator_provider = OpenMlsRustCrypto::default();
        let creator_signer =
            SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm()).unwrap();
        let creator_cred = CredentialWithKey {
            credential: BasicCredential::new(vec![0x01; 32]).into(),
            signature_key: creator_signer.public().into(),
        };
        let caps = Capabilities::new(
            None,
            Some(&[DEFAULT_CIPHERSUITE]),
            None,
            None,
            Some(&[CredentialType::Basic]),
        );
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .capabilities(caps)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let mut group =
            MlsGroup::new(&creator_provider, &creator_signer, &cfg, creator_cred).unwrap();

        let mut invitees = Vec::with_capacity(member_count);
        let mut kps = Vec::with_capacity(member_count);
        for i in 0..member_count {
            let provider = OpenMlsRustCrypto::default();
            let (bundle, kp_ref) = build_member_kp(&[u8::try_from(i + 2).unwrap(); 32], &provider);
            kps.push(bundle.key_package().clone());
            invitees.push((provider, kp_ref));
        }
        let (commit_out, welcome_out, _) = group
            .add_members(&creator_provider, &creator_signer, &kps)
            .unwrap();
        (welcome_out, invitees, commit_out)
    }

    #[test]
    fn single_recipient_welcome_round_trips_identically() {
        let (welcome_out, invitees, _) = build_group_and_welcome(1);
        let expected = welcome_out.tls_serialize_detached().unwrap();
        let split = SplitWelcome::from_mls_message(&welcome_out).unwrap();
        let single = split.for_key_package_ref(&invitees[0].1).unwrap();
        assert_eq!(single, expected);
    }

    #[test]
    fn multi_recipient_welcome_splits_and_removes_secrets_list_growth() {
        let (welcome_out, invitees, _) = build_group_and_welcome(3);
        let raw_multi = welcome_out.tls_serialize_detached().unwrap();
        let split = SplitWelcome::from_mls_message(&welcome_out).unwrap();

        let join_cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut seen = std::collections::BTreeSet::new();
        for (provider, kp_ref) in &invitees {
            let single = split.for_key_package_ref(kp_ref).unwrap();
            assert!(seen.insert(single.clone()));
            let msg_in = MlsMessageIn::tls_deserialize_exact(single.as_slice()).unwrap();
            let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
                panic!("expected Welcome");
            };
            assert_eq!(welcome.secrets().len(), 1);
            assert_eq!(
                welcome.secrets()[0].new_member().as_slice(),
                kp_ref.as_slice()
            );
            let entry_len = welcome.secrets()[0].tls_serialized_len();
            assert!(
                raw_multi.len() - single.len() >= 2 * entry_len,
                "single-recipient Welcome must drop the other 2 EncryptedGroupSecrets entries"
            );

            // Unmodified OpenMLS joins the extracted single-entry Welcome.
            let processed =
                ProcessedWelcome::new_from_welcome(provider, &join_cfg, welcome).unwrap();
            processed
                .into_staged_welcome(provider, None)
                .unwrap()
                .into_group(provider)
                .unwrap();
        }
    }

    #[test]
    fn unknown_key_package_ref_is_rejected() {
        let (welcome_out, _, _) = build_group_and_welcome(1);
        let split = SplitWelcome::from_mls_message(&welcome_out).unwrap();
        let err = split.for_key_package_ref(&[0xaa; 32]).unwrap_err();
        assert!(
            matches!(
                err,
                EngineError::Backend(ref msg)
                    if msg == "Welcome is missing encrypted group secrets for target KeyPackage"
            ),
            "{err:?}"
        );
    }

    #[test]
    fn non_welcome_message_is_rejected() {
        let (_, _, commit_out) = build_group_and_welcome(1);
        let err = match SplitWelcome::from_mls_message(&commit_out) {
            Ok(_) => panic!("non-Welcome MLSMessageOut must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                EngineError::Serialize(ref msg) if msg == "MLS message did not carry a Welcome"
            ),
            "{err:?}"
        );
    }

    #[test]
    fn multi_recipient_pq_sha384_welcome_splits_by_48_byte_key_package_ref() {
        let suite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
        let creator_provider = OpenMlsRustCrypto::default();
        let creator_signer =
            SignatureKeyPair::generate(creator_provider.crypto(), suite.signature_algorithm())
                .unwrap();
        let creator_cred = CredentialWithKey {
            credential: BasicCredential::new(vec![0x01; 32]).into(),
            signature_key: creator_signer.public().into(),
        };
        let caps = Capabilities::new(
            None,
            Some(&[suite]),
            None,
            None,
            Some(&[CredentialType::Basic]),
        );
        let group_config = MlsGroupCreateConfig::builder()
            .ciphersuite(suite)
            .capabilities(caps.clone())
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let mut group = MlsGroup::new(
            &creator_provider,
            &creator_signer.signer(creator_provider.crypto()),
            &group_config,
            creator_cred,
        )
        .unwrap();

        let mut recipients = Vec::new();
        let mut key_packages = Vec::new();
        for idx in 0..2 {
            let provider = OpenMlsRustCrypto::default();
            let signer =
                SignatureKeyPair::generate(provider.crypto(), suite.signature_algorithm()).unwrap();
            let cred = CredentialWithKey {
                credential: BasicCredential::new(vec![0x30 + idx as u8; 32]).into(),
                signature_key: signer.public().into(),
            };
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(caps.clone())
                .build(suite, &provider, &signer.signer(provider.crypto()), cred)
                .unwrap();
            let kp_ref = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .unwrap()
                .as_slice()
                .to_vec();
            assert_eq!(
                kp_ref.len(),
                48,
                "SHA-384 ciphersuite must yield 48-byte KeyPackageRef"
            );
            key_packages.push(bundle.key_package().clone());
            recipients.push((provider, kp_ref));
        }

        let (_commit, welcome_out, _group_info) = group
            .add_members(
                &creator_provider,
                &creator_signer.signer(creator_provider.crypto()),
                &key_packages,
            )
            .unwrap();
        let split = SplitWelcome::from_mls_message(&welcome_out).unwrap();
        let join_cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        for (provider, kp_ref) in &recipients {
            let single = split.for_key_package_ref(kp_ref).unwrap();
            let msg_in = MlsMessageIn::tls_deserialize_exact(&single).unwrap();
            let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
                panic!("expected Welcome");
            };
            assert_eq!(welcome.secrets().len(), 1);
            assert_eq!(
                welcome.secrets()[0].new_member().as_slice(),
                kp_ref.as_slice()
            );
            ProcessedWelcome::new_from_welcome(provider, &join_cfg, welcome)
                .unwrap()
                .into_staged_welcome(provider, None)
                .unwrap()
                .into_group(provider)
                .unwrap();
        }
    }
}

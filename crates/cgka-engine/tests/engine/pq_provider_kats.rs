//! Cross-provider post-quantum KATs (`openmls_libcrux_crypto` vs
//! `openmls_rust_crypto`), ML-DSA interop, the `0x0001` non-strict Ed25519
//! divergence guard explaining Config A retention, and the strict classical
//! (`0x0001`-only) engine gate (#3972, #3973 Option A).
//!
//! Note: `crates/workspace-hack` unifies `draft-ietf-mls-pq-ciphersuites`
//! across workspace `[dev-dependencies]` test builds. Shipped production
//! builds (`cgka-engine`'s `pq-ciphersuites-experimental` default, #4310) enable
//! the PQ ciphersuite alongside `0x0001` on the RustCrypto provider; the
//! separate `openmls_libcrux_crypto` provider stays test-only. The
//! classical-only engine in this file is one engine configuration, not the
//! shipped app: see the app's default group creation test
//! (`default_config_founds_post_quantum_and_stays_classical_with_classical_peers`
//! in `marmot-app`) for the dual-suite policy.

#![expect(
    clippy::disallowed_methods,
    reason = "inspects underlying OpenMLS state to assert group and LeafNode ciphersuites"
)]

use crate::support;
use cgka_engine::account_identity_proof::account_identity_proof_component;
use cgka_engine::wire_format::PURE_PLAINTEXT_WIRE_FORMAT_POLICY;
use cgka_engine::{DEFAULT_CIPHERSUITE, Engine, EngineBuilder};
use cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID;
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest};
use cgka_traits::error::EngineError;
use cgka_traits::storage::{GroupStorage as _, StorageProvider as _};
use cgka_traits::types::MessageId;
use openmls::extensions::{AppDataDictionaryExtension, Extension, Extensions};
use openmls::group::{MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, StagedWelcome};
use openmls::prelude::{
    BasicCredential, Capabilities, CredentialType, CredentialWithKey, KeyPackage,
    LeafNodeParameters, Lifetime, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut,
    ProcessedMessageContent, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::{CryptoProvider as LibcruxCrypto, Provider as LibcruxProvider};
use openmls_rust_crypto::{OpenMlsRustCrypto, RustCrypto};
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::types::{Ciphersuite, HpkeKemType, SignatureScheme, VerifiableCiphersuite};
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;
use tls_codec::{Deserialize as _, Serialize as _};

const PQ_CIPHERSUITES: [Ciphersuite; 3] = [
    Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
    Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
];

struct HpkePqKat {
    ciphersuite: Ciphersuite,
    expected_kem: HpkeKemType,
    ikm_r_hex: &'static str,
    expected_sk_r_hex: &'static str,
    expected_pk_r_sha256_hex: &'static str,
}

// Reference vectors from draft-ietf-hpke-pq (matching OpenMLS's upstream KAT suite).
const HPKE_PQ_KATS: [HpkePqKat; 3] = [
    HpkePqKat {
        ciphersuite: Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        expected_kem: HpkeKemType::XWingKemDraft6,
        ikm_r_hex: "c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0",
        expected_sk_r_hex: "b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be",
        expected_pk_r_sha256_hex: "ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099",
    },
    HpkePqKat {
        ciphersuite: Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
        expected_kem: HpkeKemType::MlKem768,
        ikm_r_hex: "a60b35f174ce9ac7a4ff5b9f81e38125b03506ecbd56a3a55c31ece0f59070520729773a61a499d5137daaef824b493848b6e4dd332a815ff19aa9f58a381eb8",
        expected_sk_r_hex: "80008d036609972cf761d7e2d3b831e48d3e941cda94fbf9bae09bca87373f9bb7411f58fd3324ba1d0daa5a7b42768c5b53e1df29c28d4f5428a8233a905089",
        expected_pk_r_sha256_hex: "80aabb142999e683475598517f3bca6b9b8c8f01109ec8f861b450d2a8b9148d",
    },
    HpkePqKat {
        ciphersuite: Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        expected_kem: HpkeKemType::MlKem1024,
        ikm_r_hex: "d6688a981deeff1d1273426af8a44aab877c50b6e8ac74b11e01a5960d97c03bffd9634894d255c424c80c74e0930b85b9f4c60e22a3efb09f4bad4749be427b",
        expected_sk_r_hex: "73a9ffe155d39edcc023b11171ad6cf541ff85eff68c33b521ba25cbb1b7079bf848b63f5b8ca53f809255b51f1bef24b342d706a77cb460981e16b2ce737552",
        expected_pk_r_sha256_hex: "b45440fa44f6a7046ecf45d77fdd4fd9f02982defa787501ba365f0c264d9f73",
    },
];

struct MlDsaSpec {
    scheme: SignatureScheme,
    pk_len: usize,
    sig_len: usize,
}

const ML_DSA_SPECS: [MlDsaSpec; 3] = [
    MlDsaSpec {
        scheme: SignatureScheme::MLDSA44,
        pk_len: 1312,
        sig_len: 2420,
    },
    MlDsaSpec {
        scheme: SignatureScheme::MLDSA65,
        pk_len: 1952,
        sig_len: 3309,
    },
    MlDsaSpec {
        scheme: SignatureScheme::MLDSA87,
        pk_len: 2592,
        sig_len: 4627,
    },
];

#[test]
fn pq_ciphersuite_codepoints_match_draft_08() {
    let expected = [
        (
            0x0020_u16,
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        ),
        (
            0x0021_u16,
            Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
        ),
        (
            0x0022_u16,
            Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        ),
    ];
    for (codepoint, suite) in expected {
        assert_eq!(u16::from(suite), codepoint, "{suite:?}");
        assert_eq!(
            Ciphersuite::try_from(codepoint),
            Ok(suite),
            "codepoint {codepoint:#06x} must map to {suite:?}"
        );
    }
    for retired in [0x0052_u16, 0x0051_u16, 0x0907_u16] {
        assert!(
            Ciphersuite::try_from(retired).is_err(),
            "retired provisional codepoint {retired:#06x} must not decode"
        );
    }
}

#[test]
fn pq_hpke_kats_match_across_libcrux_and_rust_crypto() {
    let libcrux = LibcruxCrypto::new().unwrap();
    let rust_crypto = RustCrypto::default();

    for kat in &HPKE_PQ_KATS {
        let suite = kat.ciphersuite;
        assert_eq!(suite.hpke_kem_algorithm(), kat.expected_kem);
        libcrux.supports(suite).unwrap();
        rust_crypto.supports(suite).unwrap();

        let ikm_r = hex::decode(kat.ikm_r_hex).unwrap();
        let expected_sk_r = hex::decode(kat.expected_sk_r_hex).unwrap();

        let kp_libcrux = libcrux
            .derive_hpke_keypair(suite.hpke_config(), &ikm_r)
            .unwrap();
        let kp_rust = rust_crypto
            .derive_hpke_keypair(suite.hpke_config(), &ikm_r)
            .unwrap();

        assert_eq!(&*kp_libcrux.private, expected_sk_r.as_slice(), "{suite:?}");
        assert_eq!(&*kp_rust.private, expected_sk_r.as_slice(), "{suite:?}");
        assert_eq!(
            hex::encode(Sha256::digest(&kp_libcrux.public)),
            kat.expected_pk_r_sha256_hex,
            "{suite:?}: libcrux pkRm digest"
        );
        assert_eq!(
            kp_libcrux.public, kp_rust.public,
            "{suite:?}: public keys must match identically across providers"
        );

        let info = b"marmot-pq-hpke-kat-info";
        let aad = b"marmot-pq-hpke-kat-aad";
        let plaintext = b"post-quantum hpke cross-provider round-trip";

        let ct_libcrux = libcrux
            .hpke_seal(suite.hpke_config(), &kp_rust.public, info, aad, plaintext)
            .unwrap();
        assert_eq!(
            rust_crypto
                .hpke_open(
                    suite.hpke_config(),
                    &ct_libcrux,
                    &kp_rust.private,
                    info,
                    aad
                )
                .unwrap(),
            plaintext
        );

        let ct_rust = rust_crypto
            .hpke_seal(
                suite.hpke_config(),
                &kp_libcrux.public,
                info,
                aad,
                plaintext,
            )
            .unwrap();
        assert_eq!(
            libcrux
                .hpke_open(
                    suite.hpke_config(),
                    &ct_rust,
                    &kp_libcrux.private,
                    info,
                    aad
                )
                .unwrap(),
            plaintext
        );

        assert!(
            libcrux
                .hpke_open(
                    suite.hpke_config(),
                    &ct_rust,
                    &kp_libcrux.private,
                    info,
                    b"tampered-aad"
                )
                .is_err(),
            "{suite:?}: tampered AAD must fail decryption"
        );
    }
}

#[test]
fn pq_ml_dsa_interoperates_across_libcrux_and_rust_crypto() {
    let libcrux = LibcruxCrypto::new().unwrap();
    let rust_crypto = RustCrypto::default();
    let payload = b"marmot-pq-ml-dsa-cross-provider-payload";
    let tampered = b"marmot-pq-ml-dsa-tampered-payload";

    for spec in &ML_DSA_SPECS {
        let (sk_libcrux, pk_libcrux) = libcrux.signature_key_gen(spec.scheme).unwrap();
        let (sk_rust, pk_rust) = rust_crypto.signature_key_gen(spec.scheme).unwrap();

        assert_eq!(
            sk_libcrux.len(),
            32,
            "{:?}: 32-byte FIPS 204 seed",
            spec.scheme
        );
        assert_eq!(
            sk_rust.len(),
            32,
            "{:?}: 32-byte FIPS 204 seed",
            spec.scheme
        );
        assert_eq!(pk_libcrux.len(), spec.pk_len, "{:?}: pk len", spec.scheme);
        assert_eq!(pk_rust.len(), spec.pk_len, "{:?}: pk len", spec.scheme);

        // Both cross-verification of signatures and cross-provider 32-byte seed import.
        for (origin, sk, pk) in [
            ("libcrux", &sk_libcrux, &pk_libcrux),
            ("rust_crypto", &sk_rust, &pk_rust),
        ] {
            let sig_l = libcrux.sign(spec.scheme, payload, sk).unwrap();
            let sig_r = rust_crypto.sign(spec.scheme, payload, sk).unwrap();
            assert_eq!(sig_l.len(), spec.sig_len, "{:?}/{origin}", spec.scheme);
            assert_eq!(sig_r.len(), spec.sig_len, "{:?}/{origin}", spec.scheme);

            libcrux
                .verify_signature(spec.scheme, payload, pk, &sig_r)
                .unwrap_or_else(|e| {
                    panic!(
                        "{:?}/{origin}: libcrux rejected rust_crypto sig: {e:?}",
                        spec.scheme
                    )
                });
            rust_crypto
                .verify_signature(spec.scheme, payload, pk, &sig_l)
                .unwrap_or_else(|e| {
                    panic!(
                        "{:?}/{origin}: rust_crypto rejected libcrux sig: {e:?}",
                        spec.scheme
                    )
                });
            assert!(
                libcrux
                    .verify_signature(spec.scheme, tampered, pk, &sig_r)
                    .is_err(),
                "{:?}/{origin}: tampered payload must fail",
                spec.scheme
            );
            assert!(
                rust_crypto
                    .verify_signature(spec.scheme, tampered, pk, &sig_l)
                    .is_err(),
                "{:?}/{origin}: tampered payload must fail",
                spec.scheme
            );
        }
    }
}

fn round_trip_mls_group<P1: OpenMlsProvider, P2: OpenMlsProvider>(
    suite: Ciphersuite,
    alice_provider: &P1,
    bob_provider: &P2,
    alice_id: &[u8],
    bob_id: &[u8],
) {
    // Use SignatureKeyPair::generate + signer(provider.crypto()) so ML-DSA signs
    // through each provider's own OpenMlsCrypto implementation.
    let alice_kp_sig =
        SignatureKeyPair::generate(alice_provider.crypto(), suite.signature_algorithm()).unwrap();
    let bob_kp_sig =
        SignatureKeyPair::generate(bob_provider.crypto(), suite.signature_algorithm()).unwrap();
    let alice_signer = alice_kp_sig.signer(alice_provider.crypto());
    let bob_signer = bob_kp_sig.signer(bob_provider.crypto());

    let alice_cred = CredentialWithKey {
        credential: BasicCredential::new(alice_id.to_vec()).into(),
        signature_key: alice_kp_sig.public().into(),
    };
    let bob_cred = CredentialWithKey {
        credential: BasicCredential::new(bob_id.to_vec()).into(),
        signature_key: bob_kp_sig.public().into(),
    };

    let caps = Capabilities::new(
        None,
        Some(&[suite]),
        None,
        None,
        Some(&[CredentialType::Basic]),
    );
    let bob_kp_wire = KeyPackage::builder()
        .leaf_node_capabilities(caps.clone())
        .build(suite, bob_provider, &bob_signer, bob_cred)
        .unwrap()
        .key_package()
        .tls_serialize_detached()
        .unwrap();
    let bob_kp = openmls::prelude::KeyPackageIn::tls_deserialize_exact(&bob_kp_wire)
        .unwrap()
        .validate(alice_provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();

    let create_cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(suite)
        .capabilities(caps)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let mut alice_group =
        MlsGroup::new(alice_provider, &alice_signer, &create_cfg, alice_cred).unwrap();

    let (_commit, welcome, _gi) = alice_group
        .add_members(alice_provider, &alice_signer, &[bob_kp])
        .unwrap();
    alice_group.merge_pending_commit(alice_provider).unwrap();

    let welcome_wire = welcome.tls_serialize_detached().unwrap();
    let MlsMessageBodyIn::Welcome(welcome_in) = MlsMessageIn::tls_deserialize_exact(&welcome_wire)
        .unwrap()
        .extract()
    else {
        panic!("expected Welcome");
    };
    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut bob_group = StagedWelcome::new_from_welcome(bob_provider, &join_cfg, welcome_in, None)
        .unwrap()
        .into_group(bob_provider)
        .unwrap();
    assert_eq!(
        alice_group.epoch_authenticator().as_slice(),
        bob_group.epoch_authenticator().as_slice(),
        "{suite:?}: epoch authenticator mismatch after Welcome"
    );

    // Application message Alice -> Bob.
    let app_msg_1 = alice_group
        .create_message(alice_provider, &alice_signer, b"hello pq epoch 1")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let app_in_1 = MlsMessageIn::tls_deserialize_exact(&app_msg_1)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let ProcessedMessageContent::ApplicationMessage(app_pt_1) = bob_group
        .process_message(bob_provider, app_in_1)
        .unwrap()
        .into_content()
    else {
        panic!("expected ApplicationMessage");
    };
    assert_eq!(app_pt_1.into_bytes(), b"hello pq epoch 1");

    // Self-update Commit Bob -> Alice across providers.
    let commit_bundle = bob_group
        .self_update(bob_provider, &bob_signer, LeafNodeParameters::default())
        .unwrap();
    bob_group.merge_pending_commit(bob_provider).unwrap();
    let (commit_out, _welcome_opt, _gi_opt) = commit_bundle.into_contents();
    let commit_wire = commit_out.tls_serialize_detached().unwrap();
    let commit_in = MlsMessageIn::tls_deserialize_exact(&commit_wire)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = alice_group
        .process_message(alice_provider, commit_in)
        .unwrap()
        .into_content()
    else {
        panic!("expected StagedCommitMessage");
    };
    alice_group
        .merge_staged_commit(alice_provider, *staged)
        .unwrap();
    assert_eq!(
        alice_group.epoch_authenticator().as_slice(),
        bob_group.epoch_authenticator().as_slice(),
        "{suite:?}: epoch authenticator mismatch after self_update Commit"
    );

    // Post-commit application message Bob -> Alice.
    let app_msg_2 = bob_group
        .create_message(bob_provider, &bob_signer, b"hello pq epoch 2")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let app_in_2 = MlsMessageIn::tls_deserialize_exact(&app_msg_2)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let ProcessedMessageContent::ApplicationMessage(app_pt_2) = alice_group
        .process_message(alice_provider, app_in_2)
        .unwrap()
        .into_content()
    else {
        panic!("expected post-commit ApplicationMessage");
    };
    assert_eq!(app_pt_2.into_bytes(), b"hello pq epoch 2");
}

#[test]
fn pq_mls_group_welcome_commit_message_round_trip_across_providers() {
    let libcrux_a = LibcruxProvider::new().unwrap();
    let rust_b = OpenMlsRustCrypto::default();
    let rust_a = OpenMlsRustCrypto::default();
    let libcrux_b = LibcruxProvider::new().unwrap();

    for suite in PQ_CIPHERSUITES {
        round_trip_mls_group(suite, &libcrux_a, &rust_b, b"alice-libcrux", b"bob-rust");
        round_trip_mls_group(suite, &rust_a, &libcrux_b, b"alice-rust", b"bob-libcrux");
    }
}

fn valid_identity(seed: &[u8]) -> Vec<u8> {
    use k256::schnorr::SigningKey;
    let mut counter = 0u64;
    loop {
        let mut material = [0u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-test-identity-v1");
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        material.copy_from_slice(&hasher.finalize());
        if let Ok(sk) = SigningKey::from_slice(&material) {
            return sk.verifying_key().to_bytes().to_vec();
        }
        counter += 1;
    }
}

#[test]
fn classical_only_engine_strictly_gates_pq_ciphersuites_to_default_0x0001() {
    assert_eq!(
        DEFAULT_CIPHERSUITE,
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    );

    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine: Engine<SqliteAccountStorage> = EngineBuilder::new(storage.clone())
        .identity(valid_identity(b"pq-gate-check"))
        .account_identity_proof_signer(support::proof_signer(b"pq-gate-check"))
        .peeler(Box::new(support::epoch_sealed_peeler::EpochSealedPeeler))
        .build()
        .unwrap();

    // KeyPackage advertisement must be strictly 0x0001 and must not advertise PQ suites.
    let kp = engine.fresh_key_package().unwrap();
    let MlsMessageBodyIn::KeyPackage(kp_in) = MlsMessageIn::tls_deserialize_exact(kp.bytes())
        .unwrap()
        .extract()
    else {
        panic!("expected KeyPackage");
    };
    let kp_validated = kp_in
        .validate(&cgka_engine::provider::new_crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let expected_suite = VerifiableCiphersuite::from(DEFAULT_CIPHERSUITE);
    assert_eq!(kp_validated.ciphersuite(), DEFAULT_CIPHERSUITE);
    assert_eq!(
        kp_validated.leaf_node().capabilities().ciphersuites(),
        &[expected_suite]
    );
    for pq_suite in PQ_CIPHERSUITES {
        assert!(
            !kp_validated
                .leaf_node()
                .capabilities()
                .ciphersuites()
                .contains(&VerifiableCiphersuite::from(pq_suite)),
            "classical-only engine KeyPackage must not advertise {pq_suite:?}"
        );
    }

    // Group creation must also stay strictly 0x0001.
    let (group_id, _send_result) = engine
        .create_group(CreateGroupRequest {
            name: "Strict 0x0001 Group".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();

    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mls_group = MlsGroup::load(storage.mls_storage(), &mls_gid)
        .unwrap()
        .unwrap();
    assert_eq!(mls_group.ciphersuite(), DEFAULT_CIPHERSUITE);
    assert_eq!(engine.supported_ciphersuites(), &[DEFAULT_CIPHERSUITE]);
    #[cfg(not(feature = "pq-ciphersuites-experimental"))]
    for pq_suite in PQ_CIPHERSUITES {
        let rejected = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
            .identity(valid_identity(b"pq-gate-reject"))
            .account_identity_proof_signer(support::proof_signer(b"pq-gate-reject"))
            .peeler(Box::new(support::epoch_sealed_peeler::EpochSealedPeeler))
            .ciphersuite(pq_suite)
            .build();
        assert!(
            matches!(
                rejected,
                Err(EngineError::UnsupportedCiphersuite { got, .. }) if got == u16::from(pq_suite)
            ),
            "EngineBuilder must reject PQ ciphersuite {pq_suite:?} when pq-ciphersuites-experimental is off"
        );
        let rejected_multi =
            EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
                .identity(valid_identity(b"pq-gate-reject"))
                .account_identity_proof_signer(support::proof_signer(b"pq-gate-reject"))
                .peeler(Box::new(support::epoch_sealed_peeler::EpochSealedPeeler))
                .supported_ciphersuites([DEFAULT_CIPHERSUITE, pq_suite])
                .build();
        assert!(
            matches!(
                rejected_multi,
                Err(EngineError::UnsupportedCiphersuite { got, .. }) if got == u16::from(pq_suite)
            ),
            "EngineBuilder::supported_ciphersuites must reject {pq_suite:?} when pq-ciphersuites-experimental is off"
        );
    }

    assert_eq!(
        mls_group
            .own_leaf_node()
            .unwrap()
            .capabilities()
            .ciphersuites(),
        &[expected_suite]
    );

    // Inbound KeyPackage metadata/admission and Welcome exclusion on PQ ciphersuites.
    // Build a second classical-only 0x0001 KeyPackage as an exact control: everything in
    // `admissible_pq_kp` matches it (protocol_profile, capabilities, lifetime,
    // AppDataDictionary, last-resort flag, and valid AccountIdentityProof) except
    // the ciphersuite and corresponding ML-DSA signature scheme.
    let peer_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut peer_engine: Engine<SqliteAccountStorage> = EngineBuilder::new(peer_storage)
        .identity(valid_identity(b"pq-gate-peer-0x0001"))
        .account_identity_proof_signer(support::proof_signer(b"pq-gate-peer-0x0001"))
        .peeler(Box::new(support::epoch_sealed_peeler::EpochSealedPeeler))
        .build()
        .unwrap();
    let control_0x0001_kp = peer_engine.fresh_key_package().unwrap();
    let control_meta = cgka_engine::key_package_metadata(&control_0x0001_kp).unwrap();
    let MlsMessageBodyIn::KeyPackage(control_kp_in) =
        MlsMessageIn::tls_deserialize_exact(control_0x0001_kp.bytes())
            .unwrap()
            .extract()
    else {
        panic!("expected control KeyPackage");
    };
    let control_kp_validated = control_kp_in
        .validate(&cgka_engine::provider::new_crypto(), ProtocolVersion::Mls10)
        .unwrap();

    let mut create_req = CreateGroupRequest {
        name: "Reject PQ Metadata".into(),
        description: String::new(),
        members: vec![],
        required_features: vec![],
        app_components: vec![],
        initial_admins: vec![],
    };
    let requirements = engine.create_key_package_requirements(&create_req).unwrap();
    assert!(
        requirements.supports_metadata(&control_meta),
        "control 0x0001 KeyPackage metadata must be accepted by requirements"
    );
    assert!(
        requirements.validate(&control_0x0001_kp).is_ok(),
        "control 0x0001 KeyPackage must pass KeyPackageRequirements::validate"
    );
    for pq_suite in PQ_CIPHERSUITES {
        let mut pq_meta = control_meta.clone();
        pq_meta.ciphersuite = u16::from(pq_suite);
        assert!(
            !requirements.supports_metadata(&pq_meta),
            "discovery filter must reject {pq_suite:?} KeyPackage metadata when only ciphersuite differs"
        );
    }

    let pq_suite = PQ_CIPHERSUITES[0];
    let pq_alice = LibcruxProvider::new().unwrap();
    let pq_bob = LibcruxProvider::new().unwrap();
    let control_caps = control_kp_validated.leaf_node().capabilities();
    let pq_caps = Capabilities::new(
        None,
        Some(&[pq_suite]),
        Some(control_caps.extensions()),
        Some(control_caps.proposals()),
        Some(control_caps.credentials()),
    );
    let pq_alice_sig =
        SignatureKeyPair::generate(pq_alice.crypto(), pq_suite.signature_algorithm()).unwrap();
    let pq_bob_sig =
        SignatureKeyPair::generate(pq_bob.crypto(), pq_suite.signature_algorithm()).unwrap();
    let pq_alice_signer = pq_alice_sig.signer(pq_alice.crypto());
    let pq_bob_signer = pq_bob_sig.signer(pq_bob.crypto());
    let pq_bob_id = valid_identity(b"pq-peer-bob");
    let pq_bob_proof = account_identity_proof_component(
        &pq_bob_id,
        pq_bob_sig.public(),
        pq_suite,
        pq_suite.signature_algorithm(),
        1_700_000_000,
        support::proof_signer(b"pq-peer-bob").as_ref(),
    )
    .unwrap();
    let mut pq_dict = control_kp_validated
        .leaf_node()
        .extensions()
        .app_data_dictionary()
        .expect("classical-only engine KeyPackage must carry AppDataDictionary")
        .dictionary()
        .clone();
    pq_dict.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, pq_bob_proof);
    let pq_bob_cred = CredentialWithKey {
        credential: BasicCredential::new(pq_bob_id).into(),
        signature_key: pq_bob_sig.public().into(),
    };
    let pq_bob_kp_bundle = KeyPackage::builder()
        .key_package_lifetime(Lifetime::new(30 * 24 * 60 * 60))
        .leaf_node_capabilities(pq_caps.clone())
        .leaf_node_extensions(
            Extensions::from_vec(vec![Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(pq_dict),
            )])
            .unwrap(),
        )
        .mark_as_last_resort()
        .build(pq_suite, &pq_bob, &pq_bob_signer, pq_bob_cred)
        .unwrap();
    let pq_bob_kp_msg: MlsMessageOut = pq_bob_kp_bundle.key_package().clone().into();
    let admissible_pq_kp =
        cgka_traits::engine::KeyPackage::new(pq_bob_kp_msg.tls_serialize_detached().unwrap())
            .with_protocol_profile(engine.new_protocol_profile());
    assert_eq!(
        cgka_engine::key_package_metadata(&admissible_pq_kp)
            .expect("PQ KeyPackage must pass identity-proof and Marmot metadata parsing")
            .ciphersuite,
        u16::from(pq_suite)
    );

    let validate_err = requirements
        .validate(&admissible_pq_kp)
        .expect_err("KeyPackageRequirements::validate must reject PQ KeyPackage on ciphersuite");
    assert!(
        matches!(validate_err, EngineError::Other(ref msg) if msg == "KeyPackage does not match target group profile or ciphersuite"),
        "expected ciphersuite/profile mismatch error, got {validate_err:?}"
    );
    create_req.members = vec![admissible_pq_kp];
    let create_err = engine.create_group(create_req).expect_err(
        "classical-only engine create_group must reject an otherwise admissible PQ KeyPackage",
    );
    assert!(
        matches!(
            create_err,
            EngineError::UnsupportedCiphersuite { got, required }
                if got == u16::from(pq_suite) && required == u16::from(DEFAULT_CIPHERSUITE)
        ),
        "expected UnsupportedCiphersuite on PQ invitee, got {create_err:?}"
    );
    assert_eq!(storage.list_groups().unwrap(), vec![group_id.clone()]);

    let pq_alice_cred = CredentialWithKey {
        credential: BasicCredential::new(valid_identity(b"pq-peer-alice")).into(),
        signature_key: pq_alice_sig.public().into(),
    };
    let mut pq_group = MlsGroup::new(
        &pq_alice,
        &pq_alice_signer,
        &MlsGroupCreateConfig::builder()
            .ciphersuite(pq_suite)
            .capabilities(pq_caps)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build(),
        pq_alice_cred,
    )
    .unwrap();
    // Explicit Welcome exclusion invariant: a classical-only engine mints exclusively
    // 0x0001 KeyPackages, so a PQ sender cannot wrap a Welcome for its KeyPackage
    // (ciphersuite mismatch). An unsolicited PQ Welcome is rejected the same way:
    // the join path checks the Welcome suite before looking for a local bundle, so
    // it fails with `UnsupportedCiphersuite` below.
    let cross_suite_add = pq_group.add_members(&pq_alice, &pq_alice_signer, &[kp_validated]);
    assert!(
        cross_suite_add.is_err(),
        "0x0020 group cannot encrypt a Welcome for a classical-only engine's 0x0001 KeyPackage"
    );
    let (_commit, pq_welcome, _gi) = pq_group
        .add_members(
            &pq_alice,
            &pq_alice_signer,
            &[pq_bob_kp_bundle.key_package().clone()],
        )
        .unwrap();
    let pq_welcome_msg = support::raw_inbox::raw_welcome_message(
        MessageId::new(vec![0x20; 32]),
        pq_welcome.tls_serialize_detached().unwrap(),
        engine.self_id(),
    );
    let welcome_err = support::raw_inbox::join_raw(&mut engine, pq_welcome_msg)
        .expect_err("default [0x0001] engine must reject an inbound PQ Welcome");
    assert!(
        matches!(
            welcome_err,
            EngineError::UnsupportedCiphersuite { got, required }
                if got == u16::from(pq_suite) && required == u16::from(DEFAULT_CIPHERSUITE)
        ),
        "expected UnsupportedCiphersuite on default [0x0001] engine receiving {pq_suite:?}, got {welcome_err:?}"
    );
    assert_eq!(storage.list_groups().unwrap(), vec![group_id]);
}

#[test]
fn ed25519_small_order_identity_key_exposes_libcrux_vs_rust_crypto_divergence() {
    // RFC 8032 / ZIP-215 small-order identity point (`pk = [1, 0..]`) with
    // `R = [1, 0..]`, `S = 0`: `ed25519_dalek::VerifyingKey::verify_strict`
    // inside `openmls_rust_crypto` rejects this forgery, whereas
    // `openmls_libcrux_crypto`'s `hacl::ed25519::verify` currently accepts it.
    // Production retains Config A (`RustCrypto`) to avoid a `0x0001` consensus split.
    let mut pk = [0u8; 32];
    pk[0] = 1;
    let mut sig = [0u8; 64];
    sig[0] = 1;
    let msg = b"marmot-ed25519-verify-strict-divergence";

    let production_crypto = cgka_engine::provider::new_crypto();
    assert!(
        production_crypto
            .verify_signature(SignatureScheme::ED25519, msg, &pk, &sig)
            .is_err(),
        "production RustCrypto provider must reject small-order Ed25519 identity key"
    );

    let libcrux = LibcruxCrypto::new().unwrap();
    libcrux
        .verify_signature(SignatureScheme::ED25519, msg, &pk, &sig)
        .expect(
            "tripwire: current openmls_libcrux_crypto accepts non-strict small-order Ed25519 identity point; if this fails after an upstream update, libcrux verifies strictly — re-evaluate Config B per #3972",
        );
}

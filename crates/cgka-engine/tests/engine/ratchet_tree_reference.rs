//! Integration tests for #3516 PR 3 (`cgka-engine`):
//! - Blob AEAD/padding/framing (`ratchet_tree_blob`)
//! - Non-consuming pre-fetch inspection (`R1`, `R9`, `R11`, reset-date vs reset-sender)
//! - `MLS-Exporter("marmot", "ratchet-tree-v1", 32)` key derivation parity (`0x0001` & PQ `0x0020`)
//! - `SiblingWelcomeV4` wire codec & sibling pre-fetch/hold/join handling
//! - Rejoin-offer per-delivery helpers

#![expect(
    clippy::disallowed_methods,
    reason = "integration tests inspect stored records and OpenMLS state directly"
)]

use crate::support;
use crate::support::raw_inbox::{raw_unseal, raw_welcome_message};
use crate::support::{FixedClock, MockPeeler, pad32, sha256_id};
use crate::support::{group_request, in_suite, under_id};
use cgka_engine::DEFAULT_CIPHERSUITE;
use cgka_engine::RatchetTreeFetchInspection;
use cgka_engine::engine::{Engine, EngineBuilder};
use cgka_engine::private_key_packages::SiblingWelcome;
use cgka_engine::provider::{EngineCrypto, EngineOpenMlsProvider, new_crypto};
use cgka_engine::ratchet_tree_blob::{
    RatchetTreeBlobError, RatchetTreeBlobKey, decrypt_and_verify_ratchet_tree_blob,
    encrypt_ratchet_tree_blob, padded_len,
};
use cgka_traits::Timestamp;
use cgka_traits::app_components::DeviceSlotId;
use cgka_traits::engine::{
    CgkaEngine as _, CreateGroupOptions, CreateGroupRequest, ForwardedInvitation, KeyPackage,
    OutboundWelcome, SealedWelcome, SendIntent, SendResult,
};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage};
use cgka_traits::maintenance::{KeyPackageLifecycleState, OsEntropy};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlobState, OutboundRatchetTreeMode, RATCHET_TREE_AEAD_AAD,
    RATCHET_TREE_EXPORTER_CONTEXT, RATCHET_TREE_EXPORTER_LABEL,
    RATCHET_TREE_REFERENCE_EXTENSION_TYPE, RATCHET_TREE_REFERENCE_VERSION,
    RatchetTreeCustodyPolicy, RatchetTreeInviteCustodyState, RatchetTreeLocator,
    RatchetTreeReference,
};
use cgka_traits::storage::{
    AccountDeviceSignerStorage as _, DeviceGroupWelcomeStorage as _, DisbandTombstoneStorage as _,
    GroupStorage as _, KeyPackageBundleStorage as _, MessageStorage as _, StorageProvider as _,
};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use cgka_traits::welcome::SiblingWelcomeJoin;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use openmls::group::MlsGroup;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{
    CredentialWithKey, ExtensionType, KeyPackage as MlsKeyPackage, KeyPackageBundle,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
use openmls_traits::types::Ciphersuite;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use storage_sqlite::SqliteAccountStorage;
use tls_codec::Serialize as _;

const PEELER: MockPeeler = MockPeeler::DEFAULT.routed().with_id(sha256_id);

const APP_TIME: u64 = 1_700_000_000;
const SLOT: DeviceSlotId = [0x42; 32];
const OTHER_SLOT: DeviceSlotId = [0x43; 32];

fn client_builder(
    seed: &[u8],
    storage: SqliteAccountStorage,
    clock: FixedClock,
) -> EngineBuilder<SqliteAccountStorage> {
    support::signed_builder(storage, seed)
        .protocol_profile(ProtocolProfile::Current)
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(PEELER))
}

fn build_client_with_suite(
    seed: &[u8],
    suite: Ciphersuite,
) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = client_builder(seed, storage.clone(), FixedClock::at(APP_TIME))
        .ciphersuite(suite)
        .supported_ciphersuites([suite])
        .build()
        .unwrap();
    (engine, storage)
}

fn build_client(seed: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    build_client_with_suite(seed, DEFAULT_CIPHERSUITE)
}

fn device_signer(storage: &SqliteAccountStorage, member: &MemberId) -> SignatureKeyPair {
    let binding = storage.account_device_signer(member).unwrap().unwrap();
    SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap()
}

fn remove_member(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    sender: &MemberId,
    removed: &MemberId,
) {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .unwrap();
    let signer = device_signer(storage, sender);
    let index = group
        .members()
        .find(|m| m.credential.serialized_content() == removed.as_slice())
        .expect("member to remove")
        .index;
    group.remove_members(&provider, &signer, &[index]).unwrap();
    group.merge_pending_commit(&provider).unwrap();
}

fn validated_key_package(crypto: &EngineCrypto, bytes: &[u8]) -> MlsKeyPackage {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).unwrap();
    let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else {
        panic!("expected MLS KeyPackage");
    };
    kp.validate(crypto, ProtocolVersion::Mls10).unwrap()
}

struct ExternalTreeAddArtifacts {
    welcome_bytes: Vec<u8>,
    tree_bytes: Vec<u8>,
    tree_key: RatchetTreeBlobKey,
    blob: Vec<u8>,
    reference: RatchetTreeReference,
}

fn commit_treeless_add_and_export_blob(
    inviter_storage: &SqliteAccountStorage,
    group_id: &GroupId,
    invitee_kps: &[&[u8]],
    suite: Ciphersuite,
) -> ExternalTreeAddArtifacts {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, inviter_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .expect("inviter OpenMLS group must exist");
    let own_sig_key = mls_group
        .own_leaf_node()
        .expect("inviter own leaf node")
        .signature_key()
        .as_slice();
    let signer = SignatureKeyPair::read(
        inviter_storage.mls_storage(),
        own_sig_key,
        suite.signature_algorithm(),
    )
    .unwrap();
    let parsed_kps: Vec<MlsKeyPackage> = invitee_kps
        .iter()
        .map(|bytes| validated_key_package(provider.crypto(), bytes))
        .collect();

    let signer_ref = signer.signer(provider.crypto());
    let staged = mls_group
        .commit_builder()
        .propose_adds(parsed_kps)
        .force_self_update(true)
        .load_psks(provider.storage())
        .unwrap()
        .use_ratchet_tree_extension(false)
        .build(provider.crypto(), &signer_ref, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap();

    assert!(
        staged
            .group_info()
            .and_then(|gi| gi.extensions().ratchet_tree())
            .is_none(),
        "external Welcome must omit inline ratchet_tree"
    );
    let welcome_bytes = staged
        .to_welcome_msg()
        .expect("Add Commit must produce Welcome")
        .tls_serialize_detached()
        .unwrap();
    mls_group.merge_pending_commit(&provider).unwrap();

    let exported = mls_group
        .export_secret(
            provider.crypto(),
            RATCHET_TREE_EXPORTER_LABEL,
            RATCHET_TREE_EXPORTER_CONTEXT,
            32,
        )
        .unwrap();
    let tree_key = RatchetTreeBlobKey::try_from_slice(exported.as_slice()).unwrap();
    let tree_bytes = mls_group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    let blob = encrypt_ratchet_tree_blob(&tree_bytes, &tree_key, [0x11; 12]).unwrap();
    let blob_sha256: [u8; 32] = Sha256::digest(&blob).into();
    let reference = RatchetTreeReference {
        version: RATCHET_TREE_REFERENCE_VERSION,
        blob_sha256,
        blob_size: blob.len() as u32,
        available_until: APP_TIME + 86_400,
        locators: vec![RatchetTreeLocator {
            kind: "blossom-v1".into(),
            value: format!("https://blossom.example/{}", hex::encode(blob_sha256)),
        }],
    };
    ExternalTreeAddArtifacts {
        welcome_bytes,
        tree_bytes,
        tree_key,
        blob,
        reference,
    }
}

impl ExternalTreeAddArtifacts {
    fn welcome(
        &self,
        tag: &[u8],
        sender: MemberId,
        recipient: MemberId,
        created_at: Timestamp,
    ) -> (TransportMessage, PeeledMessage) {
        peeled_external_welcome(
            tag,
            sender,
            recipient,
            self.welcome_bytes.clone(),
            created_at,
            None,
            Some(self.reference.clone()),
        )
    }

    #[track_caller]
    fn inspect_key(
        &self,
        bob: &Engine<SqliteAccountStorage>,
        gid: &GroupId,
        msg: &TransportMessage,
        peeled: &PeeledMessage,
        expected: &str,
    ) -> RatchetTreeBlobKey {
        match bob
            .inspect_welcome_for_ratchet_tree_fetch(msg, peeled)
            .unwrap()
        {
            RatchetTreeFetchInspection::Ready {
                group_id, tree_key, ..
            } => {
                assert_eq!(&group_id, gid);
                assert_eq!(tree_key, self.tree_key);
                tree_key
            }
            other => panic!("{expected}, got {other:?}"),
        }
    }
}

fn peeled_external_welcome(
    tag: &[u8],
    sender: MemberId,
    recipient: MemberId,
    welcome_bytes: Vec<u8>,
    created_at: Timestamp,
    key_package_event_id: Option<MessageId>,
    reference: Option<RatchetTreeReference>,
) -> (TransportMessage, PeeledMessage) {
    let mut id_hash = Sha256::new();
    id_hash.update(tag);
    id_hash.update(&welcome_bytes);
    id_hash.update(recipient.as_slice());
    let msg_id = MessageId::new(id_hash.finalize().to_vec());
    let msg = raw_welcome_message(msg_id, welcome_bytes, recipient);
    unsealed_welcome(msg, sender, created_at, key_package_event_id, reference)
}

fn unsealed_welcome(
    msg: TransportMessage,
    sender: MemberId,
    timestamp: Timestamp,
    event_id: Option<MessageId>,
    reference: Option<RatchetTreeReference>,
) -> (TransportMessage, PeeledMessage) {
    let mut peeled = raw_unseal(&msg);
    peeled.sender = Some(sender);
    let PeeledContent::Welcome {
        created_at,
        key_package_event_id,
        ratchet_tree_reference,
        ..
    } = &mut peeled.content
    else {
        panic!("expected raw Welcome");
    };
    *created_at = Some(timestamp);
    *key_package_event_id = event_id;
    *ratchet_tree_reference = reference;
    (msg, peeled)
}

#[test]
fn padded_len_boundaries_and_zero_rejection() {
    assert!(padded_len(0).is_err());
    assert_eq!(padded_len(1).unwrap(), 32);
    assert_eq!(padded_len(32).unwrap(), 32);
    assert_eq!(padded_len(33).unwrap(), 64);
    assert_eq!(padded_len(64).unwrap(), 64);
    assert_eq!(padded_len(256).unwrap(), 256);
    assert_eq!(padded_len(257).unwrap(), 320);
    assert_eq!(padded_len(512).unwrap(), 512);
    assert_eq!(padded_len(513).unwrap(), 640);
    assert_eq!(padded_len(65_536).unwrap(), 65_536);
    assert_eq!(padded_len(65_537).unwrap(), 81_920);
    assert_eq!(padded_len(131_072).unwrap(), 131_072);
}

#[test]
fn blob_crypto_distinguishes_hash_or_size_mismatch_from_invalid_blob() {
    let (mut alice, alice_storage) = build_client(b"blob-alice");
    let (mut bob, _) = build_client(b"blob-bob");
    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, _) = alice
        .create_group(group_request("blob-test", vec![bob_kp]))
        .unwrap();
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(gid.as_slice());
    let mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .unwrap();
    let tree_bytes = mls_group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    let key = RatchetTreeBlobKey::from_bytes([0x5a; 32]);
    assert!(format!("{key:?}").contains("[redacted]"));
    assert!(!format!("{key:?}").contains("5a5a"));

    let blob = encrypt_ratchet_tree_blob(&tree_bytes, &key, [0x22; 12]).unwrap();
    let blob_sha256: [u8; 32] = Sha256::digest(&blob).into();
    let reference = RatchetTreeReference {
        version: 1,
        blob_sha256,
        blob_size: blob.len() as u32,
        available_until: APP_TIME + 1000,
        locators: vec![RatchetTreeLocator {
            kind: "blossom-v1".into(),
            value: format!("https://b.example/{}", hex::encode(blob_sha256)),
        }],
    };
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&blob, &reference, &key).unwrap(),
        tree_bytes
    );

    // Truncated / wrong hash -> HashOrSizeMismatch
    let mut shorter = blob.clone();
    shorter.pop();
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&shorter, &reference, &key),
        Err(RatchetTreeBlobError::HashOrSizeMismatch)
    );
    let mut tampered_unhashed = blob.clone();
    tampered_unhashed[20] ^= 0xff;
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&tampered_unhashed, &reference, &key),
        Err(RatchetTreeBlobError::HashOrSizeMismatch)
    );

    // Wrong key against matching hash -> InvalidBlob
    let wrong_key = RatchetTreeBlobKey::from_bytes([0x5b; 32]);
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&blob, &reference, &wrong_key),
        Err(RatchetTreeBlobError::InvalidBlob("aead_decrypt_failed"))
    );

    // Helper encrypting arbitrary plaintext under matching reference hash/size.
    let wrap_plain = |plain: &[u8]| {
        let nonce = [0x33; 12];
        let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
        let ct = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plain,
                    aad: RATCHET_TREE_AEAD_AAD,
                },
            )
            .unwrap();
        let mut full = Vec::new();
        full.extend_from_slice(&nonce);
        full.extend_from_slice(&ct);
        let hash: [u8; 32] = Sha256::digest(&full).into();
        let r = RatchetTreeReference {
            version: 1,
            blob_sha256: hash,
            blob_size: full.len() as u32,
            available_until: APP_TIME + 1000,
            locators: vec![RatchetTreeLocator {
                kind: "blossom-v1".into(),
                value: format!("https://b.example/{}", hex::encode(hash)),
            }],
        };
        (full, r)
    };

    // L == 0 -> InvalidBlob
    let mut zero_len = vec![0u8; 4 + 32];
    let (b, r) = wrap_plain(&zero_len);
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&b, &r, &key),
        Err(RatchetTreeBlobError::InvalidBlob("invalid_length_prefix"))
    );
    // L > body_len -> InvalidBlob
    zero_len[..4].copy_from_slice(&999u32.to_be_bytes());
    let (b, r) = wrap_plain(&zero_len);
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&b, &r, &key),
        Err(RatchetTreeBlobError::InvalidBlob("invalid_length_prefix"))
    );
    // Non-canonical padded length (L = 10 padded to 64 instead of 32) -> InvalidBlob
    let mut overpadded = vec![0u8; 4 + 64];
    overpadded[..4].copy_from_slice(&10u32.to_be_bytes());
    let (b, r) = wrap_plain(&overpadded);
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&b, &r, &key),
        Err(RatchetTreeBlobError::InvalidBlob("non_canonical_padding"))
    );
    // Non-zero trailing padding -> InvalidBlob
    let mut non_zero_pad = vec![0u8; 4 + 32];
    non_zero_pad[..4].copy_from_slice(&4u32.to_be_bytes());
    non_zero_pad[4 + 4 + 1] = 0x01;
    let (b, r) = wrap_plain(&non_zero_pad);
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&b, &r, &key),
        Err(RatchetTreeBlobError::InvalidBlob("non_zero_padding"))
    );
    // Invalid RatchetTreeIn TLS encoding -> InvalidBlob
    let mut bad_tls = vec![0u8; 4 + 32];
    bad_tls[..4].copy_from_slice(&4u32.to_be_bytes());
    bad_tls[4..8].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    let (b, r) = wrap_plain(&bad_tls);
    assert_eq!(
        decrypt_and_verify_ratchet_tree_blob(&b, &r, &key),
        Err(RatchetTreeBlobError::InvalidBlob(
            "ratchet_tree_decode_failed"
        ))
    );
}

#[test]
fn non_consuming_prefetch_exporter_parity_and_join_classical() {
    let (mut alice, alice_storage) = build_client(b"rtr-alice-0001");
    let (mut bob, bob_storage) = build_client(b"rtr-bob-0001");
    let (mut charlie, _) = build_client(b"rtr-charlie-0001");

    // Create a group with Alice + Charlie first so Alice adds Bob via an Add Commit.
    let charlie_kp = charlie.fresh_key_package().unwrap();
    let (gid, _) = alice
        .create_group(group_request("rtr-chat", vec![charlie_kp]))
        .unwrap();

    // Generate a genuine NON-last-resort KeyPackageBundle directly in Bob's MLS
    // storage so any OpenMLS `ProcessedWelcome::new_from_welcome` run against
    // live storage would delete it!
    let bob_crypto = new_crypto();
    let bob_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&bob_crypto, bob_storage.mls_storage());
    let bob_last_resort = bob.fresh_key_package().unwrap();
    let parsed_last = validated_key_package(bob_provider.crypto(), bob_last_resort.bytes());
    let bob_signer = device_signer(&bob_storage, &bob.self_id());
    let non_last_resort_bundle = MlsKeyPackage::builder()
        .leaf_node_capabilities(parsed_last.leaf_node().capabilities().clone())
        .leaf_node_extensions(parsed_last.leaf_node().extensions().clone())
        .build(
            DEFAULT_CIPHERSUITE,
            &bob_provider,
            &bob_signer,
            CredentialWithKey {
                credential: parsed_last.leaf_node().credential().clone(),
                signature_key: parsed_last.leaf_node().signature_key().clone(),
            },
        )
        .unwrap();
    let non_last_resort_ref = non_last_resort_bundle
        .key_package()
        .hash_ref(bob_provider.crypto())
        .unwrap();
    OpenMlsStorageProvider::write_key_package(
        bob_storage.mls_storage(),
        &non_last_resort_ref,
        &non_last_resort_bundle,
    )
    .unwrap();
    let non_last_resort_bytes = MlsMessageOut::from(non_last_resort_bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();

    let artifacts = commit_treeless_add_and_export_blob(
        &alice_storage,
        &gid,
        &[&non_last_resort_bytes],
        DEFAULT_CIPHERSUITE,
    );
    let (msg, peeled) = artifacts.welcome(
        b"honest-0001",
        alice.self_id(),
        bob.self_id(),
        Timestamp(APP_TIME),
    );

    // Pre-fetch inspection twice: derives matching tree_key AND leaves non-last-resort KP untouched.
    let key1 = artifacts.inspect_key(&bob, &gid, &msg, &peeled, "expected Ready");
    let present: Option<KeyPackageBundle> =
        OpenMlsStorageProvider::key_package(bob_storage.mls_storage(), &non_last_resort_ref)
            .unwrap();
    assert!(
        present.is_some(),
        "non-consuming pre-fetch MUST NOT delete non-last-resort KeyPackage"
    );
    assert!(matches!(
        bob.inspect_welcome_for_ratchet_tree_fetch(&msg, &peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Ready { .. }
    ));

    // Decrypt and verify blob -> join using the verified tree bytes.
    let tree_bytes =
        decrypt_and_verify_ratchet_tree_blob(&artifacts.blob, &artifacts.reference, &key1).unwrap();
    assert_eq!(tree_bytes, artifacts.tree_bytes);

    let outcome = bob
        .ingest_unsealed_with_ratchet_tree(msg, Ok(peeled), Some(&tree_bytes))
        .unwrap();
    assert_eq!(outcome, IngestOutcome::Processed);
    assert_eq!(bob.epoch(&gid).unwrap(), cgka_traits::EpochId(2));
    let consumed: Option<KeyPackageBundle> =
        OpenMlsStorageProvider::key_package(bob_storage.mls_storage(), &non_last_resort_ref)
            .unwrap();
    assert!(
        consumed.is_none(),
        "consuming join must now consume the non-last-resort KeyPackage"
    );
}

#[test]
fn non_consuming_prefetch_exporter_parity_and_join_pq_0x0020() {
    let suite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    let (mut alice, alice_storage) = build_client_with_suite(b"rtr-alice-pq", suite);
    let (mut bob, _) = build_client_with_suite(b"rtr-bob-pq", suite);
    let (mut charlie, _) = build_client_with_suite(b"rtr-charlie-pq", suite);

    let charlie_kp = charlie.fresh_key_package_for_ciphersuite(suite).unwrap();
    let (gid, _) = alice
        .create_group(group_request("rtr-pq", vec![charlie_kp]))
        .unwrap();
    let bob_kp = bob.fresh_key_package_for_ciphersuite(suite).unwrap();
    let artifacts =
        commit_treeless_add_and_export_blob(&alice_storage, &gid, &[bob_kp.bytes()], suite);
    let (msg, peeled) = artifacts.welcome(
        b"honest-pq",
        alice.self_id(),
        bob.self_id(),
        Timestamp(APP_TIME),
    );
    let inspected_key = artifacts.inspect_key(
        &bob,
        &gid,
        &msg,
        &peeled,
        "expected Ready on 0x0020 PQ Welcome",
    );
    let tree_bytes =
        decrypt_and_verify_ratchet_tree_blob(&artifacts.blob, &artifacts.reference, &inspected_key)
            .unwrap();
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(msg, Ok(peeled), Some(&tree_bytes))
            .unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(bob.epoch(&gid).unwrap(), cgka_traits::EpochId(2));
}

#[test]
fn prefetch_rejections_preserve_honest_redelivery_and_check_reset_date_pre_fetch() {
    let (mut alice, alice_storage) = build_client(b"pref-alice");
    let (mut bob, bob_storage) = build_client(b"pref-bob");
    let (mut charlie, _) = build_client(b"pref-charlie");

    let charlie_kp = charlie.fresh_key_package().unwrap();
    let (gid, _) = alice
        .create_group(group_request("pref-chat", vec![charlie_kp]))
        .unwrap();

    // R11: use a separate group for the multi-recipient Welcome so the single Add can reuse bob_kp1.
    let (mut bob_r11, _) = build_client(b"pref-bob-r11");
    let bob_r11_kp = bob_r11.fresh_key_package().unwrap();
    let (mut dave, _) = build_client(b"pref-dave");
    let dave_kp = dave.fresh_key_package().unwrap();
    let (multi_gid, _) = alice
        .create_group(group_request("r11-chat", vec![bob_r11_kp]))
        .unwrap();
    let bob_kp1 = bob.fresh_key_package().unwrap();
    let multi = commit_treeless_add_and_export_blob(
        &alice_storage,
        &multi_gid,
        &[bob_kp1.bytes(), dave_kp.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (multi_msg, multi_peeled) = peeled_external_welcome(
        b"multi-r11",
        alice.self_id(),
        bob.self_id(),
        multi.welcome_bytes,
        Timestamp(APP_TIME),
        None,
        Some(multi.reference),
    );
    assert!(matches!(
        bob.inspect_welcome_for_ratchet_tree_fetch(&multi_msg, &multi_peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::InvalidWelcome)
    ));

    // Another device's delivery (claimed KP event id not held by this device).
    let single = commit_treeless_add_and_export_blob(
        &alice_storage,
        &gid,
        &[bob_kp1.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let bob_crypto = new_crypto();
    let bob_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&bob_crypto, bob_storage.mls_storage());
    let bob_kp1_ref = validated_key_package(bob_provider.crypto(), bob_kp1.bytes())
        .hash_ref(bob_provider.crypto())
        .unwrap()
        .as_slice()
        .to_vec();
    let mut lifecycle = KeyPackageLifecycleState::slot_only("bob-slot".into());
    lifecycle.authored_event_id = Some(sha256_id(b"bob-kp-event"));
    lifecycle.current_key_package_ref = Some(bob_kp1_ref);
    bob_storage
        .maintenance_storage()
        .unwrap()
        .put_key_package_lifecycle(u16::from(DEFAULT_CIPHERSUITE), &lifecycle)
        .unwrap();
    let (other_dev_msg, other_dev_peeled) = peeled_external_welcome(
        b"other-device",
        alice.self_id(),
        bob.self_id(),
        single.welcome_bytes.clone(),
        Timestamp(APP_TIME),
        Some(sha256_id(b"siblings-kp-event")),
        Some(single.reference.clone()),
    );
    assert!(matches!(
        bob.inspect_welcome_for_ratchet_tree_fetch(&other_dev_msg, &other_dev_peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::WelcomeNotAddressedToThisDevice)
    ));
    let settled = bob
        .settle_rejected_welcome_delivery(
            &other_dev_msg,
            Some(&other_dev_peeled),
            EngineError::WelcomeNotAddressedToThisDevice,
        )
        .unwrap();
    assert_eq!(
        settled,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::NotAddressedToThisDevice
        }
    );

    // Round 4 carry-over: reset date check runs pre-fetch; reset sender check
    // stays after signer leaf is in hand inside `do_join_welcome`.
    bob_storage
        .forget_group_local(&gid, Timestamp(APP_TIME + 10))
        .unwrap();
    let (predates_msg, predates_peeled) = peeled_external_welcome(
        b"predates-reset",
        alice.self_id(),
        bob.self_id(),
        single.welcome_bytes.clone(),
        Timestamp(APP_TIME + 10),
        Some(sha256_id(b"bob-kp-event")),
        Some(single.reference.clone()),
    );
    assert!(matches!(
        bob.inspect_welcome_for_ratchet_tree_fetch(&predates_msg, &predates_peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::InvalidWelcome)
    ));
    // Rewrap with post-reset timestamp from a WRONG transport sender: passes pre-fetch
    // date check, then fails reset-sender check only when joined with tree, leaving
    // wrapper-only marker so Alice's honest delivery still joins cleanly!
    let wrong_sender = MemberId::new(pad32(b"impostor"));
    let (bad_sender_msg, bad_sender_peeled) = peeled_external_welcome(
        b"bad-reset-sender",
        wrong_sender,
        bob.self_id(),
        single.welcome_bytes.clone(),
        Timestamp(APP_TIME + 20),
        Some(sha256_id(b"bob-kp-event")),
        Some(single.reference.clone()),
    );
    let key = match bob
        .inspect_welcome_for_ratchet_tree_fetch(&bad_sender_msg, &bad_sender_peeled)
        .unwrap()
    {
        RatchetTreeFetchInspection::Ready { tree_key, .. } => tree_key,
        other => panic!("post-reset date should pass pre-fetch, got {other:?}"),
    };
    let bad_outcome = bob
        .ingest_unsealed_with_ratchet_tree(
            bad_sender_msg.clone(),
            Ok(bad_sender_peeled),
            Some(&single.tree_bytes),
        )
        .unwrap();
    assert!(matches!(bad_outcome, IngestOutcome::Ignored { .. }));

    // Delivery with tampered reference settles wrapper ONLY (R4), then honest joins!
    let (bad_ref_msg, bad_ref_peeled) = peeled_external_welcome(
        b"bad-ref-delivery",
        alice.self_id(),
        bob.self_id(),
        single.welcome_bytes.clone(),
        Timestamp(APP_TIME + 20),
        Some(sha256_id(b"bob-kp-event")),
        Some(single.reference.clone()),
    );
    bob.settle_rejected_welcome_delivery(
        &bad_ref_msg,
        Some(&bad_ref_peeled),
        EngineError::InvalidWelcome,
    )
    .unwrap();

    // Honest re-carried delivery of the SAME Welcome bytes joins cleanly!
    let (honest_msg, honest_peeled) = peeled_external_welcome(
        b"honest-after-reject",
        alice.self_id(),
        bob.self_id(),
        single.welcome_bytes,
        Timestamp(APP_TIME + 20),
        Some(sha256_id(b"bob-kp-event")),
        Some(single.reference.clone()),
    );
    let verified_tree =
        decrypt_and_verify_ratchet_tree_blob(&single.blob, &single.reference, &key).unwrap();
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(honest_msg, Ok(honest_peeled), Some(&verified_tree))
            .unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(bob.epoch(&gid).unwrap(), cgka_traits::EpochId(2));
}

#[test]
fn sibling_welcome_v4_codec_prefetch_hold_and_join() {
    let (mut phone, phone_storage) = build_client(b"sib-phone");
    let (mut laptop, laptop_storage) = build_client(b"sib-laptop");
    let (mut bob, _) = build_client(b"sib-bob");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, _) = phone
        .create_group(group_request("sib-chat", vec![bob_kp]))
        .unwrap();

    laptop
        .issue_private_key_packages(&SLOT, 1, None, APP_TIME)
        .unwrap();
    let issued = laptop.issued_private_key_packages().unwrap();
    assert_eq!(issued.len(), 1);
    let artifacts = commit_treeless_add_and_export_blob(
        &phone_storage,
        &gid,
        &[&issued[0].key_package],
        DEFAULT_CIPHERSUITE,
    );

    // SiblingWelcomeV4 permits empty ForwardedInvitation (inviter: None, confirmed: false).
    let sibling_v4 = SiblingWelcome {
        from: SLOT,
        to: OTHER_SLOT,
        invitation_generation: Some([0x22; 32]),
        forwarded: ForwardedInvitation::default(),
        key_package_ref: issued[0].key_package_ref.clone(),
        welcome: artifacts.welcome_bytes.clone(),
        relays: vec!["wss://relay.example".into()],
        ratchet_tree: Some(artifacts.reference.clone()),
    };
    let wire = sibling_v4.encode().unwrap();
    assert_eq!(wire[0], 4);
    assert_eq!(SiblingWelcome::decode(&wire).unwrap(), sibling_v4);

    // V4 with inviter + confirmed = 1 (and generation = None) also round-trips.
    let sibling_v4_fwd = SiblingWelcome {
        invitation_generation: None,
        forwarded: ForwardedInvitation {
            inviter: Some([0x77; 32]),
            confirmed: true,
        },
        ..sibling_v4.clone()
    };
    assert_eq!(
        SiblingWelcome::decode(&sibling_v4_fwd.encode().unwrap()).unwrap(),
        sibling_v4_fwd
    );

    // Invalid V4 variants rejected.
    let mut unconfirmed = sibling_v4_fwd;
    unconfirmed.invitation_generation = Some([0x22; 32]);
    unconfirmed.forwarded.confirmed = false;
    let mut confirmed_with_gen = unconfirmed.encode().unwrap();
    assert_eq!(
        SiblingWelcome::decode(&confirmed_with_gen).unwrap(),
        unconfirmed
    );
    let confirmed_offset = 1 + 32 + 32 + (1 + 32) + (1 + 32);
    assert_eq!(confirmed_with_gen[confirmed_offset], 0);
    confirmed_with_gen[confirmed_offset] = 1;
    assert!(
        matches!(SiblingWelcome::decode(&confirmed_with_gen), Err(EngineError::Serialize(reason)) if reason == "invalid sibling Welcome")
    );
    let mut bad_ver = wire.clone();
    bad_ver[0] = 5;
    assert!(SiblingWelcome::decode(&bad_ver).is_err());

    let carrier_bad = sha256_id(b"carrier-bad");
    let carrier_good = sha256_id(b"carrier-good");

    // Pre-fetch inspection derives matching key without consuming private KP.
    let inspected_key = match laptop
        .inspect_sibling_welcome_for_ratchet_tree_fetch(
            &carrier_good,
            &sibling_v4,
            Some(Timestamp(APP_TIME)),
        )
        .unwrap()
    {
        RatchetTreeFetchInspection::Ready {
            group_id, tree_key, ..
        } => {
            assert_eq!(group_id, gid);
            assert_eq!(tree_key, artifacts.tree_key);
            tree_key
        }
        other => panic!("expected Ready for SiblingWelcomeV4, got {other:?}"),
    };
    assert_eq!(laptop.issued_private_key_packages().unwrap().len(), 1);
    assert_eq!(
        laptop_storage
            .stored_key_package_bundles::<openmls::prelude::KeyPackageBundle>()
            .unwrap()
            .len(),
        1
    );

    // Rejecting one carrier only marks its wrapper; another carrier still joins!
    let settled = laptop
        .settle_rejected_sibling_welcome(&carrier_bad, EngineError::InvalidWelcome)
        .unwrap();
    assert!(matches!(settled, SiblingWelcomeJoin::Settled(_)));

    let verified_tree =
        decrypt_and_verify_ratchet_tree_blob(&artifacts.blob, &artifacts.reference, &inspected_key)
            .unwrap();
    let joined = laptop
        .join_sibling_welcome_with_ratchet_tree(
            &carrier_good,
            &sibling_v4,
            Some(Timestamp(APP_TIME)),
            Some(&verified_tree),
        )
        .unwrap();
    assert_eq!(
        joined,
        SiblingWelcomeJoin::Settled(IngestOutcome::Processed)
    );
    assert_eq!(laptop.epoch(&gid).unwrap(), cgka_traits::EpochId(2));
    assert!(laptop.issued_private_key_packages().unwrap().is_empty());

    // A later SiblingWelcomeV4 targeting a group the laptop still holds active
    // (sent after a removal that has not reached laptop yet) returns
    // `SiblingHeld { group_id }` pre-fetch without dialing or consuming the
    // private KeyPackage.
    remove_member(&phone_storage, &gid, &phone.self_id(), &laptop.self_id());
    laptop
        .issue_private_key_packages(&SLOT, 1, None, APP_TIME)
        .unwrap();
    let held_issued = laptop.issued_private_key_packages().unwrap();
    assert_eq!(held_issued.len(), 1);
    let held_artifacts = commit_treeless_add_and_export_blob(
        &phone_storage,
        &gid,
        &[&held_issued[0].key_package],
        DEFAULT_CIPHERSUITE,
    );
    let held_sibling = SiblingWelcome {
        from: SLOT,
        to: OTHER_SLOT,
        invitation_generation: None,
        forwarded: ForwardedInvitation::default(),
        key_package_ref: held_issued[0].key_package_ref.clone(),
        welcome: held_artifacts.welcome_bytes,
        relays: vec!["wss://relay.example".into()],
        ratchet_tree: Some(held_artifacts.reference),
    };
    let held_carrier = sha256_id(b"carrier-held");
    assert!(matches!(
        laptop
            .inspect_sibling_welcome_for_ratchet_tree_fetch(
                &held_carrier,
                &held_sibling,
                Some(Timestamp(APP_TIME)),
            )
            .unwrap(),
        RatchetTreeFetchInspection::SiblingHeld { group_id } if group_id == gid
    ));
    assert_eq!(laptop.issued_private_key_packages().unwrap().len(), 1);
    assert_eq!(
        laptop_storage
            .stored_key_package_bundles::<openmls::prelude::KeyPackageBundle>()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn prefetch_rejects_disband_tombstone_missing_caps_and_device_group_expectation_mismatch() {
    use cgka_traits::capabilities::{Capability, CapabilityRequirement, RequirementLevel};
    use cgka_traits::group::DisbandTombstone;

    let (mut alice, alice_storage) = build_client(b"policy-alice");
    let (mut bob, bob_storage) = build_client(b"policy-bob");
    let (mut charlie, _) = build_client(b"policy-charlie");

    let charlie_kp = charlie.fresh_key_package().unwrap();
    let (gid, _) = alice
        .create_group(group_request("policy-chat", vec![charlie_kp]))
        .unwrap();
    let bob_kp = bob.fresh_key_package().unwrap();
    let single = commit_treeless_add_and_export_blob(
        &alice_storage,
        &gid,
        &[bob_kp.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (msg, peeled) = peeled_external_welcome(
        b"disband-check",
        alice.self_id(),
        bob.self_id(),
        single.welcome_bytes,
        Timestamp(APP_TIME),
        None,
        Some(single.reference),
    );
    assert!(matches!(
        bob.inspect_welcome_for_ratchet_tree_fetch(&msg, &peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Ready { .. }
    ));

    // Disband tombstone rejects pre-fetch without dialing.
    bob_storage
        .put_disband_tombstone(
            &gid,
            &DisbandTombstone {
                epoch: cgka_traits::EpochId(1),
                actor: alice.self_id(),
                origin_commit_id: None,
                commit_digest: [0x12; 32],
                local_was_committer_leaf: false,
                former_members: vec![],
                announced: false,
            },
        )
        .unwrap();
    assert!(matches!(
        bob.inspect_welcome_for_ratchet_tree_fetch(&msg, &peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::InvalidWelcome)
    ));

    // MissingRequiredCapabilities rejected pre-fetch when inviter group requires a feature
    // the joiner lacks (`0xF2EE` custom extension).
    let custom_feat = cgka_traits::capabilities::Feature("test.custom.ext.v1");
    let mut reg = cgka_engine::FeatureRegistry::new();
    reg.register(
        custom_feat.clone(),
        CapabilityRequirement {
            requires: Capability::Extension(0xF2EE),
            level: RequirementLevel::Required,
            description: "test required ext",
        },
    );
    let alice2_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice2 = client_builder(
        b"cap-alice2",
        alice2_storage.clone(),
        FixedClock::at(APP_TIME),
    )
    .feature_registry(reg.clone())
    .build()
    .unwrap();
    let bob_has_cap_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob_has_cap = client_builder(b"cap-bob", bob_has_cap_storage, FixedClock::at(APP_TIME))
        .feature_registry(reg)
        .build()
        .unwrap();
    let charlie2 = build_client(b"cap-charlie2").0;
    let kp_with_cap = bob_has_cap.fresh_key_package().unwrap();
    drop(charlie2);
    let (cap_gid, _) = alice2
        .create_group(CreateGroupRequest {
            required_features: vec![custom_feat],
            ..group_request("cap-chat", vec![kp_with_cap])
        })
        .unwrap();
    drop(bob_has_cap);
    let bob_lacks_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    {
        let mut reg_only = cgka_engine::FeatureRegistry::new();
        reg_only.register(
            cgka_traits::capabilities::Feature("test.custom.ext.v1"),
            CapabilityRequirement {
                requires: Capability::Extension(0xF2EE),
                level: RequirementLevel::Optional,
                description: "test ext",
            },
        );
        let mut bob_temp = client_builder(
            b"cap-bob-temp",
            bob_lacks_storage.clone(),
            FixedClock::at(APP_TIME),
        )
        .feature_registry(reg_only)
        .build()
        .unwrap();
        let kp_temp = bob_temp.fresh_key_package().unwrap();
        let cap_art2 = commit_treeless_add_and_export_blob(
            &alice2_storage,
            &cap_gid,
            &[kp_temp.bytes()],
            DEFAULT_CIPHERSUITE,
        );
        drop(bob_temp);
        let bob_reopened =
            client_builder(b"cap-bob-temp", bob_lacks_storage, FixedClock::at(APP_TIME))
                .build()
                .unwrap();
        let (cap_msg2, cap_peeled2) = peeled_external_welcome(
            b"missing-cap2",
            alice2.self_id(),
            bob_reopened.self_id(),
            cap_art2.welcome_bytes,
            Timestamp(APP_TIME),
            None,
            Some(cap_art2.reference),
        );
        assert!(matches!(
            bob_reopened
                .inspect_welcome_for_ratchet_tree_fetch(&cap_msg2, &cap_peeled2)
                .unwrap(),
            RatchetTreeFetchInspection::Rejected(EngineError::MissingRequiredCapabilities { .. })
        ));
    }

    // UnexpectedDeviceGroupWelcome rejected pre-fetch when the KeyPackage is reserved for another
    // group's device-group link expectation.
    let (_dev_alice, _) = build_client(b"dev-alice");
    let (mut dev_bob, dev_bob_storage) = build_client(b"dev-bob");
    let dev_bob_kp = dev_bob.fresh_key_package().unwrap();
    let dev_crypto = new_crypto();
    let dev_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &dev_crypto,
        dev_bob_storage.mls_storage(),
    );
    let kp_ref = validated_key_package(dev_provider.crypto(), dev_bob_kp.bytes())
        .hash_ref(dev_provider.crypto())
        .unwrap()
        .as_slice()
        .to_vec();
    dev_bob_storage
        .put_device_group_welcome_expectation(
            &cgka_traits::storage::DeviceGroupWelcomeExpectation {
                group_id: GroupId::new(vec![0x99; 16]),
                sender_signature_key: vec![0x99; 32],
                key_package_ref: kp_ref,
                expires_at: APP_TIME + 5_000,
            },
        )
        .unwrap();
    let reserved_art = commit_treeless_add_and_export_blob(
        &alice_storage,
        &gid,
        &[dev_bob_kp.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (reserved_msg, reserved_peeled) = peeled_external_welcome(
        b"reserved-mismatch",
        alice.self_id(),
        dev_bob.self_id(),
        reserved_art.welcome_bytes,
        Timestamp(APP_TIME),
        None,
        Some(reserved_art.reference),
    );
    assert!(matches!(
        dev_bob
            .inspect_welcome_for_ratchet_tree_fetch(&reserved_msg, &reserved_peeled)
            .unwrap(),
        RatchetTreeFetchInspection::Rejected(EngineError::UnexpectedDeviceGroupWelcome)
    ));
}

#[test]
fn prepared_rejoin_retire_and_reject_delivery_preserve_honest_redelivery_and_0xf2e1_stays_optional()
{
    use cgka_traits::capabilities::{CapabilityRequirement, RequirementLevel};
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_EXTENSION_TYPE,
        RATCHET_TREE_REFERENCE_FEATURE,
    };

    // 1. `0xf2e1` appears in LeafNode.capabilities.extensions when registered Optional,
    //    NEVER enters `upgradeable_capabilities`, and is refused if requested for a group.
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = client_builder(b"0xf2e1-alice", storage.clone(), FixedClock::at(APP_TIME))
        .feature_registry(pr5_feature_registry())
        .build()
        .unwrap();
    let kp = alice.fresh_key_package().unwrap();
    let alice_crypto = new_crypto();
    let alice_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&alice_crypto, storage.mls_storage());
    let mls_kp = validated_key_package(alice_provider.crypto(), kp.bytes());
    assert!(
        mls_kp
            .leaf_node()
            .capabilities()
            .extensions()
            .contains(&ExtensionType::from(RATCHET_TREE_REFERENCE_EXTENSION_TYPE)),
        "KeyPackage must advertise 0xf2e1 in LeafNode.capabilities.extensions"
    );

    let bob_kp = build_client(b"0xf2e1-bob").0.fresh_key_package().unwrap();
    assert!(
        alice
            .create_group(CreateGroupRequest {
                required_features: vec![RATCHET_TREE_REFERENCE_FEATURE],
                ..group_request("forbid-req", vec![bob_kp])
            })
            .is_err(),
        "0xf2e1 must never enter RequiredCapabilities"
    );

    // Even with `required_features: vec![]`, registering 0xf2e1 as RequirementLevel::Required
    // must be rejected so registry-level entries cannot smuggle 0xf2e1 into RequiredCapabilities.
    let mut required_reg = cgka_engine::FeatureRegistry::new();
    required_reg.register(
        RATCHET_TREE_REFERENCE_FEATURE,
        CapabilityRequirement {
            requires: RATCHET_TREE_REFERENCE_CAPABILITY,
            level: RequirementLevel::Required,
            description: "external ratchet tree reference (forbidden required)",
        },
    );
    let required_alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut required_alice = client_builder(
        b"0xf2e1-req-alice",
        required_alice_storage,
        FixedClock::at(APP_TIME),
    )
    .feature_registry(required_reg)
    .build()
    .unwrap();
    let bob_kp_req = build_client(b"0xf2e1-req-bob")
        .0
        .fresh_key_package()
        .unwrap();
    assert!(
        required_alice
            .create_group(group_request("forbid-registry-req", vec![bob_kp_req]))
            .is_err(),
        "0xf2e1 registered as Required must never enter RequiredCapabilities"
    );

    let (gid, _) = alice
        .create_group(group_request("upgrade-check", vec![]))
        .unwrap();
    let upgradeable = alice.upgradeable_capabilities(&gid).unwrap();
    assert!(
        !upgradeable
            .extensions
            .contains(&RATCHET_TREE_REFERENCE_EXTENSION_TYPE),
        "0xf2e1 must never be upgradeable into RequiredCapabilities"
    );

    // 2. PreparedRejoin::retire_expired & reject_delivery_only leave honest redelivery eligible.
    let (mut bob, bob_storage) = build_client(b"rejoin-bob");
    let (mut carol, _) = build_client(b"rejoin-carol");
    let carol_kp = carol.fresh_key_package().unwrap();
    let bob_kp1 = bob.fresh_key_package().unwrap();
    let (rgid, welcomes) = alice
        .create_group(group_request("rejoin-test", vec![bob_kp1, carol_kp]))
        .unwrap();
    let w0 = match welcomes {
        SendResult::FoundingGroupCreated { welcomes } => welcomes.into_iter().next().unwrap(),
        _ => panic!(),
    };
    let msg = raw_welcome_message(
        sha256_id(&w0.payload.ciphertext),
        w0.payload.ciphertext,
        w0.recipient,
    );
    let (w0_msg, w0_peeled) =
        unsealed_welcome(msg, alice.self_id(), Timestamp(APP_TIME), None, None);
    bob.join_welcome_with_ratchet_tree(w0_msg, w0_peeled, None)
        .unwrap();

    // Remove Bob in Alice's OpenMLS group before re-adding him so OpenMLS creates
    // a fresh Add Commit whose Welcome triggers a rejoin offer on Bob's stale copy.
    remove_member(&storage, &rgid, &alice.self_id(), &bob.self_id());

    let bob_kp2 = bob.fresh_key_package().unwrap();
    let add_bob2 = commit_treeless_add_and_export_blob(
        &storage,
        &rgid,
        &[bob_kp2.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (offer1_msg, offer1_peeled) = add_bob2.welcome(
        b"offer-1",
        alice.self_id(),
        bob.self_id(),
        Timestamp(APP_TIME + 1),
    );
    let offer1_err = bob
        .ingest_unsealed_with_ratchet_tree(
            offer1_msg.clone(),
            Ok(offer1_peeled),
            Some(&add_bob2.tree_bytes),
        )
        .unwrap();
    assert_eq!(
        offer1_err,
        IngestOutcome::LocalState {
            state: cgka_traits::ingest::LocalIngestState::RejoinConfirmationRequired
        }
    );

    // First test `retire_expired`: drops offer without marking wrapper or content dedup.
    let mut rec = bob_storage.get_group(&rgid).unwrap();
    rec.unrecoverable = true;
    bob_storage.put_group(&rec).unwrap();
    {
        let mut retry = bob.rejoin_retry().unwrap();
        let prep0 = retry.next_offer().unwrap().expect("stored offer1");
        assert_eq!(prep0.message_id(), &offer1_msg.id);
        prep0.retire_expired().unwrap();
        assert!(
            !bob_storage
                .has_ingress_dedup_marker(&offer1_msg.id)
                .unwrap(),
            "retire_expired must not write a validity/wrapper marker"
        );
    }

    // Re-receive the same Welcome under a second wrapper `offer1b` while active, then
    // test `reject_delivery_only`: marks ONLY `offer1b.id` so a third honest carrier joins!
    rec.unrecoverable = false;
    bob_storage.put_group(&rec).unwrap();
    let (offer1b_msg, offer1b_peeled) = add_bob2.welcome(
        b"offer-1b",
        alice.self_id(),
        bob.self_id(),
        Timestamp(APP_TIME + 1),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            offer1b_msg.clone(),
            Ok(offer1b_peeled),
            Some(&add_bob2.tree_bytes),
        )
        .unwrap(),
        IngestOutcome::LocalState {
            state: cgka_traits::ingest::LocalIngestState::RejoinConfirmationRequired
        }
    );
    rec.unrecoverable = true;
    bob_storage.put_group(&rec).unwrap();
    {
        let mut retry = bob.rejoin_retry().unwrap();
        let prep = retry.next_offer().unwrap().expect("stored offer1b");
        assert_eq!(prep.message_id(), &offer1b_msg.id);
        prep.reject_delivery_only().unwrap();
        assert!(
            bob_storage
                .has_ingress_dedup_marker(&offer1b_msg.id)
                .unwrap()
        );
    }

    // Honest carrier of identical Welcome bytes joins cleanly!
    let (honest2_msg, honest2_peeled) = peeled_external_welcome(
        b"offer-2",
        alice.self_id(),
        bob.self_id(),
        add_bob2.welcome_bytes,
        Timestamp(APP_TIME + 2),
        None,
        Some(add_bob2.reference),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            honest2_msg,
            Ok(honest2_peeled),
            Some(&add_bob2.tree_bytes),
        )
        .unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(bob.epoch(&rgid).unwrap(), cgka_traits::EpochId(3));

    // 3. Re-receive a rejoin offer for the active group and verify
    //    `inspect_rejoin_welcome_for_ratchet_tree_fetch` succeeds even though `cgka_messages`
    //    already holds the offer's delivery ID, while regular delivery inspection refuses it
    //    as `AlreadyProcessed`.
    let bob_kp3 = bob.fresh_key_package().unwrap();
    remove_member(&storage, &rgid, &alice.self_id(), &bob.self_id());
    let add_bob3 = commit_treeless_add_and_export_blob(
        &storage,
        &rgid,
        &[bob_kp3.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (offer3_msg, offer3_peeled) = add_bob3.welcome(
        b"offer-3-seen",
        alice.self_id(),
        bob.self_id(),
        Timestamp(APP_TIME + 3),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            offer3_msg.clone(),
            Ok(offer3_peeled.clone()),
            Some(&add_bob3.tree_bytes),
        )
        .unwrap(),
        IngestOutcome::LocalState {
            state: cgka_traits::ingest::LocalIngestState::RejoinConfirmationRequired
        }
    );
    // Simulate transport recording the delivery (both ingress dedup and cgka_messages row)
    // alongside the stored rejoin offer.
    let offer3_stored = cgka_traits::MessageRecord {
        id: offer3_msg.id.clone(),
        group_id: rgid.clone(),
        epoch: cgka_traits::EpochId(0),
        state: cgka_traits::message::MessageState::Failed,
        payload: vec![],
        deferred_peel: None,
    };
    cgka_traits::MessageStorage::put_message(&bob_storage, &offer3_stored).unwrap();
    cgka_traits::MessageStorage::put_ingress_dedup_marker(&bob_storage, &offer3_msg.id).unwrap();
    assert!(matches!(
        bob.inspect_welcome_for_ratchet_tree_fetch(&offer3_msg, &offer3_peeled)
            .unwrap(),
        RatchetTreeFetchInspection::AlreadyProcessed { .. }
    ));
    match bob
        .inspect_rejoin_welcome_for_ratchet_tree_fetch(&offer3_msg, &offer3_peeled)
        .unwrap()
    {
        RatchetTreeFetchInspection::Ready {
            group_id, tree_key, ..
        } => {
            assert_eq!(group_id, rgid);
            assert_eq!(tree_key, add_bob3.tree_key);
        }
        other => panic!(
            "expected Ready from inspect_rejoin_welcome_for_ratchet_tree_fetch, got {other:?}"
        ),
    }
}

fn pr5_feature_registry() -> cgka_engine::FeatureRegistry {
    use cgka_traits::capabilities::{CapabilityRequirement, RequirementLevel};
    use cgka_traits::ratchet_tree_reference::{
        RATCHET_TREE_REFERENCE_CAPABILITY, RATCHET_TREE_REFERENCE_FEATURE,
    };
    let mut reg = cgka_engine::FeatureRegistry::new();
    reg.register(
        RATCHET_TREE_REFERENCE_FEATURE,
        CapabilityRequirement {
            requires: RATCHET_TREE_REFERENCE_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "external ratchet tree reference",
        },
    );
    reg
}

fn build_client_with_clock(
    seed: &[u8],
    clock: FixedClock,
) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = reopen_client_with_clock(seed, storage.clone(), clock);
    (engine, storage)
}

fn reopen_client_with_clock(
    seed: &[u8],
    storage: SqliteAccountStorage,
    clock: FixedClock,
) -> Engine<SqliteAccountStorage> {
    client_builder(seed, storage, clock)
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .supported_ciphersuites([DEFAULT_CIPHERSUITE])
        .feature_registry(pr5_feature_registry())
        .build()
        .unwrap()
}

fn rebuild_kp_without_0xf2e1(
    client: &mut Engine<SqliteAccountStorage>,
    storage: &SqliteAccountStorage,
) -> cgka_traits::engine::KeyPackage {
    let mut kp = client.fresh_key_package().unwrap();
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let parsed = validated_key_package(provider.crypto(), &kp.bytes);
    let signer = device_signer(storage, &client.self_id());
    let mut caps_exts = parsed.leaf_node().capabilities().extensions().to_vec();
    caps_exts.retain(|ext| *ext != ExtensionType::from(RATCHET_TREE_REFERENCE_EXTENSION_TYPE));
    let caps = openmls::prelude::Capabilities::new(
        None,
        Some(&[DEFAULT_CIPHERSUITE]),
        Some(&caps_exts),
        Some(parsed.leaf_node().capabilities().proposals()),
        Some(parsed.leaf_node().capabilities().credentials()),
    );
    let bundle = MlsKeyPackage::builder()
        .leaf_node_capabilities(caps)
        .leaf_node_extensions(parsed.leaf_node().extensions().clone())
        .build(
            DEFAULT_CIPHERSUITE,
            &provider,
            &signer,
            CredentialWithKey {
                credential: parsed.leaf_node().credential().clone(),
                signature_key: parsed.leaf_node().signature_key().clone(),
            },
        )
        .unwrap();
    let kp_ref = bundle.key_package().hash_ref(provider.crypto()).unwrap();
    OpenMlsStorageProvider::write_key_package(storage.mls_storage(), &kp_ref, &bundle).unwrap();
    let out: MlsMessageOut = bundle.key_package().clone().into();
    kp.bytes = out.tls_serialize_detached().unwrap();
    kp
}

fn stage_invite(
    sender: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    key_packages: Vec<KeyPackage>,
    initial_admins: Vec<MemberId>,
    mode: OutboundRatchetTreeMode,
) -> (TransportMessage, Vec<OutboundWelcome>, PendingStateRef) {
    let sent = sender
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages,
                initial_admins,
            },
            mode,
            None,
        )
        .unwrap();
    let SendResult::GroupEvolution {
        msg,
        welcomes,
        pending,
    } = sent
    else {
        panic!("expected GroupEvolution");
    };
    (msg, welcomes, pending)
}

fn attach_locator(sender: &mut Engine<SqliteAccountStorage>, hash: &[u8; 32]) {
    let locator =
        RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", hash).unwrap();
    sender
        .ratchet_tree_custody()
        .attach_locators(hash, &[locator])
        .unwrap();
}

/// Every one of `sealed` released at `at`, available until `until`.
fn releases(sealed: &[SealedWelcome], at: u64, until: u64) -> Vec<(MessageId, u64, u64)> {
    sealed
        .iter()
        .map(|entry| (entry.local_id.clone(), at, until))
        .collect()
}

fn sealed_welcome(welcome: &OutboundWelcome, id: MessageId) -> SealedWelcome {
    SealedWelcome {
        local_id: welcome.local_id.clone(),
        rewrap_material: None,
        message: raw_welcome_message(
            id,
            welcome.payload.ciphertext.clone(),
            welcome.recipient.clone(),
        ),
    }
}

#[test]
fn pr5_r7_external_commit_keeps_group_ratchet_tree_enabled_and_excludes_0xf2e1() {
    let clock = FixedClock::at(APP_TIME);
    let (mut alice, _alice_storage) = build_client_with_clock(b"pr5-r7-alice", clock.clone());
    let (mut bob, _bob_storage) = build_client_with_clock(b"pr5-r7-bob", clock.clone());
    let (mut carol, _carol_storage) = build_client_with_clock(b"pr5-r7-carol", clock.clone());
    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();

    assert!(
        alice
            .key_package_supports_ratchet_tree_reference(&bob_kp)
            .unwrap()
    );

    let (gid, created) = alice
        .create_group(group_request("r7-group", vec![bob_kp]))
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let (bob_msg, bob_peeled) = peeled_external_welcome(
        b"bob-founding",
        alice.self_id(),
        bob.self_id(),
        welcomes[0].payload.ciphertext.clone(),
        Timestamp(APP_TIME),
        None,
        None,
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(bob_msg, Ok(bob_peeled), None)
            .unwrap(),
        IngestOutcome::Processed
    );

    let group_record = alice.group_record(&gid).unwrap();
    assert!(
        !group_record
            .required_capabilities
            .extensions
            .contains(&RATCHET_TREE_REFERENCE_EXTENSION_TYPE),
        "0xF2E1 must NEVER enter group RequiredCapabilities"
    );

    // Stage Carol's invite using ExternalReference mode.
    let (commit_msg, carol_welcomes, commit_pending) = stage_invite(
        &mut alice,
        &gid,
        vec![carol_kp],
        vec![],
        OutboundRatchetTreeMode::ExternalReference,
    );
    assert_eq!(carol_welcomes.len(), 1);
    let staged_blob = alice
        .ratchet_tree_custody()
        .outbound_blob_for_commit(&gid, &commit_msg.id)
        .unwrap()
        .expect("staged blob persisted");
    assert_eq!(
        staged_blob.state,
        OutboundRatchetTreeBlobState::PendingUpload
    );
    let custody = alice
        .ratchet_tree_custody()
        .list_invite_custody(Some(&gid), Some(RatchetTreeInviteCustodyState::Unreleased))
        .unwrap();
    assert_eq!(custody.len(), 1);

    attach_locator(&mut alice, &staged_blob.blob_sha256);
    let uploaded_blob = alice
        .ratchet_tree_custody()
        .outbound_blob(&staged_blob.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(uploaded_blob.state, OutboundRatchetTreeBlobState::Uploaded);
    assert!(uploaded_blob.available_until.is_none());

    // Confirm commit: unsealed Welcome promotes to ConfirmedCommit & stays unsealed until bind.
    alice.confirm_published(commit_pending).unwrap();
    let (owed_unsealed, unread) = alice.unsealed_owed_welcomes_with_refs().unwrap();
    assert!(!unread);
    let owed_unsealed: Vec<_> = owed_unsealed
        .into_iter()
        .filter(|(_, pending_ref)| pending_ref.is_some())
        .collect();
    assert_eq!(owed_unsealed.len(), 1);
    let (carol_unsealed, pending_ref) = &owed_unsealed[0];
    let pending_ref = pending_ref.expect("ConfirmedCommit carries pending ratchet_tree ref");
    assert_eq!(pending_ref.blob_sha256, staged_blob.blob_sha256);

    // Seal + bind atomically sets released_at and available_until = released_at + retention.
    let available_until = APP_TIME + alice.ratchet_tree_custody().policy().retention_secs;
    let reference = uploaded_blob.to_reference(available_until).unwrap();
    let sealed_carol = sealed_welcome(carol_unsealed, sha256_id(b"carol-sealed-ext"));
    alice
        .bind_sealed_ratchet_tree_welcomes(
            std::slice::from_ref(&sealed_carol),
            &releases(
                std::slice::from_ref(&sealed_carol),
                APP_TIME,
                available_until,
            ),
            None,
        )
        .unwrap();
    let released_blob = alice
        .ratchet_tree_custody()
        .outbound_blob(&pending_ref.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(released_blob.state, OutboundRatchetTreeBlobState::Released);
    assert_eq!(released_blob.available_until, Some(available_until));

    // Verify Carol's MlsGroupInfo has NO inline ratchet_tree extension, and Carol joins via Blossom blob!
    let welcome_msg_in =
        MlsMessageIn::tls_deserialize_exact(&carol_unsealed.payload.ciphertext).unwrap();
    assert!(matches!(
        welcome_msg_in.extract(),
        MlsMessageBodyIn::Welcome(_)
    ));
    let (carol_msg, carol_peeled) = peeled_external_welcome(
        b"carol-ext-join",
        alice.self_id(),
        carol.self_id(),
        carol_unsealed.payload.ciphertext.clone(),
        Timestamp(APP_TIME + 1),
        None,
        Some(reference.clone()),
    );
    let tree_key = match carol
        .inspect_welcome_for_ratchet_tree_fetch(&carol_msg, &carol_peeled)
        .unwrap()
    {
        RatchetTreeFetchInspection::Ready { tree_key, .. } => tree_key,
        other => panic!("expected Ready inspection, got {other:?}"),
    };
    let tree_bytes =
        decrypt_and_verify_ratchet_tree_blob(&released_blob.ciphertext, &reference, &tree_key)
            .unwrap();
    assert_eq!(
        carol
            .ingest_unsealed_with_ratchet_tree(carol_msg, Ok(carol_peeled), Some(&tree_bytes))
            .unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(carol.members(&gid).unwrap().len(), 3);

    // Subsequent inline invite (to Dave WITHOUT 0xF2E1) on the SAME group STILL carries the inline ratchet tree!
    let _ = bob.ingest(commit_msg).unwrap();
    let (mut dave, dave_storage) = build_client_with_clock(b"pr5-r7-dave", clock);
    let dave_kp = rebuild_kp_without_0xf2e1(&mut dave, &dave_storage);
    assert!(
        !alice
            .key_package_supports_ratchet_tree_reference(&dave_kp)
            .unwrap()
    );
    let (_, dave_welcomes, dave_pending) = stage_invite(
        &mut alice,
        &gid,
        vec![dave_kp],
        vec![],
        OutboundRatchetTreeMode::Inline,
    );
    alice.confirm_published(dave_pending).unwrap();
    let (dave_msg, dave_peeled) = peeled_external_welcome(
        b"dave-inline-after-ext",
        alice.self_id(),
        dave.self_id(),
        dave_welcomes[0].payload.ciphertext.clone(),
        Timestamp(APP_TIME + 2),
        None,
        None,
    );
    assert_eq!(
        dave.ingest_unsealed_with_ratchet_tree(dave_msg, Ok(dave_peeled), None)
            .unwrap(),
        IngestOutcome::Processed,
        "inline Welcome after an external Commit must still carry its ratchet_tree and join!"
    );
    assert_eq!(dave.members(&gid).unwrap().len(), 4);
}

#[test]
fn pr5_r5_r8_abandon_hydration_refused_founding_and_withdraw_condemn_blob() {
    let clock = FixedClock::at(APP_TIME);
    let (mut alice, alice_storage) = build_client_with_clock(b"pr5-condemn-alice", clock.clone());
    let (mut bob, _) = build_client_with_clock(b"pr5-condemn-bob", clock.clone());
    let (mut carol, _) = build_client_with_clock(b"pr5-condemn-carol", clock.clone());

    let (gid, _) = alice
        .create_group(group_request(
            "condemn-group",
            vec![bob.fresh_key_package().unwrap()],
        ))
        .unwrap();

    // Case A: publish_failed condemns staged blob immediately while preserving locator + secret key.
    let (msg, _, pending) = stage_invite(
        &mut alice,
        &gid,
        vec![carol.fresh_key_package().unwrap()],
        vec![],
        OutboundRatchetTreeMode::ExternalReference,
    );
    let blob_a = alice
        .ratchet_tree_custody()
        .outbound_blob_for_commit(&gid, &msg.id)
        .unwrap()
        .unwrap();
    attach_locator(&mut alice, &blob_a.blob_sha256);
    alice.publish_failed(pending).unwrap();
    let after_a = alice
        .ratchet_tree_custody()
        .outbound_blob(&blob_a.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(after_a.state, OutboundRatchetTreeBlobState::Condemned);
    assert!(after_a.ciphertext.is_empty());
    assert_eq!(after_a.locators.len(), 1);
    assert_eq!(after_a.upload_secret_key, blob_a.upload_secret_key);

    // Case B: Hydration after crash with staged pre-publish commit clears commit and condemns blob.
    let (msg_b, _, _) = stage_invite(
        &mut alice,
        &gid,
        vec![carol.fresh_key_package().unwrap()],
        vec![],
        OutboundRatchetTreeMode::ExternalReference,
    );
    let blob_b = alice
        .ratchet_tree_custody()
        .outbound_blob_for_commit(&gid, &msg_b.id)
        .unwrap()
        .unwrap();
    attach_locator(&mut alice, &blob_b.blob_sha256);
    drop(alice);
    let mut alice = reopen_client_with_clock(b"pr5-condemn-alice", alice_storage, clock);
    alice.hydrate_all_stored_groups().unwrap();
    let after_b = alice
        .ratchet_tree_custody()
        .outbound_blob(&blob_b.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(after_b.state, OutboundRatchetTreeBlobState::Condemned);
    assert!(after_b.locators.len() == 1);

    // Case C: Refused founding write (`WelcomeSizeCheck` failure) condemns blob and deletes group.
    struct AlwaysOversized;
    impl cgka_traits::WelcomeSizeCheck for AlwaysOversized {
        fn oversized_welcome(
            &self,
            _welcomes: &[cgka_traits::engine::OutboundWelcome],
        ) -> Option<cgka_traits::EventSizeClass> {
            Some(cgka_traits::EventSizeClass::From64To128Kib)
        }
    }
    let taken = alice.prepare_founding_create_reference(
        group_request("taken-id", vec![bob.fresh_key_package().unwrap()]),
        under_id(gid.clone(), None, Timestamp(u64::MAX)),
    );
    assert!(
        matches!(taken.err(), Some(EngineError::Other(reason)) if reason == "a group with the chosen id already exists")
    );
    let prepared = alice
        .prepare_founding_create_reference(
            group_request(
                "ext-founding-refused",
                vec![bob.fresh_key_package().unwrap()],
            ),
            in_suite(DEFAULT_CIPHERSUITE),
        )
        .unwrap();
    let ext_gid = prepared.group_id().clone();
    let ext_sha = *prepared.blob_sha256();
    attach_locator(&mut alice, &ext_sha);
    let err = alice
        .commit_prepared_founding_create(prepared, Some(&AlwaysOversized), None)
        .unwrap_err();
    assert!(matches!(err, EngineError::EventTooLarge { .. }));
    assert!(alice.group_record(&ext_gid).is_err());
    let condemned_founding = alice
        .ratchet_tree_custody()
        .outbound_blob(&ext_sha)
        .unwrap()
        .unwrap();
    assert_eq!(
        condemned_founding.state,
        OutboundRatchetTreeBlobState::Condemned
    );

    let prepared = alice
        .prepare_founding_create_reference(
            group_request(
                "withdraw-shared",
                vec![
                    bob.fresh_key_package().unwrap(),
                    carol.fresh_key_package().unwrap(),
                ],
            ),
            in_suite(DEFAULT_CIPHERSUITE),
        )
        .unwrap();
    let sha = *prepared.blob_sha256();
    attach_locator(&mut alice, &sha);
    let (_, SendResult::FoundingGroupCreated { welcomes }) = alice
        .commit_prepared_founding_create(prepared, None, None)
        .unwrap()
    else {
        panic!("expected founding Welcomes")
    };
    let sealed: Vec<_> = welcomes
        .iter()
        .map(|w| sealed_welcome(w, sha256_id(w.local_id.as_slice())))
        .collect();
    let [first, last] = sealed.as_slice() else {
        panic!("expected two shared references")
    };
    alice
        .bind_sealed_ratchet_tree_welcomes(
            &sealed,
            &releases(&sealed, APP_TIME, APP_TIME + 60),
            None,
        )
        .unwrap();
    let blob = || {
        alice
            .ratchet_tree_custody()
            .outbound_blob(&sha)
            .unwrap()
            .unwrap()
    };
    let released = blob();
    assert_eq!(released.state, OutboundRatchetTreeBlobState::Released);
    assert!(!released.ciphertext.is_empty());
    assert_eq!(
        alice.withdraw_sent_welcome(&first.message.id).unwrap(),
        cgka_engine::engine::WelcomeWithdrawal::Withdrawn
    );
    assert_eq!(blob(), released);
    assert_eq!(
        alice.withdraw_sent_welcome(&last.message.id).unwrap(),
        cgka_engine::engine::WelcomeWithdrawal::Withdrawn
    );
    let withdrawn = blob();
    assert_eq!(withdrawn.state, OutboundRatchetTreeBlobState::Condemned);
    assert_eq!(
        withdrawn.condemn_reason.as_deref(),
        Some("welcome_withdrawn")
    );
    assert!(withdrawn.ciphertext.is_empty());
    assert_eq!(withdrawn.locators, released.locators);
    assert_eq!(withdrawn.upload_secret_key, released.upload_secret_key);
}

#[test]
fn pr5_r8_r12_deadline_expiry_completion_and_leaf_reuse_without_early_delete() {
    let clock = FixedClock::at(APP_TIME);
    let (mut alice, _) = build_client_with_clock(b"pr5-r12-alice", clock.clone());
    alice.set_ratchet_tree_custody_policy(RatchetTreeCustodyPolicy {
        retention_secs: 60,
        repair_check_interval_secs: 10,
    });
    let (mut bob, _) = build_client_with_clock(b"pr5-r12-bob", clock.clone());
    let (mut carol, _) = build_client_with_clock(b"pr5-r12-carol", clock.clone());
    let (mut dave, _) = build_client_with_clock(b"pr5-r12-dave", clock.clone());
    let (mut eve, _) = build_client_with_clock(b"pr5-r12-eve", clock.clone());

    let (gid, _) = alice
        .create_group(group_request(
            "r12-group",
            vec![bob.fresh_key_package().unwrap()],
        ))
        .unwrap();

    // Invite Carol + Dave with ExternalReference and release at APP_TIME (deadline = APP_TIME + 60).
    let (add_msg, _, pending) = stage_invite(
        &mut alice,
        &gid,
        vec![
            carol.fresh_key_package().unwrap(),
            dave.fresh_key_package().unwrap(),
        ],
        vec![],
        OutboundRatchetTreeMode::ExternalReference,
    );
    let blob = alice
        .ratchet_tree_custody()
        .outbound_blob_for_commit(&gid, &add_msg.id)
        .unwrap()
        .unwrap();
    attach_locator(&mut alice, &blob.blob_sha256);
    alice.confirm_published(pending).unwrap();

    let (owed, _) = alice.unsealed_owed_welcomes_with_refs().unwrap();
    let owed: Vec<_> = owed
        .into_iter()
        .filter(|(_, pending_ref)| pending_ref.is_some())
        .collect();
    assert_eq!(owed.len(), 2);
    let available_until = APP_TIME + 60;
    let reference = alice
        .ratchet_tree_custody()
        .outbound_blob(&blob.blob_sha256)
        .unwrap()
        .unwrap()
        .to_reference(available_until)
        .unwrap();
    let mut sealed = Vec::new();
    let mut carol_welcome = None;
    let mut dave_welcome_id = None;
    for (w, _) in &owed {
        let tid = sha256_id(w.local_id.as_slice());
        if w.recipient == carol.self_id() {
            carol_welcome = Some(w);
        } else {
            dave_welcome_id = Some(tid.clone());
        }
        sealed.push(sealed_welcome(w, tid));
    }
    alice
        .bind_sealed_ratchet_tree_welcomes(
            &sealed,
            &releases(&sealed, APP_TIME, available_until),
            None,
        )
        .unwrap();
    let dave_welcome_id = dave_welcome_id.unwrap();

    // Carol joins and sends an authenticated application message BEFORE deadline -> custody Joined, blob stays Released!
    let cw = carol_welcome.unwrap();
    let (cm, cp) = peeled_external_welcome(
        b"carol-r12",
        alice.self_id(),
        carol.self_id(),
        cw.payload.ciphertext.clone(),
        Timestamp(APP_TIME + 1),
        None,
        Some(reference.clone()),
    );
    let tkey = match carol
        .inspect_welcome_for_ratchet_tree_fetch(&cm, &cp)
        .unwrap()
    {
        RatchetTreeFetchInspection::Ready { tree_key, .. } => tree_key,
        other => panic!("expected Ready, got {other:?}"),
    };
    let tree_bytes =
        decrypt_and_verify_ratchet_tree_blob(&blob.ciphertext, &reference, &tkey).unwrap();
    assert_eq!(
        carol
            .ingest_unsealed_with_ratchet_tree(cm, Ok(cp), Some(&tree_bytes))
            .unwrap(),
        IngestOutcome::Processed
    );
    let carol_payload = cgka_traits::app_event::MarmotAppEvent::new(
        hex::encode(carol.self_id().as_slice()),
        APP_TIME + 20,
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "hello from carol",
    )
    .encode()
    .unwrap();
    let SendResult::ApplicationMessage { msg: carol_app, .. } = carol
        .send(SendIntent::AppMessage {
            group_id: gid.clone(),
            payload: carol_payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    else {
        panic!("expected AppMessage");
    };
    clock.set(APP_TIME + 20);
    alice.ingest(carol_app).unwrap();

    let carol_custody = alice
        .ratchet_tree_custody()
        .list_invite_custody(Some(&gid), Some(RatchetTreeInviteCustodyState::Joined))
        .unwrap();
    assert_eq!(carol_custody.len(), 1);
    assert_eq!(
        carol_custody[0].invitee_identity,
        carol.self_id().as_slice()
    );
    // R8: NEVER delete released blob early on completion evidence!
    assert_eq!(
        alice
            .ratchet_tree_custody()
            .outbound_blob(&blob.blob_sha256)
            .unwrap()
            .unwrap()
            .state,
        OutboundRatchetTreeBlobState::Released
    );

    // Before deadline: Dave's Welcome is still Owed and reconcile creates no expiry.
    assert!(matches!(
        alice
            .outbound_welcome_status(&dave_welcome_id, Timestamp(APP_TIME + 30))
            .unwrap(),
        cgka_engine::engine::OutboundWelcomeStatus::Owed { .. }
    ));
    let pre_summary = alice
        .ratchet_tree_custody()
        .reconcile(APP_TIME + 30)
        .unwrap();
    assert_eq!(pre_summary.blobs_condemned, 0);
    assert_eq!(pre_summary.invites_expired, 0);

    // Past available_until: delivery is PastDeadline, blob condemns, Dave becomes Expired (Carol stays Joined!).
    clock.set(APP_TIME + 61);
    assert_eq!(
        alice
            .outbound_welcome_status(&dave_welcome_id, Timestamp(APP_TIME + 61))
            .unwrap(),
        cgka_engine::engine::OutboundWelcomeStatus::PastDeadline
    );
    let post_summary = alice
        .ratchet_tree_custody()
        .reconcile(APP_TIME + 61)
        .unwrap();
    assert_eq!(post_summary.blobs_condemned, 1);
    assert_eq!(post_summary.invites_expired, 1);
    assert_eq!(
        alice
            .ratchet_tree_custody()
            .outbound_blob(&blob.blob_sha256)
            .unwrap()
            .unwrap()
            .state,
        OutboundRatchetTreeBlobState::Condemned
    );
    let expired = alice
        .ratchet_tree_custody()
        .list_expired_invitations(Some(&gid))
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].invitee_identity, dave.self_id().as_slice());

    // Now Alice removes silent Dave and invites Eve into the same tree (possibly reusing Dave's vacated slot):
    // Dave's custody becomes RemovedOrReplaced (NEVER falsely Joined!).
    let SendResult::GroupEvolution {
        pending: rm_pending,
        ..
    } = alice
        .send(SendIntent::RemoveMembers {
            group_id: gid.clone(),
            members: vec![dave.self_id()],
        })
        .unwrap()
    else {
        panic!("expected remove GroupEvolution");
    };
    alice.confirm_published(rm_pending).unwrap();
    let SendResult::GroupEvolution {
        pending: eve_pending,
        ..
    } = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![eve.fresh_key_package().unwrap()],
            initial_admins: vec![],
        })
        .unwrap()
    else {
        panic!("expected invite GroupEvolution");
    };
    alice.confirm_published(eve_pending).unwrap();
    let dave_custody = alice
        .ratchet_tree_custody()
        .list_invite_custody(
            Some(&gid),
            Some(RatchetTreeInviteCustodyState::RemovedOrReplaced),
        )
        .unwrap();
    assert_eq!(dave_custody.len(), 1);
    assert_eq!(dave_custody[0].invitee_identity, dave.self_id().as_slice());

    assert!(
        matches!(
            alice
                .ratchet_tree_custody()
                .dismiss_expired_invitation(&dave_custody[0].custody_id),
            Err(EngineError::Storage(cgka_traits::StorageError::NotFound))
        ),
        "RemovedOrReplaced custody row must not be dismissible as an expired invitation"
    );
}

/// A Welcome that is sealed after the others of its Commit gets its own full
/// period, and the blob stays until then even past the first deadline.
#[test]
fn a_later_sealed_welcome_keeps_the_blob_and_gets_its_own_full_period() {
    let clock = FixedClock::at(APP_TIME);
    let (mut alice, _) = build_client_with_clock(b"own-period-alice", clock.clone());
    alice.set_ratchet_tree_custody_policy(RatchetTreeCustodyPolicy {
        retention_secs: 60,
        repair_check_interval_secs: 10,
    });
    let (mut bob, _) = build_client_with_clock(b"own-period-bob", clock.clone());
    let (mut carol, _) = build_client_with_clock(b"own-period-carol", clock.clone());
    let (mut dave, _) = build_client_with_clock(b"own-period-dave", clock.clone());
    let (gid, _) = alice
        .create_group(group_request(
            "own-period",
            vec![bob.fresh_key_package().unwrap()],
        ))
        .unwrap();
    let (commit, _, pending) = stage_invite(
        &mut alice,
        &gid,
        vec![
            carol.fresh_key_package().unwrap(),
            dave.fresh_key_package().unwrap(),
        ],
        vec![],
        OutboundRatchetTreeMode::ExternalReference,
    );
    let sha = alice
        .ratchet_tree_custody()
        .outbound_blob_for_commit(&gid, &commit.id)
        .unwrap()
        .unwrap()
        .blob_sha256;
    attach_locator(&mut alice, &sha);
    alice.confirm_published(pending).unwrap();
    let blob_at = |alice: &Engine<SqliteAccountStorage>, now| {
        let custody = alice.ratchet_tree_custody();
        custody.reconcile(now).unwrap();
        custody.outbound_blob(&sha).unwrap().unwrap()
    };
    let seal_next = |alice: &mut Engine<SqliteAccountStorage>, now: u64| {
        clock.set(now);
        let (owed, _) = alice.unsealed_owed_welcomes_with_refs().unwrap();
        let (welcome, _) = owed
            .into_iter()
            .find(|(_, pending)| pending.is_some())
            .expect("an external-tree Welcome is held");
        let sealed = [sealed_welcome(
            &welcome,
            sha256_id(welcome.local_id.as_slice()),
        )];
        alice
            .bind_sealed_ratchet_tree_welcomes(&sealed, &releases(&sealed, now, now + 60), None)
            .unwrap();
    };

    seal_next(&mut alice, APP_TIME);
    let held = blob_at(&alice, APP_TIME + 100);
    assert_eq!(held.state, OutboundRatchetTreeBlobState::Released);
    assert!(!held.ciphertext.is_empty());

    seal_next(&mut alice, APP_TIME + 100);
    assert_eq!(
        blob_at(&alice, APP_TIME + 159).available_until,
        Some(APP_TIME + 160)
    );
    let mut deadlines: Vec<_> = alice
        .ratchet_tree_custody()
        .list_invite_custody(Some(&gid), None)
        .unwrap()
        .into_iter()
        .filter(|row| row.blob_sha256 == sha)
        .map(|row| row.available_until)
        .collect();
    deadlines.sort_unstable();
    assert_eq!(deadlines, [APP_TIME + 60, APP_TIME + 160]);
    assert_eq!(
        blob_at(&alice, APP_TIME + 160).state,
        OutboundRatchetTreeBlobState::Condemned
    );
}

#[test]
fn pr5_decision9_legacy_invitee_lacking_0x800d_refused_with_missing_required_capabilities() {
    use cgka_traits::app_components::{ACCOUNT_DEVICES_COMPONENT_ID, default_group_components};
    let client = |seed: &[u8], devices: bool| {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut components = default_group_components();
        if devices {
            components.insert(ACCOUNT_DEVICES_COMPONENT_ID);
        }
        let engine = client_builder(seed, storage.clone(), FixedClock::at(APP_TIME))
            .feature_registry(pr5_feature_registry())
            .supported_app_components(components)
            .build()
            .unwrap();
        (engine, storage)
    };
    let (alice, _) = client(b"pr5-dec9-alice", true);
    let (mut bob, _) = client(b"pr5-dec9-bob", true);
    let bob_kp = bob.fresh_key_package().unwrap();
    let validate = |devices| {
        let (mut carol, storage) = client(b"pr5-dec9-carol", devices);
        let legacy = rebuild_kp_without_0xf2e1(&mut carol, &storage);
        assert!(
            !alice
                .key_package_supports_ratchet_tree_reference(&legacy)
                .unwrap()
        );
        let req = group_request("dec9-group", vec![bob_kp.clone(), legacy.clone()]);
        alice.validate_legacy_invitees_for_founded_group(
            &req,
            &CreateGroupOptions::default(),
            std::slice::from_ref(&bob_kp),
            &[legacy],
        )
    };
    validate(true).unwrap();
    let err = validate(false).unwrap_err();
    let EngineError::MissingRequiredCapabilities { required, had } = err else {
        panic!("unexpected error: {err:?}")
    };
    assert!(
        required
            .app_components
            .contains(ACCOUNT_DEVICES_COMPONENT_ID)
    );
    assert!(!had.app_components.contains(ACCOUNT_DEVICES_COMPONENT_ID));
    assert!(
        required
            .app_components
            .ids
            .iter()
            .all(|id| *id == ACCOUNT_DEVICES_COMPONENT_ID || had.app_components.contains(*id))
    );
    assert!(required.proposals.is_subset(&had.proposals));
    assert!(required.extensions.is_subset(&had.extensions));
}

#[test]
fn bind_sealed_welcomes_rejects_external_row_without_blob_release() {
    let clock = FixedClock::at(APP_TIME);
    let (mut alice, _) = build_client_with_clock(b"bind-no-rel-alice", clock.clone());
    let (mut bob, _) = build_client_with_clock(b"bind-no-rel-bob", clock);

    let prepared = alice
        .prepare_founding_create_reference(
            group_request("ext-bind-guard", vec![bob.fresh_key_package().unwrap()]),
            in_suite(DEFAULT_CIPHERSUITE),
        )
        .unwrap();
    let group_id = prepared.group_id().clone();
    let blob_sha256 = *prepared.blob_sha256();
    attach_locator(&mut alice, &blob_sha256);
    let (committed_gid, SendResult::FoundingGroupCreated { welcomes }) = alice
        .commit_prepared_founding_create(prepared, None, None)
        .unwrap()
    else {
        panic!("expected FoundingGroupCreated");
    };
    assert_eq!(committed_gid, group_id);
    assert_eq!(welcomes.len(), 1);
    let w = &welcomes[0];
    let fake_sealed = sealed_welcome(w, sha256_id(w.local_id.as_slice()));

    let err = alice
        .bind_sealed_welcomes(&[fake_sealed], None)
        .unwrap_err();
    assert!(
        matches!(err, EngineError::Backend(_)),
        "expected EngineError::Backend refusing external Welcome bind without blob release, got {err:?}"
    );

    let preserved = alice
        .unsealed_owed_welcomes_with_refs_for_group(&group_id)
        .unwrap();
    assert_eq!(preserved.len(), 1);
    assert_eq!(preserved[0].0.local_id, w.local_id);
    assert_eq!(
        preserved[0].1.map(|p| p.blob_sha256),
        Some(blob_sha256),
        "failed bind must preserve unsealed row with its pending ratchet_tree reference"
    );
}

#[test]
fn pr5_r7_external_invite_excludes_stored_legacy_add_proposal_and_preserves_it() {
    let clock = FixedClock::at(APP_TIME);
    let (mut alice, alice_storage) = build_client_with_clock(b"pr5-r7-prop-alice", clock.clone());
    let (mut bob, bob_storage) = build_client_with_clock(b"pr5-r7-prop-bob", clock.clone());
    let (mut carol, _carol_storage) = build_client_with_clock(b"pr5-r7-prop-carol", clock.clone());
    let (mut dave, dave_storage) = build_client_with_clock(b"pr5-r7-prop-dave", clock.clone());

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let dave_legacy_kp = rebuild_kp_without_0xf2e1(&mut dave, &dave_storage);
    assert!(
        !alice
            .key_package_supports_ratchet_tree_reference(&dave_legacy_kp)
            .unwrap()
    );

    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            initial_admins: vec![alice.self_id(), bob.self_id()],
            ..group_request("r7-stored-legacy-add", vec![bob_kp])
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let (bob_msg, bob_peeled) = peeled_external_welcome(
        b"bob-join-r7-prop",
        alice.self_id(),
        bob.self_id(),
        welcomes[0].payload.ciphertext.clone(),
        Timestamp(APP_TIME),
        None,
        None,
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(bob_msg, Ok(bob_peeled), None)
            .unwrap(),
        IngestOutcome::Processed
    );

    // Store a valid standalone Add proposal from co-admin Bob for legacy Dave (no 0xF2E1)
    // in Alice's OpenMLS proposal store and reload Alice's engine so the MlsGroup cache
    // sees the stored proposal.
    let crypto = new_crypto();
    let bob_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, bob_storage.mls_storage());
    let dave_validated = validated_key_package(bob_provider.crypto(), dave_legacy_kp.bytes());
    let mls_gid = openmls::group::GroupId::from_slice(gid.as_slice());
    let mut bob_mls = MlsGroup::load(bob_provider.storage(), &mls_gid)
        .unwrap()
        .expect("bob OpenMLS group");
    let bob_sig = device_signer(&bob_storage, &bob.self_id());
    let (add_prop_out, _) = bob_mls
        .propose_add_member(&bob_provider, &bob_sig, &dave_validated)
        .unwrap();
    let add_prop_payload = add_prop_out.tls_serialize_detached().unwrap();
    let protocol_msg = MlsMessageIn::tls_deserialize_exact(&add_prop_payload)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    {
        let alice_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            alice_storage.mls_storage(),
        );
        let mut alice_mls = MlsGroup::load(alice_provider.storage(), &mls_gid)
            .unwrap()
            .expect("alice OpenMLS group");
        let processed = alice_mls
            .process_message(&alice_provider, protocol_msg)
            .unwrap();
        let openmls::prelude::ProcessedMessageContent::ProposalMessage(queued) =
            processed.into_content()
        else {
            panic!("expected ProposalMessage");
        };
        alice_mls
            .store_pending_proposal(alice_provider.storage(), *queued)
            .unwrap();
    }
    drop(alice);
    let mut alice = client_builder(b"pr5-r7-prop-alice", alice_storage.clone(), clock)
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .supported_ciphersuites([DEFAULT_CIPHERSUITE])
        .build()
        .unwrap();
    alice.hydrate_all_stored_groups().unwrap();

    let pending_counts = || {
        let alice_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            alice_storage.mls_storage(),
        );
        let group = MlsGroup::load(alice_provider.storage(), &mls_gid)
            .unwrap()
            .expect("alice OpenMLS group");
        let pending = group.pending_proposals().count();
        let staged_adds = group.pending_commit().map(|c| c.add_proposals().count());
        (pending, staged_adds)
    };
    assert_eq!(pending_counts(), (1, None));

    // Subcase (a): admin-grant external-reference invite excludes & preserves stored legacy Add.
    let (_, admin_welcomes, admin_pending) = stage_invite(
        &mut alice,
        &gid,
        vec![carol_kp.clone()],
        vec![carol.self_id()],
        OutboundRatchetTreeMode::ExternalReference,
    );
    assert_eq!(admin_welcomes.len(), 1);
    assert_eq!(admin_welcomes[0].recipient, carol.self_id());
    assert_eq!(pending_counts(), (1, Some(1)));
    alice.publish_failed(admin_pending).unwrap();
    assert_eq!(pending_counts(), (1, None));

    // Subcase (b): add-only external-reference invite also excludes & preserves stored legacy Add,
    // confirms cleanly without Dave, and lets Carol join via the external ratchet tree.
    let (commit_msg, add_welcomes, add_pending) = stage_invite(
        &mut alice,
        &gid,
        vec![carol_kp],
        vec![],
        OutboundRatchetTreeMode::ExternalReference,
    );
    assert_eq!(add_welcomes.len(), 1);
    assert_eq!(add_welcomes[0].recipient, carol.self_id());
    assert_eq!(pending_counts(), (1, Some(1)));

    let blob = alice
        .ratchet_tree_custody()
        .outbound_blob_for_commit(&gid, &commit_msg.id)
        .unwrap()
        .expect("staged external blob");
    attach_locator(&mut alice, &blob.blob_sha256);
    alice.confirm_published(add_pending).unwrap();

    // Advancing the epoch clears unconsumed prior-epoch proposals without committing Dave;
    // Dave is NOT in the confirmed roster and received no Welcome.
    assert_eq!(pending_counts(), (0, None));
    let members = alice.members(&gid).unwrap();
    assert!(members.iter().any(|m| m.id == carol.self_id()));
    assert!(!members.iter().any(|m| m.id == dave.self_id()));

    let owed: Vec<_> = alice
        .unsealed_owed_welcomes_with_refs_for_group(&gid)
        .unwrap()
        .into_iter()
        .filter(|(_, pending_ref)| pending_ref.is_some())
        .collect();
    assert_eq!(owed.len(), 1);
    let (carol_unsealed, pending_ref) = &owed[0];
    assert_eq!(carol_unsealed.recipient, carol.self_id());
    let pending_ref = pending_ref.expect("confirmed external invite carries pending ref");
    let available_until = APP_TIME + alice.ratchet_tree_custody().policy().retention_secs;
    let uploaded_blob = alice
        .ratchet_tree_custody()
        .outbound_blob(&pending_ref.blob_sha256)
        .unwrap()
        .unwrap();
    let reference = uploaded_blob.to_reference(available_until).unwrap();
    let sealed_carol = sealed_welcome(carol_unsealed, sha256_id(b"carol-ext-no-pending-prop"));
    let sealed = [sealed_carol];
    alice
        .bind_sealed_ratchet_tree_welcomes(
            &sealed,
            &releases(&sealed, APP_TIME, available_until),
            None,
        )
        .unwrap();
    let (carol_msg, carol_peeled) = peeled_external_welcome(
        b"carol-ext-join-no-prop",
        alice.self_id(),
        carol.self_id(),
        carol_unsealed.payload.ciphertext.clone(),
        Timestamp(APP_TIME + 1),
        None,
        Some(reference.clone()),
    );
    let tree_key = match carol
        .inspect_welcome_for_ratchet_tree_fetch(&carol_msg, &carol_peeled)
        .unwrap()
    {
        RatchetTreeFetchInspection::Ready { tree_key, .. } => tree_key,
        other => panic!("expected Ready, got {other:?}"),
    };
    let tree_bytes =
        decrypt_and_verify_ratchet_tree_blob(&uploaded_blob.ciphertext, &reference, &tree_key)
            .unwrap();
    assert_eq!(
        carol
            .ingest_unsealed_with_ratchet_tree(carol_msg, Ok(carol_peeled), Some(&tree_bytes))
            .unwrap(),
        IngestOutcome::Processed
    );
    assert!(
        carol
            .members(&gid)
            .unwrap()
            .iter()
            .any(|m| m.id == carol.self_id())
    );
}

#[test]
fn restage_drained_queued_intent_rejects_after_fanout_persistence_and_restart() {
    use cgka_traits::storage::OutboundFanoutStorage as _;
    use cgka_traits::{
        EpochState, OutboundFanout, TransportEndpoint, TransportPublishRequest,
        TransportPublishTarget,
    };

    let clock = FixedClock::at(APP_TIME);
    let (mut alice, alice_storage) = build_client_with_clock(b"restage-guard-alice", clock.clone());
    let (mut bob, _bob_storage) = build_client_with_clock(b"restage-guard-bob", clock.clone());
    let (mut carol, _carol_storage) =
        build_client_with_clock(b"restage-guard-carol", clock.clone());
    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();

    let (gid, created) = alice
        .create_group(group_request("restage-guard-group", vec![bob_kp]))
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let (bob_msg, bob_peeled) = peeled_external_welcome(
        b"restage-guard-bob-welcome",
        alice.self_id(),
        bob.self_id(),
        welcomes[0].payload.ciphertext.clone(),
        Timestamp(APP_TIME),
        None,
        None,
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(bob_msg, Ok(bob_peeled), None)
            .unwrap(),
        IngestOutcome::Processed
    );

    // Bob's SelfUpdate opens a settlement window on Alice.
    let SendResult::GroupEvolution {
        msg: bob_update,
        pending: bob_pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution from Bob SelfUpdate");
    };
    bob.confirm_published(bob_pending).unwrap();
    alice.ingest(bob_update).unwrap();

    // Queue Carol's Invite while unsettled.
    let SendResult::Queued { intent_id, .. } = alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![carol_kp],
                initial_admins: vec![],
            },
            OutboundRatchetTreeMode::ExternalReference,
            None,
        )
        .unwrap()
    else {
        panic!("expected unsettled ExternalReference Invite to queue cleanly");
    };

    // Advance past settlement quiescence so the queued Invite drains inline.
    let drained = alice
        .converge_and_drain_queued_outbound_intents(&gid, u64::MAX / 2)
        .unwrap();
    let (commit_msg, pending) = drained
        .into_iter()
        .find_map(|res| match res {
            SendResult::GroupEvolution { msg, pending, .. } => Some((msg, pending)),
            _ => None,
        })
        .expect("drained queued Invite commit");

    // Persist a matching OutboundFanout (simulating fanout staging before network publish).
    let TransportEnvelope::GroupMessage { transport_group_id } = &commit_msg.envelope else {
        panic!("expected Group envelope on drained Invite commit");
    };
    let request = TransportPublishRequest {
        account_id: alice.self_id(),
        message: commit_msg.clone(),
        target: TransportPublishTarget::Group {
            group_id: gid.clone(),
            transport_group_id: transport_group_id.clone(),
            endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        },
        required_acks: 1,
    };
    let mut fanout =
        OutboundFanout::stage(request, Some(pending), Some(gid.clone()), APP_TIME * 1000).unwrap();
    fanout.set_queued_intent(intent_id.clone()).unwrap();
    alice_storage.put_outbound_fanout(&fanout).unwrap();

    // Immediate rejection before restart.
    let fanout_reason = "cannot mutate a queued commit after an outbound fanout exists";
    let err = alice
        .restage_drained_queued_intent(pending, OutboundRatchetTreeMode::ExternalReference)
        .expect_err("restaging must reject once a matching OutboundFanout is persisted");
    assert!(
        matches!(err, EngineError::InvalidTransition(ref transition) if transition.reason == fanout_reason),
        "expected InvalidTransition, got {err:?}"
    );
    assert!(
        matches!(alice.epoch_state(&gid), Some(EpochState::PendingPublish(_))),
        "rejected restage must leave PendingPublish intact"
    );
    assert!(
        alice_storage
            .outbound_fanout(&commit_msg.id)
            .unwrap()
            .is_some(),
        "rejected restage must leave stored fanout intact"
    );

    // Rejection after restart & rehydration (where pending_ref is restored from the fanout).
    drop(alice);
    let mut reopened =
        reopen_client_with_clock(b"restage-guard-alice", alice_storage.clone(), clock);
    reopened.hydrate_all_stored_groups().unwrap();
    let restored_pending = match reopened.epoch_state(&gid) {
        Some(EpochState::PendingPublish(state)) => state.pending_ref(),
        other => panic!("expected restored PendingPublish after restart, got {other:?}"),
    };
    assert_eq!(
        reopened.drained_queued_intent_id(restored_pending),
        Some(intent_id)
    );
    let err_after_restart = reopened
        .restage_drained_queued_intent(restored_pending, OutboundRatchetTreeMode::ExternalReference)
        .expect_err("restaging must still reject after restart while matching fanout exists");
    assert!(
        matches!(err_after_restart, EngineError::InvalidTransition(ref transition) if transition.reason == fanout_reason),
        "expected InvalidTransition after restart, got {err_after_restart:?}"
    );
    assert_eq!(
        alice_storage.outbound_fanout(&commit_msg.id).unwrap(),
        Some(fanout)
    );
    assert!(
        matches!(
            reopened.epoch_state(&gid),
            Some(EpochState::PendingPublish(_))
        ),
        "rejected restage after restart must leave PendingPublish intact"
    );
}

#[test]
fn restage_drained_queued_intent_rejects_non_invite_intents() {
    let clock = FixedClock::at(APP_TIME);
    let (mut alice, _alice_storage) = build_client_with_clock(b"restage-kind-alice", clock.clone());
    let (mut bob, _bob_storage) = build_client_with_clock(b"restage-kind-bob", clock.clone());
    let bob_kp = bob.fresh_key_package().unwrap();

    let (gid, created) = alice
        .create_group(group_request("restage-kind-group", vec![bob_kp]))
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let (bob_msg, bob_peeled) = peeled_external_welcome(
        b"restage-kind-bob-welcome",
        alice.self_id(),
        bob.self_id(),
        welcomes[0].payload.ciphertext.clone(),
        Timestamp(APP_TIME),
        None,
        None,
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(bob_msg, Ok(bob_peeled), None)
            .unwrap(),
        IngestOutcome::Processed
    );

    let SendResult::GroupEvolution {
        msg: bob_update,
        pending: bob_pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution from Bob SelfUpdate");
    };
    bob.confirm_published(bob_pending).unwrap();
    alice.ingest(bob_update).unwrap();

    let SendResult::Queued { .. } = alice
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected unsettled SelfUpdate to queue");
    };
    let drained = alice
        .converge_and_drain_queued_outbound_intents(&gid, u64::MAX / 2)
        .unwrap();
    let pending = drained
        .into_iter()
        .find_map(|res| match res {
            SendResult::GroupEvolution { pending, .. } => Some(pending),
            _ => None,
        })
        .expect("drained SelfUpdate commit");

    let err = alice
        .restage_drained_queued_intent(pending, OutboundRatchetTreeMode::ExternalReference)
        .expect_err("restaging must reject non-Invite / non-AddOwnAccountDevices intents");
    assert!(
        matches!(err, EngineError::InvalidTransition(_)),
        "expected InvalidTransition, got {err:?}"
    );
    let err_retire = alice
        .publish_failed_ratchet_tree_upload_refused(pending)
        .expect_err(
            "upload-refused retirement must reject non-Invite / non-AddOwnAccountDevices intents",
        );
    assert!(
        matches!(err_retire, EngineError::InvalidTransition(_)),
        "expected InvalidTransition, got {err_retire:?}"
    );
    alice.confirm_published(pending).unwrap();

    // Once `pending` is already gone from the epoch manager, both methods must
    // report `UnknownPending` (not `InvalidTransition`) so dropped-seal
    // maintenance cleanup can clear a retry after a post-commit failure.
    assert!(matches!(
        alice.restage_drained_queued_intent(pending, OutboundRatchetTreeMode::ExternalReference),
        Err(EngineError::UnknownPending)
    ));
    assert!(matches!(
        alice.publish_failed_ratchet_tree_upload_refused(pending),
        Err(EngineError::UnknownPending)
    ));

    // Direct (non-queued) Invite commit must also be rejected by both methods.
    let (mut carol, _carol_storage) = build_client_with_clock(b"restage-kind-carol", clock.clone());
    let carol_kp = carol.fresh_key_package().unwrap();
    let (_, _, direct_pending) = stage_invite(
        &mut alice,
        &gid,
        vec![carol_kp],
        vec![],
        OutboundRatchetTreeMode::Inline,
    );
    assert!(matches!(
        alice.restage_drained_queued_intent(
            direct_pending,
            OutboundRatchetTreeMode::ExternalReference
        ),
        Err(EngineError::InvalidTransition(_))
    ));
    assert!(matches!(
        alice.publish_failed_ratchet_tree_upload_refused(direct_pending),
        Err(EngineError::InvalidTransition(_))
    ));
}

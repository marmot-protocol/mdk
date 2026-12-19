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

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use cgka_engine::DEFAULT_CIPHERSUITE;
use cgka_engine::RatchetTreeFetchInspection;
use cgka_engine::engine::{Engine, EngineBuilder};
use cgka_engine::private_key_packages::SiblingWelcome;
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_engine::ratchet_tree_blob::{
    RatchetTreeBlobError, RatchetTreeBlobKey, decrypt_and_verify_ratchet_tree_blob,
    encrypt_ratchet_tree_blob, padded_len,
};
use cgka_traits::Timestamp;
use cgka_traits::app_components::DeviceSlotId;
use cgka_traits::engine::{CgkaEngine as _, CreateGroupRequest, ForwardedInvitation, SendResult};
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage};
use cgka_traits::maintenance::{KeyPackageLifecycleState, OsEntropy, WallClock};
use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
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
use cgka_traits::transport::{
    EncryptedPayload, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use cgka_traits::welcome::SiblingWelcomeJoin;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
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
use storage_sqlite::SqliteAccountStorage;
use tls_codec::Serialize as _;

use crate::support;
use crate::support::raw_inbox::raw_welcome_message;

const APP_TIME: u64 = 1_700_000_000;
const SLOT: DeviceSlotId = [0x42; 32];
const OTHER_SLOT: DeviceSlotId = [0x43; 32];

fn pad32(name: &[u8]) -> Vec<u8> {
    use k256::schnorr::SigningKey;

    let mut counter = 0u64;
    loop {
        let mut material = [0u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-test-identity-v1");
        hasher.update(name);
        hasher.update(counter.to_be_bytes());
        material.copy_from_slice(&hasher.finalize());
        if let Ok(sk) = SigningKey::from_slice(&material) {
            return sk.verifying_key().to_bytes().to_vec();
        }
        counter += 1;
    }
}

fn sha256_id(bytes: &[u8]) -> MessageId {
    MessageId::new(Sha256::digest(bytes).to_vec())
}

#[derive(Clone, Default)]
struct FixedClock(Arc<AtomicU64>);

impl FixedClock {
    fn at(ts: u64) -> Self {
        Self(Arc::new(AtomicU64::new(ts)))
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

struct MockPeeler;

impl TransportPeeler for MockPeeler {
    fn peel_group_message(
        &self,
        msg: &PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, cgka_traits::error::PeelerError> {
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
    ) -> Result<TransportMessage, cgka_traits::error::PeelerError> {
        Ok(TransportMessage {
            id: sha256_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
            },
        })
    }
}

fn build_client_with_suite(
    seed: &[u8],
    suite: Ciphersuite,
) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let clock = FixedClock::at(APP_TIME);
    let engine = EngineBuilder::new(storage.clone())
        .identity(pad32(seed))
        .account_identity_proof_signer(support::proof_signer(seed))
        .protocol_profile(ProtocolProfile::Current)
        .ciphersuite(suite)
        .supported_ciphersuites([suite])
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    (engine, storage)
}

fn build_client(seed: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    build_client_with_suite(seed, DEFAULT_CIPHERSUITE)
}

struct ExternalTreeAddArtifacts {
    welcome_bytes: Vec<u8>,
    tree_bytes: Vec<u8>,
    tree_key: RatchetTreeBlobKey,
    blob: Vec<u8>,
    reference: RatchetTreeReference,
}

fn commit_treeless_add_and_export_blob_opts(
    _inviter: &Engine<SqliteAccountStorage>,
    inviter_storage: &SqliteAccountStorage,
    group_id: &GroupId,
    invitee_kps: &[&[u8]],
    suite: Ciphersuite,
    merge: bool,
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
        .map(|bytes| {
            let msg = MlsMessageIn::tls_deserialize_exact(bytes).unwrap();
            let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else {
                panic!("expected MLS KeyPackage");
            };
            kp.validate(provider.crypto(), ProtocolVersion::Mls10)
                .unwrap()
        })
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
    if !merge {
        mls_group.clear_pending_commit(provider.storage()).unwrap();
        let mls_storage_reload = MlsGroup::load(provider.storage(), &mls_gid)
            .unwrap()
            .unwrap();
        let _ = mls_storage_reload;
    }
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

fn commit_treeless_add_and_export_blob(
    inviter: &Engine<SqliteAccountStorage>,
    inviter_storage: &SqliteAccountStorage,
    group_id: &GroupId,
    invitee_kps: &[&[u8]],
    suite: Ciphersuite,
) -> ExternalTreeAddArtifacts {
    commit_treeless_add_and_export_blob_opts(
        inviter,
        inviter_storage,
        group_id,
        invitee_kps,
        suite,
        true,
    )
}

fn peeled_external_welcome(
    tag: &[u8],
    sender: Option<MemberId>,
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
    let msg = raw_welcome_message(msg_id.clone(), welcome_bytes.clone(), recipient);
    let peeled = PeeledMessage {
        id: msg_id,
        group_id: None,
        sender,
        content: PeeledContent::Welcome {
            bytes: welcome_bytes,
            created_at: Some(created_at),
            key_package_event_id,
            key_package_ref: None,
            ratchet_tree_reference: reference,
            pq_welcome: None,
        },
        origin: msg.clone(),
    };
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
        .create_group(CreateGroupRequest {
            name: "blob-test".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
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
                Nonce::from_slice(&nonce),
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
        .create_group(CreateGroupRequest {
            name: "rtr-chat".into(),
            description: String::new(),
            members: vec![charlie_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();

    // Generate a genuine NON-last-resort KeyPackageBundle directly in Bob's MLS
    // storage so any OpenMLS `ProcessedWelcome::new_from_welcome` run against
    // live storage would delete it!
    let bob_crypto = new_crypto();
    let bob_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&bob_crypto, bob_storage.mls_storage());
    let bob_last_resort = bob.fresh_key_package().unwrap();
    let parsed_last = match MlsMessageIn::tls_deserialize_exact(bob_last_resort.bytes())
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(kp) => kp
            .validate(bob_provider.crypto(), ProtocolVersion::Mls10)
            .unwrap(),
        _ => panic!("expected KP"),
    };
    let bob_signer_row = bob_storage
        .account_device_signer(&bob.self_id())
        .unwrap()
        .unwrap();
    let bob_signer = SignatureKeyPair::read(
        bob_storage.mls_storage(),
        &bob_signer_row.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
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
        &alice,
        &alice_storage,
        &gid,
        &[&non_last_resort_bytes],
        DEFAULT_CIPHERSUITE,
    );
    let (msg, peeled) = peeled_external_welcome(
        b"honest-0001",
        Some(alice.self_id()),
        bob.self_id(),
        artifacts.welcome_bytes.clone(),
        Timestamp(APP_TIME),
        None,
        Some(artifacts.reference.clone()),
    );

    // Pre-fetch inspection twice: derives matching tree_key AND leaves non-last-resort KP untouched.
    let key1 = match bob
        .inspect_welcome_for_ratchet_tree_fetch(&msg, &peeled)
        .unwrap()
    {
        RatchetTreeFetchInspection::Ready {
            group_id, tree_key, ..
        } => {
            assert_eq!(group_id, gid);
            assert_eq!(tree_key, artifacts.tree_key);
            tree_key
        }
        other => panic!("expected Ready, got {other:?}"),
    };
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

#[cfg(feature = "pq-ciphersuites-experimental")]
#[test]
fn non_consuming_prefetch_exporter_parity_and_join_pq_0x0020() {
    let suite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    let (mut alice, alice_storage) = build_client_with_suite(b"rtr-alice-pq", suite);
    let (mut bob, _) = build_client_with_suite(b"rtr-bob-pq", suite);
    let (mut charlie, _) = build_client_with_suite(b"rtr-charlie-pq", suite);

    let charlie_kp = charlie.fresh_key_package_for_ciphersuite(suite).unwrap();
    let (gid, _) = alice
        .create_group(CreateGroupRequest {
            name: "rtr-pq".into(),
            description: String::new(),
            members: vec![charlie_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let bob_kp = bob.fresh_key_package_for_ciphersuite(suite).unwrap();
    let artifacts =
        commit_treeless_add_and_export_blob(&alice, &alice_storage, &gid, &[bob_kp.bytes()], suite);
    let (msg, peeled) = peeled_external_welcome(
        b"honest-pq",
        Some(alice.self_id()),
        bob.self_id(),
        artifacts.welcome_bytes.clone(),
        Timestamp(APP_TIME),
        None,
        Some(artifacts.reference.clone()),
    );
    let inspected_key = match bob
        .inspect_welcome_for_ratchet_tree_fetch(&msg, &peeled)
        .unwrap()
    {
        RatchetTreeFetchInspection::Ready {
            group_id, tree_key, ..
        } => {
            assert_eq!(group_id, gid);
            assert_eq!(tree_key, artifacts.tree_key);
            tree_key
        }
        other => panic!("expected Ready on 0x0020 PQ Welcome, got {other:?}"),
    };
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
        .create_group(CreateGroupRequest {
            name: "pref-chat".into(),
            description: String::new(),
            members: vec![charlie_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();

    // R11: multi-recipient Welcome with reference -> rejected pre-fetch (do not merge multi so single
    // can reuse `bob_kp1` cleanly without duplicate leaf signature key).
    let (mut bob_r11, _) = build_client(b"pref-bob-r11");
    let bob_r11_kp = bob_r11.fresh_key_package().unwrap();
    let (mut dave, _) = build_client(b"pref-dave");
    let dave_kp = dave.fresh_key_package().unwrap();
    let (multi_gid, _) = alice
        .create_group(CreateGroupRequest {
            name: "r11-chat".into(),
            description: String::new(),
            members: vec![bob_r11_kp.clone()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let bob_kp1 = bob.fresh_key_package().unwrap();
    let multi = commit_treeless_add_and_export_blob(
        &alice,
        &alice_storage,
        &multi_gid,
        &[bob_kp1.bytes(), dave_kp.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (multi_msg, multi_peeled) = peeled_external_welcome(
        b"multi-r11",
        Some(alice.self_id()),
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
        &alice,
        &alice_storage,
        &gid,
        &[bob_kp1.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let bob_crypto = new_crypto();
    let bob_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&bob_crypto, bob_storage.mls_storage());
    let MlsMessageBodyIn::KeyPackage(bob_kp1_mls) =
        MlsMessageIn::tls_deserialize_exact(bob_kp1.bytes())
            .unwrap()
            .extract()
    else {
        panic!("expected KP");
    };
    let bob_kp1_ref = bob_kp1_mls
        .validate(bob_provider.crypto(), ProtocolVersion::Mls10)
        .unwrap()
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
        Some(alice.self_id()),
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
        Some(alice.self_id()),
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
        Some(wrong_sender),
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
        Some(alice.self_id()),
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
        Some(alice.self_id()),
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
        .create_group(CreateGroupRequest {
            name: "sib-chat".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();

    laptop
        .issue_private_key_packages(&SLOT, 1, None, APP_TIME)
        .unwrap();
    let issued = laptop.issued_private_key_packages().unwrap();
    assert_eq!(issued.len(), 1);
    let artifacts = commit_treeless_add_and_export_blob(
        &phone,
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
    let mut confirmed_with_gen = sibling_v4_fwd.encode().unwrap();
    confirmed_with_gen[1 + 32 + 32] = 1; // generation present while confirmed = 1
    assert!(SiblingWelcome::decode(&confirmed_with_gen).is_err());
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
        laptop_storage.stored_key_package_bundles().unwrap().len(),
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
    {
        let crypto = new_crypto();
        let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            phone_storage.mls_storage(),
        );
        let mls_gid = openmls::group::GroupId::from_slice(gid.as_slice());
        let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
            .unwrap()
            .unwrap();
        let binding = phone_storage
            .account_device_signer(&phone.self_id())
            .unwrap()
            .unwrap();
        let signer = SignatureKeyPair::read(
            phone_storage.mls_storage(),
            &binding.mls_signature_public_key,
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let laptop_index = mls_group
            .members()
            .find(|m| m.credential.serialized_content() == laptop.self_id().as_slice())
            .map(|m| m.index)
            .expect("laptop member index");
        mls_group
            .remove_members(&provider, &signer, &[laptop_index])
            .unwrap();
        mls_group.merge_pending_commit(&provider).unwrap();
    }
    laptop
        .issue_private_key_packages(&SLOT, 1, None, APP_TIME)
        .unwrap();
    let held_issued = laptop.issued_private_key_packages().unwrap();
    assert_eq!(held_issued.len(), 1);
    let held_artifacts = commit_treeless_add_and_export_blob(
        &phone,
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
        laptop_storage.stored_key_package_bundles().unwrap().len(),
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
        .create_group(CreateGroupRequest {
            name: "policy-chat".into(),
            description: String::new(),
            members: vec![charlie_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let bob_kp = bob.fresh_key_package().unwrap();
    let single = commit_treeless_add_and_export_blob(
        &alice,
        &alice_storage,
        &gid,
        &[bob_kp.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (msg, peeled) = peeled_external_welcome(
        b"disband-check",
        Some(alice.self_id()),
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
    let mut alice2 = EngineBuilder::new(alice2_storage.clone())
        .identity(pad32(b"cap-alice2"))
        .account_identity_proof_signer(support::proof_signer(b"cap-alice2"))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(reg.clone())
        .maintenance_sources(Arc::new(FixedClock::at(APP_TIME)), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let bob_has_cap_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob_has_cap = EngineBuilder::new(bob_has_cap_storage)
        .identity(pad32(b"cap-bob"))
        .account_identity_proof_signer(support::proof_signer(b"cap-bob"))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(reg)
        .maintenance_sources(Arc::new(FixedClock::at(APP_TIME)), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let charlie2 = build_client(b"cap-charlie2").0;
    let kp_with_cap = bob_has_cap.fresh_key_package().unwrap();
    drop(charlie2);
    let (cap_gid, _) = alice2
        .create_group(CreateGroupRequest {
            name: "cap-chat".into(),
            description: String::new(),
            members: vec![kp_with_cap],
            required_features: vec![custom_feat],
            app_components: vec![],
            initial_admins: vec![],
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
        let mut bob_temp = EngineBuilder::new(bob_lacks_storage.clone())
            .identity(pad32(b"cap-bob-temp"))
            .account_identity_proof_signer(support::proof_signer(b"cap-bob-temp"))
            .protocol_profile(ProtocolProfile::Current)
            .feature_registry(reg_only)
            .maintenance_sources(Arc::new(FixedClock::at(APP_TIME)), Arc::new(OsEntropy))
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap();
        let kp_temp = bob_temp.fresh_key_package().unwrap();
        let cap_art2 = commit_treeless_add_and_export_blob(
            &alice2,
            &alice2_storage,
            &cap_gid,
            &[kp_temp.bytes()],
            DEFAULT_CIPHERSUITE,
        );
        drop(bob_temp);
        let bob_reopened = EngineBuilder::new(bob_lacks_storage)
            .identity(pad32(b"cap-bob-temp"))
            .account_identity_proof_signer(support::proof_signer(b"cap-bob-temp"))
            .protocol_profile(ProtocolProfile::Current)
            .maintenance_sources(Arc::new(FixedClock::at(APP_TIME)), Arc::new(OsEntropy))
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap();
        let (cap_msg2, cap_peeled2) = peeled_external_welcome(
            b"missing-cap2",
            Some(alice2.self_id()),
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
    let kp_msg = MlsMessageIn::tls_deserialize_exact(dev_bob_kp.bytes()).unwrap();
    let MlsMessageBodyIn::KeyPackage(kp) = kp_msg.extract() else {
        panic!();
    };
    let dev_crypto = new_crypto();
    let dev_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &dev_crypto,
        dev_bob_storage.mls_storage(),
    );
    let kp = kp
        .validate(dev_provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let kp_ref = kp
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
        &alice,
        &alice_storage,
        &gid,
        &[dev_bob_kp.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (reserved_msg, reserved_peeled) = peeled_external_welcome(
        b"reserved-mismatch",
        Some(alice.self_id()),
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
    let mut reg = cgka_engine::FeatureRegistry::new();
    reg.register(
        RATCHET_TREE_REFERENCE_FEATURE,
        CapabilityRequirement {
            requires: RATCHET_TREE_REFERENCE_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "external ratchet tree reference",
        },
    );
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = EngineBuilder::new(storage.clone())
        .identity(pad32(b"0xf2e1-alice"))
        .account_identity_proof_signer(support::proof_signer(b"0xf2e1-alice"))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(reg)
        .maintenance_sources(Arc::new(FixedClock::at(APP_TIME)), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let kp = alice.fresh_key_package().unwrap();
    let MlsMessageBodyIn::KeyPackage(mls_kp) = MlsMessageIn::tls_deserialize_exact(kp.bytes())
        .unwrap()
        .extract()
    else {
        panic!("expected KP");
    };
    let alice_crypto = new_crypto();
    let alice_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&alice_crypto, storage.mls_storage());
    let mls_kp = mls_kp
        .validate(alice_provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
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
                name: "forbid-req".into(),
                description: String::new(),
                members: vec![bob_kp],
                required_features: vec![RATCHET_TREE_REFERENCE_FEATURE],
                app_components: vec![],
                initial_admins: vec![],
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
    let mut required_alice = EngineBuilder::new(required_alice_storage)
        .identity(pad32(b"0xf2e1-req-alice"))
        .account_identity_proof_signer(support::proof_signer(b"0xf2e1-req-alice"))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(required_reg)
        .maintenance_sources(Arc::new(FixedClock::at(APP_TIME)), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let bob_kp_req = build_client(b"0xf2e1-req-bob")
        .0
        .fresh_key_package()
        .unwrap();
    assert!(
        required_alice
            .create_group(CreateGroupRequest {
                name: "forbid-registry-req".into(),
                description: String::new(),
                members: vec![bob_kp_req],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .is_err(),
        "0xf2e1 registered as Required must never enter RequiredCapabilities"
    );

    let (gid, _) = alice
        .create_group(CreateGroupRequest {
            name: "upgrade-check".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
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
        .create_group(CreateGroupRequest {
            name: "rejoin-test".into(),
            description: String::new(),
            members: vec![bob_kp1, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let w0 = match welcomes {
        SendResult::FoundingGroupCreated { welcomes } => welcomes.into_iter().next().unwrap(),
        _ => panic!(),
    };
    let w0_msg = raw_welcome_message(
        sha256_id(&w0.payload.ciphertext),
        w0.payload.ciphertext.clone(),
        w0.recipient,
    );
    let w0_peeled = PeeledMessage {
        id: w0_msg.id.clone(),
        group_id: None,
        sender: Some(alice.self_id()),
        content: PeeledContent::Welcome {
            bytes: w0.payload.ciphertext,
            created_at: Some(Timestamp(APP_TIME)),
            key_package_event_id: None,
            key_package_ref: None,
            ratchet_tree_reference: None,
            pq_welcome: None,
        },
        origin: w0_msg.clone(),
    };
    bob.join_welcome_with_ratchet_tree(w0_msg, w0_peeled, None)
        .unwrap();

    // Remove Bob in Alice's OpenMLS group before re-adding him so OpenMLS creates
    // a fresh Add Commit whose Welcome triggers a rejoin offer on Bob's stale copy.
    {
        let crypto = new_crypto();
        let provider =
            EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
        let mls_gid = openmls::group::GroupId::from_slice(rgid.as_slice());
        let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
            .unwrap()
            .unwrap();
        let binding = storage
            .account_device_signer(&alice.self_id())
            .unwrap()
            .unwrap();
        let signer = SignatureKeyPair::read(
            storage.mls_storage(),
            &binding.mls_signature_public_key,
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let bob_index = mls_group
            .members()
            .find(|m| m.credential.serialized_content() == bob.self_id().as_slice())
            .map(|m| m.index)
            .expect("bob member index");
        mls_group
            .remove_members(&provider, &signer, &[bob_index])
            .unwrap();
        mls_group.merge_pending_commit(&provider).unwrap();
    }

    let bob_kp2 = bob.fresh_key_package().unwrap();
    let add_bob2 = commit_treeless_add_and_export_blob(
        &alice,
        &storage,
        &rgid,
        &[bob_kp2.bytes()],
        DEFAULT_CIPHERSUITE,
    );
    let (offer1_msg, offer1_peeled) = peeled_external_welcome(
        b"offer-1",
        Some(alice.self_id()),
        bob.self_id(),
        add_bob2.welcome_bytes.clone(),
        Timestamp(APP_TIME + 1),
        None,
        Some(add_bob2.reference.clone()),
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
    let (offer1b_msg, offer1b_peeled) = peeled_external_welcome(
        b"offer-1b",
        Some(alice.self_id()),
        bob.self_id(),
        add_bob2.welcome_bytes.clone(),
        Timestamp(APP_TIME + 1),
        None,
        Some(add_bob2.reference.clone()),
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
        Some(alice.self_id()),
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
    let add_bob3 = {
        let crypto = new_crypto();
        let provider =
            EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
        let mls_gid = openmls::group::GroupId::from_slice(rgid.as_slice());
        let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
            .unwrap()
            .unwrap();
        let binding = storage
            .account_device_signer(&alice.self_id())
            .unwrap()
            .unwrap();
        let signer = SignatureKeyPair::read(
            storage.mls_storage(),
            &binding.mls_signature_public_key,
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let bob_index = mls_group
            .members()
            .find(|m| m.credential.serialized_content() == bob.self_id().as_slice())
            .map(|m| m.index)
            .expect("bob member index");
        mls_group
            .remove_members(&provider, &signer, &[bob_index])
            .unwrap();
        mls_group.merge_pending_commit(&provider).unwrap();
        commit_treeless_add_and_export_blob(
            &alice,
            &storage,
            &rgid,
            &[bob_kp3.bytes()],
            DEFAULT_CIPHERSUITE,
        )
    };
    let (offer3_msg, offer3_peeled) = peeled_external_welcome(
        b"offer-3-seen",
        Some(alice.self_id()),
        bob.self_id(),
        add_bob3.welcome_bytes.clone(),
        Timestamp(APP_TIME + 3),
        None,
        Some(add_bob3.reference.clone()),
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
    let engine = EngineBuilder::new(storage.clone())
        .identity(pad32(seed))
        .account_identity_proof_signer(support::proof_signer(seed))
        .protocol_profile(ProtocolProfile::Current)
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .supported_ciphersuites([DEFAULT_CIPHERSUITE])
        .feature_registry(pr5_feature_registry())
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    (engine, storage)
}

fn reopen_client_with_clock(
    seed: &[u8],
    storage: SqliteAccountStorage,
    clock: FixedClock,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .identity(pad32(seed))
        .account_identity_proof_signer(support::proof_signer(seed))
        .protocol_profile(ProtocolProfile::Current)
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .supported_ciphersuites([DEFAULT_CIPHERSUITE])
        .feature_registry(pr5_feature_registry())
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap()
}

fn rebuild_kp_without_0xf2e1(
    client: &mut Engine<SqliteAccountStorage>,
    storage: &SqliteAccountStorage,
) -> cgka_traits::engine::KeyPackage {
    let mut kp = client.fresh_key_package().unwrap();
    let msg = MlsMessageIn::tls_deserialize_exact(&kp.bytes).unwrap();
    let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
        panic!("expected MLS KeyPackage");
    };
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let parsed = kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let signer_row = storage
        .account_device_signer(&client.self_id())
        .unwrap()
        .unwrap();
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &signer_row.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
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

fn legacy_kp_without_0xf2e1_or_components(
    seed: &[u8],
    include_account_devices: bool,
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    cgka_traits::engine::KeyPackage,
) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = if include_account_devices {
        build_client(seed).0
    } else {
        EngineBuilder::new(storage.clone())
            .identity(pad32(seed))
            .account_identity_proof_signer(support::proof_signer(seed))
            .protocol_profile(ProtocolProfile::Current)
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .supported_ciphersuites([DEFAULT_CIPHERSUITE])
            .supported_app_components([])
            .maintenance_sources(Arc::new(FixedClock::at(APP_TIME)), Arc::new(OsEntropy))
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap()
    };
    let kp = rebuild_kp_without_0xf2e1(&mut engine, &storage);
    (engine, storage, kp)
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
        .create_group(CreateGroupRequest {
            name: "r7-group".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let (bob_msg, bob_peeled) = peeled_external_welcome(
        b"bob-founding",
        Some(alice.self_id()),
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
    let ext_res = alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            cgka_traits::engine::SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![carol_kp],
                initial_admins: vec![],
            },
            OutboundRatchetTreeMode::ExternalReference,
            None,
        )
        .unwrap();
    let SendResult::GroupEvolution {
        msg: commit_msg,
        welcomes: carol_welcomes,
        pending: commit_pending,
    } = ext_res
    else {
        panic!("expected GroupEvolution");
    };
    assert_eq!(carol_welcomes.len(), 1);
    let staged_blob = alice
        .outbound_ratchet_tree_blob_for_commit(&gid, &commit_msg.id)
        .unwrap()
        .expect("staged blob persisted");
    assert_eq!(
        staged_blob.state,
        OutboundRatchetTreeBlobState::PendingUpload
    );
    let custody = alice
        .list_ratchet_tree_invite_custody(
            Some(&gid),
            Some(RatchetTreeInviteCustodyState::Unreleased),
        )
        .unwrap();
    assert_eq!(custody.len(), 1);

    let locator = RatchetTreeLocator::canonical_blossom_v1(
        "https://blossom.example",
        &staged_blob.blob_sha256,
    )
    .unwrap();
    alice
        .attach_staged_ratchet_tree_locators(
            &staged_blob.blob_sha256,
            std::slice::from_ref(&locator),
        )
        .unwrap();
    let uploaded_blob = alice
        .outbound_ratchet_tree_blob(&staged_blob.blob_sha256)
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
    let available_until = APP_TIME + alice.ratchet_tree_custody_policy().retention_secs;
    let reference = uploaded_blob.to_reference(available_until).unwrap();
    let sealed_carol = cgka_traits::engine::SealedWelcome {
        local_id: carol_unsealed.local_id.clone(),
        rewrap_material: None,
        message: raw_welcome_message(
            sha256_id(b"carol-sealed-ext"),
            carol_unsealed.payload.ciphertext.clone(),
            carol_unsealed.recipient.clone(),
        ),
    };
    alice
        .bind_sealed_ratchet_tree_welcomes(
            std::slice::from_ref(&sealed_carol),
            &[(pending_ref.blob_sha256, APP_TIME, available_until)],
            None,
        )
        .unwrap();
    let released_blob = alice
        .outbound_ratchet_tree_blob(&pending_ref.blob_sha256)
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
        Some(alice.self_id()),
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
    let dave_res = alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            cgka_traits::engine::SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![dave_kp],
                initial_admins: vec![],
            },
            OutboundRatchetTreeMode::Inline,
            None,
        )
        .unwrap();
    let SendResult::GroupEvolution {
        msg: _,
        welcomes: dave_welcomes,
        pending: dave_pending,
    } = dave_res
    else {
        panic!("expected inline GroupEvolution for Dave");
    };
    alice.confirm_published(dave_pending).unwrap();
    let (dave_msg, dave_peeled) = peeled_external_welcome(
        b"dave-inline-after-ext",
        Some(alice.self_id()),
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
        .create_group(CreateGroupRequest {
            name: "condemn-group".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();

    // Case A: publish_failed condemns staged blob immediately while preserving locator + secret key.
    let res = alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            cgka_traits::engine::SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![carol.fresh_key_package().unwrap()],
                initial_admins: vec![],
            },
            OutboundRatchetTreeMode::ExternalReference,
            None,
        )
        .unwrap();
    let SendResult::GroupEvolution { msg, pending, .. } = res else {
        panic!("expected GroupEvolution");
    };
    let blob_a = alice
        .outbound_ratchet_tree_blob_for_commit(&gid, &msg.id)
        .unwrap()
        .unwrap();
    let loc_a =
        RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob_a.blob_sha256)
            .unwrap();
    alice
        .attach_staged_ratchet_tree_locators(&blob_a.blob_sha256, &[loc_a])
        .unwrap();
    alice.publish_failed(pending).unwrap();
    let after_a = alice
        .outbound_ratchet_tree_blob(&blob_a.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(after_a.state, OutboundRatchetTreeBlobState::Condemned);
    assert!(after_a.ciphertext.is_empty());
    assert_eq!(after_a.locators.len(), 1);
    assert_eq!(after_a.upload_secret_key, blob_a.upload_secret_key);

    // Case B: Hydration after crash with staged pre-publish commit clears commit and condemns blob.
    let res_b = alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            cgka_traits::engine::SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![carol.fresh_key_package().unwrap()],
                initial_admins: vec![],
            },
            OutboundRatchetTreeMode::ExternalReference,
            None,
        )
        .unwrap();
    let SendResult::GroupEvolution { msg: msg_b, .. } = res_b else {
        panic!("expected GroupEvolution");
    };
    let blob_b = alice
        .outbound_ratchet_tree_blob_for_commit(&gid, &msg_b.id)
        .unwrap()
        .unwrap();
    let loc_b =
        RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob_b.blob_sha256)
            .unwrap();
    alice
        .attach_staged_ratchet_tree_locators(&blob_b.blob_sha256, &[loc_b])
        .unwrap();
    drop(alice);
    let mut alice = reopen_client_with_clock(b"pr5-condemn-alice", alice_storage, clock);
    alice.hydrate_all_stored_groups().unwrap();
    let after_b = alice
        .outbound_ratchet_tree_blob(&blob_b.blob_sha256)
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
    let prepared = alice
        .prepare_founding_create_reference(
            CreateGroupRequest {
                name: "ext-founding-refused".into(),
                description: String::new(),
                members: vec![bob.fresh_key_package().unwrap()],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            },
            DEFAULT_CIPHERSUITE,
            vec![],
            vec![],
        )
        .unwrap();
    let ext_gid = prepared.group_id().clone();
    let ext_sha = *prepared.blob_sha256();
    alice
        .attach_staged_ratchet_tree_locators(
            &ext_sha,
            &[
                RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &ext_sha)
                    .unwrap(),
            ],
        )
        .unwrap();
    let err = alice
        .commit_prepared_founding_create(prepared, Some(&AlwaysOversized), None)
        .unwrap_err();
    assert!(matches!(err, EngineError::EventTooLarge { .. }));
    assert!(alice.group_record(&ext_gid).is_err());
    let condemned_founding = alice.outbound_ratchet_tree_blob(&ext_sha).unwrap().unwrap();
    assert_eq!(
        condemned_founding.state,
        OutboundRatchetTreeBlobState::Condemned
    );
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
        .create_group(CreateGroupRequest {
            name: "r12-group".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();

    // Invite Carol + Dave with ExternalReference and release at APP_TIME (deadline = APP_TIME + 60).
    let ext_res = alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            cgka_traits::engine::SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![
                    carol.fresh_key_package().unwrap(),
                    dave.fresh_key_package().unwrap(),
                ],
                initial_admins: vec![],
            },
            OutboundRatchetTreeMode::ExternalReference,
            None,
        )
        .unwrap();
    let SendResult::GroupEvolution {
        msg: add_msg,
        pending,
        ..
    } = ext_res
    else {
        panic!("expected GroupEvolution");
    };
    let blob = alice
        .outbound_ratchet_tree_blob_for_commit(&gid, &add_msg.id)
        .unwrap()
        .unwrap();
    alice
        .attach_staged_ratchet_tree_locators(
            &blob.blob_sha256,
            &[RatchetTreeLocator::canonical_blossom_v1(
                "https://blossom.example",
                &blob.blob_sha256,
            )
            .unwrap()],
        )
        .unwrap();
    alice.confirm_published(pending).unwrap();

    let (owed, _) = alice.unsealed_owed_welcomes_with_refs().unwrap();
    let owed: Vec<_> = owed
        .into_iter()
        .filter(|(_, pending_ref)| pending_ref.is_some())
        .collect();
    assert_eq!(owed.len(), 2);
    let available_until = APP_TIME + 60;
    let reference = alice
        .outbound_ratchet_tree_blob(&blob.blob_sha256)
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
            carol_welcome = Some((w.clone(), tid.clone()));
        } else {
            dave_welcome_id = Some(tid.clone());
        }
        sealed.push(cgka_traits::engine::SealedWelcome {
            local_id: w.local_id.clone(),
            rewrap_material: None,
            message: raw_welcome_message(tid, w.payload.ciphertext.clone(), w.recipient.clone()),
        });
    }
    alice
        .bind_sealed_ratchet_tree_welcomes(
            &sealed,
            &[(blob.blob_sha256, APP_TIME, available_until)],
            None,
        )
        .unwrap();
    let dave_welcome_id = dave_welcome_id.unwrap();

    // Carol joins and sends an authenticated application message BEFORE deadline -> custody Joined, blob stays Released!
    let (cw, _) = carol_welcome.unwrap();
    let (cm, cp) = peeled_external_welcome(
        b"carol-r12",
        Some(alice.self_id()),
        carol.self_id(),
        cw.payload.ciphertext,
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
        .send(cgka_traits::engine::SendIntent::AppMessage {
            group_id: gid.clone(),
            payload: carol_payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    else {
        panic!("expected AppMessage");
    };
    clock.0.store(APP_TIME + 20, Ordering::SeqCst);
    alice.ingest(carol_app).unwrap();

    let carol_custody = alice
        .list_ratchet_tree_invite_custody(Some(&gid), Some(RatchetTreeInviteCustodyState::Joined))
        .unwrap();
    assert_eq!(carol_custody.len(), 1);
    assert_eq!(
        carol_custody[0].invitee_identity,
        carol.self_id().as_slice()
    );
    // R8: NEVER delete released blob early on completion evidence!
    assert_eq!(
        alice
            .outbound_ratchet_tree_blob(&blob.blob_sha256)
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
    let pre_summary = alice.reconcile_ratchet_tree_custody(APP_TIME + 30).unwrap();
    assert_eq!(pre_summary.blobs_condemned, 0);
    assert_eq!(pre_summary.invites_expired, 0);

    // Past available_until: delivery is PastDeadline, blob condemns, Dave becomes Expired (Carol stays Joined!).
    clock.0.store(APP_TIME + 61, Ordering::SeqCst);
    assert_eq!(
        alice
            .outbound_welcome_status(&dave_welcome_id, Timestamp(APP_TIME + 61))
            .unwrap(),
        cgka_engine::engine::OutboundWelcomeStatus::PastDeadline
    );
    let post_summary = alice.reconcile_ratchet_tree_custody(APP_TIME + 61).unwrap();
    assert_eq!(post_summary.blobs_condemned, 1);
    assert_eq!(post_summary.invites_expired, 1);
    assert_eq!(
        alice
            .outbound_ratchet_tree_blob(&blob.blob_sha256)
            .unwrap()
            .unwrap()
            .state,
        OutboundRatchetTreeBlobState::Condemned
    );
    let expired = alice
        .list_expired_ratchet_tree_invitations(Some(&gid))
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].invitee_identity, dave.self_id().as_slice());

    // Now Alice removes silent Dave and invites Eve into the same tree (possibly reusing Dave's vacated slot):
    // Dave's custody becomes RemovedOrReplaced (NEVER falsely Joined!).
    let SendResult::GroupEvolution {
        pending: rm_pending,
        ..
    } = alice
        .send(cgka_traits::engine::SendIntent::RemoveMembers {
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
        .send(cgka_traits::engine::SendIntent::Invite {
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
        .list_ratchet_tree_invite_custody(
            Some(&gid),
            Some(RatchetTreeInviteCustodyState::RemovedOrReplaced),
        )
        .unwrap();
    assert_eq!(dave_custody.len(), 1);
    assert_eq!(dave_custody[0].invitee_identity, dave.self_id().as_slice());

    assert!(
        matches!(
            alice.dismiss_expired_ratchet_tree_invitation(&dave_custody[0].custody_id),
            Err(EngineError::Storage(cgka_traits::StorageError::NotFound))
        ),
        "RemovedOrReplaced custody row must not be dismissible as an expired invitation"
    );
}

#[test]
fn pr5_decision9_legacy_invitee_lacking_0x800d_refused_with_missing_required_capabilities() {
    let clock = FixedClock::at(APP_TIME);
    let (alice, _alice_storage) = build_client_with_clock(b"pr5-dec9-alice", clock.clone());
    let (mut bob, _) = build_client_with_clock(b"pr5-dec9-bob", clock);
    let bob_kp = bob.fresh_key_package().unwrap();
    let (_carol, _carol_storage, carol_legacy_kp) =
        legacy_kp_without_0xf2e1_or_components(b"pr5-dec9-carol", false);

    let req = CreateGroupRequest {
        name: "dec9-group".into(),
        description: String::new(),
        members: vec![bob_kp.clone(), carol_legacy_kp.clone()],
        required_features: vec![],
        app_components: vec![],
        initial_admins: vec![],
    };
    let err = alice
        .validate_legacy_invitees_for_founded_group(
            &req,
            DEFAULT_CIPHERSUITE,
            &[],
            &[bob_kp],
            &[carol_legacy_kp],
        )
        .unwrap_err();
    assert!(
        matches!(err, EngineError::MissingRequiredCapabilities { .. }),
        "expected MissingRequiredCapabilities when legacy invitee lacks 0x800d required by founded group, got {err:?}"
    );
}

#[test]
fn bind_sealed_welcomes_rejects_external_row_without_blob_release() {
    let clock = FixedClock::at(APP_TIME);
    let (mut alice, _) = build_client_with_clock(b"bind-no-rel-alice", clock.clone());
    let (mut bob, _) = build_client_with_clock(b"bind-no-rel-bob", clock);

    let prepared = alice
        .prepare_founding_create_reference(
            CreateGroupRequest {
                name: "ext-bind-guard".into(),
                description: String::new(),
                members: vec![bob.fresh_key_package().unwrap()],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            },
            DEFAULT_CIPHERSUITE,
            vec![],
            vec![],
        )
        .unwrap();
    let group_id = prepared.group_id().clone();
    let blob_sha256 = *prepared.blob_sha256();
    alice
        .attach_staged_ratchet_tree_locators(
            &blob_sha256,
            &[
                RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob_sha256)
                    .unwrap(),
            ],
        )
        .unwrap();
    let (committed_gid, SendResult::FoundingGroupCreated { welcomes }) = alice
        .commit_prepared_founding_create(prepared, None, None)
        .unwrap()
    else {
        panic!("expected FoundingGroupCreated");
    };
    assert_eq!(committed_gid, group_id);
    assert_eq!(welcomes.len(), 1);
    let w = &welcomes[0];
    let fake_sealed = cgka_traits::engine::SealedWelcome {
        local_id: w.local_id.clone(),
        rewrap_material: None,
        message: raw_welcome_message(
            sha256_id(w.local_id.as_slice()),
            w.payload.ciphertext.clone(),
            w.recipient.clone(),
        ),
    };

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
            name: "r7-stored-legacy-add".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![alice.self_id(), bob.self_id()],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let (bob_msg, bob_peeled) = peeled_external_welcome(
        b"bob-join-r7-prop",
        Some(alice.self_id()),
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
    let dave_msg_in = MlsMessageIn::tls_deserialize_exact(dave_legacy_kp.bytes.as_slice()).unwrap();
    let MlsMessageBodyIn::KeyPackage(dave_kp_in) = dave_msg_in.extract() else {
        panic!("expected MLS KeyPackage");
    };
    let crypto = new_crypto();
    let bob_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, bob_storage.mls_storage());
    let dave_validated = dave_kp_in
        .validate(bob_provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let mls_gid = openmls::group::GroupId::from_slice(gid.as_slice());
    let mut bob_mls = MlsGroup::load(bob_provider.storage(), &mls_gid)
        .unwrap()
        .expect("bob OpenMLS group");
    let bob_binding = bob_storage
        .account_device_signer(&bob.self_id())
        .unwrap()
        .unwrap();
    let bob_sig = SignatureKeyPair::read(
        bob_storage.mls_storage(),
        &bob_binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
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
    let mut alice = EngineBuilder::new(alice_storage.clone())
        .identity(pad32(b"pr5-r7-prop-alice"))
        .account_identity_proof_signer(support::proof_signer(b"pr5-r7-prop-alice"))
        .protocol_profile(ProtocolProfile::Current)
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .supported_ciphersuites([DEFAULT_CIPHERSUITE])
        .maintenance_sources(Arc::new(clock.clone()), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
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
    let admin_ext_res = alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            cgka_traits::engine::SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![carol_kp.clone()],
                initial_admins: vec![carol.self_id()],
            },
            OutboundRatchetTreeMode::ExternalReference,
            None,
        )
        .unwrap();
    let SendResult::GroupEvolution {
        welcomes: admin_welcomes,
        pending: admin_pending,
        ..
    } = admin_ext_res
    else {
        panic!("expected GroupEvolution");
    };
    assert_eq!(admin_welcomes.len(), 1);
    assert_eq!(admin_welcomes[0].recipient, carol.self_id());
    assert_eq!(pending_counts(), (1, Some(1)));
    alice.publish_failed(admin_pending).unwrap();
    assert_eq!(pending_counts(), (1, None));

    // Subcase (b): add-only external-reference invite also excludes & preserves stored legacy Add,
    // confirms cleanly without Dave, and lets Carol join via the external ratchet tree.
    let add_ext_res = alice
        .send_host_change_with_ratchet_tree_mode_and_audit_context(
            cgka_traits::engine::SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![carol_kp],
                initial_admins: vec![],
            },
            OutboundRatchetTreeMode::ExternalReference,
            None,
        )
        .unwrap();
    let SendResult::GroupEvolution {
        msg: commit_msg,
        welcomes: add_welcomes,
        pending: add_pending,
    } = add_ext_res
    else {
        panic!("expected GroupEvolution");
    };
    assert_eq!(add_welcomes.len(), 1);
    assert_eq!(add_welcomes[0].recipient, carol.self_id());
    assert_eq!(pending_counts(), (1, Some(1)));

    let blob = alice
        .outbound_ratchet_tree_blob_for_commit(&gid, &commit_msg.id)
        .unwrap()
        .expect("staged external blob");
    let locator =
        RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob.blob_sha256)
            .unwrap();
    alice
        .attach_staged_ratchet_tree_locators(&blob.blob_sha256, &[locator])
        .unwrap();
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
    let available_until = APP_TIME + alice.ratchet_tree_custody_policy().retention_secs;
    let uploaded_blob = alice
        .outbound_ratchet_tree_blob(&pending_ref.blob_sha256)
        .unwrap()
        .unwrap();
    let reference = uploaded_blob.to_reference(available_until).unwrap();
    let sealed_carol = cgka_traits::engine::SealedWelcome {
        local_id: carol_unsealed.local_id.clone(),
        rewrap_material: None,
        message: raw_welcome_message(
            sha256_id(b"carol-ext-no-pending-prop"),
            carol_unsealed.payload.ciphertext.clone(),
            carol_unsealed.recipient.clone(),
        ),
    };
    alice
        .bind_sealed_ratchet_tree_welcomes(
            &[sealed_carol],
            &[(pending_ref.blob_sha256, APP_TIME, available_until)],
            None,
        )
        .unwrap();
    let (carol_msg, carol_peeled) = peeled_external_welcome(
        b"carol-ext-join-no-prop",
        Some(alice.self_id()),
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

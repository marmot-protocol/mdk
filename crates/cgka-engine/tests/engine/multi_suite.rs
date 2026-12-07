//! Integration tests for `#3974` Phase A2: multi-suite `cgka-engine` and the
//! non-default `pq-ciphersuites-experimental` Cargo feature.

#![expect(
    clippy::disallowed_methods,
    reason = "tests read the stored group record and OpenMLS state the engine persisted"
)]

use std::sync::{Arc, Mutex};

use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::{Ciphersuite, DEFAULT_CIPHERSUITE, EngineBuilder};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::AccountDeviceSignerStorage as _;
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::MessageId;
use openmls_traits::types::SignatureScheme;
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;

use crate::support;

const PQ_SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
const UNSUPPORTED_CLASSICAL_SUITE: Ciphersuite =
    Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448;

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

fn sha256_id(bytes: &[u8]) -> MessageId {
    MessageId::new(Sha256::digest(bytes).to_vec())
}

struct RecordingProofSigner {
    inner: Arc<dyn AccountIdentityProofSigner>,
    requested_suites: Arc<Mutex<Vec<u16>>>,
}

impl RecordingProofSigner {
    fn new(seed: &[u8]) -> (Arc<Self>, Arc<Mutex<Vec<u16>>>) {
        let requested = Arc::new(Mutex::new(Vec::new()));
        let signer = Arc::new(Self {
            inner: support::proof_signer(seed),
            requested_suites: Arc::clone(&requested),
        });
        (signer, requested)
    }
}

impl AccountIdentityProofSigner for RecordingProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        self.requested_suites
            .lock()
            .expect("recording mutex")
            .push(request.ciphersuite);
        self.inner.sign_account_identity_proof(request)
    }
}

struct MockPeeler;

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
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: sha256_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("multi-suite-mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
            },
        })
    }
}

#[test]
fn default_engine_stays_strictly_lazy_on_0x0001() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let (proof_signer, requested_suites) = RecordingProofSigner::new(b"lazy-default-suite");
    let engine = EngineBuilder::new(storage.clone())
        .identity(valid_identity(b"lazy-default-suite"))
        .account_identity_proof_signer(proof_signer)
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();

    assert_eq!(engine.ciphersuite(), DEFAULT_CIPHERSUITE);
    assert_eq!(engine.supported_ciphersuites(), &[DEFAULT_CIPHERSUITE]);
    assert_eq!(
        *requested_suites.lock().unwrap(),
        vec![u16::from(DEFAULT_CIPHERSUITE)],
        "default Engine must request kind-450 proof ONLY for 0x0001"
    );

    let binding = storage
        .account_device_signer(&cgka_traits::CgkaEngine::self_id(&engine))
        .unwrap()
        .expect("signer binding persisted");
    assert!(binding.signature_public_keys.is_empty());
    assert!(
        binding
            .signature_public_key(SignatureScheme::ED25519 as u16)
            .is_some()
    );
    assert!(
        binding
            .signature_public_key(PQ_SUITE.signature_algorithm() as u16)
            .is_none(),
        "default Engine must not generate ML-DSA signing keys"
    );
    assert!(binding.account_identity_proofs.is_empty());
    assert!(
        binding
            .account_identity_proof(u16::from(DEFAULT_CIPHERSUITE))
            .is_some()
    );
    assert!(
        binding
            .account_identity_proof(u16::from(PQ_SUITE))
            .is_none(),
        "default Engine must not persist PQ kind-450 proofs"
    );

    #[cfg(not(feature = "pq-ciphersuites-experimental"))]
    {
        let rejected = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
            .identity(valid_identity(b"pq-feature-gated"))
            .account_identity_proof_signer(support::proof_signer(b"pq-feature-gated"))
            .peeler(Box::new(MockPeeler))
            .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
            .build();
        assert!(matches!(
            rejected,
            Err(EngineError::UnsupportedCiphersuite { got, required })
                if got == u16::from(PQ_SUITE) && required == u16::from(DEFAULT_CIPHERSUITE)
        ));
    }
}

#[test]
fn builder_deduplicates_supported_ciphersuites_preserving_order() {
    let engine = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(valid_identity(b"dedup-suites"))
        .account_identity_proof_signer(support::proof_signer(b"dedup-suites"))
        .peeler(Box::new(MockPeeler))
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .supported_ciphersuites([DEFAULT_CIPHERSUITE, DEFAULT_CIPHERSUITE])
        .build()
        .unwrap();

    assert_eq!(engine.ciphersuite(), DEFAULT_CIPHERSUITE);
    assert_eq!(engine.supported_ciphersuites(), &[DEFAULT_CIPHERSUITE]);

    // Primary suite is inserted when omitted from `supported_ciphersuites`.
    let primary_inserted = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(valid_identity(b"primary-inserted"))
        .account_identity_proof_signer(support::proof_signer(b"primary-inserted"))
        .peeler(Box::new(MockPeeler))
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .supported_ciphersuites([])
        .build()
        .unwrap();
    assert_eq!(
        primary_inserted.supported_ciphersuites(),
        &[DEFAULT_CIPHERSUITE]
    );

    // Off-spec classical suites (e.g. 0x0003, 0x0004) are rejected even alongside 0x0001.
    let non_mandatory = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
    let err = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(valid_identity(b"reject-0x0003"))
        .account_identity_proof_signer(support::proof_signer(b"reject-0x0003"))
        .peeler(Box::new(MockPeeler))
        .supported_ciphersuites([DEFAULT_CIPHERSUITE, non_mandatory])
        .build();
    assert!(matches!(
        err,
        Err(EngineError::UnsupportedCiphersuite { got, .. })
            if got == u16::from(non_mandatory)
    ));

    let err = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(valid_identity(b"reject-ed448"))
        .account_identity_proof_signer(support::proof_signer(b"reject-ed448"))
        .peeler(Box::new(MockPeeler))
        .supported_ciphersuites([DEFAULT_CIPHERSUITE, UNSUPPORTED_CLASSICAL_SUITE])
        .build();
    assert!(matches!(
        err,
        Err(EngineError::UnsupportedCiphersuite { got, .. })
            if got == u16::from(UNSUPPORTED_CLASSICAL_SUITE)
    ));
}

#[test]
fn multi_suite_hooks_list_lifecycles_retire_with_known_ref_and_read_leaf_ciphersuites() {
    use cgka_engine::device_tag::{DeviceTagClaim, device_tag_claim};
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, AppComponentData, DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1,
        DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1, DeviceSlotId,
        default_group_components, encode_device_roster_update_v1, encode_device_roster_v1,
    };
    use cgka_traits::engine::{
        CgkaEngine as _, CreateGroupRequest, KeyPackage, SendIntent, SendResult,
    };
    use cgka_traits::ingest::IngestOutcome;
    use cgka_traits::maintenance::{
        KeyPackageLifecycleState, MaintenancePhase, SystemWallClock, WallClock as _,
    };
    use cgka_traits::storage::{
        DeviceGroupWelcomeExpectation, MaintenanceStorage as _, StorageProvider as _,
    };

    use crate::support::raw_inbox::{join_raw, seal_and_bind};

    let dir = tempfile::tempdir().unwrap();
    let db_key = storage_sqlite::SqlCipherKey::raw([0x4d; 32]);
    let supported_app_components: Vec<u16> = default_group_components()
        .into_iter()
        .chain([ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID])
        .collect();
    let open_engine = |name: &str| {
        let storage = SqliteAccountStorage::open_encrypted(
            dir.path().join(format!("{name}.sqlite")),
            &db_key,
        )
        .unwrap();
        let engine = EngineBuilder::new(storage.clone())
            .identity(valid_identity(b"shared-default-hooks"))
            .account_identity_proof_signer(support::proof_signer(b"shared-default-hooks"))
            .supported_app_components(supported_app_components.clone())
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap();
        (engine, storage)
    };

    let (mut primary, primary_storage) = open_engine("primary");
    assert_eq!(
        primary.supported_ciphersuite_ids(),
        vec![DEFAULT_CIPHERSUITE_ID]
    );
    assert_eq!(
        primary.own_signature_keys().unwrap(),
        vec![primary.own_signature_key()]
    );
    assert!(
        primary_storage
            .list_key_package_lifecycles()
            .unwrap()
            .is_empty()
    );

    let primary_slot: DeviceSlotId = [0x11; 32];
    let mut primary_lifecycle = KeyPackageLifecycleState::slot_only(hex::encode(primary_slot));
    let _ = primary
        .stage_key_package_replacement_for_ciphersuite_id(
            &mut primary_lifecycle,
            SystemWallClock.now(),
            3600,
            Vec::new(),
            DEFAULT_CIPHERSUITE_ID,
        )
        .unwrap();
    primary_lifecycle.phase = MaintenancePhase::Complete;
    primary
        .promote_key_package_lifecycle_for_ciphersuite_id(
            &[],
            &primary_lifecycle,
            DEFAULT_CIPHERSUITE_ID,
        )
        .unwrap();

    // A persisted disabled PQ lifecycle (`0x0020`) stays inspectable and its
    // known-ref material can be retired even when 0x0020 is not enabled.
    let mut disabled_pq = KeyPackageLifecycleState::slot_only("aa".repeat(32));
    disabled_pq.slot_withdrawn_at = Some(Timestamp(1234));
    let dummy_pq = KeyPackage::new(b"opaque-disabled-pq-bytes".to_vec());
    primary
        .retire_key_package_lifecycle_material(
            &[(Some(vec![0x48; 48]), dummy_pq)],
            &disabled_pq,
            u16::from(PQ_SUITE),
        )
        .unwrap();
    let listed = primary_storage.list_key_package_lifecycles().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].0, DEFAULT_CIPHERSUITE_ID);
    assert_eq!(listed[1].0, u16::from(PQ_SUITE));
    assert_eq!(listed[1].1.slot_withdrawn_at, Some(Timestamp(1234)));

    // Verify `sibling_leaf_advertised_ciphersuites` for both an unclaimed leaf
    // carrying `tag_signature_key` and after the sibling's tagged SelfUpdate.
    let (mut sibling, sibling_storage) = open_engine("sibling");
    let sibling_slot: DeviceSlotId = [0x22; 32];
    let mut sibling_lifecycle = KeyPackageLifecycleState::slot_only(hex::encode(sibling_slot));
    let _ = sibling
        .stage_key_package_replacement_for_ciphersuite_id(
            &mut sibling_lifecycle,
            SystemWallClock.now(),
            3600,
            Vec::new(),
            DEFAULT_CIPHERSUITE_ID,
        )
        .unwrap();
    sibling_lifecycle.phase = MaintenancePhase::Complete;
    sibling
        .promote_key_package_lifecycle_for_ciphersuite_id(
            &[],
            &sibling_lifecycle,
            DEFAULT_CIPHERSUITE_ID,
        )
        .unwrap();
    let mut devices = std::collections::BTreeMap::new();
    devices.insert(
        primary_slot,
        DeviceEntryV1 {
            label: "Primary".into(),
            tag_signature_key: Some(primary.own_signature_key()),
            ..DeviceEntryV1::default()
        },
    );
    let mut roster = DeviceRosterV1 {
        leaf_tag_key: [0x51; 32].into(),
        devices,
        ..DeviceRosterV1::default()
    };
    let (gid, _) = primary
        .create_group_with_ciphersuite(
            CreateGroupRequest {
                name: "Device Group".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: DEVICE_ROSTER_COMPONENT_ID,
                    data: encode_device_roster_v1(&roster).unwrap(),
                }],
                initial_admins: vec![],
            },
            DEFAULT_CIPHERSUITE,
        )
        .unwrap();
    primary.set_device_tag_group(Some(gid.clone())).unwrap();

    let sibling_kp = sibling.fresh_key_package().unwrap();
    let sibling_kp_ref = hex::decode(
        cgka_engine::key_package_metadata(&sibling_kp)
            .unwrap()
            .key_package_ref_hex,
    )
    .unwrap();
    sibling
        .expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
            group_id: gid.clone(),
            sender_signature_key: primary.own_signature_key(),
            key_package_ref: sibling_kp_ref.clone(),
            expires_at: u64::MAX,
        })
        .unwrap();
    let sibling_entry = DeviceEntryV1 {
        label: "Sibling".into(),
        announced_key_package: Some(sibling_kp_ref),
        tag_signature_key: Some(sibling.own_signature_key()),
        ..DeviceEntryV1::default()
    };
    roster.devices.insert(sibling_slot, sibling_entry.clone());
    let update = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
            sibling_slot,
            sibling_entry,
        )])
        .unwrap(),
    )
    .unwrap();
    let SendResult::GroupEvolution {
        welcomes, pending, ..
    } = primary
        .send(SendIntent::LinkDevice {
            group_id: gid.clone(),
            key_package: sibling_kp,
            roster_update: update,
            deliver_until: Timestamp(u64::MAX),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    primary.confirm_published(pending).unwrap();
    let welcomes = seal_and_bind(&mut primary, &welcomes);
    join_raw(&mut sibling, welcomes[0].clone()).unwrap();
    sibling.set_device_tag_group(Some(gid.clone())).unwrap();

    assert_eq!(
        primary
            .sibling_leaf_advertised_ciphersuites(&gid, &roster, &sibling_slot)
            .unwrap(),
        vec![DEFAULT_CIPHERSUITE_ID],
        "unclaimed leaf matching tag_signature_key must still report advertised ciphersuites"
    );

    let SendResult::GroupEvolution { msg, pending, .. } = sibling
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected SelfUpdate");
    };
    sibling.confirm_published(pending).unwrap();
    assert_eq!(
        device_tag_claim(
            openmls::group::MlsGroup::load(
                sibling_storage.mls_storage(),
                &openmls::group::GroupId::from_slice(gid.as_slice()),
            )
            .unwrap()
            .unwrap()
            .own_leaf_node()
            .unwrap(),
            &roster,
        ),
        DeviceTagClaim::Device(sibling_slot)
    );
    assert!(matches!(
        primary.ingest(msg).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    primary
        .converge_stored_openmls_messages_at(&gid, u64::MAX)
        .unwrap();
    assert_eq!(
        primary
            .sibling_leaf_advertised_ciphersuites(&gid, &roster, &sibling_slot)
            .unwrap(),
        vec![DEFAULT_CIPHERSUITE_ID]
    );
}

#[cfg(feature = "pq-ciphersuites-experimental")]
mod pq {
    use super::*;
    use std::path::Path;

    use cgka_engine::Engine;
    use cgka_engine::canonicalization::ConvergenceStatus;
    use cgka_engine::device_tag::{
        DeviceTagClaim, device_tag_claim, device_tag_claim_for_ciphersuite,
    };
    use cgka_engine::private_key_packages::{
        validate_received_private_key_package,
        validate_received_private_key_package_for_ciphersuite,
    };
    use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID, AppComponentData,
        DEVICE_ROSTER_COMPONENT_ID, DEVICE_TAG_COMPONENT_ID, DeviceEntryV1,
        DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1, DeviceSlotId,
        NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, decode_components_list,
        default_group_components, encode_device_roster_update_v1, encode_device_roster_v1,
        encode_nostr_routing_v1,
    };
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    use cgka_traits::engine::{
        CgkaEngine as _, CreateGroupRequest, GroupEvent, GroupHydrationQuarantineReason,
        KeyPackage, SendIntent, SendResult, SiblingKeyPackage,
    };
    use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory};
    use cgka_traits::maintenance::{
        KeyPackageLifecycleState, MaintenancePhase, SystemWallClock, WallClock,
    };
    use cgka_traits::storage::{DeviceGroupWelcomeExpectation, RosterTagKey, StorageProvider as _};
    use cgka_traits::types::GroupId;
    use openmls::group::MlsGroup;
    use openmls::prelude::{
        KeyPackage as MlsKeyPackage, KeyPackageBundle, MlsMessageBodyIn, MlsMessageIn,
        ProtocolVersion, RatchetTreeIn, VerifiableCiphersuite, hash_ref::KeyPackageRef,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_traits::OpenMlsProvider as _;
    use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
    use storage_sqlite::SqlCipherKey;
    use tls_codec::{Deserialize as _, Serialize as _};

    use crate::support::raw_inbox::{
        ingest_raw, join_raw, raw_unseal, raw_welcome_message, seal_and_bind,
    };

    fn db_key() -> SqlCipherKey {
        SqlCipherKey::raw([0x5a; 32])
    }

    fn open_multi_suite_on_path_with_components(
        path: &Path,
        seed: &[u8],
        suites: &[Ciphersuite],
        extra_app_components: &[u16],
    ) -> (
        Engine<SqliteAccountStorage>,
        SqliteAccountStorage,
        Arc<Mutex<Vec<u16>>>,
    ) {
        let storage = SqliteAccountStorage::open_encrypted(path, &db_key()).unwrap();
        let (proof_signer, requested) = RecordingProofSigner::new(seed);
        let supported_app_components: Vec<u16> = default_group_components()
            .into_iter()
            .chain(extra_app_components.iter().copied())
            .collect();
        let engine = EngineBuilder::new(storage.clone())
            .identity(valid_identity(seed))
            .account_identity_proof_signer(proof_signer)
            .supported_app_components(supported_app_components)
            .peeler(Box::new(MockPeeler))
            .supported_ciphersuites(suites.iter().copied())
            .build()
            .unwrap();
        (engine, storage, requested)
    }

    fn open_multi_suite_on_path(
        path: &Path,
        seed: &[u8],
        suites: &[Ciphersuite],
    ) -> (
        Engine<SqliteAccountStorage>,
        SqliteAccountStorage,
        Arc<Mutex<Vec<u16>>>,
    ) {
        open_multi_suite_on_path_with_components(path, seed, suites, &[])
    }

    fn deliver_and_settle_commit(
        peer: &mut Engine<SqliteAccountStorage>,
        gid: &GroupId,
        commit_msg: TransportMessage,
    ) {
        let outcome = peer.ingest(commit_msg).unwrap();
        assert!(
            matches!(outcome, IngestOutcome::Buffered { .. }),
            "expected Buffered commit on ingest, got {outcome:?}"
        );
        let convergence = peer
            .converge_stored_openmls_messages_at(gid, u64::MAX)
            .expect("buffered commit converges");
        assert_eq!(convergence.convergence_status, ConvergenceStatus::Settled);
    }

    fn chat_payload(sender_id: &cgka_traits::MemberId, body: &str, ts: u64) -> Vec<u8> {
        MarmotAppEvent::new(
            hex::encode(sender_id.as_slice()),
            ts,
            MARMOT_APP_EVENT_KIND_CHAT,
            vec![],
            body,
        )
        .encode()
        .unwrap()
    }

    fn received_texts(engine: &mut Engine<SqliteAccountStorage>, gid: &GroupId) -> Vec<String> {
        engine
            .drain_events()
            .into_iter()
            .filter_map(|ev| match ev {
                GroupEvent::MessageReceived {
                    group_id, payload, ..
                } if group_id == *gid => {
                    let app = MarmotAppEvent::decode(&payload).unwrap();
                    Some(app.content)
                }
                _ => None,
            })
            .collect()
    }

    fn parse_mls_key_package(kp: &KeyPackage) -> MlsKeyPackage {
        let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes()).unwrap();
        let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
            panic!("expected MLS KeyPackage");
        };
        kp_in
            .validate(&new_crypto(), ProtocolVersion::Mls10)
            .unwrap()
    }

    fn key_package_ref_of(kp: &KeyPackage) -> KeyPackageRef {
        let parsed = parse_mls_key_package(kp);
        parsed.hash_ref(&new_crypto()).unwrap()
    }

    fn load_mls_group(storage: &SqliteAccountStorage, gid: &GroupId) -> MlsGroup {
        let mls_gid = openmls::group::GroupId::from_slice(gid.as_slice());
        MlsGroup::load(storage.mls_storage(), &mls_gid)
            .unwrap()
            .expect("OpenMLS group exists")
    }

    fn exchange_message_and_self_update(
        sender: &mut Engine<SqliteAccountStorage>,
        receiver: &mut Engine<SqliteAccountStorage>,
        other_peers: &mut [&mut Engine<SqliteAccountStorage>],
        gid: &GroupId,
        body: &str,
        ts: u64,
    ) {
        let msg = match sender
            .send(SendIntent::AppMessage {
                group_id: gid.clone(),
                payload: chat_payload(&sender.self_id(), body, ts),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        {
            SendResult::ApplicationMessage { msg, .. } => msg,
            other => panic!("expected ApplicationMessage, got {other:?}"),
        };
        assert_eq!(
            receiver.ingest(msg.clone()).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(received_texts(receiver, gid), vec![body.to_string()]);
        for peer in other_peers.iter_mut() {
            assert_eq!(peer.ingest(msg.clone()).unwrap(), IngestOutcome::Processed);
            let _ = received_texts(peer, gid);
        }

        let (update_msg, pending) = match sender
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        {
            SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
            other => panic!("expected GroupEvolution on SelfUpdate, got {other:?}"),
        };
        sender.confirm_published(pending).unwrap();
        deliver_and_settle_commit(receiver, gid, update_msg.clone());
        for peer in other_peers.iter_mut() {
            deliver_and_settle_commit(peer, gid, update_msg.clone());
        }
    }

    /// Stage an Add Commit on `inviter`'s live OpenMLS group with
    /// `use_ratchet_tree_extension(false)` and merge it locally, returning the
    /// serialized Commit transport message, the tree-less Welcome bytes, and the
    /// exported TLS-encoded `ratchet_tree`.
    fn commit_treeless_add(
        inviter: &Engine<SqliteAccountStorage>,
        inviter_storage: &SqliteAccountStorage,
        gid: &GroupId,
        invitee_kp: &KeyPackage,
    ) -> (TransportMessage, Vec<u8>, Vec<u8>) {
        let crypto = new_crypto();
        let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            inviter_storage.mls_storage(),
        );
        let mut mls_group = load_mls_group(inviter_storage, gid);
        let group_suite = mls_group.ciphersuite();
        let binding = inviter_storage
            .account_device_signer(&inviter.self_id())
            .unwrap()
            .expect("inviter device signer binding");
        let scheme = group_suite.signature_algorithm();
        let pubkey = binding
            .signature_public_key(scheme as u16)
            .expect("scheme public key present");
        let signer_kp = SignatureKeyPair::read(inviter_storage.mls_storage(), pubkey, scheme)
            .expect("signer key pair");
        let signer = signer_kp.signer(provider.crypto());
        let parsed_kp = parse_mls_key_package(invitee_kp);

        let bundle = mls_group
            .commit_builder()
            .propose_adds(vec![parsed_kp])
            .force_self_update(true)
            .load_psks(provider.storage())
            .unwrap()
            .use_ratchet_tree_extension(false)
            .build(provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        if let Some(gi) = bundle.group_info() {
            assert!(
                gi.extensions().ratchet_tree().is_none(),
                "fixture Welcome must omit inline ratchet_tree"
            );
        }
        let welcome_bytes = bundle
            .to_welcome_msg()
            .expect("Add must produce Welcome")
            .tls_serialize_detached()
            .unwrap();
        let commit_bytes = bundle.into_commit().tls_serialize_detached().unwrap();
        mls_group.merge_pending_commit(&provider).unwrap();
        let ratchet_tree_bytes = mls_group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();
        assert!(RatchetTreeIn::tls_deserialize_exact(&ratchet_tree_bytes).is_ok());

        let route = inviter
            .group_context(gid)
            .unwrap()
            .transport_group_id()
            .unwrap()
            .to_vec();
        let commit_msg = TransportMessage {
            id: sha256_id(&commit_bytes),
            payload: commit_bytes,
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("treeless-add".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: route,
            },
        };
        (commit_msg, welcome_bytes, ratchet_tree_bytes)
    }

    #[test]
    fn multi_suite_account_operates_classical_and_pq_groups_concurrently_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.sqlite");
        let bob_db = dir.path().join("bob.sqlite");
        let carol_db = dir.path().join("carol.sqlite");
        let suites = [DEFAULT_CIPHERSUITE, PQ_SUITE];

        let (mut alice, alice_storage, alice_proofs) =
            open_multi_suite_on_path(&alice_db, b"ms-alice", &suites);
        let (mut bob, bob_storage, bob_proofs) =
            open_multi_suite_on_path(&bob_db, b"ms-bob", &suites);
        let (mut carol, carol_storage, _carol_proofs) =
            open_multi_suite_on_path(&carol_db, b"ms-carol", &suites);

        assert_eq!(alice.supported_ciphersuites(), &suites);
        assert_eq!(
            *alice_proofs.lock().unwrap(),
            vec![u16::from(DEFAULT_CIPHERSUITE), u16::from(PQ_SUITE)]
        );
        assert_eq!(
            *bob_proofs.lock().unwrap(),
            vec![u16::from(DEFAULT_CIPHERSUITE), u16::from(PQ_SUITE)]
        );

        // Distinct history keys per (marmot_identity, ciphersuite), round-tripping under each suite.
        let now = SystemWallClock.now();
        let alice_hist_classical = alice
            .history_public_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
            .unwrap();
        let alice_hist_pq = alice.history_public_key_for_ciphersuite(PQ_SUITE).unwrap();
        assert_ne!(alice_hist_classical, alice_hist_pq);
        let sealed_c = bob
            .seal_history_for_ciphersuite(
                &alice_hist_classical,
                b"ctx-c",
                b"hist-c",
                DEFAULT_CIPHERSUITE,
            )
            .unwrap()
            .unwrap();
        let sealed_pq = bob
            .seal_history_for_ciphersuite(&alice_hist_pq, b"ctx-pq", b"hist-pq", PQ_SUITE)
            .unwrap()
            .unwrap();
        assert_eq!(
            alice
                .open_history_for_ciphersuite(b"ctx-c", &sealed_c, DEFAULT_CIPHERSUITE)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"hist-c"
        );
        assert_eq!(
            alice
                .open_history_for_ciphersuite(b"ctx-pq", &sealed_pq, PQ_SUITE)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"hist-pq"
        );

        // Stage and promote per-suite KeyPackage lifecycles simultaneously in SQLite.
        let mut bob_lifecycle_c = KeyPackageLifecycleState::slot_only("01".repeat(32));
        let bob_kp_c = bob
            .stage_key_package_replacement_for_ciphersuite(
                &mut bob_lifecycle_c,
                now,
                3600,
                Vec::new(),
                DEFAULT_CIPHERSUITE,
            )
            .unwrap();
        bob_lifecycle_c.phase = MaintenancePhase::Complete;
        bob.promote_key_package_lifecycle_for_ciphersuite(
            &[],
            &bob_lifecycle_c,
            DEFAULT_CIPHERSUITE,
        )
        .unwrap();

        let mut bob_lifecycle_pq = KeyPackageLifecycleState::slot_only("01".repeat(32));
        let bob_kp_pq = bob
            .stage_key_package_replacement_for_ciphersuite(
                &mut bob_lifecycle_pq,
                now,
                3600,
                Vec::new(),
                PQ_SUITE,
            )
            .unwrap();
        bob_lifecycle_pq.phase = MaintenancePhase::Complete;
        bob.promote_key_package_lifecycle_for_ciphersuite(&[], &bob_lifecycle_pq, PQ_SUITE)
            .unwrap();

        let bob_maint = bob_storage.maintenance_storage().unwrap();
        assert!(
            bob_maint
                .key_package_lifecycle(u16::from(DEFAULT_CIPHERSUITE))
                .unwrap()
                .is_some()
        );
        assert!(
            bob_maint
                .key_package_lifecycle(u16::from(PQ_SUITE))
                .unwrap()
                .is_some()
        );
        assert!(
            bob.key_package_advertises_current_capabilities_for_ciphersuite(
                &bob_kp_c,
                DEFAULT_CIPHERSUITE
            )
            .unwrap()
        );
        assert!(
            !bob.key_package_advertises_current_capabilities_for_ciphersuite(&bob_kp_c, PQ_SUITE)
                .unwrap()
        );
        assert!(
            bob.key_package_advertises_current_capabilities_for_ciphersuite(&bob_kp_pq, PQ_SUITE)
                .unwrap()
        );
        assert!(
            !bob.key_package_advertises_current_capabilities_for_ciphersuite(
                &bob_kp_pq,
                DEFAULT_CIPHERSUITE
            )
            .unwrap()
        );

        // Phase B: every LeafNode advertises ALL locally supported registered ciphersuites.
        let expected_leaf_suites = [
            VerifiableCiphersuite::from(DEFAULT_CIPHERSUITE),
            VerifiableCiphersuite::from(PQ_SUITE),
        ];
        assert_eq!(
            parse_mls_key_package(&bob_kp_c)
                .leaf_node()
                .capabilities()
                .ciphersuites(),
            &expected_leaf_suites
        );
        assert_eq!(
            parse_mls_key_package(&bob_kp_pq)
                .leaf_node()
                .capabilities()
                .ciphersuites(),
            &expected_leaf_suites
        );
        assert_eq!(
            cgka_engine::key_package_metadata(&bob_kp_c)
                .unwrap()
                .advertised_ciphersuites,
            vec![u16::from(DEFAULT_CIPHERSUITE), u16::from(PQ_SUITE)]
        );
        assert_eq!(
            cgka_engine::key_package_metadata(&bob_kp_pq)
                .unwrap()
                .advertised_ciphersuites,
            vec![u16::from(DEFAULT_CIPHERSUITE), u16::from(PQ_SUITE)]
        );

        // Create both 0x0001 and PQ groups from the SAME Alice engine, adding Bob inline.
        let (classical_gid, classical_welcomes) = match alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "Classical Group".into(),
                    description: String::new(),
                    members: vec![bob_kp_c.clone()],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                DEFAULT_CIPHERSUITE,
            )
            .unwrap()
        {
            (gid, SendResult::FoundingGroupCreated { welcomes }) => {
                (gid, seal_and_bind(&mut alice, &welcomes))
            }
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        };
        let (pq_gid, pq_welcomes) = match alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "PQ Group".into(),
                    description: String::new(),
                    members: vec![bob_kp_pq.clone()],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap()
        {
            (gid, SendResult::FoundingGroupCreated { welcomes }) => {
                (gid, seal_and_bind(&mut alice, &welcomes))
            }
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        };

        assert_eq!(
            alice.group_ciphersuite(&classical_gid).unwrap(),
            DEFAULT_CIPHERSUITE
        );
        assert_eq!(alice.group_ciphersuite(&pq_gid).unwrap(), PQ_SUITE);

        // LeafNode capabilities in each group advertise all locally supported suites.
        assert_eq!(
            load_mls_group(&alice_storage, &classical_gid)
                .own_leaf_node()
                .unwrap()
                .capabilities()
                .ciphersuites(),
            &expected_leaf_suites
        );
        assert_eq!(
            load_mls_group(&alice_storage, &pq_gid)
                .own_leaf_node()
                .unwrap()
                .capabilities()
                .ciphersuites(),
            &expected_leaf_suites
        );

        // Bob joins both inline.
        assert_eq!(
            join_raw(&mut bob, classical_welcomes[0].clone()).unwrap(),
            classical_gid
        );
        assert_eq!(join_raw(&mut bob, pq_welcomes[0].clone()).unwrap(), pq_gid);
        assert_eq!(
            bob.group_ciphersuite(&classical_gid).unwrap(),
            DEFAULT_CIPHERSUITE
        );
        assert_eq!(bob.group_ciphersuite(&pq_gid).unwrap(), PQ_SUITE);

        // `invite_key_package_requirements` returns each group's own ciphersuite.
        assert_eq!(
            alice
                .invite_key_package_requirements(&classical_gid)
                .unwrap()
                .ciphersuite(),
            DEFAULT_CIPHERSUITE
        );
        assert_eq!(
            alice
                .invite_key_package_requirements(&pq_gid)
                .unwrap()
                .ciphersuite(),
            PQ_SUITE
        );
        let create_pq_req = alice
            .create_key_package_requirements_for_ciphersuite(
                &CreateGroupRequest {
                    name: "req".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap();
        assert_eq!(create_pq_req.ciphersuite(), PQ_SUITE);

        // Carol prepares KeyPackages for both suites, gets invited by Alice, and joins both.
        let carol_kp_c = carol
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE)
            .unwrap();
        let carol_kp_pq = carol.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();

        let (inv_c_msg, inv_c_welcomes, inv_c_pending) = match alice
            .send(SendIntent::Invite {
                group_id: classical_gid.clone(),
                key_packages: vec![carol_kp_c],
                initial_admins: Vec::new(),
            })
            .unwrap()
        {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => (msg, seal_and_bind(&mut alice, &welcomes), pending),
            other => panic!("expected GroupEvolution, got {other:?}"),
        };
        alice.confirm_published(inv_c_pending).unwrap();
        deliver_and_settle_commit(&mut bob, &classical_gid, inv_c_msg);
        assert_eq!(
            join_raw(&mut carol, inv_c_welcomes[0].clone()).unwrap(),
            classical_gid
        );

        let (inv_pq_msg, inv_pq_welcomes, inv_pq_pending) = match alice
            .send(SendIntent::Invite {
                group_id: pq_gid.clone(),
                key_packages: vec![carol_kp_pq],
                initial_admins: Vec::new(),
            })
            .unwrap()
        {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => (msg, seal_and_bind(&mut alice, &welcomes), pending),
            other => panic!("expected GroupEvolution, got {other:?}"),
        };
        alice.confirm_published(inv_pq_pending).unwrap();
        deliver_and_settle_commit(&mut bob, &pq_gid, inv_pq_msg);
        assert_eq!(
            join_raw(&mut carol, inv_pq_welcomes[0].clone()).unwrap(),
            pq_gid
        );

        // Supplied-ratchet-tree PQ join: Carol creates a PQ group adding Alice inline,
        // then stages a tree-less Add for Bob; Bob joins via `join_welcome_with_ratchet_tree`.
        let alice_pq_kp_2 = alice.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let (pq_treeless_gid, tl_alice_welcomes) = match carol
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "PQ Treeless".into(),
                    description: String::new(),
                    members: vec![alice_pq_kp_2],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap()
        {
            (gid, SendResult::FoundingGroupCreated { welcomes }) => {
                (gid, seal_and_bind(&mut carol, &welcomes))
            }
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        };
        assert_eq!(
            join_raw(&mut alice, tl_alice_welcomes[0].clone()).unwrap(),
            pq_treeless_gid
        );
        let bob_pq_kp_2 = bob.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let (tl_commit, tl_welcome_bytes, tl_ratchet_tree) =
            commit_treeless_add(&carol, &carol_storage, &pq_treeless_gid, &bob_pq_kp_2);
        deliver_and_settle_commit(&mut alice, &pq_treeless_gid, tl_commit);
        let tl_welcome_msg = raw_welcome_message(
            sha256_id(&tl_welcome_bytes),
            tl_welcome_bytes,
            bob.self_id(),
        );
        assert_eq!(
            bob.join_welcome_with_ratchet_tree(
                tl_welcome_msg.clone(),
                raw_unseal(&tl_welcome_msg),
                Some(&tl_ratchet_tree),
            )
            .unwrap(),
            pq_treeless_gid
        );

        // Exchange app messages + SelfUpdates concurrently across both suites (including treeless PQ).
        exchange_message_and_self_update(
            &mut alice,
            &mut bob,
            &mut [&mut carol],
            &classical_gid,
            "hello-classical-1",
            1_700_000_001,
        );
        exchange_message_and_self_update(
            &mut bob,
            &mut alice,
            &mut [&mut carol],
            &pq_gid,
            "hello-pq-1",
            1_700_000_002,
        );
        exchange_message_and_self_update(
            &mut alice,
            &mut bob,
            &mut [],
            &pq_treeless_gid,
            "hello-pq-treeless-1",
            1_700_000_003,
        );

        // Restart Alice & Bob from encrypted SQLite files; no extra proof-signer calls on reopen.
        drop(alice);
        drop(alice_storage);
        drop(bob);
        drop(bob_storage);

        let (mut alice, _alice_storage, alice_proofs_reopened) =
            open_multi_suite_on_path(&alice_db, b"ms-alice", &suites);
        let (mut bob, _bob_storage, bob_proofs_reopened) =
            open_multi_suite_on_path(&bob_db, b"ms-bob", &suites);
        alice.hydrate_all_stored_groups().unwrap();
        bob.hydrate_all_stored_groups().unwrap();
        let _ = alice.drain_events();
        let _ = bob.drain_events();
        assert!(
            alice_proofs_reopened.lock().unwrap().is_empty(),
            "reopened multi-suite Engine must reuse stored 0x0001 and PQ proofs"
        );
        assert!(
            bob_proofs_reopened.lock().unwrap().is_empty(),
            "reopened multi-suite Engine must reuse stored 0x0001 and PQ proofs"
        );
        assert_eq!(
            alice.group_ciphersuite(&classical_gid).unwrap(),
            DEFAULT_CIPHERSUITE
        );
        assert_eq!(alice.group_ciphersuite(&pq_gid).unwrap(), PQ_SUITE);
        assert_eq!(bob.group_ciphersuite(&pq_treeless_gid).unwrap(), PQ_SUITE);

        // Post-restart bidirectional app messages + SelfUpdate on both 0x0001 and PQ groups.
        exchange_message_and_self_update(
            &mut alice,
            &mut bob,
            &mut [&mut carol],
            &classical_gid,
            "hello-classical-post-restart",
            1_700_000_010,
        );
        exchange_message_and_self_update(
            &mut bob,
            &mut alice,
            &mut [&mut carol],
            &pq_gid,
            "hello-pq-post-restart",
            1_700_000_011,
        );
        exchange_message_and_self_update(
            &mut bob,
            &mut alice,
            &mut [],
            &pq_treeless_gid,
            "hello-pq-treeless-post-restart",
            1_700_000_012,
        );
    }

    #[test]
    fn unconfigured_suite_refusals_preserve_key_packages_and_welcome_content_id() {
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.sqlite");
        let bob_db = dir.path().join("bob.sqlite");
        let default_suites = [DEFAULT_CIPHERSUITE];
        let all_suites = [DEFAULT_CIPHERSUITE, PQ_SUITE];

        let (mut alice, _alice_storage, _) =
            open_multi_suite_on_path(&alice_db, b"refuse-alice", &all_suites);
        let (mut bob_pq, _bob_storage, _) =
            open_multi_suite_on_path(&bob_db, b"refuse-bob", &all_suites);

        let bob_pq_kp = bob_pq.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let bob_pq_kp_ref = key_package_ref_of(&bob_pq_kp);
        drop(bob_pq);

        let (pq_gid, pq_welcomes) = match alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "PQ Only".into(),
                    description: String::new(),
                    members: vec![bob_pq_kp],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap()
        {
            (gid, SendResult::FoundingGroupCreated { welcomes }) => {
                (gid, seal_and_bind(&mut alice, &welcomes))
            }
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        };
        let welcome_delivery_1 = pq_welcomes[0].clone();
        let content_dedup_marker = sha256_id(&welcome_delivery_1.payload);

        // Reopen Bob configured ONLY with [0x0001] (default).
        let (mut bob_classical_only, bob_storage_default, _) =
            open_multi_suite_on_path(&bob_db, b"refuse-bob", &default_suites);

        // Outbound explicit-suite calls must fail cleanly with UnsupportedCiphersuite.
        assert!(matches!(
            bob_classical_only.fresh_key_package_for_ciphersuite(PQ_SUITE),
            Err(EngineError::UnsupportedCiphersuite { got, .. }) if got == u16::from(PQ_SUITE)
        ));
        assert!(matches!(
            bob_classical_only
                .create_group_with_ciphersuite(
                    CreateGroupRequest {
                        name: "Disallowed PQ".into(),
                        description: String::new(),
                        members: vec![],
                        required_features: vec![],
                        app_components: vec![],
                        initial_admins: vec![],
                    },
                    PQ_SUITE,
                ),
            Err(EngineError::UnsupportedCiphersuite { got, .. }) if got == u16::from(PQ_SUITE)
        ));
        assert!(matches!(
            bob_classical_only.create_key_package_requirements_for_ciphersuite(
                &CreateGroupRequest {
                    name: "Disallowed Req".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            ),
            Err(EngineError::UnsupportedCiphersuite { got, .. }) if got == u16::from(PQ_SUITE)
        ));
        assert!(matches!(
            bob_classical_only.history_public_key_for_ciphersuite(PQ_SUITE),
            Err(EngineError::UnsupportedCiphersuite { got, .. }) if got == u16::from(PQ_SUITE)
        ));

        // Direct join_welcome fails with UnsupportedCiphersuite.
        assert!(matches!(
            join_raw(&mut bob_classical_only, welcome_delivery_1.clone()),
            Err(EngineError::UnsupportedCiphersuite { got, required })
                if got == u16::from(PQ_SUITE) && required == u16::from(DEFAULT_CIPHERSUITE)
        ));

        // Second delivery wrapper through `ingest_unsealed` rejects cleanly as UnsupportedRequiredFeature.
        let welcome_delivery_2 = raw_welcome_message(
            MessageId::new(b"bob-pq-welcome-wrapper-2".to_vec()),
            welcome_delivery_1.payload.clone(),
            bob_classical_only.self_id(),
        );
        assert_eq!(
            ingest_raw(&mut bob_classical_only, welcome_delivery_2.clone()).unwrap(),
            IngestOutcome::Ignored {
                category: InputRejectionCategory::UnsupportedRequiredFeature
            }
        );

        // Neither refusal consumed Bob's stored PQ KeyPackage or poisoned WelcomeContentId.
        let preserved_bundle: Option<KeyPackageBundle> =
            OpenMlsStorageProvider::key_package(bob_storage_default.mls_storage(), &bob_pq_kp_ref)
                .unwrap();
        assert!(
            preserved_bundle.is_some(),
            "refused PQ Welcome must NOT consume stored PQ KeyPackage"
        );
        assert!(
            !cgka_traits::storage::MessageStorage::has_ingress_dedup_marker(
                &bob_storage_default,
                &content_dedup_marker,
            )
            .unwrap(),
            "refused PQ Welcome must NOT mark WelcomeContentId as settled"
        );

        // Reopen Bob with PQ_SUITE enabled and join via a fresh delivery wrapper of the SAME Welcome.
        drop(bob_classical_only);
        drop(bob_storage_default);
        let (mut bob_reconfigured, _bob_storage_pq, _) =
            open_multi_suite_on_path(&bob_db, b"refuse-bob", &all_suites);
        let welcome_delivery_3 = raw_welcome_message(
            MessageId::new(b"bob-pq-welcome-wrapper-3".to_vec()),
            welcome_delivery_1.payload.clone(),
            bob_reconfigured.self_id(),
        );
        assert_eq!(
            join_raw(&mut bob_reconfigured, welcome_delivery_3).unwrap(),
            pq_gid
        );
        exchange_message_and_self_update(
            &mut alice,
            &mut bob_reconfigured,
            &mut [],
            &pq_gid,
            "pq-after-reconfigure",
            1_700_000_020,
        );

        // Mismatched KeyPackage ciphersuites fail closed pre-mutation on both create and invite.
        let dave_db = dir.path().join("dave.sqlite");
        let (mut dave, _dave_storage, _) =
            open_multi_suite_on_path(&dave_db, b"refuse-dave", &all_suites);
        let dave_kp_c = dave
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE)
            .unwrap();
        let dave_kp_pq = dave.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let (alice_classical_gid, _) = alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "Classical Match Check".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                DEFAULT_CIPHERSUITE,
            )
            .unwrap();
        let pq_epoch_before = alice.epoch_state(&pq_gid);
        let pq_members_before = alice.members(&pq_gid).unwrap().len();
        let classical_epoch_before = alice.epoch_state(&alice_classical_gid);
        let classical_members_before = alice.members(&alice_classical_gid).unwrap().len();

        assert!(matches!(
            alice
                .create_group_with_ciphersuite(
                    CreateGroupRequest {
                        name: "Mismatched PQ Create".into(),
                        description: String::new(),
                        members: vec![dave_kp_c.clone()],
                        required_features: vec![],
                        app_components: vec![],
                        initial_admins: vec![],
                    },
                    PQ_SUITE,
                ),
            Err(EngineError::UnsupportedCiphersuite { got, required })
                if got == u16::from(DEFAULT_CIPHERSUITE) && required == u16::from(PQ_SUITE)
        ));
        assert!(matches!(
            alice
                .create_group_with_ciphersuite(
                    CreateGroupRequest {
                        name: "Mismatched Classical Create".into(),
                        description: String::new(),
                        members: vec![dave_kp_pq.clone()],
                        required_features: vec![],
                        app_components: vec![],
                        initial_admins: vec![],
                    },
                    DEFAULT_CIPHERSUITE,
                ),
            Err(EngineError::UnsupportedCiphersuite { got, required })
                if got == u16::from(PQ_SUITE) && required == u16::from(DEFAULT_CIPHERSUITE)
        ));
        assert!(matches!(
            alice
                .send(SendIntent::Invite {
                    group_id: pq_gid.clone(),
                    key_packages: vec![dave_kp_c],
                    initial_admins: Vec::new(),
                }),
            Err(EngineError::UnsupportedCiphersuite { got, required })
                if got == u16::from(DEFAULT_CIPHERSUITE) && required == u16::from(PQ_SUITE)
        ));
        assert!(matches!(
            alice
                .send(SendIntent::Invite {
                    group_id: alice_classical_gid.clone(),
                    key_packages: vec![dave_kp_pq],
                    initial_admins: Vec::new(),
                }),
            Err(EngineError::UnsupportedCiphersuite { got, required })
                if got == u16::from(PQ_SUITE) && required == u16::from(DEFAULT_CIPHERSUITE)
        ));
        assert_eq!(alice.epoch_state(&pq_gid), pq_epoch_before);
        assert_eq!(alice.members(&pq_gid).unwrap().len(), pq_members_before);
        assert_eq!(
            alice.epoch_state(&alice_classical_gid),
            classical_epoch_before
        );
        assert_eq!(
            alice.members(&alice_classical_gid).unwrap().len(),
            classical_members_before
        );

        // Reopening a default [0x0001] engine when a PQ group already exists in storage
        // quarantines that group cleanly instead of panicking or mixing suites.
        drop(bob_reconfigured);
        let (mut bob_quarantined, _, _) =
            open_multi_suite_on_path(&bob_db, b"refuse-bob", &default_suites);
        bob_quarantined.hydrate_all_stored_groups().unwrap();
        assert!(
            bob_quarantined.quarantined_groups().contains(&(
                pq_gid.clone(),
                GroupHydrationQuarantineReason::UnsupportedCiphersuite
            )),
            "default [0x0001] engine must quarantine existing PQ group on reopen"
        );
        assert!(matches!(
            bob_quarantined.group_ciphersuite(&pq_gid),
            Err(EngineError::UnknownGroup(_))
        ));
    }

    #[test]
    fn device_tag_coexists_with_classical_device_group_and_pq_chat_group() {
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice-tags.sqlite");
        let suites = [DEFAULT_CIPHERSUITE, PQ_SUITE];
        let (mut alice, _alice_storage, _) = open_multi_suite_on_path_with_components(
            &alice_db,
            b"tag-alice",
            &suites,
            &[ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID],
        );

        let slot: DeviceSlotId = [0x11; 32];
        let mut lifecycle_c = KeyPackageLifecycleState::slot_only(hex::encode(slot));
        let kp_c = alice
            .stage_key_package_replacement_for_ciphersuite(
                &mut lifecycle_c,
                SystemWallClock.now(),
                3600,
                Vec::new(),
                DEFAULT_CIPHERSUITE,
            )
            .unwrap();
        lifecycle_c.phase = MaintenancePhase::Complete;
        alice
            .promote_key_package_lifecycle_for_ciphersuite(&[], &lifecycle_c, DEFAULT_CIPHERSUITE)
            .unwrap();
        drop(kp_c);

        let mut devices = std::collections::BTreeMap::new();
        devices.insert(
            slot,
            DeviceEntryV1 {
                label: "Alice Primary".into(),
                tag_signature_key: Some(
                    alice
                        .own_signature_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
                        .unwrap(),
                ),
                ..DeviceEntryV1::default()
            },
        );
        let roster = DeviceRosterV1 {
            leaf_tag_key: [0x77; 32].into(),
            devices,
            ..DeviceRosterV1::default()
        };
        let (device_gid, _) = alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "Device Group".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: DEVICE_ROSTER_COMPONENT_ID,
                        data: encode_device_roster_v1(&roster).unwrap(),
                    }],
                    initial_admins: vec![],
                },
                DEFAULT_CIPHERSUITE,
            )
            .unwrap();
        alice.set_device_tag_group(Some(device_gid)).unwrap();

        // A PQ KeyPackage minted under a 0x0001 device group carries a valid device-tag-v1 entry.
        let tagged_pq_kp = alice.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let parsed_pq_kp = parse_mls_key_package(&tagged_pq_kp);
        let kp_dict = parsed_pq_kp
            .leaf_node()
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary();
        let kp_advertised =
            decode_components_list(kp_dict.get(&APP_COMPONENTS_COMPONENT_ID).unwrap()).unwrap();
        assert!(kp_advertised.contains(&DEVICE_TAG_COMPONENT_ID));
        assert_eq!(
            device_tag_claim(parsed_pq_kp.leaf_node(), &roster),
            DeviceTagClaim::Device(slot)
        );
        assert!(
            alice
                .key_package_advertises_current_capabilities_for_ciphersuite(
                    &tagged_pq_kp,
                    PQ_SUITE
                )
                .unwrap()
        );

        // Creating and self-updating a PQ chat group tags the PQ leaf cleanly.
        let (pq_chat_gid, _) = alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "PQ Tagged Chat".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap();
        assert_eq!(
            alice
                .member_device_tag_claim(
                    &pq_chat_gid,
                    alice.epoch(&pq_chat_gid).unwrap(),
                    alice.own_leaf_index(&pq_chat_gid).unwrap(),
                    &roster
                )
                .unwrap(),
            Some(DeviceTagClaim::Device(slot))
        );
        let SendResult::GroupEvolution { pending, .. } = alice
            .send(SendIntent::SelfUpdate {
                group_id: pq_chat_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        alice.confirm_published(pending).unwrap();
        assert_eq!(
            alice
                .member_device_tag_claim(
                    &pq_chat_gid,
                    alice.epoch(&pq_chat_gid).unwrap(),
                    alice.own_leaf_index(&pq_chat_gid).unwrap(),
                    &roster
                )
                .unwrap(),
            Some(DeviceTagClaim::Device(slot))
        );

        // A PQ device group whose roster entry carries `tag_signature_key: None`
        // stays cleanly untagged rather than failing signing or claiming a slot.
        let mut lifecycle_pq = KeyPackageLifecycleState::slot_only(hex::encode(slot));
        let _ = alice
            .stage_key_package_replacement_for_ciphersuite(
                &mut lifecycle_pq,
                SystemWallClock.now(),
                3600,
                Vec::new(),
                PQ_SUITE,
            )
            .unwrap();
        lifecycle_pq.phase = MaintenancePhase::Complete;
        alice
            .promote_key_package_lifecycle_for_ciphersuite(&[], &lifecycle_pq, PQ_SUITE)
            .unwrap();
        let mut pq_devices = std::collections::BTreeMap::new();
        pq_devices.insert(
            slot,
            DeviceEntryV1 {
                label: "Alice PQ Device".into(),
                tag_signature_key: None,
                ..DeviceEntryV1::default()
            },
        );
        let pq_roster = DeviceRosterV1 {
            leaf_tag_key: [0x88; 32].into(),
            devices: pq_devices,
            ..DeviceRosterV1::default()
        };
        let (pq_device_gid, _) = alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "PQ Device Group".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: DEVICE_ROSTER_COMPONENT_ID,
                        data: encode_device_roster_v1(&pq_roster).unwrap(),
                    }],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap();
        alice.set_device_tag_group(Some(pq_device_gid)).unwrap();
        let untagged_kp = alice.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        assert_eq!(
            device_tag_claim(parse_mls_key_package(&untagged_kp).leaf_node(), &pq_roster),
            DeviceTagClaim::Unclaimed
        );
    }

    #[test]
    fn pq_builder_deduplicates_supported_ciphersuites_preserving_order() {
        let engine = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
            .identity(valid_identity(b"pq-dedup-suites"))
            .account_identity_proof_signer(support::proof_signer(b"pq-dedup-suites"))
            .peeler(Box::new(MockPeeler))
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .supported_ciphersuites([PQ_SUITE, DEFAULT_CIPHERSUITE, PQ_SUITE])
            .build()
            .unwrap();
        assert_eq!(engine.ciphersuite(), DEFAULT_CIPHERSUITE);
        assert_eq!(
            engine.supported_ciphersuites(),
            &[PQ_SUITE, DEFAULT_CIPHERSUITE]
        );

        let primary_inserted =
            EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
                .identity(valid_identity(b"pq-primary-inserted"))
                .account_identity_proof_signer(support::proof_signer(b"pq-primary-inserted"))
                .peeler(Box::new(MockPeeler))
                .ciphersuite(DEFAULT_CIPHERSUITE)
                .supported_ciphersuites([PQ_SUITE])
                .build()
                .unwrap();
        assert_eq!(
            primary_inserted.supported_ciphersuites(),
            &[DEFAULT_CIPHERSUITE, PQ_SUITE]
        );

        // Even with pq-ciphersuites-experimental compiled in, off-spec non-0x0001 classical
        // suites like 0x0003 remain rejected.
        let off_spec_classical = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
        let err = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
            .identity(valid_identity(b"pq-reject-0x0003"))
            .account_identity_proof_signer(support::proof_signer(b"pq-reject-0x0003"))
            .peeler(Box::new(MockPeeler))
            .supported_ciphersuites([DEFAULT_CIPHERSUITE, off_spec_classical, PQ_SUITE])
            .build();
        assert!(matches!(
            err,
            Err(EngineError::UnsupportedCiphersuite { got, .. })
                if got == u16::from(off_spec_classical)
        ));
    }

    #[test]
    fn private_key_package_cap_is_per_ciphersuite_and_never_reissues_wrong_suite() {
        use cgka_engine::private_key_packages::{
            MAX_PRIVATE_KEY_PACKAGE_WANT, MAX_RETAINED_PRIVATE_KEY_PACKAGES,
            private_key_package_stock_for_ciphersuite,
        };
        use cgka_traits::DEFAULT_CIPHERSUITE_ID;
        use cgka_traits::storage::{IssuedPrivateKeyPackage, PrivateKeyPackageStorage as _};
        use std::collections::HashSet;

        let dir = tempfile::tempdir().unwrap();
        let all_suites = [DEFAULT_CIPHERSUITE, PQ_SUITE];
        let want = MAX_PRIVATE_KEY_PACKAGE_WANT as usize;
        let slot: DeviceSlotId = [0x42; 32];
        let now = SystemWallClock.now().0;

        // Case 1: Sibling holds 300 classical packages at the 0x0001 cap.
        // A PQ request still issues fresh PQ stock (per-(sibling, ciphersuite) cap
        // per marmot#544) and never uncounts or requeues existing classical stock.
        let db1 = dir.path().join("cap-classical-only.sqlite");
        let (mut issuer1, _, _) = open_multi_suite_on_path(&db1, b"cap-issuer-1", &all_suites);
        for batch in 0..(MAX_RETAINED_PRIVATE_KEY_PACKAGES / want) {
            let req = MessageId::new(vec![0x10 + u8::try_from(batch).unwrap(); 32]);
            let issued = issuer1
                .issue_private_key_packages_for_ciphersuite(
                    &slot,
                    want,
                    Some(&req),
                    now + batch as u64,
                    DEFAULT_CIPHERSUITE,
                )
                .unwrap();
            assert_eq!(issued, want);
        }
        let all_classical = issuer1.issued_private_key_packages().unwrap();
        assert_eq!(all_classical.len(), MAX_RETAINED_PRIVATE_KEY_PACKAGES);
        let classical_refs: Vec<_> = all_classical
            .iter()
            .map(|r| r.key_package_ref.clone())
            .collect();
        issuer1
            .set_private_key_package_hand_offs_queued(&classical_refs, true)
            .unwrap();
        let stock_before = private_key_package_stock_for_ciphersuite(
            &issuer1.issued_private_key_packages().unwrap(),
            &slot,
            DEFAULT_CIPHERSUITE_ID,
            now,
        );
        assert_eq!(stock_before, want);

        let pq_req = MessageId::new(vec![0xaa; 32]);
        let pq_answered = issuer1
            .issue_private_key_packages_for_ciphersuite(
                &slot,
                10,
                Some(&pq_req),
                now + 10,
                PQ_SUITE,
            )
            .unwrap();
        assert_eq!(
            pq_answered, 10,
            "full classical cap must not starve PQ private KeyPackage issuance"
        );
        let after_case1 = issuer1.issued_private_key_packages().unwrap();
        assert_eq!(after_case1.len(), MAX_RETAINED_PRIVATE_KEY_PACKAGES + 10);
        assert_eq!(
            private_key_package_stock_for_ciphersuite(
                &after_case1,
                &slot,
                DEFAULT_CIPHERSUITE_ID,
                now
            ),
            want,
            "PQ request must not uncount existing classical stock"
        );
        assert_eq!(
            private_key_package_stock_for_ciphersuite(
                &after_case1,
                &slot,
                u16::from(PQ_SUITE),
                now
            ),
            10
        );
        for record in &after_case1 {
            if classical_refs.contains(&record.key_package_ref) {
                assert!(
                    record.hand_off_queued,
                    "PQ request must not requeue classical hand-offs"
                );
                assert_ne!(
                    record.request_id.as_ref(),
                    Some(&pq_req),
                    "no classical package may carry the PQ request_id"
                );
            } else {
                assert!(!record.hand_off_queued);
                assert_eq!(record.request_id.as_ref(), Some(&pq_req));
            }
        }

        // Case 2: Sibling holds 5 classical + 300 PQ packages (at PQ cap).
        // A PQ request for 10 reissues only the 10 newest PQ packages and leaves
        // classical stock untouched.
        let db2 = dir.path().join("cap-pq-full.sqlite");
        let (mut issuer2, storage2, _) =
            open_multi_suite_on_path(&db2, b"cap-issuer-2", &all_suites);
        assert_eq!(
            issuer2
                .issue_private_key_packages_for_ciphersuite(
                    &slot,
                    5,
                    None,
                    now,
                    DEFAULT_CIPHERSUITE,
                )
                .unwrap(),
            5
        );
        let classical_set: HashSet<Vec<u8>> = issuer2
            .issued_private_key_packages()
            .unwrap()
            .into_iter()
            .map(|r| r.key_package_ref)
            .collect();
        assert_eq!(classical_set.len(), 5);

        assert_eq!(
            issuer2
                .issue_private_key_packages_for_ciphersuite(&slot, 10, None, now + 5, PQ_SUITE)
                .unwrap(),
            10
        );
        let newest_pq_records: Vec<_> = issuer2
            .issued_private_key_packages()
            .unwrap()
            .into_iter()
            .filter(|r| !classical_set.contains(&r.key_package_ref))
            .collect();
        let newest_pq_refs: HashSet<Vec<u8>> = newest_pq_records
            .iter()
            .map(|r| r.key_package_ref.clone())
            .collect();
        let pq_template = newest_pq_records[0].clone();
        for idx in 0..(MAX_RETAINED_PRIVATE_KEY_PACKAGES - 10) {
            let mut fake_ref = vec![0u8; 48];
            fake_ref[..4].copy_from_slice(&u32::try_from(idx + 1).unwrap().to_be_bytes());
            storage2
                .put_issued_private_key_package(&IssuedPrivateKeyPackage {
                    key_package_ref: fake_ref,
                    issued_at: now + 1,
                    hand_off_queued: true,
                    counted: true,
                    request_id: None,
                    ..pq_template.clone()
                })
                .unwrap();
        }
        let every: Vec<Vec<u8>> = issuer2
            .issued_private_key_packages()
            .unwrap()
            .into_iter()
            .map(|r| r.key_package_ref)
            .collect();
        assert_eq!(every.len(), 5 + MAX_RETAINED_PRIVATE_KEY_PACKAGES);
        issuer2
            .set_private_key_package_hand_offs_queued(&every, true)
            .unwrap();

        let pq_req_at_cap = MessageId::new(vec![0xbb; 32]);
        let answered = issuer2
            .issue_private_key_packages_for_ciphersuite(
                &slot,
                10,
                Some(&pq_req_at_cap),
                now + 10,
                PQ_SUITE,
            )
            .unwrap();
        assert_eq!(answered, 10);
        for record in issuer2.issued_private_key_packages().unwrap() {
            if classical_set.contains(&record.key_package_ref) {
                assert!(record.counted);
                assert!(record.hand_off_queued);
                assert_eq!(record.request_id, None);
            } else if newest_pq_refs.contains(&record.key_package_ref) {
                assert!(record.counted);
                assert!(!record.hand_off_queued);
                assert_eq!(record.request_id.as_ref(), Some(&pq_req_at_cap));
            } else {
                assert!(!record.counted);
                assert!(record.hand_off_queued);
                assert_eq!(record.request_id, None);
            }
        }
    }

    #[test]
    fn pq_group_recovery_grant_round_trips_codec_and_recovers_member() {
        use cgka_traits::group_recovery::{
            GroupMemberRecovery, GroupRecoveryBody, GroupRecoveryMessage,
        };
        use cgka_traits::storage::{GroupStorage as _, MessageStorage as _};
        use cgka_traits::types::EpochId;

        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("recovery-alice.sqlite");
        let bob_db = dir.path().join("recovery-bob.sqlite");
        let suites = [DEFAULT_CIPHERSUITE, PQ_SUITE];

        let (mut alice, _alice_storage, _) =
            open_multi_suite_on_path(&alice_db, b"rec-alice", &suites);
        let (mut bob, _bob_storage, _) = open_multi_suite_on_path(&bob_db, b"rec-bob", &suites);

        let bob_kp_c = bob
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE)
            .unwrap();
        let (classical_gid, classical_welcomes) = match alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "Classical Recovery Signature Check".into(),
                    description: String::new(),
                    members: vec![bob_kp_c],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                DEFAULT_CIPHERSUITE,
            )
            .unwrap()
        {
            (gid, SendResult::FoundingGroupCreated { welcomes }) => {
                (gid, seal_and_bind(&mut alice, &welcomes))
            }
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        };
        join_raw(&mut bob, classical_welcomes[0].clone()).unwrap();

        let bob_kp_pq = bob.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let (pq_gid, pq_welcomes) = match alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "PQ Recovery Group".into(),
                    description: String::new(),
                    members: vec![bob_kp_pq],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap()
        {
            (gid, SendResult::FoundingGroupCreated { welcomes }) => {
                (gid, seal_and_bind(&mut alice, &welcomes))
            }
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        };
        join_raw(&mut bob, pq_welcomes[0].clone()).unwrap();

        // Advance both to EpochId(1) so epoch 1 has an anchor before creating an epoch-1 fork.
        let SendResult::GroupEvolution {
            msg: setup_commit,
            pending: setup_pending,
            ..
        } = alice
            .send(SendIntent::SelfUpdate {
                group_id: pq_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected SelfUpdate");
        };
        alice.confirm_published(setup_pending).unwrap();
        deliver_and_settle_commit(&mut bob, &pq_gid, setup_commit);
        assert_eq!(bob.epoch(&pq_gid).unwrap(), EpochId(2));

        // Both sides fork at EpochId(2): Alice commits `competing_commit`; Bob commits locally.
        let SendResult::GroupEvolution {
            msg: competing_commit,
            pending: alice_fork_pending,
            ..
        } = alice
            .send(SendIntent::SelfUpdate {
                group_id: pq_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected Alice SelfUpdate");
        };
        alice.confirm_published(alice_fork_pending).unwrap();

        let SendResult::GroupEvolution {
            pending: bob_fork_pending,
            ..
        } = bob
            .send(SendIntent::SelfUpdate {
                group_id: pq_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected Bob SelfUpdate");
        };
        bob.confirm_published(bob_fork_pending).unwrap();

        // Drop Bob's retained epoch-2 anchor, reopen, and feed Alice's competing epoch-2 commit
        // through convergence so Bob enters `Unrecoverable` natively.
        drop(bob);
        let bob_storage_reopen = SqliteAccountStorage::open_encrypted(&bob_db, &db_key()).unwrap();
        bob_storage_reopen
            .release_group_snapshot(&pq_gid, "openmls-retained-anchor-2")
            .expect("release source-epoch anchor");
        drop(bob_storage_reopen);

        let (mut bob, bob_storage, _) = open_multi_suite_on_path(&bob_db, b"rec-bob", &suites);
        bob.hydrate_all_stored_groups().unwrap();
        let outcome = ingest_raw(&mut bob, competing_commit).unwrap();
        assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
        let _ = bob.converge_stored_openmls_messages_at(&pq_gid, 0);
        let _ = bob.converge_stored_openmls_messages_at(&pq_gid, 60_000);
        assert!(
            bob_storage.get_group(&pq_gid).unwrap().unrecoverable,
            "Bob must enter Unrecoverable on missing retained fork anchor"
        );

        // Bob builds a fresh PQ KeyPackage and signs the recovery Grant message using ML-DSA-44.
        let bob_recovery_kp_c = bob
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE)
            .unwrap();
        let classical_source = alice
            .group_recovery_source(
                &classical_gid,
                &bob.self_id(),
                &bob.own_recovery_key_hash(&classical_gid).unwrap(),
            )
            .unwrap();
        let future_expires_at = SystemWallClock.now().0 + 300;
        for bad_len in [63usize, 65] {
            let err = alice
                .send(SendIntent::RecoverMembers {
                    group_id: classical_gid.clone(),
                    members: vec![GroupMemberRecovery {
                        member: bob.self_id(),
                        source: classical_source.clone(),
                        key_package: bob_recovery_kp_c.clone(),
                        request_id: [0x33; 32],
                        expires_at: future_expires_at,
                        device_signature: vec![0x11; bad_len],
                    }],
                })
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    EngineError::GroupRecoverySourceMismatch { ref group_id } if *group_id == classical_gid
                ),
                "0x0001 recovery must reject {bad_len}-byte signature with GroupRecoverySourceMismatch, got {err:?}"
            );
        }

        let bob_recovery_kp_pq = bob.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let pq_source = alice
            .group_recovery_source(
                &pq_gid,
                &bob.self_id(),
                &bob.own_recovery_key_hash(&pq_gid).unwrap(),
            )
            .unwrap();
        let request_id = [0x77; 32];
        let unsigned_grant = GroupRecoveryMessage {
            group_id: pq_gid.clone(),
            request_id,
            expires_at: future_expires_at,
            body: GroupRecoveryBody::Grant {
                source: pq_source.clone(),
                key_package: bob_recovery_kp_pq.clone(),
                device_signature: Vec::new(),
            },
        };
        let pq_sig = bob
            .sign_group_recovery(&pq_gid, &alice.self_id(), &unsigned_grant)
            .unwrap();
        assert_eq!(pq_sig.len(), 2420, "ML-DSA-44 recovery signature is 2420 B");

        let mut signed_grant = unsigned_grant;
        if let GroupRecoveryBody::Grant {
            device_signature, ..
        } = &mut signed_grant.body
        {
            *device_signature = pq_sig.clone();
        }
        let encoded = signed_grant.encode().unwrap();
        let decoded = GroupRecoveryMessage::decode(&encoded).unwrap();
        assert_eq!(decoded, signed_grant);

        let GroupRecoveryBody::Grant {
            source: decoded_source,
            key_package: decoded_kp,
            device_signature: decoded_sig,
        } = decoded.body
        else {
            panic!("expected Grant");
        };

        // Tampered ML-DSA recovery signature fails validation before mutating group state.
        let mut tampered_sig = decoded_sig.clone();
        tampered_sig[0] ^= 0xff;
        let err = alice
            .send(SendIntent::RecoverMembers {
                group_id: pq_gid.clone(),
                members: vec![GroupMemberRecovery {
                    member: bob.self_id(),
                    source: decoded_source.clone(),
                    key_package: decoded_kp.clone(),
                    request_id: decoded.request_id,
                    expires_at: decoded.expires_at,
                    device_signature: tampered_sig,
                }],
            })
            .unwrap_err();
        assert!(
            matches!(
                err,
                EngineError::GroupRecoverySourceMismatch { ref group_id } if *group_id == pq_gid
            ),
            "tampered PQ recovery signature must fail with GroupRecoverySourceMismatch, got {err:?}"
        );

        // Valid decoded PQ recovery grant recovers Bob into the PQ group cleanly.
        let SendResult::GroupEvolution {
            pending: rec_pending,
            welcomes: rec_welcomes,
            ..
        } = alice
            .send(SendIntent::RecoverMembers {
                group_id: pq_gid.clone(),
                members: vec![GroupMemberRecovery {
                    member: bob.self_id(),
                    source: decoded_source,
                    key_package: decoded_kp,
                    request_id: decoded.request_id,
                    expires_at: decoded.expires_at,
                    device_signature: decoded_sig,
                }],
            })
            .unwrap()
        else {
            panic!("expected RecoverMembers GroupEvolution");
        };
        let rec_welcomes = seal_and_bind(&mut alice, &rec_welcomes);
        alice.confirm_published(rec_pending).unwrap();
        assert_eq!(rec_welcomes.len(), 1);
        assert_eq!(join_raw(&mut bob, rec_welcomes[0].clone()).unwrap(), pq_gid);
        assert!(
            !bob_storage.get_group(&pq_gid).unwrap().unrecoverable,
            "rejoined PQ group must clear unrecoverable flag"
        );

        exchange_message_and_self_update(
            &mut alice,
            &mut bob,
            &mut [],
            &pq_gid,
            "hello-after-pq-recovery",
            1_700_000_100,
        );
    }

    #[test]
    fn full_list_ciphersuites_refresh_via_self_update_and_backward_compat_classical_peer() {
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.sqlite");
        let bob_db = dir.path().join("bob.sqlite");

        // Both start classical-only on 0x0001.
        let (mut alice, _alice_storage, _) =
            open_multi_suite_on_path(&alice_db, b"ms-refresh-alice", &[DEFAULT_CIPHERSUITE]);
        let (mut bob, _bob_storage, _) =
            open_multi_suite_on_path(&bob_db, b"ms-refresh-bob", &[DEFAULT_CIPHERSUITE]);

        let old_alice_kp = alice.fresh_key_package().unwrap();
        assert!(
            alice
                .key_package_advertises_current_capabilities(&old_alice_kp)
                .unwrap()
        );
        let bob_kp = bob.fresh_key_package().unwrap();

        let (gid, welcomes) = match alice
            .create_group(CreateGroupRequest {
                name: "Upgradeable Classical".into(),
                description: String::new(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap()
        {
            (gid, SendResult::FoundingGroupCreated { welcomes }) => {
                (gid, seal_and_bind(&mut alice, &welcomes))
            }
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        };
        assert_eq!(join_raw(&mut bob, welcomes[0].clone()).unwrap(), gid);
        assert!(!alice.own_leaf_ciphersuites_stale(&gid).unwrap());
        assert!(
            alice
                .own_leaf_advertises_ciphersuite(&gid, DEFAULT_CIPHERSUITE)
                .unwrap()
        );
        assert!(
            !alice
                .own_leaf_advertises_ciphersuite(&gid, PQ_SUITE)
                .unwrap()
        );

        // Reopen Alice with [0x0001, 0x0020] while Bob remains classical-only [0x0001].
        drop(alice);
        let expanded = [DEFAULT_CIPHERSUITE, PQ_SUITE];
        let (mut alice, alice_storage, _) =
            open_multi_suite_on_path(&alice_db, b"ms-refresh-alice", &expanded);

        assert!(
            !alice
                .key_package_advertises_current_capabilities(&old_alice_kp)
                .unwrap(),
            "old 0x0001 KeyPackage must be stale once supported_ciphersuites expands"
        );
        let refreshed_kp = alice.fresh_key_package().unwrap();
        assert!(
            alice
                .key_package_advertises_current_capabilities(&refreshed_kp)
                .unwrap()
        );
        assert_eq!(
            parse_mls_key_package(&refreshed_kp)
                .leaf_node()
                .capabilities()
                .ciphersuites(),
            &[
                VerifiableCiphersuite::from(DEFAULT_CIPHERSUITE),
                VerifiableCiphersuite::from(PQ_SUITE),
            ]
        );

        // Existing group leaf is stale for ciphersuites without disturbing app_components contract.
        assert!(alice.own_leaf_ciphersuites_stale(&gid).unwrap());
        assert!(
            !alice
                .own_leaf_advertises_ciphersuite(&gid, PQ_SUITE)
                .unwrap()
        );
        assert!(
            alice
                .own_leaf_missing_app_components(&gid)
                .unwrap()
                .is_empty(),
            "own_leaf_missing_app_components keeps its AppComponentSet contract"
        );

        // SelfUpdate refreshes Alice's active leaf ciphersuites, preserving extensions,
        // and classical-only Bob ingests + communicates seamlessly.
        let SendResult::GroupEvolution {
            msg: refresh_commit,
            pending,
            ..
        } = alice
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution from SelfUpdate");
        };
        alice.confirm_published(pending).unwrap();
        assert!(!alice.own_leaf_ciphersuites_stale(&gid).unwrap());
        assert!(
            alice
                .own_leaf_advertises_ciphersuite(&gid, PQ_SUITE)
                .unwrap()
        );
        assert_eq!(
            load_mls_group(&alice_storage, &gid)
                .own_leaf_node()
                .unwrap()
                .capabilities()
                .ciphersuites(),
            &[
                VerifiableCiphersuite::from(DEFAULT_CIPHERSUITE),
                VerifiableCiphersuite::from(PQ_SUITE),
            ]
        );

        deliver_and_settle_commit(&mut bob, &gid, refresh_commit);
        exchange_message_and_self_update(
            &mut bob,
            &mut alice,
            &mut [],
            &gid,
            "classical-peer-still-ok",
            1_700_000_200,
        );

        // Dropping PQ_SUITE back to [0x0001] marks the leaf stale again and SelfUpdate removes it.
        drop(alice);
        let (mut alice, alice_storage, _) =
            open_multi_suite_on_path(&alice_db, b"ms-refresh-alice", &[DEFAULT_CIPHERSUITE]);
        assert!(alice.own_leaf_ciphersuites_stale(&gid).unwrap());
        assert!(
            alice
                .own_leaf_advertises_ciphersuite(&gid, PQ_SUITE)
                .unwrap()
        );
        let SendResult::GroupEvolution {
            msg: downgrade_commit,
            pending,
            ..
        } = alice
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution from SelfUpdate");
        };
        alice.confirm_published(pending).unwrap();
        assert!(!alice.own_leaf_ciphersuites_stale(&gid).unwrap());
        assert!(
            !alice
                .own_leaf_advertises_ciphersuite(&gid, PQ_SUITE)
                .unwrap()
        );
        assert_eq!(
            load_mls_group(&alice_storage, &gid)
                .own_leaf_node()
                .unwrap()
                .capabilities()
                .ciphersuites(),
            &[VerifiableCiphersuite::from(DEFAULT_CIPHERSUITE)]
        );
        deliver_and_settle_commit(&mut bob, &gid, downgrade_commit);
    }

    #[test]
    fn sibling_leaf_advertises_ciphersuite_reflects_device_group_self_update_and_preserves_tag() {
        let dir = tempfile::tempdir().unwrap();
        let primary_db = dir.path().join("primary.sqlite");
        let sibling_db = dir.path().join("sibling.sqlite");

        let (mut primary, _primary_storage, _) = open_multi_suite_on_path_with_components(
            &primary_db,
            b"shared-account",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID],
        );
        let (mut sibling, _sibling_storage, _) = open_multi_suite_on_path_with_components(
            &sibling_db,
            b"shared-account",
            &[DEFAULT_CIPHERSUITE],
            &[ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID],
        );

        let primary_slot: DeviceSlotId = [0x11; 32];
        let sibling_slot: DeviceSlotId = [0x22; 32];
        for (engine, slot) in [(&mut primary, primary_slot), (&mut sibling, sibling_slot)] {
            let mut lifecycle = KeyPackageLifecycleState::slot_only(hex::encode(slot));
            let _ = engine
                .stage_key_package_replacement_for_ciphersuite(
                    &mut lifecycle,
                    SystemWallClock.now(),
                    3600,
                    Vec::new(),
                    DEFAULT_CIPHERSUITE,
                )
                .unwrap();
            lifecycle.phase = MaintenancePhase::Complete;
            engine
                .promote_key_package_lifecycle_for_ciphersuite(&[], &lifecycle, DEFAULT_CIPHERSUITE)
                .unwrap();
        }
        let mut devices = std::collections::BTreeMap::new();
        devices.insert(
            primary_slot,
            DeviceEntryV1 {
                label: "Primary".into(),
                tag_signature_key: Some(
                    primary
                        .own_signature_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
                        .unwrap(),
                ),
                ..DeviceEntryV1::default()
            },
        );
        let mut roster = DeviceRosterV1 {
            leaf_tag_key: [0x79; 32].into(),
            devices,
            ..DeviceRosterV1::default()
        };

        let (device_gid, _) = primary
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "Device Group".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: DEVICE_ROSTER_COMPONENT_ID,
                        data: encode_device_roster_v1(&roster).unwrap(),
                    }],
                    initial_admins: vec![],
                },
                DEFAULT_CIPHERSUITE,
            )
            .unwrap();
        primary
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();

        let sibling_kp = sibling.fresh_key_package().unwrap();
        let sibling_kp_ref = hex::decode(
            cgka_engine::key_package_metadata(&sibling_kp)
                .unwrap()
                .key_package_ref_hex,
        )
        .unwrap();
        sibling
            .expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
                group_id: device_gid.clone(),
                sender_signature_key: primary.own_signature_key(),
                key_package_ref: sibling_kp_ref.clone(),
                expires_at: u64::MAX,
            })
            .unwrap();
        let sibling_entry = DeviceEntryV1 {
            label: "Sibling".into(),
            announced_key_package: Some(sibling_kp_ref),
            tag_signature_key: Some(
                sibling
                    .own_signature_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
                    .unwrap(),
            ),
            ..DeviceEntryV1::default()
        };
        roster.devices.insert(sibling_slot, sibling_entry.clone());
        let roster_update = encode_device_roster_update_v1(
            &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
                sibling_slot,
                sibling_entry,
            )])
            .unwrap(),
        )
        .unwrap();

        let SendResult::GroupEvolution {
            msg: _,
            welcomes,
            pending,
        } = primary
            .send(SendIntent::LinkDevice {
                group_id: device_gid.clone(),
                key_package: sibling_kp,
                roster_update,
                deliver_until: Timestamp(u64::MAX),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution from LinkDevice");
        };
        primary.confirm_published(pending).unwrap();
        let welcomes = seal_and_bind(&mut primary, &welcomes);
        assert_eq!(
            join_raw(&mut sibling, welcomes[0].clone()).unwrap(),
            device_gid
        );
        sibling
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();

        // Sibling self-updates while classical-only so its device-group leaf carries
        // a valid device tag for `sibling_slot` advertising only `0x0001`.
        let SendResult::GroupEvolution {
            msg: classical_tag_update,
            pending,
            ..
        } = sibling
            .send(SendIntent::SelfUpdate {
                group_id: device_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution from sibling classical SelfUpdate");
        };
        sibling.confirm_published(pending).unwrap();
        deliver_and_settle_commit(&mut primary, &device_gid, classical_tag_update);
        assert!(
            primary
                .sibling_leaf_advertises_ciphersuite(
                    &device_gid,
                    &roster,
                    &sibling_slot,
                    DEFAULT_CIPHERSUITE
                )
                .unwrap()
        );
        assert!(
            !primary
                .sibling_leaf_advertises_ciphersuite(&device_gid, &roster, &sibling_slot, PQ_SUITE)
                .unwrap()
        );

        // Reopen sibling with [0x0001, 0x0020] and self-update in the device group.
        drop(sibling);
        let (mut sibling, sibling_storage, _) = open_multi_suite_on_path_with_components(
            &sibling_db,
            b"shared-account",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID],
        );
        sibling
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();
        assert!(sibling.own_leaf_ciphersuites_stale(&device_gid).unwrap());
        let SendResult::GroupEvolution {
            msg: sibling_refresh,
            pending,
            ..
        } = sibling
            .send(SendIntent::SelfUpdate {
                group_id: device_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution from sibling SelfUpdate");
        };
        sibling.confirm_published(pending).unwrap();
        assert!(!sibling.own_leaf_ciphersuites_stale(&device_gid).unwrap());
        assert_eq!(
            device_tag_claim(
                load_mls_group(&sibling_storage, &device_gid)
                    .own_leaf_node()
                    .unwrap(),
                &roster
            ),
            DeviceTagClaim::Device(sibling_slot)
        );

        deliver_and_settle_commit(&mut primary, &device_gid, sibling_refresh);
        assert!(
            primary
                .sibling_leaf_advertises_ciphersuite(&device_gid, &roster, &sibling_slot, PQ_SUITE)
                .unwrap()
        );
        assert!(
            primary
                .sibling_leaf_advertises_ciphersuite(
                    &device_gid,
                    &roster,
                    &sibling_slot,
                    DEFAULT_CIPHERSUITE
                )
                .unwrap()
        );

        let pq_chat_reqs = primary
            .create_key_package_requirements_for_ciphersuite(
                &CreateGroupRequest {
                    name: "PQ Chat".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap();
        assert!(
            primary
                .sibling_leaf_supports(&device_gid, &roster, &sibling_slot, &pq_chat_reqs)
                .unwrap(),
            "0x0001 device-group leaf advertising 0x0020 must support 0x0020 chat requirements"
        );
    }

    #[test]
    fn pq_multi_suite_engine_hooks_track_independent_lifecycles_signature_keys_and_leaf_staleness()
    {
        use cgka_traits::DEFAULT_CIPHERSUITE_ID;
        use cgka_traits::storage::MaintenanceStorage as _;

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("alice.sqlite");

        // Start classical-only (`0x0001`), found a group, then reopen with `[0x0001, 0x0020]`.
        let (mut alice, _, _) = open_multi_suite_on_path_with_components(
            &db,
            b"alice-hooks",
            &[DEFAULT_CIPHERSUITE],
            &[],
        );
        let (gid, _) = alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "Own Leaf Stale".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                DEFAULT_CIPHERSUITE,
            )
            .unwrap();
        assert!(!alice.own_leaf_ciphersuites_stale(&gid).unwrap());
        drop(alice);

        let (mut alice, alice_storage, _) = open_multi_suite_on_path_with_components(
            &db,
            b"alice-hooks",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
        );
        let pq_id = u16::from(PQ_SUITE);
        assert_eq!(
            alice.supported_ciphersuite_ids(),
            vec![DEFAULT_CIPHERSUITE_ID, pq_id]
        );
        let ed_key = alice
            .own_signature_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
            .unwrap();
        let pq_key = alice.own_signature_key_for_ciphersuite(PQ_SUITE).unwrap();
        assert_ne!(ed_key, pq_key);
        let all_keys = alice.own_signature_keys().unwrap();
        assert!(all_keys.contains(&ed_key));
        assert!(all_keys.contains(&pq_key));

        // Leaf is stale until `SelfUpdate` advertises `0x0020`.
        assert!(alice.own_leaf_ciphersuites_stale(&gid).unwrap());
        assert!(
            !alice
                .own_leaf_advertises_ciphersuite_id(&gid, pq_id)
                .unwrap()
        );
        let SendResult::GroupEvolution { pending, .. } = alice
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected SelfUpdate");
        };
        alice.confirm_published(pending).unwrap();
        assert!(!alice.own_leaf_ciphersuites_stale(&gid).unwrap());
        assert!(
            alice
                .own_leaf_advertises_ciphersuite_id(&gid, pq_id)
                .unwrap()
        );

        // Stage & promote independent lifecycles for `0x0001` and `0x0020`.
        let mut primary = KeyPackageLifecycleState::slot_only("11".repeat(32));
        let kp_primary = alice
            .stage_key_package_replacement_for_ciphersuite_id(
                &mut primary,
                SystemWallClock.now(),
                3600,
                Vec::new(),
                DEFAULT_CIPHERSUITE_ID,
            )
            .unwrap();
        let pending_primary = primary.pending_replacement.take().unwrap();
        primary.current_key_package = Some(pending_primary.key_package);
        primary.current_key_package_ref = Some(pending_primary.key_package_ref);
        primary.phase = MaintenancePhase::Complete;
        alice
            .promote_key_package_lifecycle_for_ciphersuite_id(&[], &primary, DEFAULT_CIPHERSUITE_ID)
            .unwrap();

        let mut secondary = KeyPackageLifecycleState::slot_only("22".repeat(32));
        let kp_pq = alice
            .stage_key_package_replacement_for_ciphersuite_id(
                &mut secondary,
                SystemWallClock.now(),
                3600,
                Vec::new(),
                pq_id,
            )
            .unwrap();
        let pending_pq = secondary.pending_replacement.take().unwrap();
        secondary.current_key_package = Some(pending_pq.key_package);
        secondary.current_key_package_ref = Some(pending_pq.key_package_ref);
        secondary.phase = MaintenancePhase::Complete;
        alice
            .promote_key_package_lifecycle_for_ciphersuite_id(&[], &secondary, pq_id)
            .unwrap();

        assert!(
            alice
                .key_package_advertises_current_capabilities_for_ciphersuite_id(
                    &kp_primary,
                    DEFAULT_CIPHERSUITE_ID
                )
                .unwrap()
        );
        assert!(
            alice
                .key_package_advertises_current_capabilities_for_ciphersuite_id(&kp_pq, pq_id)
                .unwrap()
        );
        assert!(
            !alice
                .key_package_advertises_current_capabilities_for_ciphersuite_id(&kp_pq, 0x0021)
                .unwrap()
        );
        assert_eq!(
            alice_storage.list_key_package_lifecycles().unwrap().len(),
            2
        );
        let pq_ref = secondary.current_key_package_ref.clone().unwrap();
        let pq_kp_ref = key_package_ref_of(&kp_pq);
        drop(alice);

        // Reopen classical-only and retire the expired `0x0020` KeyPackage material.
        let (mut classical_only, storage_after, _) = open_multi_suite_on_path_with_components(
            &db,
            b"alice-hooks",
            &[DEFAULT_CIPHERSUITE],
            &[],
        );
        // Persisted PQ signature key remains known across downgrade via `account_device_signer`.
        let remembered_keys = classical_only.own_signature_keys().unwrap();
        assert!(remembered_keys.contains(&ed_key));
        assert!(remembered_keys.contains(&pq_key));
        let mut cleared_secondary = secondary.clone();
        cleared_secondary.current_key_package = None;
        cleared_secondary.current_key_package_ref = None;
        classical_only
            .retire_key_package_lifecycle_material(
                &[(Some(pq_ref), kp_pq)],
                &cleared_secondary,
                pq_id,
            )
            .unwrap();
        let remaining_bundle: Option<KeyPackageBundle> =
            OpenMlsStorageProvider::key_package(storage_after.mls_storage(), &pq_kp_ref).unwrap();
        assert!(
            remaining_bundle.is_none(),
            "expired disabled 0x0020 bundle must be deleted"
        );
    }

    #[test]
    fn pq_device_group_tags_classical_and_pq_chat_groups_and_private_kps() {
        let dir = tempfile::tempdir().unwrap();
        let phone_db = dir.path().join("phone-pq-dg.sqlite");
        let laptop_db = dir.path().join("laptop-pq-dg.sqlite");
        let suites = [DEFAULT_CIPHERSUITE, PQ_SUITE];
        let components = [
            NOSTR_ROUTING_COMPONENT_ID,
            ACCOUNT_DEVICES_COMPONENT_ID,
            DEVICE_ROSTER_COMPONENT_ID,
        ];

        let (mut phone, phone_storage, _) = open_multi_suite_on_path_with_components(
            &phone_db,
            b"pq-dg-acct",
            &suites,
            &components,
        );
        let (mut laptop, laptop_storage, _) = open_multi_suite_on_path_with_components(
            &laptop_db,
            b"pq-dg-acct",
            &suites,
            &components,
        );

        // Populate ONLY canonical `0x0001` KeyPackage lifecycles to verify
        // `own_device_slot` resolves `d_primary` even under a `0x0020` device group.
        let phone_slot: DeviceSlotId = [0x11; 32];
        let laptop_slot: DeviceSlotId = [0x22; 32];
        for (engine, slot) in [(&mut phone, phone_slot), (&mut laptop, laptop_slot)] {
            let mut lifecycle = KeyPackageLifecycleState::slot_only(hex::encode(slot));
            let _ = engine
                .stage_key_package_replacement_for_ciphersuite(
                    &mut lifecycle,
                    SystemWallClock.now(),
                    3600,
                    Vec::new(),
                    DEFAULT_CIPHERSUITE,
                )
                .unwrap();
            lifecycle.phase = MaintenancePhase::Complete;
            engine
                .promote_key_package_lifecycle_for_ciphersuite(&[], &lifecycle, DEFAULT_CIPHERSUITE)
                .unwrap();
        }

        let phone_pq_sig_key = phone.own_signature_key_for_ciphersuite(PQ_SUITE).unwrap();
        let laptop_pq_sig_key = laptop.own_signature_key_for_ciphersuite(PQ_SUITE).unwrap();
        assert!(phone_pq_sig_key.len() > 255);
        assert!(laptop_pq_sig_key.len() > 255);

        let laptop_dg_kp = laptop.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let laptop_dg_kp_ref = key_package_ref_of(&laptop_dg_kp).as_slice().to_vec();

        let mut devices = std::collections::BTreeMap::new();
        devices.insert(
            phone_slot,
            DeviceEntryV1 {
                label: "Phone PQ".into(),
                linked_at: 1,
                tag_signature_key: Some(phone_pq_sig_key.clone()),
                ..DeviceEntryV1::default()
            },
        );
        let mut roster = DeviceRosterV1 {
            leaf_tag_key: [0x91; 32].into(),
            devices,
            ..DeviceRosterV1::default()
        };
        let laptop_entry = DeviceEntryV1 {
            label: "Laptop PQ".into(),
            linked_at: 1,
            linked_by: Some(phone_slot),
            announced_key_package: Some(laptop_dg_kp_ref.clone()),
            tag_signature_key: Some(laptop_pq_sig_key.clone()),
            ..DeviceEntryV1::default()
        };
        let add_laptop_update = encode_device_roster_update_v1(
            &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
                laptop_slot,
                laptop_entry.clone(),
            )])
            .unwrap(),
        )
        .unwrap();

        let chosen_dg_id = GroupId::new(vec![0xd9; 16]);
        let (device_gid, create_result) = phone
            .create_group_with_chosen_id_and_ciphersuite_and_audit_context(
                CreateGroupRequest {
                    name: String::new(),
                    description: String::new(),
                    members: vec![laptop_dg_kp],
                    required_features: vec![],
                    app_components: vec![
                        AppComponentData {
                            component_id: NOSTR_ROUTING_COMPONENT_ID,
                            data: encode_nostr_routing_v1(&NostrRoutingV1 {
                                nostr_group_id: [0x77; 32],
                                relays: vec!["wss://relay.example".into()],
                            })
                            .unwrap(),
                        },
                        AppComponentData {
                            component_id: DEVICE_ROSTER_COMPONENT_ID,
                            data: encode_device_roster_v1(&roster).unwrap(),
                        },
                    ],
                    initial_admins: vec![],
                },
                chosen_dg_id.clone(),
                PQ_SUITE,
                Some(add_laptop_update),
                Timestamp(u64::MAX),
                None,
            )
            .unwrap();
        assert_eq!(device_gid, chosen_dg_id);
        assert_eq!(phone.group_ciphersuite(&device_gid).unwrap(), PQ_SUITE);

        roster.devices.insert(laptop_slot, laptop_entry);
        let founder_made = phone.made_device_links(&device_gid, &roster).unwrap();
        assert!(founder_made.contains(&phone_slot));
        assert!(!founder_made.contains(&laptop_slot));

        let SendResult::FoundingGroupCreated { welcomes } = create_result else {
            panic!("expected FoundingGroupCreated");
        };
        laptop
            .expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
                group_id: device_gid.clone(),
                sender_signature_key: phone_pq_sig_key.clone(),
                key_package_ref: laptop_dg_kp_ref,
                expires_at: u64::MAX,
            })
            .unwrap();
        let sealed_welcomes = seal_and_bind(&mut phone, &welcomes);
        assert_eq!(
            join_raw(&mut laptop, sealed_welcomes[0].clone()).unwrap(),
            device_gid
        );
        assert_eq!(laptop.group_ciphersuite(&device_gid).unwrap(), PQ_SUITE);

        phone
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();
        laptop
            .set_device_tag_group(Some(device_gid.clone()))
            .unwrap();

        // Laptop's first SelfUpdate in the PQ device group tags its ML-DSA-44
        // leaf and completes its link.
        let SendResult::GroupEvolution {
            msg: laptop_dg_update,
            pending,
            ..
        } = laptop
            .send(SendIntent::SelfUpdate {
                group_id: device_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution from laptop SelfUpdate");
        };
        laptop.confirm_published(pending).unwrap();
        deliver_and_settle_commit(&mut phone, &device_gid, laptop_dg_update);

        let both_made = phone.made_device_links(&device_gid, &roster).unwrap();
        assert!(both_made.contains(&phone_slot));
        assert!(both_made.contains(&laptop_slot));

        let laptop_dg_leaf = load_mls_group(&laptop_storage, &device_gid)
            .own_leaf_node()
            .unwrap()
            .clone();
        assert_eq!(
            device_tag_claim(&laptop_dg_leaf, &roster),
            DeviceTagClaim::Unclaimed,
            "default 0x0001 verifier must reject PQ device-group tag"
        );
        assert_eq!(
            device_tag_claim_for_ciphersuite(&laptop_dg_leaf, &roster, PQ_SUITE),
            DeviceTagClaim::Device(laptop_slot)
        );
        assert_eq!(
            phone
                .member_device_tag_claim(
                    &device_gid,
                    phone.epoch(&device_gid).unwrap(),
                    load_mls_group(&laptop_storage, &device_gid)
                        .own_leaf_index()
                        .u32(),
                    &roster
                )
                .unwrap(),
            Some(DeviceTagClaim::Device(laptop_slot))
        );

        let remembered = [
            RosterTagKey {
                slot: phone_slot,
                tag_signature_key: phone_pq_sig_key.clone(),
                held_as_removed: false,
            },
            RosterTagKey {
                slot: laptop_slot,
                tag_signature_key: laptop_pq_sig_key.clone(),
                held_as_removed: false,
            },
        ];
        let now = SystemWallClock.now().0;
        let phone_account = phone.self_id();
        let phone_routing = |route_byte: u8| AppComponentData {
            component_id: NOSTR_ROUTING_COMPONENT_ID,
            data: encode_nostr_routing_v1(&NostrRoutingV1 {
                nostr_group_id: [route_byte; 32],
                relays: vec!["wss://relay.example".into()],
            })
            .unwrap(),
        };

        // Under the PQ (0x0020) device group, both a classical (0x0001) chat
        // and a PQ (0x0020) chat carry verifiable ML-DSA-44-signed device tags.
        for (chat_idx, chat_suite) in [DEFAULT_CIPHERSUITE, PQ_SUITE].into_iter().enumerate() {
            let before_issued = laptop.issued_private_key_packages().unwrap();
            assert_eq!(
                laptop
                    .issue_private_key_packages_for_ciphersuite(
                        &phone_slot,
                        1,
                        None,
                        now,
                        chat_suite
                    )
                    .unwrap(),
                1
            );
            let issued_record = laptop
                .issued_private_key_packages()
                .unwrap()
                .into_iter()
                .find(|record| !before_issued.contains(record))
                .expect("newly issued private key package");
            let laptop_chat_kp = KeyPackage::new(issued_record.key_package)
                .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
            assert!(
                validate_received_private_key_package(
                    &laptop_chat_kp,
                    &phone_account,
                    &roster,
                    &laptop_slot,
                    now
                )
                .is_err(),
                "default 0x0001 verifier must not accept PQ-device-group-tagged KeyPackage"
            );
            validate_received_private_key_package_for_ciphersuite(
                &laptop_chat_kp,
                &phone_account,
                &roster,
                &laptop_slot,
                now,
                PQ_SUITE,
            )
            .expect("explicit PQ device group verifier must accept tagged KeyPackage");

            let (chat_gid, _) = phone
                .create_group_with_ciphersuite(
                    CreateGroupRequest {
                        name: format!("Chat {chat_idx}"),
                        description: String::new(),
                        members: vec![],
                        required_features: vec![],
                        app_components: vec![phone_routing(0x50 + chat_idx as u8)],
                        initial_admins: vec![],
                    },
                    chat_suite,
                )
                .unwrap();
            let SendResult::GroupEvolution { pending, .. } = phone
                .send(SendIntent::AddOwnAccountDevices {
                    group_id: chat_gid.clone(),
                    siblings: vec![SiblingKeyPackage {
                        slot: laptop_slot,
                        key_package: laptop_chat_kp,
                    }],
                    forwarded: Default::default(),
                })
                .unwrap()
            else {
                panic!("expected GroupEvolution on AddOwnAccountDevices");
            };
            phone.confirm_published(pending).unwrap();

            let owed = phone.owed_sibling_welcomes(Timestamp(now)).unwrap();
            let owed_for_chat = owed
                .into_iter()
                .find(|w| w.group_id == chat_gid)
                .expect("owed sibling Welcome for chat");
            let sw =
                cgka_engine::private_key_packages::SiblingWelcome::decode(&owed_for_chat.content)
                    .unwrap();
            let sw_id = sha256_id(&owed_for_chat.content);
            assert!(laptop.join_sibling_welcome(&sw_id, &sw, None).is_ok());

            let chat_epoch_before = laptop.epoch(&chat_gid).unwrap();
            let laptop_chat_leaf_idx = load_mls_group(&laptop_storage, &chat_gid)
                .own_leaf_index()
                .u32();
            assert_eq!(
                phone
                    .member_device_tag_claim(
                        &chat_gid,
                        chat_epoch_before,
                        laptop_chat_leaf_idx,
                        &roster
                    )
                    .unwrap(),
                Some(DeviceTagClaim::Device(laptop_slot))
            );

            // Advance epoch via laptop SelfUpdate so historical anchor rewind is exercised.
            let SendResult::GroupEvolution {
                msg: chat_update,
                pending,
                ..
            } = laptop
                .send(SendIntent::SelfUpdate {
                    group_id: chat_gid.clone(),
                })
                .unwrap()
            else {
                panic!("expected GroupEvolution from laptop chat SelfUpdate");
            };
            laptop.confirm_published(pending).unwrap();
            deliver_and_settle_commit(&mut phone, &chat_gid, chat_update);

            let chat_epoch_after = phone.epoch(&chat_gid).unwrap();
            assert!(chat_epoch_after.0 > chat_epoch_before.0);
            assert_eq!(
                phone
                    .member_device_tag_claim(
                        &chat_gid,
                        chat_epoch_after,
                        laptop_chat_leaf_idx,
                        &roster
                    )
                    .unwrap(),
                Some(DeviceTagClaim::Device(laptop_slot))
            );
            assert_eq!(
                phone
                    .member_device_tag_claim_at(
                        &chat_gid,
                        chat_epoch_before,
                        laptop_chat_leaf_idx,
                        &roster
                    )
                    .unwrap(),
                Some(DeviceTagClaim::Device(laptop_slot))
            );

            let leaf_claims = phone.own_account_leaf_claims(&chat_gid, &roster).unwrap();
            assert_eq!(leaf_claims.len(), 1);
            assert_eq!(leaf_claims[0].1, DeviceTagClaim::Device(laptop_slot));

            let owned_leaves = phone
                .own_device_leaves(&chat_gid, &roster, &laptop_slot, None)
                .unwrap();
            assert_eq!(owned_leaves.len(), 1);

            let tagged_by = phone
                .own_account_leaves_tagged_by(&chat_gid, &roster.leaf_tag_key, &remembered)
                .unwrap();
            assert_eq!(tagged_by.len(), 1);
            assert_eq!(tagged_by[0].1, laptop_slot);

            let _ = phone_storage;
        }

        // In the 0x0020 device group, `sibling_leaf_advertised_ciphersuites` and
        // cross-suite `sibling_leaf_supports` work using ML-DSA-44 tag verification.
        let advertised = phone
            .sibling_leaf_advertised_ciphersuites(&device_gid, &roster, &laptop_slot)
            .unwrap();
        assert_eq!(
            advertised,
            vec![u16::from(DEFAULT_CIPHERSUITE), u16::from(PQ_SUITE)]
        );
        for target_suite in [DEFAULT_CIPHERSUITE, PQ_SUITE] {
            let reqs = phone
                .create_key_package_requirements_for_ciphersuite(
                    &CreateGroupRequest {
                        name: "Cross-suite".into(),
                        description: String::new(),
                        members: vec![],
                        required_features: vec![],
                        app_components: vec![],
                        initial_admins: vec![],
                    },
                    target_suite,
                )
                .unwrap();
            assert!(
                phone
                    .sibling_leaf_supports(&device_gid, &roster, &laptop_slot, &reqs)
                    .unwrap()
            );
        }
    }

    #[test]
    fn engine_history_keys_isolate_classical_and_pq_suites_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("history-suites.sqlite");
        let (sender, _, _) = open_multi_suite_on_path(
            &dir.path().join("sender.sqlite"),
            b"sender",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
        );

        let (classical_pub, pq_pub) = {
            let (receiver, _, _) =
                open_multi_suite_on_path(&db, b"alice-history", &[DEFAULT_CIPHERSUITE, PQ_SUITE]);
            let classical_pub = receiver
                .history_public_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
                .unwrap();
            let pq_pub = receiver
                .history_public_key_for_ciphersuite(PQ_SUITE)
                .unwrap();
            assert_eq!(classical_pub.len(), 32);
            assert_eq!(pq_pub.len(), 1_216);
            assert_eq!(
                receiver
                    .history_public_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
                    .unwrap(),
                classical_pub
            );
            assert_eq!(
                receiver
                    .history_public_key_for_ciphersuite(PQ_SUITE)
                    .unwrap(),
                pq_pub
            );
            (classical_pub, pq_pub)
        };

        let ctx = b"marmot history delivery v1";
        let payload = [0x5a; 64];
        let sealed_classical = sender
            .seal_history_for_ciphersuite(&classical_pub, ctx, &payload, DEFAULT_CIPHERSUITE)
            .unwrap()
            .unwrap();
        let sealed_pq = sender
            .seal_history_for_ciphersuite(&pq_pub, ctx, &payload, PQ_SUITE)
            .unwrap()
            .unwrap();
        assert_eq!(sealed_classical.len(), 115);
        assert_eq!(sealed_pq.len(), 1_204);

        let (reopened, _, _) =
            open_multi_suite_on_path(&db, b"alice-history", &[DEFAULT_CIPHERSUITE, PQ_SUITE]);
        assert_eq!(
            reopened
                .history_public_key_for_ciphersuite(DEFAULT_CIPHERSUITE)
                .unwrap(),
            classical_pub
        );
        assert_eq!(
            reopened
                .history_public_key_for_ciphersuite(PQ_SUITE)
                .unwrap(),
            pq_pub
        );
        assert_eq!(
            reopened
                .open_history_for_ciphersuite(ctx, &sealed_classical, DEFAULT_CIPHERSUITE)
                .unwrap()
                .unwrap()
                .as_slice(),
            &payload
        );
        assert_eq!(
            reopened
                .open_history_for_ciphersuite(ctx, &sealed_pq, PQ_SUITE)
                .unwrap()
                .unwrap()
                .as_slice(),
            &payload
        );
        // Cross-suite open fails closed with None.
        assert_eq!(
            reopened
                .open_history_for_ciphersuite(ctx, &sealed_pq, DEFAULT_CIPHERSUITE)
                .unwrap(),
            None
        );
        assert_eq!(
            reopened
                .open_history_for_ciphersuite(ctx, &sealed_classical, PQ_SUITE)
                .unwrap(),
            None
        );
    }
}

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
        NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, REINIT_MAX_OFFER_LIFETIME_SECS,
        REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS, decode_components_list, default_group_components,
        encode_device_roster_update_v1, encode_device_roster_v1, encode_nostr_routing_v1,
    };
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    use cgka_traits::engine::{
        CgkaEngine as _, CreateGroupRequest, GroupEvent, GroupHydrationQuarantineReason,
        KeyPackage, SendIntent, SendResult, SiblingKeyPackage,
    };
    use cgka_traits::ingest::{InboundResourceLimit, IngestOutcome, InputRejectionCategory};
    use cgka_traits::maintenance::{
        GroupMaintenanceState, KeyPackageLifecycleState, MaintenancePhase, ReInitCandidate,
        SystemWallClock, WallClock,
    };
    use cgka_traits::storage::{
        DeviceGroupWelcomeExpectation, PrivateKeyPackageKind, RosterTagKey, StorageProvider as _,
        WelcomeStorage as _,
    };
    use cgka_traits::types::{EpochId, GroupId};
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
        ingest_raw, join_raw, raw_seal, raw_unseal, raw_welcome_message, seal_and_bind,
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

    /// A device that can join a post-quantum device group: one whose
    /// leaves carry the v3 account proof (`0x8011`) the group's link profile
    /// requires (marmot#565, "Link profile").
    fn open_pq_device_group_member(
        path: &Path,
        seed: &[u8],
        suites: &[Ciphersuite],
        extra_app_components: &[u16],
    ) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
        let storage = SqliteAccountStorage::open_encrypted(path, &db_key()).unwrap();
        let engine = pq_device_group_member(
            storage.clone(),
            seed,
            suites,
            extra_app_components,
            cgka_engine::feature_registry::FeatureRegistry::new(),
        );
        (engine, storage)
    }

    fn pq_device_group_member(
        storage: SqliteAccountStorage,
        seed: &[u8],
        suites: &[Ciphersuite],
        extra_app_components: &[u16],
        registry: cgka_engine::feature_registry::FeatureRegistry,
    ) -> Engine<SqliteAccountStorage> {
        EngineBuilder::new(storage)
            .identity(valid_identity(seed))
            .account_identity_proof_signer(support::proof_signer(seed))
            .account_identity_proof_v3_signer(support::v3_proof_signer(seed))
            .feature_registry(registry)
            .supported_app_components(
                default_group_components()
                    .into_iter()
                    .chain(extra_app_components.iter().copied()),
            )
            .peeler(Box::new(MockPeeler))
            .supported_ciphersuites(suites.iter().copied())
            .build()
            .unwrap()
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

        let (mut phone, phone_storage) =
            open_pq_device_group_member(&phone_db, b"pq-dg-acct", &suites, &components);
        let (mut laptop, laptop_storage) =
            open_pq_device_group_member(&laptop_db, b"pq-dg-acct", &suites, &components);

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

    /// A new device that confirmed a `0x0020` link joins only a device group
    /// whose rules require the post-quantum link profile: the v3 account
    /// proof (`0x8011`), account-devices (`0x800d`) and the roster (`0x800e`).
    /// Leaves advertising a component do not stand in for the group requiring
    /// it. A refused Welcome leaves the expectation for the right one
    /// (mdk#4292, marmot#565 "Link profile").
    #[test]
    fn pq_device_group_welcome_requires_the_link_profile() {
        use cgka_traits::app_components::{
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
        };
        use cgka_traits::capabilities::{
            Capability, CapabilityRequirement, Feature, RequirementLevel,
        };
        use cgka_traits::storage::DeviceGroupWelcomeStorage as _;

        const REQUIRE_V2_PROOF: Feature = Feature("require-v2-proof");
        let open = |seed: &[u8], components: &[u16]| {
            let mut registry = cgka_engine::feature_registry::FeatureRegistry::new();
            registry.register(
                REQUIRE_V2_PROOF,
                CapabilityRequirement {
                    requires: Capability::AppComponent(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
                    level: RequirementLevel::Optional,
                    description: "found on {0x8009} although every leaf offers 0x8011",
                },
            );
            let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
            let engine = pq_device_group_member(
                storage.clone(),
                seed,
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                components,
                registry,
            );
            (engine, storage)
        };
        let profile = [
            NOSTR_ROUTING_COMPONENT_ID,
            ACCOUNT_DEVICES_COMPONENT_ID,
            DEVICE_ROSTER_COMPONENT_ID,
        ];
        let without_account_devices = [NOSTR_ROUTING_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID];
        // Each phone founds the device group under the confirmed id at
        // `0x0020`, adding the laptop by its confirmed KeyPackage.
        let found = |phone: &mut Engine<SqliteAccountStorage>,
                     laptop_key_package: &KeyPackage,
                     required_features: Vec<Feature>| {
            let laptop_slot: DeviceSlotId = [0x22; 32];
            let roster = DeviceRosterV1 {
                leaf_tag_key: [0x91; 32].into(),
                devices: [(
                    [0x11; 32],
                    DeviceEntryV1 {
                        label: "Phone".into(),
                        linked_at: 1,
                        tag_signature_key: Some(
                            phone.own_signature_key_for_ciphersuite(PQ_SUITE).unwrap(),
                        ),
                        ..DeviceEntryV1::default()
                    },
                )]
                .into(),
                ..DeviceRosterV1::default()
            };
            let add_laptop = encode_device_roster_update_v1(
                &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
                    laptop_slot,
                    DeviceEntryV1 {
                        label: "Laptop".into(),
                        linked_at: 1,
                        linked_by: Some([0x11; 32]),
                        announced_key_package: Some(
                            key_package_ref_of(laptop_key_package).as_slice().to_vec(),
                        ),
                        tag_signature_key: Some(
                            parse_mls_key_package(laptop_key_package)
                                .leaf_node()
                                .signature_key()
                                .as_slice()
                                .to_vec(),
                        ),
                        ..DeviceEntryV1::default()
                    },
                )])
                .unwrap(),
            )
            .unwrap();
            let (gid, created) = phone
                .create_group_with_chosen_id_and_ciphersuite_and_audit_context(
                    CreateGroupRequest {
                        name: String::new(),
                        description: String::new(),
                        members: vec![laptop_key_package.clone()],
                        required_features,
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
                    GroupId::new(vec![0xd9; 16]),
                    PQ_SUITE,
                    Some(add_laptop),
                    Timestamp(u64::MAX),
                    None,
                )
                .unwrap();
            let required = phone.group_record(&gid).unwrap().required_capabilities;
            let SendResult::FoundingGroupCreated { welcomes } = created else {
                panic!("expected FoundingGroupCreated");
            };
            (
                gid,
                required.app_components,
                seal_and_bind(phone, &welcomes).remove(0),
            )
        };

        // The laptop's leaf advertises the whole profile.
        let (mut laptop, laptop_storage) = open(b"pq-link-profile", &profile);
        let key_package = laptop.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let (mut phone, _) = open(b"pq-link-profile", &profile);
        let expect_from = |laptop: &mut Engine<SqliteAccountStorage>,
                           phone: &Engine<SqliteAccountStorage>| {
            laptop
                .expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
                    group_id: GroupId::new(vec![0xd9; 16]),
                    sender_signature_key: phone
                        .own_signature_key_for_ciphersuite(PQ_SUITE)
                        .unwrap(),
                    key_package_ref: key_package_ref_of(&key_package).as_slice().to_vec(),
                    expires_at: u64::MAX,
                })
                .unwrap();
        };
        let (mut phone_without_account_devices, _) =
            open(b"pq-link-profile", &without_account_devices);
        let refused_cases = [
            (
                &mut phone,
                vec![REQUIRE_V2_PROOF],
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ),
            (
                &mut phone_without_account_devices,
                vec![],
                ACCOUNT_DEVICES_COMPONENT_ID,
            ),
        ];
        for (founder, required_features, omitted) in refused_cases {
            expect_from(&mut laptop, &*founder);
            let (gid, required, welcome) = found(founder, &key_package, required_features);
            assert!(required.contains(DEVICE_ROSTER_COMPONENT_ID));
            assert!(
                !required.contains(omitted),
                "founded without {omitted:#06x}"
            );
            let joined = join_raw(&mut laptop, welcome);
            assert!(
                matches!(joined, Err(EngineError::UnexpectedDeviceGroupWelcome)),
                "a group founded without {omitted:#06x} must be refused: {joined:?}"
            );
            assert!(laptop.epoch(&gid).is_err(), "no group joined");
            assert!(
                laptop_storage
                    .device_group_welcome_expectation(&gid)
                    .unwrap()
                    .is_some(),
                "the expectation waits for the right Welcome"
            );
        }

        // The phone that founds on the whole profile is admitted.
        let (mut phone, _) = open(b"pq-link-profile", &profile);
        expect_from(&mut laptop, &phone);
        let (gid, required, welcome) = found(&mut phone, &key_package, vec![]);
        assert!(required.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
        assert_eq!(join_raw(&mut laptop, welcome).unwrap(), gid);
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

    #[derive(Clone)]
    struct FixedWallClock(Arc<std::sync::atomic::AtomicU64>);

    impl FixedWallClock {
        fn at(ts: u64) -> Self {
            Self(Arc::new(std::sync::atomic::AtomicU64::new(ts)))
        }

        fn set(&self, ts: u64) {
            self.0.store(ts, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl WallClock for FixedWallClock {
        fn now(&self) -> Timestamp {
            Timestamp(self.0.load(std::sync::atomic::Ordering::SeqCst))
        }

        fn now_ms(&self) -> u64 {
            self.0
                .load(std::sync::atomic::Ordering::SeqCst)
                .saturating_mul(1_000)
        }
    }

    fn open_reinit_client(
        path: Option<&Path>,
        seed: &[u8],
        suites: &[Ciphersuite],
        extra_app_components: &[u16],
        clock: FixedWallClock,
    ) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
        open_reinit_client_with_block_checker(path, seed, suites, extra_app_components, clock, None)
    }

    fn open_reinit_client_with_block_checker(
        path: Option<&Path>,
        seed: &[u8],
        suites: &[Ciphersuite],
        extra_app_components: &[u16],
        clock: FixedWallClock,
        block_checker: Option<Arc<dyn cgka_traits::peeler::WelcomeAuthorBlockChecker>>,
    ) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
        let storage = match path {
            Some(db_path) => SqliteAccountStorage::open_encrypted(db_path, &db_key()).unwrap(),
            None => SqliteAccountStorage::in_memory_for_test().unwrap(),
        };
        let (proof_signer, _) = RecordingProofSigner::new(seed);
        let mut components: std::collections::BTreeSet<u16> = default_group_components();
        components.insert(cgka_traits::app_components::NOSTR_ROUTING_COMPONENT_ID);
        components.insert(cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID);
        components.extend(extra_app_components.iter().copied());
        let mut builder = EngineBuilder::new(storage.clone())
            .identity(valid_identity(seed))
            .account_identity_proof_signer(proof_signer)
            .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
            .supported_app_components(components.into_iter().collect::<Vec<_>>())
            .maintenance_sources(
                Arc::new(clock),
                Arc::new(cgka_traits::maintenance::OsEntropy),
            )
            .peeler(Box::new(MockPeeler))
            .supported_ciphersuites(suites.iter().copied());
        if let Some(checker) = block_checker {
            builder = builder.welcome_author_block_checker(checker);
        }
        (builder.build().unwrap(), storage)
    }

    fn extract_latest_reinit_request(
        engine: &mut Engine<SqliteAccountStorage>,
        gid: &GroupId,
    ) -> (cgka_traits::MemberId, u32, MarmotAppEvent) {
        engine
            .drain_events()
            .into_iter()
            .rev()
            .find_map(|ev| match ev {
                GroupEvent::MessageReceived {
                    group_id,
                    sender,
                    sender_leaf_index,
                    payload,
                    ..
                } if group_id == *gid => {
                    let app = MarmotAppEvent::decode(&payload).ok()?;
                    (app.kind == cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST)
                        .then(|| (sender, sender_leaf_index.expect("sender leaf index"), app))
                }
                _ => None,
            })
            .expect("expected kind 462 request event")
    }

    /// Phase 2 of `old_gid` with the ratchet tree inline, or by reference to
    /// a blob whose Blossom upload the test stands in for.
    fn complete_reinit_phase2(
        creator: &mut Engine<SqliteAccountStorage>,
        old_gid: &GroupId,
        inline_ratchet_tree: bool,
    ) -> cgka_engine::reinit::ReInitPhase2Output {
        if inline_ratchet_tree {
            return creator.complete_reinit_phase2(old_gid).unwrap();
        }
        let prepared = creator.prepare_reinit_phase2_reference(old_gid).unwrap();
        let blob_sha256 = *prepared.blob_sha256();
        let locator =
            cgka_traits::ratchet_tree_reference::RatchetTreeLocator::canonical_blossom_v1(
                "https://blossom.test",
                &blob_sha256,
            )
            .unwrap();
        creator
            .attach_staged_ratchet_tree_locators(&blob_sha256, &[locator])
            .unwrap();
        creator
            .commit_prepared_reinit_phase2(prepared, None)
            .unwrap()
    }

    fn seal_reinit_welcome_bundle(
        creator: &mut Engine<SqliteAccountStorage>,
        outbound: &cgka_traits::OutboundWelcome,
        created_at: Timestamp,
    ) -> (TransportMessage, cgka_traits::ingest::PeeledMessage) {
        // Bind as a session does, releasing any external tree blob the
        // Welcome's row waits on.
        let releases: Vec<([u8; 32], u64, u64)> = creator
            .list_outbound_ratchet_tree_blob_metadata(None, None)
            .unwrap()
            .into_iter()
            .filter(|blob| {
                blob.state
                    != cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Condemned
            })
            .map(|blob| (blob.blob_sha256, created_at.0, created_at.0 + 86_400))
            .collect();
        let bound = cgka_traits::engine::SealedWelcome {
            local_id: outbound.local_id.clone(),
            rewrap_material: None,
            message: raw_seal(outbound),
        };
        creator
            .bind_sealed_ratchet_tree_welcomes(std::slice::from_ref(&bound), &releases, None)
            .unwrap();
        let mut sealed = bound.message;
        let meta = outbound
            .metadata
            .as_ref()
            .expect("reinit OutboundWelcome carries metadata");
        let peeled = if let Some(pq_wrap) = meta.pq_wrap.as_ref() {
            sealed.timestamp = created_at;
            cgka_traits::ingest::PeeledMessage {
                id: sealed.id.clone(),
                group_id: None,
                sender: None,
                content: cgka_traits::ingest::PeeledContent::Welcome {
                    created_at: None,
                    bytes: sealed.payload.clone(),
                    key_package_event_id: None,
                    key_package_ref: None,
                    ratchet_tree_reference: None,
                    pq_welcome: Some(cgka_traits::ingest::PqWelcomeProvenance {
                        delivery_kind: pq_wrap.delivery_kind,
                        key_package_ref: pq_wrap.key_package_ref.clone(),
                    }),
                },
                origin: sealed.clone(),
            }
        } else {
            sealed.timestamp = created_at;
            let kp_ref = meta
                .key_package_ref
                .clone()
                .expect("legacy reinit OutboundWelcome carries i-tag key_package_ref");
            cgka_traits::ingest::PeeledMessage {
                id: sealed.id.clone(),
                group_id: None,
                sender: Some(creator.self_id()),
                content: cgka_traits::ingest::PeeledContent::Welcome {
                    created_at: Some(created_at),
                    bytes: sealed.payload.clone(),
                    key_package_event_id: None,
                    key_package_ref: Some(kp_ref),
                    ratchet_tree_reference: None,
                    pq_welcome: None,
                },
                origin: sealed.clone(),
            }
        };
        (sealed, peeled)
    }

    fn deliver_reinit_welcome(
        peer: &mut Engine<SqliteAccountStorage>,
        msg: TransportMessage,
        peeled: cgka_traits::ingest::PeeledMessage,
        ratchet_tree: Option<&[u8]>,
    ) -> IngestOutcome {
        assert_eq!(
            peer.ingest(msg.clone()).unwrap(),
            IngestOutcome::InboxSealed
        );
        peer.ingest_unsealed_with_ratchet_tree(msg, Ok(peeled), ratchet_tree)
            .unwrap()
    }

    fn exchange_kind_462_463(
        requester: &mut Engine<SqliteAccountStorage>,
        gid: &GroupId,
        request_id: Option<String>,
        peers: &mut [&mut Engine<SqliteAccountStorage>],
    ) {
        let SendResult::ApplicationMessage { msg: req_msg, .. } = requester
            .send_reinit_key_package_request(gid, PQ_SUITE, request_id)
            .unwrap()
        else {
            panic!("expected ApplicationMessage for kind 462");
        };
        let mut offer_msgs = Vec::with_capacity(peers.len());
        for peer in peers.iter_mut() {
            assert!(matches!(
                peer.ingest(req_msg.clone()).unwrap(),
                IngestOutcome::Processed
            ));
            let (sender, sender_leaf, app_event) = extract_latest_reinit_request(peer, gid);
            if let Some(SendResult::ApplicationMessage { msg, .. }) = peer
                .respond_to_reinit_request(gid, sender_leaf, &sender, &app_event)
                .unwrap()
            {
                offer_msgs.push(msg);
            }
        }
        for offer_msg in offer_msgs {
            assert!(matches!(
                requester.ingest(offer_msg).unwrap(),
                IngestOutcome::Processed
            ));
        }
    }

    #[test]
    fn reinit_kind_462_o1_reuse_and_604800s_lifetime_floor() {
        use cgka_traits::app_components::{
            REINIT_MAX_OFFER_LIFETIME_SECS, REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS,
        };

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let (mut alice, _) = open_reinit_client(
            None,
            b"reinit-reuse-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, _) = open_reinit_client(
            None,
            b"reinit-reuse-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let bob_kp = bob.fresh_key_package().unwrap();
        let (gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Reuse Group".into(),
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
        let wires = seal_and_bind(&mut alice, &welcomes);
        join_raw(&mut bob, wires.into_iter().next().unwrap()).unwrap();

        let SendResult::ApplicationMessage { msg: req1_msg, .. } = alice
            .send_reinit_key_package_request(&gid, PQ_SUITE, Some("1".repeat(64)))
            .unwrap()
        else {
            panic!("expected ApplicationMessage");
        };
        bob.ingest(req1_msg).unwrap();
        let (sender, sender_leaf, ev1) = extract_latest_reinit_request(&mut bob, &gid);
        let plan1 = bob
            .handle_inbound_reinit_request(&gid, sender_leaf, &sender, &ev1)
            .unwrap()
            .expect("first request mints new offer");
        assert!(!plan1.reused_retained_key_package);

        // Distinct `request_id` while `not_after >= now + 604_800` reuses the exact retained bundle.
        let ev2 = MarmotAppEvent::new(
            hex::encode(alice.self_id().as_slice()),
            now_secs + 5,
            cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST,
            vec![],
            cgka_engine::reinit::ReInitKeyPackageRequestV1::new(
                u16::from(PQ_SUITE),
                "2".repeat(64),
            )
            .unwrap()
            .encode()
            .unwrap(),
        );
        let plan2 = bob
            .handle_inbound_reinit_request(&gid, sender_leaf, &sender, &ev2)
            .unwrap()
            .expect("second request reuses retained offer");
        assert!(plan2.reused_retained_key_package);
        assert_eq!(plan2.key_package_ref, plan1.key_package_ref);

        // Repeating the same `request_id` is idempotently deduplicated (`Ok(None)`).
        assert!(
            bob.handle_inbound_reinit_request(&gid, sender_leaf, &sender, &ev2)
                .unwrap()
                .is_none()
        );

        // Advancing time below the 604_800s remaining-lifetime floor forces minting a fresh offer.
        clock.set(
            now_secs + (REINIT_MAX_OFFER_LIFETIME_SECS - 3_600)
                - REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS
                + 10,
        );
        let ev3 = MarmotAppEvent::new(
            hex::encode(alice.self_id().as_slice()),
            clock.now().0,
            cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST,
            vec![],
            cgka_engine::reinit::ReInitKeyPackageRequestV1::new(
                u16::from(PQ_SUITE),
                "3".repeat(64),
            )
            .unwrap()
            .encode()
            .unwrap(),
        );
        let plan3 = bob
            .handle_inbound_reinit_request(&gid, sender_leaf, &sender, &ev3)
            .unwrap()
            .expect("below 604_800s floor mints fresh offer");
        assert!(!plan3.reused_retained_key_package);
        assert_ne!(plan3.key_package_ref, plan1.key_package_ref);
    }

    fn run_3_member_reinit_0x0001_to_0x0020(inline_ratchet_tree: bool) {
        use cgka_traits::StorageProvider as _;
        use cgka_traits::app_components::{
            AppComponentData, GROUP_REINIT_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID,
            NostrRoutingV1, decode_group_reinit_origin_v1, decode_nostr_routing_v1,
            encode_nostr_routing_v1,
        };
        use cgka_traits::engine::GroupStateChange;

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("alice.sqlite3");
        let bob_db = dir.path().join("bob.sqlite3");
        let carol_db = dir.path().join("carol.sqlite3");

        use cgka_traits::storage::GroupStorage as _;

        let (mut alice, alice_storage) = open_reinit_client(
            Some(&alice_db),
            b"e2e-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"e2e-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut carol, carol_storage) = open_reinit_client(
            Some(&carol_db),
            b"e2e-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let old_route_id = [0x24; 32];
        let old_relays = vec!["wss://relay.old.example".to_owned()];
        let routing_data = encode_nostr_routing_v1(
            &NostrRoutingV1::new(old_route_id, old_relays.clone()).unwrap(),
        )
        .unwrap();

        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Classical PQ Upgrade".into(),
                description: "3 members".into(),
                members: vec![bob_kp, carol_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing_data,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);
        assert_eq!(join_raw(&mut carol, wires[1].clone()).unwrap(), old_gid);

        let r0 = alice.reinit_readiness(&old_gid, PQ_SUITE).unwrap();
        assert!(r0.all_capabilities_ready);
        assert!(!r0.all_offers_ready);
        assert_eq!(r0.offer_required_leaves, 2);

        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob, &mut carol]);
        let r1 = alice.reinit_readiness(&old_gid, PQ_SUITE).unwrap();
        assert!(r1.all_capabilities_ready);
        assert!(r1.all_offers_ready);

        // Phase 1: Alice prepares, confirms, and settles `ReInit` Commit.
        alice.drain_events();
        let SendResult::GroupEvolution {
            msg: phase1_commit_msg,
            pending: phase1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution from prepare_reinit_commit");
        };
        assert!(alice.reinitializing_in_progress(&old_gid).unwrap());
        alice.confirm_published(phase1_pending).unwrap();
        let phase1_pass = alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();
        assert_eq!(phase1_pass.convergence_status, ConvergenceStatus::Settled);
        let alice_events = alice.drain_events();
        assert!(alice_events.iter().any(|ev| matches!(
            ev,
            GroupEvent::GroupStateChanged {
                group_id,
                change: GroupStateChange::GroupReinitialized { new_ciphersuite, .. },
                ..
            } if group_id == &old_gid && *new_ciphersuite == u16::from(PQ_SUITE)
        )));

        // Phase 2: Alice builds Epoch-1 `G_new` (`0x0020`), atomically erases `resumption_psk_secret`.
        let phase2 = complete_reinit_phase2(&mut alice, &old_gid, inline_ratchet_tree);
        assert_eq!(phase2.new_ciphersuite, PQ_SUITE);
        assert_eq!(phase2.external_ratchet_tree.is_none(), inline_ratchet_tree);
        assert_eq!(phase2.welcomes.len(), 2);
        let new_gid = phase2.new_group_id.clone();
        assert_ne!(new_gid, old_gid);

        let alice_tomb = alice.reinit_tombstone(&old_gid).unwrap().unwrap();
        assert!(alice_tomb.resumption_psk_erased);
        assert!(alice_tomb.openmls_reinit_info.is_none());
        assert!(
            alice_storage
                .private_key_package_storage()
                .unwrap()
                .list_issued_private_key_packages()
                .unwrap()
                .is_empty()
        );

        let alice_crypto = new_crypto();
        let alice_provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
            EngineOpenMlsProvider::new(&alice_crypto, alice_storage.mls_storage());
        let alice_new_mls = MlsGroup::load(
            alice_provider.storage(),
            &openmls::group::GroupId::from_slice(new_gid.as_slice()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(alice_new_mls.ciphersuite(), PQ_SUITE);
        assert_eq!(alice_new_mls.epoch().as_u64(), 1);
        let new_dict = alice_new_mls
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary();
        let new_routing =
            decode_nostr_routing_v1(new_dict.get(&NOSTR_ROUTING_COMPONENT_ID).unwrap()).unwrap();
        assert_ne!(new_routing.nostr_group_id, old_route_id);
        assert_eq!(new_routing.relays, old_relays);
        let origin =
            decode_group_reinit_origin_v1(new_dict.get(&GROUP_REINIT_COMPONENT_ID).unwrap())
                .unwrap();
        assert_eq!(origin.old_group_id, old_gid.as_slice());

        // Seal both Welcomes. Exercise BOTH ordering paths for peers:
        // - Bob settles Phase-1 first, then ingests `Welcome` directly (`Processed`).
        // - Carol receives `Welcome` BEFORE Phase-1 settles (`Buffered` / `ReInitDeferred`),
        //   then settles Phase-1 which auto-joins `G_new` cleanly!
        let welcome_bob = phase2
            .welcomes
            .iter()
            .find(|w| w.recipient == bob.self_id())
            .unwrap();
        let welcome_carol = phase2
            .welcomes
            .iter()
            .find(|w| w.recipient == carol.self_id())
            .unwrap();
        let (bob_wire, bob_peeled) =
            seal_reinit_welcome_bundle(&mut alice, welcome_bob, Timestamp(now_secs));
        let (carol_wire, carol_peeled) =
            seal_reinit_welcome_bundle(&mut alice, welcome_carol, Timestamp(now_secs));
        let ext_tree = phase2.external_ratchet_tree.as_deref();

        // Carol receives ReInit Welcome BEFORE Phase 1 settles -> deferred (`Buffered`), then auto-joined!
        let carol_deferred = deliver_reinit_welcome(
            &mut carol,
            carol_wire.clone(),
            carol_peeled.clone(),
            ext_tree,
        );
        assert!(
            matches!(carol_deferred, IngestOutcome::Buffered { ref group_id, .. } if group_id == &old_gid),
            "expected early ReInit Welcome to defer against G_old, got {carol_deferred:?}"
        );
        deliver_and_settle_commit(&mut carol, &old_gid, phase1_commit_msg.clone());
        assert_eq!(carol.group_context(&new_gid).unwrap().epoch().0, 1);

        // Bob settles Phase-1 first, then joins `Welcome`, then replays duplicate `Welcome`.
        deliver_and_settle_commit(&mut bob, &old_gid, phase1_commit_msg.clone());
        assert_eq!(
            deliver_reinit_welcome(&mut bob, bob_wire.clone(), bob_peeled.clone(), ext_tree),
            IngestOutcome::Processed
        );
        assert!(
            bob.reinit_tombstone(&old_gid)
                .unwrap()
                .unwrap()
                .resumption_psk_erased
        );
        assert!(
            bob_storage
                .private_key_package_storage()
                .unwrap()
                .list_issued_private_key_packages()
                .unwrap()
                .is_empty(),
            "Bob's local G_old ReInitOffer must be atomically erased on Epoch-1 join"
        );
        // Replaying the same Epoch-1 Welcome even under a new transport id returns `Duplicate` (not MissingKeyPackage)!
        let mut bob_dup_wire = bob_wire.clone();
        bob_dup_wire.id = sha256_id(b"dup-delivery-id");
        let mut bob_dup_peeled = bob_peeled.clone();
        bob_dup_peeled.id = bob_dup_wire.id.clone();
        bob_dup_peeled.origin = bob_dup_wire.clone();
        assert_eq!(
            deliver_reinit_welcome(&mut bob, bob_dup_wire, bob_dup_peeled, ext_tree),
            IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate
            }
        );

        // Post-settlement outbound traffic on `G_old` fails terminally (`Reinitialized`) and
        // inbound transport traffic on `old_route_id` is ignored as `UnknownGroup`.
        assert!(matches!(
            alice.send(SendIntent::AppMessage {
                group_id: old_gid.clone(),
                payload: chat_payload(&alice.self_id(), "post-settle", now_secs),
                expected_epoch: None,
                only_to_members: None,
            }),
            Err(EngineError::InvalidTransition(t)) if t.from == "Reinitialized"
        ));
        assert_eq!(
            alice
                .ingest(TransportMessage {
                    id: sha256_id(b"post-settle-old-route"),
                    payload: vec![1, 2, 3],
                    timestamp: Timestamp(now_secs),
                    causal_deps: vec![],
                    source: TransportSource("mock".into()),
                    envelope: TransportEnvelope::GroupMessage {
                        transport_group_id: old_route_id.to_vec(),
                    },
                })
                .unwrap(),
            IngestOutcome::Ignored {
                category: InputRejectionCategory::UnknownGroup
            }
        );

        // Epoch-2 SelfUpdate on `G_new` strips `0x8010` from Bob's LeafNode.
        {
            let bob_ep1_mls = MlsGroup::load(
                bob_storage.mls_storage(),
                &openmls::group::GroupId::from_slice(new_gid.as_slice()),
            )
            .unwrap()
            .unwrap();
            assert!(
                bob_ep1_mls
                    .own_leaf_node()
                    .unwrap()
                    .extensions()
                    .app_data_dictionary()
                    .is_some_and(|d| d.dictionary().contains(&GROUP_REINIT_COMPONENT_ID)),
                "Epoch-1 joined leaf must carry ReInitLeafProofV1"
            );
        }

        let SendResult::GroupEvolution {
            msg: self_upd_msg,
            pending: upd_pending,
            ..
        } = bob
            .send(SendIntent::SelfUpdate {
                group_id: new_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution for Epoch-2 SelfUpdate");
        };
        bob.confirm_published(upd_pending).unwrap();
        deliver_and_settle_commit(&mut alice, &new_gid, self_upd_msg.clone());
        deliver_and_settle_commit(&mut carol, &new_gid, self_upd_msg);

        {
            let bob_ep2_mls = MlsGroup::load(
                bob_storage.mls_storage(),
                &openmls::group::GroupId::from_slice(new_gid.as_slice()),
            )
            .unwrap()
            .unwrap();
            assert_eq!(bob_ep2_mls.epoch().as_u64(), 2);
            assert!(
                !bob_ep2_mls
                    .own_leaf_node()
                    .unwrap()
                    .extensions()
                    .app_data_dictionary()
                    .is_some_and(|d| d.dictionary().contains(&GROUP_REINIT_COMPONENT_ID)),
                "Epoch-2 SelfUpdate must strip 0x8010 from LeafNode"
            );
        }

        // Epoch >= 2 inbound LeafNode `0x8010` proof on `G_new` must be rejected (both standalone Update and Commit).
        {
            use cgka_traits::app_components::{ReInitLeafProofV1, encode_reinit_leaf_proof_v1};
            use cgka_traits::ingest::ProposalRejectionCategory;
            use openmls::prelude::{
                AppDataDictionaryExtension, Extension, Extensions, LeafNodeParameters,
            };

            let mut bob_ep2_for_attack = MlsGroup::load(
                bob_storage.mls_storage(),
                &openmls::group::GroupId::from_slice(new_gid.as_slice()),
            )
            .unwrap()
            .unwrap();
            let bob_crypto2 = new_crypto();
            let bob_provider_atk: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
                EngineOpenMlsProvider::new(&bob_crypto2, bob_storage.mls_storage());
            let bob_sig_pk = bob_ep2_for_attack
                .own_leaf()
                .unwrap()
                .signature_key()
                .as_slice();
            let bob_signer_pair = openmls_basic_credential::SignatureKeyPair::read(
                bob_storage.mls_storage(),
                bob_sig_pk,
                PQ_SUITE.signature_algorithm(),
            )
            .unwrap();
            let bob_signer_atk = bob_signer_pair.signer(&bob_crypto2);

            let mut tampered_dict = bob_ep2_for_attack
                .own_leaf()
                .unwrap()
                .extensions()
                .app_data_dictionary()
                .map(|ext| ext.dictionary().clone())
                .unwrap_or_default();
            tampered_dict.insert(
                GROUP_REINIT_COMPONENT_ID,
                encode_reinit_leaf_proof_v1(&ReInitLeafProofV1 {
                    old_leaf_index: 1,
                    predecessor_signature: vec![0xab; 64],
                })
                .unwrap(),
            );
            let leaf_params = LeafNodeParameters::builder()
                .with_extensions(
                    Extensions::from_vec(vec![Extension::AppDataDictionary(
                        AppDataDictionaryExtension::new(tampered_dict),
                    )])
                    .unwrap(),
                )
                .build();
            let (bad_upd_prop, _) = bob_ep2_for_attack
                .propose_self_update(&bob_provider_atk, &bob_signer_atk, leaf_params.clone())
                .unwrap();
            let bad_upd_bytes = bad_upd_prop.tls_serialize_detached().unwrap();
            assert!(matches!(
                alice
                    .ingest(TransportMessage {
                        id: sha256_id(&bad_upd_bytes),
                        payload: bad_upd_bytes,
                        timestamp: Timestamp(now_secs + 3),
                        causal_deps: vec![],
                        source: TransportSource("epoch2-leaf-proof-prop".into()),
                        envelope: TransportEnvelope::GroupMessage {
                            transport_group_id: new_routing.nostr_group_id.to_vec(),
                        },
                    })
                    .unwrap(),
                IngestOutcome::Rejected {
                    category: ProposalRejectionCategory::InvalidEncoding,
                    ..
                }
            ));
            bob_ep2_for_attack
                .clear_pending_proposals(bob_provider_atk.storage())
                .unwrap();

            let bad_commit_bundle = bob_ep2_for_attack
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(true)
                .leaf_node_parameters(leaf_params)
                .load_psks(bob_provider_atk.storage())
                .unwrap()
                .build(bob_provider_atk.crypto(), &bob_signer_atk, |_| true)
                .unwrap()
                .stage_commit(&bob_provider_atk)
                .unwrap();
            let (bad_commit_out, _, _) = bad_commit_bundle.into_messages();
            bob_ep2_for_attack
                .clear_pending_commit(bob_provider_atk.storage())
                .unwrap();
            let bad_commit_bytes = bad_commit_out.tls_serialize_detached().unwrap();
            assert!(matches!(
                alice
                    .ingest(TransportMessage {
                        id: sha256_id(&bad_commit_bytes),
                        payload: bad_commit_bytes,
                        timestamp: Timestamp(now_secs + 4),
                        causal_deps: vec![],
                        source: TransportSource("epoch2-leaf-proof-commit".into()),
                        envelope: TransportEnvelope::GroupMessage {
                            transport_group_id: new_routing.nostr_group_id.to_vec(),
                        },
                    })
                    .unwrap(),
                IngestOutcome::Buffered { .. }
            ));
            alice
                .converge_stored_openmls_messages_at(&new_gid, u64::MAX)
                .unwrap();
            assert_eq!(alice.epoch(&new_gid).unwrap().0, 2);
        }

        // Post-upgrade bidirectional PQ messaging works and survives full SQLite restart!
        let SendResult::ApplicationMessage { msg: pq_msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: new_gid.clone(),
                payload: chat_payload(&alice.self_id(), "hello-pq", now_secs),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected ApplicationMessage on G_new");
        };
        bob.drain_events();
        carol.drain_events();
        assert_eq!(
            bob.ingest(pq_msg.clone()).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(carol.ingest(pq_msg).unwrap(), IngestOutcome::Processed);
        assert_eq!(received_texts(&mut bob, &new_gid), vec!["hello-pq"]);
        assert_eq!(received_texts(&mut carol, &new_gid), vec!["hello-pq"]);

        // Restart Alice and Bob against their encrypted SQLite DBs: idempotent state & PQ send/recv!
        drop(alice);
        drop(alice_storage);
        drop(bob);
        drop(bob_storage);
        let (mut alice_reopened, alice_reopened_storage) = open_reinit_client(
            Some(&alice_db),
            b"e2e-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob_reopened, bob_reopened_storage) = open_reinit_client(
            Some(&bob_db),
            b"e2e-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock,
        );
        alice_reopened.hydrate_all_stored_groups().unwrap();
        bob_reopened.hydrate_all_stored_groups().unwrap();
        assert!(alice_reopened.reinit_tombstone(&old_gid).unwrap().is_some());
        assert!(bob_reopened.reinit_tombstone(&old_gid).unwrap().is_some());
        let SendResult::ApplicationMessage {
            msg: post_restart_msg,
            ..
        } = bob_reopened
            .send(SendIntent::AppMessage {
                group_id: new_gid.clone(),
                payload: chat_payload(&bob_reopened.self_id(), "after-restart-pq", now_secs),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected ApplicationMessage after restart");
        };
        alice_reopened.drain_events();
        assert_eq!(
            alice_reopened.ingest(post_restart_msg).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(
            received_texts(&mut alice_reopened, &new_gid),
            vec!["after-restart-pq"]
        );

        // Authenticated lineage persisted on creator (Alice), Epoch-1 ReInit Welcome
        // recipients (Bob & Carol), and across encrypted SQLite restart.
        for (client, storage) in [
            (&alice_reopened, &alice_reopened_storage),
            (&bob_reopened, &bob_reopened_storage),
            (&carol, &carol_storage),
        ] {
            let edge = storage
                .reinit_successor(&old_gid)
                .unwrap()
                .expect("authenticated G_old -> G_new lineage edge");
            assert_eq!(edge.predecessor_group_id, old_gid);
            assert_eq!(edge.successor_group_id, new_gid);
            assert_eq!(edge.new_ciphersuite, u16::from(PQ_SUITE));
            assert_eq!(storage.list_group_reinit_lineage().unwrap(), vec![edge]);
            let old_auth = client.group_authority(&old_gid).unwrap();
            assert!(old_auth.facts.reinitialized);
            assert_eq!(
                old_auth.lifecycle,
                cgka_traits::GroupLifecycleState::Reinitialized
            );
        }

        // External non-ReInit Epoch >= 2 invitee (Dave) receives 0x8010 in GroupContext,
        // but Epoch >= 2 WelcomeRoute::Delivery must NOT forge local lineage edges.
        if inline_ratchet_tree {
            let (mut dave, dave_storage) = open_reinit_client(
                None,
                b"e2e-dave-ext",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[],
                FixedWallClock::at(now_secs + 10),
            );
            let dave_kp = dave.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
            let SendResult::GroupEvolution {
                msg: add_dave,
                pending: add_dave_pending,
                welcomes: dave_welcomes,
                ..
            } = alice_reopened
                .send(SendIntent::Invite {
                    group_id: new_gid.clone(),
                    key_packages: vec![dave_kp],
                    initial_admins: vec![],
                })
                .unwrap()
            else {
                panic!("expected Invite for external Epoch >= 2 invitee");
            };
            alice_reopened.confirm_published(add_dave_pending).unwrap();
            deliver_and_settle_commit(&mut bob_reopened, &new_gid, add_dave.clone());
            deliver_and_settle_commit(&mut carol, &new_gid, add_dave);
            assert_eq!(dave_welcomes.len(), 1);
            let dave_wires = seal_and_bind(&mut alice_reopened, &dave_welcomes);
            assert_eq!(join_raw(&mut dave, dave_wires[0].clone()).unwrap(), new_gid);
            assert!(dave.group_record(&new_gid).unwrap().reinit_origin.is_some());
            assert!(
                dave_storage.list_group_reinit_lineage().unwrap().is_empty(),
                "Epoch >= 2 WelcomeRoute::Delivery must not persist cgka_group_reinit_lineage"
            );
            assert!(dave_storage.reinit_successor(&old_gid).unwrap().is_none());
        }
    }

    #[test]
    fn reinit_3_member_inline_and_external_ratchet_tree_0x0001_to_0x0020() {
        run_3_member_reinit_0x0001_to_0x0020(true);
        run_3_member_reinit_0x0001_to_0x0020(false);
    }

    #[test]
    fn reinit_concurrent_co_admin_race_and_remove_unblock() {
        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let (mut alice, _) = open_reinit_client(
            None,
            b"race-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, _) = open_reinit_client(
            None,
            b"race-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut carol, _) = open_reinit_client(
            None,
            b"race-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut dave, _) = open_reinit_client(
            None,
            b"race-dave",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let dave_kp = dave.fresh_key_package().unwrap();

        // Group starts with 4 members (Alice + Bob admins, Carol + Dave members).
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "CoAdmin Race".into(),
                description: String::new(),
                members: vec![bob_kp, carol_kp, dave_kp],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![bob.self_id()],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        join_raw(&mut bob, wires[0].clone()).unwrap();
        join_raw(&mut carol, wires[1].clone()).unwrap();
        join_raw(&mut dave, wires[2].clone()).unwrap();

        // Collect offers from Bob & Carol, leaving Dave blocking (`reinit_missing_valid_leaf_offer`).
        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob, &mut carol]);
        exchange_kind_462_463(&mut bob, &old_gid, None, &mut [&mut alice, &mut carol]);
        assert!(matches!(
            alice.prepare_reinit_commit(&old_gid, PQ_SUITE, None),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_missing_valid_leaf_offer"
            ))
        ));

        // Remove blocking non-ready Dave so the remaining 3 members are 100% ready!
        let SendResult::GroupEvolution {
            msg: rem_msg,
            pending: rem_pending,
            ..
        } = alice
            .send(SendIntent::RemoveMembers {
                group_id: old_gid.clone(),
                members: vec![dave.self_id()],
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution removing Dave");
        };
        alice.confirm_published(rem_pending).unwrap();
        deliver_and_settle_commit(&mut bob, &old_gid, rem_msg.clone());
        deliver_and_settle_commit(&mut carol, &old_gid, rem_msg);

        // Concurrent co-admin `ReInit` Commit race at the exact same epoch!
        let SendResult::GroupEvolution {
            msg: alice_reinit_msg,
            pending: alice_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected Alice ReInit Commit");
        };
        let SendResult::GroupEvolution {
            msg: bob_reinit_msg,
            pending: bob_pending,
            ..
        } = bob.prepare_reinit_commit(&old_gid, PQ_SUITE, None).unwrap()
        else {
            panic!("expected Bob ReInit Commit");
        };
        alice.confirm_published(alice_pending).unwrap();
        bob.confirm_published(bob_pending).unwrap();

        // Everyone receives BOTH racing `ReInit` commits.
        assert!(matches!(
            alice.ingest(bob_reinit_msg.clone()).unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        assert!(matches!(
            bob.ingest(alice_reinit_msg.clone()).unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        assert!(matches!(
            carol.ingest(alice_reinit_msg).unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        assert!(matches!(
            carol.ingest(bob_reinit_msg).unwrap(),
            IngestOutcome::Buffered { .. }
        ));

        for peer in [&mut alice, &mut bob, &mut carol] {
            let pass = peer
                .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
                .unwrap();
            assert_eq!(pass.convergence_status, ConvergenceStatus::Settled);
        }

        let tomb_a = alice.reinit_tombstone(&old_gid).unwrap().unwrap();
        let tomb_b = bob.reinit_tombstone(&old_gid).unwrap().unwrap();
        let tomb_c = carol.reinit_tombstone(&old_gid).unwrap().unwrap();
        assert_eq!(tomb_a.new_group_id, tomb_b.new_group_id);
        assert_eq!(tomb_a.new_group_id, tomb_c.new_group_id);
        assert_eq!(tomb_a.primary_creator, tomb_b.primary_creator);
        assert_eq!(tomb_a.primary_creator, tomb_c.primary_creator);
        assert_ne!(
            tomb_a.local_was_committer_leaf, tomb_b.local_was_committer_leaf,
            "exactly one co-admin must win the ReInit race"
        );

        let (winner, loser) = if tomb_a.local_was_committer_leaf {
            (&mut alice, &mut bob)
        } else {
            (&mut bob, &mut alice)
        };
        let new_gid = tomb_a.new_group_id.clone();
        // Loser cannot execute Phase 2!
        assert!(matches!(
            loser.complete_reinit_phase2(&old_gid),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_phase2_only_primary_creator"
            ))
        ));
        let phase2 = winner.complete_reinit_phase2(&old_gid).unwrap();
        assert_eq!(phase2.new_group_id, new_gid);
        for outbound in &phase2.welcomes {
            let (msg, peeled) = seal_reinit_welcome_bundle(winner, outbound, Timestamp(now_secs));
            if outbound.recipient == loser.self_id() {
                assert_eq!(
                    deliver_reinit_welcome(loser, msg, peeled, None),
                    IngestOutcome::Processed
                );
            } else {
                assert_eq!(
                    deliver_reinit_welcome(&mut carol, msg, peeled, None),
                    IngestOutcome::Processed
                );
            }
        }
        let SendResult::ApplicationMessage { msg: race_chat, .. } = winner
            .send(SendIntent::AppMessage {
                group_id: new_gid.clone(),
                payload: chat_payload(&winner.self_id(), "race-winner-pq", now_secs),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected PQ message on winning G_new");
        };
        loser.drain_events();
        carol.drain_events();
        assert_eq!(
            loser.ingest(race_chat.clone()).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(carol.ingest(race_chat).unwrap(), IngestOutcome::Processed);
        assert_eq!(received_texts(loser, &new_gid), vec!["race-winner-pq"]);
        assert_eq!(received_texts(&mut carol, &new_gid), vec!["race-winner-pq"]);
    }

    #[test]
    fn reinit_phase2_lapse_forged_signer_external_guard_and_sibling_welcome_settlement() {
        use cgka_traits::GroupStorage as _;
        use cgka_traits::app_components::{
            ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1,
            DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1,
            NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, REINIT_MAX_OFFER_LIFETIME_SECS,
            encode_device_roster_update_v1, encode_device_roster_v1, encode_nostr_routing_v1,
        };

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let (mut alice, _) = open_reinit_client(
            None,
            b"neg-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, bob_storage) = open_reinit_client(
            None,
            b"neg-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let bob_kp = bob.fresh_key_package().unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Negative ReInit".into(),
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
        let wires = seal_and_bind(&mut alice, &welcomes);
        join_raw(&mut bob, wires.into_iter().next().unwrap()).unwrap();

        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob]);
        let SendResult::GroupEvolution {
            msg: p1_msg,
            pending: p1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        alice.confirm_published(p1_pending).unwrap();
        alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();
        deliver_and_settle_commit(&mut bob, &old_gid, p1_msg);

        let expected_new_gid = alice
            .reinit_tombstone(&old_gid)
            .unwrap()
            .unwrap()
            .new_group_id;

        // 1. All-epoch external non-`ReInit` `new_group_id` guard on Bob while unjoined `ReInitInfo`
        //    is live: direct external Welcome reusing `expected_new_gid` is rejected; once Bob
        //    explicitly calls `dismiss_reinit_predecessor`, an ordinary Welcome with that id joins.
        let ordinary_kp_bob = bob.fresh_key_package().unwrap();
        let (mut mallory, _) = open_reinit_client(
            None,
            b"neg-mallory",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (_, forged_created) = mallory
            .create_group_with_chosen_id_and_audit_context(
                CreateGroupRequest {
                    name: "Spoof".into(),
                    description: String::new(),
                    members: vec![ordinary_kp_bob],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                expected_new_gid.clone(),
                None,
                Timestamp(u64::MAX),
                None,
            )
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes: mw } = forged_created else {
            panic!("expected FoundingGroupCreated");
        };
        let m_wires = seal_and_bind(&mut mallory, &mw);
        assert!(matches!(
            join_raw(&mut bob, m_wires[0].clone()),
            Err(EngineError::ReInitPredecessorMismatch)
        ));

        // 2a. A reference the Welcomes cannot carry (more than four locators)
        //     fails the commit before any write, even with no size check: the
        //     Phase 2 stays owed with `resumption_psk_secret` intact.
        let prepared = alice.prepare_reinit_phase2_reference(&old_gid).unwrap();
        let blob_sha = *prepared.blob_sha256();
        let too_many = (0..5)
            .map(|host| {
                cgka_traits::ratchet_tree_reference::RatchetTreeLocator::canonical_blossom_v1(
                    &format!("https://blossom{host}.test"),
                    &blob_sha,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        alice
            .attach_staged_ratchet_tree_locators(&blob_sha, &too_many)
            .unwrap();
        assert!(matches!(
            alice.commit_prepared_reinit_phase2(prepared, None),
            Err(EngineError::Backend(_))
        ));
        assert!(
            !alice
                .reinit_tombstone(&old_gid)
                .unwrap()
                .unwrap()
                .resumption_psk_erased
        );
        assert!(matches!(
            alice.group_context(&expected_new_gid),
            Err(EngineError::UnknownGroup(_))
        ));

        // 2. Fail-closed Phase-2 lapse check, also across an external tree's
        //    upload: an offer that passes `not_after` after the Phase 2 was
        //    prepared fails its commit with `ReInitOfferLapsed`, WITHOUT
        //    creating partial `G_new`, atomically erasing
        //    `resumption_psk_secret`, and condemning the staged blob.
        let prepared = alice.prepare_reinit_phase2_reference(&old_gid).unwrap();
        let blob_sha = *prepared.blob_sha256();
        alice
            .attach_staged_ratchet_tree_locators(
                &blob_sha,
                &[
                    cgka_traits::ratchet_tree_reference::RatchetTreeLocator::canonical_blossom_v1(
                        "https://blossom.test",
                        &blob_sha,
                    )
                    .unwrap(),
                ],
            )
            .unwrap();
        clock.set(now_secs + REINIT_MAX_OFFER_LIFETIME_SECS + 10);
        assert!(matches!(
            alice.commit_prepared_reinit_phase2(prepared, None),
            Err(EngineError::ReInitOfferLapsed)
        ));
        assert_eq!(
            alice
                .outbound_ratchet_tree_blob(&blob_sha)
                .unwrap()
                .map(|blob| blob.state),
            Some(cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Condemned)
        );
        let tomb_after_lapse = alice.reinit_tombstone(&old_gid).unwrap().unwrap();
        assert!(tomb_after_lapse.resumption_psk_erased);
        assert!(tomb_after_lapse.openmls_reinit_info.is_none());
        assert!(matches!(
            alice.group_context(&expected_new_gid),
            Err(EngineError::UnknownGroup(_))
        ));

        // Reset clock and test explicit `dismiss_reinit_predecessor` on Bob unblocking ordinary invite:
        clock.set(now_secs);
        bob.dismiss_reinit_predecessor(&old_gid).unwrap();
        let ordinary_kp_bob2 = bob.fresh_key_package().unwrap();
        let (mut mallory2, _) = open_reinit_client(
            None,
            b"neg-mallory-2",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (_, clean_created) = mallory2
            .create_group_with_chosen_id_and_audit_context(
                CreateGroupRequest {
                    name: "Unblocked".into(),
                    description: String::new(),
                    members: vec![ordinary_kp_bob2],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                expected_new_gid.clone(),
                None,
                Timestamp(u64::MAX),
                None,
            )
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes: cw } = clean_created else {
            panic!("expected FoundingGroupCreated");
        };
        let c_wires = seal_and_bind(&mut mallory2, &cw);
        assert_eq!(
            join_raw(&mut bob, c_wires[0].clone()).unwrap(),
            expected_new_gid
        );
        let _ = bob_storage;

        // 3. Past-horizon `ReInitDeferred` rejection: when peer's `G_old` moved past
        //    `max_rewind_commits` epochs ahead of `reinit_source_epoch` without a pending
        //    `reinit_request`/`reinit_candidates`, an early `ReInit` Welcome rejects rather than
        //    deferring.
        {
            let (mut ph_alice, _) = open_reinit_client(
                None,
                b"ph-alice",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[],
                clock.clone(),
            );
            let (mut ph_bob, ph_bob_storage) = open_reinit_client(
                None,
                b"ph-bob",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[],
                clock.clone(),
            );
            let ph_kp = ph_bob.fresh_key_package().unwrap();
            let (ph_gid, ph_created) = ph_alice
                .create_group(CreateGroupRequest {
                    name: "PastHorizon".into(),
                    description: String::new(),
                    members: vec![ph_kp],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                })
                .unwrap();
            let SendResult::FoundingGroupCreated { welcomes: ph_w } = ph_created else {
                panic!("expected FoundingGroupCreated");
            };
            let ph_wires = seal_and_bind(&mut ph_alice, &ph_w);
            join_raw(&mut ph_bob, ph_wires.into_iter().next().unwrap()).unwrap();
            exchange_kind_462_463(&mut ph_alice, &ph_gid, None, &mut [&mut ph_bob]);

            // Alice settles Phase-1 and builds Phase-2 BEFORE Bob sees Phase-1.
            let SendResult::GroupEvolution {
                pending: ph_p1_pending,
                ..
            } = ph_alice
                .prepare_reinit_commit(&ph_gid, PQ_SUITE, None)
                .unwrap()
            else {
                panic!("expected GroupEvolution");
            };
            ph_alice.confirm_published(ph_p1_pending).unwrap();
            ph_alice
                .converge_stored_openmls_messages_at(&ph_gid, u64::MAX)
                .unwrap();
            let ph_p2 = ph_alice.complete_reinit_phase2(&ph_gid).unwrap();
            let (ph_w_wire, ph_w_peeled) =
                seal_reinit_welcome_bundle(&mut ph_alice, &ph_p2.welcomes[0], Timestamp(now_secs));

            // Advance Bob's copy by 7 epochs (past `max_rewind_commits = 5`) on a competing path
            // with NO pending `ReInit` request/candidates. (Founding Add starts at epoch 1.)
            let bob_base_epoch = ph_bob.epoch(&ph_gid).unwrap().0;
            for _ in 0..7 {
                let SendResult::GroupEvolution { pending: upd_p, .. } = ph_bob
                    .send(SendIntent::SelfUpdate {
                        group_id: ph_gid.clone(),
                    })
                    .unwrap()
                else {
                    panic!("expected SelfUpdate");
                };
                ph_bob.confirm_published(upd_p).unwrap();
                ph_bob
                    .converge_stored_openmls_messages_at(&ph_gid, u64::MAX)
                    .unwrap();
            }
            assert_eq!(ph_bob.epoch(&ph_gid).unwrap().0, bob_base_epoch + 7);
            assert_eq!(
                deliver_reinit_welcome(&mut ph_bob, ph_w_wire, ph_w_peeled, None),
                IngestOutcome::Ignored {
                    category: InputRejectionCategory::AuthorizationFailed,
                }
            );
            use cgka_traits::WelcomeStorage as _;
            assert!(
                ph_bob_storage.list_welcomes().unwrap().is_empty(),
                "past-horizon early ReInit Welcome must reject immediately without deferring"
            );
        }

        // 4. Forged `GroupInfo.signer` check + `ReInitLeafMismatch` + trusted `kind 461` sibling
        //    Welcome settlement + atomic `resumption_psk_erased`:
        let (mut bob_dev1, bob_dev1_storage) = open_reinit_client(
            None,
            b"sib-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID],
            clock.clone(),
        );
        let (mut bob_dev2, bob_dev2_storage) = open_reinit_client(
            None,
            b"sib-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID],
            clock.clone(),
        );
        let (mut owner, _) = open_reinit_client(
            None,
            b"sib-owner",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID],
            clock.clone(),
        );

        // Assign each sibling its durable `stable_slot_id` before building `0x800e` device group.
        for (engine, slot) in [(&mut bob_dev1, [0x01; 32]), (&mut bob_dev2, [0x02; 32])] {
            let mut lifecycle = KeyPackageLifecycleState::slot_only(hex::encode(slot));
            let _ = engine
                .stage_key_package_replacement_for_ciphersuite(
                    &mut lifecycle,
                    Timestamp(now_secs),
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

        // Build `bob` account's trusted `0x800e` device group with `bob_dev1` (slot 1) + `bob_dev2` (slot 2).
        let dev_gid = GroupId::new(vec![0xd4; 16]);
        let dev2_kp = bob_dev2.fresh_key_package().unwrap();
        let dev2_meta = cgka_engine::key_package::key_package_metadata(&dev2_kp).unwrap();
        let dev2_ref = hex::decode(&dev2_meta.key_package_ref_hex).unwrap();
        bob_dev2
            .expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
                group_id: dev_gid.clone(),
                sender_signature_key: bob_dev1.own_signature_key(),
                key_package_ref: dev2_ref.clone(),
                expires_at: u64::MAX,
            })
            .unwrap();
        let mut dev_roster = DeviceRosterV1::default();
        let mut e1 = DeviceEntryV1 {
            label: "dev1".into(),
            client: "test".into(),
            ..DeviceEntryV1::default()
        };
        e1.tag_signature_key = Some(bob_dev1.own_signature_key());
        dev_roster.devices.insert([0x01; 32], e1);
        dev_roster.leaf_tag_key = [0x44; 32].into();
        let e2 = DeviceEntryV1 {
            label: "dev2".into(),
            client: "test".into(),
            announced_key_package: Some(dev2_ref),
            tag_signature_key: Some(dev2_meta.leaf_signature_key),
            ..DeviceEntryV1::default()
        };
        let set_dev2 = encode_device_roster_update_v1(
            &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice([0x02; 32], e2)])
                .unwrap(),
        )
        .unwrap();
        let (_, dev_created) = bob_dev1
            .create_group_with_chosen_id_and_audit_context(
                CreateGroupRequest {
                    name: String::new(),
                    description: String::new(),
                    members: vec![dev2_kp],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: DEVICE_ROSTER_COMPONENT_ID,
                        data: encode_device_roster_v1(&dev_roster).unwrap(),
                    }],
                    initial_admins: vec![],
                },
                dev_gid.clone(),
                Some(set_dev2),
                Timestamp(u64::MAX),
                None,
            )
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes: dw } = dev_created else {
            panic!("expected FoundingGroupCreated");
        };
        let dw_wires = seal_and_bind(&mut bob_dev1, &dw);
        join_raw(&mut bob_dev2, dw_wires[0].clone()).unwrap();

        // Name trusted device group on both sibling devices and have both commit once in `dev_gid`
        // so both device links are "made" and their private KeyPackages / leaves carry `0x800f`.
        bob_dev1
            .set_device_tag_group(Some(dev_gid.clone()))
            .unwrap();
        bob_dev2
            .set_device_tag_group(Some(dev_gid.clone()))
            .unwrap();
        let SendResult::GroupEvolution {
            msg: dev1_upd_msg,
            pending: dev1_upd_pending,
            ..
        } = bob_dev1
            .send(SendIntent::SelfUpdate {
                group_id: dev_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected dev_gid SelfUpdate on bob_dev1");
        };
        bob_dev1.confirm_published(dev1_upd_pending).unwrap();
        deliver_and_settle_commit(&mut bob_dev2, &dev_gid, dev1_upd_msg);
        let SendResult::GroupEvolution {
            msg: dev2_upd_msg,
            pending: dev2_upd_pending,
            ..
        } = bob_dev2
            .send(SendIntent::SelfUpdate {
                group_id: dev_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected dev_gid SelfUpdate");
        };
        bob_dev2.confirm_published(dev2_upd_pending).unwrap();
        deliver_and_settle_commit(&mut bob_dev1, &dev_gid, dev2_upd_msg);

        // Owner + `bob_dev1` found a non-device chat (`account-devices` + `nostr-routing`), then ReInit `0x0001 -> 0x0020`.
        let dev1_kp = bob_dev1.fresh_key_package().unwrap();
        let chat_routing = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x5e; 32], vec!["wss://relay.sib.example".to_owned()]).unwrap(),
        )
        .unwrap();
        let (chat_old_gid, chat_created) = owner
            .create_group(CreateGroupRequest {
                name: "Sibling ReInit".into(),
                description: String::new(),
                members: vec![dev1_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: chat_routing,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes: cw2 } = chat_created else {
            panic!("expected FoundingGroupCreated");
        };
        let cw2_wires = seal_and_bind(&mut owner, &cw2);
        join_raw(&mut bob_dev1, cw2_wires[0].clone()).unwrap();

        exchange_kind_462_463(&mut owner, &chat_old_gid, None, &mut [&mut bob_dev1]);
        let SendResult::GroupEvolution {
            msg: p1_chat,
            pending: p1_chat_pending,
            ..
        } = owner
            .prepare_reinit_commit(&chat_old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        owner.confirm_published(p1_chat_pending).unwrap();
        owner
            .converge_stored_openmls_messages_at(&chat_old_gid, u64::MAX)
            .unwrap();
        deliver_and_settle_commit(&mut bob_dev1, &chat_old_gid, p1_chat);
        let chat_p2 = owner.complete_reinit_phase2(&chat_old_gid).unwrap();
        let chat_new_gid = chat_p2.new_group_id.clone();

        // Capture Bob's unconsumed `G_old` tombstone BEFORE join so we can later seed `bob_dev2`.
        let dev2_seed_tomb = bob_dev1_storage.get_group(&chat_old_gid).unwrap();
        assert!(
            !dev2_seed_tomb
                .reinitialized
                .as_ref()
                .unwrap()
                .resumption_psk_erased
        );

        // Test 4a: forged `GroupInfo.signer` check cleanly before `bob_dev1` joins `G_new`.
        let mut spoofed_tomb = dev2_seed_tomb.clone();
        let real_creator_pk = spoofed_tomb
            .reinitialized
            .as_ref()
            .unwrap()
            .primary_creator_signature_key
            .clone();
        spoofed_tomb
            .reinitialized
            .as_mut()
            .unwrap()
            .primary_creator_signature_key[0] ^= 0xff;
        bob_dev1_storage
            .put_group_keeping_roster(&spoofed_tomb)
            .unwrap();

        let (chat_w_wire, chat_w_peeled) =
            seal_reinit_welcome_bundle(&mut owner, &chat_p2.welcomes[0], Timestamp(now_secs));
        assert_eq!(
            deliver_reinit_welcome(
                &mut bob_dev1,
                chat_w_wire.clone(),
                chat_w_peeled.clone(),
                None
            ),
            IngestOutcome::Ignored {
                category: InputRejectionCategory::AuthorizationFailed
            }
        );

        // Test 4b: restore signer key, tamper `old_leaf_keys` -> `ReInitLeafMismatch` without deleting offer!
        spoofed_tomb
            .reinitialized
            .as_mut()
            .unwrap()
            .primary_creator_signature_key = real_creator_pk;
        let orig_old_leaf_keys = spoofed_tomb
            .reinitialized
            .as_ref()
            .unwrap()
            .old_leaf_keys
            .clone();
        let creator_idx = spoofed_tomb
            .reinitialized
            .as_ref()
            .unwrap()
            .old_creator_leaf_index;
        spoofed_tomb
            .reinitialized
            .as_mut()
            .unwrap()
            .old_leaf_keys
            .retain(|entry| entry.old_leaf_index == creator_idx);
        bob_dev1_storage
            .put_group_keeping_roster(&spoofed_tomb)
            .unwrap();
        let mut chat_w_wire_mismatch = chat_w_wire.clone();
        chat_w_wire_mismatch.id = sha256_id(b"reinit-retry-mismatch");
        let mut chat_w_peeled_mismatch = chat_w_peeled.clone();
        chat_w_peeled_mismatch.id = chat_w_wire_mismatch.id.clone();
        chat_w_peeled_mismatch.origin = chat_w_wire_mismatch.clone();
        assert_eq!(
            deliver_reinit_welcome(
                &mut bob_dev1,
                chat_w_wire_mismatch,
                chat_w_peeled_mismatch,
                None
            ),
            IngestOutcome::Ignored {
                category: InputRejectionCategory::AuthorizationFailed
            }
        );

        // Restore real `old_leaf_keys` and verify `bob_dev1`'s retained offer still joins `chat_new_gid`!
        spoofed_tomb.reinitialized.as_mut().unwrap().old_leaf_keys = orig_old_leaf_keys;
        bob_dev1_storage
            .put_group_keeping_roster(&spoofed_tomb)
            .unwrap();
        let mut chat_w_wire2 = chat_w_wire;
        chat_w_wire2.id = sha256_id(b"reinit-retry-good");
        let mut chat_w_peeled2 = chat_w_peeled;
        chat_w_peeled2.id = chat_w_wire2.id.clone();
        chat_w_peeled2.origin = chat_w_wire2.clone();
        assert_eq!(
            deliver_reinit_welcome(&mut bob_dev1, chat_w_wire2, chat_w_peeled2, None),
            IngestOutcome::Processed
        );

        // Test 4c: seed unconsumed `chat_old_gid` Reinitialized tombstone onto `bob_dev2`, add `bob_dev2`
        // to `chat_new_gid` (`0x0020`) via `AddOwnAccountDevices` + `kind 461` sibling Welcome, and
        // verify `join_sibling_welcome` joins `chat_new_gid` AND atomically erases `chat_old_gid` PSK!
        bob_dev2_storage.put_group(&dev2_seed_tomb).unwrap();
        assert_eq!(
            bob_dev2
                .issue_private_key_packages_for_ciphersuite(
                    &[0x01; 32],
                    1,
                    None,
                    now_secs,
                    PQ_SUITE,
                )
                .unwrap(),
            1
        );
        let sib_kp = bob_dev2
            .issued_private_key_packages()
            .unwrap()
            .into_iter()
            .find(|r| {
                r.recipient_slot == [0x01; 32]
                    && r.kind == cgka_traits::storage::PrivateKeyPackageKind::Sibling
            })
            .expect("issued sibling PQ KeyPackage");
        let SendResult::GroupEvolution {
            pending: add_dev2_pending,
            ..
        } = bob_dev1
            .send(SendIntent::AddOwnAccountDevices {
                group_id: chat_new_gid.clone(),
                siblings: vec![cgka_traits::engine::SiblingKeyPackage {
                    slot: [0x02; 32],
                    key_package: KeyPackage::new(sib_kp.key_package)
                        .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current),
                }],
                forwarded: Default::default(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution AddOwnAccountDevices");
        };
        bob_dev1.confirm_published(add_dev2_pending).unwrap();
        let owed = bob_dev1
            .owed_sibling_welcomes(Timestamp(now_secs + 3))
            .unwrap();
        assert_eq!(owed.len(), 1);
        let sib_welcome =
            cgka_engine::private_key_packages::SiblingWelcome::decode(&owed[0].content).unwrap();
        let join_res = bob_dev2
            .join_sibling_welcome(
                &sha256_id(b"sib-reinit-msg"),
                &sib_welcome,
                Some(Timestamp(now_secs + 3)),
            )
            .unwrap();
        assert!(matches!(
            join_res,
            cgka_traits::welcome::SiblingWelcomeJoin::Settled(IngestOutcome::Processed)
        ));
        assert_eq!(bob_dev2.group_context(&chat_new_gid).unwrap().epoch().0, 2);
        let settled_dev2_tomb = bob_dev2.reinit_tombstone(&chat_old_gid).unwrap().unwrap();
        assert!(settled_dev2_tomb.resumption_psk_erased);
        assert!(settled_dev2_tomb.openmls_reinit_info.is_none());
        let sib_edge = bob_dev2_storage
            .reinit_successor(&chat_old_gid)
            .unwrap()
            .expect("validated WelcomeRoute::Sibling must persist authenticated lineage");
        assert_eq!(sib_edge.predecessor_group_id, chat_old_gid);
        assert_eq!(sib_edge.successor_group_id, chat_new_gid);
        assert_eq!(
            bob_dev2_storage.list_group_reinit_lineage().unwrap(),
            vec![sib_edge]
        );
    }

    #[test]
    fn reinit_convergence_preflight_id_collisions_transient_fault_and_crash_reopen() {
        use cgka_traits::storage::{PrivateKeyPackageKind, WelcomeStorage as _};

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob.sqlite");
        let carol_db = dir.path().join("carol.sqlite");

        let (mut alice, _alice_storage) = open_reinit_client(
            None,
            b"p2-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"p2-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut carol, carol_storage) = open_reinit_client(
            Some(&carol_db),
            b"p2-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        alice.hydrate_stable_groups_from_storage().unwrap();
        bob.hydrate_stable_groups_from_storage().unwrap();
        carol.hydrate_stable_groups_from_storage().unwrap();

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let routing = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x71; 32], vec!["wss://relay.p2.example".to_owned()]).unwrap(),
        )
        .unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "ReInit Round1 Coverage".into(),
                description: String::new(),
                members: vec![bob_kp, carol_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing.clone(),
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);
        assert_eq!(join_raw(&mut carol, wires[1].clone()).unwrap(), old_gid);

        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob, &mut carol]);

        // `ReInitOffer` key packages must never leak via `issued_private_key_packages()`.
        assert_eq!(
            bob_storage
                .private_key_package_storage()
                .unwrap()
                .list_issued_private_key_packages()
                .unwrap()
                .len(),
            1
        );
        assert!(bob.issued_private_key_packages().unwrap().is_empty());

        // `codex #1`: pending convergence inputs (`Collecting`) block `prepare_reinit_commit`
        // rather than staging underneath an unresolved commit.
        let SendResult::GroupEvolution {
            msg: carol_upd_msg,
            pending: carol_upd_pending,
            ..
        } = carol
            .send(SendIntent::SelfUpdate {
                group_id: old_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution SelfUpdate on carol");
        };
        carol.confirm_published(carol_upd_pending).unwrap();
        carol
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();

        assert!(matches!(
            alice.ingest(carol_upd_msg.clone()).unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        let preflight_err = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap_err();
        assert!(
            matches!(
                preflight_err,
                EngineError::InvalidTransition(ref t) if t.from == "Converging" && t.to == "ReInit"
            ),
            "expected Converging -> ReInit InvalidTransition, got {preflight_err:?}"
        );
        assert!(alice.reinit_tombstone(&old_gid).unwrap().is_none());

        alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();
        deliver_and_settle_commit(&mut bob, &old_gid, carol_upd_msg);
        assert_eq!(alice.epoch(&old_gid).unwrap().0, 2);
        assert_eq!(bob.epoch(&old_gid).unwrap().0, 2);
        assert_eq!(carol.epoch(&old_gid).unwrap().0, 2);

        // `claude minor #8`: `answered_request_ids` on the retained `ReInitOffer` record is capped
        // FIFO at `MAX_ANSWERED_REINIT_REQUEST_IDS` (64).
        let alice_sender_id = alice.self_id();
        let initial_ref = bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap()[0]
            .key_package_ref
            .clone();
        let alice_leaf_on_bob = 0u32;
        let total_requests = cgka_engine::reinit::MAX_ANSWERED_REINIT_REQUEST_IDS + 6;
        for i in 0..total_requests {
            let req_id = format!("{i:064x}");
            let ev = MarmotAppEvent::new(
                hex::encode(alice_sender_id.as_slice()),
                now_secs + 10 + i as u64,
                cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST,
                vec![],
                cgka_engine::reinit::ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), req_id)
                    .unwrap()
                    .encode()
                    .unwrap(),
            );
            let plan = bob
                .handle_inbound_reinit_request(&old_gid, alice_leaf_on_bob, &alice_sender_id, &ev)
                .unwrap()
                .expect("distinct request_id must produce offer plan");
            assert!(plan.reused_retained_key_package);
            assert_eq!(plan.key_package_ref, initial_ref);
        }
        let bob_records = bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap();
        assert_eq!(bob_records.len(), 1);
        let PrivateKeyPackageKind::ReInitOffer {
            ref answered_request_ids,
            ..
        } = bob_records[0].kind
        else {
            panic!("expected ReInitOffer");
        };
        assert_eq!(
            answered_request_ids.len(),
            cgka_engine::reinit::MAX_ANSWERED_REINIT_REQUEST_IDS
        );
        // Newest request ID is still deduplicated (`Ok(None)`).
        let newest_ev = MarmotAppEvent::new(
            hex::encode(alice_sender_id.as_slice()),
            now_secs + 100,
            cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST,
            vec![],
            cgka_engine::reinit::ReInitKeyPackageRequestV1::new(
                u16::from(PQ_SUITE),
                format!("{:064x}", total_requests - 1),
            )
            .unwrap()
            .encode()
            .unwrap(),
        );
        assert!(
            bob.handle_inbound_reinit_request(
                &old_gid,
                alice_leaf_on_bob,
                &alice_sender_id,
                &newest_ev
            )
            .unwrap()
            .is_none()
        );
        // Oldest (`0`) was evicted FIFO, so re-delivering it reuses the offer again cleanly.
        let evicted_ev = MarmotAppEvent::new(
            hex::encode(alice_sender_id.as_slice()),
            now_secs + 101,
            cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST,
            vec![],
            cgka_engine::reinit::ReInitKeyPackageRequestV1::new(
                u16::from(PQ_SUITE),
                format!("{:064x}", 0usize),
            )
            .unwrap()
            .encode()
            .unwrap(),
        );
        let evicted_plan = bob
            .handle_inbound_reinit_request(
                &old_gid,
                alice_leaf_on_bob,
                &alice_sender_id,
                &evicted_ev,
            )
            .unwrap()
            .expect("evicted request_id should be answered again with reused offer");
        assert!(evicted_plan.reused_retained_key_package);

        // `codex #2`: explicit successor `new_group_id` must reject active, Disbanded,
        // Reinitialized, and forgotten groups in Phase 1 AND check again inside Phase 2 tx.
        let (active_gid, _) = alice
            .create_group(CreateGroupRequest {
                name: "Active Collision".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let (disbanded_gid, _) = alice
            .create_group(CreateGroupRequest {
                name: "Disband Collision".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        match alice
            .send(SendIntent::EnableDisbanding {
                group_id: disbanded_gid.clone(),
            })
            .unwrap()
        {
            SendResult::GroupEvolution {
                pending: en_disband_p,
                ..
            } => {
                alice.confirm_published(en_disband_p).unwrap();
                alice
                    .converge_stored_openmls_messages_at(&disbanded_gid, u64::MAX)
                    .unwrap();
            }
            SendResult::NoChange { .. } => {}
            other => panic!("unexpected EnableDisbanding result: {other:?}"),
        }
        let SendResult::DisbandRequested { .. } = alice
            .send(SendIntent::Disband {
                group_id: disbanded_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected DisbandRequested");
        };
        let disband_prepared = alice
            .converge_and_drain_queued_outbound_intents(&disbanded_gid, clock.now_ms())
            .unwrap();
        let SendResult::GroupEvolution {
            pending: disband_p, ..
        } = disband_prepared.into_iter().next().unwrap()
        else {
            panic!("expected Disband GroupEvolution");
        };
        alice.confirm_published(disband_p).unwrap();
        alice
            .converge_stored_openmls_messages_at(&disbanded_gid, u64::MAX)
            .unwrap();

        let (forgotten_gid, _) = alice
            .create_group(CreateGroupRequest {
                name: "Forgotten Collision".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        assert!(alice.forget_group_local(&forgotten_gid).unwrap());

        let bob_kp_src = bob.fresh_key_package().unwrap();
        let (reinit_src_gid, src_created) = alice
            .create_group(CreateGroupRequest {
                name: "Reinit Tomb Collision".into(),
                description: String::new(),
                members: vec![bob_kp_src],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes: src_w } = src_created else {
            panic!("expected FoundingGroupCreated");
        };
        join_raw(
            &mut bob,
            seal_and_bind(&mut alice, &src_w)
                .into_iter()
                .next()
                .unwrap(),
        )
        .unwrap();
        exchange_kind_462_463(&mut alice, &reinit_src_gid, None, &mut [&mut bob]);
        let SendResult::GroupEvolution {
            pending: src_p1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&reinit_src_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        alice.confirm_published(src_p1_pending).unwrap();
        alice
            .converge_stored_openmls_messages_at(&reinit_src_gid, u64::MAX)
            .unwrap();

        for (bad_gid, expected_substr) in [
            (active_gid.clone(), "already exists"),
            (disbanded_gid.clone(), "already exists"),
            (reinit_src_gid.clone(), "already exists"),
            (forgotten_gid.clone(), "forgot"),
        ] {
            let err = alice
                .prepare_reinit_commit(&old_gid, PQ_SUITE, Some(bad_gid))
                .unwrap_err();
            assert!(
                matches!(err, EngineError::Other(ref msg) if msg.contains(expected_substr)),
                "expected '{expected_substr}' collision error, got {err:?}"
            );
        }

        // Phase-2 transaction collision: occupy `coll_new_gid` after Phase-1 settles.
        let coll_new_gid = GroupId::new(vec![0xc2; 16]);
        let bob_kp_c = bob.fresh_key_package().unwrap();
        let (phase2_coll_gid, c_created) = alice
            .create_group(CreateGroupRequest {
                name: "Phase2 Coll".into(),
                description: String::new(),
                members: vec![bob_kp_c],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes: c_w } = c_created else {
            panic!("expected FoundingGroupCreated");
        };
        join_raw(
            &mut bob,
            seal_and_bind(&mut alice, &c_w).into_iter().next().unwrap(),
        )
        .unwrap();
        exchange_kind_462_463(&mut alice, &phase2_coll_gid, None, &mut [&mut bob]);
        let SendResult::GroupEvolution {
            pending: c_p1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&phase2_coll_gid, PQ_SUITE, Some(coll_new_gid.clone()))
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        alice.confirm_published(c_p1_pending).unwrap();
        alice
            .converge_stored_openmls_messages_at(&phase2_coll_gid, u64::MAX)
            .unwrap();
        alice
            .create_group_with_chosen_id_and_audit_context(
                CreateGroupRequest {
                    name: "Existing Target".into(),
                    description: String::new(),
                    members: vec![],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                },
                coll_new_gid.clone(),
                None,
                Timestamp(u64::MAX),
                None,
            )
            .unwrap();
        let err_p2 = alice.complete_reinit_phase2(&phase2_coll_gid).unwrap_err();
        assert!(
            matches!(err_p2, EngineError::Other(ref msg) if msg.contains("already exists")),
            "expected Phase-2 free-id rejection, got {err_p2:?}"
        );
        assert_eq!(
            alice.group_record(&coll_new_gid).unwrap().name,
            "Existing Target"
        );
        assert!(alice.reinit_tombstone(&phase2_coll_gid).unwrap().is_some());

        // `codex #3` + `codex #4` + `claude #1`: deliver Phase-2 `ReInit` Welcomes early, inject a
        // scoped SQLite ABORT trigger during Phase-1 settlement so `do_join_peeled_welcome` hits a
        // retryable `StorageError`, verify Welcomes are retained, drop trigger, then verify:
        // - explicit `bob.reevaluate_pending_reinit_welcomes()` joins cleanly, AND
        // - reopen + `carol_reopened.hydrate_all_stored_groups()` recovers automatically
        //   after `hydrate_stable_groups_from_storage()` stays MLS-free.
        let SendResult::GroupEvolution {
            msg: p1_msg,
            pending: p1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution for old_gid Phase 1");
        };
        alice.confirm_published(p1_pending).unwrap();
        alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();
        let p2_out = alice.complete_reinit_phase2(&old_gid).unwrap();
        let new_gid = p2_out.new_group_id.clone();

        for (peer, w) in [
            (&mut bob, &p2_out.welcomes[0]),
            (&mut carol, &p2_out.welcomes[1]),
        ] {
            let (wire, peeled) = seal_reinit_welcome_bundle(&mut alice, w, Timestamp(now_secs + 5));
            let outcome = deliver_reinit_welcome(peer, wire, peeled, None);
            assert!(
                matches!(outcome, IngestOutcome::Buffered { ref group_id, .. } if group_id == &old_gid),
                "expected early ReInit Welcome to defer against old_gid, got {outcome:?}"
            );
        }
        assert_eq!(bob_storage.list_welcomes().unwrap().len(), 1);
        assert_eq!(carol_storage.list_welcomes().unwrap().len(), 1);

        let new_gid_hex = hex::encode(new_gid.as_slice());
        let install_trigger = format!(
            "CREATE TRIGGER test_fail_reinit_join \
             BEFORE INSERT ON cgka_groups \
             WHEN NEW.id = X'{new_gid_hex}' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected transient storage fault'); \
             END;"
        );
        bob_storage
            .execute_batch_for_test(&install_trigger)
            .unwrap();
        carol_storage
            .execute_batch_for_test(&install_trigger)
            .unwrap();

        deliver_and_settle_commit(&mut bob, &old_gid, p1_msg.clone());
        deliver_and_settle_commit(&mut carol, &old_gid, p1_msg);

        assert!(bob.reinit_tombstone(&old_gid).unwrap().is_some());
        assert!(carol.reinit_tombstone(&old_gid).unwrap().is_some());
        assert!(matches!(
            bob.group_context(&new_gid),
            Err(EngineError::UnknownGroup(_))
        ));
        assert!(matches!(
            carol.group_context(&new_gid),
            Err(EngineError::UnknownGroup(_))
        ));
        assert_eq!(bob_storage.list_welcomes().unwrap().len(), 1);
        assert_eq!(carol_storage.list_welcomes().unwrap().len(), 1);

        bob_storage
            .execute_batch_for_test("DROP TRIGGER test_fail_reinit_join;")
            .unwrap();
        carol_storage
            .execute_batch_for_test("DROP TRIGGER test_fail_reinit_join;")
            .unwrap();

        assert_eq!(bob.reevaluate_pending_reinit_welcomes().unwrap(), 1);
        assert_eq!(bob.group_context(&new_gid).unwrap().epoch().0, 1);
        assert!(bob_storage.list_welcomes().unwrap().is_empty());
        assert!(
            bob.reinit_tombstone(&old_gid)
                .unwrap()
                .unwrap()
                .resumption_psk_erased
        );

        drop(carol);
        drop(carol_storage);
        let (mut carol_reopened, carol_reopened_storage) = open_reinit_client(
            Some(&carol_db),
            b"p2-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock,
        );
        carol_reopened.hydrate_stable_groups_from_storage().unwrap();
        assert!(matches!(
            carol_reopened.group_context(&new_gid),
            Err(EngineError::UnknownGroup(_))
        ));
        assert_eq!(carol_reopened_storage.list_welcomes().unwrap().len(), 1);

        carol_reopened.hydrate_all_stored_groups().unwrap();
        assert_eq!(carol_reopened.group_context(&new_gid).unwrap().epoch().0, 1);
        assert!(carol_reopened_storage.list_welcomes().unwrap().is_empty());
        assert!(
            carol_reopened
                .reinit_tombstone(&old_gid)
                .unwrap()
                .unwrap()
                .resumption_psk_erased
        );
    }

    #[test]
    fn pq_reinit_non_creator_offer_renewal_keeps_latest_abandonment_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("renew-alice.sqlite");
        let bob_db = dir.path().join("renew-bob.sqlite");
        let carol_db = dir.path().join("renew-carol.sqlite");
        let real_now = SystemWallClock.now().0;
        let clock = FixedWallClock::at(real_now);

        let (mut alice, _) = open_reinit_client(
            Some(&alice_db),
            b"renew-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"renew-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut carol, carol_storage) = open_reinit_client(
            Some(&carol_db),
            b"renew-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let routing = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x61; 32], vec!["wss://relay.renew".to_owned()]).unwrap(),
        )
        .unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Offer Renewal".into(),
                description: String::new(),
                members: vec![bob_kp, carol_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);
        assert_eq!(join_raw(&mut carol, wires[1].clone()).unwrap(), old_gid);

        // Offer 1 issued ~77 days in the past so its `not_after` (`T1`) sits just below
        // the 7-day remaining-lifetime floor when `clock` returns to `real_now` (where OpenMLS
        // `SystemTime::now()` validates `G_new` LeafNode lifetimes).
        let offer1_ts = real_now
            - (REINIT_MAX_OFFER_LIFETIME_SECS - 3_600 - REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS
                + 100);
        clock.set(offer1_ts);
        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob, &mut carol]);
        let bob_offer1 = bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap();
        assert_eq!(bob_offer1.len(), 1);
        let t1 = bob_offer1[0].not_after;

        // Return to `real_now`: Offer 1 remaining lifetime is below 604_800s so Offer 2 is minted (`T2 > T1`).
        let renew_ts = real_now;
        clock.set(renew_ts);
        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob, &mut carol]);

        let bob_offers = bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap();
        assert_eq!(bob_offers.len(), 2, "old + renewed offer both retained");
        assert!(
            bob_offers
                .iter()
                .all(|r| matches!(r.kind, PrivateKeyPackageKind::ReInitOffer { .. }))
        );
        let t2 = bob_offers
            .iter()
            .map(|r| r.not_after)
            .max()
            .expect("renewed offer not_after");
        assert!(t2 > t1);

        // Alice commits Phase 1 using the latest valid offer (offer 2) and builds G_new.
        let SendResult::GroupEvolution {
            msg: p1_msg,
            pending: p1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        alice.confirm_published(p1_pending).unwrap();
        alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();
        let p2_out = alice.complete_reinit_phase2(&old_gid).unwrap();
        let new_gid = p2_out.new_group_id.clone();

        deliver_and_settle_commit(&mut bob, &old_gid, p1_msg.clone());
        deliver_and_settle_commit(&mut carol, &old_gid, p1_msg);

        let bob_tomb = bob.reinit_tombstone(&old_gid).unwrap().unwrap();
        assert_eq!(
            bob_tomb.abandonment_deadline, t2,
            "non-creator abandonment_deadline must track latest renewed offer (T2), not lapsed T1"
        );
        let carol_tomb = carol.reinit_tombstone(&old_gid).unwrap().unwrap();
        assert_eq!(carol_tomb.abandonment_deadline, t2);

        // Advance past T1 (but still strictly before T2): neither sweep nor reopen may erase PSK/offer 2.
        let past_t1 = t1 + 100;
        assert!(past_t1 < t2);
        clock.set(past_t1);
        assert!(bob.sweep_expired_reinit_predecessors().unwrap().is_empty());

        drop(bob);
        drop(bob_storage);
        let (mut bob_reopened, bob_reopened_storage) = open_reinit_client(
            Some(&bob_db),
            b"renew-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        bob_reopened.hydrate_stable_groups_from_storage().unwrap();
        bob_reopened.hydrate_all_stored_groups().unwrap();
        let bob_after_reopen = bob_reopened.reinit_tombstone(&old_gid).unwrap().unwrap();
        assert!(!bob_after_reopen.resumption_psk_erased);
        assert_eq!(
            bob_reopened_storage
                .private_key_package_storage()
                .unwrap()
                .list_issued_private_key_packages()
                .unwrap()
                .len(),
            2
        );

        let w_bob = p2_out
            .welcomes
            .iter()
            .find(|w| w.recipient == bob_reopened.self_id())
            .unwrap();
        let (bob_wire, bob_peeled) =
            seal_reinit_welcome_bundle(&mut alice, w_bob, Timestamp(renew_ts));
        assert_eq!(
            deliver_reinit_welcome(&mut bob_reopened, bob_wire, bob_peeled, None),
            IngestOutcome::Processed
        );
        assert_eq!(bob_reopened.group_context(&new_gid).unwrap().epoch().0, 1);

        let SendResult::ApplicationMessage { msg: chat_msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: new_gid.clone(),
                payload: chat_payload(&alice.self_id(), "post-renewal-ok", past_t1),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected ApplicationMessage");
        };
        assert_eq!(
            bob_reopened.ingest(chat_msg).unwrap(),
            IngestOutcome::Processed
        );

        // Unjoined Carol advances past T2: open-time sweep erases PSK and unused local offers.
        drop(carol);
        drop(carol_storage);
        clock.set(t2);
        let (mut carol_expired, carol_expired_storage) = open_reinit_client(
            Some(&carol_db),
            b"renew-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock,
        );
        carol_expired.hydrate_stable_groups_from_storage().unwrap();
        let carol_erased = carol_expired.reinit_tombstone(&old_gid).unwrap().unwrap();
        assert!(carol_erased.resumption_psk_erased);
        assert!(
            carol_expired_storage
                .private_key_package_storage()
                .unwrap()
                .list_issued_private_key_packages()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn pq_reinit_phase2_external_ratchet_tree_crash_recovery_and_deferred_bucket_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("tree-rec-alice.sqlite");
        let bob_db = dir.path().join("tree-rec-bob.sqlite");
        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);

        let (mut alice, _) = open_reinit_client(
            Some(&alice_db),
            b"tree-rec-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"tree-rec-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let routing = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x62; 32], vec!["wss://relay.treerec".to_owned()]).unwrap(),
        )
        .unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Tree Crash Recovery".into(),
                description: String::new(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);

        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob]);

        let SendResult::GroupEvolution {
            msg: p1_msg,
            pending: p1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        alice.confirm_published(p1_pending).unwrap();
        alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();

        // A crash after the external Phase 2 is prepared, before it commits,
        // leaves staged OpenMLS state under `G_new`'s id and a blob nobody
        // uploaded; forgetting `prepared` skips its cleanup the same way. The
        // Phase 2 stays owed, and the next attempt discards that leftover.
        // While a prepared Phase 2 lives, no other attempt may discard its
        // staged state (and so let its drop delete a successor that attempt
        // committed).
        let crashed = alice.prepare_reinit_phase2_reference(&old_gid).unwrap();
        let crashed_blob = *crashed.blob_sha256();
        assert!(matches!(
            alice.complete_reinit_phase2(&old_gid),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_phase2_in_flight"
            ))
        ));
        std::mem::forget(crashed);
        drop(alice);
        let (mut alice, _) = open_reinit_client(
            Some(&alice_db),
            b"tree-rec-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        alice.hydrate_all_stored_groups().unwrap();
        assert!(
            !alice
                .reinit_tombstone(&old_gid)
                .unwrap()
                .unwrap()
                .resumption_psk_erased
        );

        // Phase 2 by reference, then the caller crashes before publishing.
        let p2_initial = complete_reinit_phase2(&mut alice, &old_gid, false);
        assert_eq!(
            alice
                .outbound_ratchet_tree_blob(&crashed_blob)
                .unwrap()
                .map(|blob| blob.state),
            Some(cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Condemned)
        );
        let expected_new_gid = p2_initial.new_group_id.clone();
        let expected_tree = p2_initial
            .external_ratchet_tree
            .clone()
            .expect("external_ratchet_tree must be returned");
        let expected_welcomes = p2_initial.welcomes.clone();
        drop(p2_initial);
        drop(alice);

        let (mut alice_reopened, _) = open_reinit_client(
            Some(&alice_db),
            b"tree-rec-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        alice_reopened.hydrate_all_stored_groups().unwrap();
        assert_eq!(
            alice_reopened
                .reinit_epoch1_external_ratchet_tree(&expected_new_gid)
                .unwrap()
                .as_deref(),
            Some(expected_tree.as_slice())
        );

        // A retry returns the committed Welcomes and tree.
        let p2_recovered = alice_reopened.complete_reinit_phase2(&old_gid).unwrap();
        assert_eq!(p2_recovered.new_group_id, expected_new_gid);
        assert_eq!(
            p2_recovered.external_ratchet_tree.as_deref(),
            Some(expected_tree.as_slice())
        );
        assert_eq!(p2_recovered.welcomes, expected_welcomes);

        // Part B: On Bob, saturate the external non-`ReInit` deferred Welcome bucket (8 slots)
        // for `expected_new_gid`, verify the 9th refuses cleanly with `ResourceRefused`, and
        // verify Alice's genuine Epoch-1 `ReInit` Welcome STILL defers into the dedicated ReInit
        // bucket without being starved, then joins automatically using `expected_tree` on settle.
        {
            let maintenance = bob_storage.maintenance_storage().unwrap();
            let mut state = maintenance
                .group_maintenance(&old_gid)
                .unwrap()
                .unwrap_or_else(|| GroupMaintenanceState {
                    group_id: old_gid.clone(),
                    enrolled_at: None,
                    periodic_enrolled: false,
                    last_own_leaf_rotation_at: None,
                    next_periodic_rotation_at: None,
                    leaf_refresh_due_at: None,
                    post_join_history: None,
                    reinit_request: None,
                    reinit_candidates: Vec::new(),
                    reinit_auto_upgrade: None,
                });
            state.reinit_candidates.push(ReInitCandidate {
                group_id: old_gid.clone(),
                source_epoch: EpochId(1),
                old_ciphersuite: u16::from(DEFAULT_CIPHERSUITE),
                commit_id: sha256_id(b"cand-bucket-iso"),
                content_commit_id: sha256_id(b"cand-bucket-iso"),
                commit_digest: [0u8; 32],
                actor: alice_reopened.self_id(),
                old_creator_leaf_index: 0,
                local_was_committer_leaf: false,
                proposal_tls: Vec::new(),
                new_group_id: expected_new_gid.clone(),
                new_version: 1,
                new_ciphersuite: u16::from(PQ_SUITE),
                new_extensions_tls: Vec::new(),
                primary_creator_signature_key: vec![0x77; 1952],
                old_leaf_keys: Vec::new(),
                former_members: Vec::new(),
            });
            maintenance.put_group_maintenance(&state).unwrap();
        }
        drop(bob);
        drop(bob_storage);
        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"tree-rec-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        bob.hydrate_all_stored_groups().unwrap();

        for i in 0u8..9u8 {
            let seed = format!("bucket-ext-{i}");
            let (mut ext, _) = open_reinit_client(
                None,
                seed.as_bytes(),
                &[DEFAULT_CIPHERSUITE],
                &[],
                clock.clone(),
            );
            let kp = bob.fresh_key_package().unwrap();
            let ext_routing = encode_nostr_routing_v1(
                &NostrRoutingV1::new([0x90 + i; 32], vec!["wss://relay.ext".to_owned()]).unwrap(),
            )
            .unwrap();
            let (_, created_ext) = ext
                .create_group_with_chosen_id_and_audit_context(
                    CreateGroupRequest {
                        name: format!("Bucket Ext {i}"),
                        description: String::new(),
                        members: vec![kp],
                        required_features: vec![],
                        app_components: vec![AppComponentData {
                            component_id: NOSTR_ROUTING_COMPONENT_ID,
                            data: ext_routing,
                        }],
                        initial_admins: vec![],
                    },
                    expected_new_gid.clone(),
                    None,
                    Timestamp(u64::MAX),
                    None,
                )
                .unwrap();
            let SendResult::FoundingGroupCreated { welcomes: ext_w } = created_ext else {
                panic!("expected FoundingGroupCreated");
            };
            let mut ext_msg = seal_and_bind(&mut ext, &ext_w).into_iter().next().unwrap();
            ext_msg.timestamp = Timestamp(now_secs);
            let outcome = ingest_raw(&mut bob, ext_msg).unwrap();
            if i < 8 {
                assert!(
                    matches!(outcome, IngestOutcome::Buffered { ref group_id, .. } if group_id == &old_gid),
                    "expected external Welcome {i} to defer, got {outcome:?}"
                );
            } else {
                assert!(
                    matches!(
                        outcome,
                        IngestOutcome::ResourceRefused {
                            ref group_id,
                            resource: InboundResourceLimit::TransportDeferredCapacity,
                        } if group_id == &old_gid
                    ),
                    "expected external bucket overflow ResourceRefused for welcome {i}, got {outcome:?}"
                );
            }
        }

        let (bob_wire, bob_peeled) = seal_reinit_welcome_bundle(
            &mut alice_reopened,
            &p2_recovered.welcomes[0],
            Timestamp(now_secs),
        );
        let reinit_deferred = deliver_reinit_welcome(
            &mut bob,
            bob_wire,
            bob_peeled,
            Some(expected_tree.as_slice()),
        );
        assert!(
            matches!(reinit_deferred, IngestOutcome::Buffered { ref group_id, .. } if group_id == &old_gid),
            "genuine ReInit Welcome must not be starved by full external bucket, got {reinit_deferred:?}"
        );
        assert_eq!(bob_storage.list_welcomes().unwrap().len(), 9);

        deliver_and_settle_commit(&mut bob, &old_gid, p1_msg);
        assert_eq!(bob.group_context(&expected_new_gid).unwrap().epoch().0, 1);
        assert!(bob_storage.list_welcomes().unwrap().is_empty());

        let SendResult::ApplicationMessage { msg: post_msg, .. } = alice_reopened
            .send(SendIntent::AppMessage {
                group_id: expected_new_gid,
                payload: chat_payload(&alice_reopened.self_id(), "recovered-tree-ok", now_secs),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected ApplicationMessage");
        };
        assert_eq!(bob.ingest(post_msg).unwrap(), IngestOutcome::Processed);
    }

    /// mdk#4199: a crash between preparing an external-tree Phase 2 and
    /// committing it leaves `G_new`'s staged OpenMLS state and an unreleased
    /// blob. When that Phase 2 is abandoned instead of retried (dismissal,
    /// the abandonment sweep, or the sweep a reopen runs past the deadline),
    /// the predecessor's secret is erased and nothing would retry it, so the
    /// abandonment itself deletes the staged state and condemns the blob.
    #[test]
    fn pq_reinit_abandoned_phase2_discards_its_staged_successor() {
        #[derive(Clone, Copy, Debug)]
        enum Abandon {
            Dismiss,
            Sweep,
            ReopenPastDeadline,
        }
        for abandon in [
            Abandon::Dismiss,
            Abandon::Sweep,
            Abandon::ReopenPastDeadline,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let alice_db = dir.path().join("abandon-alice.sqlite");
            let now_secs = SystemWallClock.now().0;
            let clock = FixedWallClock::at(now_secs);
            let open_alice = |clock: &FixedWallClock| {
                open_reinit_client(
                    Some(&alice_db),
                    b"abandon-alice",
                    &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                    &[],
                    clock.clone(),
                )
            };
            let (mut alice, _) = open_alice(&clock);
            let (mut bob, _) = open_reinit_client(
                None,
                b"abandon-bob",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[],
                clock.clone(),
            );
            let bob_kp = bob.fresh_key_package().unwrap();
            let routing = encode_nostr_routing_v1(
                &NostrRoutingV1::new([0x63; 32], vec!["wss://relay.abandon".to_owned()]).unwrap(),
            )
            .unwrap();
            let (old_gid, created) = alice
                .create_group(CreateGroupRequest {
                    name: "Abandoned Phase 2".into(),
                    description: String::new(),
                    members: vec![bob_kp],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: routing,
                    }],
                    initial_admins: vec![],
                })
                .unwrap();
            let SendResult::FoundingGroupCreated { welcomes } = created else {
                panic!("expected FoundingGroupCreated");
            };
            let wires = seal_and_bind(&mut alice, &welcomes);
            assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);
            exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob]);
            let SendResult::GroupEvolution { pending, .. } = alice
                .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
                .unwrap()
            else {
                panic!("expected GroupEvolution");
            };
            alice.confirm_published(pending).unwrap();
            alice
                .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
                .unwrap();

            // The crash: the prepared Phase 2's cleanup never runs.
            let crashed = alice.prepare_reinit_phase2_reference(&old_gid).unwrap();
            let blob_sha = *crashed.blob_sha256();
            std::mem::forget(crashed);
            drop(alice);
            let tombstone = {
                let (mut alice, _) = open_alice(&clock);
                alice.hydrate_all_stored_groups().unwrap();
                alice.reinit_tombstone(&old_gid).unwrap().unwrap()
            };
            let staged_mls = |storage: &SqliteAccountStorage| {
                MlsGroup::load(
                    storage.mls_storage(),
                    &openmls::group::GroupId::from_slice(tombstone.new_group_id.as_slice()),
                )
                .unwrap()
                .is_some()
            };

            let past_deadline = FixedWallClock::at(tombstone.abandonment_deadline + 1);
            let (alice, alice_storage) = match abandon {
                Abandon::Dismiss => {
                    let (mut alice, storage) = open_alice(&clock);
                    alice.hydrate_all_stored_groups().unwrap();
                    assert!(
                        staged_mls(&storage),
                        "{abandon:?}: the crash left G_new staged"
                    );
                    alice.dismiss_reinit_predecessor(&old_gid).unwrap();
                    (alice, storage)
                }
                Abandon::Sweep => {
                    let (mut alice, storage) = open_alice(&clock);
                    alice.hydrate_all_stored_groups().unwrap();
                    assert!(
                        staged_mls(&storage),
                        "{abandon:?}: the crash left G_new staged"
                    );
                    clock.set(tombstone.abandonment_deadline + 1);
                    assert_eq!(
                        alice.sweep_expired_reinit_predecessors().unwrap(),
                        vec![old_gid.clone()]
                    );
                    (alice, storage)
                }
                Abandon::ReopenPastDeadline => {
                    let (mut alice, storage) = open_alice(&past_deadline);
                    alice.hydrate_all_stored_groups().unwrap();
                    (alice, storage)
                }
            };
            assert!(
                alice
                    .reinit_tombstone(&old_gid)
                    .unwrap()
                    .unwrap()
                    .resumption_psk_erased,
                "{abandon:?}: the Phase 2 is abandoned"
            );
            assert!(
                !staged_mls(&alice_storage),
                "{abandon:?}: abandoning the Phase 2 deletes G_new's staged state"
            );
            assert_eq!(
                alice
                    .outbound_ratchet_tree_blob(&blob_sha)
                    .unwrap()
                    .map(|blob| blob.state),
                Some(cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Condemned),
                "{abandon:?}: and condemns its unreleased blob"
            );
        }
    }

    /// mdk#4199: measuring a `ReInit`'s Phase 2 before its Phase 1 Commit
    /// stages and merges that Commit into `G_old` and builds `G_new`, then
    /// undoes both, even inside a caller's transaction that goes on to
    /// commit: `G_old` keeps its epoch, no placeholder `G_new` is left, and
    /// the real Commit stages afterwards.
    #[test]
    fn pq_reinit_measurement_writes_nothing_inside_a_committed_transaction() {
        use cgka_traits::storage::StorageProvider as _;
        let clock = FixedWallClock::at(SystemWallClock.now().0);
        let (mut alice, alice_storage) = open_reinit_client(
            None,
            b"measure-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, _) = open_reinit_client(
            None,
            b"measure-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock,
        );
        let bob_kp = bob.fresh_key_package().unwrap();
        let routing = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x64; 32], vec!["wss://relay.measure".to_owned()]).unwrap(),
        )
        .unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Measured".into(),
                description: String::new(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);
        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob]);
        let mls_epoch = |group_id: &[u8]| {
            MlsGroup::load(
                alice_storage.mls_storage(),
                &openmls::group::GroupId::from_slice(group_id),
            )
            .unwrap()
            .map(|group| group.epoch().as_u64())
        };
        let epoch = mls_epoch(old_gid.as_slice());

        let measured = alice_storage
            .with_transaction(|_| {
                alice.measure_reinit_phase2_before_commit(
                    &old_gid,
                    PQ_SUITE,
                    cgka_engine::ReInitAccountProofTransition::Preserve,
                    true,
                )
            })
            .unwrap();

        assert_eq!(measured.inline.welcomes.len(), 1, "Bob's Welcome");
        assert_eq!(mls_epoch(old_gid.as_slice()), epoch, "G_old is unmerged");
        assert_eq!(mls_epoch(&[0; 16]), None, "no placeholder G_new is left");
        assert!(matches!(
            alice
                .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
                .unwrap(),
            SendResult::GroupEvolution { .. }
        ));
    }

    #[test]
    fn pq_reinit_own_checkpoint_replay_evicts_stale_offer_on_same_key_recover_members() {
        use cgka_traits::group_recovery::{
            GroupMemberRecovery, GroupRecoveryBody, GroupRecoveryMessage,
        };
        use cgka_traits::storage::{GroupStorage as _, MessageStorage as _};

        let dir = tempfile::tempdir().unwrap();
        let alice_db = dir.path().join("ckpt-alice.sqlite");
        let bob_db = dir.path().join("ckpt-bob.sqlite");
        let real_now = SystemWallClock.now().0;
        let clock = FixedWallClock::at(real_now);

        let (mut alice, alice_storage) = open_reinit_client(
            Some(&alice_db),
            b"ckpt-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, _) = open_reinit_client(
            Some(&bob_db),
            b"ckpt-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut carol, _) = open_reinit_client(
            None,
            b"ckpt-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let routing = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x66; 32], vec!["wss://relay.ckpt".to_owned()]).unwrap(),
        )
        .unwrap();
        let (gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Checkpoint Same-Key Recover".into(),
                description: String::new(),
                members: vec![bob_kp, carol_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), gid);
        assert_eq!(join_raw(&mut carol, wires[1].clone()).unwrap(), gid);

        // Exchange kind 462/463 offers at epoch 1 so Alice caches Bob's PQ offer.
        exchange_kind_462_463(&mut alice, &gid, None, &mut [&mut bob, &mut carol]);
        let bob_sig_key = bob.own_signature_key();
        let bob_leaf_index = alice_storage
            .get_group(&gid)
            .unwrap()
            .reinit_offers
            .iter()
            .find(|offer| offer.old_leaf_signature_key == bob_sig_key)
            .expect("Bob's cached ReInit offer present")
            .sender_leaf_index;
        let initial_incarnation = alice_storage
            .get_group(&gid)
            .unwrap()
            .leaf_incarnations
            .get(&bob_leaf_index)
            .copied();
        assert_eq!(initial_incarnation, Some(EpochId(1)));

        // Advance all 3 peers to epoch 2 so Bob retains an epoch-2 anchor, then fork at epoch 2
        // and drop Bob's anchor so Bob naturally enters `Unrecoverable` (which `sign_group_recovery` requires).
        let SendResult::GroupEvolution {
            msg: setup_commit,
            pending: setup_pending,
            ..
        } = alice
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected setup SelfUpdate");
        };
        alice.confirm_published(setup_pending).unwrap();
        deliver_and_settle_commit(&mut bob, &gid, setup_commit.clone());
        deliver_and_settle_commit(&mut carol, &gid, setup_commit);
        assert_eq!(bob.epoch(&gid).unwrap(), EpochId(2));

        let SendResult::GroupEvolution {
            msg: e2_alice_commit,
            pending: e2_alice_pending,
            ..
        } = alice
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected Alice e2 SelfUpdate");
        };
        alice.confirm_published(e2_alice_pending).unwrap();
        deliver_and_settle_commit(&mut carol, &gid, e2_alice_commit.clone());

        let SendResult::GroupEvolution {
            pending: bob_fork_pending,
            ..
        } = bob
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected Bob fork SelfUpdate");
        };
        bob.confirm_published(bob_fork_pending).unwrap();
        drop(bob);
        let bob_storage_reopen = SqliteAccountStorage::open_encrypted(&bob_db, &db_key()).unwrap();
        bob_storage_reopen
            .release_group_snapshot(&gid, "openmls-retained-anchor-2")
            .expect("release Bob epoch-2 anchor");
        drop(bob_storage_reopen);

        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"ckpt-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        bob.hydrate_all_stored_groups().unwrap();
        assert!(matches!(
            ingest_raw(&mut bob, e2_alice_commit).unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        let _ = bob.converge_stored_openmls_messages_at(&gid, 0);
        let _ = bob.converge_stored_openmls_messages_at(&gid, 60_000);
        assert!(bob_storage.get_group(&gid).unwrap().unrecoverable);

        let e0 = alice.epoch(&gid).unwrap();
        assert_eq!(e0, EpochId(3));
        assert!(
            alice
                .reinit_readiness(&gid, PQ_SUITE)
                .unwrap()
                .all_offers_ready,
            "Alice must still hold valid offers from all members at epoch 3"
        );
        assert_eq!(
            alice_storage
                .get_group(&gid)
                .unwrap()
                .leaf_incarnations
                .get(&bob_leaf_index)
                .copied(),
            Some(EpochId(1))
        );

        // Carol concurrently commits an Ordinary SelfUpdate at epoch 3 (`e0`), held aside
        // to trigger convergence rewind on Alice.
        let SendResult::GroupEvolution {
            msg: carol_self_update,
            pending: carol_pending,
            ..
        } = carol
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected Carol SelfUpdate");
        };
        carol.confirm_published(carol_pending).unwrap();

        // Bob (now Unrecoverable) mints a fresh KeyPackage under the SAME signature key and signs a recovery Grant;
        // Alice commits inline Remove+Add (`RecoverMembers`, Priority::Privileged) at 3 -> 4.
        let bob_recovery_kp = bob.fresh_key_package().unwrap();
        let bob_source = alice
            .group_recovery_source(
                &gid,
                &bob.self_id(),
                &bob.own_recovery_key_hash(&gid).unwrap(),
            )
            .unwrap();
        let request_id = [0x88; 32];
        let expires_at = clock.now().0 + 600;
        let unsigned_grant = GroupRecoveryMessage {
            group_id: gid.clone(),
            request_id,
            expires_at,
            body: GroupRecoveryBody::Grant {
                source: bob_source.clone(),
                key_package: bob_recovery_kp.clone(),
                device_signature: Vec::new(),
            },
        };
        let device_signature = bob
            .sign_group_recovery(&gid, &alice.self_id(), &unsigned_grant)
            .unwrap();
        let SendResult::GroupEvolution {
            msg: rec_msg,
            pending: rec_pending,
            welcomes: rec_welcomes,
            ..
        } = alice
            .send(SendIntent::RecoverMembers {
                group_id: gid.clone(),
                members: vec![GroupMemberRecovery {
                    member: bob.self_id(),
                    source: bob_source,
                    key_package: bob_recovery_kp,
                    request_id,
                    expires_at,
                    device_signature,
                }],
            })
            .unwrap()
        else {
            panic!("expected RecoverMembers GroupEvolution");
        };
        alice.confirm_published(rec_pending).unwrap();
        let post_rec_epoch = EpochId(e0.0 + 1);
        assert_eq!(alice.epoch(&gid).unwrap(), post_rec_epoch);

        // Confirm Bob's replacement occupies the exact same `bob_leaf_index` with the exact same
        // `bob_sig_key` (so key-diff detection alone would miss the inline replacement).
        let after_commit_rec = alice_storage.get_group(&gid).unwrap();
        assert_eq!(
            after_commit_rec
                .leaf_incarnations
                .get(&bob_leaf_index)
                .copied(),
            Some(post_rec_epoch)
        );
        assert!(
            !after_commit_rec
                .reinit_offers
                .iter()
                .any(|o| o.sender_leaf_index == bob_leaf_index)
        );
        {
            let crypto = new_crypto();
            let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
                &crypto,
                alice_storage.mls_storage(),
            );
            let mls_gid = openmls::group::GroupId::from_slice(gid.as_slice());
            let mls_group = openmls::group::MlsGroup::load(provider.storage(), &mls_gid)
                .unwrap()
                .unwrap();
            let replaced_leaf = mls_group
                .member_at(openmls::prelude::LeafNodeIndex::new(bob_leaf_index))
                .expect("replacement must occupy the freed slot");
            assert_eq!(
                replaced_leaf.signature_key.as_slice(),
                bob_sig_key.as_slice()
            );
        }

        // Phase A: deliver Carol's concurrent E3 SelfUpdate commit to Alice, exercising candidate
        // materialization of Alice's Privileged `RecoverMembers` checkpoint branch over Ordinary.
        let carol_update_id = carol_self_update.id.clone();
        let outcome = ingest_raw(&mut alice, carol_self_update).unwrap();
        assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
        alice
            .advance_convergence_inputs_until_settled(&gid, u64::MAX)
            .unwrap();
        assert_eq!(alice.epoch(&gid).unwrap(), post_rec_epoch);
        let phase_a_rec = alice_storage.get_group(&gid).unwrap();
        assert_eq!(
            phase_a_rec.leaf_incarnations.get(&bob_leaf_index).copied(),
            Some(post_rec_epoch)
        );
        assert!(
            !phase_a_rec
                .reinit_offers
                .iter()
                .any(|offer| offer.sender_leaf_index == bob_leaf_index)
        );

        // Phase B: force an actual apply-time rewind + own-checkpoint replay of `rec_msg` from the
        // retained Epoch-3 anchor (which still carries Bob's Epoch-1 incarnation and stale offer),
        // reopen Alice from disk, and re-converge so `update_group_record_from_replay` writes the
        // checkpointed Epoch-4 state.
        let rec_msg_id = rec_msg.id.clone();
        drop(alice);
        alice_storage
            .rollback_group_state_keeping_live_records(&gid, "openmls-retained-anchor-3")
            .unwrap();
        let mut rec_row = alice_storage.get_message(&rec_msg_id).unwrap();
        rec_row.state = cgka_traits::message::MessageState::ConvergenceDeferred;
        alice_storage.put_message(&rec_row).unwrap();
        let mut carol_row = alice_storage.get_message(&carol_update_id).unwrap();
        carol_row.state = cgka_traits::message::MessageState::Retryable;
        alice_storage.put_message(&carol_row).unwrap();
        let rewound_rec = alice_storage.get_group(&gid).unwrap();
        assert_eq!(rewound_rec.epoch, e0);
        assert_eq!(
            rewound_rec.leaf_incarnations.get(&bob_leaf_index).copied(),
            Some(EpochId(1))
        );
        assert!(
            rewound_rec
                .reinit_offers
                .iter()
                .any(|offer| offer.sender_leaf_index == bob_leaf_index)
        );
        drop(alice_storage);

        let (mut alice, alice_storage) = open_reinit_client(
            Some(&alice_db),
            b"ckpt-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        alice.hydrate_all_stored_groups().unwrap();
        alice
            .converge_stored_openmls_messages_at(&gid, u64::MAX)
            .unwrap();

        assert_eq!(alice.epoch(&gid).unwrap(), post_rec_epoch);
        let replayed_rec = alice_storage.get_group(&gid).unwrap();
        assert_eq!(
            replayed_rec.leaf_incarnations.get(&bob_leaf_index).copied(),
            Some(post_rec_epoch),
            "own-checkpoint replay must preserve new incarnation epoch on same-slot same-key RecoverMembers"
        );
        assert!(
            !replayed_rec
                .reinit_offers
                .iter()
                .any(|offer| offer.sender_leaf_index == bob_leaf_index),
            "own-checkpoint replay must evict stale pre-recovery offer on same-slot same-key RecoverMembers"
        );
        assert!(
            !alice
                .reinit_readiness(&gid, PQ_SUITE)
                .unwrap()
                .all_offers_ready,
            "stale pre-recovery offer must stay evicted after own-checkpoint replay"
        );
        assert!(matches!(
            alice.prepare_reinit_commit(&gid, PQ_SUITE, None),
            Err(EngineError::ReInitAuthorizationFailed(_))
        ));

        // Complete Alice's required post-replay SelfUpdate (`4 -> 5`), bring Carol onto the winning
        // `RecoverMembers` branch and Bob back via his recovery Welcome, then verify fresh kind
        // 462/463 offer exchange unblocks Phase-1 ReInit.
        let SendResult::GroupEvolution {
            msg: post_replay_update,
            pending: post_replay_pending,
            ..
        } = alice
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected Alice post-replay SelfUpdate");
        };
        alice.confirm_published(post_replay_pending).unwrap();

        deliver_and_settle_commit(&mut carol, &gid, rec_msg);
        deliver_and_settle_commit(&mut carol, &gid, post_replay_update.clone());

        assert_eq!(rec_welcomes.len(), 1);
        let rec_wire = seal_and_bind(&mut alice, &rec_welcomes)
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(join_raw(&mut bob, rec_wire).unwrap(), gid);
        deliver_and_settle_commit(&mut bob, &gid, post_replay_update);

        exchange_kind_462_463(&mut alice, &gid, None, &mut [&mut bob, &mut carol]);
        assert!(
            alice
                .reinit_readiness(&gid, PQ_SUITE)
                .unwrap()
                .all_offers_ready
        );
        let SendResult::GroupEvolution { pending, .. } = alice
            .prepare_reinit_commit(&gid, PQ_SUITE, None)
            .expect("fresh offer after recovery unblocks ReInit")
        else {
            panic!("expected GroupEvolution");
        };
        alice.confirm_published(pending).unwrap();
    }

    #[test]
    fn pq_reinit_deferred_hydration_reopen_recovers_welcome_without_eager_open() {
        let dir = tempfile::tempdir().unwrap();
        let carol_db = dir.path().join("defer-open-carol.sqlite");
        let real_now = SystemWallClock.now().0;
        let clock = FixedWallClock::at(real_now);

        let (mut alice, _) = open_reinit_client(
            None,
            b"defer-open-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, _) = open_reinit_client(
            None,
            b"defer-open-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut carol, carol_storage) = open_reinit_client(
            Some(&carol_db),
            b"defer-open-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let routing = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x64; 32], vec!["wss://relay.defer.open".to_owned()]).unwrap(),
        )
        .unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Deferred Open ReInit".into(),
                description: String::new(),
                members: vec![bob_kp, carol_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);
        assert_eq!(join_raw(&mut carol, wires[1].clone()).unwrap(), old_gid);

        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob, &mut carol]);

        let SendResult::GroupEvolution {
            msg: p1_msg,
            pending: p1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected Phase-1 GroupEvolution");
        };
        alice.confirm_published(p1_pending).unwrap();
        alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();
        let p2_out = alice.complete_reinit_phase2(&old_gid).unwrap();
        let new_gid = p2_out.new_group_id.clone();

        // Hold Carol's Epoch-1 ReInit Welcome on unsettled `old_gid`, then fail the automatic
        // post-settlement join with a transient SQLite fault so the deferred row survives shutdown.
        let (wire, peeled) =
            seal_reinit_welcome_bundle(&mut alice, &p2_out.welcomes[1], Timestamp(real_now + 5));
        let outcome = deliver_reinit_welcome(&mut carol, wire, peeled, None);
        assert!(matches!(
            outcome,
            IngestOutcome::Buffered { ref group_id, .. } if group_id == &old_gid
        ));
        let new_gid_hex = hex::encode(new_gid.as_slice());
        carol_storage
            .execute_batch_for_test(&format!(
                "CREATE TRIGGER test_fail_defer_open_join \
                 BEFORE INSERT ON cgka_groups \
                 WHEN NEW.id = X'{new_gid_hex}' \
                 BEGIN \
                     SELECT RAISE(ABORT, 'injected transient deferred-open storage fault'); \
                 END;"
            ))
            .unwrap();
        deliver_and_settle_commit(&mut carol, &old_gid, p1_msg);
        assert!(carol.reinit_tombstone(&old_gid).unwrap().is_some());
        assert!(matches!(
            carol.group_context(&new_gid),
            Err(EngineError::UnknownGroup(_))
        ));
        assert_eq!(carol_storage.list_welcomes().unwrap().len(), 1);
        carol_storage
            .execute_batch_for_test("DROP TRIGGER test_fail_defer_open_join;")
            .unwrap();
        drop(carol);
        drop(carol_storage);

        // Reopen with deferred hydration ONLY: startup restores the settled tombstone directly
        // without populating `unhydrated_groups` or eagerly joining `new_gid`.
        let (mut carol_reopened, carol_reopened_storage) = open_reinit_client(
            Some(&carol_db),
            b"defer-open-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock,
        );
        carol_reopened.hydrate_stable_groups_from_storage().unwrap();
        assert!(carol_reopened.unhydrated_group_ids().is_empty());
        assert!(carol_reopened.has_pending_deferred_reinit_welcomes());
        assert!(matches!(
            carol_reopened.group_context(&new_gid),
            Err(EngineError::UnknownGroup(_))
        ));

        // Explicitly calling `ensure_hydrated(&old_gid)` recovers the pending ReInit Welcome even
        // though `old_gid` bypassed `unhydrated_groups`.
        carol_reopened.ensure_hydrated(&old_gid).unwrap();
        assert_eq!(carol_reopened.group_context(&new_gid).unwrap().epoch().0, 1);
        assert!(!carol_reopened.has_pending_deferred_reinit_welcomes());
        assert!(carol_reopened_storage.list_welcomes().unwrap().is_empty());
        assert!(
            carol_reopened
                .reinit_tombstone(&old_gid)
                .unwrap()
                .unwrap()
                .resumption_psk_erased
        );

        let SendResult::ApplicationMessage { msg: app_msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: new_gid.clone(),
                payload: chat_payload(&alice.self_id(), "pq after deferred open", real_now + 20),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected ApplicationMessage on new_gid");
        };
        assert_eq!(
            carol_reopened.ingest(app_msg).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(
            received_texts(&mut carol_reopened, &new_gid),
            vec!["pq after deferred open".to_string()]
        );
    }

    #[test]
    fn pq_reinit_respond_failed_send_recovers_on_retry_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("respond-retry-bob.sqlite");
        let real_now = SystemWallClock.now().0;
        let clock = FixedWallClock::at(real_now);

        let (mut alice, _) = open_reinit_client(
            None,
            b"respond-retry-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"respond-retry-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let (gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Retry Offer Group".into(),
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
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(
            join_raw(&mut bob, wires.into_iter().next().unwrap()).unwrap(),
            gid
        );

        // Part A: `PendingPublish` refusal must NOT mark `request_id` answered in storage.
        let req1_id = "a".repeat(64);
        let SendResult::ApplicationMessage { msg: req1_msg, .. } = alice
            .send_reinit_key_package_request(&gid, PQ_SUITE, Some(req1_id.clone()))
            .unwrap()
        else {
            panic!("expected ApplicationMessage for req1");
        };
        assert_eq!(bob.ingest(req1_msg).unwrap(), IngestOutcome::Processed);
        let (sender1, sender_leaf1, ev1) = extract_latest_reinit_request(&mut bob, &gid);

        let SendResult::GroupEvolution {
            msg: bob_upd,
            pending: bob_upd_pending,
            ..
        } = bob
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected Bob SelfUpdate");
        };
        let refused = bob
            .respond_to_reinit_request(&gid, sender_leaf1, &sender1, &ev1)
            .unwrap_err();
        assert!(
            matches!(
                refused,
                EngineError::InvalidTransition(ref t) if t.to == "send"
            ),
            "expected Stable-send transition refusal, got {refused:?}"
        );
        let answered_before_retry = bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap()
            .into_iter()
            .any(|pkg| {
                matches!(
                    pkg.kind,
                    PrivateKeyPackageKind::ReInitOffer { ref answered_request_ids, .. }
                        if answered_request_ids.contains(&req1_id)
                )
            });
        assert!(!answered_before_retry);

        bob.confirm_published(bob_upd_pending).unwrap();
        deliver_and_settle_commit(&mut alice, &gid, bob_upd);

        // Retrying the exact same `req1` after settlement now produces the `kind 463` offer.
        let SendResult::ApplicationMessage {
            msg: offer1_msg, ..
        } = bob
            .respond_to_reinit_request(&gid, sender_leaf1, &sender1, &ev1)
            .unwrap()
            .expect("retry after PendingPublish settlement must emit kind 463 offer")
        else {
            panic!("expected ApplicationMessage for offer1");
        };
        // Once sent and committed, repeating `ev1` deduplicates cleanly to `Ok(None)`.
        assert!(
            bob.respond_to_reinit_request(&gid, sender_leaf1, &sender1, &ev1)
                .unwrap()
                .is_none()
        );
        assert_eq!(alice.ingest(offer1_msg).unwrap(), IngestOutcome::Processed);
        assert!(
            alice
                .reinit_readiness(&gid, PQ_SUITE)
                .unwrap()
                .all_offers_ready
        );

        // Part B: storage fault while persisting outbound `kind 463` must NOT mark `request_id`
        // answered across retry or restart.
        let req2_id = "b".repeat(64);
        let SendResult::ApplicationMessage { msg: req2_msg, .. } = alice
            .send_reinit_key_package_request(&gid, PQ_SUITE, Some(req2_id.clone()))
            .unwrap()
        else {
            panic!("expected ApplicationMessage for req2");
        };
        assert_eq!(bob.ingest(req2_msg).unwrap(), IngestOutcome::Processed);
        let (sender2, sender_leaf2, ev2) = extract_latest_reinit_request(&mut bob, &gid);

        bob_storage
            .execute_batch_for_test(
                "CREATE TRIGGER test_fail_reinit_offer_msg_insert \
                 BEFORE INSERT ON cgka_messages \
                 BEGIN \
                     SELECT RAISE(ABORT, 'injected outbound offer message fault'); \
                 END;",
            )
            .unwrap();
        let storage_err = bob
            .respond_to_reinit_request(&gid, sender_leaf2, &sender2, &ev2)
            .unwrap_err();
        assert!(
            matches!(storage_err, EngineError::Storage(_)),
            "expected storage fault from trigger, got {storage_err:?}"
        );
        bob_storage
            .execute_batch_for_test("DROP TRIGGER test_fail_reinit_offer_msg_insert;")
            .unwrap();
        let answered_after_fault = bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap()
            .into_iter()
            .any(|pkg| {
                matches!(
                    pkg.kind,
                    PrivateKeyPackageKind::ReInitOffer { ref answered_request_ids, .. }
                        if answered_request_ids.contains(&req2_id)
                )
            });
        assert!(!answered_after_fault);
        drop(bob);
        drop(bob_storage);

        let (mut bob_reopened, _) = open_reinit_client(
            Some(&bob_db),
            b"respond-retry-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock,
        );
        bob_reopened.hydrate_all_stored_groups().unwrap();

        let SendResult::ApplicationMessage {
            msg: offer2_msg, ..
        } = bob_reopened
            .respond_to_reinit_request(&gid, sender_leaf2, &sender2, &ev2)
            .unwrap()
            .expect("retry after reopen must emit kind 463 offer")
        else {
            panic!("expected ApplicationMessage for offer2");
        };
        assert!(
            bob_reopened
                .respond_to_reinit_request(&gid, sender_leaf2, &sender2, &ev2)
                .unwrap()
                .is_none()
        );
        assert_eq!(alice.ingest(offer2_msg).unwrap(), IngestOutcome::Processed);
        assert!(
            alice
                .reinit_readiness(&gid, PQ_SUITE)
                .unwrap()
                .all_offers_ready
        );
    }

    #[test]
    fn reinit_terminal_wipe_retains_lineage_guard_and_rejects_old_branch_welcome() {
        use cgka_traits::app_components::{
            AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_nostr_routing_v1,
        };
        use cgka_traits::storage::{GroupStorage as _, StorageError};

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob-wipe.sqlite3");

        let (mut alice, _alice_storage) = open_reinit_client(
            None,
            b"wipe-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"wipe-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut carol, _carol_storage) = open_reinit_client(
            None,
            b"wipe-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let routing = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x66; 32], vec!["wss://relay.wipe.example".to_owned()]).unwrap(),
        )
        .unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "ReInit Wipe Anti-Rollback".into(),
                description: String::new(),
                members: vec![bob_kp, carol_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing,
                }],
                initial_admins: vec![carol.self_id()],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);
        assert_eq!(join_raw(&mut carol, wires[1].clone()).unwrap(), old_gid);

        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob, &mut carol]);

        let SendResult::GroupEvolution {
            msg: phase1_commit_msg,
            pending: phase1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution from prepare_reinit_commit");
        };
        alice.confirm_published(phase1_pending).unwrap();
        assert_eq!(
            alice
                .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
                .unwrap()
                .convergence_status,
            ConvergenceStatus::Settled
        );
        let phase2 = alice.complete_reinit_phase2(&old_gid).unwrap();
        let new_gid = phase2.new_group_id.clone();

        // Bob follows Alice to G_new; Carol never receives phase1_commit_msg and remains live on 0x0001 G_old.
        deliver_and_settle_commit(&mut bob, &old_gid, phase1_commit_msg);
        let welcome_bob = phase2
            .welcomes
            .iter()
            .find(|w| w.recipient == bob.self_id())
            .unwrap();
        let (bob_wire, bob_peeled) =
            seal_reinit_welcome_bundle(&mut alice, welcome_bob, Timestamp(now_secs));
        assert_eq!(
            deliver_reinit_welcome(&mut bob, bob_wire, bob_peeled, None),
            IngestOutcome::Processed
        );
        assert!(bob_storage.reinit_successor(&old_gid).unwrap().is_some());

        // Bob wipes local state for terminal G_old, then reopens encrypted storage.
        drop(bob);
        assert!(
            bob_storage
                .delete_local_group_data(&hex::encode(old_gid.as_slice()))
                .unwrap()
                .did_delete()
        );
        assert!(matches!(
            bob_storage.get_group(&old_gid),
            Err(StorageError::NotFound)
        ));
        assert!(bob_storage.reinit_successor(&old_gid).unwrap().is_some());
        drop(bob_storage);

        let (mut bob_reopened, bob_reopened_storage) = open_reinit_client(
            Some(&bob_db),
            b"wipe-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        bob_reopened.hydrate_all_stored_groups().unwrap();
        assert!(matches!(
            bob_reopened.group_record(&old_gid),
            Err(EngineError::Storage(StorageError::NotFound))
        ));
        assert!(matches!(
            bob_reopened.epoch_state(&old_gid),
            Some(cgka_traits::EpochState::Reinitialized(_))
        ));
        let live = bob_reopened.live_group_ids().unwrap();
        assert!(!live.contains(&old_gid));
        assert!(live.contains(&new_gid));
        assert!(bob_reopened.quarantined_groups().is_empty());
        assert!(matches!(
            bob_reopened.send(SendIntent::AppMessage {
                group_id: old_gid.clone(),
                payload: chat_payload(&bob_reopened.self_id(), "post-wipe", now_secs),
                expected_epoch: None,
                only_to_members: None,
            }),
            Err(EngineError::InvalidTransition(t)) if t.from == "Reinitialized"
        ));

        // Carol (still on 0x0001 G_old) removes Bob and sends a valid classical Welcome into G_old.
        let SendResult::GroupEvolution {
            pending: rm_pending,
            ..
        } = carol
            .send(SendIntent::RemoveMembers {
                group_id: old_gid.clone(),
                members: vec![bob_reopened.self_id()],
            })
            .unwrap()
        else {
            panic!("expected RemoveMembers on G_old");
        };
        carol.confirm_published(rm_pending).unwrap();
        assert_eq!(
            carol
                .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
                .unwrap()
                .convergence_status,
            ConvergenceStatus::Settled
        );

        let bob_classical_kp = bob_reopened
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE)
            .unwrap();
        let SendResult::GroupEvolution {
            pending: inv_pending,
            welcomes: old_branch_welcomes,
            ..
        } = carol
            .send(SendIntent::Invite {
                group_id: old_gid.clone(),
                key_packages: vec![bob_classical_kp],
                initial_admins: vec![],
            })
            .unwrap()
        else {
            panic!("expected Invite on G_old");
        };
        carol.confirm_published(inv_pending).unwrap();
        assert_eq!(old_branch_welcomes.len(), 1);
        let old_branch_wires = seal_and_bind(&mut carol, &old_branch_welcomes);

        // Durable lineage guard MUST reject the valid classical Welcome back into G_old.
        assert!(matches!(
            join_raw(&mut bob_reopened, old_branch_wires[0].clone()),
            Err(EngineError::InvalidWelcome)
        ));
        assert!(matches!(
            bob_reopened.group_record(&old_gid),
            Err(EngineError::Storage(StorageError::NotFound))
        ));
        assert!(!bob_reopened.live_group_ids().unwrap().contains(&old_gid));

        // G_new PQ messaging still works cleanly.
        let SendResult::ApplicationMessage { msg: pq_msg, .. } = alice
            .send(SendIntent::AppMessage {
                group_id: new_gid.clone(),
                payload: chat_payload(&alice.self_id(), "still-on-pq", now_secs + 1),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected ApplicationMessage on G_new");
        };
        bob_reopened.drain_events();
        assert_eq!(
            bob_reopened.ingest(pq_msg).unwrap(),
            IngestOutcome::Processed
        );
        assert_eq!(
            received_texts(&mut bob_reopened, &new_gid),
            vec!["still-on-pq"]
        );

        // Forgetting successor `new_gid` preserves wiped `old_gid`'s rollback guard across reopen.
        assert!(bob_reopened.forget_group_local(&new_gid).unwrap());
        assert!(
            bob_reopened_storage
                .reinit_successor(&old_gid)
                .unwrap()
                .is_some()
        );
        drop(bob_reopened);
        drop(bob_reopened_storage);

        let (mut bob_after_forget_new, bob_after_forget_new_storage) = open_reinit_client(
            Some(&bob_db),
            b"wipe-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock,
        );
        bob_after_forget_new.hydrate_all_stored_groups().unwrap();
        assert!(matches!(
            bob_after_forget_new.epoch_state(&old_gid),
            Some(cgka_traits::EpochState::Reinitialized(_))
        ));
        let mut redelivered = old_branch_wires[0].clone();
        redelivered.id = sha256_id(b"old-branch-welcome-after-forget-new");
        assert!(matches!(
            join_raw(&mut bob_after_forget_new, redelivered),
            Err(EngineError::InvalidWelcome)
        ));
        assert!(
            !bob_after_forget_new
                .live_group_ids()
                .unwrap()
                .contains(&old_gid)
        );

        // Explicit forget_group_local on G_old removes the durable lineage guard.
        assert!(bob_after_forget_new.forget_group_local(&old_gid).unwrap());
        assert!(
            bob_after_forget_new_storage
                .reinit_successor(&old_gid)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pq_0x0020_push_v2_leaf_instance_and_mldsa44_sign_verify() {
        use cgka_engine::{PushRecordV2VerificationInput, leaf_instance_id_of_leaf};
        use cgka_traits::app_components::{
            AppComponentData, LEAF_INSTANCE_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID,
            NostrRoutingV1, encode_nostr_routing_v1,
        };
        use cgka_traits::capabilities::{
            Capability, CapabilityRequirement, Feature, RequirementLevel,
        };
        use cgka_traits::push_notifications::{
            PUSH_ENCRYPTED_TOKEN_V2_LEN, PUSH_NOTIFICATIONS_V2_FEATURE, PUSH_PLATFORM_APNS_BYTE,
            PushSignedRecordV2Payload,
        };

        let dir = tempfile::tempdir().unwrap();
        let mut reg = cgka_engine::feature_registry::FeatureRegistry::new();
        reg.register(
            Feature("marmot.feature.self_remove"),
            CapabilityRequirement {
                requires: Capability::Proposal(10),
                level: RequirementLevel::Required,
                description: "MIP-03 SelfRemove",
            },
        );
        reg.register(
            PUSH_NOTIFICATIONS_V2_FEATURE,
            CapabilityRequirement {
                requires: cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_CAPABILITY,
                level: RequirementLevel::Optional,
                description: "marmot-push-v2",
            },
        );

        let open_pq_push_client = |path: &Path, seed: &[u8]| {
            let storage = SqliteAccountStorage::open_encrypted(path, &db_key()).unwrap();
            let (proof_signer, _) = RecordingProofSigner::new(seed);
            let mut comps: Vec<u16> = default_group_components().into_iter().collect();
            comps.push(NOSTR_ROUTING_COMPONENT_ID);
            comps.push(LEAF_INSTANCE_COMPONENT_ID);
            let engine = EngineBuilder::new(storage.clone())
                .identity(valid_identity(seed))
                .account_identity_proof_signer(proof_signer)
                .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
                .feature_registry(reg.clone())
                .supported_app_components(comps)
                .peeler(Box::new(MockPeeler))
                .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
                .build()
                .unwrap();
            (engine, storage)
        };

        let (mut alice, _alice_storage) =
            open_pq_push_client(&dir.path().join("alice.sqlite"), b"pq-push-alice");
        let (mut bob, bob_storage) =
            open_pq_push_client(&dir.path().join("bob.sqlite"), b"pq-push-bob");

        let bob_pq_kp = bob.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
        let bob_parsed = parse_mls_key_package(&bob_pq_kp);
        assert_eq!(leaf_instance_id_of_leaf(bob_parsed.leaf_node()), None);
        assert!(cgka_engine::leaf_advertises_push_v2(bob_parsed.leaf_node()));

        let (gid, created) = alice
            .create_group_with_ciphersuite(
                CreateGroupRequest {
                    name: "pq push v2".into(),
                    description: String::new(),
                    members: vec![bob_pq_kp],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(
                            &NostrRoutingV1::new(
                                [0x91_u8; 32],
                                vec!["wss://pq-relay.example".to_owned()],
                            )
                            .unwrap(),
                        )
                        .unwrap(),
                    }],
                    initial_admins: vec![],
                },
                PQ_SUITE,
            )
            .unwrap();
        let welcomes = match created {
            SendResult::FoundingGroupCreated { welcomes } => welcomes,
            other => panic!("expected FoundingGroupCreated, got {other:?}"),
        };
        let alice_inst = alice
            .own_leaf_instance_id(&gid)
            .unwrap()
            .expect("PQ founding leaf carries 0x8013");
        let sealed = seal_and_bind(&mut alice, &welcomes);
        join_raw(&mut bob, sealed[0].clone()).unwrap();
        assert_eq!(bob.own_leaf_instance_id(&gid).unwrap(), None);

        let SendResult::GroupEvolution { msg, pending, .. } = bob
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected SelfUpdate");
        };
        bob.confirm_published(pending).unwrap();
        deliver_and_settle_commit(&mut alice, &gid, msg);

        let bob_inst = bob
            .own_leaf_instance_id(&gid)
            .unwrap()
            .expect("PQ joiner installs 0x8013 after SelfUpdate");
        assert_ne!(bob_inst, alice_inst);
        assert!(alice.group_all_leaves_advertise_push_v2(&gid).unwrap());

        let server_pk = [0x31_u8; 32];
        let fp = [0x41_u8; 12];
        let enc_token = [0x51_u8; PUSH_ENCRYPTED_TOKEN_V2_LEN];
        let signed = bob
            .sign_push_record_v2(
                &gid,
                PUSH_PLATFORM_APNS_BYTE,
                server_pk,
                fp,
                1_700_000_010_000,
                PushSignedRecordV2Payload::Token {
                    relay_hint: Some("wss://pq-relay.example"),
                    encrypted_token: &enc_token,
                },
            )
            .unwrap();
        // ML-DSA-44 signature length per FIPS 204 / draft-ietf-mls-pq-ciphersuites is 2420 bytes.
        assert_eq!(signed.owner_sig.len(), 2420);

        let bob_member_id: [u8; 32] = bob.self_id().as_slice().try_into().unwrap();
        let bob_leaf = load_mls_group(&bob_storage, &gid).own_leaf_index().u32();
        let verified = alice
            .verify_push_record_v2(
                &gid,
                &PushRecordV2VerificationInput {
                    member_id: bob_member_id,
                    leaf_index: bob_leaf,
                    leaf_instance_id: bob_inst,
                    platform: PUSH_PLATFORM_APNS_BYTE,
                    server_pubkey: server_pk,
                    token_fingerprint: fp,
                    owner_ts: 1_700_000_010_000,
                    payload: PushSignedRecordV2Payload::Token {
                        relay_hint: Some("wss://pq-relay.example"),
                        encrypted_token: &enc_token,
                    },
                },
                &signed.owner_sig,
            )
            .unwrap()
            .expect("ML-DSA-44 PushSignedRecordV2 verifies in canonical ratchet tree");
        assert_eq!(verified.record_digest_v2, signed.record_digest_v2);

        // Tampered ML-DSA-44 signature & wrong instance id reject.
        let mut tampered_sig = signed.owner_sig.clone();
        tampered_sig[10] ^= 0x01;
        assert!(
            alice
                .verify_push_record_v2(
                    &gid,
                    &PushRecordV2VerificationInput {
                        member_id: bob_member_id,
                        leaf_index: bob_leaf,
                        leaf_instance_id: bob_inst,
                        platform: PUSH_PLATFORM_APNS_BYTE,
                        server_pubkey: server_pk,
                        token_fingerprint: fp,
                        owner_ts: 1_700_000_010_000,
                        payload: PushSignedRecordV2Payload::Token {
                            relay_hint: Some("wss://pq-relay.example"),
                            encrypted_token: &enc_token,
                        },
                    },
                    &tampered_sig,
                )
                .unwrap()
                .is_none()
        );
        assert!(
            alice
                .verify_push_record_v2(
                    &gid,
                    &PushRecordV2VerificationInput {
                        member_id: bob_member_id,
                        leaf_index: bob_leaf,
                        leaf_instance_id: alice_inst,
                        platform: PUSH_PLATFORM_APNS_BYTE,
                        server_pubkey: server_pk,
                        token_fingerprint: fp,
                        owner_ts: 1_700_000_010_000,
                        payload: PushSignedRecordV2Payload::Token {
                            relay_hint: Some("wss://pq-relay.example"),
                            encrypted_token: &enc_token,
                        },
                    },
                    &signed.owner_sig,
                )
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pq_0x0020_reinit_produces_fresh_leaf_instances_and_isolates_old_group_records() {
        use cgka_engine::reinit::{
            KIND_REINIT_KEY_PACKAGE_OFFER, KIND_REINIT_KEY_PACKAGE_REQUEST, ReInitKeyPackageOfferV1,
        };
        use cgka_engine::{PushRecordV2VerificationInput, leaf_instance_id_of_leaf};
        use cgka_traits::app_components::{
            AppComponentData, GROUP_REINIT_COMPONENT_ID, LEAF_INSTANCE_COMPONENT_ID,
            NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_nostr_routing_v1,
        };
        use cgka_traits::capabilities::{CapabilityRequirement, RequirementLevel};
        use cgka_traits::push_notifications::{
            PUSH_ENCRYPTED_TOKEN_V2_LEN, PUSH_NOTIFICATIONS_V2_CAPABILITY,
            PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE, PUSH_NOTIFICATIONS_V2_FEATURE,
            PUSH_PLATFORM_APNS_BYTE, PushSignedRecordV2Payload,
        };

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let dir = tempfile::tempdir().unwrap();

        let mut reg = cgka_engine::feature_registry::FeatureRegistry::new();
        reg.register(
            PUSH_NOTIFICATIONS_V2_FEATURE,
            CapabilityRequirement {
                requires: PUSH_NOTIFICATIONS_V2_CAPABILITY,
                level: RequirementLevel::Optional,
                description: "marmot-push-v2",
            },
        );
        let open_push_reinit_client = |path: &Path, seed: &[u8]| {
            let storage = SqliteAccountStorage::open_encrypted(path, &db_key()).unwrap();
            let (proof_signer, _) = RecordingProofSigner::new(seed);
            let mut comps: std::collections::BTreeSet<u16> = default_group_components();
            comps.insert(NOSTR_ROUTING_COMPONENT_ID);
            comps.insert(GROUP_REINIT_COMPONENT_ID);
            comps.insert(LEAF_INSTANCE_COMPONENT_ID);
            EngineBuilder::new(storage.clone())
                .identity(valid_identity(seed))
                .account_identity_proof_signer(proof_signer)
                .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
                .feature_registry(reg.clone())
                .supported_app_components(comps.into_iter().collect::<Vec<_>>())
                .maintenance_sources(
                    Arc::new(clock.clone()),
                    Arc::new(cgka_traits::maintenance::OsEntropy),
                )
                .peeler(Box::new(MockPeeler))
                .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
                .build()
                .unwrap()
        };

        let mut alice =
            open_push_reinit_client(&dir.path().join("alice.sqlite3"), b"pq-reinit-push-alice");
        let mut bob =
            open_push_reinit_client(&dir.path().join("bob.sqlite3"), b"pq-reinit-push-bob");

        let bob_kp = bob.fresh_key_package().unwrap();
        let routing_data = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x24; 32], vec!["wss://relay.old.example".to_owned()]).unwrap(),
        )
        .unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "ReInit Push v2".into(),
                description: String::new(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing_data,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);

        // Bob installs 0x8013 in G_old and signs an Ed25519 PushSignedRecordV2 on G_old.
        let SendResult::GroupEvolution {
            msg: bob_up,
            pending: bob_pending,
            ..
        } = bob
            .send(SendIntent::SelfUpdate {
                group_id: old_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected SelfUpdate");
        };
        bob.confirm_published(bob_pending).unwrap();
        deliver_and_settle_commit(&mut alice, &old_gid, bob_up);

        let alice_old_inst = alice.own_leaf_instance_id(&old_gid).unwrap().unwrap();
        let bob_old_inst = bob.own_leaf_instance_id(&old_gid).unwrap().unwrap();
        let server_pk = [0x33_u8; 32];
        let fp = [0x44_u8; 12];
        let enc_token = [0x55_u8; PUSH_ENCRYPTED_TOKEN_V2_LEN];
        let bob_old_sig = bob
            .sign_push_record_v2(
                &old_gid,
                PUSH_PLATFORM_APNS_BYTE,
                server_pk,
                fp,
                1_700_000_005_000,
                PushSignedRecordV2Payload::Token {
                    relay_hint: Some("wss://relay.old.example"),
                    encrypted_token: &enc_token,
                },
            )
            .unwrap();
        assert_eq!(bob_old_sig.owner_sig.len(), 64);

        // Exchange kind 462/463 manually so we can inspect the kind 463 offer's KeyPackage leaf.
        let SendResult::ApplicationMessage { msg: req_msg, .. } = alice
            .send_reinit_key_package_request(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected kind 462 request");
        };
        assert_eq!(bob.ingest(req_msg).unwrap(), IngestOutcome::Processed);
        let (req_sender, req_leaf, req_app) = extract_latest_reinit_request(&mut bob, &old_gid);
        assert_eq!(req_app.kind, KIND_REINIT_KEY_PACKAGE_REQUEST);
        let Some(SendResult::ApplicationMessage { msg: offer_msg, .. }) = bob
            .respond_to_reinit_request(&old_gid, req_leaf, &req_sender, &req_app)
            .unwrap()
        else {
            panic!("expected kind 463 offer");
        };
        assert_eq!(alice.ingest(offer_msg).unwrap(), IngestOutcome::Processed);
        let offer_events = alice
            .drain_events()
            .into_iter()
            .filter_map(|ev| match ev {
                GroupEvent::MessageReceived { payload, .. } => {
                    let app = MarmotAppEvent::decode(&payload).ok()?;
                    (app.kind == KIND_REINIT_KEY_PACKAGE_OFFER).then_some(app)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(offer_events.len(), 1);
        let offer = ReInitKeyPackageOfferV1::decode_base64(&offer_events[0].content).unwrap();
        let offer_kp_wire = KeyPackage::new(offer.key_package.clone())
            .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
        let offer_mls_kp = parse_mls_key_package(&offer_kp_wire);
        let offer_leaf_comps = decode_components_list(
            offer_mls_kp
                .leaf_node()
                .extensions()
                .app_data_dictionary()
                .expect("kind 463 offer leaf carries app_data_dictionary")
                .dictionary()
                .get(&APP_COMPONENTS_COMPONENT_ID)
                .expect("kind 463 offer leaf advertises 0x0001"),
        )
        .unwrap();
        assert!(offer_leaf_comps.contains(&LEAF_INSTANCE_COMPONENT_ID));
        assert!(
            offer_mls_kp
                .leaf_node()
                .capabilities()
                .extensions()
                .contains(&openmls::extensions::ExtensionType::Unknown(
                    PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE
                ))
        );
        assert!(cgka_engine::leaf_advertises_push_v2(
            offer_mls_kp.leaf_node()
        ));
        assert_eq!(
            leaf_instance_id_of_leaf(offer_mls_kp.leaf_node()),
            None,
            "kind 463 ReInit KeyPackage offer MUST omit 0x8013 data"
        );

        // Phase 1 ReInit Commit (`0x0001 -> 0x0020`).
        let SendResult::GroupEvolution {
            msg: phase1_commit_msg,
            pending: phase1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected ReInit commit");
        };
        alice.confirm_published(phase1_pending).unwrap();
        let pass = alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();
        assert_eq!(pass.convergence_status, ConvergenceStatus::Settled);

        // Phase 2: Alice founds Epoch-1 G_new (0x0020) with fresh non-zero 0x8013 != alice_old_inst.
        let phase2 = alice.complete_reinit_phase2(&old_gid).unwrap();
        let new_gid = phase2.new_group_id.clone();
        let alice_new_inst = alice
            .own_leaf_instance_id(&new_gid)
            .unwrap()
            .expect("primary_creator founding G_new installs fresh 0x8013 at Epoch 1");
        assert_ne!(alice_new_inst, alice_old_inst);

        deliver_and_settle_commit(&mut bob, &old_gid, phase1_commit_msg);
        let (bob_wire, bob_peeled) =
            seal_reinit_welcome_bundle(&mut alice, &phase2.welcomes[0], Timestamp(now_secs));
        assert_eq!(
            deliver_reinit_welcome(
                &mut bob,
                bob_wire,
                bob_peeled,
                phase2.external_ratchet_tree.as_deref(),
            ),
            IngestOutcome::Processed
        );
        // Joining surviving member receives its G_new leaf from the 463 KeyPackage without 0x8013 yet.
        assert_eq!(bob.own_leaf_instance_id(&new_gid).unwrap(), None);

        let SendResult::GroupEvolution {
            msg: bob_new_up,
            pending: bob_new_pending,
            ..
        } = bob
            .send(SendIntent::SelfUpdate {
                group_id: new_gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected SelfUpdate on G_new");
        };
        bob.confirm_published(bob_new_pending).unwrap();
        deliver_and_settle_commit(&mut alice, &new_gid, bob_new_up);

        let bob_new_inst = bob
            .own_leaf_instance_id(&new_gid)
            .unwrap()
            .expect("Bob installs fresh 0x8013 on G_new after SelfUpdate");
        assert_ne!(bob_new_inst, bob_old_inst);
        assert_ne!(bob_new_inst, alice_new_inst);
        assert!(alice.group_all_leaves_advertise_push_v2(&new_gid).unwrap());

        // G_old PushSignedRecordV2 fails verification on G_new (both under old and new instance ids).
        let bob_member_id: [u8; 32] = bob.self_id().as_slice().try_into().unwrap();
        assert!(
            alice
                .verify_push_record_v2(
                    &new_gid,
                    &PushRecordV2VerificationInput {
                        member_id: bob_member_id,
                        leaf_index: bob_old_sig.leaf_index,
                        leaf_instance_id: bob_old_inst,
                        platform: PUSH_PLATFORM_APNS_BYTE,
                        server_pubkey: server_pk,
                        token_fingerprint: fp,
                        owner_ts: 1_700_000_005_000,
                        payload: PushSignedRecordV2Payload::Token {
                            relay_hint: Some("wss://relay.old.example"),
                            encrypted_token: &enc_token,
                        },
                    },
                    &bob_old_sig.owner_sig,
                )
                .unwrap()
                .is_none()
        );

        // Fresh ML-DSA-44 PushSignedRecordV2 signed on G_new verifies cleanly on Alice.
        let bob_new_sig = bob
            .sign_push_record_v2(
                &new_gid,
                PUSH_PLATFORM_APNS_BYTE,
                server_pk,
                fp,
                1_700_000_006_000,
                PushSignedRecordV2Payload::Removal,
            )
            .unwrap();
        assert_eq!(bob_new_sig.owner_sig.len(), 2420);
        let verified_new = alice
            .verify_push_record_v2(
                &new_gid,
                &PushRecordV2VerificationInput {
                    member_id: bob_member_id,
                    leaf_index: bob_new_sig.leaf_index,
                    leaf_instance_id: bob_new_inst,
                    platform: PUSH_PLATFORM_APNS_BYTE,
                    server_pubkey: server_pk,
                    token_fingerprint: fp,
                    owner_ts: 1_700_000_006_000,
                    payload: PushSignedRecordV2Payload::Removal,
                },
                &bob_new_sig.owner_sig,
            )
            .unwrap()
            .expect("ML-DSA-44 record on G_new verifies");
        assert_eq!(verified_new.record_digest_v2, bob_new_sig.record_digest_v2);
    }

    #[test]
    fn pq_0x0020_reinit_rejects_required_0xf2e3_in_new_group_context() {
        use cgka_traits::MaintenanceStorage as _;
        use cgka_traits::app_components::{
            APP_COMPONENTS_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID, GroupReInitOriginV1,
            LEAF_INSTANCE_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1,
            encode_components_list, encode_group_reinit_origin_v1, encode_nostr_routing_v1,
        };
        use cgka_traits::capabilities::{CapabilityRequirement, RequirementLevel};
        use cgka_traits::ingest::ProposalRejectionCategory;
        use cgka_traits::push_notifications::{
            PUSH_NOTIFICATIONS_V2_CAPABILITY, PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE,
            PUSH_NOTIFICATIONS_V2_FEATURE,
        };
        use cgka_traits::transport::{
            Timestamp, TransportEnvelope, TransportMessage, TransportSource,
        };
        use openmls::extensions::{
            AppDataDictionaryExtension, Extension, ExtensionType, Extensions,
            RequiredCapabilitiesExtension,
        };
        use openmls::messages::proposals::{Proposal, ReInitProposal};
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_traits::OpenMlsProvider as _;

        let clock = FixedWallClock::at(SystemWallClock.now().0);
        let dir = tempfile::tempdir().unwrap();
        let mut reg = cgka_engine::feature_registry::FeatureRegistry::new();
        reg.register(
            PUSH_NOTIFICATIONS_V2_FEATURE,
            CapabilityRequirement {
                requires: PUSH_NOTIFICATIONS_V2_CAPABILITY,
                level: RequirementLevel::Optional,
                description: "marmot-push-v2",
            },
        );
        let open_client = |path: &Path, seed: &[u8]| {
            let storage = SqliteAccountStorage::open_encrypted(path, &db_key()).unwrap();
            let (proof_signer, _) = RecordingProofSigner::new(seed);
            let mut comps: std::collections::BTreeSet<u16> = default_group_components();
            comps.insert(NOSTR_ROUTING_COMPONENT_ID);
            comps.insert(GROUP_REINIT_COMPONENT_ID);
            comps.insert(LEAF_INSTANCE_COMPONENT_ID);
            let engine = EngineBuilder::new(storage.clone())
                .identity(valid_identity(seed))
                .account_identity_proof_signer(proof_signer)
                .peeler(Box::new(MockPeeler))
                .feature_registry(reg.clone())
                .ciphersuite(DEFAULT_CIPHERSUITE)
                .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
                .supported_app_components(comps)
                .maintenance_sources(
                    Arc::new(clock.clone()),
                    Arc::new(cgka_traits::maintenance::OsEntropy),
                )
                .build()
                .unwrap();
            (engine, storage)
        };

        let run_case = |suffix: &str, require_f2e3: bool| {
            use cgka_traits::storage::AccountDeviceSignerStorage as _;

            let (mut alice, alice_storage) =
                open_client(&dir.path().join(format!("alice-{suffix}.db")), b"f2e3-re-a");
            let (mut bob, bob_storage) =
                open_client(&dir.path().join(format!("bob-{suffix}.db")), b"f2e3-re-b");
            let _ = alice.fresh_key_package_for_ciphersuite(PQ_SUITE).unwrap();
            let alice_pq_pk = alice_storage
                .account_device_signer(&alice.self_id())
                .unwrap()
                .unwrap()
                .signature_public_key(PQ_SUITE.signature_algorithm() as u16)
                .unwrap()
                .to_vec();
            let bob_kp = bob.fresh_key_package().unwrap();

            let initial_routing = encode_nostr_routing_v1(
                &NostrRoutingV1::new([0x44; 32], vec!["wss://relay.example".into()]).unwrap(),
            )
            .unwrap();
            let (gid, created) = alice
                .create_group(CreateGroupRequest {
                    name: "reinit f2e3 test".into(),
                    description: String::new(),
                    members: vec![bob_kp],
                    required_features: vec![],
                    app_components: vec![cgka_traits::app_components::AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: initial_routing,
                    }],
                    initial_admins: vec![],
                })
                .unwrap();
            let welcomes = match created {
                SendResult::FoundingGroupCreated { welcomes } => welcomes,
                other => panic!("expected FoundingGroupCreated, got {other:?}"),
            };
            let sealed = seal_and_bind(&mut alice, &welcomes);
            join_raw(&mut bob, sealed[0].clone()).unwrap();
            assert!(alice.group_all_leaves_advertise_push_v2(&gid).unwrap());
            assert!(bob.group_all_leaves_advertise_push_v2(&gid).unwrap());

            let crypto = new_crypto();
            let mut raw_alice = load_mls_group(&alice_storage, &gid);
            let prov = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
                &crypto,
                alice_storage.mls_storage(),
            );
            let alice_sig_pk = raw_alice
                .own_leaf_node()
                .unwrap()
                .signature_key()
                .as_slice()
                .to_vec();
            let signer = SignatureKeyPair::read(
                alice_storage.mls_storage(),
                &alice_sig_pk,
                DEFAULT_CIPHERSUITE.signature_algorithm(),
            )
            .unwrap();
            let signer_ref = signer.signer(&crypto);

            let old_rc = raw_alice
                .extensions()
                .required_capabilities()
                .unwrap()
                .clone();
            let mut req_exts: Vec<ExtensionType> = old_rc.extension_types().to_vec();
            if require_f2e3 {
                req_exts.push(ExtensionType::Unknown(PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE));
            }
            let mut dict = raw_alice
                .extensions()
                .app_data_dictionary()
                .unwrap()
                .dictionary()
                .clone();
            let mut req_ids: std::collections::BTreeSet<u16> =
                cgka_traits::app_components::decode_components_list(
                    dict.get(&APP_COMPONENTS_COMPONENT_ID).unwrap(),
                )
                .unwrap()
                .into_iter()
                .collect();
            req_ids.insert(GROUP_REINIT_COMPONENT_ID);
            dict.insert(
                APP_COMPONENTS_COMPONENT_ID,
                encode_components_list(&req_ids),
            );
            dict.insert(
                NOSTR_ROUTING_COMPONENT_ID,
                encode_nostr_routing_v1(
                    &NostrRoutingV1::new([0x55; 32], vec!["wss://relay.example".into()]).unwrap(),
                )
                .unwrap(),
            );
            dict.insert(
                GROUP_REINIT_COMPONENT_ID,
                encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
                    old_group_id: gid.as_slice().to_vec(),
                    old_group_epoch: raw_alice.epoch().as_u64() + 1,
                    primary_creator_signature_key: alice_pq_pk,
                })
                .unwrap(),
            );
            let reinit_prop = ReInitProposal::new(
                openmls::group::GroupId::from_slice(&[0x77; 16]),
                openmls::prelude::ProtocolVersion::Mls10,
                PQ_SUITE,
                Extensions::from_vec(vec![
                    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                        &req_exts,
                        old_rc.proposal_types(),
                        old_rc.credential_types(),
                    )),
                    Extension::AppDataDictionary(AppDataDictionaryExtension::new(dict)),
                ])
                .unwrap(),
            );
            let route = alice
                .group_context(&gid)
                .unwrap()
                .transport_group_id()
                .unwrap()
                .to_vec();

            if require_f2e3 {
                // 1. Standalone peer ReInit proposal requiring 0xf2e3 is rejected even when all leaves
                // support 0x0020 and 0xf2e3.
                let (prop_msg, _) = raw_alice
                    .propose_reinit(&prov, reinit_prop.clone(), &signer_ref)
                    .unwrap();
                let prop_bytes = prop_msg.tls_serialize_detached().unwrap();
                let prop_outcome = bob
                    .ingest(TransportMessage {
                        id: sha256_id(&prop_bytes),
                        payload: prop_bytes,
                        timestamp: Timestamp(clock.now().0),
                        causal_deps: Vec::new(),
                        source: TransportSource("bad-reinit-prop-f2e3".into()),
                        envelope: TransportEnvelope::GroupMessage {
                            transport_group_id: route.clone(),
                        },
                    })
                    .unwrap();
                assert!(
                    matches!(
                        prop_outcome,
                        IngestOutcome::Rejected {
                            category: ProposalRejectionCategory::InvalidEncoding
                                | ProposalRejectionCategory::AuthorizationFailed,
                            ..
                        }
                    ),
                    "standalone ReInit proposal requiring 0xf2e3 must be rejected, got {prop_outcome:?}"
                );
                raw_alice.clear_pending_proposals(prov.storage()).unwrap();
            }

            // 2. Peer Commit with inline ReInit proposal (control without 0xf2e3 settles;
            // adding only 0xf2e3 causes rejection).
            let commit_bundle = raw_alice
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(false)
                .add_proposal(Proposal::re_init(reinit_prop))
                .load_psks(prov.storage())
                .unwrap()
                .build(prov.crypto(), &signer_ref, |_| true)
                .unwrap()
                .stage_commit(&prov)
                .unwrap();
            let (commit_msg, _, _) = commit_bundle.into_messages();
            let commit_bytes = commit_msg.tls_serialize_detached().unwrap();
            let commit_outcome = bob
                .ingest(TransportMessage {
                    id: sha256_id(&commit_bytes),
                    payload: commit_bytes,
                    timestamp: Timestamp(clock.now().0),
                    causal_deps: Vec::new(),
                    source: TransportSource("reinit-commit-f2e3".into()),
                    envelope: TransportEnvelope::GroupMessage {
                        transport_group_id: route,
                    },
                })
                .unwrap();
            if !require_f2e3 {
                assert!(matches!(commit_outcome, IngestOutcome::Buffered { .. }));
                let conv = bob
                    .converge_stored_openmls_messages_at(&gid, u64::MAX)
                    .unwrap();
                assert_eq!(
                    conv.convergence_status,
                    ConvergenceStatus::Settled,
                    "control ReInit Commit without 0xf2e3 must settle: {conv:?}"
                );
                assert_eq!(
                    conv.accepted_commits.len(),
                    1,
                    "control ReInit Commit without 0xf2e3 must accept cleanly: {conv:?}"
                );
                let tomb = bob
                    .reinit_tombstone(&gid)
                    .unwrap()
                    .expect("control ReInit Commit must record a ReInitTombstone");
                assert_eq!(tomb.new_ciphersuite, u16::from(PQ_SUITE));
            } else {
                if matches!(commit_outcome, IngestOutcome::Buffered { .. }) {
                    let conv = bob
                        .converge_stored_openmls_messages_at(&gid, u64::MAX)
                        .unwrap();
                    assert!(
                        conv.accepted_commits.is_empty(),
                        "ReInit Commit requiring 0xf2e3 must not be accepted: {conv:?}"
                    );
                    assert_eq!(
                        conv.selected_tip, None,
                        "no branch should be selected for invalid ReInit Commit: {conv:?}"
                    );
                }
                assert!(!alice.reinitializing_in_progress(&gid).unwrap());
                assert!(!bob.reinitializing_in_progress(&gid).unwrap());
                assert!(bob.reinit_tombstone(&gid).unwrap().is_none());
                assert!(
                    bob_storage
                        .group_maintenance(&gid)
                        .unwrap()
                        .is_none_or(|state| state.reinit_candidates.is_empty()),
                    "invalid 0xf2e3 ReInit must not persist any ReInit candidate"
                );
                assert_eq!(bob.epoch(&gid).unwrap(), EpochId(1));
            }
        };

        // Control proves an otherwise identical ReInit settles cleanly before adding 0xf2e3.
        run_case("ctrl", false);
        run_case("bad", true);
    }

    #[test]
    fn reinit_kind_463_0x8014_wrap_key_regeneration_and_fail_closed_validation() {
        use cgka_engine::key_package::key_package_metadata;
        use cgka_engine::reinit::{
            KIND_REINIT_KEY_PACKAGE_OFFER, KIND_REINIT_KEY_PACKAGE_REQUEST,
            ReInitKeyPackageOfferV1, ReInitKeyPackageRequestV1,
        };
        use cgka_traits::app_components::{
            APP_COMPONENTS_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID,
            NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN, ReInitLeafProofContentV1,
            ReInitLeafProofV1, decode_components_list, encode_reinit_leaf_proof_v1,
            reinit_leaf_proof_sign_content,
        };
        use cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT;
        use cgka_traits::storage::{GroupStorage as _, KeyPackageBundleStorage as _};
        use openmls::extensions::{
            AppDataDictionary, AppDataDictionaryExtension, Extension, Extensions,
        };
        use openmls::prelude::{
            CredentialWithKey, KeyPackage as MlsKeyPackage, Lifetime, MlsMessageBodyIn,
            MlsMessageIn, MlsMessageOut, OpenMlsProvider as _, ProtocolVersion,
        };
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_traits::signatures::Signer as _;
        use tls_codec::{Deserialize as _, Serialize as _};

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob-upgrade.sqlite3");

        let (mut alice, _alice_storage) = open_reinit_client(
            None,
            b"463-0x8014-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
            clock.clone(),
        );
        // Bob starts WITHOUT 0x8014 support; Carol starts WITH 0x8014 support.
        let (mut bob, bob_storage) = open_reinit_client(
            Some(&bob_db),
            b"463-0x8014-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[],
            clock.clone(),
        );
        let (mut carol, carol_storage) = open_reinit_client(
            None,
            b"463-0x8014-carol",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
            clock.clone(),
        );

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_published_kp = carol.fresh_key_package().unwrap();
        let carol_pub_wrap = key_package_metadata(&carol_published_kp)
            .unwrap()
            .welcome_wrap_key
            .expect("Carol published KP carries 0x8014");

        let (gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "0x8014 Offers".into(),
                description: String::new(),
                members: vec![bob_kp, carol_published_kp],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), gid);
        assert_eq!(join_raw(&mut carol, wires[1].clone()).unwrap(), gid);

        // 1. Exchange kind 462 -> 463: Carol emits 0x8014 + delivery_kind=2 wrap_sk; Bob omits 0x8014.
        let req1_id = "1".repeat(64);
        exchange_kind_462_463(
            &mut alice,
            &gid,
            Some(req1_id.clone()),
            &mut [&mut bob, &mut carol],
        );

        let carol_offers = carol_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap();
        assert_eq!(carol_offers.len(), 1);
        let carol_wrap = carol_storage
            .welcome_wrap_key(&carol_offers[0].key_package_ref)
            .unwrap()
            .expect("Carol ReInit offer must persist LocalWelcomeWrapKey");
        assert_eq!(carol_wrap.delivery_kind, PQ_WELCOME_DELIVERY_KIND_REINIT);
        assert_eq!(
            carol_wrap.kem_id,
            NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519
        );
        assert_eq!(
            carol_wrap.wrap_pk.len(),
            NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN
        );
        assert_eq!(
            carol_wrap.not_after,
            Some(Timestamp(carol_offers[0].not_after))
        );
        assert_ne!(
            carol_wrap.wrap_pk, carol_pub_wrap.public_key,
            "kind 463 offer must generate an independent 0x8014 keypair"
        );
        let carol_offer_kp = KeyPackage::new(carol_offers[0].key_package.clone())
            .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
        let carol_decoded = cgka_engine::provider::new_crypto();
        let MlsMessageBodyIn::KeyPackage(carol_kp_in) =
            MlsMessageIn::tls_deserialize_exact(carol_offer_kp.bytes())
                .unwrap()
                .extract()
        else {
            panic!("expected KeyPackage");
        };
        let carol_mls_kp = carol_kp_in
            .validate_with_lifetime_policy(
                &carol_decoded,
                ProtocolVersion::Mls10,
                openmls::prelude::LeafNodeLifetimePolicy::VerifyAt(now_secs),
            )
            .unwrap();
        assert!(
            carol_mls_kp
                .leaf_node()
                .extensions()
                .app_data_dictionary()
                .is_none_or(|d| !d
                    .dictionary()
                    .contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)),
            "0x8014 must never appear inside LeafNode.extensions"
        );
        let carol_leaf_comps = carol_mls_kp
            .leaf_node()
            .extensions()
            .app_data_dictionary()
            .and_then(|d| d.dictionary().get(&APP_COMPONENTS_COMPONENT_ID))
            .map(|b| decode_components_list(b).unwrap())
            .unwrap_or_default();
        assert!(carol_leaf_comps.contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID));
        assert!(
            carol_mls_kp
                .extensions()
                .app_data_dictionary()
                .is_some_and(|d| d
                    .dictionary()
                    .contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID))
        );

        let bob_offers_before = bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap();
        assert_eq!(bob_offers_before.len(), 1);
        let bob_old_offer_ref = bob_offers_before[0].key_package_ref.clone();
        assert!(
            bob_storage
                .welcome_wrap_key(&bob_old_offer_ref)
                .unwrap()
                .is_none(),
            "non-0x8014 offer must not persist wrap_sk"
        );

        // 2. Bob upgrades to 0x8014 support while holding pre-upgrade offer:
        //    - Next kind 462 mints ONE fresh 0x8014 offer while retaining prior unexpired offer.
        //    - Third kind 462 reuses the new 0x8014 offer O(1).
        drop(bob);
        drop(bob_storage);
        clock.set(now_secs + 5);
        let (mut bob_upgraded, bob_up_storage) = open_reinit_client(
            Some(&bob_db),
            b"463-0x8014-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
            clock.clone(),
        );
        bob_upgraded.hydrate_all_stored_groups().unwrap();

        let SendResult::ApplicationMessage { msg: req2_msg, .. } = alice
            .send_reinit_key_package_request(&gid, PQ_SUITE, Some("2".repeat(64)))
            .unwrap()
        else {
            panic!("expected ApplicationMessage");
        };
        assert_eq!(
            bob_upgraded.ingest(req2_msg.clone()).unwrap(),
            IngestOutcome::Processed
        );
        let (sender2, sender_leaf2, ev2) = extract_latest_reinit_request(&mut bob_upgraded, &gid);
        let plan2 = bob_upgraded
            .handle_inbound_reinit_request(&gid, sender_leaf2, &sender2, &ev2)
            .unwrap()
            .expect("upgrade to 0x8014 must mint fresh offer");
        assert!(!plan2.reused_retained_key_package);
        assert_ne!(plan2.key_package_ref, bob_old_offer_ref);
        let bob_up_offers = bob_up_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap();
        assert_eq!(
            bob_up_offers.len(),
            2,
            "prior unexpired pre-upgrade offer must stay retained alongside new 0x8014 offer"
        );
        let bob_new_wrap = bob_up_storage
            .welcome_wrap_key(&plan2.key_package_ref)
            .unwrap()
            .expect("regenerated 0x8014 offer must persist wrap_sk");
        assert_eq!(bob_new_wrap.delivery_kind, PQ_WELCOME_DELIVERY_KIND_REINIT);
        // Look the bundle up by the exact reference a Welcome will use.
        let old_offer_ref =
            key_package_ref_of(&KeyPackage::new(bob_offers_before[0].key_package.clone()));
        assert_eq!(old_offer_ref.as_slice(), bob_old_offer_ref.as_slice());
        let old_offer_bundle = openmls_traits::storage::StorageProvider::key_package::<
            KeyPackageRef,
            openmls::prelude::KeyPackageBundle,
        >(bob_up_storage.mls_storage(), &old_offer_ref)
        .unwrap()
        .expect("pre-upgrade offer OpenMLS private bundle must stay intact for in-flight Welcomes");
        assert_eq!(
            old_offer_bundle
                .key_package()
                .hash_ref(&carol_decoded)
                .unwrap()
                .as_slice(),
            bob_old_offer_ref.as_slice()
        );

        let ev3 = cgka_traits::MarmotAppEvent::new(
            hex::encode(alice.self_id().as_slice()),
            now_secs + 10,
            KIND_REINIT_KEY_PACKAGE_REQUEST,
            vec![],
            ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "3".repeat(64))
                .unwrap()
                .encode()
                .unwrap(),
        );
        let plan3 = bob_upgraded
            .handle_inbound_reinit_request(&gid, sender_leaf2, &sender2, &ev3)
            .unwrap()
            .expect("subsequent request must reuse regenerated 0x8014 offer O(1)");
        assert!(plan3.reused_retained_key_package);
        assert_eq!(plan3.key_package_ref, plan2.key_package_ref);

        // Missing local wrap_sk forces fresh 0x8014 mint rather than reusing unusable bundle.
        bob_up_storage
            .delete_welcome_wrap_key(&plan2.key_package_ref)
            .unwrap();
        let ev4 = cgka_traits::MarmotAppEvent::new(
            hex::encode(alice.self_id().as_slice()),
            now_secs + 15,
            KIND_REINIT_KEY_PACKAGE_REQUEST,
            vec![],
            ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "4".repeat(64))
                .unwrap()
                .encode()
                .unwrap(),
        );
        let plan4 = bob_upgraded
            .handle_inbound_reinit_request(&gid, sender_leaf2, &sender2, &ev4)
            .unwrap()
            .expect("missing wrap_sk must mint fresh 0x8014 offer");
        assert!(!plan4.reused_retained_key_package);
        assert_ne!(plan4.key_package_ref, plan2.key_package_ref);
        assert_eq!(
            bob_up_storage
                .welcome_wrap_key(&plan4.key_package_ref)
                .unwrap()
                .unwrap()
                .delivery_kind,
            PQ_WELCOME_DELIVERY_KIND_REINIT
        );

        // 3. Fail-closed validation & downgrade protection on Alice ingest, readiness, and prepare_reinit_commit.
        let carol_provider: cgka_engine::provider::EngineOpenMlsProvider<'_, SqliteAccountStorage> =
            cgka_engine::provider::EngineOpenMlsProvider::new(
                &carol_decoded,
                carol_storage.mls_storage(),
            );
        let old_alice_mls = load_mls_group(&carol_storage, &gid);
        let carol_old_leaf = old_alice_mls.own_leaf_node().unwrap();
        let carol_old_signer = SignatureKeyPair::read(
            carol_storage.mls_storage(),
            carol_old_leaf.signature_key().as_slice(),
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let carol_new_signer = SignatureKeyPair::read(
            carol_storage.mls_storage(),
            carol_mls_kp.leaf_node().signature_key().as_slice(),
            PQ_SUITE.signature_algorithm(),
        )
        .unwrap();
        let carol_new_signer_ref = carol_new_signer.signer(carol_provider.crypto());
        let proof_sig = carol_old_signer
            .sign(
                &reinit_leaf_proof_sign_content(&ReInitLeafProofContentV1 {
                    old_group_id: gid.as_slice().to_vec(),
                    old_leaf_index: old_alice_mls.own_leaf_index().u32(),
                    old_leaf_signature_key: carol_old_leaf.signature_key().as_slice().to_vec(),
                    new_leaf_signature_key: carol_new_signer.public().to_vec(),
                })
                .unwrap(),
            )
            .unwrap();
        let valid_proof = encode_reinit_leaf_proof_v1(&ReInitLeafProofV1 {
            old_leaf_index: old_alice_mls.own_leaf_index().u32(),
            predecessor_signature: proof_sig.as_slice().to_vec(),
        })
        .unwrap();

        let base_leaf_dict = carol_mls_kp
            .leaf_node()
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary();
        let valid_0x8014_ext = carol_mls_kp
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary()
            .get(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
            .unwrap()
            .to_vec();
        let carol_leaf_idx = old_alice_mls.own_leaf_index().u32();
        let carol_epoch = old_alice_mls.epoch().as_u64();

        let build_crafted_offer_bytes =
            |put_0x8014_in_leaf_ext: bool, kp_0x8014_ext: Option<Vec<u8>>| {
                let mut ldict = AppDataDictionary::new();
                for entry in base_leaf_dict.entries() {
                    let k = entry.id();
                    let v = entry.data();
                    if k == cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID {
                        let mut ids = decode_components_list(v).unwrap();
                        ids.insert(GROUP_REINIT_COMPONENT_ID);
                        ids.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
                        ldict.insert(k, cgka_traits::app_components::encode_components_list(&ids));
                    } else if k == GROUP_REINIT_COMPONENT_ID {
                        ldict.insert(k, valid_proof.clone());
                    } else {
                        ldict.insert(k, v.to_vec());
                    }
                }
                if put_0x8014_in_leaf_ext {
                    ldict.insert(
                        NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
                        valid_0x8014_ext.clone(),
                    );
                }
                let leaf_exts = Extensions::single(Extension::AppDataDictionary(
                    AppDataDictionaryExtension::new(ldict),
                ))
                .unwrap();
                let mut builder = MlsKeyPackage::builder()
                    .key_package_lifetime(Lifetime::init(
                        now_secs.saturating_sub(60),
                        now_secs + 1_000_000,
                    ))
                    .leaf_node_capabilities(carol_mls_kp.leaf_node().capabilities().clone())
                    .leaf_node_extensions(leaf_exts);
                if let Some(ext_bytes) = kp_0x8014_ext {
                    let mut kd = AppDataDictionary::new();
                    kd.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, ext_bytes);
                    builder = builder.key_package_extensions(
                        Extensions::single(Extension::AppDataDictionary(
                            AppDataDictionaryExtension::new(kd),
                        ))
                        .unwrap(),
                    );
                }
                let built = builder
                    .build(
                        PQ_SUITE,
                        &carol_provider,
                        &carol_new_signer_ref,
                        CredentialWithKey {
                            credential: carol_mls_kp.leaf_node().credential().clone(),
                            signature_key: carol_mls_kp.leaf_node().signature_key().clone(),
                        },
                    )
                    .unwrap();
                let kp_out: MlsMessageOut = built.key_package().clone().into();
                let b64 = ReInitKeyPackageOfferV1 {
                    target_ciphersuite: u16::from(PQ_SUITE),
                    sender_leaf_index: carol_leaf_idx,
                    sending_epoch: carol_epoch,
                    key_package: kp_out.tls_serialize_detached().unwrap(),
                }
                .encode_base64()
                .unwrap();
                (b64, kp_out.tls_serialize_detached().unwrap())
            };

        let mut bad_mod = valid_0x8014_ext.clone();
        bad_mod[4] = 0xff;
        bad_mod[5] = 0xff;
        let mut bad_kem = valid_0x8014_ext.clone();
        bad_kem[0] = 0x00;
        bad_kem[1] = 0x01;
        let mut bad_x25519 = valid_0x8014_ext.clone();
        let len_pk = bad_x25519.len();
        bad_x25519[len_pk - 32..].fill(0);

        // Encrypt & send a valid crafted control first (confirming our crafted builder satisfies
        // all non-0x8014 checks), then assert each 0x8014 violation rejects fail-closed.
        let mut carol_raw = old_alice_mls;
        for (idx, (case_label, expect_ok, in_leaf_ext, kp_ext)) in [
            ("valid_control", true, false, Some(valid_0x8014_ext.clone())),
            (
                "leaf_ext_0x8014",
                false,
                true,
                Some(valid_0x8014_ext.clone()),
            ),
            ("missing_kp_ext_downgrade", false, false, None),
            ("bad_fips_modulus", false, false, Some(bad_mod)),
            ("bad_kem_id", false, false, Some(bad_kem)),
            ("low_order_x25519", false, false, Some(bad_x25519)),
        ]
        .into_iter()
        .enumerate()
        {
            let (offer_b64, _) = build_crafted_offer_bytes(in_leaf_ext, kp_ext);
            let app_ev = cgka_traits::MarmotAppEvent::new(
                hex::encode(carol.self_id().as_slice()),
                now_secs + 20 + idx as u64,
                KIND_REINIT_KEY_PACKAGE_OFFER,
                vec![],
                offer_b64,
            );
            let encoded_app = app_ev.encode().unwrap();
            let carol_prov: cgka_engine::provider::EngineOpenMlsProvider<'_, SqliteAccountStorage> =
                cgka_engine::provider::EngineOpenMlsProvider::new(
                    &carol_decoded,
                    carol_storage.mls_storage(),
                );
            let msg_out = carol_raw
                .create_message(
                    &carol_prov,
                    &carol_old_signer.signer(carol_prov.crypto()),
                    &encoded_app,
                )
                .unwrap();
            let msg_bytes = msg_out.tls_serialize_detached().unwrap();
            let route = alice
                .group_context(&gid)
                .unwrap()
                .transport_group_id()
                .unwrap()
                .to_vec();
            let outcome = alice
                .ingest(TransportMessage {
                    id: sha256_id(format!("{case_label}-{}", now_secs).as_bytes()),
                    payload: msg_bytes,
                    timestamp: Timestamp(now_secs + 20 + idx as u64),
                    causal_deps: vec![],
                    source: TransportSource(format!("bad-463-{case_label}")),
                    envelope: TransportEnvelope::GroupMessage {
                        transport_group_id: route,
                    },
                })
                .unwrap();
            if expect_ok {
                assert_eq!(outcome, IngestOutcome::Processed);
            } else {
                assert!(
                    matches!(
                        outcome,
                        IngestOutcome::Ignored {
                            category: cgka_traits::ingest::InputRejectionCategory::InvalidEncoding
                        }
                    ),
                    "{case_label} must reject invalid 0x8014 kind 463 offer as InvalidEncoding, got {outcome:?}"
                );
                // Valid stored offer for Carol must remain intact.
                assert!(
                    _alice_storage
                        .get_group(&gid)
                        .unwrap()
                        .reinit_offers
                        .iter()
                        .any(|o| o.sender_leaf_index == carol_leaf_idx),
                    "{case_label}: valid stored offer must not be deleted or overwritten"
                );
            }
        }

        // Tampering stored offer into a downgrade (advertising 0x8014 without KeyPackage ext)
        // must make BOTH `reinit_readiness().all_offers_ready == false` AND `prepare_reinit_commit`
        // fail closed without omitting Carol.
        let (_, downgrade_kp_bytes) = build_crafted_offer_bytes(false, None);
        let mut stored_group = _alice_storage.get_group(&gid).unwrap();
        let carol_stored_offer = stored_group
            .reinit_offers
            .iter_mut()
            .find(|o| o.sender_leaf_index == carol_leaf_idx)
            .unwrap();
        let saved_valid_kp = carol_stored_offer.key_package_bytes.clone();
        carol_stored_offer.key_package_bytes = downgrade_kp_bytes;
        carol_stored_offer.created_at += 100;
        _alice_storage.put_group(&stored_group).unwrap();

        let readiness_tampered = alice.reinit_readiness(&gid, PQ_SUITE).unwrap();
        assert!(
            !readiness_tampered.all_offers_ready,
            "tampered downgrade offer must make all_offers_ready == false"
        );
        assert!(
            alice.prepare_reinit_commit(&gid, PQ_SUITE, None).is_err(),
            "prepare_reinit_commit must abort fail-closed rather than downgrading or omitting Carol"
        );

        // Restoring valid offer restores readiness.
        let mut restored_group = _alice_storage.get_group(&gid).unwrap();
        restored_group
            .reinit_offers
            .iter_mut()
            .find(|o| o.sender_leaf_index == carol_leaf_idx)
            .unwrap()
            .key_package_bytes = saved_valid_kp;
        _alice_storage.put_group(&restored_group).unwrap();
        assert!(
            alice
                .reinit_readiness(&gid, PQ_SUITE)
                .unwrap()
                .all_offers_ready
        );
    }

    #[test]
    fn reinit_pq_welcome_kind_442_mixed_fallback_early_defer_reset_cutoff_and_atomic_cleanup() {
        use cgka_traits::StorageProvider as _;
        use cgka_traits::app_components::{
            AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
            NostrRoutingV1, encode_nostr_routing_v1,
        };
        use cgka_traits::ingest::PqWelcomeProvenance;
        use cgka_traits::peeler::{
            PQ_WELCOME_DELIVERY_KIND_PUBLISHED, PQ_WELCOME_DELIVERY_KIND_REINIT,
        };
        use cgka_traits::storage::KeyPackageBundleStorage as _;

        for inline_ratchet_tree in [true, false] {
            let now_secs = SystemWallClock.now().0;
            let clock = FixedWallClock::at(now_secs);
            let dir = tempfile::tempdir().unwrap();
            let alice_db = dir.path().join("mixed-alice.sqlite3");
            let bob_db = dir.path().join("mixed-bob.sqlite3");
            let carol_db = dir.path().join("mixed-carol.sqlite3");

            let (mut alice, _alice_storage) = open_reinit_client(
                Some(&alice_db),
                b"mixed-alice",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
                clock.clone(),
            );
            // Bob starts without 0x8014, mints a pre-upgrade offer, then upgrades to 0x8014.
            // Carol stays without 0x8014 to test per-recipient fallback without group downgrade!
            let (mut bob, _) = open_reinit_client(
                Some(&bob_db),
                b"mixed-bob",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[],
                clock.clone(),
            );
            let (mut carol, carol_storage) = open_reinit_client(
                Some(&carol_db),
                b"mixed-carol",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[],
                clock.clone(),
            );

            let bob_kp = bob.fresh_key_package().unwrap();
            let carol_kp = carol.fresh_key_package().unwrap();
            let routing_data = encode_nostr_routing_v1(
                &NostrRoutingV1::new([0x71; 32], vec!["wss://relay.mixed.example".into()]).unwrap(),
            )
            .unwrap();
            let (old_gid, created) = alice
                .create_group(CreateGroupRequest {
                    name: "Mixed 0x8014 ReInit".into(),
                    description: String::new(),
                    members: vec![bob_kp, carol_kp],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: routing_data,
                    }],
                    initial_admins: vec![],
                })
                .unwrap();
            let SendResult::FoundingGroupCreated { welcomes } = created else {
                panic!("expected FoundingGroupCreated");
            };
            let wires = seal_and_bind(&mut alice, &welcomes);
            assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);
            assert_eq!(join_raw(&mut carol, wires[1].clone()).unwrap(), old_gid);

            // Round 1: Bob emits pre-upgrade non-0x8014 offer.
            exchange_kind_462_463(
                &mut alice,
                &old_gid,
                Some("a".repeat(64)),
                &mut [&mut bob, &mut carol],
            );
            drop(bob);
            clock.set(now_secs + 5);
            let (mut bob, bob_storage) = open_reinit_client(
                Some(&bob_db),
                b"mixed-bob",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
                clock.clone(),
            );
            bob.hydrate_all_stored_groups().unwrap();

            // Round 2: upgraded Bob emits fresh 0x8014 offer while retaining prior offer.
            exchange_kind_462_463(
                &mut alice,
                &old_gid,
                Some("b".repeat(64)),
                &mut [&mut bob, &mut carol],
            );
            assert_eq!(
                bob_storage
                    .private_key_package_storage()
                    .unwrap()
                    .list_issued_private_key_packages()
                    .unwrap()
                    .len(),
                2
            );
            assert_eq!(bob_storage.list_welcome_wrap_keys().unwrap().len(), 1);
            assert_eq!(
                bob_storage.list_welcome_wrap_keys().unwrap()[0].delivery_kind,
                PQ_WELCOME_DELIVERY_KIND_REINIT
            );

            // Phase 1 & Phase 2 on Alice.
            let SendResult::GroupEvolution {
                msg: p1_msg,
                pending: p1_pending,
                ..
            } = alice
                .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
                .unwrap()
            else {
                panic!("expected GroupEvolution");
            };
            alice.confirm_published(p1_pending).unwrap();
            assert_eq!(
                alice
                    .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
                    .unwrap()
                    .convergence_status,
                ConvergenceStatus::Settled
            );
            let phase2 = complete_reinit_phase2(&mut alice, &old_gid, inline_ratchet_tree);
            let new_gid = phase2.new_group_id.clone();

            // Bob's OutboundWelcome MUST carry pq_wrap (delivery_kind=2); Carol's MUST fall back to None.
            let w_bob = phase2
                .welcomes
                .iter()
                .find(|w| w.recipient == bob.self_id())
                .unwrap();
            let bob_pq = w_bob
                .metadata
                .as_ref()
                .and_then(|m| m.pq_wrap.as_ref())
                .expect("Bob's 0x8014 offer must emit pq_wrap on Phase-2 Welcome");
            assert_eq!(bob_pq.delivery_kind, PQ_WELCOME_DELIVERY_KIND_REINIT);
            let w_carol = phase2
                .welcomes
                .iter()
                .find(|w| w.recipient == carol.self_id())
                .unwrap();
            assert!(
                w_carol
                    .metadata
                    .as_ref()
                    .and_then(|m| m.pq_wrap.as_ref())
                    .is_none(),
                "Carol's non-0x8014 offer must fall back cleanly without downgrading Bob"
            );

            // Idempotent Phase-2 recovery across restart must preserve pq_wrap on Bob's Welcome.
            drop(alice);
            let (mut alice, _) = open_reinit_client(
                Some(&alice_db),
                b"mixed-alice",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
                clock.clone(),
            );
            alice.hydrate_all_stored_groups().unwrap();
            let phase2_rec = alice.complete_reinit_phase2(&old_gid).unwrap();
            assert_eq!(phase2_rec.welcomes, phase2.welcomes);

            let (bob_wire, bob_peeled) =
                seal_reinit_welcome_bundle(&mut alice, w_bob, Timestamp(now_secs + 10));
            let (carol_wire, carol_peeled) =
                seal_reinit_welcome_bundle(&mut alice, w_carol, Timestamp(now_secs + 10));
            let ext_tree = phase2.external_ratchet_tree.as_deref();

            // Verify cross-delivery_kind guard rejects delivery_kind=1 targeting a ReInitOffer ref
            // while preserving Bob's wrap_sk and retained offers for the real delivery_kind=2 Welcome.
            let mut wrong_kind_msg = bob_wire.clone();
            wrong_kind_msg.id = sha256_id(b"wrong-delivery-kind");
            let mut wrong_kind_peeled = bob_peeled.clone();
            wrong_kind_peeled.id = wrong_kind_msg.id.clone();
            wrong_kind_peeled.origin = wrong_kind_msg.clone();
            if let PeeledContent::Welcome { pq_welcome, .. } = &mut wrong_kind_peeled.content {
                *pq_welcome = Some(PqWelcomeProvenance {
                    delivery_kind: PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
                    key_package_ref: bob_pq.key_package_ref.clone(),
                });
            }
            assert!(matches!(
                bob.join_welcome_with_ratchet_tree(wrong_kind_msg, wrong_kind_peeled, ext_tree),
                Err(EngineError::ReInitPredecessorMismatch)
            ));

            // Deliver Bob's kind 442 ReInit Welcome BEFORE Phase-1 settles -> deferred cleanly;
            // BOTH retained ReInit offers and wrap_sk must stay intact!
            let bob_deferred =
                deliver_reinit_welcome(&mut bob, bob_wire.clone(), bob_peeled.clone(), ext_tree);
            assert!(
                matches!(bob_deferred, IngestOutcome::Buffered { ref group_id, .. } if group_id == &old_gid),
                "early kind 442 ReInit Welcome must defer: {bob_deferred:?}"
            );
            assert_eq!(bob_storage.list_welcome_wrap_keys().unwrap().len(), 1);
            assert_eq!(
                bob_storage
                    .private_key_package_storage()
                    .unwrap()
                    .list_issued_private_key_packages()
                    .unwrap()
                    .len(),
                2
            );

            // Settle Phase-1 on Bob -> deferred kind 442 auto-joins G_new AND atomically deletes
            // BOTH retained ReInit offers + wrap_sk!
            deliver_and_settle_commit(&mut bob, &old_gid, p1_msg.clone());
            assert_eq!(bob.group_context(&new_gid).unwrap().epoch().0, 1);
            assert!(
                bob_storage.list_welcome_wrap_keys().unwrap().is_empty(),
                "joining G_new must atomically delete delivery_kind=2 wrap_sk"
            );
            assert!(
                bob_storage
                    .private_key_package_storage()
                    .unwrap()
                    .list_issued_private_key_packages()
                    .unwrap()
                    .is_empty(),
                "joining G_new must delete ALL retained G_old ReInit offers (pre-upgrade + upgraded)"
            );
            assert!(
                bob.group_record(&new_gid)
                    .unwrap()
                    .local_copy_welcome_created_at_is_lower_bound,
                "kind 442 ReInit Welcome join must set lower-bound timestamp flag"
            );

            // Settle Carol and verify legacy i-tagged kind 444 joins G_new cleanly.
            deliver_and_settle_commit(&mut carol, &old_gid, p1_msg);
            assert_eq!(
                deliver_reinit_welcome(&mut carol, carol_wire, carol_peeled, ext_tree),
                IngestOutcome::Processed
            );
            assert!(
                carol_storage
                    .private_key_package_storage()
                    .unwrap()
                    .list_issued_private_key_packages()
                    .unwrap()
                    .is_empty()
            );

            // Message exchange on 0x0020 G_new confirms full convergence.
            let SendResult::ApplicationMessage { msg: chat_msg, .. } = alice
                .send(SendIntent::AppMessage {
                    group_id: new_gid.clone(),
                    payload: chat_payload(&alice.self_id(), "mixed-pq-reinit-ok", now_secs + 20),
                    expected_epoch: None,
                    only_to_members: None,
                })
                .unwrap()
            else {
                panic!("expected ApplicationMessage");
            };
            assert_eq!(
                bob.ingest(chat_msg.clone()).unwrap(),
                IngestOutcome::Processed
            );
            assert_eq!(carol.ingest(chat_msg).unwrap(), IngestOutcome::Processed);
        }
    }

    #[test]
    fn reinit_kind_442_welcome_from_blocked_creator_is_refused_preserving_offer_and_wrap_key() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use cgka_traits::app_components::{
            AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
            NostrRoutingV1, encode_nostr_routing_v1,
        };
        use cgka_traits::peeler::{PQ_WELCOME_DELIVERY_KIND_REINIT, WelcomeAuthorBlockChecker};
        use cgka_traits::storage::KeyPackageBundleStorage as _;

        struct ToggleBlock(AtomicBool);
        impl WelcomeAuthorBlockChecker for ToggleBlock {
            fn is_welcome_author_blocked(
                &self,
                _author: &cgka_traits::MemberId,
            ) -> cgka_traits::storage::StorageResult<bool> {
                Ok(self.0.load(Ordering::Relaxed))
            }
        }

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);
        let (mut alice, _) = open_reinit_client(
            None,
            b"blocked-reinit-alice",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
            clock.clone(),
        );
        let block = Arc::new(ToggleBlock(AtomicBool::new(false)));
        let (mut bob, bob_storage) = open_reinit_client_with_block_checker(
            None,
            b"blocked-reinit-bob",
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
            clock.clone(),
            Some(block.clone()),
        );

        let reinit_wrap_keys = |storage: &SqliteAccountStorage| {
            storage
                .list_welcome_wrap_keys()
                .unwrap()
                .into_iter()
                .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT)
                .count()
        };
        let bob_kp = bob.fresh_key_package().unwrap();
        let routing_data = encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x72; 32], vec!["wss://relay.blocked.example".into()]).unwrap(),
        )
        .unwrap();
        let (old_gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "Blocked ReInit".into(),
                description: String::new(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing_data,
                }],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated");
        };
        let wires = seal_and_bind(&mut alice, &welcomes);
        assert_eq!(join_raw(&mut bob, wires[0].clone()).unwrap(), old_gid);

        exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob]);
        let SendResult::GroupEvolution {
            msg: p1_msg,
            pending: p1_pending,
            ..
        } = alice
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        alice.confirm_published(p1_pending).unwrap();
        alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap();
        let phase2 = complete_reinit_phase2(&mut alice, &old_gid, true);
        let new_gid = phase2.new_group_id.clone();
        let w_bob = phase2
            .welcomes
            .iter()
            .find(|w| w.recipient == bob.self_id())
            .unwrap();
        assert!(
            w_bob
                .metadata
                .as_ref()
                .and_then(|m| m.pq_wrap.as_ref())
                .is_some(),
            "Bob's 0x8014 offer must get a kind 442 ReInit Welcome"
        );
        let (bob_wire, bob_peeled) =
            seal_reinit_welcome_bundle(&mut alice, w_bob, Timestamp(now_secs + 10));
        deliver_and_settle_commit(&mut bob, &old_gid, p1_msg);

        // Bob blocks Alice: the anonymous kind 442 ReInit Welcome must be
        // refused after MLS names its author, keeping the offer and wrap key.
        block.0.store(true, Ordering::Relaxed);
        let mut blocked_msg = bob_wire.clone();
        blocked_msg.id = sha256_id(b"blocked-reinit-delivery");
        let mut blocked_peeled = bob_peeled.clone();
        blocked_peeled.id = blocked_msg.id.clone();
        blocked_peeled.origin = blocked_msg.clone();
        assert!(matches!(
            bob.join_welcome_with_ratchet_tree(blocked_msg, blocked_peeled, None),
            Err(EngineError::WelcomeAuthorBlocked)
        ));
        assert!(bob.group_context(&new_gid).is_err());
        assert_eq!(reinit_wrap_keys(&bob_storage), 1);
        assert_eq!(
            bob_storage
                .private_key_package_storage()
                .unwrap()
                .list_issued_private_key_packages()
                .unwrap()
                .len(),
            1
        );

        // Unblocking proves the refusal consumed nothing: another delivery of
        // the same Welcome joins.
        block.0.store(false, Ordering::Relaxed);
        bob.join_welcome_with_ratchet_tree(bob_wire, bob_peeled, None)
            .unwrap();
        assert_eq!(bob.group_context(&new_gid).unwrap().epoch().0, 1);
        assert_eq!(reinit_wrap_keys(&bob_storage), 0);
    }

    #[test]
    fn reinit_wrap_sk_atomic_cleanup_across_removal_lapse_sweep_dismiss_and_forget() {
        use cgka_traits::StorageProvider as _;
        use cgka_traits::app_components::{
            NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, REINIT_MAX_OFFER_LIFETIME_SECS,
        };
        use cgka_traits::peeler::{
            PQ_WELCOME_DELIVERY_KIND_PUBLISHED, PQ_WELCOME_DELIVERY_KIND_REINIT,
        };
        use cgka_traits::storage::KeyPackageBundleStorage as _;

        let now_secs = SystemWallClock.now().0;
        let clock = FixedWallClock::at(now_secs);

        // Path A: Local removal from G_old deletes local 0x8014 ReInit offer + wrap_sk atomically.
        {
            let (mut alice, _) = open_reinit_client(
                None,
                b"rm-alice",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
                clock.clone(),
            );
            let (mut bob, bob_storage) = open_reinit_client(
                None,
                b"rm-bob",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
                clock.clone(),
            );
            let bob_kp = bob.fresh_key_package().unwrap();
            let (gid, created) = alice
                .create_group(CreateGroupRequest {
                    name: "Removal Cleanup".into(),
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
            let wires = seal_and_bind(&mut alice, &welcomes);
            join_raw(&mut bob, wires[0].clone()).unwrap();
            exchange_kind_462_463(&mut alice, &gid, None, &mut [&mut bob]);
            let reinit_wrap_keys = bob_storage
                .list_welcome_wrap_keys()
                .unwrap()
                .into_iter()
                .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT)
                .count();
            let pub_wrap_keys = bob_storage
                .list_welcome_wrap_keys()
                .unwrap()
                .into_iter()
                .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_PUBLISHED)
                .count();
            assert_eq!(reinit_wrap_keys, 1);
            assert_eq!(pub_wrap_keys, 1);

            let bob_id = bob.self_id();
            let SendResult::GroupEvolution {
                msg: rm_msg,
                pending: rm_pending,
                ..
            } = alice
                .send(SendIntent::RemoveMembers {
                    group_id: gid.clone(),
                    members: vec![bob_id],
                })
                .unwrap()
            else {
                panic!("expected RemoveMembers");
            };
            alice.confirm_published(rm_pending).unwrap();
            deliver_and_settle_commit(&mut bob, &gid, rm_msg);
            assert_eq!(
                bob_storage
                    .list_welcome_wrap_keys()
                    .unwrap()
                    .into_iter()
                    .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT)
                    .count(),
                0,
                "local removal from G_old must delete ReInit offer wrap_sk"
            );
            assert_eq!(
                bob_storage
                    .list_welcome_wrap_keys()
                    .unwrap()
                    .into_iter()
                    .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_PUBLISHED)
                    .count(),
                1,
                "local removal from G_old must preserve published delivery_kind=1 wrap_sk"
            );
            assert!(
                bob_storage
                    .private_key_package_storage()
                    .unwrap()
                    .list_issued_private_key_packages()
                    .unwrap()
                    .is_empty()
            );
        }

        // Paths B & C: Phase-2 lapse, sweep, explicit dismiss, and forget_group_local all clean wrap_sk.
        for cleanup_mode in ["sweep_lapse", "dismiss", "forget_local"] {
            let clock_case = FixedWallClock::at(now_secs);
            let (mut alice, _) = open_reinit_client(
                None,
                b"clean-alice",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
                clock_case.clone(),
            );
            let (mut bob, bob_storage) = open_reinit_client(
                None,
                b"clean-bob",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
                clock_case.clone(),
            );
            let (mut carol, carol_storage) = open_reinit_client(
                None,
                b"clean-carol",
                &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                &[NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID],
                clock_case.clone(),
            );
            let bob_kp = bob.fresh_key_package().unwrap();
            let bob_pub_ref = key_package_ref_of(&bob_kp);
            let carol_kp = carol.fresh_key_package().unwrap();
            let (old_gid, created) = alice
                .create_group(CreateGroupRequest {
                    name: format!("Cleanup {cleanup_mode}"),
                    description: String::new(),
                    members: vec![bob_kp, carol_kp],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                })
                .unwrap();
            let SendResult::FoundingGroupCreated { welcomes } = created else {
                panic!("expected FoundingGroupCreated");
            };
            let wires = seal_and_bind(&mut alice, &welcomes);
            join_raw(&mut bob, wires[0].clone()).unwrap();
            join_raw(&mut carol, wires[1].clone()).unwrap();
            exchange_kind_462_463(&mut alice, &old_gid, None, &mut [&mut bob, &mut carol]);
            assert_eq!(
                bob_storage
                    .list_welcome_wrap_keys()
                    .unwrap()
                    .into_iter()
                    .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT)
                    .count(),
                1
            );
            assert_eq!(
                carol_storage
                    .list_welcome_wrap_keys()
                    .unwrap()
                    .into_iter()
                    .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT)
                    .count(),
                1
            );

            let SendResult::GroupEvolution {
                msg: p1_msg,
                pending: p1_pending,
                ..
            } = alice
                .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
                .unwrap()
            else {
                panic!("expected GroupEvolution");
            };
            alice.confirm_published(p1_pending).unwrap();
            alice
                .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
                .unwrap();
            deliver_and_settle_commit(&mut bob, &old_gid, p1_msg.clone());
            deliver_and_settle_commit(&mut carol, &old_gid, p1_msg);

            match cleanup_mode {
                "sweep_lapse" => {
                    clock_case.set(now_secs + REINIT_MAX_OFFER_LIFETIME_SECS + 10);
                    assert!(matches!(
                        alice.complete_reinit_phase2(&old_gid),
                        Err(EngineError::ReInitOfferLapsed)
                    ));
                    assert!(!bob.sweep_expired_reinit_predecessors().unwrap().is_empty());
                }
                "dismiss" => {
                    bob.dismiss_reinit_predecessor(&old_gid).unwrap();
                }
                "forget_local" => {
                    assert!(bob.forget_group_local(&old_gid).unwrap());
                }
                _ => unreachable!(),
            }
            assert_eq!(
                bob_storage
                    .list_welcome_wrap_keys()
                    .unwrap()
                    .into_iter()
                    .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT)
                    .count(),
                0,
                "{cleanup_mode}: bob's delivery_kind=2 wrap_sk must be deleted"
            );
            assert_eq!(
                bob_storage
                    .list_welcome_wrap_keys()
                    .unwrap()
                    .into_iter()
                    .filter(|w| w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_PUBLISHED)
                    .count(),
                1,
                "{cleanup_mode}: bob's published delivery_kind=1 wrap_sk must remain intact"
            );
            assert!(
                bob_storage
                    .private_key_package_storage()
                    .unwrap()
                    .list_issued_private_key_packages()
                    .unwrap()
                    .is_empty(),
                "{cleanup_mode}: bob's ReInit offer record must be deleted"
            );
            let _ = bob_pub_ref;
        }
    }
}

#[path = "reinit.rs"]
mod reinit;

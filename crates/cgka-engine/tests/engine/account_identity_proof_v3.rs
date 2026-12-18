//! Integration tests for `0x8011` (`marmot.member.account-identity-proof.v3`).
//!
//! Covers:
//! - Group creation negotiation (`{0x8011}` when all members support `0x8011`,
//!   `{0x8009}` fallback, `v3_only` mode, `constructable_capabilities`, Welcome rejection,
//!   and Legacy `0xf2f1` non-leakage on leaf refresh).
//! - In-place transitions (`enable_account_identity_proof_v3` with `drop_v2 = false | true`),
//!   support blockers, `{0x8011}`-only replacement leaf `0x8009` data omission with continued
//!   advertisement, and rejection of corrupt `0x8009` payloads on added KeyPackages.
//! - Anti-downgrade (`AuthorizationFailed` on dropping `0x8011`, `InvalidEncoding` on dropping
//!   both `{0x8009, 0x8011}`) and invalid locations (`GroupContext`, `GroupInfo`,
//!   `KeyPackage`-level dictionary, `AppDataUpdate`, `AppEphemeral`, `SafeAAD`) once a group
//!   requires `0x8011`.
//! - Requirement gating: in a group that does not require `0x8011`, its data is opaque on
//!   receive (bad leaf proofs, KeyPackage-level entries, GroupContext and GroupInfo entries never
//!   veto a transition, an unverified key is never exposed for pinning), the engine still refuses
//!   to send it, and activation strips a stray GroupContext entry.
//! - Durable `account_identity_proofs_v3` reuse on restart, PQ key rotation re-minting +
//!   `own_leaf_missing_app_components` notification, and hydration marker v3 re-validation.
//! - `ReInit` anti-downgrade & `ReInit.extensions` validation under default features and
//!   end-to-end `0x0001 -> 0x0020` `ReInit` (`RequireV3Only` & `Preserve`) under
//!   `#[cfg(feature = "pq-ciphersuites-experimental")]`.

#![expect(
    clippy::disallowed_methods,
    reason = "tests inspect persisted records and raw OpenMLS state to verify 0x8011 invariants"
)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(feature = "pq-ciphersuites-experimental")]
use cgka_engine::ReInitAccountProofTransition;
#[cfg(feature = "pq-ciphersuites-experimental")]
use cgka_engine::account_identity_proof::account_identity_proof_component;
use cgka_engine::account_identity_proof::{
    ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer,
};
use cgka_engine::canonicalization::ConvergenceStatus;
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
#[cfg(feature = "pq-ciphersuites-experimental")]
use cgka_engine::reinit::{
    KIND_REINIT_KEY_PACKAGE_REQUEST, ReInitKeyPackageOfferV1, ReInitKeyPackageRequestV1,
};
use cgka_engine::{Ciphersuite, DEFAULT_CIPHERSUITE, Engine, EngineBuilder, MlDsa44ProofKeyPair};
use cgka_traits::MarmotAppEvent;
use cgka_traits::OsEntropy;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    APP_COMPONENTS_COMPONENT_ID, AppComponentData, AppComponentId, GROUP_PROFILE_COMPONENT_ID,
    GROUP_REINIT_COMPONENT_ID, GroupReInitOriginV1, LEAF_INSTANCE_COMPONENT_ID,
    ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1,
    decode_account_identity_proof_v3, decode_components_list, decode_group_profile_v1,
    default_group_components, encode_components_list, encode_group_reinit_origin_v1,
    encode_nostr_routing_v1,
};
#[cfg(feature = "pq-ciphersuites-experimental")]
use cgka_traits::app_components::{
    ReInitLeafProofContentV1, ReInitLeafProofV1, encode_reinit_leaf_proof_v1,
    reinit_leaf_proof_sign_content,
};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
#[cfg(feature = "pq-ciphersuites-experimental")]
use cgka_traits::engine::GroupEvent;
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{
    IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage, ProposalRejectionCategory,
};
#[cfg(feature = "pq-ciphersuites-experimental")]
use cgka_traits::maintenance::SystemWallClock;
use cgka_traits::maintenance::WallClock;
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::GroupStorage;
use cgka_traits::storage::{
    AccountDeviceSignerStorage, MemberValidationCacheStorage, OutboundIntentStorage,
    StorageProvider,
};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use openmls::component::ComponentData;
use openmls::extensions::{
    AppDataDictionary, AppDataDictionaryExtension, Extension, Extensions,
    RequiredCapabilitiesExtension,
};
use openmls::framing::SafeAadItem;
use openmls::group::MlsGroup;
use openmls::messages::proposals::{
    AppDataUpdateOperation, AppDataUpdateProposal, AppEphemeralProposal, Proposal, ProposalType,
    ReInitProposal,
};
use openmls::prelude::{
    CredentialWithKey, KeyPackage as MlsKeyPackage, LeafNode, LeafNodeParameters, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, ProtocolVersion,
};
#[cfg(feature = "pq-ciphersuites-experimental")]
use openmls::treesync::LeafNodeSource;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
#[cfg(feature = "pq-ciphersuites-experimental")]
use openmls_traits::signatures::Signer as _;
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::support;
use support::raw_inbox::{join_raw, seal_and_bind};
use support::{proof_signer, v3_proof_signer};

const TEST_EPOCH_REUSE_BASE: u64 = 1_796_000_000;
const PQ_SUITE_U16: u16 = 0x0020;
const OPTIONAL_TEST_COMPONENT: AppComponentId = 0x8004;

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

#[derive(Clone)]
struct FixedClock(Arc<AtomicU64>);

impl FixedClock {
    fn at(secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(secs)))
    }
}

impl WallClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::Relaxed))
    }

    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed).saturating_mul(1_000)
    }
}

struct MockPeeler;

impl TransportPeeler for MockPeeler {
    fn peel_group_message(
        &self,
        prepared: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        let msg = prepared.message;
        Ok(PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::MlsMessage {
                bytes: msg.payload.clone(),
            },
            origin: msg.clone(),
        })
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: sha256_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

fn base_registry() -> FeatureRegistry {
    let mut r = FeatureRegistry::new();
    r.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(u16::from(ProposalType::SelfRemove)),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    r
}

fn app_ephemeral_registry() -> FeatureRegistry {
    let mut r = base_registry();
    r.register(
        Feature("test-app-ephemeral"),
        CapabilityRequirement {
            requires: Capability::Proposal(u16::from(ProposalType::AppEphemeral)),
            level: RequirementLevel::Optional,
            description: "allow AppEphemeral capability in tests",
        },
    );
    r
}

#[derive(Clone, Copy)]
enum ProofMode {
    V2Only,
    Dual,
    V3Only,
}

fn build_engine(
    seed: &[u8],
    storage: SqliteAccountStorage,
    mode: ProofMode,
    components: impl IntoIterator<Item = u16>,
    registry: FeatureRegistry,
    clock: FixedClock,
) -> Engine<SqliteAccountStorage> {
    let mut builder = EngineBuilder::new(storage)
        .identity(pad32(seed))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(registry)
        .supported_app_components(components)
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler));
    match mode {
        ProofMode::V2Only => {
            builder = builder.account_identity_proof_signer(proof_signer(seed));
        }
        ProofMode::Dual => {
            builder = builder
                .account_identity_proof_signer(proof_signer(seed))
                .account_identity_proof_v3_signer(v3_proof_signer(seed));
        }
        ProofMode::V3Only => {
            builder = builder
                .account_identity_proof_v3_signer(v3_proof_signer(seed))
                .account_identity_proof_v3_only();
        }
    }
    builder.build().unwrap()
}

fn build_legacy_engine_with_v3(
    seed: &[u8],
    storage: SqliteAccountStorage,
    components: impl IntoIterator<Item = u16>,
    clock: FixedClock,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(seed))
        .account_identity_proof_signer(proof_signer(seed))
        .account_identity_proof_v3_signer(v3_proof_signer(seed))
        .feature_registry(base_registry())
        .supported_app_components(components)
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap()
}

fn required_component_set(engine: &Engine<SqliteAccountStorage>, gid: &GroupId) -> BTreeSet<u16> {
    let raw = engine
        .app_component(gid, APP_COMPONENTS_COMPONENT_ID)
        .unwrap()
        .expect("app_components list present");
    decode_components_list(&raw).unwrap()
}

fn load_mls_group(storage: &SqliteAccountStorage, gid: &GroupId) -> MlsGroup {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(gid.as_slice()),
    )
    .unwrap()
    .unwrap()
}

fn signer_for(
    storage: &SqliteAccountStorage,
    member: &MemberId,
    ciphersuite: Ciphersuite,
) -> SignatureKeyPair {
    let binding = storage.account_device_signer(member).unwrap().unwrap();
    let scheme = ciphersuite.signature_algorithm();
    let pk = binding
        .signature_public_key(scheme as u16)
        .unwrap_or(binding.mls_signature_public_key.as_slice());
    SignatureKeyPair::read(storage.mls_storage(), pk, scheme).unwrap()
}

fn deliver_commit(engine: &mut Engine<SqliteAccountStorage>, gid: &GroupId, msg: TransportMessage) {
    assert!(matches!(
        engine.ingest(msg).unwrap(),
        IngestOutcome::Processed | IngestOutcome::Buffered { .. }
    ));
    let conv = engine
        .converge_stored_openmls_messages_at(gid, 1_000_000)
        .unwrap();
    assert_eq!(conv.convergence_status, ConvergenceStatus::Settled);
    assert_eq!(
        conv.accepted_commits.len(),
        1,
        "expected commit accepted: {conv:?}"
    );
}

fn expect_commit_dropped(
    engine: &mut Engine<SqliteAccountStorage>,
    gid: &GroupId,
    msg: TransportMessage,
) {
    let before_epoch = engine.epoch(gid).unwrap();
    let before_required = required_component_set(engine, gid);
    let content_hex = hex::encode(Sha256::digest(&msg.payload));
    match engine.ingest(msg).unwrap() {
        IngestOutcome::Rejected { .. } => {}
        IngestOutcome::Buffered { .. } | IngestOutcome::Processed => {
            let conv = engine
                .converge_stored_openmls_messages_at(gid, 1_000_000)
                .unwrap();
            assert_eq!(conv.convergence_status, ConvergenceStatus::Settled);
            assert!(
                conv.accepted_commits.is_empty(),
                "invalid commit must not be accepted: {conv:?}"
            );
            assert!(
                conv.dropped_messages
                    .iter()
                    .any(|d| d.message_id == content_hex),
                "expected dropped commit {content_hex}: {conv:?}"
            );
        }
        other => panic!("unexpected ingest outcome for invalid commit: {other:?}"),
    }
    assert_eq!(engine.epoch(gid).unwrap(), before_epoch);
    assert_eq!(required_component_set(engine, gid), before_required);
}

fn parse_wire_kp(kp: &cgka_traits::engine::KeyPackage) -> MlsKeyPackage {
    let msg_in = MlsMessageIn::tls_deserialize_exact(kp.bytes()).unwrap();
    let MlsMessageBodyIn::KeyPackage(kp_in) = msg_in.extract() else {
        panic!("expected KeyPackage");
    };
    kp_in
        .validate(&new_crypto(), ProtocolVersion::Mls10)
        .unwrap()
}

fn rebuild_kp_with_extensions(
    storage: &SqliteAccountStorage,
    member: &MemberId,
    template: &cgka_traits::engine::KeyPackage,
    leaf_extensions: Extensions<LeafNode>,
    kp_extensions: Option<Extensions<MlsKeyPackage>>,
) -> cgka_traits::engine::KeyPackage {
    let parsed = parse_wire_kp(template);
    let leaf = parsed.leaf_node();
    let suite = parsed.ciphersuite();
    let signer = signer_for(storage, member, suite);
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mut builder = MlsKeyPackage::builder()
        .leaf_node_capabilities(leaf.capabilities().clone())
        .leaf_node_extensions(leaf_extensions);
    if let Some(kp_exts) = kp_extensions {
        builder = builder.key_package_extensions(kp_exts);
    }
    let bundle = builder
        .mark_as_last_resort()
        .build(
            suite,
            &provider,
            &signer,
            CredentialWithKey {
                credential: leaf.credential().clone(),
                signature_key: leaf.signature_key().clone(),
            },
        )
        .unwrap();
    let bytes = MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    cgka_traits::engine::KeyPackage::new(bytes).with_protocol_profile(ProtocolProfile::Current)
}

fn wrap_raw_mls(gid: &GroupId, bytes: Vec<u8>) -> TransportMessage {
    TransportMessage {
        id: sha256_id(&bytes),
        payload: bytes,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("raw-mls".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: gid.as_slice().to_vec(),
        },
    }
}

#[test]
fn creation_and_capability_negotiation_for_v3() {
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_v3_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_v2_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let dave_v3_only_storage = SqliteAccountStorage::in_memory_for_test().unwrap();

    let mut alice = build_engine(
        b"create-alice",
        alice_storage,
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let mut bob = build_engine(
        b"create-bob",
        bob_v3_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let mut carol = build_engine(
        b"create-carol",
        carol_v2_storage.clone(),
        ProofMode::V2Only,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let mut dave = build_engine(
        b"create-dave",
        dave_v3_only_storage.clone(),
        ProofMode::V3Only,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );

    // 1. Solo v3 creator selects {0x8011} without 0x8009.
    let (solo_gid, _) = alice
        .create_group(CreateGroupRequest {
            name: "solo-v3".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let solo_req = required_component_set(&alice, &solo_gid);
    assert!(solo_req.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!solo_req.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));

    // 2. Dual creator + dual invitee -> constructable includes 0x8011 and created group selects {0x8011}.
    let bob_kp = bob.fresh_key_package().unwrap();
    let bob_kp_parsed = parse_wire_kp(&bob_kp);
    let bob_dict = bob_kp_parsed
        .leaf_node()
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary();
    assert!(bob_dict.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(bob_dict.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));

    let construct_v3 = alice
        .constructable_capabilities(std::slice::from_ref(&bob_kp))
        .unwrap();
    assert!(
        construct_v3
            .app_components
            .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    );
    assert!(
        construct_v3
            .app_components
            .contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
    );

    let (gid_v3, created_v3) = alice
        .create_group(CreateGroupRequest {
            name: "pair-v3".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created_v3 else {
        panic!("expected FoundingGroupCreated");
    };
    assert_eq!(required_component_set(&alice, &gid_v3), solo_req);

    // Bob with v3 support joins the {0x8011} Welcome cleanly.
    let wire_v3 = seal_and_bind(&mut alice, &welcomes);
    assert_eq!(join_raw(&mut bob, wire_v3[0].clone()).unwrap(), gid_v3);

    // If an invitee reopens WITHOUT v3 support (v2-only engine), joining a {0x8011} Welcome fails
    // with MissingRequiredCapabilities (tested on a separate invitee so its failed delivery does
    // not mark Bob's accepted Welcome as already processed).
    let bob_downgraded_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob_downgraded = build_engine(
        b"create-bob-downgraded",
        bob_downgraded_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let bob_downgraded_kp = bob_downgraded.fresh_key_package().unwrap();
    let (_gid_v3_downgrade, res_downgrade) = alice
        .create_group(CreateGroupRequest {
            name: "v3-group-downgrade-check".into(),
            description: String::new(),
            members: vec![bob_downgraded_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated {
        welcomes: welcomes_downgrade,
    } = res_downgrade
    else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_v3_downgrade = seal_and_bind(&mut alice, &welcomes_downgrade);
    drop(bob_downgraded);
    let mut bob_downgraded = build_engine(
        b"create-bob-downgraded",
        bob_downgraded_storage,
        ProofMode::V2Only,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let reject_v2_join = join_raw(&mut bob_downgraded, wire_v3_downgrade[0].clone()).unwrap_err();
    assert!(
        matches!(
            reject_v2_join,
            EngineError::MissingRequiredCapabilities { .. }
        ),
        "v2-only receiver must reject {{0x8011}} Welcome, got {reject_v2_join:?}"
    );

    // 3. Dual creator + v2-only invitee -> constructable & created group fall back to {0x8009}.
    let carol_kp = carol.fresh_key_package().unwrap();
    let construct_v2 = alice
        .constructable_capabilities(std::slice::from_ref(&carol_kp))
        .unwrap();
    assert!(
        construct_v2
            .app_components
            .contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
    );
    assert!(
        !construct_v2
            .app_components
            .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    );
    let (gid_v2, created_v2) = alice
        .create_group(CreateGroupRequest {
            name: "pair-v2".into(),
            description: String::new(),
            members: vec![carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let v2_req = required_component_set(&alice, &gid_v2);
    assert!(v2_req.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(!v2_req.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    let SendResult::FoundingGroupCreated {
        welcomes: v2_welcomes,
    } = created_v2
    else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_v2 = seal_and_bind(&mut alice, &v2_welcomes);
    assert_eq!(join_raw(&mut carol, wire_v2[0].clone()).unwrap(), gid_v2);

    // 4. A v3_only engine issues no KeyPackage: every KeyPackage carries 0x8009 (mdk#4291).
    assert!(matches!(
        dave.fresh_key_package(),
        Err(EngineError::InvalidAccountIdentityProof(_))
    ));

    // v3_only creator + dual/v3 invitee advertises {0x8011} without 0x8009 in constructable
    // capabilities and succeeds with {0x8011}; v3_only creator + v2_only invitee fails.
    let bob_kp_for_dave = bob.fresh_key_package().unwrap();
    let construct_v3_only = dave
        .constructable_capabilities(std::slice::from_ref(&bob_kp_for_dave))
        .unwrap();
    assert!(
        construct_v3_only
            .app_components
            .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    );
    assert!(
        !construct_v3_only
            .app_components
            .contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
    );
    let (gid_v3_only, created_v3_only) = dave
        .create_group(CreateGroupRequest {
            name: "v3-only".into(),
            description: String::new(),
            members: vec![bob_kp_for_dave],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    assert_eq!(required_component_set(&dave, &gid_v3_only), solo_req);
    let SendResult::FoundingGroupCreated {
        welcomes: dave_welcomes,
    } = created_v3_only
    else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_dave = seal_and_bind(&mut dave, &dave_welcomes);
    assert_eq!(
        join_raw(&mut bob, wire_dave[0].clone()).unwrap(),
        gid_v3_only
    );

    let disjoint_err = dave
        .create_group(CreateGroupRequest {
            name: "disjoint".into(),
            description: String::new(),
            members: vec![carol.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap_err();
    assert!(matches!(
        disjoint_err,
        EngineError::MissingRequiredCapabilities { .. }
    ));

    // Dual Eve mints KeyPackage (v2+v3), Carol (v2-only) creates a {0x8009} group with Eve, then Eve
    // reopens as V3Only -> joining Carol's {0x8009} Welcome must fail MissingRequiredCapabilities.
    let eve_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut eve_dual = build_engine(
        b"create-eve",
        eve_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let eve_kp = eve_dual.fresh_key_package().unwrap();
    drop(eve_dual);
    let (_carol_gid, carol_created) = carol
        .create_group(CreateGroupRequest {
            name: "carol-v2".into(),
            description: String::new(),
            members: vec![eve_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated {
        welcomes: carol_welcomes,
    } = carol_created
    else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_carol = seal_and_bind(&mut carol, &carol_welcomes);
    let mut eve_v3_only = build_engine(
        b"create-eve",
        eve_storage,
        ProofMode::V3Only,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let reject_v3_only_join = join_raw(&mut eve_v3_only, wire_carol[0].clone()).unwrap_err();
    assert!(
        matches!(
            reject_v3_only_join,
            EngineError::MissingRequiredCapabilities { .. }
        ),
        "v3_only receiver must reject {{0x8009}} Welcome, got {reject_v3_only_join:?}"
    );

    // 4b. Explicit Feature requiring 0x8009 overrides the implicit {0x8011} default during founding.
    let mut explicit_v2_registry = base_registry();
    explicit_v2_registry.register(
        Feature("explicit-v2-proof"),
        CapabilityRequirement {
            requires: Capability::AppComponent(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
            level: RequirementLevel::Optional,
            description: "require 0x8009 explicitly during creation",
        },
    );
    let alice_explicit = build_engine(
        b"create-explicit-alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        ProofMode::Dual,
        default_group_components(),
        explicit_v2_registry.clone(),
        clock.clone(),
    );
    let mut alice_explicit = alice_explicit;
    let bob_dual_kp_for_exp = bob.fresh_key_package().unwrap();
    let exp_req = CreateGroupRequest {
        name: "explicit-v2-founding".into(),
        description: String::new(),
        members: vec![bob_dual_kp_for_exp],
        required_features: vec![Feature("explicit-v2-proof")],
        app_components: vec![],
        initial_admins: vec![],
    };
    let kp_reqs_exp = alice_explicit
        .create_key_package_requirements(&exp_req)
        .unwrap();
    kp_reqs_exp.validate(&exp_req.members[0]).unwrap();
    let exp_required = kp_reqs_exp.required_app_components();
    assert!(
        exp_required.contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
            && !exp_required.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
        "explicit 0x8009 requirement must remain in create_key_package_requirements"
    );
    let (gid_exp_v2, _) = alice_explicit.create_group(exp_req).unwrap();
    let req_exp_v2 = required_component_set(&alice_explicit, &gid_exp_v2);
    assert!(req_exp_v2.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(!req_exp_v2.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));

    // 5. Legacy leaf refresh with a v3 signer attached does NOT leak 0x8011 onto 0xf2f1 leaves.
    let legacy_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut legacy = build_legacy_engine_with_v3(
        b"legacy-no-leak",
        legacy_storage.clone(),
        default_group_components(),
        clock.clone(),
    );
    let (legacy_gid, legacy_created) = legacy
        .create_group(CreateGroupRequest {
            name: "legacy".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = legacy_created {
        legacy.confirm_published(pending).unwrap();
    }
    drop(legacy);
    let mut expanded_comps = default_group_components();
    expanded_comps.insert(OPTIONAL_TEST_COMPONENT);
    let mut legacy_reopened = build_legacy_engine_with_v3(
        b"legacy-no-leak",
        legacy_storage.clone(),
        expanded_comps,
        clock,
    );
    legacy_reopened.hydrate_all_stored_groups().unwrap();
    let missing = legacy_reopened
        .own_leaf_missing_app_components(&legacy_gid)
        .unwrap();
    assert!(!missing.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    let SendResult::GroupEvolution { pending, .. } = legacy_reopened
        .send(SendIntent::SelfUpdate {
            group_id: legacy_gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    legacy_reopened.confirm_published(pending).unwrap();
    let legacy_mls = load_mls_group(&legacy_storage, &legacy_gid);
    let own_leaf = legacy_mls.own_leaf_node().unwrap();
    assert!(
        own_leaf
            .extensions()
            .unknown(ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE)
            .is_some()
    );
    let dict = own_leaf
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary();
    assert!(!dict.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(
        !decode_components_list(dict.get(&APP_COMPONENTS_COMPONENT_ID).unwrap())
            .unwrap()
            .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    );
}

#[test]
fn enable_v3_transitions_and_replacement_leaves() {
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();

    let mut alice = build_engine(
        b"trans-alice",
        alice_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let mut bob = build_engine(
        b"trans-bob",
        bob_storage.clone(),
        ProofMode::V2Only,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );

    // Group 1 ({0x8009}): stepwise {0x8009} -> {0x8009, 0x8011} -> {0x8011}.
    let (gid1, created1) = alice
        .create_group(CreateGroupRequest {
            name: "stepwise".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes: w1 } = created1 else {
        panic!("expected FoundingGroupCreated");
    };
    let wire1 = seal_and_bind(&mut alice, &w1);
    join_raw(&mut bob, wire1[0].clone()).unwrap();

    // Group 2 ({0x8009}): direct {0x8009} -> {0x8011}.
    let (gid2, created2) = alice
        .create_group(CreateGroupRequest {
            name: "direct".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes: w2 } = created2 else {
        panic!("expected FoundingGroupCreated");
    };
    let wire2 = seal_and_bind(&mut alice, &w2);
    join_raw(&mut bob, wire2[0].clone()).unwrap();

    // While Bob's leaf lacks 0x8011, blockers name Bob and activation fails.
    assert_eq!(
        alice
            .app_component_support_blockers(&gid1, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
            .unwrap(),
        vec![bob.self_id()]
    );
    assert!(
        alice
            .enable_account_identity_proof_v3(&gid1, false)
            .is_err()
    );

    // Upgrade Bob with v3_signer and refresh both groups via SelfUpdate.
    drop(bob);
    let mut bob = build_engine(
        b"trans-bob",
        bob_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    bob.hydrate_all_stored_groups().unwrap();
    for gid in [&gid1, &gid2] {
        assert!(
            bob.own_leaf_missing_app_components(gid)
                .unwrap()
                .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        );
        let SendResult::GroupEvolution { msg, pending, .. } = bob
            .send(SendIntent::SelfUpdate {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        bob.confirm_published(pending).unwrap();
        deliver_commit(&mut alice, gid, msg);
        assert!(
            alice
                .app_component_support_blockers(gid, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                .unwrap()
                .is_empty()
        );
    }

    // Step 1 on gid1: {0x8009} -> {0x8009, 0x8011}.
    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .enable_account_identity_proof_v3(&gid1, false)
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    alice.confirm_published(pending).unwrap();
    deliver_commit(&mut bob, &gid1, msg);
    let req_dual = required_component_set(&alice, &gid1);
    assert!(req_dual.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(req_dual.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert_eq!(required_component_set(&bob, &gid1), req_dual);

    // Dual-capable SelfUpdate inside {0x8009, 0x8011} keeps 0x8009 data present.
    let SendResult::GroupEvolution {
        msg: dual_upd,
        pending: dual_pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: gid1.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    bob.confirm_published(dual_pending).unwrap();
    deliver_commit(&mut alice, &gid1, dual_upd);
    let bob_mls_dual = load_mls_group(&bob_storage, &gid1);
    let dual_dict = bob_mls_dual
        .own_leaf_node()
        .unwrap()
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary();
    assert!(dual_dict.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(dual_dict.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));

    // Step 2 on gid1: {0x8009, 0x8011} -> {0x8011}.
    let SendResult::GroupEvolution { msg, pending, .. } =
        alice.enable_account_identity_proof_v3(&gid1, true).unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    alice.confirm_published(pending).unwrap();
    deliver_commit(&mut bob, &gid1, msg);
    let req_v3_only = required_component_set(&alice, &gid1);
    assert!(!req_v3_only.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(req_v3_only.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert_eq!(required_component_set(&bob, &gid1), req_v3_only);

    // Repeating enable_account_identity_proof_v3(&gid1, true) returns an error (no-op).
    assert!(alice.enable_account_identity_proof_v3(&gid1, true).is_err());

    // Even while Bob's leaf still carries an obsolete 0x8009 entry after {0x8011}-only activation,
    // own_leaf_missing_app_components stays empty (stripping 0x8009 is intentionally opportunistic).
    assert!(
        bob.own_leaf_missing_app_components(&gid1)
            .unwrap()
            .is_empty(),
        "0x8009 payload omission in {{0x8011}}-only groups is opportunistic, not a missing-component trigger"
    );

    // Replacement leaf in {0x8011}-only group omits 0x8009 payload while keeping 0x8009 advertised,
    // and own_leaf_missing_app_components stays empty (never loops!).
    let SendResult::GroupEvolution {
        msg: v3_upd,
        pending: v3_pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: gid1.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    bob.confirm_published(v3_pending).unwrap();
    deliver_commit(&mut alice, &gid1, v3_upd);
    let bob_mls_v3 = load_mls_group(&bob_storage, &gid1);
    let v3_leaf_dict = bob_mls_v3
        .own_leaf_node()
        .unwrap()
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary();
    assert!(!v3_leaf_dict.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(v3_leaf_dict.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(
        decode_components_list(v3_leaf_dict.get(&APP_COMPONENTS_COMPONENT_ID).unwrap())
            .unwrap()
            .contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
    );
    assert!(
        bob.own_leaf_missing_app_components(&gid1)
            .unwrap()
            .is_empty()
    );

    // Direct transition on gid2: {0x8009} -> {0x8011} in a single commit.
    let SendResult::GroupEvolution { msg, pending, .. } =
        alice.enable_account_identity_proof_v3(&gid2, true).unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    alice.confirm_published(pending).unwrap();
    deliver_commit(&mut bob, &gid2, msg);
    assert_eq!(required_component_set(&alice, &gid2), req_v3_only);
    assert_eq!(required_component_set(&bob, &gid2), req_v3_only);

    // Inviting a KeyPackage carrying a corrupt 0x8009 entry alongside valid 0x8011 into gid1 fails,
    // and inviting a v2-only KeyPackage into gid1 also fails.
    let charlie_v3_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut charlie_v3 = build_engine(
        b"trans-charlie",
        charlie_v3_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let charlie_kp = charlie_v3.fresh_key_package().unwrap();
    let charlie_parsed = parse_wire_kp(&charlie_kp);
    let mut corrupt_v2_dict = charlie_parsed
        .leaf_node()
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .clone();
    corrupt_v2_dict.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, vec![0xaa; 104]);
    let mut corrupt_leaf_exts = charlie_parsed.leaf_node().extensions().clone();
    corrupt_leaf_exts
        .add_or_replace(Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(corrupt_v2_dict),
        ))
        .unwrap();
    let corrupt_kp = rebuild_kp_with_extensions(
        &charlie_v3_storage,
        &charlie_v3.self_id(),
        &charlie_kp,
        corrupt_leaf_exts,
        None,
    );
    let corrupt_err = alice
        .send(SendIntent::Invite {
            group_id: gid1.clone(),
            key_packages: vec![corrupt_kp],
            initial_admins: vec![],
        })
        .unwrap_err();
    assert!(
        matches!(corrupt_err, EngineError::InvalidAccountIdentityProof(_)),
        "expected InvalidAccountIdentityProof for corrupt 0x8009 in KeyPackage, got {corrupt_err:?}"
    );

    let mut dave_v2 = build_engine(
        b"trans-dave-v2",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        ProofMode::V2Only,
        default_group_components(),
        base_registry(),
        clock,
    );
    let dave_kp = dave_v2.fresh_key_package().unwrap();
    let missing_v3_err = alice
        .send(SendIntent::Invite {
            group_id: gid1,
            key_packages: vec![dave_kp],
            initial_admins: vec![],
        })
        .unwrap_err();
    assert!(matches!(
        missing_v3_err,
        EngineError::InvalidAccountIdentityProof(_)
            | EngineError::MissingRequiredCapabilities { .. }
    ));
}

#[test]
fn enable_v3_respects_convergence_and_queued_send_order() {
    let maint_clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let alice_conv_clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let bob_conv_clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();

    let mut initial_supported = default_group_components();
    initial_supported.insert(OPTIONAL_TEST_COMPONENT);
    let mut dual_supported = initial_supported.clone();
    dual_supported.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);

    let mut alice = EngineBuilder::new(alice_storage.clone())
        .identity(pad32(b"conv-order-alice"))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(base_registry())
        .supported_app_components(dual_supported.clone())
        .account_identity_proof_signer(proof_signer(b"conv-order-alice"))
        .account_identity_proof_v3_signer(v3_proof_signer(b"conv-order-alice"))
        .maintenance_sources(Arc::new(maint_clock.clone()), Arc::new(OsEntropy))
        .convergence_clock(Arc::new(alice_conv_clock.clone()))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();

    // Start Bob with v2+OPTIONAL_TEST_COMPONENT (without 0x8011) so the founding group negotiates {0x8009},
    // then upgrade Bob to dual v2+v3+OPTIONAL_TEST_COMPONENT before testing activation.
    let mut bob = EngineBuilder::new(bob_storage.clone())
        .identity(pad32(b"conv-order-bob"))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(base_registry())
        .supported_app_components(initial_supported)
        .account_identity_proof_signer(proof_signer(b"conv-order-bob"))
        .maintenance_sources(Arc::new(maint_clock.clone()), Arc::new(OsEntropy))
        .convergence_clock(Arc::new(bob_conv_clock.clone()))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();

    let bob_id = bob.self_id();
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "conv-order".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob_id],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let wires = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, wires[0].clone()).unwrap();

    drop(bob);
    let mut bob = EngineBuilder::new(bob_storage)
        .identity(pad32(b"conv-order-bob"))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(base_registry())
        .supported_app_components(dual_supported)
        .account_identity_proof_signer(proof_signer(b"conv-order-bob"))
        .account_identity_proof_v3_signer(v3_proof_signer(b"conv-order-bob"))
        .maintenance_sources(Arc::new(maint_clock), Arc::new(OsEntropy))
        .convergence_clock(Arc::new(bob_conv_clock))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    bob.hydrate_all_stored_groups().unwrap();

    let SendResult::GroupEvolution {
        msg: bob_refresh,
        pending: bob_refresh_pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution for Bob's v3 SelfUpdate");
    };
    bob.confirm_published(bob_refresh_pending).unwrap();
    deliver_commit(&mut alice, &gid, bob_refresh);

    // (a) While Bob's inbound UpdateAppComponents commit is unsettled on Alice (clock inside settle window),
    // activation must be rejected cleanly with InvalidTransition { from: "Unsettled" } without staging.
    let mut req_with_opt = required_component_set(&bob, &gid);
    req_with_opt.insert(OPTIONAL_TEST_COMPONENT);
    let routing_bytes = encode_nostr_routing_v1(
        &NostrRoutingV1::new([0x31; 32], vec!["wss://relay.one".into()]).unwrap(),
    )
    .unwrap();
    let SendResult::GroupEvolution {
        msg: bob_opt_msg,
        pending: bob_opt_pending,
        ..
    } = bob
        .send(SendIntent::UpdateAppComponents {
            group_id: gid.clone(),
            updates: vec![
                AppComponentData {
                    component_id: OPTIONAL_TEST_COMPONENT,
                    data: routing_bytes,
                },
                AppComponentData {
                    component_id: APP_COMPONENTS_COMPONENT_ID,
                    data: encode_components_list(&req_with_opt),
                },
            ],
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution for Bob's UpdateAppComponents");
    };
    bob.confirm_published(bob_opt_pending).unwrap();
    let routed_bob_opt = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: gid.as_slice().to_vec(),
        },
        ..bob_opt_msg
    };
    assert!(matches!(
        alice.ingest(routed_bob_opt).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    let unsettled_err = alice
        .enable_account_identity_proof_v3(&gid, false)
        .unwrap_err();
    assert!(
        matches!(
            unsettled_err,
            EngineError::InvalidTransition(t)
                if t.from == "Unsettled" && t.to == "EnableAccountIdentityProofV3"
        ),
        "expected InvalidTransition from Unsettled, got {unsettled_err:?}"
    );
    let req_before_settle = required_component_set(&alice, &gid);
    assert!(!req_before_settle.contains(&OPTIONAL_TEST_COMPONENT));
    assert!(!req_before_settle.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(
        alice_storage
            .list_queued_outbound_intents(&gid)
            .unwrap()
            .is_empty()
    );

    // (b) Advancing Alice's convergence clock past the settle delay lets activation settle Bob's
    // commit first, preserve OPTIONAL_TEST_COMPONENT, add 0x8011, and retain OwnCommitIntent.
    alice_conv_clock.advance_ms(cgka_engine::canonicalization::V1_MAX_CONVERGENCE_PASS_MS);
    let SendResult::GroupEvolution {
        msg: dual_msg,
        pending: dual_pending,
        ..
    } = alice.enable_account_identity_proof_v3(&gid, false).unwrap()
    else {
        panic!("expected GroupEvolution when enabling 0x8011 after convergence delay");
    };
    assert!(
        alice_storage
            .own_commit_intent(&dual_msg.id)
            .unwrap()
            .is_some(),
        "enable_account_identity_proof_v3 should retain OwnCommitIntent via send pipeline"
    );
    alice.confirm_published(dual_pending).unwrap();
    deliver_commit(&mut bob, &gid, dual_msg);

    for engine in [&alice, &bob] {
        let req = required_component_set(engine, &gid);
        assert!(req.contains(&OPTIONAL_TEST_COMPONENT));
        assert!(req.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
        assert!(req.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    }

    // (c) An earlier queued UpdateGroupData blocks enable_account_identity_proof_v3 even after
    // inbound convergence settles, until the queue drains cleanly in send order.
    let SendResult::GroupEvolution {
        msg: bob_self_upd,
        pending: bob_self_upd_pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution for Bob's SelfUpdate");
    };
    bob.confirm_published(bob_self_upd_pending).unwrap();
    let routed_bob_self_upd = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: gid.as_slice().to_vec(),
        },
        ..bob_self_upd
    };
    assert!(matches!(
        alice.ingest(routed_bob_self_upd).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    let queued = alice
        .send(SendIntent::UpdateGroupData {
            group_id: gid.clone(),
            name: Some("queued-rename".into()),
            description: None,
        })
        .unwrap();
    assert!(matches!(queued, SendResult::Queued { .. }));
    assert_eq!(
        alice_storage
            .list_queued_outbound_intents(&gid)
            .unwrap()
            .len(),
        1
    );

    alice_conv_clock.advance_ms(cgka_engine::canonicalization::V1_MAX_CONVERGENCE_PASS_MS);
    let now_ms = cgka_engine::ConvergenceClock::now(&alice_conv_clock).monotonic_ms;
    assert!(
        alice
            .advance_convergence_inputs_until_settled(&gid, now_ms)
            .unwrap()
    );
    assert!(!alice.has_pending_convergence_inputs(&gid).unwrap());
    assert_eq!(
        alice_storage
            .list_queued_outbound_intents(&gid)
            .unwrap()
            .len(),
        1
    );

    let queued_err = alice
        .enable_account_identity_proof_v3(&gid, true)
        .unwrap_err();
    assert!(
        matches!(
            queued_err,
            EngineError::InvalidTransition(t)
                if t.from == "Unsettled" && t.to == "EnableAccountIdentityProofV3"
        ),
        "activation must not overtake an earlier queued outbound intent: {queued_err:?}"
    );

    let drained = alice.advance_convergence(&gid).unwrap();
    assert_eq!(drained.len(), 1);
    let SendResult::GroupEvolution {
        msg: rename_msg,
        pending: rename_pending,
        ..
    } = drained.into_iter().next().unwrap()
    else {
        panic!("expected drained UpdateGroupData to produce GroupEvolution");
    };
    alice.confirm_published(rename_pending).unwrap();
    if let Some((_, intent_id)) = alice.regenerated_queued_intent_for_message(&rename_msg.id) {
        alice.confirm_queued_outbound_intent(&intent_id).unwrap();
    }
    deliver_commit(&mut bob, &gid, rename_msg);
    assert!(
        alice_storage
            .list_queued_outbound_intents(&gid)
            .unwrap()
            .is_empty()
    );

    let SendResult::GroupEvolution {
        msg: drop_v2_msg,
        pending: drop_v2_pending,
        ..
    } = alice.enable_account_identity_proof_v3(&gid, true).unwrap()
    else {
        panic!("expected GroupEvolution when dropping 0x8009 after queue drained");
    };
    alice.confirm_published(drop_v2_pending).unwrap();
    deliver_commit(&mut bob, &gid, drop_v2_msg);

    for engine in [&alice, &bob] {
        let profile = decode_group_profile_v1(
            &engine
                .app_component(&gid, GROUP_PROFILE_COMPONENT_ID)
                .unwrap()
                .expect("group profile present"),
        )
        .unwrap();
        assert_eq!(profile.name, "queued-rename");
        let req = required_component_set(engine, &gid);
        assert!(req.contains(&OPTIONAL_TEST_COMPONENT));
        assert!(req.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
        assert!(!req.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    }
}

#[test]
fn enable_v3_re_require_v2_with_leaf_refresh_preserves_v2_proof() {
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();

    // Start Alice without LEAF_INSTANCE_COMPONENT_ID (0x8013) so reopening later with 0x8013 makes a
    // leaf refresh due on the exact commit that re-requires 0x8009 alongside 0x8011.
    let mut base_no_instance = default_group_components();
    base_no_instance.remove(&LEAF_INSTANCE_COMPONENT_ID);
    base_no_instance.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);

    let mut alice = build_engine(
        b"leaf-refresh-alice",
        alice_storage.clone(),
        ProofMode::Dual,
        base_no_instance.clone(),
        base_registry(),
        clock.clone(),
    );
    let mut bob = build_engine(
        b"leaf-refresh-bob",
        bob_storage,
        ProofMode::Dual,
        base_no_instance,
        base_registry(),
        clock.clone(),
    );

    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "refresh-re-require-v2".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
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

    // Group negotiates {0x8011}-only while Alice's leaf still carries {0x8009, 0x8011}.
    let initial_req = required_component_set(&alice, &gid);
    assert!(initial_req.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!initial_req.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));

    // Reopen Alice with LEAF_INSTANCE_COMPONENT_ID (0x8013) supported -> leaf refresh is now due.
    drop(alice);
    let mut with_instance = default_group_components();
    with_instance.insert(LEAF_INSTANCE_COMPONENT_ID);
    with_instance.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    let mut alice = build_engine(
        b"leaf-refresh-alice",
        alice_storage.clone(),
        ProofMode::Dual,
        with_instance,
        base_registry(),
        clock,
    );
    alice.hydrate_all_stored_groups().unwrap();

    let mut req_both = initial_req;
    req_both.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .send(SendIntent::UpdateAppComponents {
            group_id: gid.clone(),
            updates: vec![AppComponentData {
                component_id: APP_COMPONENTS_COMPONENT_ID,
                data: encode_components_list(&req_both),
            }],
        })
        .unwrap()
    else {
        panic!(
            "re-requiring 0x8009 while leaf_instance_due=true must preserve 0x8009 on UpdatePath"
        );
    };
    alice.confirm_published(pending).unwrap();
    deliver_commit(&mut bob, &gid, msg);

    let alice_mls = load_mls_group(&alice_storage, &gid);
    let dict = alice_mls
        .own_leaf_node()
        .unwrap()
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary();
    assert!(dict.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(dict.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(dict.contains(&LEAF_INSTANCE_COMPONENT_ID));
    assert_eq!(required_component_set(&bob, &gid), req_both);
}

#[test]
fn anti_downgrade_and_invalid_locations() {
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut components = default_group_components();
    components.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);

    let mut alice = build_engine(
        b"neg-alice",
        alice_storage.clone(),
        ProofMode::Dual,
        components.clone(),
        app_ephemeral_registry(),
        clock.clone(),
    );
    let mut bob = build_engine(
        b"neg-bob",
        bob_storage.clone(),
        ProofMode::Dual,
        components.clone(),
        app_ephemeral_registry(),
        clock.clone(),
    );
    let mut charlie = build_engine(
        b"neg-charlie",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        ProofMode::Dual,
        components,
        app_ephemeral_registry(),
        clock.clone(),
    );

    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "neg-group".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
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

    // Verify group currently requires {0x8011}.
    let current_req = required_component_set(&alice, &gid);
    assert!(current_req.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!current_req.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));

    let crypto = new_crypto();
    let alice_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let alice_signer = signer_for(&alice_storage, &alice.self_id(), DEFAULT_CIPHERSUITE);

    // Prepare required lists for downgrade / empty-proof checks.
    let mut list_v2_only = current_req.clone();
    list_v2_only.remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    list_v2_only.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);

    let mut list_neither = current_req.clone();
    list_neither.remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);

    // 1a. Standalone AppDataUpdate dropping 0x8011 (leaving {0x8009}) -> AuthorizationFailed.
    // 1b. Standalone AppDataUpdate dropping both {0x8009, 0x8011} -> InvalidEncoding.
    // 1c. Standalone AppDataUpdate targeting 0x8011 directly -> InvalidEncoding.
    let valid_v3_bytes = load_mls_group(&alice_storage, &gid)
        .own_leaf_node()
        .unwrap()
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        .unwrap()
        .to_vec();
    {
        let mut alice_mls = load_mls_group(&alice_storage, &gid);
        let (prop_drop_v3, _) = alice_mls
            .propose_app_data_update(
                &alice_provider,
                &alice_signer,
                APP_COMPONENTS_COMPONENT_ID,
                AppDataUpdateOperation::Update(encode_components_list(&list_v2_only).into()),
            )
            .unwrap();
        let (prop_neither, _) = alice_mls
            .propose_app_data_update(
                &alice_provider,
                &alice_signer,
                APP_COMPONENTS_COMPONENT_ID,
                AppDataUpdateOperation::Update(encode_components_list(&list_neither).into()),
            )
            .unwrap();
        let (prop_v3_adu, _) = alice_mls
            .propose_app_data_update(
                &alice_provider,
                &alice_signer,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                AppDataUpdateOperation::Update(valid_v3_bytes.clone().into()),
            )
            .unwrap();
        alice_mls
            .clear_pending_proposals(alice_provider.storage())
            .unwrap();

        assert!(matches!(
            bob.ingest(wrap_raw_mls(
                &gid,
                prop_drop_v3.tls_serialize_detached().unwrap()
            ))
            .unwrap(),
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::AuthorizationFailed
            }
        ));
        assert!(matches!(
            bob.ingest(wrap_raw_mls(
                &gid,
                prop_neither.tls_serialize_detached().unwrap()
            ))
            .unwrap(),
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::InvalidEncoding
            }
        ));
        assert!(matches!(
            bob.ingest(wrap_raw_mls(
                &gid,
                prop_v3_adu.tls_serialize_detached().unwrap()
            ))
            .unwrap(),
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::InvalidEncoding
            }
        ));
    }

    // 2. Standalone GroupContextExtensions: dropping 0x8011 -> AuthorizationFailed; dropping both or
    // putting 0x8011 data into GroupContext -> InvalidEncoding.
    {
        let mut alice_mls = load_mls_group(&alice_storage, &gid);
        let base_dict = alice_mls
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary()
            .clone();

        let make_gce = |mls: &mut MlsGroup, dict: AppDataDictionary| {
            let mut exts = mls.extensions().clone();
            exts.add_or_replace(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(dict),
            ))
            .unwrap();
            mls.propose_group_context_extensions(&alice_provider, exts, &alice_signer)
                .unwrap()
                .0
        };

        let mut d_drop_v3 = base_dict.clone();
        d_drop_v3.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&list_v2_only),
        );
        let gce_drop_v3 = make_gce(&mut alice_mls, d_drop_v3);

        let mut d_neither = base_dict.clone();
        d_neither.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&list_neither),
        );
        let gce_neither = make_gce(&mut alice_mls, d_neither);

        let mut d_gc_v3 = base_dict;
        d_gc_v3.insert(
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            valid_v3_bytes.clone(),
        );
        let gce_gc_v3 = make_gce(&mut alice_mls, d_gc_v3);

        alice_mls
            .clear_pending_proposals(alice_provider.storage())
            .unwrap();

        assert!(matches!(
            bob.ingest(wrap_raw_mls(
                &gid,
                gce_drop_v3.tls_serialize_detached().unwrap()
            ))
            .unwrap(),
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::AuthorizationFailed
            }
        ));
        assert!(matches!(
            bob.ingest(wrap_raw_mls(
                &gid,
                gce_neither.tls_serialize_detached().unwrap()
            ))
            .unwrap(),
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::InvalidEncoding
            }
        ));
        assert!(matches!(
            bob.ingest(wrap_raw_mls(
                &gid,
                gce_gc_v3.tls_serialize_detached().unwrap()
            ))
            .unwrap(),
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::InvalidEncoding
            }
        ));
    }

    // 3. Raw inline commits dropping 0x8011, putting 0x8011 in GroupContext, AppDataUpdate[0x8011],
    // and AppEphemeral[0x8011] must all be rejected.
    {
        let mut alice_mls = load_mls_group(&alice_storage, &gid);
        let mut builder = alice_mls
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(false)
            .add_proposal(Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(
                    APP_COMPONENTS_COMPONENT_ID,
                    encode_components_list(&list_v2_only),
                ),
            )))
            .load_psks(alice_provider.storage())
            .unwrap();
        let mut updater = builder.app_data_dictionary_updater();
        updater.set(ComponentData::from_parts(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&list_v2_only).into(),
        ));
        builder.with_app_data_dictionary_updates(updater.changes());
        let bundle = builder
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(&alice_provider)
            .unwrap();
        let (msg_drop_v3, _, _) = bundle.into_messages();
        alice_mls
            .clear_pending_commit(alice_provider.storage())
            .unwrap();
        expect_commit_dropped(
            &mut bob,
            &gid,
            wrap_raw_mls(&gid, msg_drop_v3.tls_serialize_detached().unwrap()),
        );
    }
    {
        let mut alice_mls = load_mls_group(&alice_storage, &gid);
        let mut builder = alice_mls
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(false)
            .add_proposal(Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(
                    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                    valid_v3_bytes.clone(),
                ),
            )))
            .load_psks(alice_provider.storage())
            .unwrap();
        let mut updater = builder.app_data_dictionary_updater();
        updater.set(ComponentData::from_parts(
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            valid_v3_bytes.clone().into(),
        ));
        builder.with_app_data_dictionary_updates(updater.changes());
        let bundle = builder
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(&alice_provider)
            .unwrap();
        let (msg_gc_v3, _, _) = bundle.into_messages();
        alice_mls
            .clear_pending_commit(alice_provider.storage())
            .unwrap();
        expect_commit_dropped(
            &mut bob,
            &gid,
            wrap_raw_mls(&gid, msg_gc_v3.tls_serialize_detached().unwrap()),
        );
    }
    {
        let mut alice_mls = load_mls_group(&alice_storage, &gid);
        let bundle = alice_mls
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(false)
            .add_proposal(Proposal::AppEphemeral(Box::new(AppEphemeralProposal::new(
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                valid_v3_bytes.clone(),
            ))))
            .load_psks(alice_provider.storage())
            .unwrap()
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(&alice_provider)
            .unwrap();
        let (msg_eph_v3, _, _) = bundle.into_messages();
        alice_mls
            .clear_pending_commit(alice_provider.storage())
            .unwrap();
        expect_commit_dropped(
            &mut bob,
            &gid,
            wrap_raw_mls(&gid, msg_eph_v3.tls_serialize_detached().unwrap()),
        );
    }

    // 4. SafeAAD[0x8011] and SafeAAD[0x8009] rejected on AppDataUpdate AND on Application,
    // Proposal, and Commit when OpenMLS GroupContext enables SafeAAD framing.
    {
        for comp_id in [
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
        ] {
            let mut alice_mls = load_mls_group(&alice_storage, &gid);
            let (prop_msg, _) = alice_mls
                .propose_app_data_update(
                    &alice_provider,
                    &alice_signer,
                    cgka_traits::SAFE_AAD_COMPONENT_ID,
                    AppDataUpdateOperation::Update(
                        encode_components_list(&BTreeSet::from([comp_id])).into(),
                    ),
                )
                .unwrap();
            alice_mls
                .clear_pending_proposals(alice_provider.storage())
                .unwrap();
            assert!(matches!(
                bob.ingest(wrap_raw_mls(
                    &gid,
                    prop_msg.tls_serialize_detached().unwrap()
                ))
                .unwrap(),
                IngestOutcome::Rejected { .. }
            ));

            let mut builder = alice_mls
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(false)
                .add_proposal(Proposal::AppDataUpdate(Box::new(
                    AppDataUpdateProposal::update(
                        cgka_traits::SAFE_AAD_COMPONENT_ID,
                        encode_components_list(&BTreeSet::from([comp_id])),
                    ),
                )))
                .load_psks(alice_provider.storage())
                .unwrap();
            let mut updater = builder.app_data_dictionary_updater();
            updater.set(ComponentData::from_parts(
                cgka_traits::SAFE_AAD_COMPONENT_ID,
                encode_components_list(&BTreeSet::from([comp_id])).into(),
            ));
            builder.with_app_data_dictionary_updates(updater.changes());
            let bundle = builder
                .build(alice_provider.crypto(), &alice_signer, |_| true)
                .unwrap()
                .stage_commit(&alice_provider)
                .unwrap();
            let (commit_msg, _, _) = bundle.into_messages();
            alice_mls
                .clear_pending_commit(alice_provider.storage())
                .unwrap();
            expect_commit_dropped(
                &mut bob,
                &gid,
                wrap_raw_mls(&gid, commit_msg.tls_serialize_detached().unwrap()),
            );
        }

        // Also exercise the runtime `processed.safe_aad_item(...)` checks directly by enabling
        // `SAFE_AAD_COMPONENT_ID -> []` on an OpenMLS group's `GroupContext` out-of-band so
        // OpenMLS actually frames/parses `SafeAadItem` headers on Application/Proposal/Commit.
        let sa_alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let sa_bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut sa_alice = build_engine(
            b"sa-alice",
            sa_alice_storage.clone(),
            ProofMode::Dual,
            default_group_components(),
            base_registry(),
            clock.clone(),
        );
        let mut sa_bob = build_engine(
            b"sa-bob",
            sa_bob_storage.clone(),
            ProofMode::Dual,
            default_group_components(),
            base_registry(),
            clock.clone(),
        );
        let sa_bob_kp = sa_bob.fresh_key_package().unwrap();
        let (gid_sa, res_sa) = sa_alice
            .create_group(CreateGroupRequest {
                name: "safe-aad-test".into(),
                description: String::new(),
                members: vec![sa_bob_kp],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes: w_sa } = res_sa else {
            panic!("expected FoundingGroupCreated");
        };
        let wire_w_sa = seal_and_bind(&mut sa_alice, &w_sa);
        assert_eq!(join_raw(&mut sa_bob, wire_w_sa[0].clone()).unwrap(), gid_sa);

        let sa_alice_crypto = new_crypto();
        let sa_alice_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &sa_alice_crypto,
            sa_alice_storage.mls_storage(),
        );
        let sa_bob_crypto = new_crypto();
        let sa_bob_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &sa_bob_crypto,
            sa_bob_storage.mls_storage(),
        );
        let mut sa_alice_mls = load_mls_group(&sa_alice_storage, &gid_sa);
        let mut sa_bob_mls = load_mls_group(&sa_bob_storage, &gid_sa);
        let sa_alice_signer = signer_for(
            &sa_alice_storage,
            &sa_alice.self_id(),
            sa_alice_mls.ciphersuite(),
        );

        let mut builder = sa_alice_mls
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(false)
            .add_proposal(Proposal::AppDataUpdate(Box::new(
                AppDataUpdateProposal::update(
                    cgka_traits::SAFE_AAD_COMPONENT_ID,
                    encode_components_list(&BTreeSet::new()),
                ),
            )))
            .load_psks(sa_alice_provider.storage())
            .unwrap();
        let mut updater = builder.app_data_dictionary_updater();
        updater.set(ComponentData::from_parts(
            cgka_traits::SAFE_AAD_COMPONENT_ID,
            encode_components_list(&BTreeSet::new()).into(),
        ));
        builder.with_app_data_dictionary_updates(updater.changes());
        let setup_bundle = builder
            .build(sa_alice_provider.crypto(), &sa_alice_signer, |_| true)
            .unwrap()
            .stage_commit(&sa_alice_provider)
            .unwrap();
        let (setup_commit, _, _) = setup_bundle.into_messages();
        sa_alice_mls
            .merge_pending_commit(&sa_alice_provider)
            .unwrap();
        let setup_in =
            MlsMessageIn::tls_deserialize_exact(setup_commit.tls_serialize_detached().unwrap())
                .unwrap()
                .try_into_protocol_message()
                .unwrap();
        let processed_setup = sa_bob_mls
            .process_message(&sa_bob_provider, setup_in)
            .unwrap();
        let processed_setup = match processed_setup.content() {
            openmls::prelude::ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) => {
                let updates: Vec<_> = unresolved.app_data_update_proposals().cloned().collect();
                let mut updater = sa_bob_mls.app_data_dictionary_updater();
                for proposal in updates {
                    match proposal.operation() {
                        AppDataUpdateOperation::Update(data) => {
                            updater.set(ComponentData::from_parts(
                                proposal.component_id(),
                                data.clone(),
                            ));
                        }
                        AppDataUpdateOperation::Remove => {
                            updater.remove(&proposal.component_id());
                        }
                    }
                }
                sa_bob_mls
                    .resolve_app_data_commit(&sa_bob_provider, processed_setup, updater.changes())
                    .unwrap()
            }
            _ => processed_setup,
        };
        let openmls::prelude::ProcessedMessageContent::StagedCommitMessage(staged_setup) =
            processed_setup.into_content()
        else {
            panic!("expected staged setup commit");
        };
        sa_bob_mls
            .merge_staged_commit(&sa_bob_provider, *staged_setup)
            .unwrap();
        let mut bob_record = sa_bob_storage.get_group(&gid_sa).unwrap();
        bob_record.epoch = cgka_traits::types::EpochId(sa_bob_mls.epoch().as_u64());
        sa_bob_storage
            .put_group_keeping_roster(&bob_record)
            .unwrap();

        let sa_app_payload = MarmotAppEvent::new(
            hex::encode(pad32(b"sa-alice")),
            TEST_EPOCH_REUSE_BASE,
            cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            vec![],
            "hello",
        )
        .encode()
        .unwrap();
        let sa_charlie_kp = parse_wire_kp(&charlie.fresh_key_package().unwrap());

        for comp_id in [
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
        ] {
            sa_alice_mls
                .set_safe_aad(vec![SafeAadItem::new(comp_id, b"bad-aad".to_vec())])
                .unwrap();
            let app_bytes = sa_alice_mls
                .create_message(&sa_alice_provider, &sa_alice_signer, &sa_app_payload)
                .unwrap()
                .tls_serialize_detached()
                .unwrap();
            assert!(matches!(
                sa_bob.ingest(wrap_raw_mls(&gid_sa, app_bytes)).unwrap(),
                IngestOutcome::Ignored {
                    category: InputRejectionCategory::InvalidEncoding
                }
            ));

            sa_alice_mls
                .set_safe_aad(vec![SafeAadItem::new(comp_id, b"bad-aad".to_vec())])
                .unwrap();
            let (prop_msg, _) = sa_alice_mls
                .propose_add_member(&sa_alice_provider, &sa_alice_signer, &sa_charlie_kp)
                .unwrap();
            sa_alice_mls
                .clear_pending_proposals(sa_alice_provider.storage())
                .unwrap();
            assert!(matches!(
                sa_bob
                    .ingest(wrap_raw_mls(
                        &gid_sa,
                        prop_msg.tls_serialize_detached().unwrap()
                    ))
                    .unwrap(),
                IngestOutcome::Rejected {
                    category: ProposalRejectionCategory::InvalidEncoding
                }
            ));

            sa_alice_mls
                .set_safe_aad(vec![SafeAadItem::new(comp_id, b"bad-aad".to_vec())])
                .unwrap();
            let commit_bundle = sa_alice_mls
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(true)
                .load_psks(sa_alice_provider.storage())
                .unwrap()
                .build(sa_alice_provider.crypto(), &sa_alice_signer, |_| true)
                .unwrap()
                .stage_commit(&sa_alice_provider)
                .unwrap();
            let (commit_msg, _, _) = commit_bundle.into_messages();
            sa_alice_mls
                .clear_pending_commit(sa_alice_provider.storage())
                .unwrap();
            expect_commit_dropped(
                &mut sa_bob,
                &gid_sa,
                wrap_raw_mls(&gid_sa, commit_msg.tls_serialize_detached().unwrap()),
            );
        }
    }

    // 5. GroupInfo[0x8011] rejected on Welcome join (EngineError::InvalidWelcome).
    {
        let charlie_kp = parse_wire_kp(&charlie.fresh_key_package().unwrap());
        let mut gi_dict = AppDataDictionary::new();
        gi_dict.insert(
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            valid_v3_bytes.clone(),
        );
        let mut alice_mls = load_mls_group(&alice_storage, &gid);
        let bundle = alice_mls
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds(std::iter::once(charlie_kp))
            .load_psks(alice_provider.storage())
            .unwrap()
            .create_group_info_with_extensions(vec![Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(gi_dict),
            )])
            .unwrap()
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(&alice_provider)
            .unwrap();
        let welcome_bytes = bundle
            .into_welcome_msg()
            .expect("Welcome expected")
            .tls_serialize_detached()
            .unwrap();
        alice_mls
            .clear_pending_commit(alice_provider.storage())
            .unwrap();
        let wire_msg = TransportMessage {
            id: sha256_id(&welcome_bytes),
            payload: welcome_bytes,
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("crafted-welcome".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: charlie.self_id(),
            },
        };
        assert!(matches!(
            join_raw(&mut charlie, wire_msg),
            Err(EngineError::InvalidWelcome)
        ));
    }

    // 6. KeyPackage-level 0x8011 + LeafNode advertise<->data mismatches (Invite, Update, UpdatePath).
    {
        let charlie_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut c = build_engine(
            b"kp-loc-charlie",
            charlie_storage.clone(),
            ProofMode::Dual,
            default_group_components(),
            base_registry(),
            FixedClock::at(TEST_EPOCH_REUSE_BASE),
        );
        let template = c.fresh_key_package().unwrap();
        let parsed = parse_wire_kp(&template);
        let base_leaf_exts = parsed.leaf_node().extensions().clone();

        // KeyPackage-level app_data_dictionary carrying 0x8011.
        let mut top_dict = AppDataDictionary::new();
        top_dict.insert(
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            valid_v3_bytes.clone(),
        );
        let mut top_exts = Extensions::empty();
        top_exts
            .add_or_replace(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(top_dict),
            ))
            .unwrap();
        let top_kp = rebuild_kp_with_extensions(
            &charlie_storage,
            &c.self_id(),
            &template,
            base_leaf_exts.clone(),
            Some(top_exts),
        );
        assert!(matches!(
            alice.send(SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![top_kp.clone()],
                initial_admins: vec![],
            }),
            Err(EngineError::InvalidAccountIdentityProof(_))
        ));

        // Advertises 0x8011 without data, and carries 0x8011 data without advertising 0x8011.
        let orig_dict = base_leaf_exts.app_data_dictionary().unwrap().dictionary();
        let mut adv_no_data = orig_dict.clone();
        adv_no_data.remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        let mut adv_no_data_exts = base_leaf_exts.clone();
        adv_no_data_exts
            .add_or_replace(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(adv_no_data),
            ))
            .unwrap();
        let adv_no_data_kp = rebuild_kp_with_extensions(
            &charlie_storage,
            &c.self_id(),
            &template,
            adv_no_data_exts,
            None,
        );
        assert!(matches!(
            alice.send(SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![adv_no_data_kp],
                initial_admins: vec![],
            }),
            Err(EngineError::InvalidAccountIdentityProof(_))
        ));

        let mut data_no_adv = orig_dict.clone();
        let mut comps =
            decode_components_list(data_no_adv.get(&APP_COMPONENTS_COMPONENT_ID).unwrap()).unwrap();
        comps.remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        data_no_adv.insert(APP_COMPONENTS_COMPONENT_ID, encode_components_list(&comps));
        let mut data_no_adv_exts = base_leaf_exts;
        data_no_adv_exts
            .add_or_replace(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(data_no_adv),
            ))
            .unwrap();
        let data_no_adv_kp = rebuild_kp_with_extensions(
            &charlie_storage,
            &c.self_id(),
            &template,
            data_no_adv_exts,
            None,
        );
        assert!(matches!(
            alice.send(SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![data_no_adv_kp],
                initial_admins: vec![],
            }),
            Err(EngineError::InvalidAccountIdentityProof(_))
        ));

        // Update proposal & UpdatePath advertising 0x8011 without data must be rejected.
        let mut alice_mls = load_mls_group(&alice_storage, &gid);
        let own_exts = alice_mls.own_leaf_node().unwrap().extensions().clone();
        let mut bad_own_dict = own_exts.app_data_dictionary().unwrap().dictionary().clone();
        bad_own_dict.remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        let mut bad_own_exts = own_exts;
        bad_own_exts
            .add_or_replace(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(bad_own_dict),
            ))
            .unwrap();
        let (bad_upd_prop, _) = alice_mls
            .propose_self_update(
                &alice_provider,
                &alice_signer,
                LeafNodeParameters::builder()
                    .with_extensions(bad_own_exts.clone())
                    .build(),
            )
            .unwrap();
        alice_mls
            .clear_pending_proposals(alice_provider.storage())
            .unwrap();
        assert!(matches!(
            bob.ingest(wrap_raw_mls(
                &gid,
                bad_upd_prop.tls_serialize_detached().unwrap()
            ))
            .unwrap(),
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::InvalidEncoding
            }
        ));

        let bad_path_bundle = alice_mls
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(true)
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_extensions(bad_own_exts)
                    .build(),
            )
            .load_psks(alice_provider.storage())
            .unwrap()
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(&alice_provider)
            .unwrap();
        let (bad_path_msg, _, _) = bad_path_bundle.into_messages();
        alice_mls
            .clear_pending_commit(alice_provider.storage())
            .unwrap();
        expect_commit_dropped(
            &mut bob,
            &gid,
            wrap_raw_mls(&gid, bad_path_msg.tls_serialize_detached().unwrap()),
        );
    }
}

#[test]
fn persistence_pq_rotation_and_tree_marker_v3() {
    struct CountingV3Signer {
        inner: Arc<dyn AccountIdentityProofV3Signer>,
        pq_calls: Arc<AtomicUsize>,
    }

    impl AccountIdentityProofV3Signer for CountingV3Signer {
        fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
            self.inner.pq_public_key()
        }

        fn sign_classical_v3_proof(
            &self,
            request: &AccountIdentityProofV3Request,
        ) -> Result<[u8; 64], String> {
            self.inner.sign_classical_v3_proof(request)
        }

        fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
            self.pq_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.sign_pq_v3_proof(tbs)
        }
    }

    let seed = b"persist-v3";
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let pq_calls = Arc::new(AtomicUsize::new(0));

    let signer_v1: Arc<dyn AccountIdentityProofV3Signer> = Arc::new(CountingV3Signer {
        inner: v3_proof_signer(seed),
        pq_calls: pq_calls.clone(),
    });
    let mut engine1 = EngineBuilder::new(storage.clone())
        .identity(pad32(seed))
        .protocol_profile(ProtocolProfile::Current)
        .account_identity_proof_signer(proof_signer(seed))
        .account_identity_proof_v3_signer(signer_v1)
        .maintenance_sources(Arc::new(clock.clone()), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    assert_eq!(pq_calls.load(Ordering::Relaxed), 1);

    let (gid, created) = engine1
        .create_group(CreateGroupRequest {
            name: "persist".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = created {
        engine1.confirm_published(pending).unwrap();
    }
    drop(engine1);

    // First restart with the exact same PQ key: stored 0x8011 proof must be reused without signing again,
    // and hydration records the v3 validated tree marker.
    let signer_v1_again: Arc<dyn AccountIdentityProofV3Signer> = Arc::new(CountingV3Signer {
        inner: v3_proof_signer(seed),
        pq_calls: pq_calls.clone(),
    });
    let mut engine2 = EngineBuilder::new(storage.clone())
        .identity(pad32(seed))
        .protocol_profile(ProtocolProfile::Current)
        .account_identity_proof_signer(proof_signer(seed))
        .account_identity_proof_v3_signer(signer_v1_again)
        .maintenance_sources(Arc::new(clock.clone()), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    assert_eq!(pq_calls.load(Ordering::Relaxed), 1);
    engine2.hydrate_all_stored_groups().unwrap();
    let marker_v3 = storage.validated_tree_marker(&gid).unwrap().unwrap();
    drop(engine2);

    // Tamper validated tree marker to force marker-mismatch re-validation on a third open.
    storage
        .put_validated_tree_marker(&gid, &[0xde, 0xad])
        .unwrap();
    let signer_v1_third: Arc<dyn AccountIdentityProofV3Signer> = Arc::new(CountingV3Signer {
        inner: v3_proof_signer(seed),
        pq_calls: pq_calls.clone(),
    });
    let mut engine2_retry = EngineBuilder::new(storage.clone())
        .identity(pad32(seed))
        .protocol_profile(ProtocolProfile::Current)
        .account_identity_proof_signer(proof_signer(seed))
        .account_identity_proof_v3_signer(signer_v1_third)
        .maintenance_sources(Arc::new(clock.clone()), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    assert_eq!(pq_calls.load(Ordering::Relaxed), 1);
    engine2_retry.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        storage.validated_tree_marker(&gid).unwrap().as_deref(),
        Some(marker_v3.as_slice())
    );
    assert!(
        engine2_retry
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .is_empty()
    );
    drop(engine2_retry);

    // Restart with a rotated ML-DSA-44 keypair: re-mints 0x8011 and flags leaf stale until SelfUpdate.
    struct RotatedV3Signer {
        rotated_pq: MlDsa44ProofKeyPair,
        identity_seed: &'static [u8],
    }
    impl AccountIdentityProofV3Signer for RotatedV3Signer {
        fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
            self.rotated_pq.public_key()
        }

        fn sign_classical_v3_proof(
            &self,
            request: &AccountIdentityProofV3Request,
        ) -> Result<[u8; 64], String> {
            v3_proof_signer(self.identity_seed).sign_classical_v3_proof(request)
        }

        fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
            self.rotated_pq.sign_hedged(tbs, &OsEntropy)
        }
    }

    let rotated_pq = MlDsa44ProofKeyPair::from_seed([0x5a; 32]);
    let expected_rotated_pk = rotated_pq.public_key();
    let rotated_signer: Arc<dyn AccountIdentityProofV3Signer> = Arc::new(RotatedV3Signer {
        rotated_pq,
        identity_seed: seed,
    });
    let mut engine3 = EngineBuilder::new(storage.clone())
        .identity(pad32(seed))
        .protocol_profile(ProtocolProfile::Current)
        .account_identity_proof_signer(proof_signer(seed))
        .account_identity_proof_v3_signer(rotated_signer)
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    engine3.hydrate_all_stored_groups().unwrap();

    let stored_binding = storage
        .account_device_signer(&engine3.self_id())
        .unwrap()
        .unwrap();
    let minted_v3 = stored_binding
        .account_identity_proof_v3(u16::from(DEFAULT_CIPHERSUITE))
        .unwrap();
    assert_eq!(
        decode_account_identity_proof_v3(minted_v3)
            .unwrap()
            .pq_pubkey,
        expected_rotated_pk
    );
    assert!(
        engine3
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    );
    let SendResult::GroupEvolution { pending, .. } = engine3
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    engine3.confirm_published(pending).unwrap();
    assert!(
        engine3
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .is_empty()
    );

    let updated_mls = load_mls_group(&storage, &gid);
    let updated_v3 = updated_mls
        .own_leaf_node()
        .unwrap()
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        .unwrap();
    assert_eq!(
        decode_account_identity_proof_v3(updated_v3)
            .unwrap()
            .pq_pubkey,
        expected_rotated_pk
    );
}

/// Adopting the account's `ML-DSA-44` key while running (mdk#4174) signs new
/// `0x8011` proofs under it, so the leaf and KeyPackages that carry the old key
/// read as stale for maintenance to replace; a signer that fails leaves the
/// old proofs in use.
#[test]
fn a_replaced_v3_signer_re_proofs_and_stales_old_key_material() {
    struct AdoptedV3Signer {
        classical: Arc<dyn AccountIdentityProofV3Signer>,
        pq: MlDsa44ProofKeyPair,
        fail: bool,
    }
    impl AccountIdentityProofV3Signer for AdoptedV3Signer {
        fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
            self.pq.public_key()
        }

        fn sign_classical_v3_proof(
            &self,
            request: &AccountIdentityProofV3Request,
        ) -> Result<[u8; 64], String> {
            self.classical.sign_classical_v3_proof(request)
        }

        fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
            if self.fail {
                return Err("signer unavailable".into());
            }
            self.pq.sign_hedged(tbs, &OsEntropy)
        }
    }

    let seed = b"adopt-v3";
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = build_engine(
        seed,
        storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        FixedClock::at(TEST_EPOCH_REUSE_BASE),
    );
    let own_key = engine.own_account_pq_pubkey(DEFAULT_CIPHERSUITE).unwrap();
    let (gid, created) = engine
        .create_group(CreateGroupRequest {
            name: "adopt".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = created {
        engine.confirm_published(pending).unwrap();
    }
    let published = engine.fresh_key_package().unwrap();
    let suite = u16::from(DEFAULT_CIPHERSUITE);
    assert!(
        engine
            .key_package_advertises_current_capabilities_for_ciphersuite_id(&published, suite)
            .unwrap()
    );

    let adopted = MlDsa44ProofKeyPair::from_seed([0x47; 32]);
    let adopted_key = adopted.public_key();
    let failing = AdoptedV3Signer {
        classical: v3_proof_signer(seed),
        pq: adopted.clone(),
        fail: true,
    };
    assert!(
        engine
            .replace_account_identity_proof_v3_signer(&failing)
            .is_err()
    );
    assert_eq!(
        engine.own_account_pq_pubkey(DEFAULT_CIPHERSUITE),
        Some(own_key)
    );
    assert!(
        engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .is_empty()
    );

    engine
        .replace_account_identity_proof_v3_signer(&AdoptedV3Signer {
            classical: v3_proof_signer(seed),
            pq: adopted,
            fail: false,
        })
        .unwrap();
    assert_eq!(
        engine.own_account_pq_pubkey(DEFAULT_CIPHERSUITE),
        Some(adopted_key)
    );
    let stored = storage
        .account_device_signer(&engine.self_id())
        .unwrap()
        .unwrap();
    assert_eq!(
        decode_account_identity_proof_v3(stored.account_identity_proof_v3(suite).unwrap())
            .unwrap()
            .pq_pubkey,
        adopted_key
    );
    assert!(
        engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    );
    assert!(
        !engine
            .key_package_advertises_current_capabilities_for_ciphersuite_id(&published, suite)
            .unwrap()
    );
}

#[test]
fn reinit_v3_anti_downgrade_checks() {
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut comps = default_group_components();
    comps.insert(NOSTR_ROUTING_COMPONENT_ID);
    comps.insert(GROUP_REINIT_COMPONENT_ID);

    let mut alice = build_engine(
        b"reinit-v3-alice",
        alice_storage.clone(),
        ProofMode::Dual,
        comps.clone(),
        base_registry(),
        clock.clone(),
    );
    let mut bob = build_engine(
        b"reinit-v3-bob",
        bob_storage,
        ProofMode::Dual,
        comps,
        base_registry(),
        clock,
    );

    let routing = NostrRoutingV1::new([0x31; 32], vec!["wss://relay.one".to_owned()]).unwrap();
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "ReInit AntiDowngrade".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(&routing).unwrap(),
            }],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let wires = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, wires[0].clone()).unwrap();

    // Group starts on {0x8011}. Try crafting a ReInitProposal dropping 0x8011 and reverting to {0x8009}.
    let pq_suite = Ciphersuite::try_from(PQ_SUITE_U16).unwrap();
    let mut alice_mls = load_mls_group(&alice_storage, &gid);
    let alice_crypto = new_crypto();
    let alice_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &alice_crypto,
        alice_storage.mls_storage(),
    );
    let alice_signer = signer_for(&alice_storage, &alice.self_id(), DEFAULT_CIPHERSUITE);
    let old_rc = alice_mls.extensions().required_capabilities().unwrap();
    let mut dict_downgrade = alice_mls
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .clone();
    let mut req_v2_only = required_component_set(&alice, &gid);
    req_v2_only.insert(GROUP_REINIT_COMPONENT_ID);
    req_v2_only.remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    req_v2_only.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    dict_downgrade.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&req_v2_only),
    );
    dict_downgrade.insert(
        NOSTR_ROUTING_COMPONENT_ID,
        encode_nostr_routing_v1(
            &NostrRoutingV1::new([0x32; 32], vec!["wss://relay.one".to_owned()]).unwrap(),
        )
        .unwrap(),
    );
    dict_downgrade.insert(
        GROUP_REINIT_COMPONENT_ID,
        encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
            old_group_id: gid.as_slice().to_vec(),
            old_group_epoch: alice_mls.epoch().as_u64() + 1,
            primary_creator_signature_key: vec![0x77; 1312],
        })
        .unwrap(),
    );
    let reinit_drop_v3 = ReInitProposal::new(
        openmls::group::GroupId::from_slice(&[0x55; 16]),
        ProtocolVersion::Mls10,
        pq_suite,
        Extensions::from_vec(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                old_rc.extension_types(),
                old_rc.proposal_types(),
                old_rc.credential_types(),
            )),
            Extension::AppDataDictionary(AppDataDictionaryExtension::new(dict_downgrade)),
        ])
        .unwrap(),
    );
    let bundle = alice_mls
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .add_proposal(Proposal::re_init(reinit_drop_v3))
        .load_psks(alice_provider.storage())
        .unwrap()
        .build(alice_provider.crypto(), &alice_signer, |_| true)
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap();
    let (commit_msg, _, _) = bundle.into_messages();
    alice_mls
        .clear_pending_commit(alice_provider.storage())
        .unwrap();
    expect_commit_dropped(
        &mut bob,
        &gid,
        wrap_raw_mls(&gid, commit_msg.tls_serialize_detached().unwrap()),
    );
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[test]
fn reinit_v3_end_to_end_pq_upgrade_and_offer_eviction() {
    use cgka_traits::engine::GroupStateChange;

    const PQ_SUITE: Ciphersuite =
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    let now_secs = SystemWallClock.now().0;
    let clock = FixedClock::at(now_secs);

    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut comps = default_group_components();
    comps.insert(NOSTR_ROUTING_COMPONENT_ID);
    comps.insert(GROUP_REINIT_COMPONENT_ID);

    let build_pq_client = |seed: &[u8],
                           storage: SqliteAccountStorage,
                           mode: ProofMode|
     -> Engine<SqliteAccountStorage> {
        let mut builder = EngineBuilder::new(storage)
            .identity(pad32(seed))
            .protocol_profile(ProtocolProfile::Current)
            .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
            .feature_registry(base_registry())
            .supported_app_components(comps.clone())
            .maintenance_sources(Arc::new(clock.clone()), Arc::new(OsEntropy))
            .peeler(Box::new(MockPeeler));
        match mode {
            ProofMode::V2Only => {
                builder = builder.account_identity_proof_signer(proof_signer(seed));
            }
            ProofMode::Dual => {
                builder = builder
                    .account_identity_proof_signer(proof_signer(seed))
                    .account_identity_proof_v3_signer(v3_proof_signer(seed));
            }
            ProofMode::V3Only => {
                builder = builder
                    .account_identity_proof_v3_signer(v3_proof_signer(seed))
                    .account_identity_proof_v3_only();
            }
        }
        builder.build().unwrap()
    };

    // Start Alice dual (v2+v3) and Bob v2-only so G_old begins on {0x8009}.
    let mut alice = build_pq_client(b"pq-reinit-alice", alice_storage.clone(), ProofMode::Dual);
    let mut bob = build_pq_client(b"pq-reinit-bob", bob_storage.clone(), ProofMode::V2Only);

    let routing = NostrRoutingV1::new([0x41; 32], vec!["wss://relay.reinit".to_owned()]).unwrap();
    let (old_gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "PQ ReInit Group".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(&routing).unwrap(),
            }],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_w = seal_and_bind(&mut alice, &welcomes);
    assert_eq!(join_raw(&mut bob, wire_w[0].clone()).unwrap(), old_gid);
    assert!(
        required_component_set(&alice, &old_gid).contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
    );
    assert!(
        !required_component_set(&alice, &old_gid).contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    );

    // Bob upgrades to Dual (v2+v3) and commits SelfUpdate so his G_old leaf now carries 0x8011,
    // while G_old remains {0x8009}-only.
    drop(bob);
    let mut bob = build_pq_client(b"pq-reinit-bob", bob_storage.clone(), ProofMode::Dual);
    bob.hydrate_all_stored_groups().unwrap();
    let SendResult::GroupEvolution { msg, pending, .. } = bob
        .send(SendIntent::SelfUpdate {
            group_id: old_gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected SelfUpdate GroupEvolution");
    };
    bob.confirm_published(pending).unwrap();
    deliver_commit(&mut alice, &old_gid, msg);

    // Seed a valid-signature 0x0020 0x8009-only ReInit offer for Bob's current leaf key on Alice.
    // Because G_old requires {0x8009}, the offer is syntactically valid for {0x8009}, YET
    // `RequireV3Only` MUST reject it against `ReInit.extensions` (`reinit_missing_valid_leaf_offer`).
    let bob_mls = load_mls_group(&bob_storage, &old_gid);
    let bob_old_leaf = bob_mls.own_leaf_node().unwrap();
    let bob_old_leaf_pk = bob_old_leaf.signature_key().as_slice().to_vec();
    let bob_old_signer = signer_for(&bob_storage, &bob.self_id(), DEFAULT_CIPHERSUITE);
    let bob_crypto = new_crypto();
    let bob_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&bob_crypto, bob_storage.mls_storage());
    let pq_signer =
        SignatureKeyPair::generate(&bob_crypto, PQ_SUITE.signature_algorithm()).unwrap();
    let leaf_proof = ReInitLeafProofV1 {
        old_leaf_index: bob_mls.own_leaf_index().u32(),
        predecessor_signature: bob_old_signer
            .sign(
                &reinit_leaf_proof_sign_content(&ReInitLeafProofContentV1 {
                    old_group_id: old_gid.as_slice().to_vec(),
                    old_leaf_index: bob_mls.own_leaf_index().u32(),
                    old_leaf_signature_key: bob_old_leaf_pk.clone(),
                    new_leaf_signature_key: pq_signer.public().to_vec(),
                })
                .unwrap(),
            )
            .unwrap()
            .as_slice()
            .to_vec(),
    };
    let mut v2_offer_dict = AppDataDictionary::new();
    let mut v2_offer_comps = comps.clone();
    v2_offer_comps.insert(APP_COMPONENTS_COMPONENT_ID);
    v2_offer_comps.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    v2_offer_dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&v2_offer_comps),
    );
    let v2_offer_proof = account_identity_proof_component(
        bob.self_id().as_slice(),
        pq_signer.public(),
        PQ_SUITE,
        PQ_SUITE.signature_algorithm(),
        now_secs,
        proof_signer(b"pq-reinit-bob").as_ref(),
    )
    .unwrap();
    v2_offer_dict.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, v2_offer_proof);
    v2_offer_dict.insert(
        GROUP_REINIT_COMPONENT_ID,
        encode_reinit_leaf_proof_v1(&leaf_proof).unwrap(),
    );
    let mut v2_offer_leaf_exts = Extensions::empty();
    v2_offer_leaf_exts
        .add_or_replace(Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(v2_offer_dict),
        ))
        .unwrap();
    let pq_cred = CredentialWithKey {
        credential: bob_old_leaf.credential().clone(),
        signature_key: pq_signer.public().into(),
    };
    let stale_v2_kp = MlsKeyPackage::builder()
        .leaf_node_capabilities(bob_old_leaf.capabilities().clone())
        .leaf_node_extensions(v2_offer_leaf_exts)
        .key_package_lifetime(openmls::prelude::Lifetime::init(
            now_secs.saturating_sub(10),
            now_secs + 1_000_000,
        ))
        .build(
            PQ_SUITE,
            &bob_provider,
            &pq_signer.signer(bob_provider.crypto()),
            pq_cred,
        )
        .unwrap()
        .key_package()
        .clone();
    let stale_v2_kp_bytes = MlsMessageOut::from(stale_v2_kp)
        .tls_serialize_detached()
        .unwrap();
    let stale_v2_offer_b64 = ReInitKeyPackageOfferV1 {
        target_ciphersuite: u16::from(PQ_SUITE),
        sender_leaf_index: bob_mls.own_leaf_index().u32(),
        sending_epoch: bob_mls.epoch().as_u64(),
        key_package: stale_v2_kp_bytes.clone(),
    }
    .encode_base64()
    .unwrap();
    let SendResult::ApplicationMessage {
        msg: stale_offer_msg,
        ..
    } = bob
        .send_reinit_key_package_offer(&old_gid, stale_v2_offer_b64)
        .unwrap()
    else {
        panic!("expected ApplicationMessage for stale v2 offer");
    };
    assert_eq!(
        alice.ingest(stale_offer_msg).unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(
        alice_storage
            .get_group(&old_gid)
            .unwrap()
            .reinit_offers
            .len(),
        1
    );

    // RequireV3Only rejects the 0x8009-only offer against ReInit.extensions with its exact proof error.
    let reject_err = alice
        .prepare_reinit_commit_with_account_proof_transition(
            &old_gid,
            PQ_SUITE,
            None,
            ReInitAccountProofTransition::RequireV3Only,
        )
        .unwrap_err();
    assert!(
        matches!(reject_err, EngineError::InvalidAccountIdentityProof(_)),
        "expected specific InvalidAccountIdentityProof when only V2 offer exists, got {reject_err:?}"
    );

    // Bob now mints a valid v3-equipped 0x0020 ReInit offer and broadcasts it via kind 462 -> 463.
    // Advance clock by 1s so the v3 offer deterministically outranks the earlier stale v2 offer in `offer_sort_key`.
    clock.0.store(now_secs + 1, Ordering::Relaxed);
    let req_event = MarmotAppEvent::new(
        hex::encode(alice.self_id().as_slice()),
        now_secs + 1,
        KIND_REINIT_KEY_PACKAGE_REQUEST,
        Vec::new(),
        ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "b".repeat(64))
            .unwrap()
            .encode()
            .unwrap(),
    );
    let plan = bob
        .handle_inbound_reinit_request(&old_gid, 0, &alice.self_id(), &req_event)
        .unwrap()
        .expect("v3 offer plan expected");
    let SendResult::ApplicationMessage { msg: offer_msg, .. } = bob
        .send_reinit_key_package_offer(&old_gid, plan.offer_content_base64)
        .unwrap()
    else {
        panic!("expected ApplicationMessage for v3 offer");
    };
    assert_eq!(alice.ingest(offer_msg).unwrap(), IngestOutcome::Processed);
    // Retains separate slots per carried AccountProofSet (V2-only + V3-carrying).
    assert_eq!(
        alice_storage
            .get_group(&old_gid)
            .unwrap()
            .reinit_offers
            .len(),
        2
    );

    // Even if Bob later sends an even newer V2-only offer sorting higher at `now_secs + 2`,
    // `record_valid_reinit_offer_in_group` replaces only the V2-only slot and preserves the V3 slot
    // so `RequireV3Only` still falls back to and succeeds with the V3 offer.
    clock.0.store(now_secs + 2, Ordering::Relaxed);
    let SendResult::ApplicationMessage {
        msg: newer_stale_v2_msg,
        ..
    } = bob
        .send_reinit_key_package_offer(
            &old_gid,
            ReInitKeyPackageOfferV1 {
                target_ciphersuite: u16::from(PQ_SUITE),
                sender_leaf_index: bob_mls.own_leaf_index().u32(),
                sending_epoch: bob_mls.epoch().as_u64(),
                key_package: stale_v2_kp_bytes,
            }
            .encode_base64()
            .unwrap(),
        )
        .unwrap()
    else {
        panic!("expected ApplicationMessage for newer V2-only offer");
    };
    assert_eq!(
        alice.ingest(newer_stale_v2_msg).unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(
        alice_storage
            .get_group(&old_gid)
            .unwrap()
            .reinit_offers
            .len(),
        2
    );

    // Stage and settle Phase-1 ReInit with RequireV3Only (using the replacement v3 offer).
    alice.drain_events();
    bob.drain_events();
    let SendResult::GroupEvolution {
        msg: reinit_commit_msg,
        pending: reinit_pending,
        ..
    } = alice
        .prepare_reinit_commit_with_account_proof_transition(
            &old_gid,
            PQ_SUITE,
            None,
            ReInitAccountProofTransition::RequireV3Only,
        )
        .unwrap()
    else {
        panic!("expected GroupEvolution for ReInit Commit");
    };
    alice.confirm_published(reinit_pending).unwrap();
    assert!(matches!(
        bob.ingest(reinit_commit_msg).unwrap(),
        IngestOutcome::Processed | IngestOutcome::Buffered { .. }
    ));
    let bob_conv = bob
        .converge_stored_openmls_messages_at(&old_gid, now_secs.saturating_mul(1_000) + 60_000)
        .unwrap();
    assert_eq!(bob_conv.convergence_status, ConvergenceStatus::Settled);
    assert_eq!(
        alice
            .converge_stored_openmls_messages_at(&old_gid, u64::MAX)
            .unwrap()
            .convergence_status,
        ConvergenceStatus::Settled
    );

    assert!(bob.drain_events().iter().any(|ev| matches!(
        ev,
        GroupEvent::GroupStateChanged {
            group_id,
            change: GroupStateChange::GroupReinitialized { .. },
            ..
        } if group_id == &old_gid
    )));

    // Phase 2: Alice builds G_new (0x0020, {0x8011}-only) and Bob joins via Welcome.
    let phase2 = alice.complete_reinit_phase2(&old_gid).unwrap();
    let new_gid = phase2.new_group_id.clone();
    assert_eq!(phase2.new_ciphersuite, PQ_SUITE);
    let new_reqs = required_component_set(&alice, &new_gid);
    assert!(new_reqs.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!new_reqs.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));

    let wire_reinit_welcomes = seal_and_bind(&mut alice, &phase2.welcomes);
    assert_eq!(
        join_raw(&mut bob, wire_reinit_welcomes[0].clone()).unwrap(),
        new_gid
    );
    assert_eq!(required_component_set(&bob, &new_gid), new_reqs);

    // Exchange an encrypted message on 0x0020 G_new.
    let app_payload = MarmotAppEvent::new(
        hex::encode(alice.self_id().as_slice()),
        now_secs,
        9,
        Vec::new(),
        "post-quantum-reinit-v3",
    )
    .encode()
    .unwrap();
    let SendResult::ApplicationMessage { msg: chat_msg, .. } = alice
        .send(SendIntent::AppMessage {
            group_id: new_gid.clone(),
            payload: app_payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    else {
        panic!("expected ApplicationMessage on G_new");
    };
    assert_eq!(bob.ingest(chat_msg).unwrap(), IngestOutcome::Processed);

    // Also verify `enable_account_identity_proof_v3` evicts retained 0x8009-only offers, and
    // `Preserve` preserves {0x8011}-only across a second ReInit if needed: start a dual pair
    // on {0x8009} -> add stale offer -> enable 0x8011 -> verify eviction, then create a {0x8011}
    // group -> `prepare_reinit_commit(..., Preserve)` -> verify G_new keeps {0x8011}.
    let (evict_gid, evict_created) = alice
        .create_group(CreateGroupRequest {
            name: "Evict Offer".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(
                    &NostrRoutingV1::new([0x42; 32], vec!["wss://relay.reinit".to_owned()])
                        .unwrap(),
                )
                .unwrap(),
            }],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated {
        welcomes: evict_welcomes,
    } = evict_created
    else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_evict = seal_and_bind(&mut alice, &evict_welcomes);
    join_raw(&mut bob, wire_evict[0].clone()).unwrap();
    // evict_gid starts directly on {0x8011} (since both Alice and Bob are Dual). Inject a
    // {0x8009}-only group? Instead test `Preserve` directly on `evict_gid`!
    let evict_req = MarmotAppEvent::new(
        hex::encode(alice.self_id().as_slice()),
        now_secs,
        KIND_REINIT_KEY_PACKAGE_REQUEST,
        Vec::new(),
        ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "c".repeat(64))
            .unwrap()
            .encode()
            .unwrap(),
    );
    let preserve_plan = bob
        .handle_inbound_reinit_request(&evict_gid, 0, &alice.self_id(), &evict_req)
        .unwrap()
        .unwrap();
    let SendResult::ApplicationMessage {
        msg: preserve_offer_msg,
        ..
    } = bob
        .send_reinit_key_package_offer(&evict_gid, preserve_plan.offer_content_base64)
        .unwrap()
    else {
        panic!("expected ApplicationMessage");
    };
    assert_eq!(
        alice.ingest(preserve_offer_msg).unwrap(),
        IngestOutcome::Processed
    );

    // Seed an unrelated 0x8009-only offer on `evict_gid` AND trigger `apply_commit_incarnations_and_evict_offers`
    // via adding an optional required component: since `G` wasn't requiring it before, wait - seed a
    // synthetic valid-key 0x8009-only offer while `evict_gid` was in `{0x8009}`? Even cleaner: verify
    // `Preserve` on `{0x8011}`-only `evict_gid` succeeds and keeps `{0x8011}`-only!
    let SendResult::GroupEvolution {
        msg: p_reinit_msg,
        pending: p_reinit_pending,
        ..
    } = alice
        .prepare_reinit_commit(&evict_gid, PQ_SUITE, None)
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    alice.confirm_published(p_reinit_pending).unwrap();
    assert!(matches!(
        bob.ingest(p_reinit_msg).unwrap(),
        IngestOutcome::Processed | IngestOutcome::Buffered { .. }
    ));
    let _ = bob
        .converge_stored_openmls_messages_at(&evict_gid, now_secs.saturating_mul(1_000) + 120_000)
        .unwrap();
    assert_eq!(
        alice
            .converge_stored_openmls_messages_at(&evict_gid, u64::MAX)
            .unwrap()
            .convergence_status,
        ConvergenceStatus::Settled
    );
    let p_phase2 = alice.complete_reinit_phase2(&evict_gid).unwrap();
    let preserved_reqs = required_component_set(&alice, &p_phase2.new_group_id);
    assert!(preserved_reqs.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!preserved_reqs.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));

    // Also test stale 0x8009-only offer eviction on `0x8011` activation:
    // Alice (Dual) + Carol (V2Only -> restarts Dual -> SelfUpdate -> Bob-less 2-party {0x8009}).
    let carol_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut carol = build_pq_client(b"pq-evict-carol", carol_storage.clone(), ProofMode::V2Only);
    let (ev_gid, ev_created) = alice
        .create_group(CreateGroupRequest {
            name: "EvictOnActivate".into(),
            description: String::new(),
            members: vec![carol.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated {
        welcomes: ev_welcomes,
    } = ev_created
    else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_ev = seal_and_bind(&mut alice, &ev_welcomes);
    join_raw(&mut carol, wire_ev[0].clone()).unwrap();
    drop(carol);
    let mut carol = build_pq_client(b"pq-evict-carol", carol_storage.clone(), ProofMode::Dual);
    carol.hydrate_all_stored_groups().unwrap();
    let SendResult::GroupEvolution {
        msg: c_upd_msg,
        pending: c_upd_pending,
        ..
    } = carol
        .send(SendIntent::SelfUpdate {
            group_id: ev_gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected SelfUpdate");
    };
    carol.confirm_published(c_upd_pending).unwrap();
    deliver_commit(&mut alice, &ev_gid, c_upd_msg);

    let carol_mls = load_mls_group(&carol_storage, &ev_gid);
    let carol_leaf = carol_mls.own_leaf_node().unwrap();
    let carol_pk = carol_leaf.signature_key().as_slice().to_vec();
    let carol_old_signer = signer_for(&carol_storage, &carol.self_id(), DEFAULT_CIPHERSUITE);
    let carol_crypto = new_crypto();
    let carol_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &carol_crypto,
        carol_storage.mls_storage(),
    );
    let carol_pq_signer =
        SignatureKeyPair::generate(&carol_crypto, PQ_SUITE.signature_algorithm()).unwrap();
    let carol_leaf_proof = ReInitLeafProofV1 {
        old_leaf_index: carol_mls.own_leaf_index().u32(),
        predecessor_signature: carol_old_signer
            .sign(
                &reinit_leaf_proof_sign_content(&ReInitLeafProofContentV1 {
                    old_group_id: ev_gid.as_slice().to_vec(),
                    old_leaf_index: carol_mls.own_leaf_index().u32(),
                    old_leaf_signature_key: carol_pk,
                    new_leaf_signature_key: carol_pq_signer.public().to_vec(),
                })
                .unwrap(),
            )
            .unwrap()
            .as_slice()
            .to_vec(),
    };
    let mut c_v2_dict = AppDataDictionary::new();
    let mut c_v2_comps = comps;
    c_v2_comps.insert(APP_COMPONENTS_COMPONENT_ID);
    c_v2_comps.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    c_v2_dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&c_v2_comps),
    );
    c_v2_dict.insert(
        ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        account_identity_proof_component(
            carol.self_id().as_slice(),
            carol_pq_signer.public(),
            PQ_SUITE,
            PQ_SUITE.signature_algorithm(),
            now_secs,
            proof_signer(b"pq-evict-carol").as_ref(),
        )
        .unwrap(),
    );
    c_v2_dict.insert(
        GROUP_REINIT_COMPONENT_ID,
        encode_reinit_leaf_proof_v1(&carol_leaf_proof).unwrap(),
    );
    let mut c_v2_exts = Extensions::empty();
    c_v2_exts
        .add_or_replace(Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(c_v2_dict),
        ))
        .unwrap();
    let carol_stale_kp = MlsKeyPackage::builder()
        .leaf_node_capabilities(carol_leaf.capabilities().clone())
        .leaf_node_extensions(c_v2_exts)
        .key_package_lifetime(openmls::prelude::Lifetime::init(
            now_secs.saturating_sub(10),
            now_secs + 1_000_000,
        ))
        .build(
            PQ_SUITE,
            &carol_provider,
            &carol_pq_signer.signer(carol_provider.crypto()),
            CredentialWithKey {
                credential: carol_leaf.credential().clone(),
                signature_key: carol_pq_signer.public().into(),
            },
        )
        .unwrap()
        .key_package()
        .clone();
    let carol_stale_b64 = ReInitKeyPackageOfferV1 {
        target_ciphersuite: u16::from(PQ_SUITE),
        sender_leaf_index: carol_mls.own_leaf_index().u32(),
        sending_epoch: carol_mls.epoch().as_u64(),
        key_package: MlsMessageOut::from(carol_stale_kp)
            .tls_serialize_detached()
            .unwrap(),
    }
    .encode_base64()
    .unwrap();
    let SendResult::ApplicationMessage {
        msg: c_offer_msg, ..
    } = carol
        .send_reinit_key_package_offer(&ev_gid, carol_stale_b64)
        .unwrap()
    else {
        panic!("expected ApplicationMessage");
    };
    assert_eq!(alice.ingest(c_offer_msg).unwrap(), IngestOutcome::Processed);
    assert_eq!(
        alice_storage
            .get_group(&ev_gid)
            .unwrap()
            .reinit_offers
            .len(),
        1
    );

    // Activating 0x8011 on `ev_gid` immediately evicts Carol's stale 0x8009-only ReInit offer!
    let SendResult::GroupEvolution {
        msg: act_msg,
        pending: act_pending,
        ..
    } = alice
        .enable_account_identity_proof_v3(&ev_gid, false)
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    alice.confirm_published(act_pending).unwrap();
    deliver_commit(&mut carol, &ev_gid, act_msg);
    assert!(
        alice_storage
            .get_group(&ev_gid)
            .unwrap()
            .reinit_offers
            .is_empty(),
        "activating 0x8011 must evict stale 0x8009-only ReInit offers"
    );
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[test]
fn pq_reinit_require_v3_and_keep_v2_transition_and_rejection() {
    const PQ_SUITE: Ciphersuite =
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    let now_secs = SystemWallClock.now().0;
    let clock = FixedClock::at(now_secs);

    let mut comps = default_group_components();
    comps.insert(NOSTR_ROUTING_COMPONENT_ID);
    comps.insert(GROUP_REINIT_COMPONENT_ID);

    let build_pq_client = |seed: &[u8],
                           storage: SqliteAccountStorage,
                           mode: ProofMode|
     -> Engine<SqliteAccountStorage> {
        let mut builder = EngineBuilder::new(storage)
            .identity(pad32(seed))
            .protocol_profile(ProtocolProfile::Current)
            .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
            .feature_registry(base_registry())
            .supported_app_components(comps.clone())
            .maintenance_sources(Arc::new(clock.clone()), Arc::new(OsEntropy))
            .peeler(Box::new(MockPeeler));
        match mode {
            ProofMode::V2Only => {
                builder = builder.account_identity_proof_signer(proof_signer(seed));
            }
            ProofMode::Dual => {
                builder = builder
                    .account_identity_proof_signer(proof_signer(seed))
                    .account_identity_proof_v3_signer(v3_proof_signer(seed));
            }
            ProofMode::V3Only => {
                builder = builder
                    .account_identity_proof_v3_signer(v3_proof_signer(seed))
                    .account_identity_proof_v3_only();
            }
        }
        builder.build().unwrap()
    };

    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_pq_client(b"pq-keepv2-alice", alice_storage.clone(), ProofMode::Dual);
    let mut bob = build_pq_client(b"pq-keepv2-bob", bob_storage, ProofMode::Dual);

    // 1. On an already `{0x8011}`-only group, `RequireV3AndKeepV2` MUST refuse to re-add `0x8009`.
    let (v3_gid, v3_created) = alice
        .create_group(CreateGroupRequest {
            name: "V3 Only Group".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(
                    &NostrRoutingV1::new([0x51; 32], vec!["wss://relay.reinit".to_owned()])
                        .unwrap(),
                )
                .unwrap(),
            }],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated {
        welcomes: v3_welcomes,
    } = v3_created
    else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_v3 = seal_and_bind(&mut alice, &v3_welcomes);
    join_raw(&mut bob, wire_v3[0].clone()).unwrap();
    let readd_err = alice
        .prepare_reinit_commit_with_account_proof_transition(
            &v3_gid,
            PQ_SUITE,
            None,
            ReInitAccountProofTransition::RequireV3AndKeepV2,
        )
        .unwrap_err();
    assert!(
        matches!(
            readd_err,
            EngineError::ReInitAuthorizationFailed("reinit_cannot_readd_account_identity_proof_v2")
        ),
        "RequireV3AndKeepV2 must refuse to re-add 0x8009 on a {{0x8011}}-only group, got {readd_err:?}"
    );

    // 2. On a `{0x8009}` group where Carol upgrades to Dual before ReInit,
    // `RequireV3AndKeepV2` succeeds and `G_new` requires both `0x8009` and `0x8011`.
    let mut carol = build_pq_client(b"pq-keepv2-carol", carol_storage.clone(), ProofMode::V2Only);
    let (v2_gid, v2_created) = alice
        .create_group(CreateGroupRequest {
            name: "V2 Upgrade Dual ReInit".into(),
            description: String::new(),
            members: vec![carol.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(
                    &NostrRoutingV1::new([0x52; 32], vec!["wss://relay.reinit".to_owned()])
                        .unwrap(),
                )
                .unwrap(),
            }],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated {
        welcomes: v2_welcomes,
    } = v2_created
    else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_v2 = seal_and_bind(&mut alice, &v2_welcomes);
    join_raw(&mut carol, wire_v2[0].clone()).unwrap();
    assert!(required_component_set(&alice, &v2_gid).contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(
        !required_component_set(&alice, &v2_gid).contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
    );

    drop(carol);
    let mut carol = build_pq_client(b"pq-keepv2-carol", carol_storage, ProofMode::Dual);
    carol.hydrate_all_stored_groups().unwrap();
    let SendResult::GroupEvolution {
        msg: carol_upd_msg,
        pending: carol_upd_pending,
        ..
    } = carol
        .send(SendIntent::SelfUpdate {
            group_id: v2_gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected SelfUpdate GroupEvolution");
    };
    carol.confirm_published(carol_upd_pending).unwrap();
    deliver_commit(&mut alice, &v2_gid, carol_upd_msg);

    let req_event = MarmotAppEvent::new(
        hex::encode(alice.self_id().as_slice()),
        now_secs,
        KIND_REINIT_KEY_PACKAGE_REQUEST,
        Vec::new(),
        ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "d".repeat(64))
            .unwrap()
            .encode()
            .unwrap(),
    );
    let plan = carol
        .handle_inbound_reinit_request(&v2_gid, 0, &alice.self_id(), &req_event)
        .unwrap()
        .expect("carol ReInit offer plan expected");
    let SendResult::ApplicationMessage { msg: offer_msg, .. } = carol
        .send_reinit_key_package_offer(&v2_gid, plan.offer_content_base64)
        .unwrap()
    else {
        panic!("expected ApplicationMessage for offer");
    };
    assert_eq!(alice.ingest(offer_msg).unwrap(), IngestOutcome::Processed);

    let SendResult::GroupEvolution {
        msg: reinit_msg,
        pending: reinit_pending,
        ..
    } = alice
        .prepare_reinit_commit_with_account_proof_transition(
            &v2_gid,
            PQ_SUITE,
            None,
            ReInitAccountProofTransition::RequireV3AndKeepV2,
        )
        .unwrap()
    else {
        panic!("expected GroupEvolution for RequireV3AndKeepV2 ReInit");
    };
    alice.confirm_published(reinit_pending).unwrap();
    assert!(matches!(
        carol.ingest(reinit_msg).unwrap(),
        IngestOutcome::Processed | IngestOutcome::Buffered { .. }
    ));
    assert_eq!(
        carol
            .converge_stored_openmls_messages_at(&v2_gid, now_secs.saturating_mul(1_000) + 60_000)
            .unwrap()
            .convergence_status,
        ConvergenceStatus::Settled
    );
    assert_eq!(
        alice
            .converge_stored_openmls_messages_at(&v2_gid, u64::MAX)
            .unwrap()
            .convergence_status,
        ConvergenceStatus::Settled
    );

    let phase2 = alice.complete_reinit_phase2(&v2_gid).unwrap();
    assert_eq!(phase2.new_ciphersuite, PQ_SUITE);
    let wire_new_welcomes = seal_and_bind(&mut alice, &phase2.welcomes);
    assert_eq!(
        join_raw(&mut carol, wire_new_welcomes[0].clone()).unwrap(),
        phase2.new_group_id
    );

    let alice_new_reqs = required_component_set(&alice, &phase2.new_group_id);
    let carol_new_reqs = required_component_set(&carol, &phase2.new_group_id);
    assert!(alice_new_reqs.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(alice_new_reqs.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert_eq!(carol_new_reqs, alice_new_reqs);
}

#[test]
fn key_package_metadata_exposes_pq_pubkey_and_push_v2_advertisement() {
    let seed = b"kp-meta-v3";
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);

    let storage_no_push = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine_no_push = build_engine(
        seed,
        storage_no_push,
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    assert!(!engine_no_push.advertises_push_v2());
    assert_eq!(
        engine_no_push.own_account_proof_set(DEFAULT_CIPHERSUITE),
        (true, true)
    );
    let expected_pq = engine_no_push
        .own_account_pq_pubkey(DEFAULT_CIPHERSUITE)
        .expect("dual engine exposes pq_pubkey");
    let kp_no_push = engine_no_push.fresh_key_package().unwrap();
    let meta_no_push = cgka_engine::key_package_metadata(&kp_no_push).unwrap();
    assert_eq!(
        meta_no_push.pq_pubkey.as_deref(),
        Some(expected_pq.as_slice())
    );
    assert!(!meta_no_push.push_v2_advertised);

    let mut push_registry = base_registry();
    push_registry.register(
        Feature("push-notifications-v2"),
        CapabilityRequirement {
            requires: cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "marmot-push-v2 leaf capability",
        },
    );
    let storage_push = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine_push = build_engine(
        seed,
        storage_push,
        ProofMode::Dual,
        default_group_components(),
        push_registry,
        clock,
    );
    assert!(engine_push.advertises_push_v2());
    let kp_push = engine_push.fresh_key_package().unwrap();
    let meta_push = cgka_engine::key_package_metadata(&kp_push).unwrap();
    assert!(meta_push.push_v2_advertised);
    assert_eq!(meta_push.pq_pubkey.as_deref(), Some(expected_pq.as_slice()));
}

/// Alice (v3-capable, sole admin unless `bob_admin`) founds a `{0x8009}` group
/// with Bob, who joins without a v3 signer, upgrades to one and refreshes his
/// leaf, and with `extra` v3-capable members. Every engine runs this build;
/// the group only requires `0x8009`, as every mixed group with a 0.23.0 member
/// does.
fn v2_group_of_v3_capable_members(
    tag: &str,
    clock: &FixedClock,
    extra: usize,
    bob_admin: bool,
) -> (
    Vec<(Engine<SqliteAccountStorage>, SqliteAccountStorage)>,
    GroupId,
) {
    let seed = |name: &str| format!("{tag}-{name}").into_bytes();
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_engine(
        &seed("alice"),
        alice_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let mut bob = build_engine(
        &seed("bob"),
        bob_storage.clone(),
        ProofMode::V2Only,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let mut members = vec![bob.fresh_key_package().unwrap()];
    let mut others = Vec::new();
    for index in 0..extra {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut engine = build_engine(
            &seed(&format!("extra{index}")),
            storage.clone(),
            ProofMode::Dual,
            default_group_components(),
            base_registry(),
            clock.clone(),
        );
        members.push(engine.fresh_key_package().unwrap());
        others.push((engine, storage));
    }
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: tag.into(),
            description: String::new(),
            members,
            required_features: vec![],
            app_components: vec![],
            initial_admins: if bob_admin {
                vec![bob.self_id()]
            } else {
                vec![]
            },
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let wires = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, wires[0].clone()).unwrap();
    for ((engine, _), wire) in others.iter_mut().zip(&wires[1..]) {
        join_raw(engine, wire.clone()).unwrap();
    }
    assert_eq!(
        required_component_set(&alice, &gid)
            .intersection(&BTreeSet::from([
                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ]))
            .copied()
            .collect::<Vec<_>>(),
        vec![ACCOUNT_IDENTITY_PROOF_COMPONENT_ID]
    );

    drop(bob);
    let mut bob = build_engine(
        &seed("bob"),
        bob_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    bob.hydrate_all_stored_groups().unwrap();
    let SendResult::GroupEvolution { msg, pending, .. } = bob
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    bob.confirm_published(pending).unwrap();
    deliver_commit(&mut alice, &gid, msg.clone());
    for (engine, _) in &mut others {
        deliver_commit(engine, &gid, msg.clone());
    }
    let mut all = vec![(alice, alice_storage), (bob, bob_storage)];
    all.extend(others);
    (all, gid)
}

/// `member`'s inline Commit of `proposals` (and `adds`), built straight on its
/// OpenMLS state so no send-side refusal applies; `leaf_extensions` forces an
/// UpdatePath carrying them. `merge` advances that raw state; otherwise the
/// Commit is discarded after staging.
fn raw_commit(
    storage: &SqliteAccountStorage,
    member: &MemberId,
    gid: &GroupId,
    adds: Vec<MlsKeyPackage>,
    proposals: Vec<AppDataUpdateProposal>,
    leaf_extensions: Option<Extensions<LeafNode>>,
    merge: bool,
) -> TransportMessage {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mut mls = load_mls_group(storage, gid);
    let signer = signer_for(storage, member, mls.ciphersuite());
    let mut builder = mls
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(leaf_extensions.is_some())
        .propose_adds(adds);
    if let Some(extensions) = leaf_extensions {
        builder = builder.leaf_node_parameters(
            LeafNodeParameters::builder()
                .with_extensions(extensions)
                .build(),
        );
    }
    for proposal in &proposals {
        builder = builder.add_proposal(Proposal::AppDataUpdate(Box::new(proposal.clone())));
    }
    let mut builder = builder.load_psks(provider.storage()).unwrap();
    if !proposals.is_empty() {
        let mut updater = builder.app_data_dictionary_updater();
        for proposal in &proposals {
            match proposal.operation() {
                AppDataUpdateOperation::Update(data) => updater.set(ComponentData::from_parts(
                    proposal.component_id(),
                    data.clone(),
                )),
                AppDataUpdateOperation::Remove => updater.remove(&proposal.component_id()),
            }
        }
        builder.with_app_data_dictionary_updates(updater.changes());
    }
    let bundle = builder
        .build(provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap();
    let (msg, _, _) = bundle.into_messages();
    if merge {
        mls.merge_pending_commit(&provider).unwrap();
    } else {
        mls.clear_pending_commit(provider.storage()).unwrap();
    }
    wrap_raw_mls(gid, msg.tls_serialize_detached().unwrap())
}

/// `extensions` with the leaf dictionary's `0x8011` entry replaced by
/// `entry` (removed when `None`), leaving the advertisement unchanged.
fn with_v3_entry(
    extensions: &Extensions<LeafNode>,
    entry: Option<Vec<u8>>,
) -> Extensions<LeafNode> {
    let mut dict = extensions
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .clone();
    match entry {
        Some(bytes) => {
            dict.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, bytes);
        }
        None => {
            dict.remove(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        }
    }
    let mut out = extensions.clone();
    out.add_or_replace(Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dict),
    ))
    .unwrap();
    out
}

/// Optional `0x8011` data is opaque to shared validity in a group that does
/// not require it (`app-components/README.md`, "Unknown Data"): an invalid,
/// uncoupled or KeyPackage-level entry on an Add, UpdatePath or Update never
/// vetoes a transition 0.23.0 accepts, nor does a GroupInfo entry veto a
/// join; reopening the state does not quarantine the group, and the invalid
/// key is never offered for pinning. Regression:
/// master dropped such Commits as `InvalidAgainstCandidateState` and
/// quarantined the group on the next open.
#[test]
fn unrequired_v3_data_never_vetoes_a_v2_group_transition() {
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let (mut members, gid) = v2_group_of_v3_capable_members("gate-adm", &clock, 0, false);
    let (mut bob, bob_storage) = members.pop().unwrap();
    let (mut alice, alice_storage) = members.pop().unwrap();
    let alice_id = alice.self_id();

    // Charlie's KeyPackage: valid 0x8009, a 0x8011 entry whose ML-DSA-44
    // signature no longer verifies, and both proofs in the KeyPackage-level
    // dictionary.
    let charlie_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut charlie = build_engine(
        b"gate-adm-charlie",
        charlie_storage.clone(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let template = charlie.fresh_key_package().unwrap();
    let leaf_exts = parse_wire_kp(&template).leaf_node().extensions().clone();
    let leaf_dict = leaf_exts.app_data_dictionary().unwrap().dictionary();
    let mut bad_v3 = leaf_dict
        .get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        .unwrap()
        .to_vec();
    *bad_v3.last_mut().unwrap() ^= 0x01;
    let mut kp_level = AppDataDictionary::new();
    kp_level.insert(
        ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        leaf_dict
            .get(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
            .unwrap()
            .to_vec(),
    );
    kp_level.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, bad_v3.clone());
    let mut kp_exts = Extensions::empty();
    kp_exts
        .add_or_replace(Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(kp_level),
        ))
        .unwrap();
    let hostile_kp = rebuild_kp_with_extensions(
        &charlie_storage,
        &charlie.self_id(),
        &template,
        with_v3_entry(&leaf_exts, Some(bad_v3.clone())),
        Some(kp_exts),
    );

    // An honest inviter still refuses it.
    assert!(matches!(
        alice.send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![hostile_kp.clone()],
            initial_admins: vec![],
        }),
        Err(EngineError::InvalidAccountIdentityProof(_))
    ));

    // D1: an Add of it applies.
    let add = raw_commit(
        &alice_storage,
        &alice_id,
        &gid,
        vec![parse_wire_kp(&hostile_kp)],
        vec![],
        None,
        true,
    );
    deliver_commit(&mut bob, &gid, add);

    // D1b: so does an UpdatePath that advertises 0x8011 without its entry.
    let alice_leaf_exts = load_mls_group(&alice_storage, &gid)
        .own_leaf_node()
        .unwrap()
        .extensions()
        .clone();
    let uncoupled_path = raw_commit(
        &alice_storage,
        &alice_id,
        &gid,
        vec![],
        vec![],
        Some(with_v3_entry(&alice_leaf_exts, None)),
        true,
    );
    deliver_commit(&mut bob, &gid, uncoupled_path);

    // D4: Dave joins through a Welcome whose GroupInfo carries 0x8011 and
    // 0x8014 entries, into the tree holding both leaves above.
    let mut dave = build_engine(
        b"gate-adm-dave",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    let mut group_info_dict = AppDataDictionary::new();
    group_info_dict.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, vec![0x00]);
    group_info_dict.insert(cgka_traits::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, vec![0x00]);
    let (add_dave, welcome) = {
        let crypto = new_crypto();
        let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            alice_storage.mls_storage(),
        );
        let mut mls = load_mls_group(&alice_storage, &gid);
        let signer = signer_for(&alice_storage, &alice_id, mls.ciphersuite());
        let bundle = mls
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds(std::iter::once(parse_wire_kp(
                &dave.fresh_key_package().unwrap(),
            )))
            .load_psks(provider.storage())
            .unwrap()
            .create_group_info_with_extensions(vec![Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(group_info_dict),
            )])
            .unwrap()
            .build(provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        mls.merge_pending_commit(&provider).unwrap();
        let commit = bundle.commit().tls_serialize_detached().unwrap();
        let welcome = bundle
            .into_welcome_msg()
            .expect("Welcome expected")
            .tls_serialize_detached()
            .unwrap();
        (wrap_raw_mls(&gid, commit), welcome)
    };
    deliver_commit(&mut bob, &gid, add_dave);
    let welcome = TransportMessage {
        id: sha256_id(&welcome),
        payload: welcome,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("crafted-welcome".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: dave.self_id(),
        },
    };
    assert_eq!(join_raw(&mut dave, welcome).unwrap(), gid);

    // Activation still verifies every leaf: Charlie's blocks it locally, and a
    // Commit that activates anyway is dropped.
    assert_eq!(
        bob.app_component_support_blockers(&gid, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
            .unwrap(),
        vec![alice_id.clone(), charlie.self_id()]
    );
    let mut with_v3 = required_component_set(&bob, &gid);
    with_v3.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    let activation = raw_commit(
        &alice_storage,
        &alice_id,
        &gid,
        vec![],
        vec![AppDataUpdateProposal::update(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&with_v3),
        )],
        None,
        false,
    );
    expect_commit_dropped(&mut bob, &gid, activation);

    // The invalid key is never offered for pinning.
    let charlie_leaf = bob
        .group_member_pq_keys(&gid, None)
        .unwrap()
        .into_iter()
        .find(|leaf| leaf.member_id == charlie.self_id())
        .unwrap();
    assert_eq!(charlie_leaf.pq_pubkey, None);
    assert!(!charlie_leaf.carries_v3);
    assert!(charlie_leaf.carries_v2);

    // A standalone Update carrying the invalid entry is admitted too.
    let crypto = new_crypto();
    let alice_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mut alice_mls = load_mls_group(&alice_storage, &gid);
    let alice_signer = signer_for(&alice_storage, &alice_id, alice_mls.ciphersuite());
    let (update, _) = alice_mls
        .propose_self_update(
            &alice_provider,
            &alice_signer,
            LeafNodeParameters::builder()
                .with_extensions(with_v3_entry(&alice_leaf_exts, Some(bad_v3)))
                .build(),
        )
        .unwrap();
    alice_mls
        .clear_pending_proposals(alice_provider.storage())
        .unwrap();
    assert!(!matches!(
        bob.ingest(wrap_raw_mls(&gid, update.tls_serialize_detached().unwrap()))
            .unwrap(),
        IngestOutcome::Rejected { .. }
    ));

    // D2: reopening the state re-validates every leaf without quarantine.
    drop(bob);
    let mut bob = build_engine(
        b"gate-adm-bob",
        bob_storage,
        ProofMode::Dual,
        default_group_components(),
        base_registry(),
        clock.clone(),
    );
    bob.hydrate_all_stored_groups().unwrap();
    assert!(bob.quarantined_groups().is_empty());
    bob.check_group_live(&gid).unwrap();
    drop(alice);
}

/// GroupContext data under `0x8011` is opaque until the group requires it,
/// and `0x8014` data always is: an admin's AppDataUpdate replaces or removes
/// exactly those bytes. Activation must drop a stray `0x8011` entry in the
/// same Commit, which this engine does on its own; a Commit that keeps it is
/// dropped. Regression: master rejected the AppDataUpdates 0.23.0 accepts.
#[test]
fn opaque_v3_group_context_entry_and_activation_strip() {
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let (mut members, gid) = v2_group_of_v3_capable_members("gate-gc", &clock, 1, true);
    let (mut carol, _) = members.pop().unwrap();
    let (mut bob, _) = members.pop().unwrap();
    let (alice, alice_storage) = members.pop().unwrap();
    let alice_id = alice.self_id();
    drop(alice);

    let stray = vec![0x00, 0xff, 0x80];
    let set = raw_commit(
        &alice_storage,
        &alice_id,
        &gid,
        vec![],
        vec![
            AppDataUpdateProposal::update(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, stray.clone()),
            AppDataUpdateProposal::update(
                cgka_traits::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
                vec![0x00],
            ),
        ],
        None,
        true,
    );
    let remove_wrap_key = raw_commit(
        &alice_storage,
        &alice_id,
        &gid,
        vec![],
        vec![AppDataUpdateProposal::remove(
            cgka_traits::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
        )],
        None,
        true,
    );
    for engine in [&mut bob, &mut carol] {
        deliver_commit(engine, &gid, set.clone());
        assert_eq!(
            engine
                .app_component(&gid, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                .unwrap(),
            Some(stray.clone())
        );
        assert_eq!(
            engine
                .app_component(&gid, cgka_traits::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
                .unwrap(),
            Some(vec![0x00])
        );
        deliver_commit(engine, &gid, remove_wrap_key.clone());
        assert_eq!(
            engine
                .app_component(&gid, cgka_traits::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
                .unwrap(),
            None
        );
    }

    // Activation that keeps the stray entry is invalid.
    let mut with_v3 = required_component_set(&bob, &gid);
    with_v3.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    let keeps_stray = raw_commit(
        &alice_storage,
        &alice_id,
        &gid,
        vec![],
        vec![AppDataUpdateProposal::update(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&with_v3),
        )],
        None,
        false,
    );
    expect_commit_dropped(&mut bob, &gid, keeps_stray.clone());
    expect_commit_dropped(&mut carol, &gid, keeps_stray);

    // This engine's own activation strips it in the same Commit.
    let SendResult::GroupEvolution { msg, pending, .. } =
        bob.enable_account_identity_proof_v3(&gid, false).unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    bob.confirm_published(pending).unwrap();
    deliver_commit(&mut carol, &gid, msg);
    for engine in [&bob, &carol] {
        assert!(
            required_component_set(engine, &gid).contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        );
        assert_eq!(
            engine
                .app_component(&gid, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                .unwrap(),
            None
        );
    }
}

/// `extensions` without the leaf's `0x8009` advertisement and proof entry.
fn without_v2(extensions: &Extensions<LeafNode>) -> Extensions<LeafNode> {
    let mut dict = extensions
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .clone();
    dict.remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    let mut advertised =
        decode_components_list(dict.get(&APP_COMPONENTS_COMPONENT_ID).unwrap()).unwrap();
    advertised.remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&advertised),
    );
    let mut out = extensions.clone();
    out.add_or_replace(Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dict),
    ))
    .unwrap();
    out
}

/// Every current-profile KeyPackage advertises and carries a valid `0x8009`
/// proof, even when the group requires only `0x8011`; Update and UpdatePath
/// leaves may omit it (`account-identity-proof-v2.md`, "Negotiation and
/// presence" and "Placement cases"). Regression: master accepted an Add of a
/// v3-only KeyPackage into a `{0x8011}` group, locally and from a peer's
/// Commit (mdk#4291).
#[test]
fn v3_only_group_rejects_a_key_package_without_v2() {
    let clock = FixedClock::at(TEST_EPOCH_REUSE_BASE);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let carol_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = |seed: &[u8], storage: &SqliteAccountStorage| {
        build_engine(
            seed,
            storage.clone(),
            ProofMode::Dual,
            default_group_components(),
            base_registry(),
            clock.clone(),
        )
    };
    let mut alice = engine(b"kp-v2-alice", &alice_storage);
    let mut bob = engine(b"kp-v2-bob", &bob_storage);
    let mut carol = engine(b"kp-v2-carol", &carol_storage);
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "v3-only".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    join_raw(&mut bob, seal_and_bind(&mut alice, &welcomes)[0].clone()).unwrap();
    let required = required_component_set(&alice, &gid);
    assert!(required.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!required.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));

    let carol_kp = carol.fresh_key_package().unwrap();
    let carol_leaf_exts = parse_wire_kp(&carol_kp).leaf_node().extensions().clone();
    let carol_id = carol.self_id();
    let v3_only_kp = rebuild_kp_with_extensions(
        &carol_storage,
        &carol_id,
        &carol_kp,
        without_v2(&carol_leaf_exts),
        None,
    );
    let dual_kp =
        rebuild_kp_with_extensions(&carol_storage, &carol_id, &carol_kp, carol_leaf_exts, None);

    // Negative control: neither selection nor a peer's Commit admits it.
    let metadata_err = cgka_engine::key_package::key_package_metadata(&v3_only_kp).unwrap_err();
    assert!(
        matches!(metadata_err, EngineError::InvalidAccountIdentityProof(_)),
        "got {metadata_err:?}"
    );
    let invite_err = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![v3_only_kp.clone()],
            initial_admins: vec![],
        })
        .unwrap_err();
    assert!(
        matches!(invite_err, EngineError::InvalidAccountIdentityProof(_)),
        "got {invite_err:?}"
    );
    let bob_id = bob.self_id();
    let add_v3_only = raw_commit(
        &bob_storage,
        &bob_id,
        &gid,
        vec![parse_wire_kp(&v3_only_kp)],
        vec![],
        None,
        false,
    );
    expect_commit_dropped(&mut alice, &gid, add_v3_only);

    // An UpdatePath leaf may omit both.
    let bob_leaf_exts = load_mls_group(&bob_storage, &gid)
        .own_leaf_node()
        .unwrap()
        .extensions()
        .clone();
    let update_path = raw_commit(
        &bob_storage,
        &bob_id,
        &gid,
        vec![],
        vec![],
        Some(without_v2(&bob_leaf_exts)),
        true,
    );
    deliver_commit(&mut alice, &gid, update_path);

    // Positive control: the same package with its v2 proof is admitted.
    cgka_engine::key_package::key_package_metadata(&dual_kp).unwrap();
    let add_dual = raw_commit(
        &bob_storage,
        &bob_id,
        &gid,
        vec![parse_wire_kp(&dual_kp)],
        vec![],
        None,
        true,
    );
    deliver_commit(&mut alice, &gid, add_dual);
}

/// A creator's initial leaf has source `key_package` without any KeyPackage
/// being issued, so a v3-only one is valid in a `{0x8011}` group: ReInit
/// builds `G_new` without an UpdatePath, and the joiner accepts that tree at
/// join and when reopening re-validates it (`account-identity-proof-v2.md`,
/// "Placement cases"). Regression: a v2 check keyed on the leaf source would
/// reject it (mdk#4291).
#[cfg(feature = "pq-ciphersuites-experimental")]
#[test]
fn v3_only_reinit_creator_leaf_survives_welcome_and_reopen() {
    const PQ_SUITE: Ciphersuite =
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    let now_secs = SystemWallClock.now().0;
    let clock = FixedClock::at(now_secs);
    let mut comps = default_group_components();
    comps.insert(NOSTR_ROUTING_COMPONENT_ID);
    comps.insert(GROUP_REINIT_COMPONENT_ID);
    let build = |seed: &[u8], storage: &SqliteAccountStorage, v3_only: bool| {
        let mut builder = EngineBuilder::new(storage.clone())
            .identity(pad32(seed))
            .protocol_profile(ProtocolProfile::Current)
            .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
            .feature_registry(base_registry())
            .supported_app_components(comps.clone())
            .maintenance_sources(Arc::new(clock.clone()), Arc::new(OsEntropy))
            .peeler(Box::new(MockPeeler))
            .account_identity_proof_v3_signer(v3_proof_signer(seed));
        builder = if v3_only {
            builder.account_identity_proof_v3_only()
        } else {
            builder.account_identity_proof_signer(proof_signer(seed))
        };
        builder.build().unwrap()
    };
    let dave_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut dave = build(b"v3-creator-dave", &dave_storage, true);
    let mut bob = build(b"v3-creator-bob", &bob_storage, false);

    let (old_gid, created) = dave
        .create_group(CreateGroupRequest {
            name: "v3-only creator".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: encode_nostr_routing_v1(
                    &NostrRoutingV1::new([0x61; 32], vec!["wss://relay.reinit".to_owned()])
                        .unwrap(),
                )
                .unwrap(),
            }],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    join_raw(&mut bob, seal_and_bind(&mut dave, &welcomes)[0].clone()).unwrap();

    let request = MarmotAppEvent::new(
        hex::encode(dave.self_id().as_slice()),
        now_secs,
        KIND_REINIT_KEY_PACKAGE_REQUEST,
        Vec::new(),
        ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "d".repeat(64))
            .unwrap()
            .encode()
            .unwrap(),
    );
    let plan = bob
        .handle_inbound_reinit_request(&old_gid, 0, &dave.self_id(), &request)
        .unwrap()
        .expect("offer plan");
    let SendResult::ApplicationMessage { msg: offer, .. } = bob
        .send_reinit_key_package_offer(&old_gid, plan.offer_content_base64)
        .unwrap()
    else {
        panic!("expected ApplicationMessage");
    };
    assert_eq!(dave.ingest(offer).unwrap(), IngestOutcome::Processed);
    let SendResult::GroupEvolution { msg, pending, .. } = dave
        .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    dave.confirm_published(pending).unwrap();
    assert!(matches!(
        bob.ingest(msg).unwrap(),
        IngestOutcome::Processed | IngestOutcome::Buffered { .. }
    ));
    bob.converge_stored_openmls_messages_at(&old_gid, now_secs.saturating_mul(1_000) + 60_000)
        .unwrap();
    dave.converge_stored_openmls_messages_at(&old_gid, u64::MAX)
        .unwrap();
    let phase2 = dave.complete_reinit_phase2(&old_gid).unwrap();
    let new_gid = phase2.new_group_id.clone();
    let required = required_component_set(&dave, &new_gid);
    assert!(required.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!required.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));

    let creator_leaf = load_mls_group(&dave_storage, &new_gid)
        .own_leaf_node()
        .unwrap()
        .clone();
    assert!(matches!(
        creator_leaf.leaf_node_source(),
        LeafNodeSource::KeyPackage(_)
    ));
    let creator_dict = creator_leaf
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .clone();
    assert!(!creator_dict.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(creator_dict.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));

    let wire = seal_and_bind(&mut dave, &phase2.welcomes);
    assert_eq!(join_raw(&mut bob, wire[0].clone()).unwrap(), new_gid);

    // Reopen with a stale tree marker so the whole tree is validated again.
    drop(bob);
    bob_storage
        .put_validated_tree_marker(&new_gid, &[0xde, 0xad])
        .unwrap();
    let mut bob = build(b"v3-creator-bob", &bob_storage, false);
    bob.hydrate_all_stored_groups().unwrap();
    assert_ne!(
        bob_storage
            .validated_tree_marker(&new_gid)
            .unwrap()
            .as_deref(),
        Some(&[0xde, 0xad][..]),
        "reopen must re-validate and accept the v3-only creator leaf"
    );
}

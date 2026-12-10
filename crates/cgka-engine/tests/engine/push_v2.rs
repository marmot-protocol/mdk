//! Tier-2 engine integration tests for PR 3.3a:
//! - `0x8013` (`marmot.member.leaf-instance.v1`) KeyPackage omission & active-leaf lifecycle
//! - `0xf2e3` (`marmot.feature.push_notifications.v2`) capability marker & non-requireability
//! - `PushSignedRecordV2` MLS leaf `SignWithLabel` / `VerifyWithLabel` against canonical ratchet trees
//! - Same-account removal + re-add at same `leaf_index` isolation & `ReInit` isolation
//! - Current/Legacy `GroupContext` `0x8013` prohibition vs non-fork advisory tolerance

#![expect(
    clippy::disallowed_methods,
    reason = "integration tests inspect persisted OpenMLS MlsGroup state directly"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cgka_engine::canonicalization::ConvergenceStatus;
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::key_package::key_package_metadata;
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_engine::{
    DEFAULT_CIPHERSUITE, Engine, EngineBuilder, PushRecordV2VerificationInput,
    leaf_advertises_push_v2, leaf_instance_id_of_leaf,
};
use cgka_traits::app_components::{
    APP_COMPONENTS_COMPONENT_ID, AppComponentData, AppComponentId, LEAF_INSTANCE_COMPONENT_ID,
    NOSTR_ROUTING_COMPONENT_ID, decode_components_list, default_group_components,
    encode_components_list,
};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{
    CgkaEngine as _, CreateGroupRequest, KeyPackage, SendIntent, SendResult,
};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, PeeledContent, PeeledMessage, ProposalRejectionCategory};
use cgka_traits::maintenance::{OsEntropy, WallClock};
use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
use cgka_traits::push_notifications::{
    PUSH_ENCRYPTED_TOKEN_V2_LEN, PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE,
    PUSH_NOTIFICATIONS_V2_FEATURE, PUSH_PLATFORM_APNS_BYTE, PUSH_PLATFORM_FCM_BYTE,
    PushSignedRecordV2Payload,
};
use cgka_traits::storage::StorageProvider as _;
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{EpochId, GroupId, MessageId};
use openmls::extensions::{
    AppDataDictionaryExtension, Extension, ExtensionType, RequiredCapabilitiesExtension,
};
use openmls::group::MlsGroup;
use openmls::prelude::{
    KeyPackage as MlsKeyPackage, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::support;
use crate::support::raw_inbox::{join_raw, raw_welcome_message, seal_and_bind};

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
            source: TransportSource("push-v2-mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
            },
        })
    }
}

fn push_v2_registry() -> FeatureRegistry {
    let mut r = FeatureRegistry::new();
    r.register(
        Feature("marmot.feature.self_remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03 SelfRemove",
        },
    );
    r.register(
        PUSH_NOTIFICATIONS_V2_FEATURE,
        CapabilityRequirement {
            requires: cgka_traits::push_notifications::PUSH_NOTIFICATIONS_V2_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "marmot-push-v2",
        },
    );
    r
}

fn components_with_push_v2() -> Vec<AppComponentId> {
    let mut ids: Vec<AppComponentId> = default_group_components().into_iter().collect();
    ids.push(NOSTR_ROUTING_COMPONENT_ID);
    ids.push(LEAF_INSTANCE_COMPONENT_ID);
    ids
}

fn components_without_push_v2() -> Vec<AppComponentId> {
    let mut ids: Vec<AppComponentId> = default_group_components().into_iter().collect();
    ids.push(NOSTR_ROUTING_COMPONENT_ID);
    ids
}

fn open_client_on(
    storage: SqliteAccountStorage,
    seed: &[u8],
    registry: FeatureRegistry,
    supported_components: Vec<AppComponentId>,
    legacy: bool,
) -> Engine<SqliteAccountStorage> {
    let mut builder = EngineBuilder::new(storage)
        .identity(pad32(seed))
        .account_identity_proof_signer(support::proof_signer(seed))
        .feature_registry(registry)
        .supported_app_components(supported_components)
        .maintenance_sources(Arc::new(FixedClock::at(1_700_000_000)), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler));
    if legacy {
        builder = builder.legacy_compatibility_profile();
    } else {
        builder = builder.protocol_profile(ProtocolProfile::Current);
    }
    let mut engine = builder.build().unwrap();
    engine.hydrate_all_stored_groups().unwrap();
    engine
}

fn open_push_v2_client(seed: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = open_client_on(
        storage.clone(),
        seed,
        push_v2_registry(),
        components_with_push_v2(),
        false,
    );
    (engine, storage)
}

fn decode_mls_kp(bytes: &[u8]) -> MlsKeyPackage {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).unwrap();
    let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
        panic!("expected MLS KeyPackage");
    };
    kp_in
        .validate(&new_crypto(), ProtocolVersion::Mls10)
        .unwrap()
}

fn load_mls_group(storage: &SqliteAccountStorage, gid: &GroupId) -> MlsGroup {
    let mls_gid = openmls::group::GroupId::from_slice(gid.as_slice());
    MlsGroup::load(storage.mls_storage(), &mls_gid)
        .unwrap()
        .expect("MLS group exists")
}

fn commit_and_converge(
    sender: &mut Engine<SqliteAccountStorage>,
    peers: &mut [&mut Engine<SqliteAccountStorage>],
    gid: &GroupId,
    intent: SendIntent,
) {
    let (msg, pending) = match sender.send(intent).unwrap() {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    sender.confirm_published(pending).unwrap();
    for peer in peers {
        assert!(matches!(
            peer.ingest(msg.clone()).unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        peer.converge_stored_openmls_messages_at(gid, u64::MAX)
            .unwrap();
    }
}

fn leaf_index_of(storage: &SqliteAccountStorage, gid: &GroupId) -> u32 {
    load_mls_group(storage, gid).own_leaf_index().u32()
}

#[test]
fn key_packages_advertise_0x8013_and_0xf2e3_while_omitting_0x8013_data() {
    let (mut alice, alice_storage) = open_push_v2_client(b"kp-alice");

    // 1. Published key package (kind 30443 surface).
    let published_kp = alice.fresh_key_package().unwrap();
    let meta = key_package_metadata(&published_kp).unwrap();
    assert!(meta.app_components.contains(&LEAF_INSTANCE_COMPONENT_ID));
    assert!(
        meta.mls_extensions
            .contains(&PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE)
    );
    let mls_kp = decode_mls_kp(published_kp.bytes());
    assert!(leaf_advertises_push_v2(mls_kp.leaf_node()));
    assert_eq!(leaf_instance_id_of_leaf(mls_kp.leaf_node()), None);

    // 2. Private sibling key package (kind 460 surface).
    let recipient_slot = [0x22_u8; 32];
    let issued_count = alice
        .issue_private_key_packages(&recipient_slot, 1, None, 1_700_000_000)
        .unwrap();
    assert_eq!(issued_count, 1);
    let sibling_kps = alice_storage
        .private_key_package_storage()
        .unwrap()
        .list_issued_private_key_packages()
        .unwrap();
    assert_eq!(sibling_kps.len(), 1);
    let sib_kp_wire = KeyPackage::new(sibling_kps[0].key_package.clone())
        .with_protocol_profile(ProtocolProfile::Current);
    let sib_meta = key_package_metadata(&sib_kp_wire).unwrap();
    assert!(
        sib_meta
            .app_components
            .contains(&LEAF_INSTANCE_COMPONENT_ID)
    );
    assert!(
        sib_meta
            .mls_extensions
            .contains(&PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE)
    );
    let sib_mls_kp = decode_mls_kp(&sibling_kps[0].key_package);
    assert!(leaf_advertises_push_v2(sib_mls_kp.leaf_node()));
    assert_eq!(leaf_instance_id_of_leaf(sib_mls_kp.leaf_node()), None);
}

#[test]
fn founding_welcome_preservation_upgrade_and_verification_matrix() {
    let (mut alice, alice_storage) = open_push_v2_client(b"alice-push-v2");
    let (mut bob, bob_storage) = open_push_v2_client(b"bob-push-v2");

    // Pre-0x8013 upgrading client (starts without 0x8013/0xf2e3, reopens later with them).
    let carol_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut old_reg = FeatureRegistry::new();
    old_reg.register(
        Feature("marmot.feature.self_remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03 SelfRemove",
        },
    );
    let mut carol = open_client_on(
        carol_storage.clone(),
        b"carol-push-v2",
        old_reg,
        components_without_push_v2(),
        false,
    );

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();

    // Founding creator gets a fresh non-zero LeafNode[0x8013] per group.
    let (gid_a, created_a) = alice
        .create_group(CreateGroupRequest {
            name: "group a".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let welcomes_a = match created_a {
        SendResult::FoundingGroupCreated { welcomes } => welcomes,
        other => panic!("expected FoundingGroupCreated, got {other:?}"),
    };
    let (gid_b, created_b) = alice
        .create_group(CreateGroupRequest {
            name: "group b".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    if let SendResult::FoundingGroupCreated { .. } = created_b {}

    let alice_inst_a = alice
        .own_leaf_instance_id(&gid_a)
        .unwrap()
        .expect("founding leaf carries 0x8013");
    let alice_inst_b = alice
        .own_leaf_instance_id(&gid_b)
        .unwrap()
        .expect("second group founding leaf carries 0x8013");
    assert_ne!(alice_inst_a, alice_inst_b, "0x8013 must be fresh per group");

    // 0x8013 MUST NOT appear as required in GroupContext.
    let gc_required = decode_components_list(
        &alice
            .app_component(&gid_a, APP_COMPONENTS_COMPONENT_ID)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(!gc_required.contains(&LEAF_INSTANCE_COMPONENT_ID));
    assert!(
        alice
            .upgradeable_capabilities(&gid_a)
            .unwrap()
            .extensions
            .iter()
            .all(|ext| *ext != PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE)
    );

    let sealed_a = seal_and_bind(&mut alice, &welcomes_a);
    join_raw(&mut bob, sealed_a[0].clone()).unwrap();
    join_raw(&mut carol, sealed_a[1].clone()).unwrap();

    // Initially, joiner Bob has NO 0x8013 until post-join SelfUpdate, so signing refuses
    // and own_leaf_missing_app_components reports LEAF_INSTANCE_COMPONENT_ID due.
    assert_eq!(bob.own_leaf_instance_id(&gid_a).unwrap(), None);
    assert!(
        bob.own_leaf_missing_app_components(&gid_a)
            .unwrap()
            .contains(LEAF_INSTANCE_COMPONENT_ID)
    );
    let enc_token = [0x42_u8; PUSH_ENCRYPTED_TOKEN_V2_LEN];
    let server_pk = [0x51_u8; 32];
    let fp = [0x61_u8; 12];
    assert!(
        bob.sign_push_record_v2(
            &gid_a,
            PUSH_PLATFORM_APNS_BYTE,
            server_pk,
            fp,
            1_700_000_000_000,
            PushSignedRecordV2Payload::Token {
                relay_hint: None,
                encrypted_token: &enc_token,
            },
        )
        .is_err(),
        "must refuse to sign PushSignedRecordV2 before LeafNode[0x8013] is installed"
    );
    // Carol predates 0xf2e3, so group_all_leaves_advertise_push_v2 is still false.
    assert!(!alice.group_all_leaves_advertise_push_v2(&gid_a).unwrap());

    // Bob performs post-join SelfUpdate -> installs fresh non-zero LeafNode[0x8013].
    commit_and_converge(
        &mut bob,
        &mut [&mut alice, &mut carol],
        &gid_a,
        SendIntent::SelfUpdate {
            group_id: gid_a.clone(),
        },
    );
    assert!(
        bob.own_leaf_missing_app_components(&gid_a)
            .unwrap()
            .is_empty()
    );
    let bob_inst = bob
        .own_leaf_instance_id(&gid_a)
        .unwrap()
        .expect("SelfUpdate installed LeafNode[0x8013]");
    assert_ne!(bob_inst, alice_inst_a);
    let bob_leaf = leaf_index_of(&bob_storage, &gid_a);
    assert_eq!(
        alice.member_leaf_instance_id(&gid_a, bob_leaf).unwrap(),
        Some(bob_inst)
    );

    // Bob signs both Token (with raw un-trimmed relay_hint) and Removal records; Alice verifies both.
    let signed_tok = bob
        .sign_push_record_v2(
            &gid_a,
            PUSH_PLATFORM_FCM_BYTE,
            server_pk,
            fp,
            1_700_000_000_123,
            PushSignedRecordV2Payload::Token {
                relay_hint: Some("  wss://relay.example  "),
                encrypted_token: &enc_token,
            },
        )
        .unwrap();
    let bob_member_id: [u8; 32] = bob.self_id().as_slice().try_into().unwrap();
    let verified_tok = alice
        .verify_push_record_v2(
            &gid_a,
            &PushRecordV2VerificationInput {
                member_id: bob_member_id,
                leaf_index: bob_leaf,
                leaf_instance_id: bob_inst,
                platform: PUSH_PLATFORM_FCM_BYTE,
                server_pubkey: server_pk,
                token_fingerprint: fp,
                owner_ts: 1_700_000_000_123,
                payload: PushSignedRecordV2Payload::Token {
                    relay_hint: Some("  wss://relay.example  "),
                    encrypted_token: &enc_token,
                },
            },
            &signed_tok.owner_sig,
        )
        .unwrap()
        .expect("token record verifies");
    assert_eq!(verified_tok.record_digest_v2, signed_tok.record_digest_v2);
    assert_eq!(verified_tok.leaf_sig_key_hash, signed_tok.leaf_sig_key_hash);

    // Trimmed relay_hint does NOT verify against raw un-trimmed signed bytes.
    assert!(
        alice
            .verify_push_record_v2(
                &gid_a,
                &PushRecordV2VerificationInput {
                    member_id: bob_member_id,
                    leaf_index: bob_leaf,
                    leaf_instance_id: bob_inst,
                    platform: PUSH_PLATFORM_FCM_BYTE,
                    server_pubkey: server_pk,
                    token_fingerprint: fp,
                    owner_ts: 1_700_000_000_123,
                    payload: PushSignedRecordV2Payload::Token {
                        relay_hint: Some("wss://relay.example"),
                        encrypted_token: &enc_token,
                    },
                },
                &signed_tok.owner_sig,
            )
            .unwrap()
            .is_none()
    );

    // Negative verification matrix: wrong member_id, wrong instance_id, wrong leaf_index, blank leaf, wrong group, tampered sig.
    let mut wrong_sig = signed_tok.owner_sig.clone();
    wrong_sig[0] ^= 0xff;
    let tok_input = PushRecordV2VerificationInput {
        member_id: bob_member_id,
        leaf_index: bob_leaf,
        leaf_instance_id: bob_inst,
        platform: PUSH_PLATFORM_FCM_BYTE,
        server_pubkey: server_pk,
        token_fingerprint: fp,
        owner_ts: 1_700_000_000_123,
        payload: PushSignedRecordV2Payload::Token {
            relay_hint: Some("  wss://relay.example  "),
            encrypted_token: &enc_token,
        },
    };
    assert!(
        alice
            .verify_push_record_v2(&gid_a, &tok_input, &wrong_sig)
            .unwrap()
            .is_none()
    );
    assert!(
        alice
            .verify_push_record_v2(
                &gid_a,
                &PushRecordV2VerificationInput {
                    member_id: alice.self_id().as_slice().try_into().unwrap(),
                    ..tok_input.clone()
                },
                &signed_tok.owner_sig,
            )
            .unwrap()
            .is_none()
    );
    assert!(
        alice
            .verify_push_record_v2(
                &gid_a,
                &PushRecordV2VerificationInput {
                    leaf_index: 99,
                    ..tok_input.clone()
                },
                &signed_tok.owner_sig,
            )
            .unwrap()
            .is_none()
    );
    assert!(
        alice
            .verify_push_record_v2(
                &gid_a,
                &PushRecordV2VerificationInput {
                    leaf_instance_id: alice_inst_a,
                    ..tok_input.clone()
                },
                &signed_tok.owner_sig,
            )
            .unwrap()
            .is_none()
    );
    assert!(
        alice
            .verify_push_record_v2(&gid_b, &tok_input, &signed_tok.owner_sig)
            .unwrap()
            .is_none(),
        "cross-group replay must fail verification"
    );

    // Ordinary subsequent SelfUpdate and Commit UpdatePath preserve LeafNode[0x8013].
    commit_and_converge(
        &mut bob,
        &mut [&mut alice, &mut carol],
        &gid_a,
        SendIntent::SelfUpdate {
            group_id: gid_a.clone(),
        },
    );
    assert_eq!(bob.own_leaf_instance_id(&gid_a).unwrap(), Some(bob_inst));

    commit_and_converge(
        &mut alice,
        &mut [&mut bob, &mut carol],
        &gid_a,
        SendIntent::UpdateGroupData {
            group_id: gid_a.clone(),
            name: Some("updated name".into()),
            description: None,
        },
    );
    assert_eq!(
        alice.own_leaf_instance_id(&gid_a).unwrap(),
        Some(alice_inst_a)
    );

    // Upgraded pre-0x8013 member Carol detects missing 0x8013 and installs it on SelfUpdate.
    drop(carol);
    let mut carol = open_client_on(
        carol_storage.clone(),
        b"carol-push-v2",
        push_v2_registry(),
        components_with_push_v2(),
        false,
    );
    assert!(
        carol
            .own_leaf_missing_app_components(&gid_a)
            .unwrap()
            .contains(LEAF_INSTANCE_COMPONENT_ID)
    );
    commit_and_converge(
        &mut carol,
        &mut [&mut alice, &mut bob],
        &gid_a,
        SendIntent::SelfUpdate {
            group_id: gid_a.clone(),
        },
    );
    assert!(carol.own_leaf_instance_id(&gid_a).unwrap().is_some());
    assert!(
        carol
            .own_leaf_missing_app_components(&gid_a)
            .unwrap()
            .is_empty()
    );
    assert!(
        alice.group_all_leaves_advertise_push_v2(&gid_a).unwrap(),
        "once all leaves upgrade and replace leaves, all advertise 0xf2e3"
    );

    // Alice removes Bob; Removal verification on blank slot returns None; Alice signs own Removal.
    let alice_rem = alice
        .sign_push_record_v2(
            &gid_a,
            PUSH_PLATFORM_APNS_BYTE,
            server_pk,
            fp,
            1_700_000_000_200,
            PushSignedRecordV2Payload::Removal,
        )
        .unwrap();
    let alice_member_id: [u8; 32] = alice.self_id().as_slice().try_into().unwrap();
    let alice_leaf = leaf_index_of(&alice_storage, &gid_a);
    assert!(
        carol
            .verify_push_record_v2(
                &gid_a,
                &PushRecordV2VerificationInput {
                    member_id: alice_member_id,
                    leaf_index: alice_leaf,
                    leaf_instance_id: alice_inst_a,
                    platform: PUSH_PLATFORM_APNS_BYTE,
                    server_pubkey: server_pk,
                    token_fingerprint: fp,
                    owner_ts: 1_700_000_000_200,
                    payload: PushSignedRecordV2Payload::Removal,
                },
                &alice_rem.owner_sig,
            )
            .unwrap()
            .is_some()
    );

    // Token still verifies on Bob even after multiple epochs while Bob remains in tree.
    assert!(
        carol
            .verify_push_record_v2(&gid_a, &tok_input, &signed_tok.owner_sig)
            .unwrap()
            .is_some()
    );
}

#[test]
fn removal_and_readd_at_same_leaf_index_reusing_last_resort_kp_isolates_records() {
    let (mut alice, _alice_storage) = open_push_v2_client(b"readd-alice");
    let (mut bob, bob_storage) = open_push_v2_client(b"readd-bob");
    let (mut carol, _carol_storage) = open_push_v2_client(b"readd-carol");

    let bob_last_resort_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let bob_sig_key = key_package_metadata(&bob_last_resort_kp)
        .unwrap()
        .leaf_signature_key;

    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "readd isolation".into(),
            description: String::new(),
            members: vec![bob_last_resort_kp.clone(), carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let welcomes = match created {
        SendResult::FoundingGroupCreated { welcomes } => welcomes,
        other => panic!("expected FoundingGroupCreated, got {other:?}"),
    };
    let sealed = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, sealed[0].clone()).unwrap();
    join_raw(&mut carol, sealed[1].clone()).unwrap();

    commit_and_converge(
        &mut bob,
        &mut [&mut alice, &mut carol],
        &gid,
        SendIntent::SelfUpdate {
            group_id: gid.clone(),
        },
    );
    let bob_leaf_1 = leaf_index_of(&bob_storage, &gid);
    let bob_inst_1 = bob.own_leaf_instance_id(&gid).unwrap().unwrap();
    let server_pk = [0x44_u8; 32];
    let fp = [0x55_u8; 12];
    let old_signed = bob
        .sign_push_record_v2(
            &gid,
            PUSH_PLATFORM_APNS_BYTE,
            server_pk,
            fp,
            1_700_000_001_000,
            PushSignedRecordV2Payload::Removal,
        )
        .unwrap();
    let bob_member_id: [u8; 32] = bob.self_id().as_slice().try_into().unwrap();
    let old_input = PushRecordV2VerificationInput {
        member_id: bob_member_id,
        leaf_index: bob_leaf_1,
        leaf_instance_id: bob_inst_1,
        platform: PUSH_PLATFORM_APNS_BYTE,
        server_pubkey: server_pk,
        token_fingerprint: fp,
        owner_ts: 1_700_000_001_000,
        payload: PushSignedRecordV2Payload::Removal,
    };
    assert!(
        alice
            .verify_push_record_v2(&gid, &old_input, &old_signed.owner_sig)
            .unwrap()
            .is_some()
    );

    // Alice removes Bob -> leaf_index_1 becomes blank, old_signed stops verifying.
    commit_and_converge(
        &mut alice,
        &mut [&mut carol],
        &gid,
        SendIntent::RemoveMembers {
            group_id: gid.clone(),
            members: vec![bob.self_id()],
        },
    );
    assert_eq!(
        alice.member_leaf_instance_id(&gid, bob_leaf_1).unwrap(),
        None
    );
    assert!(
        alice
            .verify_push_record_v2(&gid, &old_input, &old_signed.owner_sig)
            .unwrap()
            .is_none()
    );

    bob.forget_group_local(&gid).unwrap();
    let (invite_msg, invite_pending, readd_welcomes) = match alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![bob_last_resort_kp],
            initial_admins: vec![],
        })
        .unwrap()
    {
        SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
            ..
        } => (msg, pending, welcomes),
        other => panic!("expected Invite GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(invite_pending).unwrap();
    assert!(matches!(
        carol.ingest(invite_msg).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    carol
        .converge_stored_openmls_messages_at(&gid, u64::MAX)
        .unwrap();

    let readd_sealed = seal_and_bind(&mut alice, &readd_welcomes);
    let mut readd_welcome = readd_sealed[0].clone();
    // Stamp strictly after Bob's forget_group_local cutoff (FixedClock 1_700_000_000)
    // and authenticate sender for reset replacement.
    readd_welcome.timestamp = Timestamp(1_700_000_001);
    let readd_unsealed = PeeledMessage {
        id: readd_welcome.id.clone(),
        group_id: None,
        sender: Some(alice.self_id()),
        content: PeeledContent::Welcome {
            created_at: Some(readd_welcome.timestamp),
            bytes: readd_welcome.payload.clone(),
            key_package_event_id: None,
            ratchet_tree_reference: None,
            key_package_ref: None,
            pq_welcome: None,
        },
        origin: readd_welcome.clone(),
    };
    bob.join_welcome(readd_welcome, readd_unsealed).unwrap();

    // Same leaf_index AND same leaf signature_key!
    let bob_leaf_2 = leaf_index_of(&bob_storage, &gid);
    assert_eq!(
        bob_leaf_2, bob_leaf_1,
        "OpenMLS reuses first blank leaf slot"
    );
    assert_eq!(
        load_mls_group(&bob_storage, &gid)
            .own_leaf_node()
            .unwrap()
            .signature_key()
            .as_slice(),
        bob_sig_key.as_slice()
    );

    // Before post-join SelfUpdate: no 0x8013 yet, so old record STILL rejected.
    assert!(
        alice
            .verify_push_record_v2(&gid, &old_input, &old_signed.owner_sig)
            .unwrap()
            .is_none()
    );

    // After post-join SelfUpdate: fresh 0x8013 installed; old record still rejected; new record accepted!
    commit_and_converge(
        &mut bob,
        &mut [&mut alice, &mut carol],
        &gid,
        SendIntent::SelfUpdate {
            group_id: gid.clone(),
        },
    );
    let bob_inst_2 = bob.own_leaf_instance_id(&gid).unwrap().unwrap();
    assert_ne!(bob_inst_2, bob_inst_1);
    assert!(
        alice
            .verify_push_record_v2(&gid, &old_input, &old_signed.owner_sig)
            .unwrap()
            .is_none(),
        "stale PushSignedRecordV2 from prior membership MUST fail even at identical member_id + leaf_index + signature_key"
    );
    assert!(
        carol
            .verify_push_record_v2(&gid, &old_input, &old_signed.owner_sig)
            .unwrap()
            .is_none()
    );

    let new_signed = bob
        .sign_push_record_v2(
            &gid,
            PUSH_PLATFORM_APNS_BYTE,
            server_pk,
            fp,
            1_700_000_002_000,
            PushSignedRecordV2Payload::Removal,
        )
        .unwrap();
    assert_eq!(
        old_signed.leaf_sig_key_hash, new_signed.leaf_sig_key_hash,
        "reused last-resort KeyPackage keeps identical signing key hash across both memberships"
    );
    assert!(
        carol
            .verify_push_record_v2(
                &gid,
                &PushRecordV2VerificationInput {
                    member_id: bob_member_id,
                    leaf_index: bob_leaf_2,
                    leaf_instance_id: bob_inst_2,
                    platform: PUSH_PLATFORM_APNS_BYTE,
                    server_pubkey: server_pk,
                    token_fingerprint: fp,
                    owner_ts: 1_700_000_002_000,
                    payload: PushSignedRecordV2Payload::Removal,
                },
                &new_signed.owner_sig,
            )
            .unwrap()
            .is_some()
    );
}

#[test]
fn group_context_0x8013_prohibition_and_non_fork_tolerance() {
    let (mut alice, alice_storage) = open_push_v2_client(b"policy-alice");
    let (mut bob, _) = open_push_v2_client(b"policy-bob");
    let bob_kp = bob.fresh_key_package().unwrap();

    // 1. Refuse 0xf2e3 in required_features.
    let feat_err = alice
        .create_group(CreateGroupRequest {
            name: "bad feature".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![PUSH_NOTIFICATIONS_V2_FEATURE],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap_err();
    assert!(matches!(feat_err, EngineError::Other(_)), "{feat_err:?}");

    // 2. Refuse local creation with 0x8013 data in GroupContext.
    let data_err = alice
        .create_group(CreateGroupRequest {
            name: "bad component".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: LEAF_INSTANCE_COMPONENT_ID,
                data: vec![0xaa; 32],
            }],
            initial_admins: vec![],
        })
        .unwrap_err();
    assert!(data_err.to_string().contains("0x8013"), "{data_err}");

    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "policy group".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let welcomes = match created {
        SendResult::FoundingGroupCreated { welcomes } => welcomes,
        other => panic!("expected FoundingGroupCreated, got {other:?}"),
    };
    let sealed = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, sealed[0].clone()).unwrap();

    // 3. Refuse UpdateAppComponents requiring 0x8013 or writing 0x8013 in GroupContext.
    let mut bad_required = decode_components_list(
        &alice
            .app_component(&gid, APP_COMPONENTS_COMPONENT_ID)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    bad_required.insert(LEAF_INSTANCE_COMPONENT_ID);
    assert!(
        alice
            .send(SendIntent::UpdateAppComponents {
                group_id: gid.clone(),
                updates: vec![AppComponentData {
                    component_id: APP_COMPONENTS_COMPONENT_ID,
                    data: encode_components_list(&bad_required),
                }],
            })
            .is_err()
    );
    assert!(
        alice
            .send(SendIntent::UpdateAppComponents {
                group_id: gid.clone(),
                updates: vec![AppComponentData {
                    component_id: LEAF_INSTANCE_COMPONENT_ID,
                    data: vec![0xaa; 32],
                }],
            })
            .is_err()
    );

    // 4. Anti-fork non-validation: malformed/all-zero LeafNode[0x8013] or unrequired GroupContext[0x8013]
    // MUST still be accepted by MLS peers without consensus fork; leaf_instance_id_of_leaf returns None.
    let crypto = new_crypto();
    let mut alice_mls = load_mls_group(&alice_storage, &gid);
    let mut bad_leaf_ext = alice_mls.own_leaf_node().unwrap().extensions().clone();
    let mut bad_leaf_dict = bad_leaf_ext
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .clone();
    bad_leaf_dict.insert(LEAF_INSTANCE_COMPONENT_ID, vec![0_u8; 32]); // all-zero!
    bad_leaf_ext
        .add_or_replace(Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(bad_leaf_dict),
        ))
        .unwrap();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let alice_sig_pk = alice_mls
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let signer_kp = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &alice_sig_pk,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let signer = signer_kp.signer(&crypto);
    let params = openmls::prelude::LeafNodeParameters::builder()
        .with_extensions(bad_leaf_ext)
        .build();
    let (commit_out, _, _) = alice_mls
        .self_update(&provider, &signer, params)
        .unwrap()
        .into_contents();
    alice_mls.merge_pending_commit(&provider).unwrap();
    drop(alice_mls);
    let commit_bytes = commit_out.tls_serialize_detached().unwrap();
    let route = alice
        .group_context(&gid)
        .unwrap()
        .transport_group_id()
        .unwrap()
        .to_vec();
    let msg = TransportMessage {
        id: sha256_id(&commit_bytes),
        payload: commit_bytes,
        timestamp: Timestamp(0),
        causal_deps: Vec::new(),
        source: TransportSource("non-fork-test".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: route,
        },
    };
    assert!(matches!(
        bob.ingest(msg).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    let conv = bob
        .converge_stored_openmls_messages_at(&gid, u64::MAX)
        .unwrap();
    assert_eq!(
        conv.convergence_status,
        ConvergenceStatus::Settled,
        "bob convergence failed: {conv:?}, events: {:?}",
        bob.drain_events()
    );
    // Reload alice from alice_storage so the Engine reflects the Epoch 2 state we merged directly.
    drop(alice);
    let alice = open_client_on(
        alice_storage.clone(),
        b"policy-alice",
        push_v2_registry(),
        components_with_push_v2(),
        false,
    );
    assert_eq!(bob.epoch(&gid).unwrap(), EpochId(2));
    assert_eq!(
        alice.own_leaf_instance_id(&gid).unwrap(),
        None,
        "all-zero 0x8013 yields None instead of forking"
    );
    assert!(
        alice
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .contains(LEAF_INSTANCE_COMPONENT_ID),
        "all-zero 0x8013 leaf is eligible for refresh"
    );
    assert_eq!(
        bob.member_leaf_instance_id(&gid, 0).unwrap(),
        None,
        "peer accepts commit without fork and reads None for all-zero 0x8013"
    );

    // 5. Legacy GroupContext requiring 0x8013 in Welcome MUST be rejected by joiner
    //    (control without 0x8013 joins cleanly).
    let attempt_legacy_0x8013_welcome = |require_0x8013: bool| {
        let mut legacy_creator_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut legacy_creator = open_client_on(
            legacy_creator_storage.clone(),
            b"legacy-creator",
            push_v2_registry(),
            components_with_push_v2(),
            true,
        );
        let legacy_bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut legacy_bob = open_client_on(
            legacy_bob_storage,
            b"legacy-bob",
            push_v2_registry(),
            components_with_push_v2(),
            true,
        );
        let legacy_bob_kp = legacy_bob.fresh_key_package().unwrap();

        let (tmp_gid, tmp_created) = legacy_creator
            .create_group(CreateGroupRequest {
                name: "legacy 0x8013 base".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        if let SendResult::GroupCreated { pending, .. } = tmp_created {
            legacy_creator.confirm_published(pending).unwrap();
        }
        let base_mls = load_mls_group(&legacy_creator_storage, &tmp_gid);
        let base_leaf = base_mls.own_leaf_node().unwrap();
        let mut gc_exts = base_mls.extensions().clone();
        let mut gc_dict = gc_exts.app_data_dictionary().unwrap().dictionary().clone();
        let mut required_set = default_group_components();
        if require_0x8013 {
            required_set.insert(LEAF_INSTANCE_COMPONENT_ID);
            gc_dict.insert(LEAF_INSTANCE_COMPONENT_ID, vec![0xaa; 32]);
        }
        gc_dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&required_set),
        );
        gc_exts
            .add_or_replace(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(gc_dict),
            ))
            .unwrap();
        let _ = &mut legacy_creator_storage;
        let legacy_cfg = openmls::group::MlsGroupCreateConfig::builder()
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .capabilities(base_leaf.capabilities().clone())
            .with_leaf_node_extensions(base_leaf.extensions().clone())
            .unwrap()
            .with_group_context_extensions(gc_exts)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(cgka_engine::wire_format::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let legacy_prov = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            legacy_creator_storage.mls_storage(),
        );
        let leg_signer = SignatureKeyPair::read(
            legacy_creator_storage.mls_storage(),
            base_leaf.signature_key().as_slice(),
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let leg_signer_ref = leg_signer.signer(&crypto);
        let mut leg_mls = MlsGroup::new(
            &legacy_prov,
            &leg_signer_ref,
            &legacy_cfg,
            openmls::prelude::CredentialWithKey {
                credential: openmls::prelude::BasicCredential::new(
                    legacy_creator.self_id().as_slice().to_vec(),
                )
                .into(),
                signature_key: leg_signer.public().into(),
            },
        )
        .unwrap();
        let parsed_leg_kp = decode_mls_kp(legacy_bob_kp.bytes());
        let (_, welcome_out, _) = leg_mls
            .add_members(&legacy_prov, &leg_signer_ref, &[parsed_leg_kp])
            .unwrap();
        let leg_welcome_bytes = welcome_out.tls_serialize_detached().unwrap();
        let leg_msg = raw_welcome_message(
            sha256_id(&leg_welcome_bytes),
            leg_welcome_bytes,
            legacy_bob.self_id(),
        );
        join_raw(&mut legacy_bob, leg_msg)
    };
    attempt_legacy_0x8013_welcome(false)
        .expect("control Legacy Welcome without 0x8013 must join cleanly");
    let welcome_err = attempt_legacy_0x8013_welcome(true).unwrap_err();
    assert!(
        matches!(welcome_err, EngineError::InvalidWelcome),
        "Legacy Welcome requiring 0x8013 MUST fail as InvalidWelcome, got {welcome_err:?}"
    );

    // 6. Verify inbound GroupContextExtensions proposal requiring 0x8013 is rejected cleanly.
    let mut gce_alice = load_mls_group(&alice_storage, &gid);
    let gce_signer = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &alice_sig_pk,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let gce_signer_ref = gce_signer.signer(&crypto);
    let mut gce_exts = gce_alice.extensions().clone();
    let mut gce_dict = gce_exts.app_data_dictionary().unwrap().dictionary().clone();
    gce_dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&bad_required),
    );
    gce_exts
        .add_or_replace(Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(gce_dict),
        ))
        .unwrap();
    let (bad_prop_msg, _) = gce_alice
        .propose_group_context_extensions(&provider, gce_exts, &gce_signer_ref)
        .unwrap();
    let prop_bytes = bad_prop_msg.tls_serialize_detached().unwrap();
    let route = alice
        .group_context(&gid)
        .unwrap()
        .transport_group_id()
        .unwrap()
        .to_vec();
    let prop_outcome = bob
        .ingest(TransportMessage {
            id: sha256_id(&prop_bytes),
            payload: prop_bytes,
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("bad-gce-proposal".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: route,
            },
        })
        .unwrap();
    assert!(matches!(
        prop_outcome,
        IngestOutcome::Rejected {
            category: ProposalRejectionCategory::InvalidEncoding,
            ..
        }
    ));
}

#[test]
fn group_context_0xf2e3_never_required_across_create_welcome_proposal_and_commit() {
    use openmls_traits::OpenMlsProvider as _;

    let crypto = new_crypto();
    let (mut alice, alice_storage) = open_push_v2_client(b"f2e3-alice");
    let (mut bob, bob_storage) = open_push_v2_client(b"f2e3-bob");
    let (mut carol, _) = open_push_v2_client(b"f2e3-carol");

    // 1. Refuse local creation/requirements requiring 0xf2e3.
    let req_err = alice
        .create_key_package_requirements(&CreateGroupRequest {
            name: "f2e3 req".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![PUSH_NOTIFICATIONS_V2_FEATURE],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap_err();
    assert!(
        req_err.to_string().contains("per-leaf only") || req_err.to_string().contains("0xf2e3"),
        "expected per-leaf-only / 0xf2e3 error, got {req_err:?}"
    );
    let create_err = alice
        .create_group(CreateGroupRequest {
            name: "f2e3 group".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![PUSH_NOTIFICATIONS_V2_FEATURE],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap_err();
    assert!(
        create_err.to_string().contains("per-leaf only")
            || create_err.to_string().contains("0xf2e3"),
        "expected per-leaf-only / 0xf2e3 error, got {create_err:?}"
    );

    // Build a normal Current-profile group with Alice + Bob, where every member advertises 0xf2e3.
    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "f2e3 policy group".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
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
    let route = alice
        .group_context(&gid)
        .unwrap()
        .transport_group_id()
        .unwrap()
        .to_vec();

    // Load Alice's raw MlsGroup handle and build GroupContext extensions requiring 0xf2e3.
    let mut raw_alice = load_mls_group(&alice_storage, &gid);
    let alice_sig_pk = raw_alice
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let alice_signer = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &alice_sig_pk,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let alice_signer_ref = alice_signer.signer(&crypto);
    let alice_prov =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());

    let mut bad_exts = raw_alice.extensions().clone();
    let old_rc = bad_exts.required_capabilities().unwrap();
    let mut ext_types: Vec<ExtensionType> = old_rc.extension_types().to_vec();
    let f2e3_ext = ExtensionType::Unknown(PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE);
    assert!(!ext_types.contains(&f2e3_ext));
    ext_types.push(f2e3_ext);
    let bad_rc = RequiredCapabilitiesExtension::new(
        &ext_types,
        old_rc.proposal_types(),
        old_rc.credential_types(),
    );
    bad_exts
        .add_or_replace(Extension::RequiredCapabilities(bad_rc))
        .unwrap();

    // 2. Peer-crafted standalone GroupContextExtensions proposal requiring 0xf2e3 is rejected
    // even when every member advertises 0xf2e3.
    let (bad_prop_msg, _) = raw_alice
        .propose_group_context_extensions(&alice_prov, bad_exts.clone(), &alice_signer_ref)
        .unwrap();
    let prop_bytes = bad_prop_msg.tls_serialize_detached().unwrap();
    let prop_outcome = bob
        .ingest(TransportMessage {
            id: sha256_id(&prop_bytes),
            payload: prop_bytes,
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("f2e3-gce-proposal".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: route.clone(),
            },
        })
        .unwrap();
    assert!(
        matches!(
            prop_outcome,
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::InvalidEncoding,
                ..
            }
        ),
        "standalone GCE proposal requiring 0xf2e3 must be rejected, got {prop_outcome:?}"
    );
    raw_alice
        .clear_pending_proposals(alice_prov.storage())
        .unwrap();

    // 3. Peer-crafted Commit with inline GroupContextExtensions requiring 0xf2e3 is rejected
    // and never advances Bob's group state.
    let epoch_before = bob.epoch(&gid).unwrap();
    let commit_bundle = raw_alice
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .propose_group_context_extensions(bad_exts)
        .expect("propose inline GCE")
        .load_psks(alice_prov.storage())
        .unwrap()
        .build(alice_prov.crypto(), &alice_signer_ref, |_| true)
        .unwrap()
        .stage_commit(&alice_prov)
        .unwrap();
    let (commit_msg, _welcome_opt, _group_info) = commit_bundle.into_messages();
    let commit_bytes = commit_msg.tls_serialize_detached().unwrap();
    let commit_outcome = bob
        .ingest(TransportMessage {
            id: sha256_id(&commit_bytes),
            payload: commit_bytes,
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("f2e3-gce-commit".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: route,
            },
        })
        .unwrap();
    if matches!(commit_outcome, IngestOutcome::Buffered { .. }) {
        let conv = bob
            .converge_stored_openmls_messages_at(&gid, u64::MAX)
            .unwrap();
        assert!(
            conv.accepted_commits.is_empty(),
            "inline GCE Commit requiring 0xf2e3 must not be accepted: {conv:?}"
        );
        assert_eq!(
            conv.selected_tip, None,
            "no branch should be selected for invalid 0xf2e3 Commit: {conv:?}"
        );
    }
    assert_eq!(bob.epoch(&gid).unwrap(), epoch_before);
    assert!(
        !load_mls_group(&bob_storage, &gid)
            .extensions()
            .required_capabilities()
            .unwrap()
            .extension_types()
            .contains(&f2e3_ext),
        "0xf2e3 must never enter required_capabilities"
    );

    // 4. Peer-crafted Current-profile Welcome requiring 0xf2e3 is rejected as InvalidWelcome
    // even though Carol advertises 0xf2e3 in LeafNode.capabilities.extensions.
    raw_alice.merge_pending_commit(&alice_prov).unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let parsed_carol_kp = decode_mls_kp(carol_kp.bytes());
    let (_, cur_welcome_out, _) = raw_alice
        .add_members(&alice_prov, &alice_signer_ref, &[parsed_carol_kp])
        .unwrap();
    let cur_welcome_bytes = cur_welcome_out.tls_serialize_detached().unwrap();
    let cur_msg = raw_welcome_message(
        sha256_id(&cur_welcome_bytes),
        cur_welcome_bytes,
        carol.self_id(),
    );
    let cur_welcome_err = join_raw(&mut carol, cur_msg).unwrap_err();
    assert!(
        matches!(cur_welcome_err, EngineError::InvalidWelcome),
        "Current-profile Welcome requiring 0xf2e3 must fail as InvalidWelcome, got {cur_welcome_err:?}"
    );

    // 5. Peer-crafted Legacy-profile Welcome AND standalone Legacy GroupContextExtensions
    // proposal requiring 0xf2e3 are rejected even when both peers advertise 0xf2e3
    // (control Legacy Welcome without 0xf2e3 joins cleanly).
    let attempt_legacy_f2e3_welcome = |require_f2e3: bool| {
        let legacy_alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut legacy_alice = open_client_on(
            legacy_alice_storage.clone(),
            b"f2e3-leg-alice",
            push_v2_registry(),
            components_with_push_v2(),
            true,
        );
        let legacy_bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut legacy_bob = open_client_on(
            legacy_bob_storage,
            b"f2e3-leg-bob",
            push_v2_registry(),
            components_with_push_v2(),
            true,
        );
        let legacy_bob_kp = legacy_bob.fresh_key_package().unwrap();

        let (tmp_gid, tmp_created) = legacy_alice
            .create_group(CreateGroupRequest {
                name: "legacy f2e3 base".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        if let SendResult::GroupCreated { pending, .. } = tmp_created {
            legacy_alice.confirm_published(pending).unwrap();
        }
        let base_mls = load_mls_group(&legacy_alice_storage, &tmp_gid);
        let base_leaf = base_mls.own_leaf_node().unwrap();
        let mut gc_exts = base_mls.extensions().clone();
        if require_f2e3 {
            let old_rc = gc_exts.required_capabilities().unwrap();
            let mut req_ext_types = old_rc.extension_types().to_vec();
            req_ext_types.push(f2e3_ext);
            gc_exts
                .add_or_replace(Extension::RequiredCapabilities(
                    RequiredCapabilitiesExtension::new(
                        &req_ext_types,
                        old_rc.proposal_types(),
                        old_rc.credential_types(),
                    ),
                ))
                .unwrap();
        }

        let leg_prov = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            legacy_alice_storage.mls_storage(),
        );
        let leg_signer = SignatureKeyPair::read(
            legacy_alice_storage.mls_storage(),
            base_leaf.signature_key().as_slice(),
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let leg_signer_ref = leg_signer.signer(&crypto);
        let leg_cfg = openmls::group::MlsGroupCreateConfig::builder()
            .ciphersuite(DEFAULT_CIPHERSUITE)
            .capabilities(base_leaf.capabilities().clone())
            .with_leaf_node_extensions(base_leaf.extensions().clone())
            .unwrap()
            .with_group_context_extensions(gc_exts)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(cgka_engine::wire_format::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut leg_mls = MlsGroup::new(
            &leg_prov,
            &leg_signer_ref,
            &leg_cfg,
            openmls::prelude::CredentialWithKey {
                credential: openmls::prelude::BasicCredential::new(
                    legacy_alice.self_id().as_slice().to_vec(),
                )
                .into(),
                signature_key: leg_signer.public().into(),
            },
        )
        .unwrap();
        let parsed_leg_kp = decode_mls_kp(legacy_bob_kp.bytes());
        let (_, leg_welcome_out, _) = leg_mls
            .add_members(&leg_prov, &leg_signer_ref, &[parsed_leg_kp])
            .unwrap();
        let leg_welcome_bytes = leg_welcome_out.tls_serialize_detached().unwrap();
        let leg_msg = raw_welcome_message(
            sha256_id(&leg_welcome_bytes),
            leg_welcome_bytes,
            legacy_bob.self_id(),
        );
        join_raw(&mut legacy_bob, leg_msg)
    };
    attempt_legacy_f2e3_welcome(false)
        .expect("control Legacy Welcome without 0xf2e3 must join cleanly");
    let leg_welcome_err = attempt_legacy_f2e3_welcome(true).unwrap_err();
    assert!(
        matches!(leg_welcome_err, EngineError::InvalidWelcome),
        "Legacy Welcome requiring 0xf2e3 must fail as InvalidWelcome, got {leg_welcome_err:?}"
    );

    // 5b. Live Legacy group also rejects standalone GroupContextExtensions requiring 0xf2e3.
    let (mut leg_alice_ok, leg_alice_ok_storage) = {
        let s = SqliteAccountStorage::in_memory_for_test().unwrap();
        let e = open_client_on(
            s.clone(),
            b"f2e3-leg-ok-a",
            push_v2_registry(),
            components_with_push_v2(),
            true,
        );
        (e, s)
    };
    let mut leg_bob_ok = open_client_on(
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        b"f2e3-leg-ok-b",
        push_v2_registry(),
        components_with_push_v2(),
        true,
    );
    let leg_bob_ok_kp = leg_bob_ok.fresh_key_package().unwrap();
    let (leg_gid, leg_created) = leg_alice_ok
        .create_group(CreateGroupRequest {
            name: "f2e3 leg ok".into(),
            description: String::new(),
            members: vec![leg_bob_ok_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let (leg_welcomes, leg_pending) = match leg_created {
        SendResult::GroupCreated { pending, welcomes } => (welcomes, pending),
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    let leg_sealed = seal_and_bind(&mut leg_alice_ok, &leg_welcomes);
    leg_alice_ok.confirm_published(leg_pending).unwrap();
    join_raw(&mut leg_bob_ok, leg_sealed[0].clone()).unwrap();

    let mut raw_leg_alice = load_mls_group(&leg_alice_ok_storage, &leg_gid);
    let leg_ok_pk = raw_leg_alice
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let leg_ok_signer = SignatureKeyPair::read(
        leg_alice_ok_storage.mls_storage(),
        &leg_ok_pk,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let leg_ok_signer_ref = leg_ok_signer.signer(&crypto);
    let leg_ok_prov = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &crypto,
        leg_alice_ok_storage.mls_storage(),
    );
    let mut bad_leg_exts = raw_leg_alice.extensions().clone();
    let (mut leg_req_exts, leg_req_props, leg_req_creds) = bad_leg_exts
        .required_capabilities()
        .map(|rc| {
            (
                rc.extension_types().to_vec(),
                rc.proposal_types().to_vec(),
                rc.credential_types().to_vec(),
            )
        })
        .unwrap_or_default();
    leg_req_exts.push(f2e3_ext);
    bad_leg_exts
        .add_or_replace(Extension::RequiredCapabilities(
            RequiredCapabilitiesExtension::new(&leg_req_exts, &leg_req_props, &leg_req_creds),
        ))
        .unwrap();
    let (bad_leg_prop, _) = raw_leg_alice
        .propose_group_context_extensions(&leg_ok_prov, bad_leg_exts, &leg_ok_signer_ref)
        .unwrap();
    let bad_leg_bytes = bad_leg_prop.tls_serialize_detached().unwrap();
    let leg_route = leg_alice_ok
        .group_context(&leg_gid)
        .unwrap()
        .transport_group_id()
        .unwrap()
        .to_vec();
    let leg_prop_outcome = leg_bob_ok
        .ingest(TransportMessage {
            id: sha256_id(&bad_leg_bytes),
            payload: bad_leg_bytes,
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("bad-leg-f2e3-gce".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: leg_route,
            },
        })
        .unwrap();
    assert!(
        matches!(
            leg_prop_outcome,
            IngestOutcome::Rejected {
                category: ProposalRejectionCategory::InvalidEncoding,
                ..
            }
        ),
        "Legacy GCE proposal requiring 0xf2e3 must be rejected, got {leg_prop_outcome:?}"
    );
}
